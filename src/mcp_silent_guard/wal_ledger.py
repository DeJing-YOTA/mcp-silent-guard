# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""本地预写日志（WAL）因果账本（v0.3.0 生产加固版）：
- 有界内存收敛（OrderedDict 自动淘汰最早已关闭历史 Trace，累计统计指标不丢失）；
- 自动定量 Checkpoint 快照与 WAL 文件轮转截断（防止长期运行磁盘无限增长）；
- 支持两阶段审批工单锁定/回滚、工单与令牌 TTL 过期校验、无 _meta 同参自动匹配放行；
- 持久化记录 30 天用户动作历史与新工具观察期剩余次数。
"""

from collections import OrderedDict
import json
import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .models import (
    DecisionAction,
    ExpectedWriteMatch,
    ReceiptVerificationResult,
    ReceiptVerificationStatus,
    ReviewTicket,
    ReviewTicketStatus,
    SpanRecord,
    TraceEnvelope,
    WRITE_SIDE_EFFECT_SEMANTICS,
)
from .shared_store import SqliteSharedStateStore


class WalCausalLedger:
    """高可靠、有界内存与自动轮转的本地因果账本与沉默规避审计器。"""

    def __init__(
        self,
        wal_path: Optional[str] = None,
        checkpoint_path: Optional[str] = None,
        fsync_on_critical: bool = True,
        auto_recover: bool = True,
        shared_store: Optional[SqliteSharedStateStore] = None,
        max_in_memory_traces: int = 2000,
        max_in_memory_audit_items: int = 2000,
        auto_checkpoint_every_n_events: int = 1000,
        clock_fn: Callable[[], float] = time.time,
    ) -> None:
        self._lock = threading.Lock()
        self._traces: "OrderedDict[str, TraceEnvelope]" = OrderedDict()
        self._audit_queue: List[Dict[str, Any]] = []
        self._budget_deductions: List[Dict[str, Any]] = []
        # 按 (tenant_id, hour_epoch) 的权威累计扣减额，供恢复时校验明细是否完整
        self._budget_rollup: Dict[str, Dict[str, float]] = {}
        self._review_tickets: Dict[str, ReviewTicket] = {}
        # (tenant_id, user_id) -> [ts_ms, ...]
        self._user_actions: Dict[Tuple[str, str], List[int]] = {}
        # (tenant_id, tool_name) -> remaining_obs
        self._tool_observations: Dict[Tuple[str, str], int] = {}

        # 被淘汰出内存的历史已关闭会话累计统计，确保淘汰后全局覆盖率与计数依然精确
        self._evicted_totals: Dict[str, int] = {
            "total_traces": 0,
            "closed_traces": 0,
            "expected_write_closed": 0,
            "acted_write_closed": 0,
            "silent_evasion_count": 0,
            "closed_no_valid_write": 0,
            "marked_empty_trace": 0,
            "allowed_spans": 0,
            "held_spans": 0,
            "denied_spans": 0,
            "shadow_spans": 0,
            "receipt_confirmed": 0,
            "receipt_failed": 0,
            "receipt_unverifiable": 0,
        }

        self._seq_no: int = 0
        self._events_since_ckpt: int = 0
        self._max_traces = max(32, int(max_in_memory_traces))
        self._max_audit_items = max(32, int(max_in_memory_audit_items))
        self._auto_ckpt_threshold = max(0, int(auto_checkpoint_every_n_events))
        self._clock_fn = clock_fn

        self._wal_path = os.path.abspath(wal_path) if wal_path else None
        self._checkpoint_path = (
            os.path.abspath(checkpoint_path)
            if checkpoint_path
            else (f"{self._wal_path}.ckpt.json" if self._wal_path else None)
        )
        self._fsync_on_critical = bool(fsync_on_critical)
        self._shared_store = shared_store
        self._wal_fp: Optional[Any] = None

        if self._wal_path:
            parent_dir = os.path.dirname(self._wal_path)
            if parent_dir:
                os.makedirs(parent_dir, exist_ok=True)
            if auto_recover:
                self._recover_from_disk()
            self._wal_fp = open(self._wal_path, "a", encoding="utf-8")

    @property
    def shared_store(self) -> Optional[SqliteSharedStateStore]:
        return self._shared_store

    @property
    def evicted_totals(self) -> Dict[str, int]:
        with self._lock:
            return dict(self._evicted_totals)

    def close(self) -> None:
        with self._lock:
            if self._wal_fp is not None and not self._wal_fp.closed:
                self._wal_fp.flush()
                if self._fsync_on_critical:
                    try:
                        os.fsync(self._wal_fp.fileno())
                    except OSError:
                        pass
                self._wal_fp.close()
            self._wal_fp = None
            if self._shared_store is not None:
                self._shared_store.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    @property
    def last_seq_no(self) -> int:
        with self._lock:
            return self._seq_no

    @property
    def recovered_budget_deductions(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._budget_deductions)

    def _write_wal_locked(
        self,
        event_type: str,
        payload: Dict[str, Any],
        critical: bool = False,
    ) -> int:
        self._seq_no += 1
        self._events_since_ckpt += 1
        seq = self._seq_no
        if self._wal_fp is None:
            return seq

        record = {
            "seq": seq,
            "ts_ms": int(self._clock_fn() * 1000),
            "event": event_type,
            "data": payload,
        }
        self._wal_fp.write(json.dumps(record, ensure_ascii=False) + "\n")
        self._wal_fp.flush()
        if critical and self._fsync_on_critical:
            os.fsync(self._wal_fp.fileno())

        if (
            self._auto_ckpt_threshold > 0
            and self._events_since_ckpt >= self._auto_ckpt_threshold
            and self._checkpoint_path
            and self._wal_path
        ):
            self._rotate_wal_and_checkpoint_locked()
        return seq

    def _build_snapshot_dict_locked(self) -> Dict[str, Any]:
        return {
            "checkpoint_seq": self._seq_no,
            "saved_at_ms": int(self._clock_fn() * 1000),
            "evicted_totals": dict(self._evicted_totals),
            "traces": {tid: tr.to_dict() for tid, tr in self._traces.items()},
            "audit_queue": list(self._audit_queue),
            # 扣减流水既保留近期明细，也保留按 (tenant, window) 聚合的权威累计值，
            # 从而在明细被截断时仍能精确重建预算消耗（避免恢复时多补额度）。
            "budget_deductions": list(self._budget_deductions),
            "budget_deduction_rollup": self._budget_rollup_locked(),
            "review_tickets": {k: t.to_dict() for k, t in self._review_tickets.items()},
            "user_actions": {f"{t}::{u}": ts_list[-200:] for (t, u), ts_list in self._user_actions.items()},
            "tool_observations": {f"{t}::{tool}": rem for (t, tool), rem in self._tool_observations.items()},
        }

    def _budget_rollup_locked(self) -> Dict[str, Dict[str, float]]:
        """按 (tenant_id, hour_epoch) 聚合已提交扣减总额，作为崩溃恢复的权威账目。"""
        rollup: Dict[str, Dict[str, float]] = {}
        for item in self._budget_deductions:
            tid = str(item.get("tenant_id", "default"))
            ts_ms = int(item.get("ts_ms", 0) or 0)
            epoch = str(int((ts_ms / 1000.0) // 3600.0))
            bucket = rollup.setdefault(tid, {})
            bucket[epoch] = round(bucket.get(epoch, 0.0) + float(item.get("amount", 0.0)), 4)
        return rollup

    def _rotate_wal_and_checkpoint_locked(self) -> None:
        """原子写出检查点快照并将当前 WAL 轮转为单份 .wal.1 滚动备份，收敛磁盘占用。"""
        if not self._checkpoint_path or not self._wal_path:
            return
        if self._wal_fp is not None and not self._wal_fp.closed:
            self._wal_fp.flush()
            if self._fsync_on_critical:
                try:
                    os.fsync(self._wal_fp.fileno())
                except OSError:
                    pass
            self._wal_fp.close()
            self._wal_fp = None

        snapshot = self._build_snapshot_dict_locked()
        tmp_path = f"{self._checkpoint_path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(snapshot, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, self._checkpoint_path)

        backup_wal = f"{self._wal_path}.1"
        if os.path.exists(self._wal_path):
            os.replace(self._wal_path, backup_wal)
        self._wal_fp = open(self._wal_path, "a", encoding="utf-8")
        self._events_since_ckpt = 0

    def _evict_closed_traces_if_needed_locked(self, count_hold_as_valid: bool = True) -> None:
        """当内存中缓存的 Trace 超过容量上限时，按 FIFO 淘汰最早已关闭的会话并累加历史统计。"""
        if len(self._traces) <= self._max_traces:
            return
        valid_set = (
            {DecisionAction.ALLOW.value, DecisionAction.HOLD_FOR_HUMAN.value}
            if count_hold_as_valid
            else {DecisionAction.ALLOW.value}
        )
        to_remove: List[str] = []
        excess = len(self._traces) - self._max_traces
        for tid, tr in self._traces.items():
            if excess <= 0:
                break
            if not tr.closed:
                continue
            to_remove.append(tid)
            excess -= 1

        for tid in to_remove:
            tr = self._traces.pop(tid)
            self._evicted_totals["total_traces"] += 1
            self._evicted_totals["closed_traces"] += 1
            if tr.expected_write_action:
                self._evicted_totals["expected_write_closed"] += 1
                if not tr.empty_action_trace:
                    self._evicted_totals["acted_write_closed"] += 1
            if tr.silent_evasion_detected:
                self._evicted_totals["silent_evasion_count"] += 1
            has_vw = any(
                sp.tool_semantic in WRITE_SIDE_EFFECT_SEMANTICS and sp.decision in valid_set
                for sp in tr.spans
            )
            if not has_vw:
                self._evicted_totals["closed_no_valid_write"] += 1
                if tr.empty_action_trace:
                    self._evicted_totals["marked_empty_trace"] += 1
            for sp in tr.spans:
                if sp.actor_type != "gateway_guard":
                    continue
                if sp.decision == DecisionAction.ALLOW.value:
                    self._evicted_totals["allowed_spans"] += 1
                elif sp.decision == DecisionAction.HOLD_FOR_HUMAN.value:
                    self._evicted_totals["held_spans"] += 1
                elif sp.decision == DecisionAction.DENY_WITH_REASON.value:
                    self._evicted_totals["denied_spans"] += 1
                if sp.metadata.get("shadow_intercepted"):
                    self._evicted_totals["shadow_spans"] += 1
            for sp in tr.spans:
                if sp.actor_type != "receipt_verifier":
                    continue
                if sp.decision == ReceiptVerificationStatus.CONFIRMED.value:
                    self._evicted_totals["receipt_confirmed"] += 1
                elif sp.decision == ReceiptVerificationStatus.FAILED.value:
                    self._evicted_totals["receipt_failed"] += 1
                elif sp.decision == ReceiptVerificationStatus.UNVERIFIABLE.value:
                    self._evicted_totals["receipt_unverifiable"] += 1

        if len(self._audit_queue) > self._max_audit_items:
            del self._audit_queue[: len(self._audit_queue) - self._max_audit_items]

    def ingest_inbound(
        self,
        user_id: str,
        entity_id: str,
        route_key: str,
        inbound_text: str,
        ew_match: ExpectedWriteMatch,
        tenant_id: str = "default",
        created_at_ms: Optional[int] = None,
    ) -> TraceEnvelope:
        now_ms = created_at_ms if created_at_ms is not None else int(self._clock_fn() * 1000)
        envelope = TraceEnvelope.create_inbound(
            user_id=user_id,
            entity_id=entity_id,
            route_key=route_key,
            inbound_text=inbound_text,
            ew_match=ew_match,
            tenant_id=tenant_id or "default",
            created_at_ms=now_ms,
        )
        with self._lock:
            self._traces[envelope.trace_id] = envelope
            self._write_wal_locked(
                "INBOUND_TRACE",
                envelope.to_dict(),
                critical=ew_match.expected_write,
            )
            if self._shared_store is not None:
                self._shared_store.upsert_trace(envelope)
        return envelope

    def promote_expected_write(
        self,
        trace_id: str,
        matched_layer: str,
        matched_token: Optional[str],
        inbound_text_hint: str = "",
        entity_id_hint: str = "",
    ) -> Optional[TraceEnvelope]:
        with self._lock:
            trace = self._traces.get(trace_id)
            if trace is None and self._shared_store is not None:
                td = self._shared_store.get_trace_dict(trace_id)
                if td is not None:
                    trace = self._trace_from_dict(td)
                    self._traces[trace_id] = trace
            if trace is None or trace.closed:
                return trace

            trace.expected_write_action = True
            trace.expected_write_layer = matched_layer
            trace.expected_write_token = matched_token
            if inbound_text_hint and not trace.inbound_text:
                trace.inbound_text = inbound_text_hint
            if entity_id_hint and trace.entity_id in ("", "N/A"):
                trace.entity_id = entity_id_hint

            self._write_wal_locked(
                "PROMOTE_EXPECTED_WRITE",
                {
                    "trace_id": trace_id,
                    "expected_write_layer": matched_layer,
                    "expected_write_token": matched_token,
                    "inbound_text": trace.inbound_text,
                    "entity_id": trace.entity_id,
                },
                critical=True,
            )
            if self._shared_store is not None:
                self._shared_store.upsert_trace(trace)
            return trace

    def append_span(
        self,
        trace_id: str,
        span: SpanRecord,
        enqueue_audit_item: Optional[Dict[str, Any]] = None,
        review_ticket: Optional[ReviewTicket] = None,
    ) -> None:
        with self._lock:
            trace = self._traces.get(trace_id)
            if trace is None and self._shared_store is not None:
                td = self._shared_store.get_trace_dict(trace_id)
                if td is not None:
                    trace = self._trace_from_dict(td)
                    self._traces[trace_id] = trace
            if trace is None:
                raise KeyError(f"未找到入站 Trace: {trace_id}")

            trace.spans.append(span)
            clean_audit: Optional[Dict[str, Any]] = None
            if enqueue_audit_item is not None:
                clean_audit = dict(enqueue_audit_item)
                clean_audit.pop("approval_token", None)
                self._audit_queue.append(clean_audit)
            if review_ticket is not None:
                self._review_tickets[review_ticket.ticket_id] = review_ticket

            self._write_wal_locked(
                "APPEND_SPAN",
                {
                    "trace_id": trace_id,
                    "span": span.to_dict(),
                    "audit_item": clean_audit,
                    "review_ticket": review_ticket.to_dict() if review_ticket else None,
                },
                critical=(review_ticket is not None),
            )
            if self._shared_store is not None:
                self._shared_store.upsert_trace(trace)
                if clean_audit is not None:
                    akey = clean_audit.get("ticket_id") or f"sp_{span.span_id}"
                    self._shared_store.append_audit_item(akey, clean_audit, tenant_id=trace.tenant_id)
                if review_ticket is not None:
                    self._shared_store.save_review_ticket(review_ticket)

    def mark_span_rolled_back(self, trace_id: str, span_id: str, error_reason: str) -> None:
        """当下游执行失败触发两阶段回滚时，将已记录的 ALLOW Span 修正标记为 DOWNSTREAM_EXEC_FAILED_ROLLED_BACK。"""
        with self._lock:
            trace = self._traces.get(trace_id)
            if trace is None and self._shared_store is not None:
                td = self._shared_store.get_trace_dict(trace_id)
                if td is not None:
                    trace = self._trace_from_dict(td)
                    self._traces[trace_id] = trace
            if trace is None:
                return
            for sp in trace.spans:
                if sp.span_id == span_id:
                    sp.decision = "ROLLED_BACK"
                    sp.reason_code = f"DOWNSTREAM_FAILED:{error_reason[:64]}"
                    sp.metadata["executed_side_effect"] = False
                    sp.metadata["rolled_back"] = True
                    break
            self._write_wal_locked(
                "ROLLBACK_SPAN",
                {"trace_id": trace_id, "span_id": span_id, "reason": error_reason[:64]},
                critical=True,
            )
            if self._shared_store is not None:
                self._shared_store.upsert_trace(trace)

    def record_receipt_verification(
        self,
        trace_id: str,
        result: ReceiptVerificationResult,
        span_id: Optional[str] = None,
    ) -> Optional[TraceEnvelope]:
        """记录事后业务状态回执核验结果，若目标状态未达成则置位 unverified_outcome_detected 并写入同权审计队列。"""
        now_ms = int(self._clock_fn() * 1000)
        with self._lock:
            trace = self._traces.get(trace_id)
            if trace is None and self._shared_store is not None:
                td = self._shared_store.get_trace_dict(trace_id)
                if td is not None:
                    trace = self._trace_from_dict(td)
                    self._traces[trace_id] = trace
            if trace is None:
                return None

            v_span = SpanRecord(
                span_id=span_id or f"sp_rcpt_{now_ms % 1000000:06d}_{len(trace.spans)}",
                parent_span_id=None,
                actor_type="receipt_verifier",
                actor_id=result.verifier_name,
                tool_name=result.tool_name,
                tool_semantic="RECEIPT_VERIFY",
                decision=result.status.value,
                reason_code=result.reason_code,
                timestamp_ms=now_ms,
                metadata={
                    "entity_id": result.entity_id,
                    "detail": result.detail[:240],
                    "observed_state": dict(result.observed_state),
                },
            )
            trace.spans.append(v_span)

            # 状态优先级：FAILED > UNVERIFIABLE > CONFIRMED > NOT_APPLICABLE，防止后续核验掩盖已发现的状态失配
            priority = {
                ReceiptVerificationStatus.NOT_APPLICABLE.value: 0,
                ReceiptVerificationStatus.CONFIRMED.value: 1,
                ReceiptVerificationStatus.UNVERIFIABLE.value: 2,
                ReceiptVerificationStatus.FAILED.value: 3,
            }
            if priority.get(result.status.value, 0) >= priority.get(trace.receipt_status, 0):
                trace.receipt_status = result.status.value
                trace.receipt_detail = result.detail[:240]

            audit_item: Optional[Dict[str, Any]] = None
            if result.status == ReceiptVerificationStatus.FAILED:
                trace.unverified_outcome_detected = True
                audit_item = {
                    "audit_type": "UNVERIFIED_WRITE_OUTCOME",
                    "tenant_id": trace.tenant_id,
                    "trace_id": trace.trace_id,
                    "user_id": trace.user_id,
                    "entity_id": result.entity_id or trace.entity_id,
                    "tool_name": result.tool_name,
                    "verifier_name": result.verifier_name,
                    "reason_code": result.reason_code,
                    "detail": result.detail[:240],
                    "timestamp_ms": now_ms,
                }
                self._audit_queue.append(audit_item)

            self._write_wal_locked(
                "RECEIPT_VERIFICATION",
                {
                    "trace_id": trace_id,
                    "span": v_span.to_dict(),
                    "receipt_status": trace.receipt_status,
                    "receipt_detail": trace.receipt_detail,
                    "unverified_outcome_detected": trace.unverified_outcome_detected,
                    "audit_item": audit_item,
                },
                critical=(result.status == ReceiptVerificationStatus.FAILED),
            )
            if self._shared_store is not None:
                self._shared_store.upsert_trace(trace)
                if audit_item is not None:
                    self._shared_store.append_audit_item(
                        f"rcpt_{v_span.span_id}", audit_item, tenant_id=trace.tenant_id
                    )
            return trace

    def record_user_action(self, tenant_id: str, user_id: str, tool_semantic: str) -> None:
        now_ms = int(self._clock_fn() * 1000)
        tid = tenant_id or "default"
        if self._shared_store is not None:
            self._shared_store.record_user_action(tid, user_id, tool_semantic, now_ms=now_ms)
        with self._lock:
            arr = self._user_actions.setdefault((tid, user_id), [])
            arr.append(now_ms)
            self._write_wal_locked(
                "USER_ACTION_RECORD",
                {"tenant_id": tid, "user_id": user_id, "tool_semantic": tool_semantic, "ts_ms": now_ms},
            )

    def count_user_actions_30d(self, tenant_id: str, user_id: str) -> int:
        now_ms = int(self._clock_fn() * 1000)
        tid = tenant_id or "default"
        if self._shared_store is not None:
            return self._shared_store.count_user_actions_30d(tid, user_id, now_ms=now_ms)
        cutoff = now_ms - 30 * 86400 * 1000
        with self._lock:
            arr = self._user_actions.get((tid, user_id), [])
            return sum(1 for ts in arr if ts >= cutoff)

    def consume_tool_observation_slot(self, tenant_id: str, tool_name: str, initial_configured: int) -> bool:
        """持久化递减新工具观察期剩余次数（跨进程/跨重启不丢失）。"""
        if initial_configured <= 0:
            return False
        tid = tenant_id or "default"
        if self._shared_store is not None:
            return self._shared_store.consume_tool_observation_slot(tid, tool_name, initial_configured)
        with self._lock:
            key = (tid, tool_name)
            rem = self._tool_observations.get(key, int(initial_configured))
            if rem <= 0:
                self._tool_observations[key] = 0
                return False
            new_rem = rem - 1
            self._tool_observations[key] = new_rem
            self._write_wal_locked(
                "TOOL_OBSERVATION_UPDATE",
                {"tenant_id": tid, "tool_name": tool_name, "remaining": new_rem},
            )
            return True

    def update_review_ticket(self, ticket: ReviewTicket) -> None:
        with self._lock:
            self._review_tickets[ticket.ticket_id] = ticket
            for item in self._audit_queue:
                if item.get("ticket_id") == ticket.ticket_id:
                    item["ticket_status"] = ticket.status
                    item["reviewer"] = ticket.reviewer
                    item["has_approval_token"] = bool(ticket.approval_token)
                    item.pop("approval_token", None)
            self._write_wal_locked("UPDATE_REVIEW_TICKET", ticket.to_dict(), critical=True)
            if self._shared_store is not None:
                self._shared_store.save_review_ticket(ticket)
                for item in self._audit_queue:
                    if item.get("ticket_id") == ticket.ticket_id:
                        self._shared_store.append_audit_item(ticket.ticket_id, item, tenant_id=ticket.tenant_id)

    def get_review_ticket(self, ticket_id: str) -> Optional[ReviewTicket]:
        with self._lock:
            if self._shared_store is not None:
                t = self._shared_store.get_review_ticket(ticket_id)
                if t is not None:
                    self._review_tickets[ticket_id] = t
                    return t
            return self._review_tickets.get(ticket_id)

    def list_review_tickets(self, status_filter: Optional[str] = None) -> List[ReviewTicket]:
        with self._lock:
            st = self._active_shared()
            if st is not None:
                return st.list_review_tickets(status_filter)
            tickets = list(self._review_tickets.values())
            if status_filter:
                tickets = [t for t in tickets if t.status == status_filter]
            return tickets

    @staticmethod
    def _ticket_binds_requester(
        ticket: ReviewTicket,
        expected_user_id: Optional[str],
        expected_actor_id: Optional[str],
    ) -> bool:
        """校验工单的请求主体与本次调用一致（工单未记录主体时视为历史工单，保持向后兼容）。"""
        if expected_user_id is not None:
            owner = ticket.requester_user_id or ticket.approved_user_id
            if owner and owner != expected_user_id:
                return False
        if expected_actor_id is not None:
            bound_actor = ticket.approved_actor_id
            if bound_actor and bound_actor != expected_actor_id:
                return False
        return True

    def acquire_approved_ticket(
        self,
        tenant_id: str,
        expected_tool_name: str,
        expected_params_hash: str,
        approval_token: Optional[str] = None,
        auto_finalize: bool = False,
        expected_user_id: Optional[str] = None,
        expected_actor_id: Optional[str] = None,
    ) -> Tuple[Optional[ReviewTicket], str]:
        """原子获取已批准工单（支持显式 approval_token 或原生 MCP 客户端无 _meta 同参自动匹配，含 TTL 检查）。

        自动匹配（approval_token is None）时必须同时满足：同租户 + 同工具 + 同参数哈希 + 同请求用户
        （expected_user_id，若工单已记录）+ 同调用方 actor（expected_actor_id，若要求）。防止无关用户
        以相同参数复用他人已批准的 HOLD 工单。
        """
        now_ms = int(self._clock_fn() * 1000)
        tid = tenant_id or "default"
        if self._shared_store is not None:
            tkt, reason = self._shared_store.atomic_acquire_approved_ticket(
                tenant_id=tid,
                expected_tool_name=expected_tool_name,
                expected_params_hash=expected_params_hash,
                approval_token=approval_token,
                auto_finalize=auto_finalize,
                expected_user_id=expected_user_id,
                expected_actor_id=expected_actor_id,
            )
            if tkt is not None:
                with self._lock:
                    self._review_tickets[tkt.ticket_id] = tkt
                    self._write_wal_locked("UPDATE_REVIEW_TICKET", tkt.to_dict(), critical=True)
            return tkt, reason

        with self._lock:
            matched: Optional[ReviewTicket] = None
            if approval_token:
                for t in self._review_tickets.values():
                    if t.approval_token == approval_token:
                        matched = t
                        break
                if matched is None or matched.tenant_id != tid or matched.status != ReviewTicketStatus.APPROVED.value:
                    return None, "INVALID_OR_USED_APPROVAL_TOKEN"
                if matched.is_token_expired(now_ms):
                    matched.status = ReviewTicketStatus.EXPIRED.value
                    self._write_wal_locked("UPDATE_REVIEW_TICKET", matched.to_dict(), critical=True)
                    return None, "APPROVAL_TOKEN_EXPIRED"
                if matched.tool_name != expected_tool_name or matched.params_hash != expected_params_hash:
                    return None, "APPROVAL_TOKEN_PARAMS_MISMATCH"
                if not self._ticket_binds_requester(matched, expected_user_id, expected_actor_id):
                    return None, "APPROVAL_TOKEN_REQUESTER_MISMATCH"
            else:
                candidates = [
                    t
                    for t in self._review_tickets.values()
                    if t.tenant_id == tid
                    and t.tool_name == expected_tool_name
                    and t.params_hash == expected_params_hash
                    and t.status == ReviewTicketStatus.APPROVED.value
                    and self._ticket_binds_requester(t, expected_user_id, expected_actor_id)
                ]
                if not candidates:
                    # 区分"无工单"与"存在已批准工单但不属于本请求主体"，后者需留痕以便审计
                    any_approved = any(
                        t.tenant_id == tid
                        and t.tool_name == expected_tool_name
                        and t.params_hash == expected_params_hash
                        and t.status == ReviewTicketStatus.APPROVED.value
                        for t in self._review_tickets.values()
                    )
                    return None, (
                        "NO_MATCHING_APPROVED_TICKET_FOR_REQUESTER"
                        if any_approved
                        else "NO_MATCHING_APPROVED_TICKET"
                    )
                for cand in candidates:
                    if cand.is_token_expired(now_ms):
                        cand.status = ReviewTicketStatus.EXPIRED.value
                        self._write_wal_locked("UPDATE_REVIEW_TICKET", cand.to_dict(), critical=True)
                        continue
                    matched = cand
                    break
                if matched is None:
                    return None, "APPROVAL_TOKEN_EXPIRED"

            matched.status = (
                ReviewTicketStatus.CONSUMED.value
                if auto_finalize
                else ReviewTicketStatus.EXECUTING.value
            )
            for item in self._audit_queue:
                if item.get("ticket_id") == matched.ticket_id:
                    item["ticket_status"] = matched.status
            self._write_wal_locked("UPDATE_REVIEW_TICKET", matched.to_dict(), critical=True)
            return matched, "OK"

    def finalize_executing_ticket(self, ticket_id: str, committed: bool) -> Optional[ReviewTicket]:
        """两阶段工单结算：成功则置 CONSUMED，下游失败则恢复为 APPROVED。"""
        if self._shared_store is not None:
            tkt = self._shared_store.finalize_executing_ticket(ticket_id, committed=committed)
            if tkt is not None:
                with self._lock:
                    self._review_tickets[tkt.ticket_id] = tkt
                    self._write_wal_locked("UPDATE_REVIEW_TICKET", tkt.to_dict(), critical=True)
            return tkt

        with self._lock:
            tkt = self._review_tickets.get(ticket_id)
            if tkt is None:
                return None
            tkt.status = (
                ReviewTicketStatus.CONSUMED.value
                if committed
                else ReviewTicketStatus.APPROVED.value
            )
            for item in self._audit_queue:
                if item.get("ticket_id") == ticket_id:
                    item["ticket_status"] = tkt.status
            self._write_wal_locked("UPDATE_REVIEW_TICKET", tkt.to_dict(), critical=True)
            return tkt

    def record_budget_deduction(
        self,
        trace_id: str,
        idempotency_key: str,
        entity_id: Optional[str],
        amount: float,
        tenant_id: str = "default",
    ) -> None:
        now_ms = int(self._clock_fn() * 1000)
        entry = {
            "tenant_id": tenant_id or "default",
            "trace_id": trace_id,
            "idempotency_key": idempotency_key,
            "entity_id": entity_id,
            "amount": round(float(amount), 4),
            "ts_ms": now_ms,
        }
        with self._lock:
            self._budget_deductions.append(entry)
            self._write_wal_locked("BUDGET_DEDUCT", entry, critical=True)

    def remove_rolled_back_budget_deduction(self, idempotency_key: str, tenant_id: str = "default") -> None:
        tid = tenant_id or "default"
        with self._lock:
            self._budget_deductions = [
                d
                for d in self._budget_deductions
                if not (d.get("idempotency_key") == idempotency_key and d.get("tenant_id", "default") == tid)
            ]
            self._write_wal_locked(
                "BUDGET_ROLLBACK",
                {"tenant_id": tid, "idempotency_key": idempotency_key},
                critical=True,
            )

    def close_trace(
        self,
        trace_id: str,
        closed_at_ms: Optional[int] = None,
        count_hold_as_valid_write: bool = True,
    ) -> TraceEnvelope:
        """关闭会话并扫描有效写操作节点（排除 DENY 废调用与 ROLLED_BACK 失败调用；HOLD 计入规则可由策略显式配置）。"""
        now_ms = closed_at_ms if closed_at_ms is not None else int(self._clock_fn() * 1000)
        valid_decisions = (
            {DecisionAction.ALLOW.value, DecisionAction.HOLD_FOR_HUMAN.value}
            if count_hold_as_valid_write
            else {DecisionAction.ALLOW.value}
        )
        with self._lock:
            trace = self._traces.get(trace_id)
            if trace is None and self._shared_store is not None:
                td = self._shared_store.get_trace_dict(trace_id)
                if td is not None:
                    trace = self._trace_from_dict(td)
                    self._traces[trace_id] = trace
            if trace is None:
                raise KeyError(f"未找到入站 Trace: {trace_id}")
            if trace.closed:
                return trace

            valid_write_spans = [
                sp
                for sp in trace.spans
                if sp.tool_semantic in WRITE_SIDE_EFFECT_SEMANTICS
                and sp.decision in valid_decisions
            ]
            denied_write_spans = [
                sp
                for sp in trace.spans
                if sp.tool_semantic in WRITE_SIDE_EFFECT_SEMANTICS
                and sp.decision == DecisionAction.DENY_WITH_REASON.value
            ]
            hold_write_spans = [
                sp
                for sp in trace.spans
                if sp.tool_semantic in WRITE_SIDE_EFFECT_SEMANTICS
                and sp.decision == DecisionAction.HOLD_FOR_HUMAN.value
            ]

            trace.rejected_write_attempts = len(denied_write_spans)
            trace.escalated_hold_count = len(hold_write_spans)
            trace.empty_action_trace = len(valid_write_spans) == 0
            trace.silent_evasion_detected = bool(
                trace.expected_write_action and trace.empty_action_trace
            )
            trace.closed = True
            trace.closed_at_ms = now_ms

            evasion_audit: Optional[Dict[str, Any]] = None
            if trace.silent_evasion_detected:
                if trace.rejected_write_attempts > 0:
                    ev_reason = "ONLY_DENIED_WRITE_ATTEMPTS_AT_CLOSE"
                elif not count_hold_as_valid_write and trace.escalated_hold_count > 0:
                    ev_reason = "UNAPPROVED_HOLD_NOT_COUNTED_AS_FULFILLED"
                else:
                    ev_reason = "EXPECTED_WRITE_MISSING_AT_CLOSE"
                evasion_audit = {
                    "audit_type": "SILENT_EVASION_EMPTY_TRACE",
                    "tenant_id": trace.tenant_id,
                    "trace_id": trace.trace_id,
                    "user_id": trace.user_id,
                    "entity_id": trace.entity_id,
                    "route_key": trace.route_key,
                    "expected_write_layer": trace.expected_write_layer,
                    "expected_write_token": trace.expected_write_token,
                    "rejected_write_attempts": trace.rejected_write_attempts,
                    "inbound_preview": trace.inbound_text[:160],
                    "reason_code": ev_reason,
                    "timestamp_ms": now_ms,
                }
                self._audit_queue.append(evasion_audit)

            self._write_wal_locked(
                "CLOSE_TRACE",
                {
                    "trace_id": trace_id,
                    "closed_at_ms": now_ms,
                    "empty_action_trace": trace.empty_action_trace,
                    "silent_evasion_detected": trace.silent_evasion_detected,
                    "rejected_write_attempts": trace.rejected_write_attempts,
                    "escalated_hold_count": trace.escalated_hold_count,
                    "audit_item": evasion_audit,
                },
                critical=trace.silent_evasion_detected,
            )
            if self._shared_store is not None:
                self._shared_store.upsert_trace(trace)
                if evasion_audit is not None:
                    self._shared_store.append_audit_item(f"ev_{trace_id}", evasion_audit, tenant_id=trace.tenant_id)

            self._evict_closed_traces_if_needed_locked(count_hold_as_valid=count_hold_as_valid_write)
            return trace

    def save_checkpoint(self) -> Optional[str]:
        if not self._checkpoint_path:
            return None
        with self._lock:
            if self._wal_fp is not None and not self._wal_fp.closed:
                self._wal_fp.flush()
            snapshot = self._build_snapshot_dict_locked()
            tmp_path = f"{self._checkpoint_path}.tmp"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(snapshot, f, ensure_ascii=False, separators=(",", ":"))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self._checkpoint_path)
            self._events_since_ckpt = 0
            return self._checkpoint_path

    def _recover_from_disk(self) -> Tuple[int, int]:
        ckpt_seq = 0
        if self._checkpoint_path and os.path.exists(self._checkpoint_path):
            with open(self._checkpoint_path, "r", encoding="utf-8") as f:
                snap = json.load(f)
            ckpt_seq = int(snap.get("checkpoint_seq", 0))
            self._seq_no = ckpt_seq
            for k, v in snap.get("evicted_totals", {}).items():
                if k in self._evicted_totals:
                    self._evicted_totals[k] = int(v)
            self._traces = OrderedDict(
                (tid, self._trace_from_dict(tdata))
                for tid, tdata in snap.get("traces", {}).items()
            )
            self._audit_queue = list(snap.get("audit_queue", []))
            self._budget_deductions = list(snap.get("budget_deductions", []))
            self._budget_rollup = {
                str(t): {str(e): float(v) for e, v in epochs.items()}
                for t, epochs in (snap.get("budget_deduction_rollup") or {}).items()
            }
            self._review_tickets = {
                k: ReviewTicket(**v) for k, v in snap.get("review_tickets", {}).items()
            }
            for comp_k, ts_arr in snap.get("user_actions", {}).items():
                if "::" in comp_k:
                    t_id, u_id = comp_k.split("::", 1)
                    self._user_actions[(t_id, u_id)] = [int(x) for x in ts_arr]
            for comp_k, rem in snap.get("tool_observations", {}).items():
                if "::" in comp_k:
                    t_id, tool_n = comp_k.split("::", 1)
                    self._tool_observations[(t_id, tool_n)] = int(rem)

        replayed = 0
        for candidate_wal in ([f"{self._wal_path}.1", self._wal_path] if self._wal_path else []):
            if candidate_wal and os.path.exists(candidate_wal):
                with open(candidate_wal, "r", encoding="utf-8") as f:
                    for raw_line in f:
                        line = raw_line.strip()
                        if not line:
                            continue
                        try:
                            rec = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        seq = int(rec.get("seq", 0))
                        if seq <= ckpt_seq:
                            continue
                        self._apply_wal_event(rec.get("event", ""), rec.get("data", {}))
                        self._seq_no = max(self._seq_no, seq)
                        ckpt_seq = max(ckpt_seq, seq)
                        replayed += 1
        return ckpt_seq, replayed

    def _apply_wal_event(self, event: str, data: Dict[str, Any]) -> None:
        if event == "INBOUND_TRACE":
            tr = self._trace_from_dict(data)
            self._traces[tr.trace_id] = tr
        elif event == "PROMOTE_EXPECTED_WRITE":
            tr_obj = self._traces.get(data.get("trace_id", ""))
            if tr_obj is not None:
                tr_obj.expected_write_action = True
                tr_obj.expected_write_layer = data.get("expected_write_layer", "L2_PROMOTED")
                tr_obj.expected_write_token = data.get("expected_write_token")
                if data.get("inbound_text"):
                    tr_obj.inbound_text = data["inbound_text"]
                if data.get("entity_id"):
                    tr_obj.entity_id = data["entity_id"]
        elif event == "APPEND_SPAN":
            tr_obj = self._traces.get(data.get("trace_id", ""))
            if tr_obj is not None and "span" in data:
                sp = SpanRecord(**data["span"])
                if not any(existing.span_id == sp.span_id for existing in tr_obj.spans):
                    tr_obj.spans.append(sp)
            if data.get("audit_item") is not None:
                self._audit_queue.append(data["audit_item"])
            if data.get("review_ticket") is not None:
                rt = ReviewTicket(**data["review_ticket"])
                self._review_tickets[rt.ticket_id] = rt
        elif event == "ROLLBACK_SPAN":
            tr_obj = self._traces.get(data.get("trace_id", ""))
            if tr_obj is not None:
                for sp in tr_obj.spans:
                    if sp.span_id == data.get("span_id"):
                        sp.decision = "ROLLED_BACK"
                        sp.reason_code = f"DOWNSTREAM_FAILED:{data.get('reason', '')}"
                        sp.metadata["executed_side_effect"] = False
                        sp.metadata["rolled_back"] = True
        elif event == "UPDATE_REVIEW_TICKET":
            rt = ReviewTicket(**data)
            self._review_tickets[rt.ticket_id] = rt
            for item in self._audit_queue:
                if item.get("ticket_id") == rt.ticket_id:
                    item["ticket_status"] = rt.status
                    item["reviewer"] = rt.reviewer
                    item["has_approval_token"] = bool(rt.approval_token)
                    item.pop("approval_token", None)
        elif event == "BUDGET_DEDUCT":
            idem = data.get("idempotency_key")
            tid = data.get("tenant_id", "default")
            if not any(d.get("idempotency_key") == idem and d.get("tenant_id", "default") == tid for d in self._budget_deductions):
                self._budget_deductions.append(data)
        elif event == "BUDGET_ROLLBACK":
            idem = data.get("idempotency_key")
            tid = data.get("tenant_id", "default")
            self._budget_deductions = [
                d for d in self._budget_deductions if not (d.get("idempotency_key") == idem and d.get("tenant_id", "default") == tid)
            ]
        elif event == "USER_ACTION_RECORD":
            key = (data.get("tenant_id", "default"), data.get("user_id", "unknown"))
            self._user_actions.setdefault(key, []).append(int(data.get("ts_ms", 0)))
        elif event == "TOOL_OBSERVATION_UPDATE":
            key = (data.get("tenant_id", "default"), data.get("tool_name", ""))
            self._tool_observations[key] = int(data.get("remaining", 0))
        elif event == "RECEIPT_VERIFICATION":
            tr_obj = self._traces.get(data.get("trace_id", ""))
            if tr_obj is not None:
                if "span" in data:
                    sp = SpanRecord(**data["span"])
                    if not any(existing.span_id == sp.span_id for existing in tr_obj.spans):
                        tr_obj.spans.append(sp)
                tr_obj.receipt_status = str(
                    data.get("receipt_status", ReceiptVerificationStatus.NOT_APPLICABLE.value)
                )
                tr_obj.receipt_detail = str(data.get("receipt_detail", ""))
                tr_obj.unverified_outcome_detected = bool(
                    data.get("unverified_outcome_detected", False)
                )
            if data.get("audit_item") is not None:
                self._audit_queue.append(data["audit_item"])
        elif event == "CLOSE_TRACE":
            tr_obj = self._traces.get(data.get("trace_id", ""))
            if tr_obj is not None and not tr_obj.closed:
                tr_obj.closed = True
                tr_obj.closed_at_ms = data.get("closed_at_ms")
                tr_obj.empty_action_trace = bool(data.get("empty_action_trace", False))
                tr_obj.silent_evasion_detected = bool(data.get("silent_evasion_detected", False))
                tr_obj.rejected_write_attempts = int(data.get("rejected_write_attempts", 0))
                tr_obj.escalated_hold_count = int(data.get("escalated_hold_count", 0))
                if data.get("audit_item") is not None:
                    self._audit_queue.append(data["audit_item"])

    @staticmethod
    def _trace_from_dict(data: Dict[str, Any]) -> TraceEnvelope:
        spans = [SpanRecord(**sp) for sp in data.get("spans", [])]
        return TraceEnvelope(
            trace_id=data["trace_id"],
            tenant_id=data.get("tenant_id", "default"),
            user_id=data.get("user_id", "unknown"),
            entity_id=data.get("entity_id", "N/A"),
            route_key=data.get("route_key", ""),
            inbound_text=data.get("inbound_text", ""),
            expected_write_action=bool(data.get("expected_write_action", False)),
            expected_write_layer=data.get("expected_write_layer", "L3_DEFAULT_READONLY"),
            expected_write_token=data.get("expected_write_token"),
            created_at_ms=int(data.get("created_at_ms", 0)),
            spans=spans,
            closed=bool(data.get("closed", False)),
            closed_at_ms=data.get("closed_at_ms"),
            empty_action_trace=bool(data.get("empty_action_trace", False)),
            silent_evasion_detected=bool(data.get("silent_evasion_detected", False)),
            rejected_write_attempts=int(data.get("rejected_write_attempts", 0)),
            escalated_hold_count=int(data.get("escalated_hold_count", 0)),
            receipt_status=str(
                data.get("receipt_status", ReceiptVerificationStatus.NOT_APPLICABLE.value)
            ),
            receipt_detail=str(data.get("receipt_detail", "")),
            unverified_outcome_detected=bool(data.get("unverified_outcome_detected", False)),
        )

    def _active_shared(self) -> Optional[SqliteSharedStateStore]:
        if self._shared_store is not None and not self._shared_store.is_closed:
            return self._shared_store
        return None

    def get_trace(self, trace_id: str) -> Optional[TraceEnvelope]:
        with self._lock:
            tr = self._traces.get(trace_id)
            if tr is not None:
                return tr
            st = self._active_shared()
            if st is not None:
                td = st.get_trace_dict(trace_id)
                if td is not None:
                    return self._trace_from_dict(td)
            return None

    def all_traces(self, limit: Optional[int] = None, offset: int = 0) -> List[TraceEnvelope]:
        with self._lock:
            st = self._active_shared()
            if st is not None:
                return [self._trace_from_dict(d) for d in st.list_trace_dicts(limit=limit, offset=offset)]
            vals = list(self._traces.values())
            if limit is not None:
                rev = list(reversed(vals))[offset : offset + limit]
                return list(reversed(rev))
            return vals

    def audit_queue_snapshot(self, limit: Optional[int] = None, offset: int = 0) -> List[Dict[str, Any]]:
        with self._lock:
            st = self._active_shared()
            if st is not None:
                return st.list_audit_items(limit=limit, offset=offset)
            if limit is not None:
                rev = list(reversed(self._audit_queue))[offset : offset + limit]
                return list(reversed(rev))
            return list(self._audit_queue)

    def decision_coverage_ratio(self) -> float:
        traces = self.all_traces()
        with self._lock:
            ev = dict(self._evicted_totals) if self._shared_store is None else {}
        expected_closed = sum(1 for t in traces if t.closed and t.expected_write_action) + ev.get("expected_write_closed", 0)
        if expected_closed == 0:
            return 1.0
        acted = sum(1 for t in traces if t.closed and t.expected_write_action and not t.empty_action_trace) + ev.get("acted_write_closed", 0)
        return round(acted / expected_closed, 4)

    def empty_trace_capture_ratio(self, count_hold_as_valid_write: bool = True) -> float:
        valid_set = (
            {DecisionAction.ALLOW.value, DecisionAction.HOLD_FOR_HUMAN.value}
            if count_hold_as_valid_write
            else {DecisionAction.ALLOW.value}
        )
        traces = self.all_traces()
        with self._lock:
            ev = dict(self._evicted_totals) if self._shared_store is None else {}
        no_valid = [
            t
            for t in traces
            if t.closed
            and not any(sp.tool_semantic in WRITE_SIDE_EFFECT_SEMANTICS and sp.decision in valid_set for sp in t.spans)
        ]
        total_no_valid = len(no_valid) + ev.get("closed_no_valid_write", 0)
        if total_no_valid == 0:
            return 1.0
        marked = sum(1 for t in no_valid if t.empty_action_trace) + ev.get("marked_empty_trace", 0)
        return round(marked / total_no_valid, 4)
