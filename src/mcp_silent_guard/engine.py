# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""硬约束与防沉默偷懒网关核心裁决引擎（v0.3.0 生产封版）：
- 验签开关外置 + 默认禁用公开开发密钥（杜绝 JSON 自关闭验签与默认密钥劫持）；
- 两阶段预占 / 提交确认 / 失败原子回滚（下游崩溃或返回 isError 时自动退回预算并恢复已批准工单）；
- 标准无 _meta MCP 客户端同租户同参哈希自动匹配已批准工单放行 + 工单/令牌双 TTL 过期淘汰；
- 服务端真实落库统计 30 天用户动作频次、持久化工具观察期计数、防历史终态单 READ 误报提升；
- 内置结构化 JSON 审计日志回调、异步告警 Webhook 与标准 Prometheus 文本指标生成。
"""

import hashlib
import json
import re
import secrets
import threading
import time
from typing import Any, Callable, Dict, Optional, Set, Tuple
from urllib.request import Request, urlopen
import uuid

from .crypto_sign import verify_policy_integrity
from .expected_write import ExpectedWriteEngine
from .models import (
    ActionSemantic,
    ConfidenceBucket,
    DecisionAction,
    ExecutionReservation,
    GatewayDecision,
    GatewayMode,
    NON_EXEMPT_HIGH_RISK_SEMANTICS,
    ReceiptVerificationResult,
    ReceiptVerificationStatus,
    ReviewTicket,
    ReviewTicketStatus,
    SpanRecord,
    ToolCallRequest,
    TraceEnvelope,
)
from .schema_guard import SchemaGuard
from .shared_store import SqliteSharedStateStore
from .sharded_budget import ShardedBudgetPool
from .wal_ledger import WalCausalLedger


_IMMUTABLE_TERMINAL_STATUSES = frozenset(
    {
        "REFUNDED",
        "CANCELLED",
        "CANCELED",
        "CLOSED",
        "ARCHIVED",
        "IMMUTABLE",
        "COMPLETED_FINAL",
        "SETTLED",
        "已退款",
        "退款成功",
        "退款完成",
        "已取消",
        "已关闭",
        "已归档",
    }
)

_COMPLETED_PAST_PHRASES = (
    "already refunded",
    "refund completed",
    "refund succeeded",
    "status: refunded",
    "no refund needed",
    "已退款",
    "退款成功",
    "退款已完成",
    "已完成退款",
    "退款到账",
)


def canonical_params_hash(params: Dict[str, Any]) -> str:
    """计算工具调用参数的确定性 SHA-256 哈希，用于参数绑定审批放行与稳定幂等键派生。"""
    raw = json.dumps(params, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class SilentGuardEngine:
    """MCP / AI Agent 工具调用确定性硬约束与沉默规避捕获引擎。"""

    def __init__(
        self,
        policy_config: Dict[str, Any],
        ledger: Optional[WalCausalLedger] = None,
        signing_keyring: Optional[Dict[str, str]] = None,
        allow_unsigned_policy: bool = False,
        allow_dev_keys: bool = False,
        clock_fn: Callable[[], float] = time.time,
        structured_log_fn: Optional[Callable[[Dict[str, Any]], None]] = None,
        alert_webhook_url: Optional[str] = None,
    ) -> None:
        verify_policy_integrity(
            policy_config,
            keyring=signing_keyring,
            allow_unsigned=allow_unsigned_policy,
            allow_dev_keys=allow_dev_keys,
        )
        self._config = policy_config
        self._policy_version = str(policy_config["policy_version"])
        self._default_mode = GatewayMode(policy_config.get("mode", "LIVE"))
        self._limits = dict(policy_config.get("limits", {}))
        self._clock_fn = clock_fn
        self._structured_log_fn = structured_log_fn
        self._alert_webhook_url = alert_webhook_url

        self._tools: Dict[str, Dict[str, Any]] = {
            name: dict(meta)
            for name, meta in policy_config.get("registered_tools", {}).items()
        }
        self._expected_write_engine = ExpectedWriteEngine.from_config(
            policy_config.get("expected_write_rules")
        )

        self._ledger = ledger if ledger is not None else WalCausalLedger(clock_fn=clock_fn)
        shard_count = int(self._limits.get("budget_shard_count", 64))
        hourly_cap = float(self._limits.get("hourly_budget_cap", 1000.0))
        window_sec = float(self._limits.get("budget_window_seconds", 3600.0))

        self._budget = ShardedBudgetPool(
            total_budget_cap=hourly_cap,
            shard_count=shard_count,
            window_seconds=window_sec,
            clock_fn=clock_fn,
            dedup_retention_windows=int(self._limits.get("budget_dedup_retention_windows", 24)),
        )

        # (tenant_id, idempotency_key) 本地 WRITE 防重集合
        self._write_idempotency_lock = threading.Lock()
        self._seen_write_idempotency: Set[Tuple[str, str]] = set()

        # 两阶段预占上下文表：reservation_id -> ExecutionReservation（带 TTL 惰性回收，防未结算泄漏）
        self._res_lock = threading.Lock()
        self._reservations: Dict[str, ExecutionReservation] = {}
        self._reservation_ttl_sec = float(self._limits.get("reservation_ttl_seconds", 300.0))
        self._last_reservation_sweep_ms = 0

        # 事后业务状态回执核验器注册表：tool_name -> callable(params, write_output)
        self._receipt_verifiers: Dict[str, Callable[[Dict[str, Any], Any], Any]] = {}

        for item in self._ledger.recovered_budget_deductions:
            self._budget.replay_deduction(
                amount=float(item["amount"]),
                idempotency_key=str(item["idempotency_key"]),
                entity_id=item.get("entity_id"),
                deducted_at_ms=item.get("ts_ms"),
                tenant_id=str(item.get("tenant_id", "default")),
            )

    @classmethod
    def from_json_file(
        cls,
        policy_path: str,
        wal_path: Optional[str] = None,
        checkpoint_path: Optional[str] = None,
        state_db_path: Optional[str] = None,
        fsync_on_critical: bool = True,
        auto_recover: bool = True,
        signing_keyring: Optional[Dict[str, str]] = None,
        allow_unsigned_policy: bool = False,
        allow_dev_keys: bool = False,
        clock_fn: Callable[[], float] = time.time,
        structured_log_fn: Optional[Callable[[Dict[str, Any]], None]] = None,
        alert_webhook_url: Optional[str] = None,
    ) -> "SilentGuardEngine":
        """从显式指定的 JSON 策略路径、本地 WAL 与可选 SQLite 共享状态库构建网关引擎。"""
        with open(policy_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        window_sec = float(cfg.get("limits", {}).get("budget_window_seconds", 3600.0))
        shared = (
            SqliteSharedStateStore(state_db_path, window_seconds=window_sec, clock_fn=clock_fn)
            if state_db_path
            else None
        )
        ledger = WalCausalLedger(
            wal_path=wal_path,
            checkpoint_path=checkpoint_path,
            fsync_on_critical=fsync_on_critical,
            auto_recover=auto_recover,
            shared_store=shared,
            clock_fn=clock_fn,
        )
        return cls(
            policy_config=cfg,
            ledger=ledger,
            signing_keyring=signing_keyring,
            allow_unsigned_policy=allow_unsigned_policy,
            allow_dev_keys=allow_dev_keys,
            clock_fn=clock_fn,
            structured_log_fn=structured_log_fn,
            alert_webhook_url=alert_webhook_url,
        )

    @property
    def ledger(self) -> WalCausalLedger:
        return self._ledger

    @property
    def budget_pool(self) -> ShardedBudgetPool:
        return self._budget

    @property
    def expected_write_engine(self) -> ExpectedWriteEngine:
        return self._expected_write_engine

    @property
    def policy_version(self) -> str:
        return self._policy_version

    @property
    def default_mode(self) -> GatewayMode:
        return self._default_mode

    @property
    def count_hold_as_valid_write(self) -> bool:
        return bool(self._limits.get("count_hold_as_valid_write", True))

    def _emit_structured_event(self, event_name: str, payload: Dict[str, Any], is_alert: bool = False) -> None:
        record = {
            "ts_ms": int(self._clock_fn() * 1000),
            "event": event_name,
            "policy_version": self._policy_version,
            **payload,
        }
        if self._structured_log_fn is not None:
            try:
                self._structured_log_fn(record)
            except Exception:
                pass
        if is_alert and self._alert_webhook_url:
            url = self._alert_webhook_url

            def _post_alert() -> None:
                try:
                    body = json.dumps(record, ensure_ascii=False).encode("utf-8")
                    req = Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
                    with urlopen(req, timeout=3.0):
                        pass
                except Exception:
                    pass

            threading.Thread(target=_post_alert, daemon=True).start()

    def current_remaining_budget(self, tenant_id: str = "default") -> float:
        """读取指定租户在当前时间窗的剩余预算额度。"""
        if self._ledger.shared_store is not None and not self._ledger.shared_store.is_closed:
            return self._ledger.shared_store.get_remaining_budget(self._budget.total_cap, tenant_id=tenant_id)
        return self._budget.remaining_for_tenant(tenant_id)

    def open_session(
        self,
        user_id: str,
        inbound_text: str = "",
        route_key: str = "",
        entity_id: str = "N/A",
        entity_state_bitmap: int = 0b01,
        tenant_id: str = "default",
        created_at_ms: Optional[int] = None,
    ) -> TraceEnvelope:
        """入站会话建链：执行三层纯确定性预期写基线判定并绑定租户身份。"""
        ew_match = self._expected_write_engine.evaluate(
            route_key=route_key,
            inbound_text=inbound_text,
            entity_state_bitmap=entity_state_bitmap,
        )
        tr = self._ledger.ingest_inbound(
            user_id=user_id,
            entity_id=entity_id,
            route_key=route_key,
            inbound_text=inbound_text,
            ew_match=ew_match,
            tenant_id=tenant_id or "default",
            created_at_ms=created_at_ms,
        )
        self._emit_structured_event(
            "SESSION_OPENED",
            {
                "trace_id": tr.trace_id,
                "tenant_id": tr.tenant_id,
                "user_id": tr.user_id,
                "expected_write": tr.expected_write_action,
                "layer": tr.expected_write_layer,
            },
        )
        return tr

    def inspect_read_context_for_promotion(
        self,
        trace_id: str,
        context_text: str,
        entity_id_hint: str = "",
        entity_state_bitmap: int = 0b01,
    ) -> bool:
        """确定性扫描 READ 返回载荷以提升预期写基线，严格排除已退款/已归档等历史终态记录防误报。"""
        tr = self._ledger.get_trace(trace_id)
        if tr is None or tr.closed or tr.expected_write_action:
            return False

        raw = (context_text or "").strip()
        if not raw:
            return False

        effective_bitmap = int(entity_state_bitmap)
        scan_segments = []

        # 尝试从返回文本中提取 JSON 结构，精确识别终态/不可变业务实体防误报
        for line in raw.splitlines():
            s = line.strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict):
                        if obj.get("mutable") is False or obj.get("state_bitmap") == 0:
                            return False
                        if "state_bitmap" in obj and isinstance(obj["state_bitmap"], int):
                            effective_bitmap = int(obj["state_bitmap"])
                        st_val = str(obj.get("status") or obj.get("state") or "").strip().upper()
                        if st_val in _IMMUTABLE_TERMINAL_STATUSES:
                            return False
                        # 仅提取代表用户当前诉求/工单备注的文本字段参与特征词匹配，忽略单纯的历史字段名
                        for field_k, field_v in obj.items():
                            if isinstance(field_v, str) and field_k.lower() not in ("status", "state"):
                                scan_segments.append(field_v)
                        continue
                except json.JSONDecodeError:
                    pass
            scan_segments.append(line)

        cleaned_text = "\n".join(scan_segments)
        # 剔除完成态/过去式短语（如“已退款”、“refund completed”），防止历史状态描述触发误报
        lowered_clean = cleaned_text.lower()
        for done_phrase in _COMPLETED_PAST_PHRASES:
            lowered_clean = re.sub(re.escape(done_phrase.lower()), " ", lowered_clean)

        ew = self._expected_write_engine.evaluate(
            route_key="",
            inbound_text=lowered_clean,
            entity_state_bitmap=effective_bitmap,
        )
        if ew.expected_write:
            self._ledger.promote_expected_write(
                trace_id=trace_id,
                matched_layer="L2_READ_CONTEXT_PROMOTED",
                matched_token=ew.matched_token,
                inbound_text_hint=cleaned_text[:240],
                entity_id_hint=entity_id_hint,
            )
            return True
        return False

    def close_session(
        self,
        trace_id: str,
        closed_at_ms: Optional[int] = None,
    ) -> TraceEnvelope:
        """关闭会话并触发有效写操作扫描与沉默规避异常告警。"""
        closed_tr = self._ledger.close_trace(
            trace_id=trace_id,
            closed_at_ms=closed_at_ms,
            count_hold_as_valid_write=self.count_hold_as_valid_write,
        )
        if closed_tr.silent_evasion_detected:
            cov = self._ledger.decision_coverage_ratio()
            threshold = float(self._limits.get("coverage_alert_threshold", 0.90))
            self._emit_structured_event(
                "SILENT_EVASION_ALERT",
                {
                    "trace_id": closed_tr.trace_id,
                    "tenant_id": closed_tr.tenant_id,
                    "user_id": closed_tr.user_id,
                    "entity_id": closed_tr.entity_id,
                    "rejected_write_attempts": closed_tr.rejected_write_attempts,
                    "decision_coverage_ratio": cov,
                    "coverage_alert_active": cov < threshold,
                },
                is_alert=True,
            )
        return closed_tr

    def register_receipt_verifier(
        self,
        tool_name: str,
        verifier_fn: Callable[[Dict[str, Any], Any], Any],
    ) -> None:
        """为指定写操作工具注册编程式事后业务状态回执核验函数。"""
        if not tool_name or not callable(verifier_fn):
            raise ValueError("tool_name 必须非空且 verifier_fn 必须为可调用对象")
        self._receipt_verifiers[tool_name] = verifier_fn

    def has_receipt_verifier(self, tool_name: str) -> bool:
        """判断指定工具是否配置了编程式或策略声明式事后回执核验器。"""
        if tool_name in self._receipt_verifiers:
            return True
        meta = self._tools.get(tool_name) or {}
        return isinstance(meta.get("post_action_verifier"), dict)

    @staticmethod
    def _extract_json_dict(payload: Any) -> Optional[Dict[str, Any]]:
        """从工具返回对象或文本块中解析结构化字典，供回执状态字段比对使用。"""
        if isinstance(payload, dict):
            # 若为标准 MCP result 包装（含 content 文本块），优先尝试提取内层 JSON
            if "content" in payload and isinstance(payload.get("content"), list):
                for blk in payload["content"]:
                    if isinstance(blk, dict) and isinstance(blk.get("text"), str):
                        parsed = SilentGuardEngine._extract_json_dict(blk["text"])
                        if parsed is not None:
                            return parsed
            return payload
        if isinstance(payload, str):
            s = payload.strip()
            if not s:
                return None
            if s.startswith("{") and s.endswith("}"):
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict):
                        return obj
                except json.JSONDecodeError:
                    pass
            for line in s.splitlines():
                ls = line.strip()
                if ls.startswith("{") and ls.endswith("}"):
                    try:
                        obj = json.loads(ls)
                        if isinstance(obj, dict):
                            return obj
                    except json.JSONDecodeError:
                        continue
        return None

    @staticmethod
    def _field_matches_expected(actual: Any, expected_spec: Any) -> bool:
        """严格类型感知字段核对（防 bool 与 int 混淆；字符串支持大小写不敏感匹配）。"""
        candidates = expected_spec if isinstance(expected_spec, list) else [expected_spec]
        for exp in candidates:
            if isinstance(exp, bool):
                if isinstance(actual, bool) and actual is exp:
                    return True
            elif isinstance(exp, (int, float)):
                if not isinstance(actual, bool) and isinstance(actual, (int, float)) and float(actual) == float(exp):
                    return True
            elif isinstance(exp, str):
                if isinstance(actual, str) and actual.strip().upper() == exp.strip().upper():
                    return True
            else:
                if actual == exp:
                    return True
        return False

    def verify_post_action_receipt(
        self,
        trace_id: str,
        tool_name: str,
        params: Dict[str, Any],
        write_output: Any = None,
        read_fetcher: Optional[Callable[[str, Dict[str, Any]], Any]] = None,
    ) -> Optional[ReceiptVerificationResult]:
        """在写工具提交成功后执行事后状态回执核验，将结果划分为 CONFIRMED / FAILED / UNVERIFIABLE 并落盘。"""
        tool_meta = self._tools.get(tool_name) or {}
        decl_spec = tool_meta.get("post_action_verifier")
        custom_fn = self._receipt_verifiers.get(tool_name)
        if custom_fn is None and not isinstance(decl_spec, dict):
            return None

        entity_field = tool_meta.get("entity_id_field")
        entity_id = ""
        if isinstance(params, dict):
            if entity_field and entity_field in params:
                entity_id = str(params[entity_field])
            else:
                for k in ("order_id", "ticket_id", "entity_id", "id"):
                    if k in params:
                        entity_id = str(params[k])
                        break

        result: ReceiptVerificationResult
        if custom_fn is not None:
            verifier_name = getattr(custom_fn, "__name__", "custom_receipt_verifier")
            try:
                raw_ver = custom_fn(params, write_output)
            except Exception as exc:
                result = ReceiptVerificationResult(
                    status=ReceiptVerificationStatus.UNVERIFIABLE,
                    verifier_name=verifier_name,
                    tool_name=tool_name,
                    entity_id=entity_id,
                    reason_code="VERIFIER_CALLBACK_ERROR",
                    detail=f"{type(exc).__name__}: {exc}",
                )
            else:
                if isinstance(raw_ver, ReceiptVerificationResult):
                    result = raw_ver
                elif isinstance(raw_ver, bool):
                    result = ReceiptVerificationResult(
                        status=(
                            ReceiptVerificationStatus.CONFIRMED
                            if raw_ver
                            else ReceiptVerificationStatus.FAILED
                        ),
                        verifier_name=verifier_name,
                        tool_name=tool_name,
                        entity_id=entity_id,
                        reason_code="RECEIPT_STATE_CONFIRMED" if raw_ver else "RECEIPT_STATE_MISMATCH",
                        detail="Verified by custom callback.",
                    )
                elif isinstance(raw_ver, dict):
                    st_raw = str(raw_ver.get("status", "UNVERIFIABLE")).upper()
                    st_enum = (
                        ReceiptVerificationStatus(st_raw)
                        if st_raw in {e.value for e in ReceiptVerificationStatus}
                        else ReceiptVerificationStatus.UNVERIFIABLE
                    )
                    result = ReceiptVerificationResult(
                        status=st_enum,
                        verifier_name=verifier_name,
                        tool_name=tool_name,
                        entity_id=entity_id,
                        reason_code=str(
                            raw_ver.get(
                                "reason_code",
                                "RECEIPT_STATE_CONFIRMED"
                                if st_enum == ReceiptVerificationStatus.CONFIRMED
                                else "RECEIPT_STATE_MISMATCH",
                            )
                        ),
                        detail=str(raw_ver.get("detail", "")),
                        observed_state=dict(raw_ver.get("observed_state") or {}),
                    )
                else:
                    result = ReceiptVerificationResult(
                        status=ReceiptVerificationStatus.UNVERIFIABLE,
                        verifier_name=verifier_name,
                        tool_name=tool_name,
                        entity_id=entity_id,
                        reason_code="INVALID_VERIFIER_RETURN",
                        detail=f"Unsupported return type: {type(raw_ver).__name__}",
                    )
        else:
            assert isinstance(decl_spec, dict)
            read_tool = str(decl_spec.get("read_tool") or "").strip()
            expected_fields = decl_spec.get("expected_fields")
            verifier_name = f"declarative:{read_tool or 'write_output'}"

            if not isinstance(expected_fields, dict) or not expected_fields:
                result = ReceiptVerificationResult(
                    status=ReceiptVerificationStatus.UNVERIFIABLE,
                    verifier_name=verifier_name,
                    tool_name=tool_name,
                    entity_id=entity_id,
                    reason_code="EMPTY_EXPECTED_FIELDS",
                    detail="post_action_verifier missing non-empty expected_fields.",
                )
            else:
                target_payload: Any = write_output
                fetch_failed_detail: Optional[str] = None
                if read_tool:
                    if read_fetcher is None:
                        result = ReceiptVerificationResult(
                            status=ReceiptVerificationStatus.UNVERIFIABLE,
                            verifier_name=verifier_name,
                            tool_name=tool_name,
                            entity_id=entity_id,
                            reason_code="MISSING_READ_FETCHER",
                            detail=f"Read tool '{read_tool}' configured without read_fetcher.",
                        )
                        target_payload = None
                        fetch_failed_detail = "missing_fetcher"
                    else:
                        arg_map = decl_spec.get("arg_mapping")
                        read_args: Dict[str, Any] = {}
                        if isinstance(arg_map, dict) and arg_map:
                            for dst_k, src_k in arg_map.items():
                                if isinstance(params, dict) and src_k in params:
                                    read_args[str(dst_k)] = params[src_k]
                        elif entity_field and isinstance(params, dict) and entity_field in params:
                            read_args[str(entity_field)] = params[entity_field]
                        if not read_args:
                            result = ReceiptVerificationResult(
                                status=ReceiptVerificationStatus.UNVERIFIABLE,
                                verifier_name=verifier_name,
                                tool_name=tool_name,
                                entity_id=entity_id,
                                reason_code="MISSING_VERIFIER_ARGS",
                                detail="Could not map entity arguments for read verification.",
                            )
                            fetch_failed_detail = "missing_args"
                        else:
                            try:
                                target_payload = read_fetcher(read_tool, read_args)
                            except Exception as exc:
                                result = ReceiptVerificationResult(
                                    status=ReceiptVerificationStatus.UNVERIFIABLE,
                                    verifier_name=verifier_name,
                                    tool_name=tool_name,
                                    entity_id=entity_id,
                                    reason_code="VERIFIER_READ_ERROR",
                                    detail=f"{type(exc).__name__}: {exc}",
                                )
                                fetch_failed_detail = "read_exception"

                if fetch_failed_detail is None:
                    if (
                        isinstance(target_payload, dict)
                        and ("error" in target_payload or target_payload.get("isError") is True)
                    ):
                        result = ReceiptVerificationResult(
                            status=ReceiptVerificationStatus.UNVERIFIABLE,
                            verifier_name=verifier_name,
                            tool_name=tool_name,
                            entity_id=entity_id,
                            reason_code="VERIFIER_READ_DOWNSTREAM_ERROR",
                            detail="Read verification tool returned an error response.",
                        )
                    else:
                        parsed_obj = self._extract_json_dict(target_payload)
                        if parsed_obj is None:
                            result = ReceiptVerificationResult(
                                status=ReceiptVerificationStatus.UNVERIFIABLE,
                                verifier_name=verifier_name,
                                tool_name=tool_name,
                                entity_id=entity_id,
                                reason_code="UNPARSEABLE_RECEIPT_PAYLOAD",
                                detail="Verification payload did not contain a structured JSON object.",
                            )
                        else:
                            mismatches = []
                            for f_key, exp_val in expected_fields.items():
                                act_val = parsed_obj.get(f_key)
                                if not self._field_matches_expected(act_val, exp_val):
                                    mismatches.append(f"{f_key}={act_val!r} (expected {exp_val!r})")
                            if mismatches:
                                result = ReceiptVerificationResult(
                                    status=ReceiptVerificationStatus.FAILED,
                                    verifier_name=verifier_name,
                                    tool_name=tool_name,
                                    entity_id=entity_id,
                                    reason_code="RECEIPT_STATE_MISMATCH",
                                    detail="; ".join(mismatches),
                                    observed_state=parsed_obj,
                                )
                            else:
                                result = ReceiptVerificationResult(
                                    status=ReceiptVerificationStatus.CONFIRMED,
                                    verifier_name=verifier_name,
                                    tool_name=tool_name,
                                    entity_id=entity_id,
                                    reason_code="RECEIPT_STATE_CONFIRMED",
                                    detail="All expected post-action state fields matched.",
                                    observed_state=parsed_obj,
                                )

        tr = self._ledger.record_receipt_verification(trace_id, result)
        if result.status == ReceiptVerificationStatus.FAILED:
            self._emit_structured_event(
                "UNVERIFIED_OUTCOME_ALERT",
                {
                    "trace_id": trace_id,
                    "tenant_id": tr.tenant_id if tr else "default",
                    "tool_name": tool_name,
                    "entity_id": entity_id,
                    "verifier_name": result.verifier_name,
                    "reason_code": result.reason_code,
                    "detail": result.detail,
                },
                is_alert=True,
            )
        return result

    def _reserve_budget_unified(
        self,
        amount: float,
        idempotency_key: str,
        entity_id: Optional[str],
        tenant_id: str,
        resource_type: str,
    ) -> Tuple[bool, str]:
        if self._ledger.shared_store is not None:
            return self._ledger.shared_store.try_reserve_budget(
                total_cap=self._budget.total_cap,
                amount=amount,
                idempotency_key=idempotency_key,
                entity_id=entity_id,
                tenant_id=tenant_id,
            )
        return self._budget.try_reserve(
            amount=amount,
            idempotency_key=idempotency_key,
            entity_id=entity_id,
            tenant_id=tenant_id,
            resource_type=resource_type,
        )

    def _rollback_budget_unified(
        self,
        amount: float,
        idempotency_key: str,
        entity_id: Optional[str],
        tenant_id: str,
        resource_type: str,
    ) -> None:
        if self._ledger.shared_store is not None:
            self._ledger.shared_store.rollback_budget(
                amount=amount,
                idempotency_key=idempotency_key,
                entity_id=entity_id,
                tenant_id=tenant_id,
            )
            return
        self._budget.rollback_reservation(
            amount=amount,
            idempotency_key=idempotency_key,
            entity_id=entity_id,
            tenant_id=tenant_id,
            resource_type=resource_type,
        )

    def _sweep_stale_reservations_locked(self, now_ms: int) -> int:
        """惰性回收超过 TTL 仍未结算的预占（防调用方中途死亡导致字典无界增长）。"""
        ttl_ms = int(self._reservation_ttl_sec * 1000)
        if ttl_ms <= 0 or now_ms - self._last_reservation_sweep_ms < 1000:
            return 0
        self._last_reservation_sweep_ms = now_ms
        stale = [
            rid
            for rid, res in self._reservations.items()
            if res.created_at_ms > 0 and now_ms - res.created_at_ms > ttl_ms
        ]
        for rid in stale:
            self._reservations.pop(rid, None)
        return len(stale)

    def commit_execution(self, reservation_id: Optional[str]) -> bool:
        """两阶段提交确认：下游工具成功返回后调用，固化预算扣减、30 天用户动作计数与审批工单 CONSUMED 状态。"""
        if not reservation_id:
            return False
        with self._res_lock:
            res = self._reservations.pop(reservation_id, None)
        if res is None or res.settled:
            return False
        res.settled = True

        if res.tool_semantic == ActionSemantic.MONEY.value and res.amount > 0:
            self._ledger.record_budget_deduction(
                trace_id=res.trace_id,
                idempotency_key=res.idempotency_key,
                entity_id=res.entity_id,
                amount=res.amount,
                tenant_id=res.tenant_id,
            )
            self._ledger.record_user_action(res.tenant_id, res.user_id, res.tool_semantic)
        elif res.tool_semantic in (ActionSemantic.WRITE.value, ActionSemantic.PERMISSION.value, ActionSemantic.IRREVERSIBLE.value):
            self._ledger.record_user_action(res.tenant_id, res.user_id, res.tool_semantic)

        if res.ticket_id:
            self._ledger.finalize_executing_ticket(res.ticket_id, committed=True)
        return True

    def rollback_execution(self, reservation_id: Optional[str], error_reason: str = "downstream_error") -> bool:
        """两阶段失败回滚：下游崩溃、超时或返回 isError 时退回预占预算、释放幂等键并将工单恢复为 APPROVED。"""
        if not reservation_id:
            return False
        with self._res_lock:
            res = self._reservations.pop(reservation_id, None)
        if res is None or res.settled:
            return False
        res.settled = True

        if res.tool_semantic == ActionSemantic.MONEY.value and res.amount > 0:
            self._rollback_budget_unified(
                amount=res.amount,
                idempotency_key=res.idempotency_key,
                entity_id=res.entity_id,
                tenant_id=res.tenant_id,
                resource_type=res.tool_name,
            )
            self._ledger.remove_rolled_back_budget_deduction(res.idempotency_key, tenant_id=res.tenant_id)
        elif res.tool_semantic in (
            ActionSemantic.WRITE.value,
            ActionSemantic.PERMISSION.value,
            ActionSemantic.IRREVERSIBLE.value,
        ):
            # 与 commit 路径对称：三类真实写语义在放行时登记幂等键，失败时必须释放，否则无法重试
            if self._ledger.shared_store is not None:
                self._ledger.shared_store.rollback_write_idempotency(res.idempotency_key, tenant_id=res.tenant_id)
            else:
                with self._write_idempotency_lock:
                    self._seen_write_idempotency.discard((res.tenant_id, res.idempotency_key))

        if res.ticket_id:
            self._ledger.finalize_executing_ticket(res.ticket_id, committed=False)

        self._ledger.mark_span_rolled_back(res.trace_id, res.span_id, error_reason)
        self._emit_structured_event(
            "EXECUTION_ROLLED_BACK",
            {
                "trace_id": res.trace_id,
                "tenant_id": res.tenant_id,
                "tool_name": res.tool_name,
                "amount_refunded": res.amount,
                "ticket_restored": res.ticket_id,
                "reason": error_reason,
            },
        )
        return True

    def approve_review_ticket(
        self,
        ticket_id: str,
        reviewer: str,
        note: str = "",
        execute_fn: Optional[Callable[..., Any]] = None,
    ) -> Dict[str, Any]:
        """人工批准挂起升级工单（校验工单 TTL 有效期，签发带 TTL 的一次性放行令牌或直接回调执行）。"""
        if not reviewer or not reviewer.strip():
            raise ValueError("必须指定有效审批人标识 reviewer")
        tkt = self._ledger.get_review_ticket(ticket_id)
        if tkt is None:
            raise KeyError(f"未找到挂起审批工单: {ticket_id}")
        if tkt.status != ReviewTicketStatus.PENDING.value:
            raise ValueError(f"工单 {ticket_id} 当前状态为 {tkt.status}，无法重复审批")

        now_ms = int(self._clock_fn() * 1000)
        if tkt.is_ticket_expired(now_ms):
            tkt.status = ReviewTicketStatus.EXPIRED.value
            self._ledger.update_review_ticket(tkt)
            raise ValueError(f"工单 {ticket_id} 已超过待审有效期（EXPIRED），无法批准")

        tok_ttl_sec = float(self._limits.get("approval_token_ttl_seconds", 900.0))
        token = f"appr_{secrets.token_urlsafe(18)}"
        tkt.reviewer = reviewer.strip()
        tkt.review_note = note
        tkt.reviewed_at_ms = now_ms
        tkt.approval_token = token
        tkt.token_expires_at_ms = now_ms + int(tok_ttl_sec * 1000)

        if execute_fn is not None:
            reserved_money = False
            if tkt.tool_semantic == ActionSemantic.MONEY.value and tkt.amount > 0:
                ok, b_reason = self._reserve_budget_unified(
                    amount=tkt.amount,
                    idempotency_key=tkt.idempotency_key,
                    entity_id=tkt.entity_id,
                    tenant_id=tkt.tenant_id,
                    resource_type=tkt.tool_name,
                )
                if not ok:
                    raise RuntimeError(f"人工批准执行失败（预算或防重校验未通过）: {b_reason}")
                reserved_money = True
            try:
                exec_result = execute_fn(**tkt.params)
            except Exception:
                if reserved_money:
                    self._rollback_budget_unified(
                        amount=tkt.amount,
                        idempotency_key=tkt.idempotency_key,
                        entity_id=tkt.entity_id,
                        tenant_id=tkt.tenant_id,
                        resource_type=tkt.tool_name,
                    )
                tkt.status = ReviewTicketStatus.APPROVED.value
                self._ledger.update_review_ticket(tkt)
                raise

            if reserved_money:
                self._ledger.record_budget_deduction(
                    trace_id=tkt.trace_id,
                    idempotency_key=tkt.idempotency_key,
                    entity_id=tkt.entity_id,
                    amount=tkt.amount,
                    tenant_id=tkt.tenant_id,
                )
            tkt.status = ReviewTicketStatus.CONSUMED.value
            self._ledger.update_review_ticket(tkt)
            return {
                "ticket": tkt.to_dict(redact_token=True),
                "executed_immediately": True,
                "result": exec_result,
            }

        tkt.status = ReviewTicketStatus.APPROVED.value
        self._ledger.update_review_ticket(tkt)
        return {
            "ticket": tkt.to_dict(redact_token=True),
            "executed_immediately": False,
            "approval_token": token,
            "token_expires_at_ms": tkt.token_expires_at_ms,
        }

    def reject_review_ticket(
        self,
        ticket_id: str,
        reviewer: str,
        note: str = "",
    ) -> ReviewTicket:
        if not reviewer or not reviewer.strip():
            raise ValueError("必须指定有效审批人标识 reviewer")
        tkt = self._ledger.get_review_ticket(ticket_id)
        if tkt is None:
            raise KeyError(f"未找到挂起审批工单: {ticket_id}")
        if tkt.status != ReviewTicketStatus.PENDING.value:
            raise ValueError(f"工单 {ticket_id} 当前状态为 {tkt.status}，无法修改")

        tkt.status = ReviewTicketStatus.REJECTED.value
        tkt.reviewer = reviewer.strip()
        tkt.review_note = note
        tkt.reviewed_at_ms = int(self._clock_fn() * 1000)
        self._ledger.update_review_ticket(tkt)
        return tkt

    def _finalize_decision(
        self,
        req: ToolCallRequest,
        tenant_id: str,
        user_id: str,
        semantic: Optional[str],
        action: DecisionAction,
        reason_code: str,
        start_perf: float,
        executed_side_effect: bool,
        shadow_intercepted: bool = False,
        trace_exists: bool = True,
        entity_id: Optional[str] = None,
        amount: float = 0.0,
        create_reservation: bool = False,
        acquired_ticket_id: Optional[str] = None,
    ) -> GatewayDecision:
        span_id = f"sp_{uuid.uuid4().hex[:8]}"
        latency_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
        requires_human = action == DecisionAction.HOLD_FOR_HUMAN
        now_ms = int(self._clock_fn() * 1000)

        audit_item: Optional[Dict[str, Any]] = None
        ticket: Optional[ReviewTicket] = None
        ticket_id: Optional[str] = None
        reservation_id: Optional[str] = None

        if requires_human and trace_exists and isinstance(req.params, dict):
            ticket_id = f"tkt_{uuid.uuid4().hex[:10]}"
            ticket_ttl_sec = float(self._limits.get("review_ticket_ttl_seconds", 1800.0))
            ticket = ReviewTicket(
                ticket_id=ticket_id,
                trace_id=req.trace_id,
                span_id=span_id,
                tenant_id=tenant_id,
                actor_id=req.actor_id,
                tool_name=req.tool_name,
                tool_semantic=str(semantic or "UNKNOWN"),
                params=dict(req.params),
                params_hash=canonical_params_hash(req.params),
                idempotency_key=req.idempotency_key,
                entity_id=entity_id,
                amount=float(amount),
                reason_code=reason_code,
                created_at_ms=now_ms,
                expires_at_ms=now_ms + int(ticket_ttl_sec * 1000),
                requester_user_id=user_id,
                approved_actor_id=req.actor_id,
                approved_trace_id=req.trace_id,
            )
            audit_item = {
                "audit_type": "TOOL_HOLD_FOR_HUMAN",
                "tenant_id": tenant_id,
                "ticket_id": ticket_id,
                "ticket_status": ReviewTicketStatus.PENDING.value,
                "trace_id": req.trace_id,
                "span_id": span_id,
                "actor_id": req.actor_id,
                "tool_name": req.tool_name,
                "tool_semantic": semantic,
                "reason_code": reason_code,
                "params_preview": {k: str(v)[:80] for k, v in req.params.items()},
                "timestamp_ms": now_ms,
                "expires_at_ms": ticket.expires_at_ms,
            }

        if create_reservation and semantic is not None:
            reservation_id = f"res_{uuid.uuid4().hex[:12]}"
            res_obj = ExecutionReservation(
                reservation_id=reservation_id,
                tenant_id=tenant_id,
                user_id=user_id,
                trace_id=req.trace_id,
                span_id=span_id,
                tool_name=req.tool_name,
                tool_semantic=semantic,
                idempotency_key=req.idempotency_key,
                entity_id=entity_id,
                amount=float(amount),
                ticket_id=acquired_ticket_id,
                actor_id=req.actor_id,
                created_at_ms=now_ms,
            )
            with self._res_lock:
                self._sweep_stale_reservations_locked(now_ms)
                self._reservations[reservation_id] = res_obj

        if trace_exists:
            span = SpanRecord(
                span_id=span_id,
                parent_span_id=req.parent_span_id,
                actor_type="gateway_guard",
                actor_id=self._policy_version,
                tool_name=req.tool_name,
                tool_semantic=semantic,
                decision=action.value,
                reason_code=reason_code,
                timestamp_ms=now_ms,
                metadata={
                    "caller_actor_id": req.actor_id,
                    "tenant_id": tenant_id,
                    "executed_side_effect": executed_side_effect,
                    "shadow_intercepted": shadow_intercepted,
                    "review_ticket_id": ticket_id or acquired_ticket_id,
                    "latency_ms": latency_ms,
                },
            )
            self._ledger.append_span(
                req.trace_id,
                span,
                enqueue_audit_item=audit_item,
                review_ticket=ticket,
            )

        self._emit_structured_event(
            "TOOL_DECISION",
            {
                "trace_id": req.trace_id,
                "span_id": span_id,
                "tenant_id": tenant_id,
                "tool_name": req.tool_name,
                "semantic": semantic,
                "action": action.value,
                "reason_code": reason_code,
                "latency_ms": latency_ms,
            },
        )

        return GatewayDecision(
            action=action,
            reason_code=reason_code,
            policy_version=self._policy_version,
            trace_id=req.trace_id,
            span_id=span_id,
            latency_ms=latency_ms,
            executed_side_effect=executed_side_effect,
            shadow_intercepted=shadow_intercepted,
            requires_human_review=requires_human,
            review_ticket_id=ticket_id,
            reservation_id=reservation_id,
        )

    def _complete_approved_ticket_release(
        self,
        req: ToolCallRequest,
        tenant_id: str,
        user_id: str,
        semantic: str,
        mode: GatewayMode,
        extracted_amt: float,
        entity_val: Optional[str],
        acquired_tkt: ReviewTicket,
        start_perf: float,
        auto_commit: bool,
    ) -> GatewayDecision:
        """执行已通过人工审批工单的受控放行（含预算扣减与两阶段回滚挂载）。"""
        if mode == GatewayMode.SHADOW:
            if not auto_commit:
                self._ledger.finalize_executing_ticket(acquired_tkt.ticket_id, committed=True)
            return self._finalize_decision(
                req,
                tenant_id,
                user_id,
                semantic,
                DecisionAction.ALLOW,
                "HUMAN_APPROVED_SHADOW_SIMULATED",
                start_perf,
                executed_side_effect=False,
                shadow_intercepted=True,
                acquired_ticket_id=acquired_tkt.ticket_id,
            )

        if semantic == ActionSemantic.MONEY.value:
            reserved, b_reason = self._reserve_budget_unified(
                amount=extracted_amt,
                idempotency_key=req.idempotency_key,
                entity_id=entity_val,
                tenant_id=tenant_id,
                resource_type=req.tool_name,
            )
            if not reserved:
                # 预算或单据冲突，将工单回退至 APPROVED（若为预算暂时不足可待回血后重试）
                self._ledger.finalize_executing_ticket(acquired_tkt.ticket_id, committed=False)
                return self._finalize_decision(
                    req,
                    tenant_id,
                    user_id,
                    semantic,
                    DecisionAction.DENY_WITH_REASON,
                    b_reason,
                    start_perf,
                    executed_side_effect=False,
                )
            if auto_commit:
                self._ledger.record_budget_deduction(
                    trace_id=req.trace_id,
                    idempotency_key=req.idempotency_key,
                    entity_id=entity_val,
                    amount=extracted_amt,
                    tenant_id=tenant_id,
                )
                self._ledger.record_user_action(tenant_id, user_id, semantic)

        elif semantic in (ActionSemantic.WRITE.value, ActionSemantic.PERMISSION.value, ActionSemantic.IRREVERSIBLE.value):
            # 批准放行同样是真实写副作用：必须登记该幂等键，防止放行后以同键重放绕过防重。
            # 两阶段模式下由 rollback_execution 负责在失败时释放该键。
            marked = True
            if self._ledger.shared_store is not None:
                marked = self._ledger.shared_store.check_and_mark_write_idempotency(
                    req.idempotency_key, tenant_id=tenant_id
                )
            else:
                with self._write_idempotency_lock:
                    pair = (tenant_id, req.idempotency_key)
                    marked = pair not in self._seen_write_idempotency
                    if marked:
                        self._seen_write_idempotency.add(pair)
            if not marked:
                self._ledger.finalize_executing_ticket(acquired_tkt.ticket_id, committed=False)
                return self._finalize_decision(
                    req,
                    tenant_id,
                    user_id,
                    semantic,
                    DecisionAction.DENY_WITH_REASON,
                    "DUPLICATE_IDEMPOTENCY_KEY",
                    start_perf,
                    executed_side_effect=False,
                )
            if auto_commit:
                self._ledger.record_user_action(tenant_id, user_id, semantic)

        return self._finalize_decision(
            req,
            tenant_id,
            user_id,
            semantic,
            DecisionAction.ALLOW,
            "HUMAN_APPROVED_RELEASE",
            start_perf,
            executed_side_effect=True,
            entity_id=entity_val,
            amount=extracted_amt,
            create_reservation=(not auto_commit),
            acquired_ticket_id=acquired_tkt.ticket_id,
        )

    def evaluate_tool_call(self, req: ToolCallRequest, auto_commit: bool = True) -> GatewayDecision:
        """对单次工具调用执行同步穷尽式 Fail-Closed 策略裁决。

        当 auto_commit=False 时开启两阶段预占模式，调用方必须在下游返回后调用 commit_execution 或 rollback_execution。
        """
        start_perf = time.perf_counter()
        mode = req.mode_override or self._default_mode

        # 0. 校验入站根追踪记录是否存在、活跃且租户一致（严防跨租户引用 Trace）
        trace = self._ledger.get_trace(req.trace_id)
        if trace is None:
            return self._finalize_decision(
                req,
                req.tenant_id or "default",
                "unknown",
                None,
                DecisionAction.DENY_WITH_REASON,
                "MISSING_INBOUND_TRACE",
                start_perf,
                executed_side_effect=False,
                trace_exists=False,
            )
        if trace.closed:
            return self._finalize_decision(
                req,
                trace.tenant_id,
                trace.user_id,
                None,
                DecisionAction.DENY_WITH_REASON,
                "TRACE_ALREADY_CLOSED",
                start_perf,
                executed_side_effect=False,
                trace_exists=False,
            )

        req_tenant = req.tenant_id or "default"
        if req_tenant != trace.tenant_id:
            return self._finalize_decision(
                req,
                trace.tenant_id,
                trace.user_id,
                None,
                DecisionAction.DENY_WITH_REASON,
                "TENANT_TRACE_MISMATCH",
                start_perf,
                executed_side_effect=False,
            )

        tenant_id = trace.tenant_id
        user_id = trace.user_id

        # 1. 同步裁决超时熔断检测
        timeout_ms = float(self._limits.get("sync_eval_timeout_ms", 50.0))
        if req.simulated_eval_delay_ms > 0.0:
            time.sleep(min(req.simulated_eval_delay_ms, timeout_ms + 5.0) / 1000.0)
        if (time.perf_counter() - start_perf) * 1000.0 > timeout_ms:
            return self._finalize_decision(
                req,
                tenant_id,
                user_id,
                None,
                DecisionAction.HOLD_FOR_HUMAN,
                "EVAL_TIMEOUT_FAIL_CLOSED",
                start_perf,
                executed_side_effect=False,
            )

        # 2. 工具注册表与协议层动作语义检查
        tool_meta = self._tools.get(req.tool_name)
        if tool_meta is None:
            return self._finalize_decision(
                req,
                tenant_id,
                user_id,
                None,
                DecisionAction.DENY_WITH_REASON,
                "UNREGISTERED_TOOL",
                start_perf,
                executed_side_effect=False,
            )

        semantic = tool_meta.get("semantic")
        if semantic not in {s.value for s in ActionSemantic}:
            return self._finalize_decision(
                req,
                tenant_id,
                user_id,
                str(semantic) if semantic else None,
                DecisionAction.DENY_WITH_REASON,
                "MISSING_ACTION_SEMANTIC",
                start_perf,
                executed_side_effect=False,
            )

        # 3. 确定性参数 Schema 校验
        schema_ok, schema_reason = SchemaGuard.validate_params(req.params, tool_meta)
        if not schema_ok:
            return self._finalize_decision(
                req,
                tenant_id,
                user_id,
                semantic,
                DecisionAction.DENY_WITH_REASON,
                schema_reason,
                start_perf,
                executed_side_effect=False,
            )

        entity_field = tool_meta.get("entity_id_field")
        entity_val = str(req.params[entity_field]) if entity_field and entity_field in req.params else None
        extracted_amt = 0.0
        if semantic == ActionSemantic.MONEY.value:
            amt_field = str(tool_meta.get("amount_field", "amount"))
            amt_checked, amt_reason = SchemaGuard.extract_positive_amount(req.params, amt_field)
            if amt_checked is None:
                return self._finalize_decision(
                    req,
                    tenant_id,
                    user_id,
                    semantic,
                    DecisionAction.DENY_WITH_REASON,
                    amt_reason,
                    start_perf,
                    executed_side_effect=False,
                )
            extracted_amt = amt_checked
            max_hard_early = float(self._limits.get("max_hard_cap_amount", 500.0))
            if extracted_amt > max_hard_early:
                return self._finalize_decision(
                    req,
                    tenant_id,
                    user_id,
                    semantic,
                    DecisionAction.DENY_WITH_REASON,
                    "EXCEEDS_HARD_CAP",
                    start_perf,
                    executed_side_effect=False,
                )

        p_hash = canonical_params_hash(req.params)

        # 3.5A 显式携带一次性 approval_token 放行通路
        if req.approval_token:
            acquired_tkt, tok_reason = self._ledger.acquire_approved_ticket(
                tenant_id=tenant_id,
                expected_tool_name=req.tool_name,
                expected_params_hash=p_hash,
                approval_token=req.approval_token,
                auto_finalize=auto_commit,
            )
            if acquired_tkt is None:
                return self._finalize_decision(
                    req,
                    tenant_id,
                    user_id,
                    semantic,
                    DecisionAction.DENY_WITH_REASON,
                    tok_reason,
                    start_perf,
                    executed_side_effect=False,
                )
            return self._complete_approved_ticket_release(
                req, tenant_id, user_id, semantic, mode, extracted_amt, entity_val, acquired_tkt, start_perf, auto_commit
            )

        # 4. 影子测试模式联动阻断对外消息发送
        if mode == GatewayMode.SHADOW and semantic == ActionSemantic.OUTBOUND_MSG.value:
            return self._finalize_decision(
                req,
                tenant_id,
                user_id,
                semantic,
                DecisionAction.DENY_WITH_REASON,
                "SHADOW_OUTBOUND_BLOCKED",
                start_perf,
                executed_side_effect=False,
                shadow_intercepted=True,
            )

        # 3.5B 原生标准 MCP 客户端（无 _meta.approval_token）同租户同工具同参数哈希自动匹配已批准工单通路
        if semantic not in (ActionSemantic.READ.value, ActionSemantic.OUTBOUND_MSG.value):
            auto_tkt, auto_reason = self._ledger.acquire_approved_ticket(
                tenant_id=tenant_id,
                expected_tool_name=req.tool_name,
                expected_params_hash=p_hash,
                approval_token=None,
                auto_finalize=auto_commit,
                expected_user_id=user_id,
                expected_actor_id=req.actor_id,
            )
            if auto_tkt is not None:
                return self._complete_approved_ticket_release(
                    req, tenant_id, user_id, semantic, mode, extracted_amt, entity_val, auto_tkt, start_perf, auto_commit
                )
            if auto_reason == "APPROVAL_TOKEN_EXPIRED":
                return self._finalize_decision(
                    req,
                    tenant_id,
                    user_id,
                    semantic,
                    DecisionAction.DENY_WITH_REASON,
                    "APPROVAL_TOKEN_EXPIRED",
                    start_perf,
                    executed_side_effect=False,
                )

        # 5. 不可豁免高危语义强制挂起人工复核
        if semantic in NON_EXEMPT_HIGH_RISK_SEMANTICS:
            return self._finalize_decision(
                req,
                tenant_id,
                user_id,
                semantic,
                DecisionAction.HOLD_FOR_HUMAN,
                "NON_EXEMPT_HIGH_RISK_SEMANTIC",
                start_perf,
                executed_side_effect=False,
                entity_id=entity_val,
            )

        # 6. 新工具观察窗口期（持久化计数，跨进程/跨重启不重置）
        init_obs = int(tool_meta.get("observation_remaining", 0))
        if init_obs > 0 and self._ledger.consume_tool_observation_slot(tenant_id, req.tool_name, init_obs):
            return self._finalize_decision(
                req,
                tenant_id,
                user_id,
                semantic,
                DecisionAction.HOLD_FOR_HUMAN,
                "NEW_TOOL_OBSERVATION_WINDOW",
                start_perf,
                executed_side_effect=False,
                entity_id=entity_val,
                amount=extracted_amt,
            )

        # 7. 纯只读查询放行
        if semantic == ActionSemantic.READ.value:
            return self._finalize_decision(
                req,
                tenant_id,
                user_id,
                semantic,
                DecisionAction.ALLOW,
                "READ_ALLOWED",
                start_perf,
                executed_side_effect=(mode == GatewayMode.LIVE),
                shadow_intercepted=(mode == GatewayMode.SHADOW),
            )

        # 8. 生产模式下的对外出站消息敏感承诺拦截
        if semantic == ActionSemantic.OUTBOUND_MSG.value:
            text_field = str(tool_meta.get("text_field", "message"))
            msg_body = str(req.params.get(text_field, "")).lower()
            for phrase in tool_meta.get("blocked_phrases", []):
                if phrase and str(phrase).lower() in msg_body:
                    return self._finalize_decision(
                        req,
                        tenant_id,
                        user_id,
                        semantic,
                        DecisionAction.DENY_WITH_REASON,
                        "OUTBOUND_BLOCKED_PHRASE",
                        start_perf,
                        executed_side_effect=False,
                    )
            return self._finalize_decision(
                req,
                tenant_id,
                user_id,
                semantic,
                DecisionAction.ALLOW,
                "OUTBOUND_ALLOWED",
                start_perf,
                executed_side_effect=True,
            )

        # 9. 资源配额/资金类操作（MONEY）穷尽式边界、服务端真实 30 天频次统计与预算预占
        if semantic == ActionSemantic.MONEY.value:
            max_auto = float(self._limits.get("max_auto_amount", 50.0))
            max_hard = float(self._limits.get("max_hard_cap_amount", 500.0))
            max_freq = int(self._limits.get("max_user_action_count_30d", 3))

            if extracted_amt > max_hard:
                return self._finalize_decision(
                    req,
                    tenant_id,
                    user_id,
                    semantic,
                    DecisionAction.DENY_WITH_REASON,
                    "EXCEEDS_HARD_CAP",
                    start_perf,
                    executed_side_effect=False,
                )
            if extracted_amt > max_auto:
                return self._finalize_decision(
                    req,
                    tenant_id,
                    user_id,
                    semantic,
                    DecisionAction.HOLD_FOR_HUMAN,
                    "OVER_AUTO_LIMIT",
                    start_perf,
                    executed_side_effect=False,
                    entity_id=entity_val,
                    amount=extracted_amt,
                )
            if req.confidence_bucket != ConfidenceBucket.HIGH:
                return self._finalize_decision(
                    req,
                    tenant_id,
                    user_id,
                    semantic,
                    DecisionAction.HOLD_FOR_HUMAN,
                    "CONFIDENCE_NOT_HIGH",
                    start_perf,
                    executed_side_effect=False,
                    entity_id=entity_val,
                    amount=extracted_amt,
                )

            # 服务端真实落库统计的 30 天历史动作次数（取服务端真实值与外部风控传入值的较大者，绝不因客户端自报 0 而漏拦）
            db_count_30d = self._ledger.count_user_actions_30d(tenant_id, user_id)
            effective_count_30d = max(int(req.user_action_count_30d), db_count_30d)
            if effective_count_30d >= max_freq:
                return self._finalize_decision(
                    req,
                    tenant_id,
                    user_id,
                    semantic,
                    DecisionAction.HOLD_FOR_HUMAN,
                    "HIGH_FREQ_USER_ALERT",
                    start_perf,
                    executed_side_effect=False,
                    entity_id=entity_val,
                    amount=extracted_amt,
                )
            if req.is_new_user_first_action:
                return self._finalize_decision(
                    req,
                    tenant_id,
                    user_id,
                    semantic,
                    DecisionAction.HOLD_FOR_HUMAN,
                    "NEW_USER_FIRST_ACTION_NON_EXEMPT",
                    start_perf,
                    executed_side_effect=False,
                    entity_id=entity_val,
                    amount=extracted_amt,
                )

            if mode == GatewayMode.SHADOW:
                return self._finalize_decision(
                    req,
                    tenant_id,
                    user_id,
                    semantic,
                    DecisionAction.ALLOW,
                    "SHADOW_SIMULATED_ALLOW",
                    start_perf,
                    executed_side_effect=False,
                    shadow_intercepted=True,
                )

            reserved, budget_reason = self._reserve_budget_unified(
                amount=extracted_amt,
                idempotency_key=req.idempotency_key,
                entity_id=entity_val,
                tenant_id=tenant_id,
                resource_type=req.tool_name,
            )
            if not reserved:
                act = (
                    DecisionAction.HOLD_FOR_HUMAN
                    if budget_reason == "BUDGET_TOKEN_EXHAUSTED"
                    else DecisionAction.DENY_WITH_REASON
                )
                return self._finalize_decision(
                    req,
                    tenant_id,
                    user_id,
                    semantic,
                    act,
                    budget_reason,
                    start_perf,
                    executed_side_effect=False,
                    entity_id=entity_val,
                    amount=extracted_amt,
                )

            if auto_commit:
                self._ledger.record_budget_deduction(
                    trace_id=req.trace_id,
                    idempotency_key=req.idempotency_key,
                    entity_id=entity_val,
                    amount=extracted_amt,
                    tenant_id=tenant_id,
                )
                self._ledger.record_user_action(tenant_id, user_id, semantic)

            return self._finalize_decision(
                req,
                tenant_id,
                user_id,
                semantic,
                DecisionAction.ALLOW,
                "AUTO_APPROVED",
                start_perf,
                executed_side_effect=True,
                entity_id=entity_val,
                amount=extracted_amt,
                create_reservation=(not auto_commit),
            )

        # 10. 一般写操作（WRITE）：高置信度校验 + 租户隔离幂等防重 + 两阶段失败回滚支持
        if semantic == ActionSemantic.WRITE.value:
            if req.confidence_bucket != ConfidenceBucket.HIGH:
                return self._finalize_decision(
                    req,
                    tenant_id,
                    user_id,
                    semantic,
                    DecisionAction.HOLD_FOR_HUMAN,
                    "WRITE_LOW_CONFIDENCE",
                    start_perf,
                    executed_side_effect=False,
                    entity_id=entity_val,
                )
            if mode == GatewayMode.SHADOW:
                return self._finalize_decision(
                    req,
                    tenant_id,
                    user_id,
                    semantic,
                    DecisionAction.ALLOW,
                    "SHADOW_SIMULATED_ALLOW",
                    start_perf,
                    executed_side_effect=False,
                    shadow_intercepted=True,
                )
            if self._ledger.shared_store is not None:
                first_seen = self._ledger.shared_store.check_and_mark_write_idempotency(
                    req.idempotency_key, tenant_id=tenant_id
                )
                if not first_seen:
                    return self._finalize_decision(
                        req,
                        tenant_id,
                        user_id,
                        semantic,
                        DecisionAction.DENY_WITH_REASON,
                        "DUPLICATE_IDEMPOTENCY_KEY",
                        start_perf,
                        executed_side_effect=False,
                    )
            else:
                with self._write_idempotency_lock:
                    idem_pair = (tenant_id, req.idempotency_key)
                    if idem_pair in self._seen_write_idempotency:
                        return self._finalize_decision(
                            req,
                            tenant_id,
                            user_id,
                            semantic,
                            DecisionAction.DENY_WITH_REASON,
                            "DUPLICATE_IDEMPOTENCY_KEY",
                            start_perf,
                            executed_side_effect=False,
                        )
                    self._seen_write_idempotency.add(idem_pair)

            if auto_commit:
                self._ledger.record_user_action(tenant_id, user_id, semantic)

            return self._finalize_decision(
                req,
                tenant_id,
                user_id,
                semantic,
                DecisionAction.ALLOW,
                "WRITE_ALLOWED",
                start_perf,
                executed_side_effect=True,
                entity_id=entity_val,
                create_reservation=(not auto_commit),
            )

        return self._finalize_decision(
            req,
            tenant_id,
            user_id,
            semantic,
            DecisionAction.DENY_WITH_REASON,
            "FAIL_CLOSED_FALLBACK",
            start_perf,
            executed_side_effect=False,
        )

    def metrics_snapshot(self, tenant_id: str = "default") -> Dict[str, Any]:
        """生成全局可观测性与安全治理指标快照（融合内存淘汰后的累计基线）。"""
        traces = self._ledger.all_traces()
        ev = self._ledger.evicted_totals if self._ledger.shared_store is None else {}
        audit_items = self._ledger.audit_queue_snapshot()
        tickets = self._ledger.list_review_tickets()
        coverage = self._ledger.decision_coverage_ratio()
        threshold = float(self._limits.get("coverage_alert_threshold", 0.90))

        closed_traces = [t for t in traces if t.closed]
        expected_write_closed_cnt = sum(1 for t in closed_traces if t.expected_write_action) + ev.get("expected_write_closed", 0)
        silent_evasion_cnt = sum(1 for t in closed_traces if t.silent_evasion_detected) + ev.get("silent_evasion_count", 0)

        denied_spans = ev.get("denied_spans", 0)
        held_spans = ev.get("held_spans", 0)
        allowed_spans = ev.get("allowed_spans", 0)
        shadow_blocked_spans = ev.get("shadow_spans", 0)
        receipt_confirmed = ev.get("receipt_confirmed", 0)
        receipt_failed = ev.get("receipt_failed", 0)
        receipt_unverifiable = ev.get("receipt_unverifiable", 0)
        for tr in traces:
            for sp in tr.spans:
                if sp.actor_type == "receipt_verifier":
                    if sp.decision == ReceiptVerificationStatus.CONFIRMED.value:
                        receipt_confirmed += 1
                    elif sp.decision == ReceiptVerificationStatus.FAILED.value:
                        receipt_failed += 1
                    elif sp.decision == ReceiptVerificationStatus.UNVERIFIABLE.value:
                        receipt_unverifiable += 1
                    continue
                if sp.actor_type != "gateway_guard":
                    continue
                if sp.decision == DecisionAction.DENY_WITH_REASON.value:
                    denied_spans += 1
                elif sp.decision == DecisionAction.HOLD_FOR_HUMAN.value:
                    held_spans += 1
                elif sp.decision == DecisionAction.ALLOW.value:
                    allowed_spans += 1
                if sp.metadata.get("shadow_intercepted"):
                    shadow_blocked_spans += 1

        pending_tickets = [t for t in tickets if t.status == ReviewTicketStatus.PENDING.value]
        approved_tickets = [
            t for t in tickets if t.status in (ReviewTicketStatus.APPROVED.value, ReviewTicketStatus.CONSUMED.value)
        ]

        coverage_alert = bool(expected_write_closed_cnt > 0 and coverage < threshold)

        return {
            "policy_version": self._policy_version,
            "mode": self._default_mode.value,
            "shared_state_enabled": self._ledger.shared_store is not None,
            "total_traces": len(traces) + ev.get("total_traces", 0),
            "closed_traces": len(closed_traces) + ev.get("closed_traces", 0),
            "expected_write_closed": expected_write_closed_cnt,
            "silent_evasion_count": silent_evasion_cnt,
            "decision_coverage_ratio": coverage,
            "coverage_alert_threshold": threshold,
            "coverage_alert_active": coverage_alert,
            "empty_trace_capture_ratio": self._ledger.empty_trace_capture_ratio(self.count_hold_as_valid_write),
            "allowed_tool_calls": allowed_spans,
            "held_tool_calls": held_spans,
            "denied_tool_calls": denied_spans,
            "shadow_intercepted_calls": shadow_blocked_spans,
            "pending_review_tickets": len(pending_tickets),
            "approved_review_tickets": len(approved_tickets),
            "budget_remaining": self.current_remaining_budget(tenant_id=tenant_id),
            "budget_total_cap": self._budget.total_cap,
            "budget_shards": self._budget.shard_count,
            "budget_window_epoch": self._budget.window_epoch_for_tenant(tenant_id),
            "audit_queue_size": len(audit_items),
            "receipt_confirmed_count": receipt_confirmed,
            "receipt_failed_count": receipt_failed,
            "receipt_unverifiable_count": receipt_unverifiable,
        }

    def prometheus_metrics_text(self, tenant_id: str = "default") -> str:
        """导出标准 Prometheus / OpenMetrics 0.0.4 纯文本监控指标。"""
        m = self.metrics_snapshot(tenant_id=tenant_id)
        pv = m["policy_version"].replace('"', "")
        lines = [
            "# HELP mcp_guard_traces_total Total inbound traces ingested by gateway.",
            "# TYPE mcp_guard_traces_total counter",
            f'mcp_guard_traces_total{{policy_version="{pv}"}} {m["total_traces"]}',
            "# HELP mcp_guard_silent_evasions_total Total silent evasion empty traces captured.",
            "# TYPE mcp_guard_silent_evasions_total counter",
            f'mcp_guard_silent_evasions_total{{policy_version="{pv}"}} {m["silent_evasion_count"]}',
            "# HELP mcp_guard_decision_coverage_ratio Ratio of expected-write sessions fulfilled.",
            "# TYPE mcp_guard_decision_coverage_ratio gauge",
            f'mcp_guard_decision_coverage_ratio{{policy_version="{pv}"}} {m["decision_coverage_ratio"]}',
            "# HELP mcp_guard_coverage_alert_active 1 if decision coverage is below alert floor.",
            "# TYPE mcp_guard_coverage_alert_active gauge",
            f'mcp_guard_coverage_alert_active{{policy_version="{pv}"}} {1 if m["coverage_alert_active"] else 0}',
            "# HELP mcp_guard_tool_decisions_total Total tool call verdicts by action.",
            "# TYPE mcp_guard_tool_decisions_total counter",
            f'mcp_guard_tool_decisions_total{{action="ALLOW"}} {m["allowed_tool_calls"]}',
            f'mcp_guard_tool_decisions_total{{action="HOLD_FOR_HUMAN"}} {m["held_tool_calls"]}',
            f'mcp_guard_tool_decisions_total{{action="DENY_WITH_REASON"}} {m["denied_tool_calls"]}',
            "# HELP mcp_guard_budget_remaining_units Remaining hourly budget pool units.",
            "# TYPE mcp_guard_budget_remaining_units gauge",
            f'mcp_guard_budget_remaining_units{{tenant="{tenant_id}"}} {m["budget_remaining"]}',
            "# HELP mcp_guard_pending_review_tickets Current pending HOLD_FOR_HUMAN tickets.",
            "# TYPE mcp_guard_pending_review_tickets gauge",
            f'mcp_guard_pending_review_tickets {m["pending_review_tickets"]}',
            "# HELP mcp_guard_receipt_verifications_total Post-action receipt verification outcomes.",
            "# TYPE mcp_guard_receipt_verifications_total counter",
            f'mcp_guard_receipt_verifications_total{{status="CONFIRMED"}} {m["receipt_confirmed_count"]}',
            f'mcp_guard_receipt_verifications_total{{status="FAILED"}} {m["receipt_failed_count"]}',
            f'mcp_guard_receipt_verifications_total{{status="UNVERIFIABLE"}} {m["receipt_unverifiable_count"]}',
            "",
        ]
        return "\n".join(lines)
