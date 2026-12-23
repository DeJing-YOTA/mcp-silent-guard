# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""基于标准库 sqlite3 (WAL + BEGIN IMMEDIATE) 的多租户跨进程 ACID 共享状态后端（v0.3.0）：
- 全表 tenant_id 联合主键物理隔离（防跨租户串额度、串单据与串工单）；
- 支持两阶段预算预占与失败回补（rollback_budget）；
- 支持显式 approval_token 与原生 MCP 客户端零 _meta 同参哈希自动锁定（APPROVED -> EXECUTING -> CONSUMED/APPROVED）及 TTL 过期校验；
- 真实落库统计用户 30 天滑动窗口操作频次与新工具观察期剩余调用次数；
- 支持分页读取与过期历史记录自动清理（prune_expired_records）。
"""

import json
import os
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .models import ReviewTicket, ReviewTicketStatus, TraceEnvelope


def _ticket_binds_requester(
    ticket: ReviewTicket,
    expected_user_id: Optional[str],
    expected_actor_id: Optional[str],
) -> bool:
    """校验工单请求主体与本次调用一致（工单未记录主体时视为历史工单，保持向后兼容）。"""
    if expected_user_id is not None:
        owner = ticket.requester_user_id or ticket.approved_user_id
        if owner and owner != expected_user_id:
            return False
    if expected_actor_id is not None:
        bound_actor = ticket.approved_actor_id
        if bound_actor and bound_actor != expected_actor_id:
            return False
    return True


class SqliteSharedStateStore:
    """零外部依赖的多租户跨进程 ACID 共享状态后端。"""

    def __init__(
        self,
        db_path: str,
        window_seconds: float = 3600.0,
        clock_fn: Callable[[], float] = time.time,
    ) -> None:
        self._db_path = os.path.abspath(db_path)
        parent = os.path.dirname(self._db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._window_seconds = float(window_seconds)
        self._clock_fn = clock_fn
        self._local_lock = threading.Lock()
        self._closed = False
        self._conn = sqlite3.connect(
            self._db_path,
            timeout=10.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._init_schema()

    @property
    def db_path(self) -> str:
        return self._db_path

    def _init_schema(self) -> None:
        with self._local_lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=FULL;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS shared_budget_windows (
                    tenant_id TEXT NOT NULL,
                    window_epoch INTEGER NOT NULL,
                    spent REAL NOT NULL DEFAULT 0.0,
                    PRIMARY KEY (tenant_id, window_epoch)
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS shared_dedup (
                    tenant_id TEXT NOT NULL,
                    dedup_type TEXT NOT NULL,
                    dedup_key TEXT NOT NULL,
                    amount REAL NOT NULL DEFAULT 0.0,
                    window_epoch INTEGER NOT NULL DEFAULT 0,
                    created_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, dedup_type, dedup_key)
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS shared_user_actions (
                    action_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    tool_semantic TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_user_actions_window
                ON shared_user_actions(tenant_id, user_id, created_at_ms);
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS shared_tool_observations (
                    tenant_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    remaining INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, tool_name)
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS shared_traces (
                    trace_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    closed INTEGER NOT NULL DEFAULT 0,
                    payload_json TEXT NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS shared_audit_queue (
                    item_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    audit_key TEXT UNIQUE,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    payload_json TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS shared_review_tickets (
                    ticket_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    tool_name TEXT NOT NULL DEFAULT '',
                    params_hash TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    approval_token TEXT UNIQUE,
                    expires_at_ms INTEGER NOT NULL DEFAULT 0,
                    token_expires_at_ms INTEGER,
                    payload_json TEXT NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                """
            )

    @property
    def is_closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        with self._local_lock:
            self._closed = True
            try:
                self._conn.close()
            except Exception:
                pass

    def current_window_epoch(self) -> int:
        return int(self._clock_fn() // self._window_seconds)

    def get_remaining_budget(self, total_cap: float, tenant_id: str = "default") -> float:
        """读取指定租户在当前小时时间窗内的剩余额度。"""
        epoch = self.current_window_epoch()
        tid = tenant_id or "default"
        with self._local_lock:
            row = self._conn.execute(
                "SELECT spent FROM shared_budget_windows WHERE tenant_id = ? AND window_epoch = ?",
                (tid, epoch),
            ).fetchone()
            spent = float(row[0]) if row else 0.0
            return round(max(0.0, float(total_cap) - spent), 4)

    def try_reserve_budget(
        self,
        total_cap: float,
        amount: float,
        idempotency_key: str,
        entity_id: Optional[str] = None,
        tenant_id: str = "default",
    ) -> Tuple[bool, str]:
        """在 SQLite BEGIN IMMEDIATE 事务中按租户隔离执行防重放校验与预算预占。"""
        amt = round(float(amount), 4)
        if amt <= 0:
            return False, "NON_POSITIVE_OR_NAN_AMOUNT"

        tid = tenant_id or "default"
        epoch = self.current_window_epoch()
        now_ms = int(self._clock_fn() * 1000)

        with self._local_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE;")
            try:
                if cur.execute(
                    "SELECT 1 FROM shared_dedup WHERE tenant_id=? AND dedup_type='IDEMPOTENCY' AND dedup_key=?",
                    (tid, idempotency_key),
                ).fetchone():
                    cur.execute("ROLLBACK;")
                    return False, "DUPLICATE_IDEMPOTENCY_KEY"

                if entity_id and cur.execute(
                    "SELECT 1 FROM shared_dedup WHERE tenant_id=? AND dedup_type='ENTITY' AND dedup_key=?",
                    (tid, entity_id),
                ).fetchone():
                    cur.execute("ROLLBACK;")
                    return False, "DUPLICATE_ENTITY_ACTION"

                row = cur.execute(
                    "SELECT spent FROM shared_budget_windows WHERE tenant_id=? AND window_epoch=?",
                    (tid, epoch),
                ).fetchone()
                spent = float(row[0]) if row else 0.0
                if round(float(total_cap) - spent, 4) < amt:
                    cur.execute("ROLLBACK;")
                    return False, "BUDGET_TOKEN_EXHAUSTED"

                new_spent = round(spent + amt, 4)
                cur.execute(
                    """
                    INSERT INTO shared_budget_windows(tenant_id, window_epoch, spent)
                    VALUES (?, ?, ?)
                    ON CONFLICT(tenant_id, window_epoch) DO UPDATE SET spent = excluded.spent;
                    """,
                    (tid, epoch, new_spent),
                )
                cur.execute(
                    """
                    INSERT INTO shared_dedup(tenant_id, dedup_type, dedup_key, amount, window_epoch, created_at_ms)
                    VALUES (?, 'IDEMPOTENCY', ?, ?, ?, ?)
                    """,
                    (tid, idempotency_key, amt, epoch, now_ms),
                )
                if entity_id:
                    cur.execute(
                        """
                        INSERT INTO shared_dedup(tenant_id, dedup_type, dedup_key, amount, window_epoch, created_at_ms)
                        VALUES (?, 'ENTITY', ?, ?, ?, ?)
                        """,
                        (tid, entity_id, amt, epoch, now_ms),
                    )
                cur.execute("COMMIT;")
                return True, "OK"
            except Exception:
                cur.execute("ROLLBACK;")
                raise

    def rollback_budget(
        self,
        amount: float,
        idempotency_key: str,
        entity_id: Optional[str] = None,
        tenant_id: str = "default",
    ) -> bool:
        """下游失败时跨进程原子回补该租户预占预算并释放防重键。"""
        amt = round(float(amount), 4)
        tid = tenant_id or "default"
        with self._local_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE;")
            try:
                row = cur.execute(
                    """
                    SELECT window_epoch FROM shared_dedup
                    WHERE tenant_id=? AND dedup_type='IDEMPOTENCY' AND dedup_key=?
                    """,
                    (tid, idempotency_key),
                ).fetchone()
                if not row:
                    cur.execute("ROLLBACK;")
                    return False
                reserved_epoch = int(row[0])
                cur.execute(
                    "DELETE FROM shared_dedup WHERE tenant_id=? AND dedup_type='IDEMPOTENCY' AND dedup_key=?",
                    (tid, idempotency_key),
                )
                if entity_id:
                    cur.execute(
                        "DELETE FROM shared_dedup WHERE tenant_id=? AND dedup_type='ENTITY' AND dedup_key=?",
                        (tid, entity_id),
                    )
                if amt > 0:
                    wrow = cur.execute(
                        "SELECT spent FROM shared_budget_windows WHERE tenant_id=? AND window_epoch=?",
                        (tid, reserved_epoch),
                    ).fetchone()
                    if wrow:
                        new_spent = round(max(0.0, float(wrow[0]) - amt), 4)
                        cur.execute(
                            "UPDATE shared_budget_windows SET spent=? WHERE tenant_id=? AND window_epoch=?",
                            (new_spent, tid, reserved_epoch),
                        )
                cur.execute("COMMIT;")
                return True
            except Exception:
                cur.execute("ROLLBACK;")
                raise

    def check_and_mark_write_idempotency(self, idempotency_key: str, tenant_id: str = "default") -> bool:
        tid = tenant_id or "default"
        now_ms = int(self._clock_fn() * 1000)
        epoch = self.current_window_epoch()
        with self._local_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE;")
            try:
                if cur.execute(
                    "SELECT 1 FROM shared_dedup WHERE tenant_id=? AND dedup_type='WRITE_IDEM' AND dedup_key=?",
                    (tid, idempotency_key),
                ).fetchone():
                    cur.execute("ROLLBACK;")
                    return False
                cur.execute(
                    """
                    INSERT INTO shared_dedup(tenant_id, dedup_type, dedup_key, amount, window_epoch, created_at_ms)
                    VALUES (?, 'WRITE_IDEM', ?, 0.0, ?, ?)
                    """,
                    (tid, idempotency_key, epoch, now_ms),
                )
                cur.execute("COMMIT;")
                return True
            except Exception:
                cur.execute("ROLLBACK;")
                raise

    def rollback_write_idempotency(self, idempotency_key: str, tenant_id: str = "default") -> None:
        tid = tenant_id or "default"
        with self._local_lock:
            self._conn.execute(
                "DELETE FROM shared_dedup WHERE tenant_id=? AND dedup_type='WRITE_IDEM' AND dedup_key=?",
                (tid, idempotency_key),
            )

    def record_user_action(
        self,
        tenant_id: str,
        user_id: str,
        tool_semantic: str,
        now_ms: Optional[int] = None,
    ) -> None:
        ts = now_ms if now_ms is not None else int(self._clock_fn() * 1000)
        with self._local_lock:
            self._conn.execute(
                "INSERT INTO shared_user_actions(tenant_id, user_id, tool_semantic, created_at_ms) VALUES (?, ?, ?, ?)",
                (tenant_id or "default", user_id, tool_semantic, ts),
            )

    def count_user_actions_30d(
        self,
        tenant_id: str,
        user_id: str,
        window_ms: int = 30 * 86400 * 1000,
        now_ms: Optional[int] = None,
    ) -> int:
        ts = now_ms if now_ms is not None else int(self._clock_fn() * 1000)
        cutoff = ts - window_ms
        with self._local_lock:
            row = self._conn.execute(
                """
                SELECT COUNT(*) FROM shared_user_actions
                WHERE tenant_id=? AND user_id=? AND created_at_ms >= ?
                """,
                (tenant_id or "default", user_id, cutoff),
            ).fetchone()
            return int(row[0]) if row else 0

    def consume_tool_observation_slot(
        self,
        tenant_id: str,
        tool_name: str,
        initial_configured: int,
    ) -> bool:
        """跨重启持久化的新工具观察期递减：若仍处于观察期返回 True，已毕业返回 False。"""
        if initial_configured <= 0:
            return False
        tid = tenant_id or "default"
        with self._local_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE;")
            try:
                row = cur.execute(
                    "SELECT remaining FROM shared_tool_observations WHERE tenant_id=? AND tool_name=?",
                    (tid, tool_name),
                ).fetchone()
                rem = int(row[0]) if row is not None else int(initial_configured)
                if rem <= 0:
                    if row is None:
                        cur.execute(
                            "INSERT INTO shared_tool_observations(tenant_id, tool_name, remaining) VALUES (?, ?, 0)",
                            (tid, tool_name),
                        )
                    cur.execute("COMMIT;")
                    return False

                new_rem = rem - 1
                cur.execute(
                    """
                    INSERT INTO shared_tool_observations(tenant_id, tool_name, remaining)
                    VALUES (?, ?, ?)
                    ON CONFLICT(tenant_id, tool_name) DO UPDATE SET remaining = excluded.remaining;
                    """,
                    (tid, tool_name, new_rem),
                )
                cur.execute("COMMIT;")
                return True
            except Exception:
                cur.execute("ROLLBACK;")
                raise

    def upsert_trace(self, trace: TraceEnvelope) -> None:
        now_ms = int(self._clock_fn() * 1000)
        payload = json.dumps(trace.to_dict(), ensure_ascii=False)
        with self._local_lock:
            self._conn.execute(
                """
                INSERT INTO shared_traces(trace_id, tenant_id, closed, payload_json, updated_at_ms)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(trace_id) DO UPDATE SET
                    closed = excluded.closed,
                    payload_json = excluded.payload_json,
                    updated_at_ms = excluded.updated_at_ms;
                """,
                (trace.trace_id, trace.tenant_id, 1 if trace.closed else 0, payload, now_ms),
            )

    def get_trace_dict(self, trace_id: str) -> Optional[Dict[str, Any]]:
        with self._local_lock:
            row = self._conn.execute(
                "SELECT payload_json FROM shared_traces WHERE trace_id = ?",
                (trace_id,),
            ).fetchone()
            return json.loads(row[0]) if row else None

    def list_trace_dicts(
        self,
        limit: Optional[int] = None,
        offset: int = 0,
        tenant_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self._local_lock:
            sql = "SELECT payload_json FROM shared_traces"
            args: List[Any] = []
            if tenant_id:
                sql += " WHERE tenant_id = ?"
                args.append(tenant_id)
            sql += " ORDER BY rowid ASC"
            if limit is not None:
                sql = "SELECT payload_json FROM (" + sql.replace("ASC", "DESC") + " LIMIT ? OFFSET ?)"
                args.extend([int(limit), int(offset)])
                rows = self._conn.execute(sql, tuple(args)).fetchall()
                return [json.loads(r[0]) for r in reversed(rows)]
            rows = self._conn.execute(sql, tuple(args)).fetchall()
            return [json.loads(r[0]) for r in rows]

    def append_audit_item(self, audit_key: str, item: Dict[str, Any], tenant_id: str = "default") -> None:
        now_ms = int(self._clock_fn() * 1000)
        clean_item = dict(item)
        # 审计队列快照中不保存裸露的明文 approval_token
        clean_item.pop("approval_token", None)
        payload = json.dumps(clean_item, ensure_ascii=False)
        with self._local_lock:
            self._conn.execute(
                """
                INSERT INTO shared_audit_queue(audit_key, tenant_id, payload_json, created_at_ms)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(audit_key) DO UPDATE SET payload_json = excluded.payload_json;
                """,
                (audit_key, tenant_id or "default", payload, now_ms),
            )

    def list_audit_items(self, limit: Optional[int] = None, offset: int = 0) -> List[Dict[str, Any]]:
        with self._local_lock:
            if limit is not None:
                rows = self._conn.execute(
                    "SELECT payload_json FROM shared_audit_queue ORDER BY item_id DESC LIMIT ? OFFSET ?",
                    (int(limit), int(offset)),
                ).fetchall()
                return [json.loads(r[0]) for r in reversed(rows)]
            rows = self._conn.execute(
                "SELECT payload_json FROM shared_audit_queue ORDER BY item_id ASC"
            ).fetchall()
            return [json.loads(r[0]) for r in rows]

    def save_review_ticket(self, ticket: ReviewTicket) -> None:
        now_ms = int(self._clock_fn() * 1000)
        payload = json.dumps(ticket.to_dict(), ensure_ascii=False)
        with self._local_lock:
            self._conn.execute(
                """
                INSERT INTO shared_review_tickets(
                    ticket_id, tenant_id, tool_name, params_hash, status,
                    approval_token, expires_at_ms, token_expires_at_ms, payload_json, updated_at_ms
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ticket_id) DO UPDATE SET
                    status = excluded.status,
                    approval_token = excluded.approval_token,
                    expires_at_ms = excluded.expires_at_ms,
                    token_expires_at_ms = excluded.token_expires_at_ms,
                    payload_json = excluded.payload_json,
                    updated_at_ms = excluded.updated_at_ms;
                """,
                (
                    ticket.ticket_id,
                    ticket.tenant_id,
                    ticket.tool_name,
                    ticket.params_hash,
                    ticket.status,
                    ticket.approval_token,
                    ticket.expires_at_ms,
                    ticket.token_expires_at_ms,
                    payload,
                    now_ms,
                ),
            )

    def get_review_ticket(self, ticket_id: str) -> Optional[ReviewTicket]:
        with self._local_lock:
            row = self._conn.execute(
                "SELECT payload_json FROM shared_review_tickets WHERE ticket_id = ?",
                (ticket_id,),
            ).fetchone()
            return ReviewTicket(**json.loads(row[0])) if row else None

    def list_review_tickets(self, status_filter: Optional[str] = None) -> List[ReviewTicket]:
        with self._local_lock:
            if status_filter:
                rows = self._conn.execute(
                    "SELECT payload_json FROM shared_review_tickets WHERE status = ? ORDER BY rowid ASC",
                    (status_filter,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT payload_json FROM shared_review_tickets ORDER BY rowid ASC"
                ).fetchall()
            return [ReviewTicket(**json.loads(r[0])) for r in rows]

    def atomic_acquire_approved_ticket(
        self,
        tenant_id: str,
        expected_tool_name: str,
        expected_params_hash: str,
        approval_token: Optional[str] = None,
        auto_finalize: bool = False,
        expected_user_id: Optional[str] = None,
        expected_actor_id: Optional[str] = None,
    ) -> Tuple[Optional[ReviewTicket], str]:
        """两阶段原子锁定已批准工单（支持显式 approval_token 或原生客户端同租户同参自动核销，含 TTL 过期检查）。

        自动核销路径额外要求请求主体一致（expected_user_id / expected_actor_id），杜绝跨用户复用他人批准。
        """
        now_ms = int(self._clock_fn() * 1000)
        tid = tenant_id or "default"
        with self._local_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE;")
            try:
                if approval_token:
                    row = cur.execute(
                        "SELECT payload_json FROM shared_review_tickets WHERE approval_token = ?",
                        (approval_token,),
                    ).fetchone()
                    if not row:
                        cur.execute("ROLLBACK;")
                        return None, "INVALID_OR_USED_APPROVAL_TOKEN"
                    tkt = ReviewTicket(**json.loads(row[0]))
                    if tkt.tenant_id != tid or tkt.status != ReviewTicketStatus.APPROVED.value:
                        cur.execute("ROLLBACK;")
                        return None, "INVALID_OR_USED_APPROVAL_TOKEN"
                    if tkt.is_token_expired(now_ms):
                        tkt.status = ReviewTicketStatus.EXPIRED.value
                        cur.execute(
                            "UPDATE shared_review_tickets SET status=?, payload_json=?, updated_at_ms=? WHERE ticket_id=?",
                            (tkt.status, json.dumps(tkt.to_dict(), ensure_ascii=False), now_ms, tkt.ticket_id),
                        )
                        cur.execute("COMMIT;")
                        return None, "APPROVAL_TOKEN_EXPIRED"
                    if tkt.tool_name != expected_tool_name or tkt.params_hash != expected_params_hash:
                        cur.execute("ROLLBACK;")
                        return None, "APPROVAL_TOKEN_PARAMS_MISMATCH"
                    if not _ticket_binds_requester(tkt, expected_user_id, expected_actor_id):
                        cur.execute("ROLLBACK;")
                        return None, "APPROVAL_TOKEN_REQUESTER_MISMATCH"
                else:
                    # 原生 MCP 客户端（Claude Desktop / Cursor）无 _meta.approval_token 自动匹配通路
                    rows = cur.execute(
                        """
                        SELECT payload_json FROM shared_review_tickets
                        WHERE tenant_id=? AND tool_name=? AND params_hash=? AND status='APPROVED'
                        ORDER BY rowid ASC
                        """,
                        (tid, expected_tool_name, expected_params_hash),
                    ).fetchall()
                    if not rows:
                        cur.execute("ROLLBACK;")
                        return None, "NO_MATCHING_APPROVED_TICKET"
                    tkt = None
                    skipped_by_binding = False
                    for r in rows:
                        cand = ReviewTicket(**json.loads(r[0]))
                        if not _ticket_binds_requester(cand, expected_user_id, expected_actor_id):
                            skipped_by_binding = True
                            continue
                        if cand.is_token_expired(now_ms):
                            cand.status = ReviewTicketStatus.EXPIRED.value
                            cur.execute(
                                "UPDATE shared_review_tickets SET status=?, payload_json=?, updated_at_ms=? WHERE ticket_id=?",
                                (cand.status, json.dumps(cand.to_dict(), ensure_ascii=False), now_ms, cand.ticket_id),
                            )
                            continue
                        tkt = cand
                        break
                    if tkt is None:
                        cur.execute("COMMIT;")
                        if skipped_by_binding:
                            return None, "NO_MATCHING_APPROVED_TICKET_FOR_REQUESTER"
                        return None, "APPROVAL_TOKEN_EXPIRED"

                tkt.status = (
                    ReviewTicketStatus.CONSUMED.value
                    if auto_finalize
                    else ReviewTicketStatus.EXECUTING.value
                )
                cur.execute(
                    """
                    UPDATE shared_review_tickets
                    SET status = ?, payload_json = ?, updated_at_ms = ?
                    WHERE ticket_id = ?;
                    """,
                    (tkt.status, json.dumps(tkt.to_dict(), ensure_ascii=False), now_ms, tkt.ticket_id),
                )
                cur.execute("COMMIT;")
                return tkt, "OK"
            except Exception:
                cur.execute("ROLLBACK;")
                raise

    def finalize_executing_ticket(self, ticket_id: str, committed: bool) -> Optional[ReviewTicket]:
        """两阶段工单结算：下游执行成功置为 CONSUMED，下游失败回退为 APPROVED 允许重试。"""
        now_ms = int(self._clock_fn() * 1000)
        with self._local_lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE;")
            try:
                row = cur.execute(
                    "SELECT payload_json FROM shared_review_tickets WHERE ticket_id = ?",
                    (ticket_id,),
                ).fetchone()
                if not row:
                    cur.execute("ROLLBACK;")
                    return None
                tkt = ReviewTicket(**json.loads(row[0]))
                tkt.status = (
                    ReviewTicketStatus.CONSUMED.value
                    if committed
                    else ReviewTicketStatus.APPROVED.value
                )
                cur.execute(
                    "UPDATE shared_review_tickets SET status=?, payload_json=?, updated_at_ms=? WHERE ticket_id=?",
                    (tkt.status, json.dumps(tkt.to_dict(), ensure_ascii=False), now_ms, ticket_id),
                )
                cur.execute("COMMIT;")
                return tkt
            except Exception:
                cur.execute("ROLLBACK;")
                raise

    def prune_expired_records(
        self,
        retention_days: int = 30,
        dedup_retention_days: Optional[int] = None,
        ticket_retention_days: Optional[int] = None,
    ) -> int:
        """清理超过保留期的历史会话、审计记录、旧时间窗桶、过期防重键与终态工单，防止存储无限膨胀。

        dedup_retention_days 默认等于 retention_days；活跃（未过保留期）的防重键与未终结工单一律保留，
        因此不会削弱"跨窗口重放仍被拒绝"的既有语义。
        """
        now_ms = int(self._clock_fn() * 1000)
        cutoff_ms = now_ms - int(retention_days) * 86400 * 1000
        dedup_cutoff_ms = now_ms - int(
            retention_days if dedup_retention_days is None else dedup_retention_days
        ) * 86400 * 1000
        ticket_cutoff_ms = now_ms - int(
            retention_days if ticket_retention_days is None else ticket_retention_days
        ) * 86400 * 1000
        min_epoch = int((cutoff_ms / 1000.0) // self._window_seconds)
        dedup_min_epoch = int((dedup_cutoff_ms / 1000.0) // self._window_seconds)
        removed = 0
        if self._closed:
            return 0
        with self._local_lock:
            if self._closed:
                return 0
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE;")
            try:
                c1 = cur.execute(
                    "DELETE FROM shared_traces WHERE closed = 1 AND updated_at_ms < ?",
                    (cutoff_ms,),
                ).rowcount
                c2 = cur.execute(
                    "DELETE FROM shared_audit_queue WHERE created_at_ms < ?",
                    (cutoff_ms,),
                ).rowcount
                c3 = cur.execute(
                    "DELETE FROM shared_user_actions WHERE created_at_ms < ?",
                    (cutoff_ms,),
                ).rowcount
                c4 = cur.execute(
                    "DELETE FROM shared_budget_windows WHERE window_epoch < ?",
                    (min_epoch,),
                ).rowcount
                # 过期防重键（含幂等/实体/WRITE_IDEM）：按记录自身的窗口与时间双条件淘汰
                c5 = cur.execute(
                    """
                    DELETE FROM shared_dedup
                    WHERE created_at_ms < ? AND window_epoch < ?
                    """,
                    (dedup_cutoff_ms, dedup_min_epoch),
                ).rowcount
                # 终态工单（已核销/拒绝/过期）：仅清理已终结且陈旧的，绝不清理 PENDING/APPROVED/EXECUTING
                c6 = cur.execute(
                    """
                    DELETE FROM shared_review_tickets
                    WHERE status IN ('CONSUMED', 'REJECTED', 'EXPIRED')
                      AND updated_at_ms < ?
                    """,
                    (ticket_cutoff_ms,),
                ).rowcount
                removed = (
                    max(0, c1) + max(0, c2) + max(0, c3) + max(0, c4) + max(0, c5) + max(0, c6)
                )
                cur.execute("COMMIT;")
            except Exception:
                cur.execute("ROLLBACK;")
                raise
        return removed
