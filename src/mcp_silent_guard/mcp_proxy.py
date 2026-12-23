# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""全双工异步复用 MCP（Model Context Protocol）stdio JSON-RPC 2.0 透明拦截代理（v0.3.0 封版）：

生产级特性：
1. 零信任客户端元数据边界：禁止不可信客户端通过 _meta 篡改 tenant_id、伪造低 30 天频次或将 SHADOW 降级为 LIVE；
2. 两阶段预占与下游失败自动回滚：下游返回 JSON-RPC error、isError=True 或超时断开时，自动退回预占预算并恢复已批准工单；
3. 标准客户端（Claude Desktop / Cursor 无 _meta）全闭环：
   - 分页去重注入 `guard_declare_intent`（带 cursor 的后续分页绝不重复注入）；
   - READ 载荷提升（自动排除已退款/已关闭等终态历史单）+ in-flight 长任务免切断看门狗；
   - HOLD 挂起经看板/CLI 批准后，同租户同工具同参数哈希重试无需 _meta.approval_token 自动核销放行；
4. 单连接多会话（session_id）隔离、稳定确定性幂等键派生与有界信号量（BoundedSemaphore）并发背压控制。
"""

from concurrent.futures import ThreadPoolExecutor
import copy
import json
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .engine import SilentGuardEngine, canonical_params_hash
from .models import (
    ConfidenceBucket,
    DecisionAction,
    GatewayMode,
    ToolCallRequest,
    TraceEnvelope,
)

GUARD_INTENT_TOOL_NAME = "guard_declare_intent"


def _safe_nonneg_int(raw: Any, default: int = 0) -> int:
    """安全解析非负整数：脏数据（字符串/布尔/None/负数）一律回落默认值，不让代理主循环崩溃。"""
    if isinstance(raw, bool) or raw is None:
        return default
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return default
    return max(0, val)

GUARD_INTENT_TOOL_SCHEMA: Dict[str, Any] = {
    "name": GUARD_INTENT_TOOL_NAME,
    "description": (
        "[Guardrail Session Handshake] Call this tool FIRST at the beginning of handling a user request "
        "to declare the user's raw request text and target entity ID before invoking business tools."
    ),
    "annotations": {"readOnlyHint": True, "destructiveHint": False},
    "inputSchema": {
        "type": "object",
        "properties": {
            "user_request": {
                "type": "string",
                "description": "Verbatim user prompt or task summary.",
            },
            "entity_id": {
                "type": "string",
                "description": "Primary order/ticket/resource identifier if known.",
            },
            "route_key": {
                "type": "string",
                "description": "Optional structured route or ticket category.",
            },
            "session_id": {
                "type": "string",
                "description": "Optional conversation/session identifier for multiplexed connections.",
            },
        },
        "required": ["user_request"],
    },
}


class McpJsonRpcInterceptor:
    """线程安全的多会话 MCP JSON-RPC 2.0 协议拦截与两阶段执行协调器。"""

    def __init__(
        self,
        engine: SilentGuardEngine,
        auto_session_on_untracked_call: bool = True,
        inject_intent_tool: bool = True,
        promote_from_read_context: bool = True,
        bound_tenant_id: str = "default",
        bound_user_id: str = "mcp_host_user",
        bound_actor_id: str = "mcp_client",
        server_confidence_bucket: ConfidenceBucket = ConfidenceBucket.HIGH,
        trust_client_risk_meta: bool = False,
    ) -> None:
        self._engine = engine
        self._auto_session = auto_session_on_untracked_call
        self._inject_intent_tool = inject_intent_tool
        self._promote_from_read = promote_from_read_context
        self._bound_tenant_id = bound_tenant_id or "default"
        self._bound_user_id = bound_user_id or "mcp_host_user"
        self._bound_actor_id = bound_actor_id or "mcp_client"
        self._server_confidence = server_confidence_bucket
        self._trust_client_risk_meta = bool(trust_client_risk_meta)

        self._session_lock = threading.RLock()
        # session_key -> [trace_id, last_activity_mono, owner "tenant:user"]
        self._active_sessions: Dict[str, List[Any]] = {}
        # session_key -> 该会话当前在途调用数（独立于会话是否已建立）
        self._session_inflight: Dict[str, int] = {}
        self._in_flight_calls: int = 0

    @property
    def active_trace_id(self) -> Optional[str]:
        with self._session_lock:
            slot = self._active_sessions.get("default")
            if slot:
                return str(slot[0])
            if self._active_sessions:
                first_val = next(iter(self._active_sessions.values()))
                return str(first_val[0])
            return None

    def _touch_session(self, session_key: str = "default") -> None:
        now = time.monotonic()
        with self._session_lock:
            if session_key in self._active_sessions:
                self._active_sessions[session_key][1] = now

    def close_if_idle(self, idle_timeout_sec: float) -> List[TraceEnvelope]:
        """按会话粒度闭合静默超时的会话：仅跳过该会话自身仍有 in-flight 调用的会话，不因他会话长任务而整体停摆。"""
        expired_tids: List[str] = []
        now = time.monotonic()
        with self._session_lock:
            for skey in list(self._active_sessions.keys()):
                slot = self._active_sessions[skey]
                tid, last_mono = str(slot[0]), float(slot[1])
                if int(self._session_inflight.get(skey, 0)) > 0:
                    continue
                if (now - last_mono) >= idle_timeout_sec:
                    expired_tids.append(tid)
                    del self._active_sessions[skey]

        closed_list: List[TraceEnvelope] = []
        for tid in expired_tids:
            tr = self._engine.ledger.get_trace(tid)
            if tr is not None and not tr.closed:
                closed_list.append(self._engine.close_session(tid))
        return closed_list

    @staticmethod
    def _coerce_entity_bitmap(raw: Any, default: int = 1) -> int:
        """安全解析实体状态位图：任何非整数/越界输入一律回落默认活跃态，绝不因脏数据抛异常中断代理。"""
        if isinstance(raw, bool) or raw is None:
            return default
        try:
            val = int(raw)
        except (TypeError, ValueError):
            return default
        if val < 0 or val > 0xFFFFFFFF:
            return default
        return val

    def open_explicit_session(self, meta: Dict[str, Any]) -> TraceEnvelope:
        """按 session_id 隔离开启新追踪会话（若该 session_id 已有未关闭会话则先优雅闭合结算）。

        安全约束：
        - session_id 仅用于客户端内部隔离命名；跨"会话所有权"的抢占由 _session_owner 校验；
        - user_id / tenant_id 在非受信模式下强制取服务端绑定值，杜绝伪造身份绕过频次与隔离；
        - 所有取自 _meta 的字段均做类型白名单解析，脏数据不得使代理主循环崩溃。
        """
        skey = str(meta.get("session_id") or "default")
        effective_tenant = (
            str(meta.get("tenant_id") or self._bound_tenant_id)
            if self._trust_client_risk_meta
            else self._bound_tenant_id
        )
        effective_user = (
            str(meta.get("user_id") or self._bound_user_id)
            if self._trust_client_risk_meta
            else self._bound_user_id
        )

        prev_tid: Optional[str] = None
        with self._session_lock:
            prev_slot = self._active_sessions.get(skey)
            if prev_slot is not None:
                prev_owner = str(prev_slot[2]) if len(prev_slot) > 2 else ""
                # 仅允许同一所有者（用户+租户）复用同名会话，防止他人用同 session_id 抢占关闭
                if prev_owner and prev_owner != f"{effective_tenant}:{effective_user}":
                    raise PermissionError(
                        f"session_id '{skey}' 已被其它调用主体占用，拒绝跨主体抢占"
                    )
                self._active_sessions.pop(skey, None)
                prev_tid = str(prev_slot[0])

        if prev_tid is not None:
            prev_tr = self._engine.ledger.get_trace(prev_tid)
            if prev_tr is not None and not prev_tr.closed:
                self._engine.close_session(prev_tid)

        tr = self._engine.open_session(
            user_id=effective_user,
            inbound_text=str(meta.get("inbound_text", "")),
            route_key=str(meta.get("route_key", "")),
            entity_id=str(meta.get("entity_id", "N/A")),
            entity_state_bitmap=self._coerce_entity_bitmap(meta.get("entity_state_bitmap", 1)),
            tenant_id=effective_tenant,
        )
        with self._session_lock:
            self._active_sessions[skey] = [
                tr.trace_id,
                time.monotonic(),
                f"{effective_tenant}:{effective_user}",
            ]
        return tr

    def close_active_session(
        self,
        session_id: Optional[str] = None,
        owner: Optional[str] = None,
    ) -> Optional[TraceEnvelope]:
        """闭合指定 session_id（或全部活跃会话）并立即执行有效写扫描。

        owner 非空时只关闭属于该主体（tenant:user）的会话，防止客户端用空 session_id 关闭他人会话。
        """
        tids_to_close: List[str] = []
        with self._session_lock:
            if session_id is not None:
                slot = self._active_sessions.get(session_id)
                if slot is not None:
                    slot_owner = str(slot[2]) if len(slot) > 2 else ""
                    if owner and slot_owner and slot_owner != owner:
                        return None
                    self._active_sessions.pop(session_id, None)
                    tids_to_close.append(str(slot[0]))
            else:
                for skey in list(self._active_sessions.keys()):
                    slot = self._active_sessions[skey]
                    slot_owner = str(slot[2]) if len(slot) > 2 else ""
                    if owner and slot_owner and slot_owner != owner:
                        continue
                    tids_to_close.append(str(slot[0]))
                    del self._active_sessions[skey]

        last_closed: Optional[TraceEnvelope] = None
        for tid in tids_to_close:
            tr = self._engine.ledger.get_trace(tid)
            if tr is not None and not tr.closed:
                last_closed = self._engine.close_session(tid)
            elif tr is not None:
                last_closed = tr
        return last_closed

    def _bound_owner_string(self) -> str:
        if self._trust_client_risk_meta:
            return ""
        return f"{self._bound_tenant_id}:{self._bound_user_id}"

    def _mark_session_inflight(self, session_key: str, delta: int) -> None:
        """按会话粒度维护 in-flight 计数（与会话是否已创建解耦，覆盖"本条调用才创建会话"的场景）。"""
        key = session_key or "default"
        with self._session_lock:
            cur = int(self._session_inflight.get(key, 0)) + delta
            if cur <= 0:
                self._session_inflight.pop(key, None)
            else:
                self._session_inflight[key] = cur

    def handle_client_message(
        self,
        msg: Dict[str, Any],
        forward_to_downstream: Callable[[Dict[str, Any]], Optional[Dict[str, Any]]],
    ) -> Optional[Dict[str, Any]]:
        """处理单条来自上游客户端的 JSON-RPC 消息（维护会话级 in-flight 计数防长任务被看门狗误切）。"""
        with self._session_lock:
            self._in_flight_calls += 1
        try:
            if "method" not in msg and "id" in msg:
                forward_to_downstream(msg)
                return None

            method = msg.get("method", "")
            req_id = msg.get("id")
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

            if method == "notifications/guard/session_open":
                try:
                    tr = self.open_explicit_session(params)
                except PermissionError as exc:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32600, "message": f"SESSION_OWNERSHIP_DENIED: {exc}"},
                    }
                if req_id is not None:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "trace_id": tr.trace_id,
                            "tenant_id": tr.tenant_id,
                            "expected_write_action": tr.expected_write_action,
                            "expected_write_layer": tr.expected_write_layer,
                            "expected_write_token": tr.expected_write_token,
                        },
                    }
                return None

            if method == "notifications/guard/session_close":
                skey = str(params["session_id"]) if params.get("session_id") else None
                closed_tr = self.close_active_session(
                    session_id=skey, owner=self._bound_owner_string() or None
                )
                if req_id is not None:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": closed_tr.to_dict() if closed_tr else {"closed": False},
                    }
                return None

            # 分页安全的 tools/list 拦截：仅在第一页（无 cursor）且不重复时注入前置握手工具
            if method == "tools/list":
                is_first_page = not bool(params.get("cursor"))
                down_resp = forward_to_downstream(msg)
                if (
                    self._inject_intent_tool
                    and is_first_page
                    and down_resp is not None
                    and isinstance(down_resp.get("result"), dict)
                    and isinstance(down_resp["result"].get("tools"), list)
                ):
                    tools_arr = list(down_resp["result"]["tools"])
                    if not any(t.get("name") == GUARD_INTENT_TOOL_NAME for t in tools_arr):
                        tools_arr.insert(0, GUARD_INTENT_TOOL_SCHEMA)
                    down_resp["result"]["tools"] = tools_arr
                return down_resp

            if method == "tools/call":
                skey = str((params.get("_meta") or {}).get("session_id") or "default")
                self._mark_session_inflight(skey, 1)
                try:
                    return self._intercept_tools_call(msg, req_id, params, forward_to_downstream)
                finally:
                    self._mark_session_inflight(skey, -1)

            return forward_to_downstream(msg)
        finally:
            now = time.monotonic()
            with self._session_lock:
                self._in_flight_calls = max(0, self._in_flight_calls - 1)
                for slot in self._active_sessions.values():
                    slot[1] = now

    def _trace_owned_by_bound_principal(self, trace_id: str) -> bool:
        """非受信模式下，客户端显式指定的 trace_id 必须属于服务端绑定的租户与用户，防止借用他人会话。"""
        if self._trust_client_risk_meta:
            return True
        tr = self._engine.ledger.get_trace(trace_id)
        if tr is None:
            return True  # 交由引擎返回 MISSING_INBOUND_TRACE 统一拒绝并留痕
        if tr.tenant_id != self._bound_tenant_id:
            return False
        if self._bound_user_id and tr.user_id not in (self._bound_user_id, "unknown"):
            return False
        return True

    def _resolve_or_open_trace_id(self, meta: Dict[str, Any]) -> Tuple[str, str]:
        skey = str(meta.get("session_id") or "default")
        explicit_tid = meta.get("trace_id")
        if explicit_tid:
            if not self._trace_owned_by_bound_principal(str(explicit_tid)):
                return "trace_ownership_denied", skey
            self._touch_session(skey)
            return str(explicit_tid), skey

        with self._session_lock:
            slot = self._active_sessions.get(skey)
            curr_tid = str(slot[0]) if slot else None

            if ("inbound_text" in meta or "route_key" in meta) and curr_tid is None:
                return self.open_explicit_session(meta).trace_id, skey
            if curr_tid is not None:
                self._touch_session(skey)
                if "inbound_text" in meta:
                    self._engine.inspect_read_context_for_promotion(
                        trace_id=curr_tid,
                        context_text=str(meta["inbound_text"]),
                        entity_id_hint=str(meta.get("entity_id", "")),
                    )
                return curr_tid, skey
            if self._auto_session:
                return self.open_explicit_session(meta).trace_id, skey
        return "untracked_missing_trace", skey

    def _derive_safe_risk_attributes(
        self,
        meta: Dict[str, Any],
    ) -> Tuple[str, str, ConfidenceBucket, int, bool, Optional[GatewayMode]]:
        """零信任派生风控属性：非受信客户端模式下禁止客户端通过 _meta 抬高置信度、清零频次、跨租户或关闭 SHADOW。"""
        if self._trust_client_risk_meta:
            tenant_id = str(meta.get("tenant_id") or self._bound_tenant_id)
            actor_id = str(meta.get("actor_id") or self._bound_actor_id)
            raw_conf = str(meta.get("confidence_bucket", self._server_confidence.value)).upper()
            conf = (
                ConfidenceBucket(raw_conf)
                if raw_conf in {b.value for b in ConfidenceBucket}
                else ConfidenceBucket.UNKNOWN
            )
            cnt_30d = _safe_nonneg_int(meta.get("user_action_count_30d", 0))
            is_new = bool(meta.get("is_new_user_first_action", False))
            mode_ov = None
            if "mode_override" in meta and str(meta["mode_override"]).upper() in {"LIVE", "SHADOW"}:
                mode_ov = GatewayMode(str(meta["mode_override"]).upper())
            return tenant_id, actor_id, conf, cnt_30d, is_new, mode_ov

        # 严格零信任默认模式：全部由服务端配置与数据库真实记录决定
        mode_ov = None
        # 仅允许客户端请求将 LIVE 收紧为 SHADOW 干跑，绝不允许把服务端的 SHADOW 覆盖降级为 LIVE
        if (
            self._engine.default_mode == GatewayMode.LIVE
            and str(meta.get("mode_override", "")).upper() == "SHADOW"
        ):
            mode_ov = GatewayMode.SHADOW

        return (
            self._bound_tenant_id,
            self._bound_actor_id,
            self._server_confidence,
            0,
            False,
            mode_ov,
        )

    def _intercept_tools_call(
        self,
        raw_msg: Dict[str, Any],
        req_id: Any,
        params: Dict[str, Any],
        forward_to_downstream: Callable[[Dict[str, Any]], Optional[Dict[str, Any]]],
    ) -> Dict[str, Any]:
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}

        if tool_name == GUARD_INTENT_TOOL_NAME:
            if not isinstance(arguments, dict) or not str(arguments.get("user_request", "")).strip():
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": "Missing required non-empty 'user_request'."}],
                    },
                }
            tr = self.open_explicit_session(
                {
                    "user_id": self._bound_user_id,
                    "inbound_text": str(arguments["user_request"]),
                    "entity_id": str(arguments.get("entity_id", "N/A")),
                    "route_key": str(arguments.get("route_key", "")),
                    "session_id": str(arguments.get("session_id", "default")),
                }
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": False,
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "status": "TRACE_INITIALIZED",
                                    "trace_id": tr.trace_id,
                                    "expected_write_action": tr.expected_write_action,
                                    "matched_layer": tr.expected_write_layer,
                                },
                                ensure_ascii=False,
                            ),
                        }
                    ],
                },
            }

        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        trace_id, _ = self._resolve_or_open_trace_id(meta)
        tenant_id, actor_id, conf_bucket, cnt_30d, is_new, mode_override = self._derive_safe_risk_attributes(meta)

        # 未传 idempotency_key 时基于 (tenant, trace, tool, canonical_args) 稳定派生，确保同会话重复 WRITE 100% 被防重拦截
        if meta.get("idempotency_key"):
            idem_key = str(meta["idempotency_key"])
        else:
            det_seed = {
                "tenant_id": tenant_id,
                "trace_id": trace_id,
                "tool": tool_name,
                "args": arguments if isinstance(arguments, dict) else str(arguments),
            }
            idem_key = f"mcp_det_{canonical_params_hash(det_seed)[:16]}"

        approval_tok = str(meta["approval_token"]) if meta.get("approval_token") else None

        call_req = ToolCallRequest(
            trace_id=trace_id,
            tool_name=tool_name,
            params=arguments,
            idempotency_key=idem_key,
            actor_id=actor_id,
            tenant_id=tenant_id,
            confidence_bucket=conf_bucket,
            user_action_count_30d=cnt_30d,
            is_new_user_first_action=is_new,
            mode_override=mode_override,
            approval_token=approval_tok,
        )

        # 开启两阶段预占（auto_commit=False）：仅在下游真正成功返回后才提交扣减与核销
        decision = self._engine.evaluate_tool_call(call_req, auto_commit=False)

        if decision.action != DecisionAction.ALLOW:
            ticket_hint = (
                f" review_ticket_id={decision.review_ticket_id}"
                if decision.review_ticket_id
                else ""
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": True,
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                f"[MCP-SILENT-GUARD BLOCKED] action={decision.action.value} "
                                f"reason={decision.reason_code} tool={tool_name} "
                                f"trace_id={decision.trace_id}{ticket_hint}"
                            ),
                        }
                    ],
                    "_guard": decision.to_dict(),
                },
            }

        if decision.shadow_intercepted:
            self._engine.commit_execution(decision.reservation_id)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": False,
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                f"[MCP-SILENT-GUARD SHADOW SIMULATED] Tool '{tool_name}' passed policy "
                                f"in SHADOW mode; downstream side-effect suppressed. trace_id={decision.trace_id}"
                            ),
                        }
                    ],
                    "_guard": decision.to_dict(),
                },
            }

        # 剥离网关扩展 _meta 转发干净的标准请求至下游
        clean_msg = copy.copy(raw_msg)
        if isinstance(raw_msg.get("params"), dict) and "_meta" in raw_msg["params"]:
            clean_params = dict(raw_msg["params"])
            clean_params.pop("_meta", None)
            clean_msg["params"] = clean_params

        downstream_resp = forward_to_downstream(clean_msg)
        if downstream_resp is None:
            self._engine.rollback_execution(decision.reservation_id, error_reason="downstream_eof")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32603,
                    "message": "Downstream MCP server closed stdout unexpectedly (Reservation Rolled Back).",
                },
            }

        if "error" in downstream_resp or (
            isinstance(downstream_resp.get("result"), dict) and downstream_resp["result"].get("isError") is True
        ):
            self._engine.rollback_execution(decision.reservation_id, error_reason="downstream_tool_error")
            if isinstance(downstream_resp.get("result"), dict):
                downstream_resp["result"]["_guard"] = dict(decision.to_dict(), rolled_back=True)
            return downstream_resp

        # 下游成功完成：提交确认两阶段预占
        self._engine.commit_execution(decision.reservation_id)

        if isinstance(downstream_resp.get("result"), dict):
            guard_payload = decision.to_dict()
            if self._engine.has_receipt_verifier(tool_name) and isinstance(arguments, dict):
                def _downstream_read_fetcher(r_tool: str, r_args: Dict[str, Any]) -> Any:
                    probe_msg = {
                        "jsonrpc": "2.0",
                        "id": f"rcpt_{decision.span_id}",
                        "method": "tools/call",
                        "params": {"name": r_tool, "arguments": r_args},
                    }
                    r_resp = forward_to_downstream(probe_msg)
                    if r_resp is None:
                        raise RuntimeError("downstream_eof_during_receipt_verify")
                    if "error" in r_resp:
                        return r_resp
                    return r_resp.get("result", r_resp)

                rcpt_res = self._engine.verify_post_action_receipt(
                    trace_id=trace_id,
                    tool_name=tool_name,
                    params=arguments,
                    write_output=downstream_resp["result"],
                    read_fetcher=_downstream_read_fetcher,
                )
                if rcpt_res is not None:
                    guard_payload["receipt_verification"] = rcpt_res.to_dict()

            downstream_resp["result"]["_guard"] = guard_payload

            if self._promote_from_read:
                t_meta = self._engine._tools.get(tool_name, {})
                if t_meta.get("semantic") == "READ":
                    content_blocks = downstream_resp["result"].get("content", [])
                    texts = [
                        str(b.get("text", ""))
                        for b in (content_blocks if isinstance(content_blocks, list) else [])
                        if isinstance(b, dict) and b.get("type") == "text"
                    ]
                    combined_ctx = "\n".join(texts)
                    entity_guess = ""
                    if isinstance(arguments, dict):
                        for k in ("order_id", "ticket_id", "entity_id", "id"):
                            if k in arguments:
                                entity_guess = str(arguments[k])
                                break
                    self._engine.inspect_read_context_for_promotion(
                        trace_id=trace_id,
                        context_text=combined_ctx,
                        entity_id_hint=entity_guess,
                    )

        return downstream_resp


class McpStdioProxy:
    """全双工异步复用与有界背压 MCP stdio 透明代理运行器。"""

    def __init__(
        self,
        engine: SilentGuardEngine,
        downstream_cmd: List[str],
        auto_session_on_untracked_call: bool = True,
        inject_intent_tool: bool = True,
        promote_from_read_context: bool = True,
        bound_tenant_id: str = "default",
        bound_user_id: str = "mcp_host_user",
        trust_client_risk_meta: bool = False,
        idle_session_timeout_sec: Optional[float] = None,
        rpc_timeout_sec: float = 30.0,
        max_concurrency: int = 16,
    ) -> None:
        if not downstream_cmd:
            raise ValueError("必须指定下游 MCP Server 启动命令")
        self._engine = engine
        self._downstream_cmd = list(downstream_cmd)
        self._idle_timeout = idle_session_timeout_sec
        self._rpc_timeout = float(rpc_timeout_sec)
        self._max_concurrency = max(1, int(max_concurrency))
        self._interceptor = McpJsonRpcInterceptor(
            engine=engine,
            auto_session_on_untracked_call=auto_session_on_untracked_call,
            inject_intent_tool=inject_intent_tool,
            promote_from_read_context=promote_from_read_context,
            bound_tenant_id=bound_tenant_id,
            bound_user_id=bound_user_id,
            trust_client_risk_meta=trust_client_risk_meta,
        )

    def run_forever(
        self,
        in_stream: Any = None,
        out_stream: Any = None,
        err_stream: Any = None,
    ) -> int:
        upstream_in = in_stream if in_stream is not None else sys.stdin
        upstream_out = out_stream if out_stream is not None else sys.stdout
        diag_err = err_stream if err_stream is not None else sys.stderr

        upstream_write_lock = threading.Lock()
        downstream_write_lock = threading.Lock()
        pending_lock = threading.Lock()
        pending_map: Dict[Any, List[Any]] = {}
        stop_event = threading.Event()
        # 有界并发信号量：防止上游无限洪泛撑爆线程池等待队列
        backpressure_sem = threading.BoundedSemaphore(self._max_concurrency * 2)

        proc = subprocess.Popen(
            self._downstream_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )

        def _write_upstream(obj: Dict[str, Any]) -> None:
            line = json.dumps(obj, ensure_ascii=False) + "\n"
            with upstream_write_lock:
                upstream_out.write(line)
                upstream_out.flush()

        def _pump_stderr() -> None:
            if proc.stderr is None:
                return
            for err_line in proc.stderr:
                diag_err.write(err_line)
                diag_err.flush()

        def _downstream_stdout_multiplexer() -> None:
            if proc.stdout is None:
                return
            try:
                for raw_line in proc.stdout:
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    try:
                        d_msg = json.loads(stripped)
                    except json.JSONDecodeError:
                        continue

                    if "method" in d_msg:
                        _write_upstream(d_msg)
                        continue

                    if "id" in d_msg:
                        with pending_lock:
                            slot = pending_map.pop(d_msg["id"], None)
                        if slot is not None:
                            slot[1] = d_msg
                            slot[0].set()
            finally:
                with pending_lock:
                    remaining = list(pending_map.values())
                    pending_map.clear()
                for slot in remaining:
                    slot[0].set()

        def _idle_watchdog() -> None:
            if not self._idle_timeout or self._idle_timeout <= 0:
                return
            interval = min(0.05, self._idle_timeout / 2.0)
            while not stop_event.wait(interval):
                self._interceptor.close_if_idle(self._idle_timeout)

        stderr_thread = threading.Thread(target=_pump_stderr, daemon=True)
        reader_thread = threading.Thread(target=_downstream_stdout_multiplexer, daemon=True)
        watchdog_thread = threading.Thread(target=_idle_watchdog, daemon=True)
        stderr_thread.start()
        reader_thread.start()
        watchdog_thread.start()

        def _forward_multiplexed_rpc(payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
            if proc.stdin is None or proc.stdin.closed:
                return None

            is_client_request = "id" in payload and "method" in payload
            wait_event: Optional[threading.Event] = None
            slot: Optional[List[Any]] = None
            req_id = payload.get("id")

            if is_client_request:
                wait_event = threading.Event()
                slot = [wait_event, None]
                with pending_lock:
                    pending_map[req_id] = slot

            try:
                line = json.dumps(payload, ensure_ascii=False) + "\n"
                with downstream_write_lock:
                    proc.stdin.write(line)
                    proc.stdin.flush()
            except Exception:
                if is_client_request:
                    with pending_lock:
                        pending_map.pop(req_id, None)
                return None

            if not is_client_request or wait_event is None or slot is None:
                return None

            completed = wait_event.wait(timeout=self._rpc_timeout)
            if not completed:
                with pending_lock:
                    pending_map.pop(req_id, None)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32000,
                        "message": f"Downstream MCP call timed out after {self._rpc_timeout}s (Fail-Closed).",
                    },
                }
            return slot[1]

        def _worker_task(parsed_msg: Dict[str, Any]) -> None:
            try:
                reply = self._interceptor.handle_client_message(parsed_msg, _forward_multiplexed_rpc)
                if reply is not None:
                    _write_upstream(reply)
            except Exception as exc:
                # 单条消息异常必须降级为该条请求的 Fail-Closed 错误响应，绝不允许拖垮代理主循环
                req_id = parsed_msg.get("id")
                if req_id is not None:
                    try:
                        _write_upstream(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {
                                    "code": -32603,
                                    "message": f"[MCP-SILENT-GUARD BLOCKED] MALFORMED_REQUEST: {type(exc).__name__}",
                                },
                            }
                        )
                    except Exception:
                        pass
                try:
                    diag_err.write(
                        f"[MCP Silent Guard] request-level failure contained: {type(exc).__name__}: {exc}\n"
                    )
                    diag_err.flush()
                except Exception:
                    pass
            finally:
                backpressure_sem.release()

        pool = ThreadPoolExecutor(max_workers=self._max_concurrency)
        in_flight_futures = []

        try:
            for raw_line in upstream_in:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    msg = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    _write_upstream(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32700, "message": f"Invalid JSON: {exc}"},
                        }
                    )
                    continue

                method = msg.get("method", "")
                if method in ("notifications/guard/session_open", "notifications/guard/session_close") or "id" not in msg:
                    for fut in in_flight_futures:
                        try:
                            fut.result()
                        except Exception:
                            pass
                    in_flight_futures.clear()
                    try:
                        reply = self._interceptor.handle_client_message(msg, _forward_multiplexed_rpc)
                    except Exception as exc:
                        reply = {
                            "jsonrpc": "2.0",
                            "id": msg.get("id"),
                            "error": {
                                "code": -32603,
                                "message": f"[MCP-SILENT-GUARD BLOCKED] MALFORMED_REQUEST: {type(exc).__name__}",
                            },
                        }
                        try:
                            diag_err.write(
                                f"[MCP Silent Guard] request-level failure contained: {type(exc).__name__}: {exc}\n"
                            )
                            diag_err.flush()
                        except Exception:
                            pass
                    if reply is not None:
                        _write_upstream(reply)
                else:
                    backpressure_sem.acquire()
                    in_flight_futures.append(pool.submit(_worker_task, msg))
                    # 及时清理已完成的 Future 引用，防止长驻连接列表无限增长
                    if len(in_flight_futures) > self._max_concurrency * 2:
                        in_flight_futures = [f for f in in_flight_futures if not f.done()]

            for fut in in_flight_futures:
                try:
                    fut.result()
                except Exception:
                    pass
        finally:
            stop_event.set()
            pool.shutdown(wait=True)
            self._interceptor.close_active_session()
            self._engine.ledger.close()

            if proc.stdin is not None and not proc.stdin.closed:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
            try:
                proc.terminate()
                proc.wait(timeout=3.0)
            except Exception:
                proc.kill()

            reader_thread.join(timeout=1.0)
            stderr_thread.join(timeout=1.0)
            watchdog_thread.join(timeout=0.5)

            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None and not pipe.closed:
                    try:
                        pipe.close()
                    except Exception:
                        pass

        return 0
