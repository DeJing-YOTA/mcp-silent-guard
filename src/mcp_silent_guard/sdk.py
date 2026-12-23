# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""Python 原生 SDK 接入层（v0.3.0）：
支持上下文会话管理 GuardSession、@guard_tool 同步/异步装饰器，以及下游函数抛异常时的两阶段预算与审批令牌自动回滚。
"""

import contextvars
import functools
import inspect
import json
from typing import Any, Callable, Dict, Optional

from .engine import SilentGuardEngine, canonical_params_hash
from .models import (
    ConfidenceBucket,
    DecisionAction,
    GatewayDecision,
    GatewayMode,
    ToolCallRequest,
    TraceEnvelope,
)


_ACTIVE_SESSION: contextvars.ContextVar[Optional["GuardSession"]] = contextvars.ContextVar(
    "_mcp_silent_guard_active_session",
    default=None,
)


class GuardBlockedError(PermissionError):
    """当工具调用被网关确定性拒绝或挂起人工复核时抛出的结构化异常（携带 review_ticket_id）。"""

    def __init__(self, decision: GatewayDecision) -> None:
        self.decision = decision
        ticket_part = f", review_ticket_id={decision.review_ticket_id}" if decision.review_ticket_id else ""
        super().__init__(
            f"[MCP-Silent-Guard] Call blocked: action={decision.action.value}, "
            f"reason={decision.reason_code}, trace_id={decision.trace_id}{ticket_part}"
        )


class GuardSession:
    """会话级守护上下文管理器：入站自动计算预期写基线，退出自动捕获空 Trace 沉默规避。"""

    def __init__(
        self,
        engine: SilentGuardEngine,
        user_id: str,
        inbound_text: str = "",
        route_key: str = "",
        entity_id: str = "N/A",
        entity_state_bitmap: int = 0b01,
        actor_id: str = "sdk_agent",
        tenant_id: str = "default",
        confidence_bucket: ConfidenceBucket = ConfidenceBucket.HIGH,
        user_action_count_30d: int = 0,
        is_new_user_first_action: bool = False,
        mode_override: Optional[GatewayMode] = None,
        on_silent_evasion: Optional[Callable[[TraceEnvelope], None]] = None,
        on_unverified_outcome: Optional[Callable[[TraceEnvelope], None]] = None,
        read_tool_dispatcher: Optional[Callable[[str, Dict[str, Any]], Any]] = None,
    ) -> None:
        self.engine = engine
        self.user_id = user_id
        self.inbound_text = inbound_text
        self.route_key = route_key
        self.entity_id = entity_id
        self.entity_state_bitmap = entity_state_bitmap
        self.actor_id = actor_id
        self.tenant_id = tenant_id or "default"
        self.confidence_bucket = confidence_bucket
        self.user_action_count_30d = user_action_count_30d
        self.is_new_user_first_action = is_new_user_first_action
        self.mode_override = mode_override
        self.on_silent_evasion = on_silent_evasion
        self.on_unverified_outcome = on_unverified_outcome
        self.read_tool_dispatcher = read_tool_dispatcher

        self.trace: Optional[TraceEnvelope] = None
        self._ctx_token: Optional[contextvars.Token] = None

    @property
    def trace_id(self) -> str:
        if self.trace is None:
            raise RuntimeError("GuardSession 尚未开启")
        return self.trace.trace_id

    def __enter__(self) -> "GuardSession":
        self.trace = self.engine.open_session(
            user_id=self.user_id,
            inbound_text=self.inbound_text,
            route_key=self.route_key,
            entity_id=self.entity_id,
            entity_state_bitmap=self.entity_state_bitmap,
            tenant_id=self.tenant_id,
        )
        self._ctx_token = _ACTIVE_SESSION.set(self)
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if self._ctx_token is not None:
            _ACTIVE_SESSION.reset(self._ctx_token)
            self._ctx_token = None
        if self.trace is not None and not self.trace.closed:
            closed_tr = self.engine.close_session(self.trace.trace_id)
            self.trace = closed_tr
            if closed_tr.silent_evasion_detected and self.on_silent_evasion is not None:
                self.on_silent_evasion(closed_tr)
            if closed_tr.unverified_outcome_detected and self.on_unverified_outcome is not None:
                self.on_unverified_outcome(closed_tr)

    def _derive_idem_key(self, tool_name: str, params: Dict[str, Any], explicit: Optional[str]) -> str:
        if explicit:
            return explicit
        assert self.trace is not None
        seed = {
            "tenant_id": self.tenant_id,
            "trace_id": self.trace.trace_id,
            "tool": tool_name,
            "params": params,
        }
        return f"sdk_det_{canonical_params_hash(seed)[:16]}"

    def call_tool(
        self,
        tool_name: str,
        params: Dict[str, Any],
        fn: Optional[Callable[..., Any]] = None,
        idempotency_key: Optional[str] = None,
        approval_token: Optional[str] = None,
        raise_on_block: bool = True,
    ) -> Any:
        """在当前会话内通过网关两阶段裁决执行目标函数；若目标函数抛出异常，自动回滚预算与审批令牌。"""
        if self.trace is None:
            raise RuntimeError("必须在 with GuardSession(...) 上下文内调用工具")

        idem = self._derive_idem_key(tool_name, params, idempotency_key)
        req = ToolCallRequest(
            trace_id=self.trace.trace_id,
            tool_name=tool_name,
            params=params,
            idempotency_key=idem,
            actor_id=self.actor_id,
            tenant_id=self.tenant_id,
            confidence_bucket=self.confidence_bucket,
            user_action_count_30d=self.user_action_count_30d,
            is_new_user_first_action=self.is_new_user_first_action,
            mode_override=self.mode_override,
            approval_token=approval_token,
        )
        decision = self.engine.evaluate_tool_call(req, auto_commit=(fn is None))

        if decision.action != DecisionAction.ALLOW:
            if raise_on_block:
                raise GuardBlockedError(decision)
            return {
                "ok": False,
                "blocked": True,
                "decision": decision.to_dict(),
            }

        if decision.shadow_intercepted:
            if decision.reservation_id:
                self.engine.commit_execution(decision.reservation_id)
            return {
                "ok": True,
                "shadow_simulated": True,
                "decision": decision.to_dict(),
            }

        if fn is not None:
            try:
                res = fn(**params)
            except Exception as exc:
                self.engine.rollback_execution(decision.reservation_id, error_reason=type(exc).__name__)
                raise
            self.engine.commit_execution(decision.reservation_id)
            if self._is_read_tool(tool_name):
                ctx_str = (
                    json.dumps(res, ensure_ascii=False)
                    if isinstance(res, (dict, list))
                    else str(res)
                )
                self.engine.inspect_read_context_for_promotion(
                    trace_id=self.trace.trace_id,
                    context_text=ctx_str,
                    entity_state_bitmap=self.entity_state_bitmap,
                )
            elif self.engine.has_receipt_verifier(tool_name):
                self.engine.verify_post_action_receipt(
                    trace_id=self.trace.trace_id,
                    tool_name=tool_name,
                    params=params,
                    write_output=res,
                    read_fetcher=self.read_tool_dispatcher,
                )
            return res
        return {"ok": True, "decision": decision.to_dict()}

    def _is_read_tool(self, tool_name: str) -> bool:
        meta = self.engine._tools.get(tool_name)
        return bool(meta and meta.get("semantic") == "READ")


def guard_tool(
    tool_name: Optional[str] = None,
    raise_on_block: bool = True,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """装饰普通 Python 工具函数（支持同步与 async 函数），自动绑定当前活跃 GuardSession 执行两阶段保护。"""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        reg_name = tool_name or func.__name__
        sig = inspect.signature(func)

        def _bind_params(args: tuple, kwargs: dict) -> Dict[str, Any]:
            bound = sig.bind_partial(*args, **kwargs)
            bound.apply_defaults()
            return dict(bound.arguments)

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                approval_tok = kwargs.pop("_approval_token", None)
                idem_override = kwargs.pop("_idempotency_key", None)
                session = _ACTIVE_SESSION.get()
                if session is None or session.trace is None:
                    raise RuntimeError(
                        f"调用受保护工具 '{reg_name}' 失败：未检测到活跃的 GuardSession（Fail-Closed 拒绝）"
                    )
                params = _bind_params(args, kwargs)
                idem = session._derive_idem_key(reg_name, params, idem_override)
                req = ToolCallRequest(
                    trace_id=session.trace.trace_id,
                    tool_name=reg_name,
                    params=params,
                    idempotency_key=idem,
                    actor_id=session.actor_id,
                    tenant_id=session.tenant_id,
                    confidence_bucket=session.confidence_bucket,
                    user_action_count_30d=session.user_action_count_30d,
                    is_new_user_first_action=session.is_new_user_first_action,
                    mode_override=session.mode_override,
                    approval_token=approval_tok,
                )
                decision = session.engine.evaluate_tool_call(req, auto_commit=False)
                if decision.action != DecisionAction.ALLOW:
                    if raise_on_block:
                        raise GuardBlockedError(decision)
                    return {"ok": False, "blocked": True, "decision": decision.to_dict()}
                if decision.shadow_intercepted:
                    session.engine.commit_execution(decision.reservation_id)
                    return {"ok": True, "shadow_simulated": True, "decision": decision.to_dict()}
                try:
                    res = await func(*args, **kwargs)
                except Exception as exc:
                    session.engine.rollback_execution(decision.reservation_id, error_reason=type(exc).__name__)
                    raise
                session.engine.commit_execution(decision.reservation_id)
                if session._is_read_tool(reg_name):
                    ctx_str = (
                        json.dumps(res, ensure_ascii=False)
                        if isinstance(res, (dict, list))
                        else str(res)
                    )
                    session.engine.inspect_read_context_for_promotion(
                        trace_id=session.trace.trace_id,
                        context_text=ctx_str,
                        entity_state_bitmap=session.entity_state_bitmap,
                    )
                elif session.engine.has_receipt_verifier(reg_name):
                    session.engine.verify_post_action_receipt(
                        trace_id=session.trace.trace_id,
                        tool_name=reg_name,
                        params=params,
                        write_output=res,
                        read_fetcher=session.read_tool_dispatcher,
                    )
                return res

            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            approval_tok = kwargs.pop("_approval_token", None)
            idem_override = kwargs.pop("_idempotency_key", None)
            session = _ACTIVE_SESSION.get()
            if session is None or session.trace is None:
                raise RuntimeError(
                    f"调用受保护工具 '{reg_name}' 失败：未检测到活跃的 GuardSession（Fail-Closed 拒绝）"
                )
            params = _bind_params(args, kwargs)
            return session.call_tool(
                tool_name=reg_name,
                params=params,
                fn=lambda **_: func(*args, **kwargs),
                idempotency_key=idem_override,
                approval_token=approval_tok,
                raise_on_block=raise_on_block,
            )

        return sync_wrapper

    return decorator
