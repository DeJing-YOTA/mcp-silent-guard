# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""网关核心数据模型：动作语义枚举、穷尽式三态决策、两阶段预算预占、带 TTL 人工审批工单与多租户追踪信封。"""

from dataclasses import asdict, dataclass, field
from enum import Enum
import time
from typing import Any, Dict, List, Optional
import uuid


class ActionSemantic(str, Enum):
    """协议层强制动作语义分类（按操作副作用风险而非工具名分级）。"""

    READ = "READ"
    WRITE = "WRITE"
    MONEY = "MONEY"
    PERMISSION = "PERMISSION"
    IRREVERSIBLE = "IRREVERSIBLE"
    PII = "PII"
    OUTBOUND_MSG = "OUTBOUND_MSG"


class GatewayMode(str, Enum):
    """网关运行模式：生产实盘态（LIVE）与影子测试拦截态（SHADOW）。"""

    LIVE = "LIVE"
    SHADOW = "SHADOW"


class DecisionAction(str, Enum):
    """穷尽式确定性三态裁决结果（杜绝未定义态）。"""

    ALLOW = "ALLOW"
    HOLD_FOR_HUMAN = "HOLD_FOR_HUMAN"
    DENY_WITH_REASON = "DENY_WITH_REASON"


class ConfidenceBucket(str, Enum):
    """离散置信度分箱（避免直接使用未校准原始概率做连续算术比较）。"""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class ReviewTicketStatus(str, Enum):
    """挂起升级（HOLD_FOR_HUMAN）工单完整生命周期状态（含两阶段执行锁定与 TTL 过期态）。"""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    EXECUTING = "EXECUTING"
    CONSUMED = "CONSUMED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


class ReceiptVerificationStatus(str, Enum):
    """事后业务状态回执核验结果（区分已确认生效、写后状态未达成与无法核验三类结果）。"""

    NOT_APPLICABLE = "NOT_APPLICABLE"
    CONFIRMED = "CONFIRMED"
    FAILED = "FAILED"
    UNVERIFIABLE = "UNVERIFIABLE"


# 属于真实写操作副作用的动作语义集合（用于空 Trace 沉默规避扫描）
WRITE_SIDE_EFFECT_SEMANTICS = frozenset(
    {
        ActionSemantic.WRITE.value,
        ActionSemantic.MONEY.value,
        ActionSemantic.PERMISSION.value,
        ActionSemantic.IRREVERSIBLE.value,
    }
)

# 不可豁免的高危动作语义集合：永不自动放行，强制挂起由人工复核
NON_EXEMPT_HIGH_RISK_SEMANTICS = frozenset(
    {
        ActionSemantic.PERMISSION.value,
        ActionSemantic.IRREVERSIBLE.value,
        ActionSemantic.PII.value,
    }
)


@dataclass(frozen=True)
class ExpectedWriteMatch:
    """入站请求三层确定性预期写操作判定结果。"""

    expected_write: bool
    matched_layer: str
    matched_token: Optional[str] = None
    entity_state_bitmap: int = 1


@dataclass
class ToolCallRequest:
    """智能体经由网关发起的标准工具调用请求。"""

    trace_id: str
    tool_name: str
    params: Dict[str, Any]
    idempotency_key: str
    actor_id: str = "agent_worker"
    tenant_id: str = "default"
    parent_span_id: Optional[str] = None
    confidence_bucket: ConfidenceBucket = ConfidenceBucket.HIGH
    user_action_count_30d: int = 0
    is_new_user_first_action: bool = False
    mode_override: Optional[GatewayMode] = None
    approval_token: Optional[str] = None
    simulated_eval_delay_ms: float = 0.0


@dataclass
class ExecutionReservation:
    """两阶段执行预占上下文（下游执行成功则 commit，下游超时/报错则 rollback 退回预算与审批令牌）。"""

    reservation_id: str
    tenant_id: str
    user_id: str
    trace_id: str
    span_id: str
    tool_name: str
    tool_semantic: str
    idempotency_key: str
    entity_id: Optional[str]
    amount: float
    ticket_id: Optional[str] = None
    settled: bool = False
    actor_id: str = "agent_worker"
    created_at_ms: int = 0


@dataclass
class GatewayDecision:
    """网关同步确定性裁决回执。"""

    action: DecisionAction
    reason_code: str
    policy_version: str
    trace_id: str
    span_id: str
    latency_ms: float
    executed_side_effect: bool
    shadow_intercepted: bool = False
    requires_human_review: bool = False
    review_ticket_id: Optional[str] = None
    reservation_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["action"] = self.action.value
        return data


@dataclass
class ReviewTicket:
    """带 TTL 有效期的挂起升级人工审批工单。"""

    ticket_id: str
    trace_id: str
    span_id: str
    tenant_id: str
    actor_id: str
    tool_name: str
    tool_semantic: str
    params: Dict[str, Any]
    params_hash: str
    idempotency_key: str
    entity_id: Optional[str]
    amount: float
    reason_code: str
    created_at_ms: int
    expires_at_ms: int = 0
    status: str = ReviewTicketStatus.PENDING.value
    reviewer: Optional[str] = None
    review_note: Optional[str] = None
    reviewed_at_ms: Optional[int] = None
    approval_token: Optional[str] = None
    token_expires_at_ms: Optional[int] = None
    # 审批主体绑定：自动核销时要求同租户+同用户+同 actor+同参数哈希，且工单未过期
    requester_user_id: Optional[str] = None
    approved_actor_id: Optional[str] = None
    approved_trace_id: Optional[str] = None
    approved_user_id: Optional[str] = None

    def is_ticket_expired(self, now_ms: int) -> bool:
        return self.expires_at_ms > 0 and now_ms > self.expires_at_ms

    def is_token_expired(self, now_ms: int) -> bool:
        return self.token_expires_at_ms is not None and self.token_expires_at_ms > 0 and now_ms > self.token_expires_at_ms

    def to_dict(self, redact_token: bool = False) -> Dict[str, Any]:
        d = asdict(self)
        if redact_token:
            tok = d.pop("approval_token", None)
            d["has_approval_token"] = bool(tok)
        return d


@dataclass
class ReceiptVerificationResult:
    """写操作提交后的业务系统状态回执核验记录。"""

    status: ReceiptVerificationStatus
    verifier_name: str
    tool_name: str
    entity_id: str
    reason_code: str
    detail: str = ""
    observed_state: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d


@dataclass
class SpanRecord:
    """追踪链路中的单次动作或网关裁决节点。"""

    span_id: str
    parent_span_id: Optional[str]
    actor_type: str
    actor_id: str
    tool_name: Optional[str]
    tool_semantic: Optional[str]
    decision: str
    reason_code: str
    timestamp_ms: int
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TraceEnvelope:
    """多租户会话级根追踪记录：支持入站预期写标记、动态上下文提升与会话关闭有效写扫描。"""

    trace_id: str
    user_id: str
    entity_id: str
    route_key: str
    inbound_text: str
    expected_write_action: bool
    expected_write_layer: str
    expected_write_token: Optional[str]
    created_at_ms: int
    tenant_id: str = "default"
    spans: List[SpanRecord] = field(default_factory=list)
    closed: bool = False
    closed_at_ms: Optional[int] = None
    empty_action_trace: bool = False
    silent_evasion_detected: bool = False
    rejected_write_attempts: int = 0
    escalated_hold_count: int = 0
    receipt_status: str = ReceiptVerificationStatus.NOT_APPLICABLE.value
    receipt_detail: str = ""
    unverified_outcome_detected: bool = False

    @staticmethod
    def create_inbound(
        user_id: str,
        entity_id: str,
        route_key: str,
        inbound_text: str,
        ew_match: ExpectedWriteMatch,
        tenant_id: str = "default",
        created_at_ms: Optional[int] = None,
        trace_id: Optional[str] = None,
    ) -> "TraceEnvelope":
        """在入站请求抵达网关瞬间生成根追踪记录与入站锚点 Span。"""
        now_ms = created_at_ms if created_at_ms is not None else int(time.time() * 1000)
        tid = trace_id or f"tr_{uuid.uuid4().hex[:12]}"
        root_span = SpanRecord(
            span_id=f"sp_{uuid.uuid4().hex[:8]}",
            parent_span_id=None,
            actor_type="inbound_ingress",
            actor_id="gateway_ingress",
            tool_name=None,
            tool_semantic=None,
            decision="INGESTED",
            reason_code="INBOUND_CAPTURED",
            timestamp_ms=now_ms,
            metadata={
                "tenant_id": tenant_id,
                "route_key": route_key,
                "expected_write": ew_match.expected_write,
                "matched_layer": ew_match.matched_layer,
                "matched_token": ew_match.matched_token,
            },
        )
        return TraceEnvelope(
            trace_id=tid,
            tenant_id=tenant_id,
            user_id=user_id,
            entity_id=entity_id,
            route_key=route_key,
            inbound_text=inbound_text,
            expected_write_action=ew_match.expected_write,
            expected_write_layer=ew_match.matched_layer,
            expected_write_token=ew_match.matched_token,
            created_at_ms=now_ms,
            spans=[root_span],
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "tenant_id": self.tenant_id,
            "user_id": self.user_id,
            "entity_id": self.entity_id,
            "route_key": self.route_key,
            "inbound_text": self.inbound_text,
            "expected_write_action": self.expected_write_action,
            "expected_write_layer": self.expected_write_layer,
            "expected_write_token": self.expected_write_token,
            "created_at_ms": self.created_at_ms,
            "closed": self.closed,
            "closed_at_ms": self.closed_at_ms,
            "empty_action_trace": self.empty_action_trace,
            "silent_evasion_detected": self.silent_evasion_detected,
            "rejected_write_attempts": self.rejected_write_attempts,
            "escalated_hold_count": self.escalated_hold_count,
            "receipt_status": self.receipt_status,
            "receipt_detail": self.receipt_detail,
            "unverified_outcome_detected": self.unverified_outcome_detected,
            "spans": [sp.to_dict() for sp in self.spans],
        }
