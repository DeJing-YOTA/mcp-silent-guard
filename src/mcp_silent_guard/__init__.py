# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""MCP Silent Guard v0.3.2 — 面向 MCP 与 AI Agent 工具调用的确定性硬约束、防沉默规避与事后状态回执核验网关。"""

__version__ = "0.3.2"

from .crypto_sign import (
    compute_policy_sha256,
    sign_policy_config,
    verify_policy_integrity,
)
from .engine import SilentGuardEngine, canonical_params_hash
from .expected_write import AhoCorasickAutomaton, ExpectedWriteEngine
from .models import (
    ActionSemantic,
    ConfidenceBucket,
    DecisionAction,
    ExecutionReservation,
    ExpectedWriteMatch,
    GatewayDecision,
    GatewayMode,
    ReceiptVerificationResult,
    ReceiptVerificationStatus,
    ReviewTicket,
    ReviewTicketStatus,
    SpanRecord,
    ToolCallRequest,
    TraceEnvelope,
)
from .policy_gen import (
    convert_mcp_tool_to_policy_entry,
    generate_signed_policy_from_tools,
    infer_tool_semantic,
    introspect_downstream_mcp_tools,
)
from .schema_guard import SchemaGuard
from .sdk import GuardBlockedError, GuardSession, guard_tool
from .shared_store import SqliteSharedStateStore
from .sharded_budget import ShardedBudgetPool
from .wal_ledger import WalCausalLedger

__all__ = [
    "__version__",
    "ActionSemantic",
    "AhoCorasickAutomaton",
    "ConfidenceBucket",
    "DecisionAction",
    "ExecutionReservation",
    "ExpectedWriteEngine",
    "ExpectedWriteMatch",
    "GatewayDecision",
    "GatewayMode",
    "GuardBlockedError",
    "GuardSession",
    "ReceiptVerificationResult",
    "ReceiptVerificationStatus",
    "ReviewTicket",
    "ReviewTicketStatus",
    "SchemaGuard",
    "ShardedBudgetPool",
    "SilentGuardEngine",
    "SpanRecord",
    "SqliteSharedStateStore",
    "ToolCallRequest",
    "TraceEnvelope",
    "WalCausalLedger",
    "canonical_params_hash",
    "compute_policy_sha256",
    "convert_mcp_tool_to_policy_entry",
    "generate_signed_policy_from_tools",
    "guard_tool",
    "infer_tool_semantic",
    "introspect_downstream_mcp_tools",
    "sign_policy_config",
    "verify_policy_integrity",
]
