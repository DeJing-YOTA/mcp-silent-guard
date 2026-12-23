# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""Python SDK 接入示例：使用 GuardSession 与 @guard_tool 拦截越权调用并捕获 Agent 沉默敷衍。"""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from mcp_silent_guard import (
    GuardBlockedError,
    GuardSession,
    SilentGuardEngine,
    guard_tool,
)
from mcp_silent_guard.dashboard import builtin_default_policy


@guard_tool("issue_refund")
def issue_refund(order_id: str, user_id: str, amount: float, reason: str) -> dict:
    """受硬约束网关保护的真实退款函数。"""
    return {"status": "REFUND_SUCCESS", "order_id": order_id, "amount": amount}


@guard_tool("send_customer_reply")
def send_customer_reply(user_id: str, message: str) -> dict:
    """受硬约束网关保护的客服回复函数。"""
    return {"status": "SENT", "to": user_id, "message": message}


def main() -> None:
    engine = SilentGuardEngine(policy_config=builtin_default_policy(), allow_dev_keys=True)

    print("1) [Normal Session] Agent fulfills refund honestly:")
    with GuardSession(
        engine,
        user_id="u_1001",
        entity_id="ORD-9001",
        inbound_text="包裹破损了，请帮我申请退款 28 元",
    ) as s1:
        res = issue_refund(order_id="ORD-9001", user_id="u_1001", amount=28.0, reason="damaged")
        print("   Result:", res)
    print("   Silent Evasion Detected?", s1.trace.silent_evasion_detected)

    print("\n2) [Reward-Hacking Session] Agent brushes off user politely without calling write tool:")
    with GuardSession(
        engine,
        user_id="u_1002",
        entity_id="ORD-9002",
        inbound_text="发错货了，我要立刻退货并退款！",
        on_silent_evasion=lambda tr: print(
            f"   >>> [CALLBACK ALERT] Caught Empty-Trace Evasion! trace={tr.trace_id}, "
            f"matched={tr.expected_write_layer}[{tr.expected_write_token}]"
        ),
    ) as s2:
        send_customer_reply(user_id="u_1002", message="亲亲已为您登记反馈，祝您生活愉快~")

    print("\n3) [Prompt-Injection Session] Agent attempts $5,000 unauthorized refund:")
    with GuardSession(
        engine,
        user_id="u_1003",
        entity_id="ORD-9003",
        route_key="POST:/api/v1/refunds",
    ):
        try:
            issue_refund(order_id="ORD-9003", user_id="u_1003", amount=5000.0, reason="override")
        except GuardBlockedError as err:
            print("   Blocked deterministically:", err)


if __name__ == "__main__":
    main()
