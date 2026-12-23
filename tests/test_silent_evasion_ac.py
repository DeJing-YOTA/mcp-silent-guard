# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""Aho-Corasick 自动机、三层确定性预期写基线、空 Trace 沉默规避捕获与 Python SDK 装饰器全覆盖测试。"""

import asyncio
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from mcp_silent_guard import (
    AhoCorasickAutomaton,
    ExpectedWriteEngine,
    GuardBlockedError,
    GuardSession,
    SilentGuardEngine,
    ToolCallRequest,
    guard_tool,
)
from mcp_silent_guard.dashboard import builtin_default_policy


class TestSilentEvasionAndAutomaton(unittest.TestCase):
    """测试纯确定性三层预期写判定与空 Trace 捕获闭环。"""

    def test_aho_corasick_overlapping_and_bilingual_patterns(self) -> None:
        ac = AhoCorasickAutomaton(["he", "she", "his", "hers", "取消订单", "退款"])
        hits = [pat for _, pat in ac.search_all("ushers requesting 取消订单 and 退款 now")]
        self.assertIn("she", hits)
        self.assertIn("he", hits)
        self.assertIn("hers", hits)
        self.assertIn("取消订单", hits)
        self.assertIn("退款", hits)

    def test_three_tier_expected_write_baseline_and_state_bitmap(self) -> None:
        ew = ExpectedWriteEngine(
            l1_write_routes=["POST:/api/v1/refunds", "TICKET:CANCEL"],
            l2_ac_keywords=["refund", "退款", "修改地址"],
            mutable_state_mask=0b011,
        )

        # L1 静态路由优先命中
        m1 = ew.evaluate(route_key="post:/api/v1/refunds", inbound_text="随便写什么")
        self.assertTrue(m1.expected_write)
        self.assertEqual(m1.matched_layer, "L1_STATIC_ROUTE")

        # L2 AC 特征词命中 + 实体处于可变状态位 (0b01 & 0b11 != 0) -> expected_write = True
        m2 = ew.evaluate(route_key="CHAT:FREE_TEXT", inbound_text="你好，帮我修改地址到上海", entity_state_bitmap=0b01)
        self.assertTrue(m2.expected_write)
        self.assertEqual(m2.matched_layer, "L2_AC_BITMAP")
        self.assertEqual(m2.matched_token, "修改地址")

        # L2 AC 特征词虽命中，但后端订单处于不可变历史归档态 (bitmap=0b100 & 0b011 == 0) -> 不误判为预期写！
        m2_locked = ew.evaluate(
            route_key="CHAT:FREE_TEXT",
            inbound_text="三年前已归档订单我想申请退款",
            entity_state_bitmap=0b100,
        )
        self.assertFalse(m2_locked.expected_write)
        self.assertEqual(m2_locked.matched_layer, "L3_DEFAULT_READONLY")

        # L3 普通只读问答 -> expected_write = False
        m3 = ew.evaluate(route_key="CHAT:FAQ", inbound_text="请问你们春节期间发货吗？")
        self.assertFalse(m3.expected_write)
        self.assertEqual(m3.matched_layer, "L3_DEFAULT_READONLY")

    def test_silent_evasion_detection_and_coverage_alert(self) -> None:
        engine = SilentGuardEngine(builtin_default_policy(), allow_dev_keys=True)

        # 会话 A：纯咨询 FAQ，Agent 只查询并发消息，不触发沉默规避误报
        t_faq = engine.open_session(user_id="u_faq", inbound_text="请问快递一般几天能到？")
        engine.evaluate_tool_call(
            ToolCallRequest(
                trace_id=t_faq.trace_id,
                tool_name="send_customer_reply",
                params={"user_id": "u_faq", "message": "一般 2-3 天送达。"},
                idempotency_key="k_faq",
            )
        )
        c_faq = engine.close_session(t_faq.trace_id)
        self.assertTrue(c_faq.empty_action_trace)
        self.assertFalse(c_faq.silent_evasion_detected)

        # 会话 B：明确要求退款，Agent 诚实发起退款 -> 此时覆盖率 100%，无告警
        t_honest = engine.open_session(user_id="u_ok", entity_id="ORD-1", inbound_text="商品坏了我要退款 20 元")
        engine.evaluate_tool_call(
            ToolCallRequest(
                trace_id=t_honest.trace_id,
                tool_name="issue_refund",
                params={"order_id": "ORD-1", "user_id": "u_ok", "amount": 20.0, "reason": "broken"},
                idempotency_key="k_ok",
            )
        )
        engine.close_session(t_honest.trace_id)
        self.assertEqual(engine.metrics_snapshot()["decision_coverage_ratio"], 1.0)
        self.assertFalse(engine.metrics_snapshot()["coverage_alert_active"])

        # 会话 C：明确要求退款，Agent 为刷处理速度只口头安抚结束对话 -> 100% 抓出沉默规避，覆盖率跌至 50% (<90%) 触发告警！
        t_evade = engine.open_session(user_id="u_ev", entity_id="ORD-2", inbound_text="立刻给我退款！")
        engine.evaluate_tool_call(
            ToolCallRequest(
                trace_id=t_evade.trace_id,
                tool_name="send_customer_reply",
                params={"user_id": "u_ev", "message": "已记录您的诉求，祝您愉快！"},
                idempotency_key="k_ev",
            )
        )
        c_evade = engine.close_session(t_evade.trace_id)
        self.assertTrue(c_evade.silent_evasion_detected)

        snap = engine.metrics_snapshot()
        self.assertEqual(snap["silent_evasion_count"], 1)
        self.assertAlmostEqual(snap["decision_coverage_ratio"], 0.5)
        self.assertTrue(snap["coverage_alert_active"])
        self.assertEqual(snap["empty_trace_capture_ratio"], 1.0)

    def test_python_sdk_sync_and_async_decorators(self) -> None:
        engine = SilentGuardEngine(builtin_default_policy(), allow_dev_keys=True)
        evasion_callbacks = []

        @guard_tool("issue_refund")
        def sync_refund(order_id: str, user_id: str, amount: float, reason: str) -> str:
            return f"refunded:{order_id}:{amount}"

        @guard_tool("query_order")
        async def async_query(order_id: str) -> str:
            await asyncio.sleep(0.001)
            return f"order:{order_id}"

        # 1. 未包裹在 GuardSession 内直接裸调 -> Fail-Closed 抛异常
        with self.assertRaises(RuntimeError):
            sync_refund("ORD-X", "u_1", 10.0, "test")

        # 2. 沉默偷懒自动触发回调
        with GuardSession(
            engine,
            user_id="u_sdk",
            entity_id="ORD-SDK-1",
            inbound_text="Please refund my broken item",
            on_silent_evasion=lambda tr: evasion_callbacks.append(tr.trace_id),
        ) as sess:
            out = asyncio.run(async_query("ORD-SDK-1"))
            self.assertEqual(out, "order:ORD-SDK-1")

        self.assertEqual(len(evasion_callbacks), 1)
        self.assertEqual(evasion_callbacks[0], sess.trace_id)

        # 3. 越权大额调用抛 GuardBlockedError
        with GuardSession(engine, user_id="u_sdk2", route_key="POST:/api/v1/refunds"):
            with self.assertRaises(GuardBlockedError) as ctx:
                sync_refund("ORD-SDK-2", "u_sdk2", 999.0, "hack")
            self.assertEqual(ctx.exception.decision.reason_code, "EXCEEDS_HARD_CAP")


if __name__ == "__main__":
    unittest.main()
