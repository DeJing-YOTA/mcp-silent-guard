# -*- coding: utf-8 -*-
"""v0.3.2 事后业务状态回执核验（Post-Action Receipt Verifier）专项回归测试：
覆盖 CONFIRMED / FAILED（调了写工具但下游真实状态未变更的虚假办结）/ UNVERIFIABLE 三态划分、
MCP JSON-RPC 拦截器自动只读回查、SDK 回调告警、WAL 崩溃重放与 Prometheus 指标导出。
"""

import copy
import json
import os
import tempfile
import unittest

from mcp_silent_guard import (
    GuardSession,
    ReceiptVerificationStatus,
    SilentGuardEngine,
    WalCausalLedger,
    guard_tool,
    sign_policy_config,
)
from mcp_silent_guard.mcp_proxy import McpJsonRpcInterceptor


def _make_signed_policy_with_verifier() -> dict:
    raw = {
        "policy_version": "v0.3.2-receipt-test",
        "mode": "LIVE",
        "limits": {
            "max_auto_amount": 50.0,
            "max_hard_cap_amount": 500.0,
            "hourly_budget_cap": 1000.0,
            "budget_window_seconds": 3600.0,
            "budget_shard_count": 16,
            "max_user_action_count_30d": 10,
            "sync_eval_timeout_ms": 50.0,
            "coverage_alert_threshold": 0.9,
        },
        "expected_write_rules": {
            "l1_write_routes": ["TICKET:REFUND_REQUEST"],
            "l2_ac_keywords": ["refund", "退款"],
            "mutable_state_mask": 3,
        },
        "registered_tools": {
            "issue_refund": {
                "semantic": "MONEY",
                "required_params": ["order_id", "user_id", "amount", "reason"],
                "param_types": {
                    "order_id": "str",
                    "user_id": "str",
                    "amount": "number",
                    "reason": "str",
                },
                "amount_field": "amount",
                "entity_id_field": "order_id",
                "observation_remaining": 0,
                "post_action_verifier": {
                    "read_tool": "query_order",
                    "arg_mapping": {"order_id": "order_id"},
                    "expected_fields": {"status": ["REFUNDED", "已退款"]},
                },
            },
            "query_order": {
                "semantic": "READ",
                "required_params": ["order_id"],
                "param_types": {"order_id": "str"},
                "observation_remaining": 0,
            },
        },
    }
    return sign_policy_config(raw, allow_dev_keys=True)


class TestPostActionReceiptVerifier(unittest.TestCase):
    def test_sdk_declarative_receipt_confirmed_vs_failed_phantom_completion(self) -> None:
        """验证写工具返回成功但后端真实订单状态仍为 PAID（虚假办结）时，准确标为 FAILED 并告警。"""
        cfg = _make_signed_policy_with_verifier()
        events = []
        engine = SilentGuardEngine(
            cfg,
            allow_dev_keys=True,
            structured_log_fn=events.append,
        )

        # 模拟下游订单库：ORD-OK 真正改成了 REFUNDED，ORD-FAKE 虽然写函数返回 200 但库里仍是 PAID
        backend_db = {
            "ORD-OK": {"order_id": "ORD-OK", "status": "PAID"},
            "ORD-FAKE": {"order_id": "ORD-FAKE", "status": "PAID"},
        }

        @guard_tool("issue_refund")
        def issue_refund(order_id: str, user_id: str, amount: float, reason: str) -> dict:
            if order_id == "ORD-OK":
                backend_db[order_id]["status"] = "REFUNDED"
            # ORD-FAKE 故意不更新数据库状态，模拟静默失败或无关空跑
            return {"ok": True, "order_id": order_id}

        def read_dispatcher(tool_name: str, args: dict) -> dict:
            self.assertEqual(tool_name, "query_order")
            return dict(backend_db[args["order_id"]])

        unverified_alerts = []

        # 1. 真实生效的退款 -> CONFIRMED
        with GuardSession(
            engine,
            user_id="u_1",
            inbound_text="Please refund my order ORD-OK",
            entity_id="ORD-OK",
            read_tool_dispatcher=read_dispatcher,
            on_unverified_outcome=unverified_alerts.append,
        ) as sess_ok:
            issue_refund(order_id="ORD-OK", user_id="u_1", amount=25.0, reason="damaged")

        self.assertEqual(sess_ok.trace.receipt_status, ReceiptVerificationStatus.CONFIRMED.value)
        self.assertFalse(sess_ok.trace.unverified_outcome_detected)
        self.assertEqual(len(unverified_alerts), 0)

        # 2. 虚假办结（写调用返回 ok=True 但库里还是 PAID） -> FAILED + 告警 + 同权审计队列
        with GuardSession(
            engine,
            user_id="u_2",
            inbound_text="Please refund my order ORD-FAKE",
            entity_id="ORD-FAKE",
            read_tool_dispatcher=read_dispatcher,
            on_unverified_outcome=unverified_alerts.append,
        ) as sess_fake:
            issue_refund(order_id="ORD-FAKE", user_id="u_2", amount=25.0, reason="damaged")

        self.assertFalse(sess_fake.trace.empty_action_trace)
        self.assertEqual(sess_fake.trace.receipt_status, ReceiptVerificationStatus.FAILED.value)
        self.assertTrue(sess_fake.trace.unverified_outcome_detected)
        self.assertEqual(len(unverified_alerts), 1)

        audits = [
            a
            for a in engine.ledger.audit_queue_snapshot()
            if a.get("audit_type") == "UNVERIFIED_WRITE_OUTCOME"
        ]
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0]["entity_id"], "ORD-FAKE")
        self.assertTrue(any(e["event"] == "UNVERIFIED_OUTCOME_ALERT" for e in events))

        m = engine.metrics_snapshot()
        self.assertEqual(m["receipt_confirmed_count"], 1)
        self.assertEqual(m["receipt_failed_count"], 1)
        prom = engine.prometheus_metrics_text()
        self.assertIn('mcp_guard_receipt_verifications_total{status="CONFIRMED"} 1', prom)
        self.assertIn('mcp_guard_receipt_verifications_total{status="FAILED"} 1', prom)

    def test_unverifiable_when_read_probe_errors_or_unparseable(self) -> None:
        """验证当只读回查接口报错或返回非结构化文本时，诚实归类为 UNVERIFIABLE 而非谎报成功。"""
        cfg = _make_signed_policy_with_verifier()
        engine = SilentGuardEngine(cfg, allow_dev_keys=True)

        def broken_dispatcher(tool_name: str, args: dict) -> dict:
            raise TimeoutError("ERP read endpoint timed out")

        with GuardSession(
            engine,
            user_id="u_3",
            inbound_text="退款 ORD-300",
            entity_id="ORD-300",
            read_tool_dispatcher=broken_dispatcher,
        ) as sess:
            sess.call_tool(
                "issue_refund",
                {"order_id": "ORD-300", "user_id": "u_3", "amount": 15.0, "reason": "late"},
                fn=lambda **_: {"accepted": True},
            )

        self.assertEqual(sess.trace.receipt_status, ReceiptVerificationStatus.UNVERIFIABLE.value)
        self.assertFalse(sess.trace.unverified_outcome_detected)
        self.assertEqual(engine.metrics_snapshot()["receipt_unverifiable_count"], 1)

    def test_mcp_jsonrpc_interceptor_auto_verifies_via_downstream_read_tool(self) -> None:
        """验证 MCP stdio JSON-RPC 代理模式下自动向下游发起 query_order 核验并回填 _guard，且支持 WAL 重放。"""
        cfg = _make_signed_policy_with_verifier()
        with tempfile.TemporaryDirectory() as tmpdir:
            wal_file = os.path.join(tmpdir, "rcpt.wal")
            ledger = WalCausalLedger(wal_path=wal_file)
            engine = SilentGuardEngine(cfg, ledger=ledger, allow_dev_keys=True)
            interceptor = McpJsonRpcInterceptor(engine, bound_tenant_id="t_shop", bound_user_id="u_shop")

            order_state = {"ORD-901": "STILL_PAID"}

            def fake_downstream(msg: dict) -> dict:
                name = msg["params"]["name"]
                args = msg["params"]["arguments"]
                if name == "issue_refund":
                    # 故意不修改 order_state，模拟下游工具空跑
                    return {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {
                            "isError": False,
                            "content": [{"type": "text", "text": '{"accepted": true}'}],
                        },
                    }
                if name == "query_order":
                    st = order_state.get(args["order_id"], "UNKNOWN")
                    return {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {
                            "isError": False,
                            "content": [
                                {"type": "text", "text": json.dumps({"order_id": args["order_id"], "status": st})}
                            ],
                        },
                    }
                raise AssertionError(f"Unexpected tool: {name}")

            # 先通过注入的意图握手建立预期写基线
            h_resp = interceptor.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "guard_declare_intent",
                        "arguments": {"user_request": "请帮我退款订单 ORD-901", "entity_id": "ORD-901"},
                    },
                },
                fake_downstream,
            )
            tid = json.loads(h_resp["result"]["content"][0]["text"])["trace_id"]

            # 调用 issue_refund：代理应放行并自动发起 query_order 事后回查，发现状态仍为 STILL_PAID
            c_resp = interceptor.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "issue_refund",
                        "arguments": {
                            "order_id": "ORD-901",
                            "user_id": "u_shop",
                            "amount": 30.0,
                            "reason": "broken",
                        },
                    },
                },
                fake_downstream,
            )
            rcpt = c_resp["result"]["_guard"]["receipt_verification"]
            self.assertEqual(rcpt["status"], "FAILED")
            self.assertEqual(rcpt["reason_code"], "RECEIPT_STATE_MISMATCH")

            interceptor.close_active_session()
            ledger.close()

            # 模拟网关崩溃重启后从 WAL 恢复状态
            recovered_ledger = WalCausalLedger(wal_path=wal_file, auto_recover=True)
            rec_tr = recovered_ledger.get_trace(tid)
            self.assertIsNotNone(rec_tr)
            self.assertEqual(rec_tr.receipt_status, "FAILED")
            self.assertTrue(rec_tr.unverified_outcome_detected)
            recovered_ledger.close()

    def test_custom_python_callback_verifier_and_bool_int_strictness(self) -> None:
        """验证编程式自定义核验器注册，以及 expected_fields 中布尔值 True 不会被整数 1 伪装绕过。"""
        cfg = copy.deepcopy(_make_signed_policy_with_verifier())
        # 切换为直接核验写工具输出字段（无 read_tool），且要求 refunded === True（严格布尔）
        cfg["registered_tools"]["issue_refund"]["post_action_verifier"] = {
            "expected_fields": {"refunded": [True]}
        }
        signed = sign_policy_config(cfg, allow_dev_keys=True)
        engine = SilentGuardEngine(signed, allow_dev_keys=True)

        # 返回 {"refunded": 1}（整数 1 伪装布尔 True）应被判为 FAILED
        with GuardSession(engine, user_id="u_bool", inbound_text="refund ORD-B1", entity_id="ORD-B1") as s1:
            s1.call_tool(
                "issue_refund",
                {"order_id": "ORD-B1", "user_id": "u_bool", "amount": 10.0, "reason": "x"},
                fn=lambda **_: {"refunded": 1},
            )
        self.assertEqual(s1.trace.receipt_status, "FAILED")

        # 注册自定义 Python 回调覆盖声明式配置
        engine.register_receipt_verifier(
            "issue_refund",
            lambda params, out: params["order_id"] == "ORD-CUSTOM-OK" and out.get("tx_id") == "tx_99",
        )
        with GuardSession(engine, user_id="u_cb", inbound_text="refund ORD-CUSTOM-OK", entity_id="ORD-CUSTOM-OK") as s2:
            s2.call_tool(
                "issue_refund",
                {"order_id": "ORD-CUSTOM-OK", "user_id": "u_cb", "amount": 10.0, "reason": "x"},
                fn=lambda **_: {"tx_id": "tx_99"},
            )
        self.assertEqual(s2.trace.receipt_status, "CONFIRMED")

    def test_sdk_dict_read_return_does_not_false_promote_refunded_order(self) -> None:
        """回归测试：SDK 模式下只读函数直接返回 Python dict（含 status='REFUNDED'），不得因 str(dict) 单引号导致终态免误报失效。"""
        cfg = _make_signed_policy_with_verifier()
        engine = SilentGuardEngine(cfg, allow_dev_keys=True)
        with GuardSession(
            engine,
            user_id="u_hist",
            inbound_text="查一下订单 ORD-HIST 到账进度",
            entity_id="ORD-HIST",
            entity_state_bitmap=0,
        ) as sess:
            sess.call_tool(
                "query_order",
                {"order_id": "ORD-HIST"},
                fn=lambda **_: {"order_id": "ORD-HIST", "status": "REFUNDED", "mutable": False, "state_bitmap": 0},
            )
        self.assertFalse(sess.trace.expected_write_action)
        self.assertFalse(sess.trace.silent_evasion_detected)


if __name__ == "__main__":
    unittest.main()
