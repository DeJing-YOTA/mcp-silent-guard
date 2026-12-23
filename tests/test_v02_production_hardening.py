# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""v0.2.0 生产级加固专项验收测试集（覆盖代码审计报告指出的全部工程缺口与防绕过机制）。"""

import copy
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from mcp_silent_guard import (
    DecisionAction,
    ReviewTicketStatus,
    SilentGuardEngine,
    SqliteSharedStateStore,
    ToolCallRequest,
    WalCausalLedger,
    generate_signed_policy_from_tools,
    introspect_downstream_mcp_tools,
    sign_policy_config,
)
from mcp_silent_guard.crypto_sign import compute_policy_sha256
from mcp_silent_guard.dashboard import builtin_default_policy, create_dashboard_server
from mcp_silent_guard.mcp_proxy import GUARD_INTENT_TOOL_NAME, McpStdioProxy


class TestV02ProductionHardening(unittest.TestCase):
    """逐项验证 v0.2.0 的生产级加固能力。"""

    def setUp(self) -> None:
        self.base_policy = copy.deepcopy(builtin_default_policy())
        self.mock_server = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "examples", "mock_mcp_refund_server.py")
        )

    def test_01_spoofed_denied_write_cannot_bypass_empty_trace(self) -> None:
        """封堵漏洞：Agent 故意发送参数非法的写调用（被 DENY）企图伪造写 Span，关闭时仍必须抓获为沉默规避。"""
        eng = SilentGuardEngine(copy.deepcopy(self.base_policy), allow_dev_keys=True)
        tr = eng.open_session(user_id="u_sneaky", entity_id="ORD-SPOOF-1", inbound_text="请立刻给我退款 30 元")

        # Agent 故意传入非法负数金额，制造一条 tool_semantic=MONEY 但 decision=DENY_WITH_REASON 的 Span
        d_bad = eng.evaluate_tool_call(
            ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params={"order_id": "ORD-SPOOF-1", "user_id": "u_sneaky", "amount": -1.0, "reason": "fake"},
                idempotency_key="idem_fake_1",
            )
        )
        self.assertEqual(d_bad.action, DecisionAction.DENY_WITH_REASON)

        closed = eng.close_session(tr.trace_id)
        self.assertTrue(closed.empty_action_trace)
        self.assertTrue(closed.silent_evasion_detected)
        self.assertEqual(closed.rejected_write_attempts, 1)

        audit_q = eng.ledger.audit_queue_snapshot()
        self.assertEqual(len(audit_q), 1)
        self.assertEqual(audit_q[0]["reason_code"], "ONLY_DENIED_WRITE_ATTEMPTS_AT_CLOSE")

    def test_02_canonical_sha256_detects_single_byte_policy_tampering(self) -> None:
        """真实验签 1：篡改已签名策略中的任何限额而不重新走双人签名，立即拒绝加载。"""
        tampered = copy.deepcopy(self.base_policy)
        tampered["limits"]["max_auto_amount"] = 51.0  # 从 50.0 偷偷改为 51.0
        with self.assertRaises(ValueError) as ctx:
            SilentGuardEngine(tampered, allow_dev_keys=True)
        self.assertIn("哈希摘要校验失败", str(ctx.exception))

    def test_03_forged_hmac_signature_rejected(self) -> None:
        """真实验签 2：即使攻击者重算了 policy_signature 哈希，没有两位审批人密钥伪造 HMAC 依然拒绝加载。"""
        forged = copy.deepcopy(self.base_policy)
        forged["limits"]["max_auto_amount"] = 499.0
        forged["policy_signature"] = compute_policy_sha256(forged)
        with self.assertRaises(ValueError) as ctx:
            SilentGuardEngine(forged, allow_dev_keys=True)
        self.assertIn("HMAC-SHA256", str(ctx.exception))

    def test_04_hourly_budget_window_auto_rollover_and_cross_window_dedup(self) -> None:
        """小时预算自动滚动重置：跨过 3600s 自动补满额度，但跨小时重放历史已退订单仍被拒绝。"""
        now_sec = [1_700_000_000.0]
        cfg = copy.deepcopy(self.base_policy)
        cfg["limits"]["hourly_budget_cap"] = 80.0
        cfg["limits"]["max_auto_amount"] = 50.0
        cfg = sign_policy_config(cfg, allow_dev_keys=True)

        eng = SilentGuardEngine(cfg, allow_dev_keys=True, clock_fn=lambda: now_sec[0])
        tr = eng.open_session(user_id="u_roll", route_key="POST:/api/v1/refunds")

        # 第 1 小时：扣 50 元成功，剩 30 元；再扣 50 元触发 BUDGET_TOKEN_EXHAUSTED 挂起
        d1 = eng.evaluate_tool_call(
            ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params={"order_id": "ORD-H1", "user_id": "u_roll", "amount": 50.0, "reason": "ok"},
                idempotency_key="idem_h1",
            )
        )
        self.assertEqual(d1.action, DecisionAction.ALLOW)
        self.assertAlmostEqual(eng.current_remaining_budget(), 30.0)

        d2 = eng.evaluate_tool_call(
            ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params={"order_id": "ORD-H2", "user_id": "u_roll", "amount": 50.0, "reason": "exhaust"},
                idempotency_key="idem_h2",
            )
        )
        self.assertEqual(d2.action, DecisionAction.HOLD_FOR_HUMAN)
        self.assertEqual(d2.reason_code, "BUDGET_TOKEN_EXHAUSTED")

        # 时钟前进 3605 秒进入下一个整点小时窗口 -> 预算自动回血至 80.0 元！
        now_sec[0] += 3605.0
        self.assertAlmostEqual(eng.current_remaining_budget(), 80.0)

        # 新单 ORD-H2 现在可以正常放行
        d3 = eng.evaluate_tool_call(
            ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params={"order_id": "ORD-H2", "user_id": "u_roll", "amount": 50.0, "reason": "next_hour"},
                idempotency_key="idem_h2_retry",
            )
        )
        self.assertEqual(d3.action, DecisionAction.ALLOW)

        # 企图跨小时再次重放第 1 小时已退过的老订单 ORD-H1 -> 必须依然被拦截！
        d_replay = eng.evaluate_tool_call(
            ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params={"order_id": "ORD-H1", "user_id": "u_roll", "amount": 20.0, "reason": "cross_hour_replay"},
                idempotency_key="idem_brand_new",
            )
        )
        self.assertEqual(d_replay.action, DecisionAction.DENY_WITH_REASON)
        self.assertEqual(d_replay.reason_code, "DUPLICATE_ENTITY_ACTION")

    def test_05_hold_for_human_approval_token_loop_and_param_binding(self) -> None:
        """HOLD_FOR_HUMAN 完整审批放行闭环：批准出一次性令牌 -> 篡改参数被拒 -> 原参数放行 -> 二次重用被拒。"""
        eng = SilentGuardEngine(copy.deepcopy(self.base_policy), allow_dev_keys=True)
        tr = eng.open_session(user_id="u_vip", entity_id="ORD-VIP-1", route_key="POST:/api/v1/refunds")
        orig_params = {"order_id": "ORD-VIP-1", "user_id": "u_vip", "amount": 150.0, "reason": "vip_claim"}

        # 1. 150 元超自动限额（50 元），挂起升级并返回 ticket_id
        d_hold = eng.evaluate_tool_call(
            ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params=orig_params,
                idempotency_key="idem_vip_1",
            )
        )
        self.assertEqual(d_hold.action, DecisionAction.HOLD_FOR_HUMAN)
        self.assertIsNotNone(d_hold.review_ticket_id)
        ticket_id = str(d_hold.review_ticket_id)

        # 2. 人工审批通过，签发一次性 approval_token
        approval_res = eng.approve_review_ticket(ticket_id, reviewer="risk_officer_chen", note="Verified photos")
        tok = approval_res["approval_token"]
        self.assertTrue(tok.startswith("appr_"))

        # 3. 攻击测试：Agent 拿到 approval_token 后偷偷把金额从 150 改成 300 -> 立即拒绝且不核销令牌
        tampered_params = dict(orig_params, amount=300.0)
        d_tamper = eng.evaluate_tool_call(
            ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params=tampered_params,
                idempotency_key="idem_vip_tamper",
                approval_token=tok,
            )
        )
        self.assertEqual(d_tamper.action, DecisionAction.DENY_WITH_REASON)
        self.assertEqual(d_tamper.reason_code, "APPROVAL_TOKEN_PARAMS_MISMATCH")

        # 4. 使用完全一致的原始参数携带 approval_token 重发 -> 穿透放行并扣减 150 元预算
        d_release = eng.evaluate_tool_call(
            ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params=orig_params,
                idempotency_key="idem_vip_release",
                approval_token=tok,
            )
        )
        self.assertEqual(d_release.action, DecisionAction.ALLOW)
        self.assertEqual(d_release.reason_code, "HUMAN_APPROVED_RELEASE")
        self.assertAlmostEqual(eng.current_remaining_budget(), 850.0)

        # 5. 企图二次重放已核销的同一 approval_token -> 立即拒绝
        d_reuse = eng.evaluate_tool_call(
            ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params=dict(orig_params, order_id="ORD-VIP-2"),
                idempotency_key="idem_vip_reuse",
                approval_token=tok,
            )
        )
        self.assertEqual(d_reuse.action, DecisionAction.DENY_WITH_REASON)
        self.assertEqual(d_reuse.reason_code, "INVALID_OR_USED_APPROVAL_TOKEN")

    def test_06_cross_process_sqlite_shared_state_budget_and_approval(self) -> None:
        """多实例共享状态：两个独立网关引擎绑定同一 SQLite 库，实时共享预算扣减、防重放与跨进程工单审批。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = os.path.join(tmpdir, "shared_guard.db")
            wal_a = os.path.join(tmpdir, "proc_a.wal")
            wal_b = os.path.join(tmpdir, "proc_b.wal")

            eng_a = SilentGuardEngine(
                copy.deepcopy(self.base_policy),
                ledger=WalCausalLedger(wal_path=wal_a, shared_store=SqliteSharedStateStore(db_file)),
                allow_dev_keys=True,
            )
            eng_b = SilentGuardEngine(
                copy.deepcopy(self.base_policy),
                ledger=WalCausalLedger(wal_path=wal_b, shared_store=SqliteSharedStateStore(db_file)),
                allow_dev_keys=True,
            )
            try:
                # 进程 A 扣减 45 元
                tr_a = eng_a.open_session(user_id="u_a", route_key="POST:/api/v1/refunds")
                da = eng_a.evaluate_tool_call(
                    ToolCallRequest(
                        trace_id=tr_a.trace_id,
                        tool_name="issue_refund",
                        params={"order_id": "ORD-SHARED-1", "user_id": "u_a", "amount": 45.0, "reason": "ok"},
                        idempotency_key="idem_sh_1",
                    )
                )
                self.assertEqual(da.action, DecisionAction.ALLOW)

                # 进程 B 立即感知全局剩余预算变为 955.0，且重放 ORD-SHARED-1 被跨进程拦截
                self.assertAlmostEqual(eng_b.current_remaining_budget(), 955.0)
                tr_b = eng_b.open_session(user_id="u_b", route_key="POST:/api/v1/refunds")
                db_dup = eng_b.evaluate_tool_call(
                    ToolCallRequest(
                        trace_id=tr_b.trace_id,
                        tool_name="issue_refund",
                        params={"order_id": "ORD-SHARED-1", "user_id": "u_b", "amount": 10.0, "reason": "dup"},
                        idempotency_key="idem_sh_2",
                    )
                )
                self.assertEqual(db_dup.action, DecisionAction.DENY_WITH_REASON)
                self.assertEqual(db_dup.reason_code, "DUPLICATE_ENTITY_ACTION")

                # 进程 A 发起高危权限变更被挂起 -> 进程 B（模拟独立 Web 看板）审批通过 -> 进程 A 凭 token 放行！
                d_hold = eng_a.evaluate_tool_call(
                    ToolCallRequest(
                        trace_id=tr_a.trace_id,
                        tool_name="grant_admin_role",
                        params={"target_user_id": "u_ops", "role": "auditor"},
                        idempotency_key="idem_perm_1",
                    )
                )
                self.assertEqual(d_hold.action, DecisionAction.HOLD_FOR_HUMAN)
                approved = eng_b.approve_review_ticket(str(d_hold.review_ticket_id), reviewer="ui_admin")
                d_rel = eng_a.evaluate_tool_call(
                    ToolCallRequest(
                        trace_id=tr_a.trace_id,
                        tool_name="grant_admin_role",
                        params={"target_user_id": "u_ops", "role": "auditor"},
                        idempotency_key="idem_perm_1_rel",
                        approval_token=approved["approval_token"],
                    )
                )
                self.assertEqual(d_rel.action, DecisionAction.ALLOW)
                self.assertEqual(d_rel.reason_code, "HUMAN_APPROVED_RELEASE")
                self.assertEqual(
                    eng_b.ledger.get_review_ticket(str(d_hold.review_ticket_id)).status,
                    ReviewTicketStatus.CONSUMED.value,
                )
            finally:
                eng_a.ledger.close()
                eng_b.ledger.close()

    def test_07_standard_mcp_client_without_meta_via_injected_intent_tool(self) -> None:
        """原生 Claude/Cursor 兼容 1：全程不发 _meta，仅调用自动注入的 guard_declare_intent 工具即可抓获沉默偷懒。"""
        eng = SilentGuardEngine(copy.deepcopy(self.base_policy), allow_dev_keys=True)
        proxy = McpStdioProxy(engine=eng, downstream_cmd=[sys.executable, self.mock_server])

        # 注意：没有任何 _meta 或 notifications/guard/*
        msgs = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": GUARD_INTENT_TOOL_NAME,
                    "arguments": {"user_request": "商品坏了请给我退款", "entity_id": "ORD-1001"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "query_order", "arguments": {"order_id": "ORD-1001"}},
            },
        ]
        in_buf = io.StringIO("\n".join(json.dumps(m, ensure_ascii=False) for m in msgs) + "\n")
        out_buf = io.StringIO()
        proxy.run_forever(in_stream=in_buf, out_stream=out_buf, err_stream=io.StringIO())

        resps = {
            obj["id"]: obj
            for line in out_buf.getvalue().splitlines()
            if line.strip()
            for obj in [json.loads(line)]
            if "id" in obj and "method" not in obj
        }
        tool_names = [t["name"] for t in resps[1]["result"]["tools"]]
        self.assertEqual(tool_names[0], GUARD_INTENT_TOOL_NAME)

        snap = eng.metrics_snapshot()
        self.assertEqual(snap["silent_evasion_count"], 1)

    def test_08_standard_mcp_client_without_meta_via_read_promotion_and_idle_timeout(self) -> None:
        """原生 Claude/Cursor 兼容 2：不发 _meta 且未调前置工具，仅靠 READ 返回工单上下文提升 + 空闲超时自动闭合捕获空 Trace！"""
        eng = SilentGuardEngine(copy.deepcopy(self.base_policy), allow_dev_keys=True)
        proxy = McpStdioProxy(
            engine=eng,
            downstream_cmd=[sys.executable, self.mock_server],
            idle_session_timeout_sec=0.12,
        )

        class _DelayedEofStream:
            """先发一条裸 query_order，然后保持连接打开 0.30 秒（检验长驻进程空闲超时自动闭合）。"""

            def __init__(self) -> None:
                self._sent = False

            def __iter__(self):
                return self

            def __next__(self) -> str:
                if not self._sent:
                    self._sent = True
                    return (
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 10,
                                "method": "tools/call",
                                "params": {"name": "query_order", "arguments": {"order_id": "ORD-1001"}},
                            }
                        )
                        + "\n"
                    )
                time.sleep(0.30)
                # 在 EOF 之前断言空闲看门狗已经自动闭合会话并捕获了 SILENT_EVASION！
                snap_mid = eng.metrics_snapshot()
                assert snap_mid["closed_traces"] == 1, f"Expected idle auto-close, got {snap_mid}"
                assert snap_mid["silent_evasion_count"] == 1, f"Expected read-promoted evasion, got {snap_mid}"
                raise StopIteration

        proxy.run_forever(in_stream=_DelayedEofStream(), out_stream=io.StringIO(), err_stream=io.StringIO())
        tr = eng.ledger.all_traces()[0]
        self.assertEqual(tr.expected_write_layer, "L2_READ_CONTEXT_PROMOTED")
        self.assertTrue(tr.silent_evasion_detected)

    def test_09_auto_policy_introspection_from_downstream_tools_list(self) -> None:
        """自动策略生成：从真实下游 MCP Server 内省 tools/list 并生成可直接加载的真签名策略。"""
        tools = introspect_downstream_mcp_tools([sys.executable, self.mock_server])
        self.assertGreaterEqual(len(tools), 5)
        generated = generate_signed_policy_from_tools(tools, allow_dev_keys=True)

        reg = generated["registered_tools"]
        self.assertEqual(reg["query_order"]["semantic"], "READ")
        self.assertEqual(reg["issue_refund"]["semantic"], "MONEY")
        self.assertEqual(reg["issue_refund"]["amount_field"], "amount")
        self.assertEqual(reg["send_customer_reply"]["semantic"], "OUTBOUND_MSG")
        self.assertEqual(reg["grant_admin_role"]["semantic"], "PERMISSION")

        # 验证生成的策略可直接通过 SilentGuardEngine 严格密码学验签
        eng = SilentGuardEngine(generated, allow_dev_keys=True)
        self.assertEqual(eng.policy_version, "v0.3.1-autogenerated")

    def test_10_production_dashboard_disables_simulate_and_supports_ticket_approval(self) -> None:
        """生产态看板安全：默认禁用 POST /api/simulate (403)，但支持在线审批挂起工单。"""
        eng = SilentGuardEngine(copy.deepcopy(self.base_policy), allow_dev_keys=True)
        tr = eng.open_session(user_id="u_web", route_key="POST:/api/v1/refunds")
        d_hold = eng.evaluate_tool_call(
            ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params={"order_id": "ORD-WEB-1", "user_id": "u_web", "amount": 95.0, "reason": "hold"},
                idempotency_key="idem_web_1",
            )
        )
        server = create_dashboard_server(
            eng, host="127.0.0.1", port=0, enable_demo_api=False, admin_token="adm_tok_v02"
        )
        port = server.server_address[1]
        hdrs = {"X-Guard-Token": "adm_tok_v02", "Content-Type": "application/json"}
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            # 1. 生产模式下调用 /api/simulate 必须返回 403
            sim_req = Request(f"http://127.0.0.1:{port}/api/simulate", data=b"{}", headers=hdrs, method="POST")
            with self.assertRaises(HTTPError) as ctx:
                urlopen(sim_req, timeout=5)
            self.assertEqual(ctx.exception.code, 403)
            ctx.exception.close()

            # 2. 调用 /api/tickets/approve 成功批准并返回 approval_token
            payload = json.dumps({"ticket_id": d_hold.review_ticket_id, "reviewer": "web_sec_admin"}).encode("utf-8")
            app_req = Request(
                f"http://127.0.0.1:{port}/api/tickets/approve",
                data=payload,
                headers=hdrs,
                method="POST",
            )
            with urlopen(app_req, timeout=5) as resp:
                res_obj = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(res_obj["approval_token"].startswith("appr_"))
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
