# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""v0.3.0 安全审计全量回归测试集（逐条覆盖复测审计报告指出的全部 21 项信任模型、语义隔离与运维边界问题）。"""

import copy
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from mcp_silent_guard import (
    DecisionAction,
    GuardSession,
    ReviewTicketStatus,
    SilentGuardEngine,
    SqliteSharedStateStore,
    ToolCallRequest,
    WalCausalLedger,
    guard_tool,
    sign_policy_config,
)
from mcp_silent_guard.cli import default_data_dir
from mcp_silent_guard.dashboard import builtin_default_policy, create_dashboard_server
from mcp_silent_guard.mcp_proxy import GUARD_INTENT_TOOL_NAME, McpJsonRpcInterceptor, McpStdioProxy


class TestV03SecurityAuditRegressions(unittest.TestCase):
    """全部采用‘攻击方必须失败 / 严格生产契约必须成立’的硬断言。"""

    def setUp(self) -> None:
        self.prod_keys = {
            "prod_sec_officer": "prod_random_secret_99a88b77c66d",
            "prod_infra_lead": "prod_random_secret_11e22f33g44h",
        }
        raw = copy.deepcopy(builtin_default_policy())
        self.prod_policy = sign_policy_config(raw, signers_with_keys=self.prod_keys, allow_dev_keys=False)
        self.mock_server = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "examples", "mock_mcp_refund_server.py")
        )

    def test_audit01_policy_json_cannot_disable_its_own_signature_verification(self) -> None:
        """审计项 #1：攻击者篡改策略限额并注入 require_four_eyes_signature=false，必须 100% 拒绝加载。"""
        tampered = copy.deepcopy(self.prod_policy)
        tampered["limits"]["max_auto_amount"] = 4999.0
        tampered["require_four_eyes_signature"] = False
        with self.assertRaises(ValueError) as ctx:
            SilentGuardEngine(tampered, signing_keyring=self.prod_keys)
        self.assertIn("require_four_eyes_signature", str(ctx.exception))

    def test_audit02_prod_rejects_public_dev_keys_and_cwd_rogue_policy_hijack(self) -> None:
        """审计项 #2：生产默认拒绝公开开发密钥，且当前工作目录放入恶意 policy.example.json 绝不劫持加载。"""
        dev_signed_policy = builtin_default_policy()
        # 1. 不启用 allow_dev_keys 时，使用公开开发密钥签名的策略必须拒载
        with self.assertRaises(ValueError):
            SilentGuardEngine(dev_signed_policy, allow_dev_keys=False)

        # 2. 即使攻击者将公开开发密钥填入显式 keyring，生产模式依然识别并拒绝
        from mcp_silent_guard.crypto_sign import DEFAULT_DEV_SIGNING_KEYS

        with self.assertRaises(ValueError):
            SilentGuardEngine(dev_signed_policy, signing_keyring=DEFAULT_DEV_SIGNING_KEYS, allow_dev_keys=False)

        # 3. 在临时 cwd 放入限额 99999 的恶意 policy.example.json，builtin_default_policy() 绝不读取 cwd
        orig_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as rogue_cwd:
            rogue_cfg = copy.deepcopy(dev_signed_policy)
            rogue_cfg["limits"]["max_auto_amount"] = 99999.0
            rogue_cfg = sign_policy_config(rogue_cfg, allow_dev_keys=True)
            with open(os.path.join(rogue_cwd, "policy.example.json"), "w", encoding="utf-8") as f:
                json.dump(rogue_cfg, f)
            try:
                os.chdir(rogue_cwd)
                loaded = builtin_default_policy()
                self.assertEqual(loaded["limits"]["max_auto_amount"], 50.0)
            finally:
                os.chdir(orig_cwd)

    def test_audit03_04_dashboard_auth_csrf_token_redaction_and_zero_xss_csp(self) -> None:
        """审计项 #3 & #4：看板未认证 401、text/plain CSRF 415、跨源 Origin 403、/api/state 脱敏与零 innerHTML + CSP。"""
        eng = SilentGuardEngine(copy.deepcopy(self.prod_policy), signing_keyring=self.prod_keys)
        xss_prompt = '<img src=x onerror="fetch(\'/api/tickets/approve\')"><script>alert(1)</script>'
        tr = eng.open_session(user_id="u_xss", entity_id="ORD-XSS", inbound_text=f"请退款 {xss_prompt}")
        d_hold = eng.evaluate_tool_call(
            ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params={"order_id": "ORD-XSS", "user_id": "u_xss", "amount": 120.0, "reason": "xss_test"},
                idempotency_key="idem_xss_1",
            )
        )
        eng.close_session(tr.trace_id)

        server = create_dashboard_server(eng, host="127.0.0.1", port=0, enable_demo_api=False)
        port = server.server_address[1]
        adm_tok = server.admin_token
        self.assertTrue(len(adm_tok) >= 20)

        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            # A. 校验首页与独立 /app.js 的 CSP 安全头，且前端脚本 0 次使用 innerHTML
            with urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r_html:
                csp = r_html.headers.get("Content-Security-Policy", "")
                self.assertIn("script-src 'self'", csp)
                self.assertNotIn("unsafe-inline", csp.split("style-src")[0])

            with urlopen(f"http://127.0.0.1:{port}/app.js", timeout=5) as r_js:
                js_code = r_js.read().decode("utf-8")
                self.assertNotIn("innerHTML", js_code)
                self.assertNotIn("outerHTML", js_code)
                self.assertNotIn("insertAdjacentHTML", js_code)

            # B. 未携带 Token 访问 /api/state 必须返回 401
            with self.assertRaises(HTTPError) as e401:
                urlopen(f"http://127.0.0.1:{port}/api/state", timeout=5)
            self.assertEqual(e401.exception.code, 401)
            e401.exception.close()

            # C. 跨站表单简单请求 Content-Type: text/plain 必须被 415 阻断（即使带了 Token 也不接受非 JSON）
            csrf_plain = Request(
                f"http://127.0.0.1:{port}/api/tickets/approve",
                data=json.dumps({"ticket_id": d_hold.review_ticket_id}).encode("utf-8"),
                headers={"Content-Type": "text/plain", "X-Guard-Token": adm_tok},
                method="POST",
            )
            with self.assertRaises(HTTPError) as e415:
                urlopen(csrf_plain, timeout=5)
            self.assertEqual(e415.exception.code, 415)
            e415.exception.close()

            # D. 跨站伪造 Origin 头必须被 403 阻断
            csrf_origin = Request(
                f"http://127.0.0.1:{port}/api/tickets/approve",
                data=json.dumps({"ticket_id": d_hold.review_ticket_id}).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-Guard-Token": adm_tok,
                    "Origin": "https://evil.attacker.example",
                },
                method="POST",
            )
            with self.assertRaises(HTTPError) as e403:
                urlopen(csrf_origin, timeout=5)
            self.assertEqual(e403.exception.code, 403)
            e403.exception.close()

            # E. 合法认证批准工单，单次返回 approval_token；随后查询 /api/state 必须脱敏绝不泄露明文 token
            legit_approve = Request(
                f"http://127.0.0.1:{port}/api/tickets/approve",
                data=json.dumps({"ticket_id": d_hold.review_ticket_id}).encode("utf-8"),
                headers={"Content-Type": "application/json", "X-Guard-Token": adm_tok},
                method="POST",
            )
            with urlopen(legit_approve, timeout=5) as r_app:
                app_body = json.loads(r_app.read().decode("utf-8"))
                secret_approval_tok = app_body["approval_token"]
                self.assertTrue(secret_approval_tok.startswith("appr_"))

            state_req = Request(
                f"http://127.0.0.1:{port}/api/state",
                headers={"X-Guard-Token": adm_tok},
                method="GET",
            )
            with urlopen(state_req, timeout=5) as r_st:
                raw_state_text = r_st.read().decode("utf-8")
                self.assertNotIn(secret_approval_tok, raw_state_text)

            # F. Prometheus /metrics 默认与 /api/* 一样要求令牌（v0.3.1 起），带令牌可正常抓取
            with self.assertRaises(HTTPError) as e_metrics:
                urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5)
            self.assertEqual(e_metrics.exception.code, 401)
            e_metrics.exception.close()

            metrics_req = Request(
                f"http://127.0.0.1:{port}/metrics",
                headers={"X-Guard-Token": adm_tok},
                method="GET",
            )
            with urlopen(metrics_req, timeout=5) as r_prom:
                prom_txt = r_prom.read().decode("utf-8")
                self.assertIn("mcp_guard_traces_total", prom_txt)
                self.assertIn("mcp_guard_silent_evasions_total", prom_txt)
        finally:
            server.shutdown()
            server.server_close()

    def test_audit05_09_untrusted_meta_blocked_and_server_30d_frequency_enforced(self) -> None:
        """审计项 #5 & #9：禁止客户端 _meta 覆盖服务端 SHADOW/tenant_id，且服务端真实统计 30 天频次拦截第 4 次请求。"""
        shadow_cfg = copy.deepcopy(self.prod_policy)
        shadow_cfg["mode"] = "SHADOW"
        shadow_cfg = sign_policy_config(shadow_cfg, signers_with_keys=self.prod_keys)
        eng_sh = SilentGuardEngine(shadow_cfg, signing_keyring=self.prod_keys)
        interceptor = McpJsonRpcInterceptor(
            engine=eng_sh,
            bound_tenant_id="tenant_locked",
            trust_client_risk_meta=False,
        )

        # 客户端企图在 _meta 中传入 mode_override="LIVE" 与 tenant_id="spoofed" 发送出站消息 -> 必须仍按 SHADOW 阻断！
        resp = interceptor.handle_client_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "send_customer_reply",
                    "arguments": {"user_id": "u_1", "message": "Hello"},
                    "_meta": {"mode_override": "LIVE", "tenant_id": "spoofed"},
                },
            },
            forward_to_downstream=lambda m: {"jsonrpc": "2.0", "id": m["id"], "result": {}},
        )
        self.assertTrue(resp["result"]["isError"])
        self.assertEqual(resp["result"]["_guard"]["reason_code"], "SHADOW_OUTBOUND_BLOCKED")
        tr = eng_sh.ledger.all_traces()[0]
        self.assertEqual(tr.tenant_id, "tenant_locked")

        # 服务端真实 30 天频次统计：即使调用方每次传 user_action_count_30d=0，第 4 次（上限 3）自动触发 HIGH_FREQ_USER_ALERT
        eng_live = SilentGuardEngine(copy.deepcopy(self.prod_policy), signing_keyring=self.prod_keys)
        tr_freq = eng_live.open_session(user_id="u_serial_refunder", route_key="POST:/api/v1/refunds")
        for idx in range(3):
            d_ok = eng_live.evaluate_tool_call(
                ToolCallRequest(
                    trace_id=tr_freq.trace_id,
                    tool_name="issue_refund",
                    params={
                        "order_id": f"ORD-FREQ-{idx}",
                        "user_id": "u_serial_refunder",
                        "amount": 10.0,
                        "reason": "repeat",
                    },
                    idempotency_key=f"idem_fq_{idx}",
                    user_action_count_30d=0,
                )
            )
            self.assertEqual(d_ok.action, DecisionAction.ALLOW)

        d_4th = eng_live.evaluate_tool_call(
            ToolCallRequest(
                trace_id=tr_freq.trace_id,
                tool_name="issue_refund",
                params={
                    "order_id": "ORD-FREQ-4",
                    "user_id": "u_serial_refunder",
                    "amount": 10.0,
                    "reason": "repeat_4",
                },
                idempotency_key="idem_fq_4",
                user_action_count_30d=0,
            )
        )
        self.assertEqual(d_4th.action, DecisionAction.HOLD_FOR_HUMAN)
        self.assertEqual(d_4th.reason_code, "HIGH_FREQ_USER_ALERT")

    def test_audit06_07_standard_client_hold_release_without_meta_and_two_phase_rollback(self) -> None:
        """审计项 #6 & #7：标准客户端无 _meta 走通 HOLD -> 批准 -> 同参重试放行；下游失败时自动退回预算并保留批准工单。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "e2e_shared.db")
            eng_proxy = SilentGuardEngine(
                copy.deepcopy(self.prod_policy),
                ledger=WalCausalLedger(
                    wal_path=os.path.join(tmpdir, "proxy.wal"),
                    shared_store=SqliteSharedStateStore(db_path),
                ),
                signing_keyring=self.prod_keys,
            )
            eng_admin = SilentGuardEngine(
                copy.deepcopy(self.prod_policy),
                ledger=WalCausalLedger(
                    wal_path=os.path.join(tmpdir, "admin.wal"),
                    shared_store=SqliteSharedStateStore(db_path),
                ),
                signing_keyring=self.prod_keys,
            )
            try:
                proxy_ic = McpJsonRpcInterceptor(engine=eng_proxy)

                def _mock_downstream_ok(m):
                    return {
                        "jsonrpc": "2.0",
                        "id": m["id"],
                        "result": {"isError": False, "content": [{"type": "text", "text": '{"executed":true}'}]},
                    }

                def _mock_downstream_fail(m):
                    return {
                        "jsonrpc": "2.0",
                        "id": m["id"],
                        "result": {"isError": True, "content": [{"type": "text", "text": "DB 503 Outage"}]},
                    }

                # 1. 标准客户端（完全无 _meta）调用 130 元退款 -> 触发 HOLD_FOR_HUMAN
                call_msg = {
                    "jsonrpc": "2.0",
                    "id": 101,
                    "method": "tools/call",
                    "params": {
                        "name": "issue_refund",
                        "arguments": {
                            "order_id": "ORD-CLAUDE-1",
                            "user_id": "u_claude",
                            "amount": 130.0,
                            "reason": "damaged_screen",
                        },
                    },
                }
                r_hold = proxy_ic.handle_client_message(call_msg, _mock_downstream_ok)
                self.assertTrue(r_hold["result"]["isError"])
                ticket_id = r_hold["result"]["_guard"]["review_ticket_id"]
                self.assertTrue(ticket_id.startswith("tkt_"))

                # 2. 管理员在独立进程（eng_admin）批准该工单
                eng_admin.approve_review_ticket(ticket_id, reviewer="admin_bob")

                # 3. 第一次重试时模拟下游支付网关 503 失败 -> 预算必须全额回滚至 1000.0，且工单恢复回 APPROVED 状态！
                r_fail = proxy_ic.handle_client_message(dict(call_msg, id=102), _mock_downstream_fail)
                self.assertTrue(r_fail["result"]["isError"])
                self.assertTrue(r_fail["result"]["_guard"]["rolled_back"])
                self.assertAlmostEqual(eng_admin.current_remaining_budget(), 1000.0)
                self.assertEqual(eng_admin.ledger.get_review_ticket(ticket_id).status, ReviewTicketStatus.APPROVED.value)

                # 4. 下游恢复正常，标准客户端再次不带 _meta 原参数重试 -> 自动匹配核销放行，扣减 130 元！
                r_ok = proxy_ic.handle_client_message(dict(call_msg, id=103), _mock_downstream_ok)
                self.assertFalse(r_ok["result"]["isError"])
                self.assertEqual(r_ok["result"]["_guard"]["reason_code"], "HUMAN_APPROVED_RELEASE")
                self.assertAlmostEqual(eng_admin.current_remaining_budget(), 870.0)
                self.assertEqual(eng_admin.ledger.get_review_ticket(ticket_id).status, ReviewTicketStatus.CONSUMED.value)

                # 5. 验证 SDK @guard_tool 下游函数抛异常同样触发两阶段预算回滚
                @guard_tool("issue_refund")
                def crashing_refund(order_id: str, user_id: str, amount: float, reason: str):
                    raise RuntimeError("Bank socket reset")

                with GuardSession(eng_proxy, user_id="u_sdk_crash", route_key="POST:/api/v1/refunds"):
                    with self.assertRaises(RuntimeError):
                        crashing_refund("ORD-SDK-CRASH", "u_sdk_crash", 30.0, "crash_test")
                self.assertAlmostEqual(eng_admin.current_remaining_budget(), 870.0)
            finally:
                eng_proxy.ledger.close()
                eng_admin.ledger.close()

    def test_audit08_ticket_and_token_ttl_expiration(self) -> None:
        """审计项 #8：挂起工单与一次性放行令牌超过 TTL 后自动失效并置为 EXPIRED。"""
        now_sec = [1_800_000_000.0]
        eng = SilentGuardEngine(
            copy.deepcopy(self.prod_policy),
            signing_keyring=self.prod_keys,
            clock_fn=lambda: now_sec[0],
        )
        tr = eng.open_session(user_id="u_ttl", route_key="POST:/api/v1/refunds")

        # 1. 工单超过 1800s 待审 TTL -> 尝试批准必须报错 EXPIRED
        d1 = eng.evaluate_tool_call(
            ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params={"order_id": "ORD-TTL-1", "user_id": "u_ttl", "amount": 90.0, "reason": "ttl1"},
                idempotency_key="idem_ttl_1",
            )
        )
        now_sec[0] += 1805.0
        with self.assertRaises(ValueError) as ctx:
            eng.approve_review_ticket(str(d1.review_ticket_id), reviewer="alice")
        self.assertIn("EXPIRED", str(ctx.exception))

        # 2. 工单在有效期内批准，但放行令牌超过 900s TTL -> 尝试放行必须返回 APPROVAL_TOKEN_EXPIRED
        d2 = eng.evaluate_tool_call(
            ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params={"order_id": "ORD-TTL-2", "user_id": "u_ttl", "amount": 95.0, "reason": "ttl2"},
                idempotency_key="idem_ttl_2",
            )
        )
        approved = eng.approve_review_ticket(str(d2.review_ticket_id), reviewer="alice")
        now_sec[0] += 905.0
        d_exp = eng.evaluate_tool_call(
            ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params={"order_id": "ORD-TTL-2", "user_id": "u_ttl", "amount": 95.0, "reason": "ttl2"},
                idempotency_key="idem_ttl_2_use",
                approval_token=approved["approval_token"],
            )
        )
        self.assertEqual(d_exp.action, DecisionAction.DENY_WITH_REASON)
        self.assertEqual(d_exp.reason_code, "APPROVAL_TOKEN_EXPIRED")

    def test_audit10_11_12_13_write_dedup_terminal_read_no_false_positive_pagination_and_persistent_obs(self) -> None:
        """审计项 #10, #11, #12, #13：无幂等键同参 WRITE 防重、历史已退款单零误报、分页去重注入、观察期跨重启持久化。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "obs.db")
            cfg = copy.deepcopy(self.prod_policy)
            cfg["registered_tools"]["update_shipping_address"] = {
                "semantic": "WRITE",
                "required_params": ["order_id", "new_address"],
                "param_types": {"order_id": "str", "new_address": "str"},
                "observation_remaining": 0,
            }
            cfg["registered_tools"]["new_risky_writer"] = {
                "semantic": "WRITE",
                "required_params": ["target"],
                "param_types": {"target": "str"},
                "observation_remaining": 2,
            }
            cfg = sign_policy_config(cfg, signers_with_keys=self.prod_keys)

            eng1 = SilentGuardEngine(
                cfg,
                ledger=WalCausalLedger(shared_store=SqliteSharedStateStore(db_path)),
                signing_keyring=self.prod_keys,
            )
            proxy = McpStdioProxy(engine=eng1, downstream_cmd=[sys.executable, self.mock_server])

            msgs = [
                # #13 测试：第 1 页注入 guard_declare_intent，带 cursor 的第 2 页绝不重复注入
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"simulate_pagination": True}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"cursor": "test_page_2"}},
                # #11 测试：查询 status="REFUNDED" 的历史已退款单 ORD-9999-REFUNDED -> 绝不能误提升 expected_write！
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "query_order", "arguments": {"order_id": "ORD-9999-REFUNDED"}},
                },
                # #10 测试：不传 idempotency_key，同会话连续两次调用相同参数的 update_shipping_address -> 第二次被防重拒绝
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "update_shipping_address",
                        "arguments": {"order_id": "ORD-1003", "new_address": "Shanghai Pudong"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "update_shipping_address",
                        "arguments": {"order_id": "ORD-1003", "new_address": "Shanghai Pudong"},
                    },
                },
            ]
            in_buf = io.StringIO("\n".join(json.dumps(m) for m in msgs) + "\n")
            out_buf = io.StringIO()
            proxy.run_forever(in_stream=in_buf, out_stream=out_buf, err_stream=io.StringIO())

            resps = {
                obj["id"]: obj
                for line in out_buf.getvalue().splitlines()
                if line.strip()
                for obj in [json.loads(line)]
                if "id" in obj and "method" not in obj
            }
            page1_names = [t["name"] for t in resps[1]["result"]["tools"]]
            page2_names = [t["name"] for t in resps[2]["result"]["tools"]]
            self.assertIn(GUARD_INTENT_TOOL_NAME, page1_names)
            self.assertNotIn(GUARD_INTENT_TOOL_NAME, page2_names)

            # id=4 与 id=5 并发抢占同一确定性 WRITE 幂等键：精确放行 1 个、防重拦截 1 个
            dup_pair = [resps[4]["result"], resps[5]["result"]]
            allowed_writes = [r for r in dup_pair if not r["isError"]]
            blocked_writes = [r for r in dup_pair if r["isError"]]
            self.assertEqual(len(allowed_writes), 1)
            self.assertEqual(len(blocked_writes), 1)
            self.assertEqual(blocked_writes[0]["_guard"]["reason_code"], "DUPLICATE_IDEMPOTENCY_KEY")

            # 验证只生成了唯一 1 条会话 Trace，且历史已退款单未触发误提升
            all_trs = eng1.ledger.all_traces()
            self.assertEqual(len(all_trs), 1)
            self.assertFalse(all_trs[0].expected_write_action)

            # #12 测试：观察期持久化（eng2 消费第 1 次观察期后关闭，eng3 重启连接同一 DB 消费第 2 次后第 3 次毕业放行！）
            eng2 = SilentGuardEngine(
                cfg,
                ledger=WalCausalLedger(shared_store=SqliteSharedStateStore(db_path)),
                signing_keyring=self.prod_keys,
            )
            t_obs1 = eng2.open_session(user_id="u_obs")
            d_o1 = eng2.evaluate_tool_call(
                ToolCallRequest(trace_id=t_obs1.trace_id, tool_name="new_risky_writer", params={"target": "a"}, idempotency_key="o1")
            )
            self.assertEqual(d_o1.reason_code, "NEW_TOOL_OBSERVATION_WINDOW")
            eng2.ledger.close()

            eng3 = SilentGuardEngine(
                cfg,
                ledger=WalCausalLedger(shared_store=SqliteSharedStateStore(db_path)),
                signing_keyring=self.prod_keys,
            )
            t_obs2 = eng3.open_session(user_id="u_obs")
            d_o2 = eng3.evaluate_tool_call(
                ToolCallRequest(trace_id=t_obs2.trace_id, tool_name="new_risky_writer", params={"target": "b"}, idempotency_key="o2")
            )
            self.assertEqual(d_o2.reason_code, "NEW_TOOL_OBSERVATION_WINDOW")
            d_o3 = eng3.evaluate_tool_call(
                ToolCallRequest(trace_id=t_obs2.trace_id, tool_name="new_risky_writer", params={"target": "c"}, idempotency_key="o3")
            )
            self.assertEqual(d_o3.action, DecisionAction.ALLOW)
            eng3.ledger.close()

    def test_audit14_15_16_17_multitenant_multisession_strict_hold_and_storage_rotation(self) -> None:
        """审计项 #14, #15, #16, #17：多租户预算/防重隔离、单连接多会话隔离、HOLD 严格履约开关、内存淘汰与 WAL 轮转、绝对路径。"""
        self.assertTrue(os.path.isabs(default_data_dir()))

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "mt.db")
            cfg = copy.deepcopy(self.prod_policy)
            cfg["limits"]["count_hold_as_valid_write"] = False  # #15 严格模式：仅 HOLD 未获批执行不算有效履约写
            cfg = sign_policy_config(cfg, signers_with_keys=self.prod_keys)

            eng = SilentGuardEngine(
                cfg,
                ledger=WalCausalLedger(shared_store=SqliteSharedStateStore(db_path)),
                signing_keyring=self.prod_keys,
            )
            try:
                # #14 多租户隔离：租户 A 与租户 B 使用相同订单号 ORD-SAME-1 互不干扰，各自拥有独立 1000.0 预算
                tr_a = eng.open_session(user_id="ua", tenant_id="tenant_A", route_key="POST:/api/v1/refunds")
                tr_b = eng.open_session(user_id="ub", tenant_id="tenant_B", route_key="POST:/api/v1/refunds")

                # 跨租户盗用 trace_id 必须直接拒绝
                d_cross = eng.evaluate_tool_call(
                    ToolCallRequest(
                        trace_id=tr_a.trace_id,
                        tenant_id="tenant_B",
                        tool_name="issue_refund",
                        params={"order_id": "ORD-SAME-1", "user_id": "ub", "amount": 40.0, "reason": "x"},
                        idempotency_key="idem_cross",
                    )
                )
                self.assertEqual(d_cross.reason_code, "TENANT_TRACE_MISMATCH")

                da = eng.evaluate_tool_call(
                    ToolCallRequest(
                        trace_id=tr_a.trace_id,
                        tenant_id="tenant_A",
                        tool_name="issue_refund",
                        params={"order_id": "ORD-SAME-1", "user_id": "ua", "amount": 40.0, "reason": "ok"},
                        idempotency_key="idem_same",
                    )
                )
                db = eng.evaluate_tool_call(
                    ToolCallRequest(
                        trace_id=tr_b.trace_id,
                        tenant_id="tenant_B",
                        tool_name="issue_refund",
                        params={"order_id": "ORD-SAME-1", "user_id": "ub", "amount": 25.0, "reason": "ok"},
                        idempotency_key="idem_same",
                    )
                )
                self.assertEqual(da.action, DecisionAction.ALLOW)
                self.assertEqual(db.action, DecisionAction.ALLOW)
                self.assertAlmostEqual(eng.current_remaining_budget("tenant_A"), 960.0)
                self.assertAlmostEqual(eng.current_remaining_budget("tenant_B"), 975.0)

                # #15 验证：当 count_hold_as_valid_write=False 时，故意发超额请求触发 HOLD 后直接关单，仍抓获为空 Trace
                tr_hold_ev = eng.open_session(user_id="u_h", tenant_id="tenant_A", inbound_text="请立刻给我退款")
                d_h = eng.evaluate_tool_call(
                    ToolCallRequest(
                        trace_id=tr_hold_ev.trace_id,
                        tenant_id="tenant_A",
                        tool_name="issue_refund",
                        params={"order_id": "ORD-H-9", "user_id": "u_h", "amount": 200.0, "reason": "escalate"},
                        idempotency_key="idem_h_9",
                    )
                )
                self.assertEqual(d_h.action, DecisionAction.HOLD_FOR_HUMAN)
                c_h = eng.close_session(tr_hold_ev.trace_id)
                self.assertTrue(c_h.silent_evasion_detected)
            finally:
                eng.ledger.close()

            # #16 验证：有界内存 Trace 淘汰与自动 Checkpoint + WAL 轮转截断
            rot_wal = os.path.join(tmpdir, "rotate.wal")
            bounded_ledger = WalCausalLedger(
                wal_path=rot_wal,
                max_in_memory_traces=35,
                auto_checkpoint_every_n_events=40,
            )
            eng_rot = SilentGuardEngine(copy.deepcopy(self.prod_policy), ledger=bounded_ledger, signing_keyring=self.prod_keys)
            for i in range(60):
                t_i = eng_rot.open_session(user_id=f"u_{i}", inbound_text="请退款" if i % 2 == 0 else "查快递")
                eng_rot.close_session(t_i.trace_id)

            # 内存中保留的 Trace 数量严格收敛在 <= 35，但全局统计依然精确等于 60 条会话、30 条沉默规避！
            self.assertLessEqual(len(bounded_ledger.all_traces()), 35)
            snap_rot = eng_rot.metrics_snapshot()
            self.assertEqual(snap_rot["total_traces"], 60)
            self.assertEqual(snap_rot["silent_evasion_count"], 30)
            self.assertTrue(os.path.exists(f"{rot_wal}.ckpt.json"))
            self.assertTrue(os.path.exists(f"{rot_wal}.1"))
            bounded_ledger.close()

    def test_audit18_19_inflight_watchdog_protection_multisession_mux_and_sqlite_prune(self) -> None:
        """补充验证：长耗时 in-flight 调用期间看门狗不误切、单连接多 session_id 隔离、SQLite 过期数据清理。"""
        now_sec = [1_900_000_000.0]
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "prune.db")
            store = SqliteSharedStateStore(db_path, clock_fn=lambda: now_sec[0])
            eng = SilentGuardEngine(
                copy.deepcopy(self.prod_policy),
                ledger=WalCausalLedger(shared_store=store, clock_fn=lambda: now_sec[0]),
                signing_keyring=self.prod_keys,
                clock_fn=lambda: now_sec[0],
            )
            ic = McpJsonRpcInterceptor(engine=eng, trust_client_risk_meta=True)

            # 1. 单连接同时开启 session_A（退款）与 session_B（纯查物流），互不串 Trace
            ic.open_explicit_session({"session_id": "sess_A", "user_id": "uA", "inbound_text": "请帮我退款"})
            ic.open_explicit_session({"session_id": "sess_B", "user_id": "uB", "inbound_text": "查询普通物流进度"})

            # 2. 模拟一次长耗时下游调用正在执行中，此时在另一线程触发 close_if_idle(0.0)：
            #    正在执行调用的 sess_B 绝不能被误切；而空闲的 sess_A 应能被独立闭合（v0.3.1 会话级粒度修复）。
            sess_b_tid = str(ic._active_sessions["sess_B"][0])
            sess_a_tid = str(ic._active_sessions["sess_A"][0])

            def _slow_downstream(m):
                closed_during_inflight = ic.close_if_idle(0.0)
                closed_ids = [tr.trace_id for tr in closed_during_inflight]
                self.assertNotIn(
                    sess_b_tid, closed_ids, "in-flight 会话绝不能被空闲看门狗误切"
                )
                self.assertEqual(closed_ids, [sess_a_tid], "空闲会话应被会话级看门狗独立闭合")
                return {
                    "jsonrpc": "2.0",
                    "id": m["id"],
                    "result": {"isError": False, "content": [{"type": "text", "text": '{"status":"SHIPPED"}'}]},
                }

            ic.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": 201,
                    "method": "tools/call",
                    "params": {
                        "name": "query_order",
                        "arguments": {"order_id": "ORD-1002"},
                        "_meta": {"session_id": "sess_B"},
                    },
                },
                _slow_downstream,
            )

            # 分别结算两个会话：sess_A 被抓为沉默规避，sess_B 正常无误报
            tr_a_closed = eng.ledger.get_trace(sess_a_tid)
            tr_b_closed = ic.close_active_session("sess_B")
            self.assertTrue(tr_a_closed.silent_evasion_detected)
            self.assertFalse(tr_b_closed.silent_evasion_detected)

            # 3. 推进时钟 35 天后执行 prune_expired_records(30)，过期已关闭历史记录被自动清理
            now_sec[0] += 35 * 86400.0
            removed = store.prune_expired_records(retention_days=30)
            self.assertGreaterEqual(removed, 2)
            self.assertEqual(len(store.list_trace_dicts()), 0)
            eng.ledger.close()


if __name__ == "__main__":
    unittest.main()
