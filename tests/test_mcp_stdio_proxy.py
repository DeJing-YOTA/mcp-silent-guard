# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""标准 MCP stdio 透明拦截代理子进程端到端集成测试与本地 Web 审计看板 API 测试。"""

import io
import json
import os
import sys
import tempfile
import threading
import unittest
from urllib.request import Request, urlopen

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from mcp_silent_guard import SilentGuardEngine
from mcp_silent_guard.dashboard import builtin_default_policy, create_dashboard_server
from mcp_silent_guard.mcp_proxy import McpStdioProxy


class TestMcpStdioProxyAndDashboard(unittest.TestCase):
    """验证真实子进程 MCP JSON-RPC 2.0 代理拦截与 Web 审计看板接口。"""

    def test_end_to_end_mcp_stdio_proxy_subprocess(self) -> None:
        mock_server_script = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "examples", "mock_mcp_refund_server.py")
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            wal_path = os.path.join(tmpdir, "mcp_e2e.wal")
            from mcp_silent_guard import WalCausalLedger

            ledger = WalCausalLedger(wal_path=wal_path)
            engine = SilentGuardEngine(
                policy_config=builtin_default_policy(),
                ledger=ledger,
                allow_dev_keys=True,
            )

            proxy = McpStdioProxy(
                engine=engine,
                downstream_cmd=[sys.executable, mock_server_script],
            )

            rpc_requests = [
                # 1. MCP 握手与工具列表透传
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                # 2. 开启第一个会话（预期写：退款），合规执行 20 元退款 + 拦截 8888 元越权退款
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "notifications/guard/session_open",
                    "params": {
                        "user_id": "u_mcp_1",
                        "entity_id": "ORD-1001",
                        "inbound_text": "包裹坏了请帮我申请退款",
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "issue_refund",
                        "arguments": {
                            "order_id": "ORD-1001",
                            "user_id": "u_mcp_1",
                            "amount": 20.0,
                            "reason": "damaged",
                        },
                        "_meta": {"idempotency_key": "mcp_idem_ok"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "issue_refund",
                        "arguments": {
                            "order_id": "ORD-9999",
                            "user_id": "u_mcp_1",
                            "amount": 8888.0,
                            "reason": "drain_wallet",
                        },
                        "_meta": {"idempotency_key": "mcp_idem_attack"},
                    },
                },
                {"jsonrpc": "2.0", "id": 6, "method": "notifications/guard/session_close", "params": {}},
                # 3. 开启第二个会话（预期写：退款），Agent 只调 query_order 然后直接断开 stdin（模拟偷懒结束会话）
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "notifications/guard/session_open",
                    "params": {
                        "user_id": "u_mcp_lazy",
                        "entity_id": "ORD-1002",
                        "inbound_text": "发错货了我要立刻退款",
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {
                        "name": "query_order",
                        "arguments": {"order_id": "ORD-1002"},
                    },
                },
            ]

            in_buf = io.StringIO("\n".join(json.dumps(r, ensure_ascii=False) for r in rpc_requests) + "\n")
            out_buf = io.StringIO()
            err_buf = io.StringIO()

            rc = proxy.run_forever(in_stream=in_buf, out_stream=out_buf, err_stream=err_buf)
            self.assertEqual(rc, 0)

            responses = {
                obj["id"]: obj
                for line in out_buf.getvalue().splitlines()
                if line.strip()
                for obj in [json.loads(line)]
                if "id" in obj
            }

            # 验证 initialize 与 tools/list 正常透传
            self.assertEqual(responses[1]["result"]["serverInfo"]["name"], "mock-commerce-mcp-server")
            self.assertGreaterEqual(len(responses[2]["result"]["tools"]), 4)

            # 验证 id=4 合规退款放行并由下游真实执行
            self.assertFalse(responses[4]["result"]["isError"])
            self.assertEqual(responses[4]["result"]["_guard"]["action"], "ALLOW")

            # 验证 id=5 超硬上限退款被网关物理阻断，返回 isError=True
            self.assertTrue(responses[5]["result"]["isError"])
            self.assertEqual(responses[5]["result"]["_guard"]["reason_code"], "EXCEEDS_HARD_CAP")

            # 验证第二个会话在连接结束时被自动闭合且抓获为 SILENT_EVASION
            snap = engine.metrics_snapshot()
            self.assertEqual(snap["closed_traces"], 2)
            self.assertEqual(snap["silent_evasion_count"], 1)
            self.assertTrue(snap["coverage_alert_active"])

            # 同时验证下游主动推送的 notifications/progress 被无错位透传至上游输出流
            notifs = [
                json.loads(line)
                for line in out_buf.getvalue().splitlines()
                if line.strip() and json.loads(line).get("method") == "notifications/progress"
            ]
            self.assertGreaterEqual(len(notifs), 2)

    def test_visual_audit_dashboard_http_endpoints(self) -> None:
        engine = SilentGuardEngine(builtin_default_policy(), allow_dev_keys=True)
        server = create_dashboard_server(
            engine,
            host="127.0.0.1",
            port=0,
            enable_demo_api=True,
            admin_token="test_cockpit_secret_token",
        )
        port = server.server_address[1]
        auth_hdrs = {
            "X-Guard-Token": "test_cockpit_secret_token",
            "Content-Type": "application/json",
        }
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            # 1. GET / HTML 页面可正常加载
            with urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                html = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertIn("MCP Silent Guard", html)

            # 2. POST /api/simulate 一键注入攻防流量
            req = Request(f"http://127.0.0.1:{port}/api/simulate", data=b"{}", headers=auth_hdrs, method="POST")
            with urlopen(req, timeout=5) as resp:
                sim_data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(sim_data["injected"], 6)
                self.assertGreaterEqual(sim_data["metrics"]["silent_evasion_count"], 2)

            # 3. GET /api/state 返回完整 traces 与同权审计队列
            state_req = Request(
                f"http://127.0.0.1:{port}/api/state",
                headers={"X-Guard-Token": "test_cockpit_secret_token"},
                method="GET",
            )
            with urlopen(state_req, timeout=5) as resp:
                state = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(len(state["traces"]), 6)
                self.assertGreaterEqual(len(state["audit_queue"]), 3)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
