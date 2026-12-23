# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""v0.3.1 加固回归集（对 v0.3.0 独立复测发现的 R1~R11 逐条硬断言）。

R1  畸形 _meta 不得使代理崩溃（请求级隔离）
R2  零信任模式下 user_id/tenant_id 不得由客户端决定
R3  不得跨用户复用他人已批准的 HOLD 工单
R4  SQLite 过期防重键与终态工单必须可清理
R5  内存池防重集合须按保留窗口收缩（且不得削弱保留窗内跨窗防重）
R6  /metrics 默认要求令牌；非法 limit 不得断连
R7  未结算预占须按 TTL 回收
R8  不得跨主体抢占 session_id / 关闭他人会话
R9  WAL 检查点须保留扣减聚合账目（明细截断也可精确恢复）
R10 入站可见性边界（客户端自报 route_key 不构成可信写基线）
R11 空闲看门狗须按会话粒度工作
"""

import copy
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from mcp_silent_guard import (
    ConfidenceBucket,
    DecisionAction,
    ReviewTicketStatus,
    SilentGuardEngine,
    SqliteSharedStateStore,
    ToolCallRequest,
    WalCausalLedger,
    sign_policy_config,
)
from mcp_silent_guard.dashboard import builtin_default_policy, create_dashboard_server
from mcp_silent_guard.mcp_proxy import McpJsonRpcInterceptor, McpStdioProxy
from mcp_silent_guard.expected_write import AhoCorasickAutomaton
from mcp_silent_guard.sharded_budget import ShardedBudgetPool


AK = {"sec_a": "v031_secret_aaa_9911", "infra_b": "v031_secret_bbb_7722"}


def _policy(mutate=None) -> dict:
    cfg = copy.deepcopy(builtin_default_policy())
    if mutate:
        mutate(cfg)
    return sign_policy_config(cfg, signers_with_keys=AK)


def _ok(m):
    return {"jsonrpc": "2.0", "id": m["id"], "result": {"isError": False, "content": [{"type": "text", "text": "ok"}]}}


class TestV031Hardening(unittest.TestCase):
    # ---------- R1 ----------
    def test_r1_malformed_meta_cannot_crash_proxy(self) -> None:
        """R1：脏 _meta（非整数状态位图/超长/负数/布尔）只能使该条请求被降级，代理主循环必须存活。"""
        bad_metas = [
            {"entity_state_bitmap": "abc"},
            {"entity_state_bitmap": None},
            {"entity_state_bitmap": True},
            {"entity_state_bitmap": -5},
            {"entity_state_bitmap": 10 ** 30},
            {"entity_state_bitmap": [1, 2]},
            {"user_action_count_30d": "not-a-number"},
        ]
        eng = SilentGuardEngine(_policy(), signing_keyring=AK)
        ic = McpJsonRpcInterceptor(engine=eng, trust_client_risk_meta=True)
        for idx, meta in enumerate(bad_metas):
            resp = ic.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "tools/call",
                    "params": {"name": "query_order", "arguments": {"order_id": f"ORD-{idx}"}, "_meta": meta},
                },
                _ok,
            )
            self.assertIsInstance(resp, dict, f"_meta {meta} 必须得到结构化响应")
        eng.ledger.close()

    def test_r1b_proxy_run_forever_survives_malformed_request(self) -> None:
        """R1：真实 stdio 管道下，一条畸形 _meta 后必须仍能继续服务后续请求。"""
        mock = (
            "import sys,json\n"
            "for line in sys.stdin:\n"
            "    m=json.loads(line)\n"
            "    if 'id' in m:\n"
            "        print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'isError':False,'content':[]}}),flush=True)\n"
        )
        tmp = tempfile.mkdtemp(prefix="r1b_")
        eng = SilentGuardEngine(
            _policy(), signing_keyring=AK, ledger=WalCausalLedger(wal_path=os.path.join(tmp, "a.wal"))
        )
        try:
            proxy = McpStdioProxy(engine=eng, downstream_cmd=[sys.executable, "-c", mock])
            msgs = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "query_order", "arguments": {"order_id": "Q1"}, "_meta": {"entity_state_bitmap": "abc"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "query_order", "arguments": {"order_id": "Q2"}},
                },
            ]
            inb = io.StringIO("\n".join(json.dumps(m) for m in msgs) + "\n")
            out = io.StringIO()
            rc = proxy.run_forever(in_stream=inb, out_stream=out, err_stream=io.StringIO())
            self.assertEqual(rc, 0, "代理必须正常返回而非抛异常")
            resps = {
                o["id"]: o
                for line in out.getvalue().splitlines()
                if line.strip()
                for o in [json.loads(line)]
                if "id" in o and "method" not in o
            }
            self.assertIn(2, resps, "畸形请求之后的有效请求必须仍被处理")
            self.assertFalse(resps[2]["result"]["isError"])
        finally:
            eng.ledger.close()
            shutil.rmtree(tmp, ignore_errors=True)

    # ---------- R2 ----------
    def test_r2_untrusted_user_and_tenant_cannot_be_spoofed(self) -> None:
        """R2：零信任模式下，_meta 里的 user_id 不得改变 trace 归属，频次也不得被轮换绕过。"""
        eng = SilentGuardEngine(_policy(), signing_keyring=AK)
        ic = McpJsonRpcInterceptor(
            engine=eng, bound_tenant_id="T_LOCKED", bound_user_id="HOST_USER", trust_client_risk_meta=False
        )
        for i in range(4):
            ic.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": i,
                    "method": "tools/call",
                    "params": {
                        "name": "issue_refund",
                        "arguments": {"order_id": f"R2-{i}", "user_id": "x", "amount": 10.0, "reason": "r"},
                        "_meta": {"user_id": f"spoof_{i}", "tenant_id": "SPOOF_TENANT"},
                    },
                },
                _ok,
            )
        traces = eng.ledger.all_traces()
        self.assertTrue(traces)
        self.assertEqual({t.tenant_id for t in traces}, {"T_LOCKED"})
        self.assertEqual({t.user_id for t in traces}, {"HOST_USER"})
        # 频次必须按真实主体累计：上限 3，第 4 次必须 HOLD
        codes = []
        tr = eng.open_session(user_id="HOST_USER", tenant_id="T_LOCKED", route_key="POST:/api/v1/refunds")
        for i in range(4):
            d = eng.evaluate_tool_call(
                ToolCallRequest(
                    trace_id=tr.trace_id,
                    tenant_id="T_LOCKED",
                    tool_name="issue_refund",
                    params={"order_id": f"F-{i}", "user_id": "x", "amount": 10.0, "reason": "r"},
                    idempotency_key=f"freq_{i}",
                    user_action_count_30d=0,
                )
            )
            codes.append(d.reason_code)
        self.assertEqual(codes[-1], "HIGH_FREQ_USER_ALERT")
        eng.ledger.close()

    def test_r2b_borrowed_trace_id_is_rejected(self) -> None:
        """R2：零信任模式下不得借用他人 trace_id 记录写入（否则可躲避空动作扫描）。"""
        eng = SilentGuardEngine(_policy(), signing_keyring=AK)
        victim = eng.open_session(user_id="victim_A", inbound_text="你好")
        ic = McpJsonRpcInterceptor(engine=eng, bound_tenant_id="default", bound_user_id="agent_self")
        resp = ic.handle_client_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "issue_refund",
                    "arguments": {"order_id": "BORROW", "user_id": "x", "amount": 5.0, "reason": "r"},
                    "_meta": {"trace_id": victim.trace_id},
                },
            },
            _ok,
        )
        self.assertTrue(resp["result"]["isError"])
        self.assertIn(
            resp["result"]["_guard"]["reason_code"],
            {"MISSING_INBOUND_TRACE", "TRACE_ALREADY_CLOSED"},
        )
        # 受害者 trace 不得被写入任何 gateway span
        tr = eng.ledger.get_trace(victim.trace_id)
        self.assertFalse([s for s in tr.spans if s.actor_type == "gateway_guard"])
        eng.ledger.close()

    # ---------- R3 ----------
    def test_r3_cross_user_cannot_reuse_approved_ticket(self) -> None:
        """R3：用户 A 的已批准工单，不得被无关用户 B 以相同参数核销。"""
        cfg = _policy(
            lambda c: c["registered_tools"].__setitem__(
                "update_addr",
                {
                    "semantic": "WRITE",
                    "required_params": ["order_id", "addr"],
                    "param_types": {"order_id": "str", "addr": "str"},
                    "entity_id_field": "order_id",
                    "observation_remaining": 0,
                },
            )
        )
        tmp = tempfile.mkdtemp(prefix="r3_")
        db = os.path.join(tmp, "s.db")
        eng = SilentGuardEngine(
            cfg,
            ledger=WalCausalLedger(wal_path=os.path.join(tmp, "w.wal"), shared_store=SqliteSharedStateStore(db)),
            signing_keyring=AK,
        )
        try:
            tr_a = eng.open_session(user_id="userA")
            d_hold = eng.evaluate_tool_call(
                ToolCallRequest(
                    trace_id=tr_a.trace_id,
                    tool_name="update_addr",
                    params={"order_id": "O-SHARE", "addr": "Shanghai"},
                    idempotency_key="idem_A",
                    confidence_bucket=ConfidenceBucket.LOW,
                )
            )
            self.assertEqual(d_hold.action, DecisionAction.HOLD_FOR_HUMAN)
            eng.approve_review_ticket(str(d_hold.review_ticket_id), reviewer="admin_bob")

            # 用户 B 用完全相同的参数、同样低置信度重试：
            # 若不是跨用户核销漏洞，唯一结果只能是再次 HOLD（低置信写本身不放行）。
            tr_b = eng.open_session(user_id="userB")
            d_b = eng.evaluate_tool_call(
                ToolCallRequest(
                    trace_id=tr_b.trace_id,
                    tool_name="update_addr",
                    params={"order_id": "O-SHARE", "addr": "Shanghai"},
                    idempotency_key="idem_B",
                    confidence_bucket=ConfidenceBucket.LOW,
                )
            )
            self.assertNotEqual(d_b.reason_code, "HUMAN_APPROVED_RELEASE")
            self.assertEqual(d_b.action, DecisionAction.HOLD_FOR_HUMAN)
            self.assertEqual(d_b.reason_code, "WRITE_LOW_CONFIDENCE")

            # 用户 A 自己重试仍可正常放行（绑定不应误伤原请求方）
            tr_a2 = eng.open_session(user_id="userA")
            d_a2 = eng.evaluate_tool_call(
                ToolCallRequest(
                    trace_id=tr_a2.trace_id,
                    tool_name="update_addr",
                    params={"order_id": "O-SHARE", "addr": "Shanghai"},
                    idempotency_key="idem_A2",
                    confidence_bucket=ConfidenceBucket.HIGH,
                )
            )
            self.assertEqual(d_a2.reason_code, "HUMAN_APPROVED_RELEASE")
        finally:
            eng.ledger.close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_r3b_approved_release_registers_write_idempotency(self) -> None:
        """R3 配套：批准放行同样是真实写副作用，同幂等键重放必须被防重拦截。"""
        cfg = _policy(
            lambda c: c["registered_tools"].__setitem__(
                "update_addr",
                {
                    "semantic": "WRITE",
                    "required_params": ["order_id", "addr"],
                    "param_types": {"order_id": "str", "addr": "str"},
                    "entity_id_field": "order_id",
                    "observation_remaining": 0,
                },
            )
        )
        eng = SilentGuardEngine(cfg, signing_keyring=AK)
        try:
            tr = eng.open_session(user_id="ud")
            params = {"order_id": "O-D1", "addr": "X"}
            d_hold = eng.evaluate_tool_call(
                ToolCallRequest(
                    trace_id=tr.trace_id, tool_name="update_addr", params=params,
                    idempotency_key="idem_D1", confidence_bucket=ConfidenceBucket.LOW,
                )
            )
            tok = eng.approve_review_ticket(str(d_hold.review_ticket_id), reviewer="admin")["approval_token"]
            d_rel = eng.evaluate_tool_call(
                ToolCallRequest(
                    trace_id=tr.trace_id, tool_name="update_addr", params=params,
                    idempotency_key="idem_D1", confidence_bucket=ConfidenceBucket.HIGH, approval_token=tok,
                )
            )
            self.assertEqual(d_rel.action, DecisionAction.ALLOW)
            d_replay = eng.evaluate_tool_call(
                ToolCallRequest(
                    trace_id=tr.trace_id, tool_name="update_addr", params=params,
                    idempotency_key="idem_D1", confidence_bucket=ConfidenceBucket.HIGH,
                )
            )
            self.assertEqual(d_replay.action, DecisionAction.DENY_WITH_REASON)
            self.assertEqual(d_replay.reason_code, "DUPLICATE_IDEMPOTENCY_KEY")
        finally:
            eng.ledger.close()

    # ---------- R4 ----------
    def test_r4_prune_covers_dedup_and_terminal_tickets(self) -> None:
        """R4：过期防重键与终态工单必须被清理，但未终结工单与活跃防重键绝不能被误删。"""
        now_ms = [1_900_000_000_000]
        tmp = tempfile.mkdtemp(prefix="r4_")
        store = SqliteSharedStateStore(os.path.join(tmp, "p.db"), clock_fn=lambda: now_ms[0] / 1000.0)
        try:
            store.try_reserve_budget(1000.0, 10.0, "old_idem", entity_id="OLD_ENTITY", tenant_id="t")
            store.check_and_mark_write_idempotency("old_write", tenant_id="t")
            now_ms[0] += 31 * 86400 * 1000
            store.try_reserve_budget(1000.0, 10.0, "new_idem", entity_id="NEW_ENTITY", tenant_id="t")
            store.check_and_mark_write_idempotency("new_write", tenant_id="t")

            eng = SilentGuardEngine(
                _policy(), signing_keyring=AK,
                ledger=WalCausalLedger(shared_store=store, clock_fn=lambda: now_ms[0] / 1000.0),
                clock_fn=lambda: now_ms[0] / 1000.0,
            )
            tr = eng.open_session(user_id="u")
            d_hold = eng.evaluate_tool_call(
                ToolCallRequest(
                    trace_id=tr.trace_id, tool_name="issue_refund",
                    params={"order_id": "O-P", "user_id": "u", "amount": 120.0, "reason": "r"},
                    idempotency_key="pend_idem", confidence_bucket=ConfidenceBucket.HIGH,
                )
            )
            self.assertEqual(d_hold.action, DecisionAction.HOLD_FOR_HUMAN)
            # 注意：不能关闭 ledger（会一并关闭共享库），后续 prune 仍需该连接
            removed = store.prune_expired_records(retention_days=30)
            self.assertGreater(removed, 0)

            # 旧防重键已清 -> 同键可再次预占
            ok_old, _ = store.try_reserve_budget(1000.0, 1.0, "old_idem", tenant_id="t")
            self.assertTrue(ok_old, "过期幂等键应已被清理")
            # 新防重键仍生效
            ok_new, reason_new = store.try_reserve_budget(1000.0, 1.0, "new_idem", tenant_id="t")
            self.assertFalse(ok_new)
            self.assertEqual(reason_new, "DUPLICATE_IDEMPOTENCY_KEY")
            # PENDING 工单绝不能被清理
            self.assertIsNotNone(store.get_review_ticket(str(d_hold.review_ticket_id)))
        finally:
            store.close()
            shutil.rmtree(tmp, ignore_errors=True)

    # ---------- R5 ----------
    def test_r5_dedup_retention_prunes_but_keeps_in_window_protection(self) -> None:
        """R5：内存池防重集合按保留窗口收缩，同时保留窗内的跨窗口防重必须照旧生效。"""
        now = [3_000_000_000.0]
        pool = ShardedBudgetPool(
            total_budget_cap=100000.0, window_seconds=3600.0,
            clock_fn=lambda: now[0], dedup_retention_windows=24,
        )
        for i in range(200):
            pool.try_reserve(amount=1.0, idempotency_key=f"k{i}", tenant_id="t")
        bucket = pool._get_tenant_bucket("t")
        self.assertGreaterEqual(len(bucket.idempotency_keys), 200)

        now[0] += 30 * 3600.0  # 跨 30 窗口 > 24 保留窗
        bucket.maybe_rollover()
        self.assertLess(len(bucket.idempotency_keys), 50, "超过保留窗口的幂等键应被淘汰")

        # 保留窗内（1 个窗口）的跨窗重放仍必须被拒
        now2 = [3_000_000_000.0]
        pool2 = ShardedBudgetPool(
            total_budget_cap=100000.0, window_seconds=3600.0,
            clock_fn=lambda: now2[0], dedup_retention_windows=24,
        )
        self.assertTrue(pool2.try_reserve(amount=1.0, idempotency_key="replay", tenant_id="t")[0])
        now2[0] += 3605.0
        ok, reason = pool2.try_reserve(amount=1.0, idempotency_key="replay", tenant_id="t")
        self.assertFalse(ok)
        self.assertEqual(reason, "DUPLICATE_IDEMPOTENCY_KEY")

        # retention=0 时保持永久防重的旧语义
        now3 = [3_000_000_000.0]
        pool3 = ShardedBudgetPool(
            total_budget_cap=100000.0, window_seconds=3600.0,
            clock_fn=lambda: now3[0], dedup_retention_windows=0,
        )
        self.assertTrue(pool3.try_reserve(amount=1.0, idempotency_key="perm", tenant_id="t")[0])
        now3[0] += 400 * 3600.0
        pool3._get_tenant_bucket("t").maybe_rollover()
        self.assertFalse(pool3.try_reserve(amount=1.0, idempotency_key="perm", tenant_id="t")[0])

    # ---------- R6 ----------
    def test_r6_metrics_requires_token_and_bad_limit_does_not_drop_connection(self) -> None:
        """R6：/metrics 默认要求令牌；非法 limit 回落默认值而非断连。"""
        eng = SilentGuardEngine(_policy(), signing_keyring=AK)
        server = create_dashboard_server(eng, host="127.0.0.1", port=0, enable_demo_api=False)
        port = server.server_address[1]
        tok = server.admin_token
        threading.Thread(target=server.serve_forever, daemon=True).start()

        def _get(path, headers=None):
            req = Request(f"http://127.0.0.1:{port}{path}", headers=headers or {})
            try:
                with urlopen(req, timeout=5) as r:
                    return r.status, r.read().decode("utf-8", "replace")
            except HTTPError as e:
                body = e.read().decode("utf-8", "replace")
                e.close()
                return e.code, body

        try:
            status, _ = _get("/metrics")
            self.assertEqual(status, 401)
            status, body = _get("/metrics", {"X-Guard-Token": tok})
            self.assertEqual(status, 200)
            self.assertIn("mcp_guard_traces_total", body)

            status, body = _get("/api/state?limit=abc&offset=xyz", {"X-Guard-Token": tok})
            self.assertEqual(status, 200, "非法分页参数不得导致连接被丢弃")
            self.assertEqual(json.loads(body)["pagination"], {"limit": 50, "offset": 0})

            status, body = _get("/api/state?limit=99999", {"X-Guard-Token": tok})
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["pagination"]["limit"], 200)
        finally:
            server.shutdown()
            server.server_close()
            eng.ledger.close()

    def test_r6b_public_metrics_opt_in(self) -> None:
        """R6 配套：显式开启 public_metrics 时 /metrics 才免令牌（保持本机抓取可用性）。"""
        eng = SilentGuardEngine(_policy(), signing_keyring=AK)
        server = create_dashboard_server(eng, host="127.0.0.1", port=0, public_metrics=True)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as r:
                self.assertEqual(r.status, 200)
                self.assertIn("mcp_guard_traces_total", r.read().decode("utf-8"))
            # 即便 /metrics 公开，/api/state 仍必须鉴权
            with self.assertRaises(HTTPError) as e:
                urlopen(f"http://127.0.0.1:{port}/api/state", timeout=5)
            self.assertEqual(e.exception.code, 401)
            e.exception.close()
        finally:
            server.shutdown()
            server.server_close()
            eng.ledger.close()

    # ---------- R7 ----------
    def test_r7_stale_reservations_are_reclaimed(self) -> None:
        """R7：调用方既不 commit 也不 rollback 时，过期预占必须被惰性回收。"""
        now = [3_000_000_000.0]
        cfg = _policy(lambda c: c["limits"].__setitem__("reservation_ttl_seconds", 60.0))
        eng = SilentGuardEngine(cfg, signing_keyring=AK, clock_fn=lambda: now[0])
        try:
            tr = eng.open_session(user_id="u7")
            for i in range(5):
                eng.evaluate_tool_call(
                    ToolCallRequest(
                        trace_id=tr.trace_id, tool_name="issue_refund",
                        params={"order_id": f"RT-{i}", "user_id": "u7", "amount": 1.0, "reason": "r"},
                        idempotency_key=f"rt_{i}",
                    ),
                    auto_commit=False,
                )
            self.assertEqual(len(eng._reservations), 5)
            now[0] += 3600.0
            eng.evaluate_tool_call(
                ToolCallRequest(
                    trace_id=tr.trace_id, tool_name="issue_refund",
                    params={"order_id": "RT-NEW", "user_id": "u7", "amount": 1.0, "reason": "r"},
                    idempotency_key="rt_new",
                ),
                auto_commit=False,
            )
            self.assertEqual(len(eng._reservations), 1, "过期预占应被回收，仅保留新预占")
        finally:
            eng.ledger.close()

    # ---------- R8 ----------
    def test_r8_session_cannot_be_hijacked_by_other_principal(self) -> None:
        """R8：他人不得用相同 session_id 抢占关闭受害会话，也不得零参关闭他人会话。"""
        eng = SilentGuardEngine(_policy(), signing_keyring=AK)
        ic = McpJsonRpcInterceptor(engine=eng)
        try:
            tr_victim = ic.open_explicit_session({"session_id": "victim", "inbound_text": "请帮我退款"})
            with self.assertRaises(PermissionError):
                # 不同用户绑定（模拟另一主体），同名 session_id 必须被拒
                attacker_ic = McpJsonRpcInterceptor(engine=eng, bound_user_id="attacker")
                attacker_ic._active_sessions["victim"] = [tr_victim.trace_id, 0.0, "default:victim"]
                attacker_ic.open_explicit_session({"session_id": "victim", "inbound_text": "哈哈"})
            self.assertFalse(eng.ledger.get_trace(tr_victim.trace_id).closed, "受害会话不得被抢占关闭")

            # 零参 session_close（走真实调用路径，owner 由服务端绑定注入）只关闭自己主体名下会话
            other = McpJsonRpcInterceptor(engine=eng, bound_user_id="other_user")
            other._active_sessions["foreign"] = ["tr_foreign", 0.0, "default:someone_else"]
            other._active_sessions["mine"] = ["tr_mine", 0.0, "default:other_user"]
            other.handle_client_message(
                {"jsonrpc": "2.0", "id": 9, "method": "notifications/guard/session_close", "params": {}},
                lambda m: None,
            )
            self.assertIn("foreign", other._active_sessions, "不得关闭他人主体名下会话")
            self.assertNotIn("mine", other._active_sessions, "必须关闭自己名下会话")
        finally:
            eng.ledger.close()

    # ---------- R9 ----------
    def test_r9_checkpoint_keeps_budget_rollup_for_exact_recovery(self) -> None:
        """R9：检查点必须写入扣减聚合账目，即使明细规模变化也能精确恢复预算消耗。"""
        tmp = tempfile.mkdtemp(prefix="r9_")
        wal = os.path.join(tmp, "r.wal")
        ledger = WalCausalLedger(wal_path=wal, auto_checkpoint_every_n_events=25)
        eng = SilentGuardEngine(_policy(), ledger=ledger, signing_keyring=AK)
        try:
            for i in range(12):
                tr = eng.open_session(user_id=f"u{i}", route_key="POST:/api/v1/refunds")
                eng.evaluate_tool_call(
                    ToolCallRequest(
                        trace_id=tr.trace_id, tool_name="issue_refund",
                        params={"order_id": f"W-{i}", "user_id": f"u{i}", "amount": 20.0, "reason": "r"},
                        idempotency_key=f"w9_{i}",
                    )
                )
                eng.close_session(tr.trace_id)
            remaining_before = eng.current_remaining_budget()
            ledger.close()

            with open(f"{wal}.ckpt.json", "r", encoding="utf-8") as f:
                snap = json.load(f)
            self.assertIn("budget_deduction_rollup", snap)
            self.assertTrue(snap["budget_deduction_rollup"], "聚合账目不得为空")

            eng2 = SilentGuardEngine(_policy(), ledger=WalCausalLedger(wal_path=wal), signing_keyring=AK)
            try:
                self.assertAlmostEqual(eng2.current_remaining_budget(), remaining_before)
            finally:
                eng2.ledger.close()
        finally:
            ledger.close()
            shutil.rmtree(tmp, ignore_errors=True)

    # ---------- R10 ----------
    def test_r10_client_supplied_route_key_is_not_a_trusted_write_baseline(self) -> None:
        """R10：L1 静态路由由客户端自报，因此"未声明意图即无写基线"是已知边界，须以回归固化。"""
        eng = SilentGuardEngine(_policy(), signing_keyring=AK)
        ic = McpJsonRpcInterceptor(engine=eng, trust_client_risk_meta=False)
        ic.handle_client_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "guard_declare_intent",
                    "arguments": {"user_request": "随便聊聊", "route_key": "GET:/api/v1/orders/status"},
                },
            },
            _ok,
        )
        traces = eng.ledger.all_traces()
        self.assertEqual(len(traces), 1)
        self.assertFalse(traces[0].expected_write_action)
        self.assertEqual(traces[0].expected_write_layer, "L3_DEFAULT_READONLY")
        eng.ledger.close()

    # ---------- R11 ----------
    def test_r11_idle_watchdog_is_per_session(self) -> None:
        """R11：长任务会话不得阻止其他空闲会话被闭合；执行中的会话本身绝不能被误切。"""
        eng = SilentGuardEngine(_policy(), signing_keyring=AK)
        ic = McpJsonRpcInterceptor(engine=eng, trust_client_risk_meta=True)
        try:
            ic.open_explicit_session({"session_id": "busy", "user_id": "u1", "inbound_text": "查询物流"})
            ic.open_explicit_session({"session_id": "idle", "user_id": "u2", "inbound_text": "请退款"})
            busy_tid = str(ic._active_sessions["busy"][0])
            idle_tid = str(ic._active_sessions["idle"][0])

            def _slow(m):
                closed = ic.close_if_idle(0.0)
                ids = [t.trace_id for t in closed]
                self.assertNotIn(busy_tid, ids, "执行中的会话不得被误切")
                self.assertIn(idle_tid, ids, "空闲会话应被独立闭合")
                return {"jsonrpc": "2.0", "id": m["id"], "result": {"isError": False, "content": []}}

            ic.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "query_order", "arguments": {"order_id": "Q"}, "_meta": {"session_id": "busy"}},
                },
                _slow,
            )
            self.assertIn("busy", ic._active_sessions)
            self.assertNotIn("idle", ic._active_sessions)
        finally:
            eng.ledger.close()

    # ---------- AC 差分（防止未来改动引入假阳/假阴） ----------
    def test_ac_automaton_matches_bruteforce(self) -> None:
        """期望写判定依赖的 AC 自动机必须与暴力子串匹配完全一致（含重叠与多模式）。"""
        pats = ["refund", "cancel order", "退款", "退货", "取消订单", "退", "退一"]
        ac = AhoCorasickAutomaton(pats, case_insensitive=True)
        alphabet = list("退款退货取消订单修改地址refundcancelorder 用户想再一次的好吧PAID")
        import random
        rnd = random.Random(20261211)
        for _ in range(600):
            text = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 12)))
            low = text.lower()
            brute = []
            for p in pats:
                pl = p.lower()
                start = 0
                while True:
                    i = low.find(pl, start)
                    if i < 0:
                        break
                    brute.append(i + len(pl) - 1)
                    start = i + 1
            expected = min(brute) if brute else None
            got = ac.search_first(text)
            self.assertEqual(got[0] if got else None, expected, f"文本 {text!r} 的 AC 首个命中与暴力匹配不一致")


if __name__ == "__main__":
    unittest.main()
