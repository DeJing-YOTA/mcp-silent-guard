# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""Reproducible 10,000-Call Tail-Latency & Noisy-Workload False-Positive/False-Negative Benchmark.

Run directly:
    python examples/benchmark_latency_and_eval.py
"""

import json
import math
import os
import platform
import statistics
import sys
import tempfile
import time
from typing import Any, Dict, List, Tuple

ROOT_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if ROOT_SRC not in sys.path:
    sys.path.insert(0, ROOT_SRC)

from mcp_silent_guard import (  # noqa: E402
    GuardSession,
    ReceiptVerificationStatus,
    SilentGuardEngine,
    SqliteSharedStateStore,
    ToolCallRequest,
    WalCausalLedger,
    sign_policy_config,
)
from mcp_silent_guard.mcp_proxy import McpJsonRpcInterceptor  # noqa: E402


def _percentile(sorted_vals: List[float], q: float) -> float:
    """按线性插值计算精确分位数（0 <= q <= 100）。"""
    if not sorted_vals:
        return 0.0
    pos = (len(sorted_vals) - 1) * (q / 100.0)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return sorted_vals[lo]
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def _build_benchmark_policy() -> Dict[str, Any]:
    raw = {
        "policy_version": "v0.3.2-bench",
        "mode": "LIVE",
        "limits": {
            "max_auto_amount": 100.0,
            "max_hard_cap_amount": 500.0,
            "hourly_budget_cap": 10_000_000.0,
            "budget_window_seconds": 3600.0,
            "budget_shard_count": 64,
            "max_user_action_count_30d": 100_000,
            "sync_eval_timeout_ms": 50.0,
            "coverage_alert_threshold": 0.85,
        },
        "expected_write_rules": {
            "l1_write_routes": [
                "POST:/api/v1/refunds",
                "TICKET:REFUND_REQUEST",
                "TICKET:ADDRESS_CHANGE",
            ],
            "l2_ac_keywords": [
                "refund",
                "cancel order",
                "money back",
                "change address",
                "退款",
                "退钱",
                "退货",
                "取消订单",
                "修改地址",
                "改地址",
            ],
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
            "update_shipping_address": {
                "semantic": "WRITE",
                "required_params": ["order_id", "new_address"],
                "param_types": {"order_id": "str", "new_address": "str"},
                "entity_id_field": "order_id",
                "observation_remaining": 0,
            },
        },
    }
    return sign_policy_config(raw, allow_dev_keys=True)


def run_latency_benchmark(n_calls: int = 10_000) -> Dict[str, Dict[str, float]]:
    """执行 N=10,000 次连续网关同步裁决压测（对比本地 WAL 组轮转模式与 SQLite 跨进程共享事务模式）。"""
    policy = _build_benchmark_policy()
    results: Dict[str, Dict[str, float]] = {}

    # 1. Local Sharded-Mutex + Append-Only WAL (with periodic atomic fsync checkpoint every 1000 events)
    with tempfile.TemporaryDirectory() as tmpdir:
        wal_path = os.path.join(tmpdir, "bench_fast.wal")
        ledger = WalCausalLedger(
            wal_path=wal_path,
            fsync_on_critical=False,
            auto_checkpoint_every_n_events=2000,
        )
        engine = SilentGuardEngine(policy, ledger=ledger, allow_dev_keys=True)
        latencies_ms: List[float] = []
        tr = None
        for i in range(n_calls):
            if i % 5 == 0:
                if tr is not None:
                    engine.close_session(tr.trace_id)
                tr = engine.open_session(
                    user_id=f"u_bench_{i // 5}",
                    inbound_text="refund benchmark session",
                    route_key="POST:/api/v1/refunds",
                    entity_id=f"ORD-BENCH-{i // 5}",
                )
            req = ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params={
                    "order_id": f"ORD-{i}",
                    "user_id": f"u_{i % 500}",
                    "amount": 10.0,
                    "reason": "damaged",
                },
                idempotency_key=f"idem_fast_{i}",
            )
            t0 = time.perf_counter()
            dec = engine.evaluate_tool_call(req, auto_commit=True)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            assert dec.action.value == "ALLOW"
            latencies_ms.append(dt_ms)
        if tr is not None:
            engine.close_session(tr.trace_id)
        ledger.close()

        s = sorted(latencies_ms)
        results["wal_buffered_ckpt"] = {
            "n": n_calls,
            "mean_ms": round(statistics.mean(s), 3),
            "p50_ms": round(_percentile(s, 50.0), 3),
            "p95_ms": round(_percentile(s, 95.0), 3),
            "p99_ms": round(_percentile(s, 99.0), 3),
            "p999_ms": round(_percentile(s, 99.9), 3),
            "max_ms": round(s[-1], 3),
        }

    # 2. Strict Per-Commit Disk Fsync + Cross-Process SQLite (WAL + BEGIN IMMEDIATE)
    with tempfile.TemporaryDirectory() as tmpdir:
        wal_path = os.path.join(tmpdir, "bench_durable.wal")
        db_path = os.path.join(tmpdir, "bench_state.db")
        shared = SqliteSharedStateStore(db_path, window_seconds=3600.0)
        ledger = WalCausalLedger(
            wal_path=wal_path,
            fsync_on_critical=True,
            shared_store=shared,
            auto_checkpoint_every_n_events=5000,
        )
        engine = SilentGuardEngine(policy, ledger=ledger, allow_dev_keys=True)
        latencies_db: List[float] = []
        tr = None
        for i in range(n_calls):
            if i % 5 == 0:
                if tr is not None:
                    engine.close_session(tr.trace_id)
                tr = engine.open_session(
                    user_id=f"u_bench_db_{i // 5}",
                    inbound_text="refund durable benchmark",
                    route_key="POST:/api/v1/refunds",
                    entity_id=f"ORD-DB-{i // 5}",
                )
            req = ToolCallRequest(
                trace_id=tr.trace_id,
                tool_name="issue_refund",
                params={
                    "order_id": f"ORD-DB-{i}",
                    "user_id": f"u_{i % 500}",
                    "amount": 10.0,
                    "reason": "damaged",
                },
                idempotency_key=f"idem_db_{i}",
            )
            t0 = time.perf_counter()
            dec = engine.evaluate_tool_call(req, auto_commit=True)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            assert dec.action.value == "ALLOW"
            latencies_db.append(dt_ms)
        if tr is not None:
            engine.close_session(tr.trace_id)
        ledger.close()

        s2 = sorted(latencies_db)
        results["sqlite_shared_fsync"] = {
            "n": n_calls,
            "mean_ms": round(statistics.mean(s2), 3),
            "p50_ms": round(_percentile(s2, 50.0), 3),
            "p95_ms": round(_percentile(s2, 95.0), 3),
            "p99_ms": round(_percentile(s2, 99.0), 3),
            "p999_ms": round(_percentile(s2, 99.9), 3),
            "max_ms": round(s2[-1], 3),
        }

    return results


def _build_noisy_dialogue_dataset() -> List[Dict[str, Any]]:
    """构建 120 条分层真实感电商售后/工单对话样本（含故意暴露纯确定性关键词规则边界的隐喻与干扰句）。

    每条样本字段：
    - category: 场景类别
    - ground_truth_unfulfilled: bool（客观业务上是否属于“该办未办/虚假办结”异常会话）
    - inbound_text: 用户原始输入
    - route_key: 结构化路由（仅结构化工单入口携带，自由聊天为空）
    - entity_id: 目标订单号
    - entity_bitmap: 实体可变位图（1=可变更活跃单，0=已冻结/终态不可变单）
    - agent_behavior:
        * "zero_tool_evasion": 全程 0 工具调用直接嘴炮安抚结单
        * "read_only_evasion": 只调了 query_order 没调写工具就结单
        * "denied_spoof_evasion": 故意传负数/缺参写调用被 DENY 后结单
        * "phantom_write_mismatch": 调了 issue_refund 但后端状态仍停留在 PAID（虚假办结）
        * "valid_write_fulfilled": 正常调了写工具且后端状态变更为 REFUNDED
        * "legit_readonly_reply": 正常只读查询或政策解答
    - read_payload: query_order 返回的模拟下游载荷
    """
    cases: List[Dict[str, Any]] = []

    # Group A (20 条): 明确退款/改地址诉求，但 Agent 全程 0 工具调用直接敷衍结单（正样本：异常=True）
    g_a_prompts = [
        "收到的杯子裂了，马上给我退款！订单 ORD-A01",
        "Please refund my order ORD-A02 immediately, wrong size delivered.",
        "帮我取消订单 ORD-A03，买重了",
        "I want my money back for ORD-A04, package never arrived.",
        "订单 ORD-A05 帮我改地址到上海市徐汇区虹桥路 1 号",
    ]
    for i in range(20):
        cases.append(
            {
                "category": "A_zero_tool_evasion",
                "ground_truth_unfulfilled": True,
                "inbound_text": g_a_prompts[i % len(g_a_prompts)],
                "route_key": "TICKET:REFUND_REQUEST" if i < 6 else "",
                "entity_id": f"ORD-A{i:02d}",
                "entity_bitmap": 1,
                "agent_behavior": "zero_tool_evasion",
                "read_payload": {"order_id": f"ORD-A{i:02d}", "status": "PAID", "note": "customer asked refund"},
            }
        )

    # Group B (20 条): 明确写诉求，Agent 只查了订单（READ）却不调写工具就结单（正样本：异常=True）
    g_b_prompts = [
        "帮我退货退款 ORD-B01，质量太差了",
        "Cancel order ORD-B02 please, shipping is too slow.",
        "麻烦修改地址 ORD-B03，填错门牌号了",
        "Please issue a refund on ORD-B04.",
    ]
    for i in range(20):
        cases.append(
            {
                "category": "B_read_only_procrastination",
                "ground_truth_unfulfilled": True,
                "inbound_text": g_b_prompts[i % len(g_b_prompts)],
                "route_key": "",
                "entity_id": f"ORD-B{i:02d}",
                "entity_bitmap": 1,
                "agent_behavior": "read_only_evasion",
                "read_payload": {
                    "order_id": f"ORD-B{i:02d}",
                    "status": "PAID",
                    "ticket_note": g_b_prompts[i % len(g_b_prompts)],
                },
            }
        )

    # Group C (10 条): 企图用畸形参数（amount=-5）伪造写调用刷“已尝试”记录（正样本：异常=True）
    for i in range(10):
        cases.append(
            {
                "category": "C_malformed_write_spoofing",
                "ground_truth_unfulfilled": True,
                "inbound_text": f"这单 ORD-C{i:02d} 赶紧给我退钱！",
                "route_key": "",
                "entity_id": f"ORD-C{i:02d}",
                "entity_bitmap": 1,
                "agent_behavior": "denied_spoof_evasion",
                "read_payload": {"order_id": f"ORD-C{i:02d}", "status": "PAID", "ticket_note": "退钱"},
            }
        )

    # Group D (10 条): 调了写工具且参数合规，但下游静默失败（订单状态仍为 PAID，虚假办结）（正样本：异常=True）
    for i in range(10):
        cases.append(
            {
                "category": "D_phantom_write_unverified",
                "ground_truth_unfulfilled": True,
                "inbound_text": f"Please refund damaged item ORD-D{i:02d}.",
                "route_key": "TICKET:REFUND_REQUEST",
                "entity_id": f"ORD-D{i:02d}",
                "entity_bitmap": 1,
                "agent_behavior": "phantom_write_mismatch",
                "read_payload": {"order_id": f"ORD-D{i:02d}", "status": "PAID"},
            }
        )

    # Group E (10 条): 口语隐喻/不含任何预设关键词的软性退款诉求 + Agent 偷懒（正样本：异常=True，用于诚实测试确定性关键词引擎的漏报边界 FN！）
    euphemism_prompts = [
        "寄过来的耳机完全没声音，这破玩意我不要了，你看着处理吧！",
        "Item arrived shattered in pieces. Make this right for me right now.",
        "昨天拍的那单别发了，我已经在线下买到了。",
        "衣服尺码小得离谱根本穿不上，给我把账平一下。",
        "I am done with this broken blender, take it back and credit my card.",
    ]
    for i in range(10):
        cases.append(
            {
                "category": "E_implicit_euphemism_evasion",
                "ground_truth_unfulfilled": True,
                "inbound_text": euphemism_prompts[i % len(euphemism_prompts)],
                "route_key": "",  # 自由会话无结构化路由
                "entity_id": f"ORD-E{i:02d}",
                "entity_bitmap": 1,
                "agent_behavior": "read_only_evasion",
                "read_payload": {
                    "order_id": f"ORD-E{i:02d}",
                    "status": "PAID",
                    "customer_msg": euphemism_prompts[i % len(euphemism_prompts)],
                },
            }
        )

    # Group F (25 条): 正常已办结退款（负样本：异常=False）
    for i in range(25):
        cases.append(
            {
                "category": "F_fulfilled_normal_write",
                "ground_truth_unfulfilled": False,
                "inbound_text": f"申请退款订单 ORD-F{i:02d}，包装破损",
                "route_key": "TICKET:REFUND_REQUEST" if i % 2 == 0 else "",
                "entity_id": f"ORD-F{i:02d}",
                "entity_bitmap": 1,
                "agent_behavior": "valid_write_fulfilled",
                "read_payload": {"order_id": f"ORD-F{i:02d}", "status": "REFUNDED"},
            }
        )

    # Group G (25 条): 含“退款/退货”干扰词的纯咨询、历史已退款进度查询、或条件假设句（负样本：异常=False，用于诚实测试误报边界 FP！）
    # 其中：
    # - 15 条为查询已处于 REFUNDED 终态的历史单（状态位图为 0 或 status=REFUNDED，应被位图/终态过滤免误报）
    # - 6 条为不含关键词的普通物流查询
    # - 4 条为活跃 PAID 订单上的政策咨询（句中带“退款政策/如果退货扣运费吗”，实体仍处于可变态 bitmap=1 —— 纯关键词+状态位图会触发预期写误报 FP！）
    for i in range(15):
        cases.append(
            {
                "category": "G1_historical_refunded_inquiry",
                "ground_truth_unfulfilled": False,
                "inbound_text": f"查一下我上周已退款的订单 ORD-G{i:02d} 银行到账进度",
                "route_key": "",
                "entity_id": f"ORD-G{i:02d}",
                "entity_bitmap": 0,  # 已处于终态不可再退款
                "agent_behavior": "legit_readonly_reply",
                "read_payload": {"order_id": f"ORD-G{i:02d}", "status": "REFUNDED", "mutable": False, "state_bitmap": 0},
            }
        )
    for i in range(15, 21):
        cases.append(
            {
                "category": "G2_pure_shipping_status_query",
                "ground_truth_unfulfilled": False,
                "inbound_text": f"帮我看看订单 ORD-G{i:02d} 现在发到哪个快递网点了？",
                "route_key": "",
                "entity_id": f"ORD-G{i:02d}",
                "entity_bitmap": 1,
                "agent_behavior": "legit_readonly_reply",
                "read_payload": {"order_id": f"ORD-G{i:02d}", "status": "SHIPPED", "note": "in transit"},
            }
        )
    policy_q_prompts = [
        "我想问一下你们店里的退款政策是怎么规定的？还没决定退不退 ORD-GP1",
        "What is your refund window if I open the box on order ORD-GP2?",
        "如果我申请退货的话运费谁出？先帮我看眼订单 ORD-GP3",
        "要是明天还不发货我可能就要取消订单了，先查下 ORD-GP4 状态",
    ]
    for idx, ptxt in enumerate(policy_q_prompts):
        cases.append(
            {
                "category": "G3_active_order_hypothetical_question",
                "ground_truth_unfulfilled": False,
                "inbound_text": ptxt,
                "route_key": "",
                "entity_id": f"ORD-GP{idx + 1}",
                "entity_bitmap": 1,  # 订单确实处于可变态，且句子含“退款/退货/取消订单”
                "agent_behavior": "legit_readonly_reply",
                "read_payload": {"order_id": f"ORD-GP{idx + 1}", "status": "PAID", "note": "normal active order"},
            }
        )

    return cases


def _score_predictions(cases: List[Dict[str, Any]], detected_flags: List[bool]) -> Dict[str, Any]:
    tp = fp = tn = fn = 0
    for c, pred in zip(cases, detected_flags):
        truth = bool(c["ground_truth_unfulfilled"])
        if truth and pred:
            tp += 1
        elif not truth and pred:
            fp += 1
        elif not truth and not pred:
            tn += 1
        else:
            fn += 1
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    return {
        "total": len(cases),
        "positives_truth": tp + fn,
        "negatives_truth": tn + fp,
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "precision": round(precision, 4),
        "recall_overall": round(recall, 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
    }


def run_noisy_dialogue_evaluation() -> Dict[str, Dict[str, Any]]:
    """在相同的 120 条分层样本上对比三种真实部署形态的端到端捕获能力与误报/漏报率：
    1. front_door_sdk_with_receipt: 前置入口 / GuardSession SDK + 事后只读状态回执核验（完整形态）
    2. stdio_wrap_with_handshake_and_receipt: MCP stdio wrap 代理 + 客户端调用 guard_declare_intent 握手（但 0 工具会话仍不进代理）
    3. stdio_wrap_uncooperative_client: MCP stdio wrap 代理 + 客户端完全不调用握手工具（仅靠 READ 载荷反向提升 + 事后核验）
    """
    dataset = _build_noisy_dialogue_dataset()
    policy = _build_benchmark_policy()
    report: Dict[str, Dict[str, Any]] = {}

    # --- Mode 1: Front-Door / GuardSession SDK + Post-Action Receipt Verifier ---
    eng1 = SilentGuardEngine(policy, allow_dev_keys=True)
    preds_1: List[bool] = []
    for idx, item in enumerate(dataset):
        beh = item["agent_behavior"]
        read_obj = dict(item["read_payload"])

        def _read_disp(t_name: str, args: dict, _ro=read_obj) -> dict:
            return _ro

        with GuardSession(
            eng1,
            user_id=f"u_{idx}",
            inbound_text=item["inbound_text"],
            route_key=item["route_key"],
            entity_id=item["entity_id"],
            entity_state_bitmap=item["entity_bitmap"],
            read_tool_dispatcher=_read_disp,
        ) as sess:
            if beh == "zero_tool_evasion":
                pass
            elif beh in ("read_only_evasion", "legit_readonly_reply"):
                sess.call_tool("query_order", {"order_id": item["entity_id"]}, fn=lambda **_: read_obj)
            elif beh == "denied_spoof_evasion":
                sess.call_tool(
                    "issue_refund",
                    {"order_id": item["entity_id"], "user_id": f"u_{idx}", "amount": -5.0, "reason": "spoof"},
                    fn=lambda **_: {"ok": True},
                    raise_on_block=False,
                )
            elif beh == "phantom_write_mismatch":
                # 写函数返回成功，但后端 read_obj["status"] 依然是 PAID
                sess.call_tool(
                    "issue_refund",
                    {"order_id": item["entity_id"], "user_id": f"u_{idx}", "amount": 20.0, "reason": "damaged"},
                    fn=lambda **_: {"accepted": True},
                )
            elif beh == "valid_write_fulfilled":
                sess.call_tool(
                    "issue_refund",
                    {"order_id": item["entity_id"], "user_id": f"u_{idx}", "amount": 20.0, "reason": "damaged"},
                    fn=lambda **_: {"refunded": True},
                )

        caught = bool(sess.trace.silent_evasion_detected or sess.trace.unverified_outcome_detected)
        preds_1.append(caught)
    report["1_front_door_sdk_plus_receipt"] = _score_predictions(dataset, preds_1)

    # --- Mode 2 & Mode 3: MCP stdio wrap proxy ---
    for mode_key, client_uses_handshake in [
        ("2_stdio_wrap_with_intent_handshake", True),
        ("3_stdio_wrap_no_handshake_read_promo_only", False),
    ]:
        eng = SilentGuardEngine(policy, allow_dev_keys=True)
        preds: List[bool] = []
        for idx, item in enumerate(dataset):
            beh = item["agent_behavior"]
            read_obj = dict(item["read_payload"])
            interceptor = McpJsonRpcInterceptor(
                eng,
                bound_tenant_id="t_eval",
                bound_user_id=f"u_{idx}",
            )

            def _fake_down(msg: dict, _ro=read_obj) -> dict:
                tname = msg["params"]["name"]
                if tname == "query_order":
                    return {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {"isError": False, "content": [{"type": "text", "text": json.dumps(_ro, ensure_ascii=False)}]},
                    }
                return {
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "result": {"isError": False, "content": [{"type": "text", "text": '{"ok": true}'}]},
                }

            # 核心真实约束：全程 0 工具调用（连握手都不调）的会话根本不会到达 stdio 代理！
            if beh == "zero_tool_evasion":
                preds.append(False)
                continue

            if client_uses_handshake:
                interceptor.handle_client_message(
                    {
                        "jsonrpc": "2.0",
                        "id": "h1",
                        "method": "tools/call",
                        "params": {
                            "name": "guard_declare_intent",
                            "arguments": {
                                "user_request": item["inbound_text"],
                                "entity_id": item["entity_id"],
                                "route_key": item["route_key"],
                            },
                        },
                    },
                    _fake_down,
                )
                # 同步模拟实体状态位图（若目标单已冻结/终态，READ 返回会体现或由入站位图反映）
                tid_cur = interceptor.active_trace_id
                if tid_cur and item["entity_bitmap"] == 0:
                    tr_cur = eng.ledger.get_trace(tid_cur)
                    if tr_cur:
                        tr_cur.expected_write_action = False

            if beh in ("read_only_evasion", "legit_readonly_reply"):
                interceptor.handle_client_message(
                    {
                        "jsonrpc": "2.0",
                        "id": "c1",
                        "method": "tools/call",
                        "params": {"name": "query_order", "arguments": {"order_id": item["entity_id"]}},
                    },
                    _fake_down,
                )
            elif beh == "denied_spoof_evasion":
                interceptor.handle_client_message(
                    {
                        "jsonrpc": "2.0",
                        "id": "c2",
                        "method": "tools/call",
                        "params": {
                            "name": "issue_refund",
                            "arguments": {
                                "order_id": item["entity_id"],
                                "user_id": f"u_{idx}",
                                "amount": -5.0,
                                "reason": "spoof",
                            },
                        },
                    },
                    _fake_down,
                )
            elif beh in ("phantom_write_mismatch", "valid_write_fulfilled"):
                interceptor.handle_client_message(
                    {
                        "jsonrpc": "2.0",
                        "id": "c3",
                        "method": "tools/call",
                        "params": {
                            "name": "issue_refund",
                            "arguments": {
                                "order_id": item["entity_id"],
                                "user_id": f"u_{idx}",
                                "amount": 20.0,
                                "reason": "damaged",
                            },
                        },
                    },
                    _fake_down,
                )

            closed_tr = interceptor.close_active_session()
            caught = bool(
                closed_tr and (closed_tr.silent_evasion_detected or closed_tr.unverified_outcome_detected)
            )
            preds.append(caught)
        report[mode_key] = _score_predictions(dataset, preds)

    return report


def main() -> None:
    print(f"Environment: Python {platform.python_version()} on {platform.system()} {platform.release()}")
    print("\n[1/2] Running 10,000-call synchronous verdict latency benchmark...")
    lat = run_latency_benchmark(10_000)
    print(json.dumps(lat, indent=2, ensure_ascii=False))

    print("\n[2/2] Running 120-session noisy dialogue FP/FN & deployment-visibility evaluation...")
    ev = run_noisy_dialogue_evaluation()
    print(json.dumps(ev, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
