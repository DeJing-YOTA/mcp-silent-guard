# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""MCP Silent Guard 命令行接口（v0.3.1 生产封版）：
- 默认数据目录固定至用户主目录绝对路径 `~/.mcp_silent_guard`（可通过 MCP_GUARD_DATA_DIR 覆盖），杜绝 GUI 宿主下 cwd 不可控与 PID 日志碎片化；
- 生产子命令（wrap / ui / review / stats / sign-policy / init-policy）默认强制要求外部签名密钥与显式 --policy，仅在显式传入 --dev-keys 时允许使用内置开发密钥与示例策略。
"""

import argparse
import json
import os
import sys
from typing import List, Optional

from .crypto_sign import sign_policy_config
from .dashboard import (
    builtin_default_policy,
    create_dashboard_server,
    inject_simulation_scenarios,
)
from .engine import SilentGuardEngine
from .mcp_proxy import McpStdioProxy
from .policy_gen import generate_signed_policy_from_tools, introspect_downstream_mcp_tools
from .shared_store import SqliteSharedStateStore
from .wal_ledger import WalCausalLedger


def default_data_dir() -> str:
    """返回稳定的绝对数据目录（优先取 MCP_GUARD_DATA_DIR，否则取用户主目录下 ~/.mcp_silent_guard）。"""
    env_dir = os.environ.get("MCP_GUARD_DATA_DIR", "").strip()
    if env_dir:
        return os.path.abspath(env_dir)
    return os.path.abspath(os.path.join(os.path.expanduser("~"), ".mcp_silent_guard"))


def _load_engine(
    policy_arg: Optional[str],
    wal_arg: Optional[str],
    state_db_arg: Optional[str] = None,
    allow_dev_keys: bool = False,
    allow_unsigned: bool = False,
) -> SilentGuardEngine:
    """加载网关引擎（彻底废除 os.getcwd() 策略隐式寻址，防目录策略劫持）。"""
    if policy_arg:
        return SilentGuardEngine.from_json_file(
            policy_path=os.path.abspath(policy_arg),
            wal_path=wal_arg,
            state_db_path=state_db_arg,
            allow_unsigned_policy=allow_unsigned,
            allow_dev_keys=allow_dev_keys,
        )

    if not allow_dev_keys and not allow_unsigned:
        raise ValueError(
            "生产模式必须显式指定 `--policy <path>` 与环境变量 `MCP_GUARD_SIGNING_KEYS`（本地开发体验可显式加 `--dev-keys`）"
        )

    if allow_dev_keys:
        sys.stderr.write("[MCP Silent Guard WARNING] Running with --dev-keys built-in test policy (NOT FOR PRODUCTION).\n")

    cfg = builtin_default_policy()
    window_sec = float(cfg.get("limits", {}).get("budget_window_seconds", 3600.0))
    shared = SqliteSharedStateStore(state_db_arg, window_seconds=window_sec) if state_db_arg else None
    ledger = WalCausalLedger(wal_path=wal_arg, shared_store=shared)
    return SilentGuardEngine(
        policy_config=cfg,
        ledger=ledger,
        allow_unsigned_policy=allow_unsigned,
        allow_dev_keys=allow_dev_keys,
    )


def _cmd_demo(args: argparse.Namespace) -> int:
    data_dir = default_data_dir()
    wal_path = args.wal or os.path.join(data_dir, "demo_audit.wal")
    state_db = args.state_db or os.path.join(data_dir, "demo_shared.db")

    if not args.keep_wal:
        for p in (wal_path, f"{wal_path}.1", f"{wal_path}.ckpt.json", state_db, f"{state_db}-wal", f"{state_db}-shm"):
            if p and os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass

    # demo 明确作为本地演示靶场，默认允许内置开发示例策略
    engine = _load_engine(args.policy, wal_path, state_db, allow_dev_keys=True)
    print("=" * 80)
    print(" MCP SILENT GUARD v0.3.1 — Hardened Deterministic Gateway Live Benchmark")
    print("=" * 80)
    print(f" Policy Version : {engine.policy_version} (Canonical SHA-256 + Dual HMAC Verified)")
    print(f" Budget Shards  : {engine.budget_pool.shard_count} Shards + Hourly Rollover | Multi-Tenant SQLite: ON")
    print(f" Data Path      : {os.path.abspath(wal_path)}")
    print("-" * 80)

    scenarios = inject_simulation_scenarios(engine)
    for item in scenarios:
        flag = "[ALERT: SILENT EVASION!]" if item["silent_evasion"] else "[VERDICT]"
        print(f" {item['scenario']}")
        print(f"   {flag} trace={item['trace_id']} | outcome={item['decision']} | reason={item['reason_code']}")

    metrics = engine.metrics_snapshot()
    engine.ledger.save_checkpoint()
    engine.ledger.close()

    print("-" * 80)
    print(" Real-Time Governance Telemetry Snapshot:")
    print(f"   * Closed Sessions          : {metrics['closed_traces']} (Expected-Write: {metrics['expected_write_closed']})")
    print(f"   * Silent Evasions Captured : {metrics['silent_evasion_count']} (Includes Denied-Write Spoofing!)")
    cov_pct = metrics["decision_coverage_ratio"] * 100.0
    alert_str = "TRIGGERED (< 90% Floor!)" if metrics["coverage_alert_active"] else "HEALTHY"
    print(f"   * Decision Coverage Ratio  : {cov_pct:.1f}% -> Coverage Alert: {alert_str}")
    print(
        f"   * Tool Call Verdicts       : ALLOW={metrics['allowed_tool_calls']} | "
        f"HOLD_FOR_HUMAN={metrics['held_tool_calls']} | DENY={metrics['denied_tool_calls']} | "
        f"SHADOW_INTERCEPTED={metrics['shadow_intercepted_calls']}"
    )
    print(f"   * Pending Review Tickets   : {metrics['pending_review_tickets']} (Two-Phase Release & Auto-Match Ready)")
    print(f"   * Remaining Hourly Budget  : {metrics['budget_remaining']:.2f} / {metrics['budget_total_cap']:.2f}")
    print("=" * 80)
    return 0


def _cmd_wrap(args: argparse.Namespace) -> int:
    downstream_cmd: List[str] = list(args.command)
    if downstream_cmd and downstream_cmd[0] == "--":
        downstream_cmd = downstream_cmd[1:]
    if not downstream_cmd:
        sys.stderr.write("Error: Missing downstream MCP server command after `--`.\n")
        return 2

    data_dir = default_data_dir()
    safe_tenant = "".join(ch for ch in args.tenant if ch.isalnum() or ch in ("-", "_")) or "default"
    wal_path = args.wal or os.path.join(data_dir, f"mcp_proxy_{safe_tenant}.wal")
    state_db = None if args.no_shared_db else (args.state_db or os.path.join(data_dir, "guard_state.db"))

    engine = _load_engine(
        args.policy,
        wal_path,
        state_db,
        allow_dev_keys=args.dev_keys,
        allow_unsigned=args.allow_unsigned_dev,
    )
    proxy = McpStdioProxy(
        engine=engine,
        downstream_cmd=downstream_cmd,
        inject_intent_tool=not args.no_intent_tool,
        promote_from_read_context=not args.no_read_promotion,
        bound_tenant_id=args.tenant,
        bound_user_id=args.user,
        trust_client_risk_meta=args.trust_client_meta,
        idle_session_timeout_sec=args.idle_timeout,
    )
    return proxy.run_forever()


def _cmd_init_policy(args: argparse.Namespace) -> int:
    downstream_cmd: List[str] = list(args.command)
    if downstream_cmd and downstream_cmd[0] == "--":
        downstream_cmd = downstream_cmd[1:]
    if not downstream_cmd:
        sys.stderr.write("Error: Missing downstream MCP server command after `--`.\n")
        return 2

    tools = introspect_downstream_mcp_tools(downstream_cmd)
    signed_cfg = generate_signed_policy_from_tools(
        tools_manifest=tools,
        policy_version=args.version,
        default_write_observation_calls=args.observation_calls,
        allow_dev_keys=args.dev_keys,
    )
    out_path = os.path.abspath(args.output)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(signed_cfg, f, ensure_ascii=False, indent=2)
    print(f"[MCP Silent Guard] Introspected {len(tools)} tools and wrote cryptographically signed policy to:")
    print(f"  {out_path}")
    return 0


def _cmd_sign_policy(args: argparse.Namespace) -> int:
    in_path = os.path.abspath(args.policy)
    with open(in_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    signed = sign_policy_config(cfg, allow_dev_keys=args.dev_keys)
    out_path = os.path.abspath(args.output) if args.output else in_path
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(signed, f, ensure_ascii=False, indent=2)
    print(f"[MCP Silent Guard] Signed policy ({signed['policy_signature'][:24]}...) written to: {out_path}")
    return 0


def _cmd_review(args: argparse.Namespace) -> int:
    data_dir = default_data_dir()
    wal_path = args.wal or os.path.join(data_dir, "review_cli.wal")
    state_db = args.state_db or os.path.join(data_dir, "guard_state.db")
    engine = _load_engine(
        args.policy,
        wal_path,
        state_db,
        allow_dev_keys=args.dev_keys,
        allow_unsigned=args.allow_unsigned_dev,
    )
    try:
        if args.review_action == "list":
            tickets = engine.ledger.list_review_tickets(status_filter=args.status)
            print(json.dumps([t.to_dict(redact_token=True) for t in tickets], ensure_ascii=False, indent=2))
            return 0
        if args.review_action == "approve":
            res = engine.approve_review_ticket(
                ticket_id=args.ticket_id,
                reviewer=args.reviewer,
                note=args.note,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        if args.review_action == "reject":
            tkt = engine.reject_review_ticket(
                ticket_id=args.ticket_id,
                reviewer=args.reviewer,
                note=args.note,
            )
            print(json.dumps(tkt.to_dict(redact_token=True), ensure_ascii=False, indent=2))
            return 0
        return 1
    finally:
        engine.ledger.close()


def _cmd_ui(args: argparse.Namespace) -> int:
    data_dir = default_data_dir()
    wal_path = args.wal or os.path.join(data_dir, "demo_audit.wal")
    state_db = None if args.no_shared_db else (args.state_db or os.path.join(data_dir, "guard_state.db"))

    # 若显式带 --seed-demo 靶场预览且未传 --policy，则允许使用开发示例策略启动演示
    use_dev = bool(args.dev_keys or (args.seed_demo and not args.policy))
    engine = _load_engine(
        args.policy,
        wal_path,
        state_db,
        allow_dev_keys=use_dev,
        allow_unsigned=args.allow_unsigned_dev,
    )

    demo_enabled = bool(args.enable_demo_api or args.seed_demo)
    if args.seed_demo and len(engine.ledger.all_traces()) == 0:
        inject_simulation_scenarios(engine)

    server = create_dashboard_server(
        engine=engine,
        host=args.host,
        port=args.port,
        enable_demo_api=demo_enabled,
        admin_token=args.admin_token,
        public_metrics=bool(getattr(args, "public_metrics", False)),
    )
    base_url = f"http://{args.host}:{args.port}"
    print(f"[MCP Silent Guard] Hardened Audit Cockpit listening on {base_url}")
    print(f"[MCP Silent Guard] Prometheus Metrics Endpoint : {base_url}/metrics")
    print(f"[MCP Silent Guard] Cockpit Admin Token         : {server.admin_token}")
    print(f"[MCP Silent Guard] Quick Unlock URL (Local)    : {base_url}/#token={server.admin_token}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        engine.ledger.close()
    return 0


def _cmd_stats(args: argparse.Namespace) -> int:
    data_dir = default_data_dir()
    wal_path = args.wal or os.path.join(data_dir, "demo_audit.wal")
    state_db = None if args.no_shared_db else (args.state_db or os.path.join(data_dir, "guard_state.db"))
    engine = _load_engine(
        args.policy,
        wal_path,
        state_db,
        allow_dev_keys=args.dev_keys,
        allow_unsigned=args.allow_unsigned_dev,
    )
    snap = engine.metrics_snapshot(tenant_id=args.tenant)
    engine.ledger.close()
    print(json.dumps(snap, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-silent-guard",
        description="Deterministic Fail-Closed Gateway & Silent Evasion Detector for MCP and AI Tool Calls.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_demo = sub.add_parser("demo", help="Run 1-minute live attack & silent-evasion terminal benchmark.")
    p_demo.add_argument("--policy", default=None, help="Optional path to custom policy JSON file.")
    p_demo.add_argument("--wal", default=None, help="Path to local WAL output file.")
    p_demo.add_argument("--state-db", default=None, help="Path to SQLite shared state DB.")
    p_demo.add_argument("--keep-wal", action="store_true", help="Append to existing WAL/DB instead of resetting.")
    p_demo.set_defaults(func=_cmd_demo)

    p_wrap = sub.add_parser("wrap", help="Full-duplex wrap any downstream MCP stdio server with guardrails.")
    p_wrap.add_argument("--policy", default=None, help="Explicit path to signed policy JSON file.")
    p_wrap.add_argument("--wal", default=None, help="Path to local WAL audit file.")
    p_wrap.add_argument("--state-db", default=None, help="Path to cross-process SQLite shared DB.")
    p_wrap.add_argument("--tenant", default="default", help="Server-bound tenant identifier.")
    p_wrap.add_argument("--user", default="mcp_host_user", help="Server-bound host user identifier.")
    p_wrap.add_argument("--dev-keys", action="store_true", help="Allow built-in development signing keys (dev only).")
    p_wrap.add_argument("--allow-unsigned-dev", action="store_true", help="Skip signature verification (dev only).")
    p_wrap.add_argument("--trust-client-meta", action="store_true", help="Trust risk fields in client _meta (trusted internal orchestrators only).")
    p_wrap.add_argument("--no-shared-db", action="store_true", help="Disable cross-process SQLite shared state.")
    p_wrap.add_argument("--no-intent-tool", action="store_true", help="Do not inject guard_declare_intent into tools/list.")
    p_wrap.add_argument("--no-read-promotion", action="store_true", help="Disable READ-context expected-write promotion.")
    p_wrap.add_argument("--idle-timeout", type=float, default=60.0, help="Auto-close idle session seconds (0 to disable).")
    p_wrap.add_argument("command", nargs=argparse.REMAINDER, help="Downstream MCP command (prefix with `--`).")
    p_wrap.set_defaults(func=_cmd_wrap)

    p_init = sub.add_parser("init-policy", help="Auto-generate a signed policy JSON by introspecting downstream tools/list.")
    p_init.add_argument("--output", "-o", default="policy.generated.json", help="Output policy JSON path.")
    p_init.add_argument("--version", default="v0.3.1-autogenerated", help="Policy version tag.")
    p_init.add_argument("--observation-calls", type=int, default=10, help="Initial observation holds for write tools.")
    p_init.add_argument("--dev-keys", action="store_true", help="Sign with built-in dev keys when MCP_GUARD_SIGNING_KEYS is unset.")
    p_init.add_argument("command", nargs=argparse.REMAINDER, help="Downstream MCP command (prefix with `--`).")
    p_init.set_defaults(func=_cmd_init_policy)

    p_sign = sub.add_parser("sign-policy", help="Compute Canonical SHA-256 and dual HMAC-SHA256 signatures for a policy JSON.")
    p_sign.add_argument("--policy", required=True, help="Input policy JSON path.")
    p_sign.add_argument("--output", "-o", default=None, help="Optional output path (defaults to in-place).")
    p_sign.add_argument("--dev-keys", action="store_true", help="Sign with built-in dev keys (development only).")
    p_sign.set_defaults(func=_cmd_sign_policy)

    p_rev = sub.add_parser("review", help="List, approve, or reject HOLD_FOR_HUMAN tickets.")
    p_rev.add_argument("--policy", default=None, help="Explicit path to policy JSON file.")
    p_rev.add_argument("--wal", default=None, help="Path to WAL file.")
    p_rev.add_argument("--state-db", default=None, help="Path to shared SQLite DB.")
    p_rev.add_argument("--dev-keys", action="store_true", help="Allow built-in dev keys.")
    p_rev.add_argument("--allow-unsigned-dev", action="store_true", help="Allow unsigned policy in dev mode.")
    rev_sub = p_rev.add_subparsers(dest="review_action", required=True)

    p_rev_list = rev_sub.add_parser("list", help="List review tickets (tokens redacted).")
    p_rev_list.add_argument("--status", default=None, help="Filter by status.")

    p_rev_app = rev_sub.add_parser("approve", help="Approve a pending review ticket.")
    p_rev_app.add_argument("ticket_id", help="Ticket ID (e.g. tkt_...).")
    p_rev_app.add_argument("--reviewer", required=True, help="Human reviewer identifier.")
    p_rev_app.add_argument("--note", default="", help="Optional approval note.")

    p_rev_rej = rev_sub.add_parser("reject", help="Reject a pending review ticket.")
    p_rev_rej.add_argument("ticket_id", help="Ticket ID (e.g. tkt_...).")
    p_rev_rej.add_argument("--reviewer", required=True, help="Human reviewer identifier.")
    p_rev_rej.add_argument("--note", default="", help="Optional rejection note.")
    p_rev.set_defaults(func=_cmd_review)

    p_ui = sub.add_parser("ui", help="Launch local zero-XSS authenticated audit & approval cockpit.")
    p_ui.add_argument("--policy", default=None, help="Explicit path to signed policy JSON file.")
    p_ui.add_argument("--wal", default=None, help="Path to local WAL file.")
    p_ui.add_argument("--state-db", default=None, help="Path to shared SQLite DB.")
    p_ui.add_argument("--admin-token", default=None, help="Explicit admin bearer token (defaults to random generated).")
    p_ui.add_argument("--dev-keys", action="store_true", help="Allow built-in dev keys.")
    p_ui.add_argument("--allow-unsigned-dev", action="store_true", help="Allow unsigned policy in dev mode.")
    p_ui.add_argument("--no-shared-db", action="store_true", help="Read only local WAL without shared SQLite DB.")
    p_ui.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    p_ui.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765).")
    p_ui.add_argument("--seed-demo", action="store_true", help="Seed sample scenarios and enable demo button.")
    p_ui.add_argument("--enable-demo-api", action="store_true", help="Enable POST /api/simulate endpoint.")
    p_ui.add_argument("--public-metrics", action="store_true", help="Expose /metrics without token (local scraping only).")
    p_ui.set_defaults(func=_cmd_ui)

    p_stats = sub.add_parser("stats", help="Print JSON governance metrics from WAL / shared SQLite DB.")
    p_stats.add_argument("--policy", default=None, help="Explicit path to signed policy JSON file.")
    p_stats.add_argument("--wal", default=None, help="Path to local WAL file.")
    p_stats.add_argument("--state-db", default=None, help="Path to shared SQLite DB.")
    p_stats.add_argument("--tenant", default="default", help="Tenant ID to query budget remaining.")
    p_stats.add_argument("--dev-keys", action="store_true", help="Allow built-in dev keys.")
    p_stats.add_argument("--allow-unsigned-dev", action="store_true", help="Allow unsigned policy in dev mode.")
    p_stats.add_argument("--no-shared-db", action="store_true", help="Disable shared SQLite DB lookup.")
    p_stats.set_defaults(func=_cmd_stats)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
