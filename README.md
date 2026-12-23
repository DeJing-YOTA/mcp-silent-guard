# MCP Silent Guard (v0.3.2)

**Deterministic Fail-Closed Tool Gateway, Silent-Evasion Detector & Post-Action Receipt Verifier for MCP (Model Context Protocol) and AI Agents.**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB.svg)](#quickstart)
[![Dependencies](https://img.shields.io/badge/Dependencies-Python_Stdlib_Only-22c55e.svg)](#what-it-solves)
[![Tests](https://img.shields.io/badge/Tests-80%2F80_Passing-brightgreen.svg)](#reproducible-benchmarks--test-suite)

[English](README.md) | [简体中文](README_CN.md)

---

## Demo Video (1m42s · English Voiceover · EN/ZH Subtitles)

Walkthrough of 5 production failure cases: **Silent Evasion**, **Phantom Completion (Post-Action Receipt Verification)**, **Prompt Injection / Type Abuse / 64-Shard Concurrency**, **Zero-`_meta` Human Approval on the Local Cockpit**, and **Shadow-Mode Outbound Blocking**.

https://github.com/user-attachments/assets/72aee920-d8ef-4872-86cc-0539a0cfb08b

---

## What It Solves

Most tool-call guardrails only ask: *"Did the agent invoke a forbidden tool?"*  
In practice, tool-using agents fail in three distinct ways:

1. **Over-Execution & Parameter Abuse**: Exceeding monetary limits, `bool`-as-`int` type confusion (`True == 1` in Python), `NaN`/`Inf` numeric payloads, undeclared schema fields, duplicate replays, forged client `_meta`, or `SHADOW`-mode runs sending live customer notifications.
2. **Silent Evasion (Empty-Trace Omission)**: When an agent is asked to perform a state-changing task (e.g., *"refund my damaged order"*), it may reply politely without calling any write tool—or emit a malformed write call that gets rejected—and close the conversation with zero recorded errors.
3. **Unverified / Phantom Completion**: The agent calls a write tool that returns HTTP `200` / `isError: false`, yet the downstream business state never actually transitions to the expected target state (e.g., order remains `PAID` instead of `REFUNDED`).

`mcp-silent-guard` is a single-node, zero-dependency Python runtime (Python 3.9+ standard library) that addresses these failure modes deterministically without calling secondary LLMs on the hot path:

* **Three-Tier Deterministic Expected-Write Baseline** — `O(1)` static route/ticket enum lookup, `O(L)` Aho-Corasick keyword automaton combined with an entity mutability bitmap, and terminal-state-aware `READ` payload promotion (ignoring historical `REFUNDED`/`CLOSED` records).
* **Post-Action Receipt Verification (`v0.3.2`)** — Optional declarative (`read_tool` + `expected_fields`) or callback-based state verification after write calls commit, classifying outcomes into `CONFIRMED`, `FAILED` (phantom completion alert), or `UNVERIFIABLE`.
* **Gateway-Side Two-Phase Reservation & Rollback** — 64-shard `(tenant_id, resource_type)` mutex budgets and cross-process SQLite (`WAL` + `BEGIN IMMEDIATE`) state. If a downstream MCP tool errors or times out, **gateway-side** budget reservations, dedup locks, and `HOLD_FOR_HUMAN` tickets roll back cleanly. *(Note: downstream APIs must still implement idempotency keys for late-finishing network calls.)*
* **Unmodified MCP Client Compatibility** — Pagination-safe `guard_declare_intent` handshake injection on `tools/list` and zero-`_meta` human-approval release (retrying the identical `(tenant_id, tool_name, canonical_params_hash)` as the original requester consumes an approved ticket once).
* **Externalized Dual-Signer Policy Integrity** — Canonical JSON `SHA-256` digests with at least two independent `HMAC-SHA256` approver signatures via `MCP_GUARD_SIGNING_KEYS`. Policy JSON files cannot disable their own verification.

---

## Deployment Topologies & Visibility Matrix

**Read this before quoting any capture rate.** What the gateway can observe depends strictly on where you place it:

| Deployment Topology | Sees 0-Tool Conversations? | Sees Read-Only Procrastination? | Catches Phantom Writes (State Mismatch)? | 120-Case Noisy Benchmark Precision / Recall* |
| :--- | :--- | :--- | :--- | :--- |
| **1. Front-Door / `GuardSession` SDK** *(Recommended)*<br>Wraps the agent entrypoint before the LLM turn starts | **Yes** (Root trace created on raw user ingress) | **Yes** | **Yes** (with `post_action_verifier`) | **Precision: `93.8%`** (`FP = 4/50`)<br>**Recall: `85.7%`** (`60/70`; `100%` on explicit-rule cases, `FN = 10` on keyword-free euphemisms) |
| **2. MCP `stdio wrap` + Intent Handshake**<br>Wraps downstream MCP server; host calls injected `guard_declare_intent` | **No** (If the LLM calls 0 tools at all, `stdio` proxy receives 0 packets) | **Yes** | **Yes** (auto-probes downstream `read_tool`) | **Precision: `90.9%`** (`FP = 4/50`)<br>**Recall: `57.1%`** (`40/70`; 20 zero-tool sessions never traverse `stdio`) |
| **3. MCP `stdio wrap` (Uncooperative Host)**<br>Host ignores handshake tool; relies only on `READ` promotion + receipt probe | **No** | **Partial** (Only if `READ` output contains pending intent cues) | **Yes** | **Precision: `100.0%`** (`FP = 0/50`)<br>**Recall: `42.9%`** (`30/70`) |

*\*Reproduce locally via `python examples/benchmark_latency_and_eval.py`. Why isn't deterministic keyword recall 100%? Because an `O(L)` Aho-Corasick automaton intentionally avoids LLM latency/cost—colloquial requests containing zero configured action phrases (e.g., "Item arrived in pieces, make this right") fall through to `L3_DEFAULT_READONLY` unless tagged by an upstream `L1` ticket route, while hypothetical policy questions on active mutable orders (e.g., "What is your refund policy on ORD-1?") can trigger false-positive expected-write flags.*

---

## Quickstart

```bash
cd mcp-silent-guard
pip install -e .

# 1. Run the 6-scenario terminal attack & silent-evasion demo (isolated dev keys)
mcp-silent-guard demo

# 2. Launch the local authenticated Audit & Approval Cockpit (127.0.0.1)
mcp-silent-guard ui --seed-demo --dev-keys

# 3. Run the reproducible 10,000-call tail-latency & 120-case noisy dialogue evaluation
python examples/benchmark_latency_and_eval.py
```

---

## Post-Action Receipt Verification (`v0.3.2`)

Passing pre-execution policy does not guarantee that the downstream system actually completed the business state transition. Attach a `post_action_verifier` block to any write tool in your signed policy (works in both `GuardSession` SDK and `mcp-silent-guard wrap` modes):

```json
"issue_refund": {
  "semantic": "MONEY",
  "required_params": ["order_id", "user_id", "amount", "reason"],
  "param_types": {
    "order_id": "str",
    "user_id": "str",
    "amount": "number",
    "reason": "str"
  },
  "amount_field": "amount",
  "entity_id_field": "order_id",
  "post_action_verifier": {
    "read_tool": "query_order",
    "arg_mapping": { "order_id": "order_id" },
    "expected_fields": { "status": ["REFUNDED", "已退款"] }
  }
}
```

After `issue_refund` commits, the gateway automatically queries `query_order(order_id=...)` and records one of three states on the `TraceEnvelope` and Prometheus `/metrics` (`mcp_guard_receipt_verifications_total`):
* `CONFIRMED`: Downstream entity state matches `expected_fields`.
* `FAILED`: Downstream entity is still `PAID` (or mismatched) — sets `trace.unverified_outcome_detected = True`, enqueues an `UNVERIFIED_WRITE_OUTCOME` audit record, and fires `UNVERIFIED_OUTCOME_ALERT`.
* `UNVERIFIABLE`: Read probe timed out, errored, or returned unstructured text (never misreported as `CONFIRMED`).

---

## Python SDK (`GuardSession` & `@guard_tool`)

```python
from mcp_silent_guard import GuardSession, SilentGuardEngine, guard_tool

engine = SilentGuardEngine.from_json_file(
    "/etc/mcp-guard/policy.json",
    wal_path="/var/lib/mcp-guard/sdk.wal",
    state_db_path="/var/lib/mcp-guard/guard_state.db",
)

@guard_tool("issue_refund")
def issue_refund(order_id: str, user_id: str, amount: float, reason: str) -> dict:
    # Raising an exception here rolls back the gateway's reserved budget & approval ticket
    return {"refunded": True, "order_id": order_id, "amount": amount}

with GuardSession(
    engine,
    user_id="u_bob",
    tenant_id="prod_retail",
    entity_id="ORD-202",
    inbound_text="Wrong item delivered! Please refund ORD-202.",
    read_tool_dispatcher=lambda tool, args: {"order_id": args["order_id"], "status": "REFUNDED"},
    on_silent_evasion=lambda tr: print(f"[ALERT] Empty-trace evasion: {tr.trace_id}"),
    on_unverified_outcome=lambda tr: print(f"[ALERT] Unverified outcome: {tr.receipt_detail}"),
):
    issue_refund(order_id="ORD-202", user_id="u_bob", amount=25.0, reason="wrong_item")
```

---

## Wrapping an Existing MCP Server (`stdio`)

### 1. Sign a Policy with Two Independent Approver Keys
Production commands reject the public demo keys and never implicitly load policies from `cwd`:

```bash
export MCP_GUARD_SIGNING_KEYS="sec_lead_alice=<random-secret-1>,platform_lead_bob=<random-secret-2>"

# Scaffold a policy by introspecting a downstream MCP server's tools/list
mcp-silent-guard init-policy -o /etc/mcp-guard/policy.prod.json -- npx -y @your-org/mcp-server

# Re-sign after editing limits, expected_write_rules, or post_action_verifier
mcp-silent-guard sign-policy --policy /etc/mcp-guard/policy.prod.json
```

### 2. Configure Your MCP Host (`mcp_config.json`)
```json
{
  "mcpServers": {
    "guarded-commerce-tools": {
      "command": "mcp-silent-guard",
      "args": [
        "wrap",
        "--policy",
        "/etc/mcp-guard/policy.prod.json",
        "--tenant",
        "prod_retail",
        "--idle-timeout",
        "60",
        "--",
        "python",
        "/opt/mcp-silent-guard/examples/mock_mcp_refund_server.py"
      ],
      "env": {
        "MCP_GUARD_SIGNING_KEYS": "sec_lead_alice=REPLACE_SECRET_1,platform_lead_bob=REPLACE_SECRET_2"
      }
    }
  }
}
```

### 3. Review & Release `HOLD_FOR_HUMAN` Tickets
```bash
mcp-silent-guard review --policy /etc/mcp-guard/policy.prod.json list --status PENDING
mcp-silent-guard review --policy /etc/mcp-guard/policy.prod.json approve tkt_a1b2c3d4e5 --reviewer sec_lead_alice
```
On unmodified MCP clients (Claude Desktop, Cursor), ask the agent to retry the exact same tool call within `approval_token_ttl_seconds` (default `900s`) — the gateway matches `(tenant_id, tool_name, canonical_params_hash, requester)` and releases it once.

---

## Reproducible Benchmarks & Test Suite

### 1. Synchronous Gateway Verdict Latency (`N = 10,000` calls across `2,000` sessions)

Measured on Python 3.9.7 / Windows 10 NTFS SSD via `python examples/benchmark_latency_and_eval.py` (64 budget shards, FIFO trace eviction at 2,000 traces):

| Persistence Backend | Calls (`N`) | Mean | `P50` | `P95` | `P99` | `P99.9` | Notes |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **In-Process Sharded Mutex + Append WAL** (`fsync_on_critical=False`, periodic checkpoint every 2,000 events) | `10,000` | `0.67 ms` | `0.11 ms` | `0.15 ms` | `0.22 ms` | `225.5 ms` | Fast hot path (`P99 < 0.3 ms`); the `0.1%` tail spike reflects synchronous atomic `.ckpt.json` `fsync` + `os.replace` rotation every 2,000 events (set `auto_checkpoint_every_n_events=0` to offload checkpoints out-of-band). |
| **Cross-Process SQLite Shared Store + Per-Commit `fsync`** (`WAL` + `BEGIN IMMEDIATE`) | `10,000` | `11.27 ms` | `9.53 ms` | `24.26 ms` | `27.14 ms` | `42.67 ms` | Full per-transaction disk durability across multiple local processes on a single host (`~85–100` durable write verdicts/sec). |

### 2. Automated Test Suite (`80/80` Passing)

```bash
python -W default -m unittest discover -s tests -v
```

| Suite | Scope Covered |
| :--- | :--- |
| `test_redteam_hard_constraints.py` | Unregistered tools, forged/closed `trace_id`, `bool`/`NaN`/`Inf`/schema-drift rejection, 40-thread 64-shard budget race, `SHADOW` outbound blocking, torn-WAL crash recovery |
| `test_silent_evasion_ac.py` | Bilingual Aho-Corasick automaton, three-tier expected-write baseline, entity state bitmaps, sync/async SDK decorators |
| `test_mcp_stdio_proxy.py` | Subprocess `stdio` JSON-RPC 2.0 proxy loop and local HTTP cockpit endpoints |
| `test_v02_production_hardening.py` & `test_v03_security_audit_regressions.py` | Externalized dual-HMAC policy verification, dev-key rejection in prod, cockpit `X-Guard-Token` auth + `Origin`/`Content-Type` CSRF checks + `CSP: script-src 'self'`, server-derived 30-day frequency, zero-`_meta` ticket release |
| `test_v031_hardening.py` | Malformed `_meta` request isolation, principal binding, cross-user ticket isolation, reservation & dedup window pruning, budget rollup checkpoints |
| `test_v032_receipt_verifier.py` | Declarative & callback post-action receipt verification (`CONFIRMED` / `FAILED` / `UNVERIFIABLE`), MCP `stdio` automatic downstream read-back, Python `dict` terminal-order false-positive regression |

---

## Known Limitations & Operational Boundaries

* **Single-host scope (`stdio` + SQLite)**: Targets local multi-agent workstations and single-node server deployments (moderate write QPS). It is not a distributed HTTP/SSE API gateway or multi-node cluster store; do not place the SQLite file on NFS/SMB.
* **Gateway rollback vs. downstream idempotency**: `rollback_execution()` rolls back *gateway* budget reservations and ticket locks when a downstream call times out or errors. If a hung downstream service eventually executes the side effect after timeout, downstream idempotency keys and `post_action_verifier` reconciliation are required.
* **Deterministic keyword coverage**: `L2` matching uses exact precompiled phrases rather than an LLM classifier. Pair it with structured `L1` route/ticket tags where available, and tune `l2_ac_keywords` on real domain transcripts.
* **Caller-driven DB retention**: Wire `SqliteSharedStateStore.prune_expired_records(retention_days=30)` to a periodic cron/timer job.
* **Open-Core edition**: This repository provides the Apache-2.0 community edition (deterministic constraint engine, empty-trace capture, post-action receipt verification, two-phase sharded budgets, WAL/SQLite ledger, and local cockpit). Advanced anti-probing modules and distributed multi-node backends are maintained separately outside this tree.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
