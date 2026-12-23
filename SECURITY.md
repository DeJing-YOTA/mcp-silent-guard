# Security Policy

## Supported Versions

| Version | Status |
| :--- | :--- |
| `0.3.2` (current) | Actively supported — post-action receipt verification & security fixes land here |
| `0.3.1` | Maintenance only |
| `0.3.0` | Superseded. Upgrading is strongly recommended (see below) |
| `<= 0.2.x` | Unsupported |

## Reporting a Vulnerability

Please report privately rather than opening a public issue. Include: affected version, a minimal reproduction (a JSON-RPC message, a policy snippet, or a Python excerpt), and the impact you observed. Expect an initial response within a few business days.

Do **not** include live production credentials, customer data, or real WAL/SQLite files in a report — reduced reproductions are enough.

## Threat Model

MCP Silent Guard assumes:

* **Untrusted:** the MCP client, everything in `params._meta`, all tool arguments, all downstream tool output, and any `policy.example.json` present in the working directory.
* **Trusted:** the operator-supplied signing keyring (`MCP_GUARD_SIGNING_KEYS` or the `signing_keyring` argument), the signed policy file, the admin token used for the cockpit, and the local filesystem holding the WAL/SQLite state.

Anything a client can put in `_meta` is treated as an *untrusted hint*. In the default (`trust_client_risk_meta=False`) mode it cannot set `tenant_id`, `user_id`, `actor_id`, `confidence_bucket`, `user_action_count_30d`, `is_new_user_first_action`, or downgrade a server-configured `SHADOW` mode to `LIVE`.

## Hardening in 0.3.1

Independent re-testing of 0.3.0 identified eleven issues; all are fixed and locked by regression tests in `tests/test_v031_hardening.py`.

| ID | Issue in 0.3.0 | Fix in 0.3.1 |
| :--- | :--- | :--- |
| R1 | A single malformed `_meta` value (e.g. `entity_state_bitmap: "abc"`) raised inside the worker and terminated the whole `McpStdioProxy` — a one-packet denial of service. | All `_meta`-derived values are type-coerced with safe fallbacks; every request-level exception is contained and returned as a `-32603 MALFORMED_REQUEST` JSON-RPC error while the proxy keeps serving. |
| R2 | In zero-trust mode `user_id` was still taken from `_meta`, so rotating it dispersed the 30-day frequency counter and impersonated trace owners. | `tenant_id` **and** `user_id` are forced to the server-bound values; a client-supplied `trace_id` must belong to the bound principal, otherwise it is rejected. |
| R3 | Auto-release matched on `(tenant, tool, params_hash)` only, so an unrelated user could consume someone else's approved HOLD ticket. | Tickets record the requester; auto-release additionally requires the same user/actor. Mismatches return `NO_MATCHING_APPROVED_TICKET_FOR_REQUESTER`. |
| R4 | `shared_dedup` and `shared_review_tickets` grew without bound. | `prune_expired_records()` also evicts expired dedup rows and terminal-state tickets (`CONSUMED`/`REJECTED`/`EXPIRED`), never pending/approved/executing ones. |
| R5 | In-memory idempotency/entity sets were never pruned. | Configurable `budget_dedup_retention_windows` (default 24) prunes on window rollover; within-retention cross-window replay is still denied; `0` preserves the old permanent semantics. |
| R6 | `/metrics` was readable without a token; `?limit=abc` dropped the connection. | `/metrics` now requires the admin token unless `--public-metrics` is passed; pagination params are parsed safely and clamped. |
| R7 | Unsettled two-phase reservations leaked forever if the caller died. | Reservations carry `created_at_ms` and are reclaimed lazily after `reservation_ttl_seconds` (default 300). |
| R8 | Any client could reuse another's `session_id` to force-close their session. | Sessions record an owner (`tenant:user`); hijacking returns `SESSION_OWNERSHIP_DENIED`, and a zero-arg `session_close` only closes the caller's own sessions. |
| R9 | Checkpoint truncated deduction detail to the last 5000 rows, so very long-running nodes could under-restore spend. | Checkpoints now also store a `(tenant, hour)` deduction rollup, so budget state restores exactly even when detail is bounded. |
| R10 | Ingress visibility depends on the deployment shape (documented boundary, not a defect). | See "Scope, Known Limits & Open-Core Boundary" in the README; do not claim 100% capture without a real ingress point or the handshake tool. |
| R11 | The idle watchdog used a global in-flight counter, so one long call stalled closing for every session. | In-flight counting and idle closing are now per session. |

Additionally: approving a release now registers the write idempotency key (a same-key replay after release returns `DUPLICATE_IDEMPOTENCY_KEY`), and rollback releases that key for `WRITE`, `PERMISSION`, and `IRREVERSIBLE` symmetrically.

## Deployment Guidance

* Always run the cockpit bound to `127.0.0.1` and keep the printed admin token out of shell history and screenshots.
* Keep `/metrics` token-gated unless it is reachable only from a trusted scrape network.
* Sign policies with your own keyring; the built-in development keys exist only for `--dev-keys` demos and are rejected in production mode.
* Point `MCP_GUARD_DATA_DIR` at a path under your normal backup/retention policy.
* Schedule `prune_expired_records()`; retention is not automatic.
* Treat the "capture rate" as a property of your deployment, not of the library alone — see the README scope section.
