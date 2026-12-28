# hitl-core

Universal Human-In-The-Loop (HITL) approval daemon: durable SQLite queue, append-only `audit.jsonl`, authenticated HTTP API (`/approvals`, `/decision`, `/events` SSE, `/auth-policy`, `/unlock`, `/lock`), and CLI.

> **Status: Prototype (unplugged by default).** Run locally from this repository with `uv run`; systemd unit is provided under `packaging/hitl-core.service` for future opt-in deployment.

## Local Prototype Usage

```bash
uv run hitl-core init-config
uv run hitl-core serve
uv run hitl-core doctor
```

## Action review vs. identity proof

`hitl-core` owns **action review**: `UnlockWindow` (daily `HH:MM` or ISO instant
windows scoped by actor/action/scope), the SQLite-backed sudo-style unlock cache
(`sudo_cache_sec`, `max_unlock_sec`), and the `explicit_lock` circuit breaker.
It no longer opens the cache implicitly after a human decision — unlocking is
always an explicit `POST /unlock`.

Identity/tier proof is delegated to the pluggable `AuthVerifier` from `hitl-sdk`
(`HITL_AUTH_VERIFIER=none|auth-core|http`, default `none` for headless/CI/prototype):

| Value | Proof |
| ----- | ----- |
| `none` | `NoneAuthVerifier`: no external dependency; always passes |
| `auth-core` | `AuthCoreVerifier`: auth-core daemon over `AUTH_CORE_SOCKET` (default `/tmp/auth-core/daemon.sock`) using `{"op": "verify", "tier": ...}` |
| `http` | `HttpAuthVerifier`: HTTP POST of the proof context to `HITL_AUTH_VERIFIER_URL`, expecting `{"granted": true}` |

Declarative `risk_level -> tier` mapping (override with `HITL_AUTH_VERIFIER_TIERS`):
`low -> none`, `medium -> relaxed`, `high -> standard`, `critical -> critical`.

When the verifier is not `none`, it fails closed (403 on denial, 503 on
unavailability/error) on:

- `POST /unlock` — requires `HITL_AUTH_UNLOCK_TIER` (default `critical`, server-configured only, not client-overridable);
- `POST /approvals/<id>/decision` — requires proof when the request's `risk_level` maps to a tier;
- `POST /approvals` — requires proof when a window or unlock cache would bypass human review.

`explicit_lock` overrides every bypass regardless of a valid proof. The review
windows and cache gates *when* a bypass is permitted; `AuthVerifier` proves
*who* is authorising it at which tier.

## License

Business Source License 1.1 (`LICENSE`), converting to `AGPL-3.0-only` on the Change Date.
