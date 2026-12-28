# hitl-core

Universal Human-In-The-Loop (HITL) approval daemon: durable SQLite queue, append-only `audit.jsonl`, authenticated HTTP API (`/approvals`, `/decision`, `/events` SSE, `/auth-policy`, `/unlock`, `/lock`), and CLI.

> **Status: Prototype (unplugged by default).** Run locally from this repository with `uv run`; systemd unit is provided under `packaging/hitl-core.service` for future opt-in deployment.

## Local Prototype Usage

```bash
uv run hitl-core init-config
uv run hitl-core serve
uv run hitl-core doctor
```

## License

Business Source License 1.1 (`LICENSE`), converting to `AGPL-3.0-only` on the Change Date.
