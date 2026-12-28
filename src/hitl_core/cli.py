"""Command-line interface for the universal HITL daemon."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import quote

from .auth import load_policy_file
from .server import create_server, serve
from .store import ApprovalError, ApprovalStore, canonical_json, sign_response


def _base_url(args: argparse.Namespace) -> str:
    host = args.host or os.environ.get("HITL_HOST", "127.0.0.1")
    port = args.port or os.environ.get("HITL_PORT", "7678")
    return f"http://{host}:{port}"


def _request(
    args: argparse.Namespace,
    path: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    url = _base_url(args) + path
    data = canonical_json(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    token = os.environ.get("HITL_TOKEN", "")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"cannot reach {url}: {exc.reason}") from exc


def _cmd_serve(args: argparse.Namespace) -> int:
    serve(host=args.host, port=args.port)
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    pending = ApprovalStore().list_pending()
    if args.json:
        print(canonical_json(pending))
    else:
        for req in pending:
            print(
                f"{req['request_id']}\t{req['service']}/{req['action']}\t"
                f"{req['risk_level']}\texpires={req['expires_at']:.0f}"
            )
    return 0


def _cmd_decide(args: argparse.Namespace) -> int:
    record = _request(args, f"/approvals/{quote(args.id, safe='')}")
    base_payload = record["request"]["payload"]
    if args.payload_json is not None:
        try:
            payload = json.loads(args.payload_json)
        except ValueError as exc:
            raise RuntimeError(f"invalid --payload-json: {exc}") from exc
    else:
        payload = base_payload
    response: dict[str, Any] = {
        "request_id": args.id,
        "status": args.status,
        "payload": payload,
        "comment": args.comment or "",
        "edited": args.status == "adjusted" or canonical_json(payload) != canonical_json(record["request"]["original_payload"]),
        "reviewer": args.reviewer or "",
        "nonce": secrets.token_hex(16),
        "timestamp": time.time(),
    }
    response["signature"] = sign_response(response)
    result = _request(args, f"/approvals/{quote(args.id, safe='')}/decision", method="POST", body=response)
    print(canonical_json(result))
    return 0


def _cmd_policy_show(args: argparse.Namespace) -> int:
    print(canonical_json(_request(args, "/auth-policy")))
    return 0


def _cmd_policy_set(args: argparse.Namespace) -> int:
    try:
        policy = load_policy_file(args.path)
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"cannot load policy file {args.path}: {exc}") from exc
    if policy is None:
        raise RuntimeError(f"cannot load policy file: {args.path}")
    print(canonical_json(_request(args, "/auth-policy", method="PUT", body=policy.to_dict())))
    return 0


def _cmd_unlock(args: argparse.Namespace) -> int:
    body: dict[str, Any] = {"actor": args.actor}
    if args.ttl is not None:
        body["ttl_sec"] = args.ttl
    print(canonical_json(_request(args, "/unlock", method="POST", body=body)))
    return 0


def _cmd_lock(args: argparse.Namespace) -> int:
    print(canonical_json(_request(args, "/lock", method="POST", body={})))
    return 0


def _cmd_unlock_reset(args: argparse.Namespace) -> int:
    print(canonical_json(_request(args, "/unlock-reset", method="POST", body={})))
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    ok = True
    for var in ("HITL_SIGNING_SECRET", "HITL_TOKEN"):
        present = bool(os.environ.get(var))
        print(f"[{'ok' if present else 'fail'}] {var} configured")
        ok = ok and present
    try:
        store = ApprovalStore()
        pending = len(store.list_pending())
        print(f"[ok] data dir {store.data_dir} (pending={pending}, audit={store.audit_path.name})")
    except Exception as exc:
        print(f"[fail] data dir: {exc}")
        ok = False
    try:
        health = _request(args, "/health")
        print(f"[{'ok' if health.get('ok') else 'fail'}] server reachable at {_base_url(args)} (pending={health.get('pending')})")
        ok = ok and bool(health.get("ok"))
    except Exception as exc:
        print(f"[fail] server: {exc}")
        ok = False
    return 0 if ok else 1


def _cmd_init_config(args: argparse.Namespace) -> int:
    """Generate local HITL_TOKEN and HITL_SIGNING_SECRET without printing them."""
    import os
    import secrets
    from pathlib import Path

    target = Path(os.environ.get("HITL_CONFIG_FILE", str(Path.home() / ".config/hitl-core/.env")))
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        lines = [
            "HITL_HOST=127.0.0.1",
            "HITL_PORT=7678",
            f"HITL_TOKEN={secrets.token_urlsafe(32)}",
            f"HITL_SIGNING_SECRET={secrets.token_urlsafe(48)}",
            "HITL_DATA_DIR=",
        ]
        target.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.chmod(target, 0o600)
    print(f"[ok] local config ready ({target}, mode {oct(target.stat().st_mode & 0o777)})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hitl-core", description="Universal external HITL daemon")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_conn_target(p: argparse.ArgumentParser) -> None:
        p.add_argument("--host", default=None, help="Override HITL_HOST")
        p.add_argument("--port", type=int, default=None, help="Override HITL_PORT")

    p_serve = sub.add_parser("serve", help="Run the HTTP daemon")
    add_conn_target(p_serve)
    p_serve.set_defaults(func=_cmd_serve)

    p_list = sub.add_parser("list", help="List pending approvals")
    p_list.add_argument("--json", action="store_true", help="Print JSON")
    p_list.set_defaults(func=_cmd_list)

    p_decide = sub.add_parser("decide", help="Sign and submit a decision")
    p_decide.add_argument("--id", required=True)
    p_decide.add_argument("--status", required=True, choices=("approved", "rejected", "adjusted"))
    p_decide.add_argument("--payload-json", default=None, help="Edited payload as JSON object")
    p_decide.add_argument("--comment", default="")
    p_decide.add_argument("--reviewer", default="")
    add_conn_target(p_decide)
    p_decide.set_defaults(func=_cmd_decide)

    p_doctor = sub.add_parser("doctor", help="Check configuration and daemon health")
    add_conn_target(p_doctor)
    p_doctor.set_defaults(func=_cmd_doctor)

    p_init = sub.add_parser("init-config", help="Generate local secrets config (mode 600)")
    p_init.set_defaults(func=_cmd_init_config)

    p_policy = sub.add_parser("policy", help="Inspect or program the time-windowed auth policy")
    policy_sub = p_policy.add_subparsers(dest="policy_command", required=True)
    p_show = policy_sub.add_parser("show", help="Show current auth policy state")
    add_conn_target(p_show)
    p_show.set_defaults(func=_cmd_policy_show)
    p_set = policy_sub.add_parser("set", help="Program auth policy from a JSON/JSONC file")
    p_set.add_argument("path", help="Path to policy file")
    add_conn_target(p_set)
    p_set.set_defaults(func=_cmd_policy_set)

    p_unlock = sub.add_parser("unlock", help="Open a sudo-style unlock cache")
    p_unlock.add_argument("--actor", default="*", help="Actor allowed to bypass (default: *)")
    p_unlock.add_argument("--ttl", type=float, default=None, help="Requested unlock TTL in seconds")
    add_conn_target(p_unlock)
    p_unlock.set_defaults(func=_cmd_unlock)

    p_lock = sub.add_parser("lock", help="Explicitly lock all bypasses")
    add_conn_target(p_lock)
    p_lock.set_defaults(func=_cmd_lock)

    p_reset = sub.add_parser("unlock-reset", help="Clear explicit lock and unlock cache")
    add_conn_target(p_reset)
    p_reset.set_defaults(func=_cmd_unlock_reset)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ApprovalError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
