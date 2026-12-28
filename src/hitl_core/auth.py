"""Persistent time-windowed auth policy state for hitl-core."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from hitl_sdk import ApprovalError, ApprovalRequest, AuthPolicy


class AuthManager:
    """Stores policy, sudo-cache timestamp and explicit lock in SQLite meta."""

    def __init__(self, store: Any, policy: AuthPolicy | None = None) -> None:
        self.store = store
        store.init_meta()
        if policy is None:
            raw = store.get_meta("auth_policy")
            policy = AuthPolicy.from_dict(json.loads(raw)) if raw else AuthPolicy()
        self.policy = policy

    def state(self, now: float | None = None) -> dict[str, Any]:
        at = now if now is not None else time.time()
        cache_since = self.store.get_meta("auth_cache_since")
        cache_actor = self.store.get_meta("auth_cache_actor")
        cache_ttl = self.store.get_meta("auth_cache_ttl")
        since = float(cache_since) if cache_since else None
        ttl = float(cache_ttl) if cache_ttl else self.policy.sudo_cache_sec
        active = bool(
            ttl > 0 and since is not None and 0 <= at - since <= ttl
        )
        return {
            "policy": self.policy.to_dict(),
            "cache_since": since,
            "cache_actor": cache_actor,
            "cache_ttl_sec": ttl,
            "cache_active": active,
            "explicit_lock": self.store.get_meta("auth_lock") == "1",
        }

    def set_policy(self, data: dict[str, Any]) -> dict[str, Any]:
        policy = AuthPolicy.from_dict(data)
        self.store.set_meta("auth_policy", json.dumps(policy.to_dict(), sort_keys=True))
        self.policy = policy
        self.store.emit_auth_event("auth.policy_set", {"policy": policy.to_dict()})
        return self.state()

    def unlock(self, actor: str = "*", ttl_sec: float | None = None) -> dict[str, Any]:
        ttl = float(ttl_sec if ttl_sec is not None else self.policy.sudo_cache_sec)
        if ttl <= 0 or ttl > max(1.0, self.policy.max_unlock_sec):
            raise ApprovalError("ttl_sec must be within (0, max_unlock_sec]")
        self.store.set_meta("auth_cache_since", str(time.time()))
        self.store.set_meta("auth_cache_actor", actor)
        self.store.set_meta("auth_cache_ttl", str(ttl))
        self.store.set_meta("auth_lock", "0")
        self.store.emit_auth_event("auth.unlock", {"actor": actor, "ttl_sec": ttl})
        return self.state()

    def lock(self) -> dict[str, Any]:
        self.store.set_meta("auth_cache_since", "")
        self.store.set_meta("auth_cache_ttl", "")
        self.store.set_meta("auth_lock", "1")
        self.store.emit_auth_event("auth.lock", {})
        return self.state()

    def unlock_reset(self) -> dict[str, Any]:
        self.store.set_meta("auth_lock", "0")
        self.store.set_meta("auth_cache_since", "")
        self.store.set_meta("auth_cache_ttl", "")
        self.store.emit_auth_event("auth.unlock_reset", {})
        return self.state()

    def evaluate(self, request: ApprovalRequest, now: float | None = None) -> tuple[bool, str]:
        at = now if now is not None else time.time()
        state = self.state(at)
        return self.policy.evaluate(
            request,
            at,
            cache_since=state["cache_since"],
            cache_actor=state["cache_actor"],
            explicit_lock=state["explicit_lock"],
            cache_ttl_sec=state["cache_ttl_sec"],
        )

    def on_decision(self, request: dict[str, Any], status: str) -> None:
        if status != "approved" or self.policy.sudo_cache_sec <= 0:
            return
        ttl = self.policy.sudo_cache_sec
        self.store.set_meta("auth_cache_since", str(time.time()))
        self.store.set_meta("auth_cache_actor", str(request.get("actor", "*")))
        self.store.set_meta("auth_cache_ttl", str(ttl))
        self.store.emit_auth_event(
            "auth.unlock",
            {"actor": request.get("actor", "*"), "ttl_sec": ttl, "source": "approval"},
        )


def load_policy_file(path: str | None) -> AuthPolicy | None:
    if not path:
        candidate = Path.home() / ".config/hitl-core/auth-policy.jsonc"
        path = str(candidate) if candidate.exists() else None
    if not path:
        return None
    raw = Path(path).read_text(encoding="utf-8")
    out: list[str] = []
    in_str = False
    idx = 0
    while idx < len(raw):
        ch = raw[idx]
        if in_str:
            out.append(ch)
            if ch == "\\" and idx + 1 < len(raw):
                idx += 1
                out.append(raw[idx])
            elif ch == '"':
                in_str = False
            idx += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            idx += 1
            continue
        if ch == "/" and idx + 1 < len(raw) and raw[idx + 1] == "/":
            while idx < len(raw) and raw[idx] != "\n":
                idx += 1
            continue
        out.append(ch)
        idx += 1
    data = json.loads("".join(out))
    return AuthPolicy.from_dict(data.get("auth_policy", data))
