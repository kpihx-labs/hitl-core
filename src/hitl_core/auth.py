"""Persistent time-windowed action-review policy + pluggable identity proof."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from hitl_sdk import (
    DEFAULT_UNLOCK_TIER,
    KNOWN_TIERS,
    ApprovalRequest,
    AuthPolicy,
    AuthVerifier,
    VerificationContext,
    VerificationError,
    auth_verifier_from_env,
)

from .store import ApprovalError


class AuthManager:
    """Stores windows/cache/lock in SQLite meta and delegates tier proof to AuthVerifier.

    Action review (``UnlockWindow``, sudo cache, ``explicit_lock``) decides when a
    bypass is permitted; ``AuthVerifier`` independently proves the operator's
    identity tier. Both must agree — neither substitutes for the other.
    """

    def __init__(
        self,
        store: Any,
        policy: AuthPolicy | None = None,
        verifier: AuthVerifier | None = None,
    ) -> None:
        self.store = store
        store.init_meta()
        if policy is None:
            raw = store.get_meta("auth_policy")
            policy = AuthPolicy.from_dict(json.loads(raw)) if raw else AuthPolicy()
        self.policy = policy
        self.verifier = verifier if verifier is not None else auth_verifier_from_env()
        unlock_tier = os.environ.get("HITL_AUTH_UNLOCK_TIER", DEFAULT_UNLOCK_TIER)
        if unlock_tier not in KNOWN_TIERS:
            raise VerificationError(f"invalid HITL_AUTH_UNLOCK_TIER: {unlock_tier}", "auth_config", 503)
        self.unlock_tier = None if unlock_tier == "none" else unlock_tier

    def state(self, now: float | None = None) -> dict[str, Any]:
        at = now if now is not None else time.time()
        cache_since = self.store.get_meta("auth_cache_since")
        cache_actor = self.store.get_meta("auth_cache_actor")
        cache_ttl = self.store.get_meta("auth_cache_ttl")
        since = float(cache_since) if cache_since else None
        ttl = float(cache_ttl) if cache_ttl else self.policy.sudo_cache_sec
        active = bool(ttl > 0 and since is not None and 0 <= at - since <= ttl)
        return {
            "policy": self.policy.to_dict(),
            "cache_since": since,
            "cache_actor": cache_actor,
            "cache_ttl_sec": ttl,
            "cache_active": active,
            "explicit_lock": self.store.get_meta("auth_lock") == "1",
            "verifier": self.verifier.name,
        }

    def set_policy(self, data: dict[str, Any]) -> dict[str, Any]:
        policy = AuthPolicy.from_dict(data)
        self.store.set_meta("auth_policy", json.dumps(policy.to_dict(), sort_keys=True))
        self.policy = policy
        self.store.emit_auth_event("auth.policy_set", {"policy": policy.to_dict()})
        return self.state()

    def _proof(
        self,
        *,
        operation: str,
        tier: str | None,
        risk_level: str = "medium",
        actor: str = "",
        action: str = "",
        service: str = "",
        request_id: str = "",
    ) -> dict[str, Any]:
        """Require a valid proof for ``tier``; deny/unavailable/error fail closed."""
        if tier is None or tier == "none":
            return {"verified": False, "required_tier": None, "verifier": self.verifier.name}
        context = VerificationContext(
            operation=operation,
            risk_level=risk_level,
            required_tier=tier,
            actor=actor,
            action=action,
            service=service,
            request_id=request_id,
        )
        try:
            result = self.verifier.verify(context)
        except VerificationError as exc:
            raise ApprovalError(str(exc), exc.code, exc.http_status) from exc
        except Exception as exc:
            raise ApprovalError(f"identity proof failed: {exc}", "auth_error", 503) from exc
        if not result.ok:
            raise ApprovalError(result.reason or "identity proof denied", "auth_denied", 403)
        return {
            "verified": True,
            "required_tier": tier,
            "proof_tier": result.tier,
            "verifier": self.verifier.name,
        }

    def authorize_create(self, request: ApprovalRequest) -> None:
        """Require identity proof when a policy window or cache would bypass review."""
        bypass, _reason = self.evaluate(request)
        if not bypass:
            return
        tier = self.verifier.required_tier(request.risk_level)
        self._proof(
            operation="bypass",
            tier=tier,
            risk_level=request.risk_level,
            actor=request.actor,
            action=request.action,
            service=request.service,
            request_id=request.request_id,
        )

    def authorize_decision(self, request: dict[str, Any]) -> None:
        """Require identity proof on POST /decision when risk_level maps to a tier."""
        risk_level = str(request.get("risk_level") or "medium")
        tier = self.verifier.required_tier(risk_level)
        self._proof(
            operation="decision",
            tier=tier,
            risk_level=risk_level,
            actor=str(request.get("actor") or ""),
            action=str(request.get("action") or ""),
            service=str(request.get("service") or ""),
            request_id=str(request.get("request_id") or ""),
        )

    def unlock(
        self,
        actor: str = "*",
        ttl_sec: float | None = None,
        *,
        tier: str | None = None,
    ) -> dict[str, Any]:
        proof_tier = self.unlock_tier if tier is None else tier
        if proof_tier is not None and proof_tier != "none" and proof_tier not in KNOWN_TIERS:
            raise ApprovalError(f"invalid tier: {proof_tier}", "bad_request", 400)
        proof = self._proof(operation="unlock", tier=proof_tier, risk_level="critical", actor=actor)
        ttl = float(ttl_sec if ttl_sec is not None else self.policy.sudo_cache_sec)
        if ttl <= 0 or ttl > max(1.0, self.policy.max_unlock_sec):
            raise ApprovalError("ttl_sec must be within (0, max_unlock_sec]")
        self.store.set_meta("auth_cache_since", str(time.time()))
        self.store.set_meta("auth_cache_actor", actor)
        self.store.set_meta("auth_cache_ttl", str(ttl))
        self.store.set_meta("auth_lock", "0")
        event: dict[str, Any] = {"actor": actor, "ttl_sec": ttl}
        if proof["verified"]:
            event["verifier"] = proof["verifier"]
            event["proof_tier"] = proof["required_tier"]
        self.store.emit_auth_event("auth.unlock", event)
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
