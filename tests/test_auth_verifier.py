"""Tests for AuthVerifier wiring in hitl-core (fail-closed proof on unlock/decision/bypass)."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from hitl_sdk import (
    DEFAULT_RISK_TIERS,
    HttpAuthVerifier,
    NoneAuthVerifier,
    VerificationContext,
    VerificationError,
    VerificationResult,
    auth_verifier_from_env,
)

from hitl_core.auth import AuthManager
from hitl_core.server import create_server
from hitl_core.store import ApprovalStore, canonical_json
from test_core import SECRET, TOKEN, make_request, make_response

ENV_KEYS = (
    "HITL_AUTH_VERIFIER",
    "HITL_AUTH_VERIFIER_TIERS",
    "HITL_AUTH_VERIFIER_URL",
    "HITL_AUTH_VERIFIER_TIMEOUT",
    "HITL_AUTH_UNLOCK_TIER",
    "AUTH_CORE_SOCKET",
)


class FakeVerifier:
    name = "fake"

    def __init__(self, outcome: str = "grant", tier_map: dict[str, str] | None = None) -> None:
        self.outcome = outcome
        self.tier_map = dict(tier_map or DEFAULT_RISK_TIERS)
        self.calls: list[VerificationContext] = []

    def required_tier(self, risk_level: str) -> str | None:
        tier = self.tier_map.get(risk_level, "none")
        return None if tier == "none" else tier

    def verify(self, context: VerificationContext) -> VerificationResult:
        self.calls.append(context)
        if self.outcome == "deny":
            raise VerificationError("proof denied", "auth_denied", 403)
        if self.outcome == "unavailable":
            raise VerificationError("provider unavailable", "auth_unavailable", 503)
        if self.outcome == "error":
            raise RuntimeError("provider failed")
        return VerificationResult(ok=True, tier=context.required_tier or "none", verifier=self.name)


class VerifierTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.saved = {key: os.environ.get(key) for key in ENV_KEYS}
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp.name)
        os.environ["HITL_DATA_DIR"] = str(self.data_dir)
        os.environ["HITL_SIGNING_SECRET"] = SECRET
        os.environ["HITL_TOKEN"] = TOKEN
        self.verifier: Any = FakeVerifier()
        self.store = ApprovalStore(self.data_dir)
        self.auth = AuthManager(self.store, verifier=self.verifier)
        self.server = create_server(host="127.0.0.1", port=0, store=self.store, token=TOKEN, auth=self.auth)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self) -> None:
        self.server.stop_event.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.tmp.cleanup()
        for key, value in self.saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def call(self, method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        data = canonical_json(body).encode("utf-8") if body is not None else None
        headers = {"Authorization": f"Bearer {TOKEN}", "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        import urllib.error
        import urllib.request

        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

    def create(self, rid: str, **kwargs: Any) -> tuple[int, dict[str, Any]]:
        return self.call("POST", "/approvals", make_request(rid, **kwargs))


class VerifierWiringTests(VerifierTestCase):
    def test_unlock_requires_proof_and_records_verifier(self) -> None:
        self.assertEqual(self.call("PUT", "/auth-policy", {"sudo_cache_sec": 300})[0], 200)
        code, state = self.call("POST", "/unlock", {"actor": "agent", "ttl_sec": 120})
        self.assertEqual(code, 200)
        self.assertTrue(state["cache_active"])
        self.assertEqual(state["verifier"], "fake")
        self.assertEqual(len(self.verifier.calls), 1)
        self.assertEqual(self.verifier.calls[0].operation, "unlock")
        self.assertEqual(self.verifier.calls[0].required_tier, "critical")
        code, body = self.create("req-unlock-proof-0001")
        self.assertEqual((code, body.get("bypassed")), (201, True))
        audit = [
            json.loads(line)
            for line in self.store.audit_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        unlock = next(e for e in audit if e["type"] == "auth.unlock")
        self.assertEqual(unlock["verifier"], "fake")
        self.assertEqual(unlock["proof_tier"], "critical")
        self.assertEqual(unlock["actor"], "agent")

    def test_unlock_fails_closed_on_denial_unavailable_and_error(self) -> None:
        self.assertEqual(self.call("PUT", "/auth-policy", {"sudo_cache_sec": 300})[0], 200)
        for outcome, expected in (("deny", 403), ("unavailable", 503), ("error", 503)):
            with self.subTest(outcome=outcome):
                self.verifier.outcome = outcome
                code, err = self.call("POST", "/unlock", {"actor": "operator-1", "ttl_sec": 120})
                self.assertEqual(code, expected)
                self.assertEqual(self.call("GET", "/auth-policy")[1]["cache_active"], False)
                self.assertEqual(self.create("req-no-cache-0001")[1].get("bypassed"), None)
                self.assertNotIn("auth.unlock", [e["type"] for e in self.store.list_events(since=0)])

    def test_decision_gated_by_risk_level_mapping(self) -> None:
        rid_low = "req-risk-low-0001"
        self.assertEqual(self.create(rid_low, risk_level="low")[0], 201)
        self.assertEqual(self.call("POST", f"/approvals/{rid_low}/decision", make_response(rid_low))[0], 200)
        self.assertEqual(self.verifier.calls, [])

        for risk, tier in (("medium", "relaxed"), ("high", "standard"), ("critical", "critical")):
            with self.subTest(risk=risk):
                self.verifier.outcome = "grant"
                self.verifier.calls.clear()
                rid = f"req-risk-{risk}-0001"
                self.assertEqual(self.create(rid, risk_level=risk)[0], 201)
                code, _ = self.call("POST", f"/approvals/{rid}/decision", make_response(rid))
                self.assertEqual(code, 200)
                self.assertEqual(len(self.verifier.calls), 1)
                self.assertEqual(self.verifier.calls[0].operation, "decision")
                self.assertEqual(self.verifier.calls[0].required_tier, tier)

        for outcome, expected in (("deny", 403), ("unavailable", 503), ("error", 503)):
            with self.subTest(outcome=outcome):
                self.verifier.outcome = outcome
                rid = "req-proof-fail-0001"
                self.assertEqual(self.create(rid)[0], 201)
                code, err = self.call("POST", f"/approvals/{rid}/decision", make_response(rid))
                self.assertEqual(code, expected)
                expected_code = {"deny": "auth_denied", "unavailable": "auth_unavailable", "error": "auth_error"}[outcome]
                self.assertEqual(err["code"], expected_code)
                self.assertEqual(self.call("GET", f"/approvals/{rid}")[1]["status"], "pending")

    def test_bypass_window_still_requires_proof_and_explicit_lock_wins(self) -> None:
        now = time.time()
        self.assertEqual(
            self.call(
                "PUT",
                "/auth-policy",
                {"windows": [{"id": "maintenance", "start": now - 60, "end": now + 600}]},
            )[0],
            200,
        )
        self.verifier.outcome = "deny"
        code, err = self.create("req-window-denied-0001")
        self.assertEqual(code, 403)
        self.assertEqual(err["code"], "auth_denied")
        self.assertEqual(self.call("GET", "/approvals/req-window-denied-0001")[0], 404)

        self.verifier.outcome = "grant"
        code, body = self.create("req-window-granted-0001")
        self.assertEqual((code, body.get("bypassed")), (201, True))
        self.assertEqual(self.verifier.calls[-1].operation, "bypass")

        self.assertEqual(self.call("POST", "/lock", {})[0], 200)
        self.assertEqual(self.create("req-window-locked-0001")[1].get("bypassed"), None)

    def test_none_verifier_passes_in_headless_mode(self) -> None:
        os.environ.pop("HITL_AUTH_VERIFIER", None)
        self.assertIsInstance(auth_verifier_from_env(), NoneAuthVerifier)
        self.assertEqual(self.call("PUT", "/auth-policy", {"sudo_cache_sec": 300})[0], 200)
        self.assertEqual(self.call("POST", "/unlock", {"actor": "*", "ttl_sec": 60})[0], 200)
        self.assertEqual(self.create("req-none-verifier-0001")[1]["bypassed"], True)
        self.assertEqual(self.call("POST", "/unlock-reset", {})[0], 200)
        rid = "req-none-decision-0001"
        self.assertEqual(self.create(rid)[0], 201)
        self.assertEqual(self.call("POST", f"/approvals/{rid}/decision", make_response(rid))[0], 200)


class HttpVerifierEndToEndTests(unittest.TestCase):
    """Exercise HITL_AUTH_VERIFIER=http through the real hitl-core HTTP API."""

    def setUp(self) -> None:
        self.saved = {key: os.environ.get(key) for key in ENV_KEYS}
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["HITL_DATA_DIR"] = self.tmp.name
        os.environ["HITL_SIGNING_SECRET"] = SECRET
        os.environ["HITL_TOKEN"] = TOKEN
        self.grant = True
        self.seen: list[dict[str, Any]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                outer.seen.append(json.loads(self.rfile.read(length).decode("utf-8")))
                raw = json.dumps({"granted": outer.grant, "tier": "standard"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: object) -> None:
                return

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        os.environ["HITL_AUTH_VERIFIER"] = "http"
        os.environ["HITL_AUTH_VERIFIER_URL"] = f"http://127.0.0.1:{self.httpd.server_address[1]}/proof"
        self.proof_thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.proof_thread.start()

        self.server = create_server(host="127.0.0.1", port=0, verifier=auth_verifier_from_env())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.httpd.shutdown()
        self.httpd.server_close()
        self.proof_thread.join(timeout=5)
        self.tmp.cleanup()
        for key, value in self.saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def _call(self, method: str, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        import urllib.error
        import urllib.request

        data = canonical_json(body).encode("utf-8")
        req = urllib.request.Request(
            self.base + path,
            data=data,
            headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"},
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_http_proof_gates_unlock_and_decision(self) -> None:
        self.assertIsInstance(self.server.auth.verifier, HttpAuthVerifier)
        self.assertEqual(self._call("PUT", "/auth-policy", {"sudo_cache_sec": 300})[0], 200)
        self.grant = False
        code, _ = self._call("POST", "/unlock", {"actor": "*", "ttl_sec": 60})
        self.assertEqual(code, 403)
        self.assertEqual(self.seen[0]["tier"], "critical")
        self.assertEqual(self.seen[0]["operation"], "unlock")

        rid = "req-http-denied-0001"
        self.assertEqual(self._call("POST", "/approvals", make_request(rid))[0], 201)
        code, _ = self._call("POST", f"/approvals/{rid}/decision", make_response(rid))
        self.assertEqual(code, 403)
        self.assertEqual(self.seen[-1]["operation"], "decision")
        self.assertEqual(self.seen[-1]["tier"], "standard")

        self.grant = True
        self.assertEqual(self._call("POST", f"/approvals/{rid}/decision", make_response(rid))[0], 200)
        self.assertEqual(self._call("POST", "/unlock", {"actor": "*", "ttl_sec": 60})[0], 200)


if __name__ == "__main__":
    unittest.main()
