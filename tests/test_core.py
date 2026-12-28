"""End-to-end tests for the universal HITL daemon."""

from __future__ import annotations

import contextlib
import io
import json
import os
import secrets
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from hitl_core import cli
from hitl_core.server import MAX_SSE_STREAMS, create_server
from hitl_core.store import ApprovalStore, canonical_json, sign_response

SECRET = "unit-test-signing-secret"
TOKEN = "unit-test-bearer-token"


def make_request(request_id: str, *, ttl: float = 60.0, locked_fields: list[str] | None = None, **overrides: Any) -> dict[str, Any]:
    now = time.time()
    payload = {"recipient": "ops@example.org", "amount": 100, "nested": {"tier": "gold"}}
    data: dict[str, Any] = {
        "request_id": request_id,
        "service": "billing",
        "action": "refund",
        "actor": "agent",
        "rationale": "Needs human approval",
        "payload": dict(payload),
        "original_payload": dict(payload),
        "display_context": {"title": "Refund"},
        "locked_fields": ["amount", "nested.tier"] if locked_fields is None else locked_fields,
        "review_mode": "diff",
        "risk_level": "high",
        "expires_at": now + ttl,
        "created_at": now,
        "callback_url": None,
    }
    data.update(overrides)
    return data


def make_response(
    request_id: str,
    status: str = "approved",
    *,
    secret: str = SECRET,
    **overrides: Any,
) -> dict[str, Any]:
    response: dict[str, Any] = {
        "request_id": request_id,
        "status": status,
        "payload": {"recipient": "ops@example.org", "amount": 100, "nested": {"tier": "gold"}},
        "comment": "",
        "edited": status == "adjusted",
        "reviewer": "reviewer-1",
        "nonce": secrets.token_hex(16),
        "timestamp": time.time(),
    }
    response.update(overrides)
    response["signature"] = sign_response(response, secret)
    return response


class DaemonTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._env = {k: os.environ.get(k) for k in ("HITL_DATA_DIR", "HITL_SIGNING_SECRET", "HITL_TOKEN")}
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp.name)
        os.environ["HITL_DATA_DIR"] = str(self.data_dir)
        os.environ["HITL_SIGNING_SECRET"] = SECRET
        os.environ["HITL_TOKEN"] = TOKEN
        self.store = ApprovalStore(self.data_dir)
        self.server = create_server(host="127.0.0.1", port=0, store=self.store, token=TOKEN)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self) -> None:
        self.server.stop_event.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.tmp.cleanup()
        for key, value in self._env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def call(self, method: str, path: str, body: dict[str, Any] | None = None, auth: bool = True) -> tuple[int, dict[str, Any]]:
        data = canonical_json(body).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if auth:
            headers["Authorization"] = f"Bearer {TOKEN}"
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

    def create(self, request_id: str, **kwargs: Any) -> tuple[int, dict[str, Any]]:
        return self.call("POST", "/approvals", make_request(request_id, **kwargs))


class TestCore(DaemonTestCase):
    def test_create_then_approve(self) -> None:
        rid = "req-approve-0001"
        code, body = self.create(rid)
        self.assertEqual(code, 201)
        self.assertTrue(body["ok"])
        self.assertEqual(body["request_id"], rid)
        self.assertGreater(body["expires_at"], time.time())

        code, record = self.call("GET", f"/approvals/{rid}")
        self.assertEqual(code, 200)
        self.assertEqual(record["status"], "pending")
        self.assertIsNone(record["response"])
        self.assertEqual(record["request"]["service"], "billing")

        code, health = self.call("GET", "/health")
        self.assertEqual((code, health["pending"]), (200, 1))

        response = make_response(rid, "approved", comment="looks good")
        code, body = self.call("POST", f"/approvals/{rid}/decision", response)
        self.assertEqual(code, 200)
        self.assertEqual(body, {"ok": True, "status": "approved"})

        code, record = self.call("GET", f"/approvals/{rid}")
        self.assertEqual(record["status"], "approved")
        self.assertEqual(record["response"]["signature"], response["signature"])
        self.assertEqual(record["response"]["comment"], "looks good")
        self.assertEqual(self.call("GET", "/health")[1]["pending"], 0)
        self.assertEqual(len(self.store.list_pending()), 0)

    def test_reject(self) -> None:
        rid = "req-reject-0001"
        self.assertEqual(self.create(rid)[0], 201)
        response = make_response(rid, "rejected", comment="denied")
        code, body = self.call("POST", f"/approvals/{rid}/decision", response)
        self.assertEqual((code, body["status"]), (200, "rejected"))
        record = self.call("GET", f"/approvals/{rid}")[1]
        self.assertEqual(record["status"], "rejected")
        self.assertEqual(record["response"]["comment"], "denied")

    def test_adjust_and_locked_field_rejection(self) -> None:
        rid = "req-adjust-0001"
        self.assertEqual(self.create(rid)[0], 201)
        edited = {"recipient": "finance@example.org", "amount": 100, "nested": {"tier": "gold"}}
        response = make_response(rid, "adjusted", payload=edited, comment="fix recipient")
        code, body = self.call("POST", f"/approvals/{rid}/decision", response)
        self.assertEqual((code, body["status"]), (200, "adjusted"))
        self.assertEqual(self.call("GET", f"/approvals/{rid}")[1]["response"]["payload"], edited)

        rid2 = "req-adjust-locked"
        self.assertEqual(self.create(rid2)[0], 201)
        tampered = {"recipient": "ops@example.org", "amount": 999, "nested": {"tier": "gold"}}
        bad = make_response(rid2, "adjusted", payload=tampered)
        code, body = self.call("POST", f"/approvals/{rid2}/decision", bad)
        self.assertEqual((code, body["code"]), (403, "locked_field"))
        self.assertEqual(self.call("GET", f"/approvals/{rid2}")[1]["status"], "pending")

        nested = {"recipient": "ops@example.org", "amount": 100, "nested": {"tier": "bronze"}}
        bad_nested = make_response(rid2, "adjusted", payload=nested)
        code, body = self.call("POST", f"/approvals/{rid2}/decision", bad_nested)
        self.assertEqual((code, body["code"]), (403, "locked_field"))

    def test_hmac_tamper(self) -> None:
        rid = "req-tamper-0001"
        self.assertEqual(self.create(rid)[0], 201)

        wrong_secret = make_response(rid, secret="wrong-secret")
        code, body = self.call("POST", f"/approvals/{rid}/decision", wrong_secret)
        self.assertEqual((code, body["code"]), (401, "bad_signature"))

        missing = make_response(rid)
        missing.pop("signature")
        code, body = self.call("POST", f"/approvals/{rid}/decision", missing)
        self.assertEqual((code, body["code"]), (401, "bad_signature"))

        tampered = make_response(rid)
        tampered["comment"] = " forged "
        code, body = self.call("POST", f"/approvals/{rid}/decision", tampered)
        self.assertEqual((code, body["code"]), (401, "bad_signature"))

        mismatched_id = make_response("another-request-id")
        code, body = self.call("POST", f"/approvals/{rid}/decision", mismatched_id)
        self.assertEqual(code, 400)
        self.assertEqual(self.call("GET", f"/approvals/{rid}")[1]["status"], "pending")

    def test_expiry(self) -> None:
        code, body = self.create("req-expired-on-create", ttl=-1)
        self.assertEqual((code, body["code"]), (410, "expired"))

        rid = "req-expire-later"
        self.assertEqual(self.create(rid, ttl=0.3)[0], 201)
        time.sleep(0.35)
        code, body = self.call("POST", f"/approvals/{rid}/decision", make_response(rid))
        self.assertEqual((code, body["code"]), (410, "expired"))
        self.assertEqual(self.call("GET", f"/approvals/{rid}")[1]["status"], "expired")
        code, body = self.call("POST", f"/approvals/{rid}/decision", make_response(rid))
        self.assertEqual((code, body["code"]), (409, "already_decided"))
        self.assertEqual(self.store.list_pending(), [])

    def test_replay_and_double_decision(self) -> None:
        rid = "req-replay-0001"
        self.assertEqual(self.create(rid)[0], 201)
        first = make_response(rid)
        self.assertEqual(self.call("POST", f"/approvals/{rid}/decision", first)[0], 200)
        code, body = self.call("POST", f"/approvals/{rid}/decision", first)
        self.assertEqual((code, body["code"]), (409, "already_decided"))

        rid2 = "req-replay-0002"
        self.assertEqual(self.create(rid2)[0], 201)
        replay = make_response(rid2, nonce=first["nonce"])
        code, body = self.call("POST", f"/approvals/{rid2}/decision", replay)
        self.assertEqual((code, body["code"]), (409, "replay"))
        self.assertEqual(self.call("GET", f"/approvals/{rid2}")[1]["status"], "pending")

    def test_audit_jsonl_and_events(self) -> None:
        rid = "req-audit-0001"
        self.create(rid)
        response = make_response(rid)
        self.call("POST", f"/approvals/{rid}/decision", response)

        lines = self.store.audit_path.read_text(encoding="utf-8").splitlines()
        audit = [json.loads(line) for line in lines]
        self.assertEqual([entry["type"] for entry in audit], ["approval.created", "approval.decided"])
        self.assertEqual([entry["event_id"] for entry in audit], [1, 2])
        self.assertEqual(audit[0]["request"]["request_id"], rid)
        self.assertEqual(audit[1]["status"], "approved")
        self.assertEqual(audit[1]["response"]["signature"], response["signature"])
        self.assertEqual(audit[1]["nonce"], response["nonce"])

        events = self.store.list_events(since=0)
        self.assertEqual([e["type"] for e in events], ["approval.created", "approval.decided"])
        self.assertEqual([e["id"] for e in self.store.list_events(since=1)], [2])

    def test_auth_failure(self) -> None:
        rid = "req-auth-0001"
        self.assertEqual(self.call("POST", "/approvals", make_request(rid), auth=False)[0], 401)
        req = urllib.request.Request(
            self.base + "/approvals",
            data=canonical_json(make_request(rid)).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": "Bearer wrong"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            with urllib.request.urlopen(req, timeout=5):
                pass
        with ctx.exception:
            self.assertEqual(ctx.exception.code, 401)

        self.assertEqual(self.create(rid)[0], 201)
        code, body = self.call("POST", f"/approvals/{rid}/decision", make_response(rid), auth=False)
        self.assertEqual((code, body["code"]), (401, "unauthorized"))
        self.assertEqual(self.call("GET", f"/approvals/{rid}", auth=False)[0], 401)
        self.assertEqual(self.call("GET", "/events", auth=False)[0], 401)
        self.assertEqual(self.call("GET", "/health", auth=False)[0], 200)

    def test_idempotent_create_and_sse_stream(self) -> None:
        rid = "req-sse-0001"
        self.assertEqual(self.create(rid)[0], 201)
        self.assertEqual(self.create(rid)[0], 201)
        self.assertEqual(len(self.store.list_events(since=0)), 1)
        code, body = self.call("POST", "/approvals", make_request(rid, actor="different"))
        self.assertEqual((code, body["code"]), (409, "conflict"))

        received: list[str] = []
        ready = threading.Event()

        def listen() -> None:
            with socket.create_connection((self.server.server_address[0], self.server.server_address[1]), timeout=5) as sock:
                sock.sendall(
                    f"GET /events?since=0 HTTP/1.1\r\nHost: localhost\r\n"
                    f"Authorization: Bearer {TOKEN}\r\n\r\n".encode("utf-8")
                )
                sock.settimeout(5)
                buffer = b""
                try:
                    while len(received) < 2:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        buffer += chunk
                        while b"\n\n" in buffer:
                            frame, buffer = buffer.split(b"\n\n", 1)
                            text = frame.decode("utf-8")
                            if "event:" in text:
                                received.append(text)
                except (socket.timeout, OSError):
                    pass
                finally:
                    ready.set()

        listener = threading.Thread(target=listen, daemon=True)
        listener.start()
        time.sleep(0.2)
        self.call("POST", f"/approvals/{rid}/decision", make_response(rid))
        ready.wait(timeout=6)
        listener.join(timeout=6)
        self.assertEqual(len(received), 2)
        self.assertIn("event: approval.created", received[0])
        self.assertIn("event: approval.decided", received[1])

    def test_cli_decide_list_doctor(self) -> None:
        rid = "req-cli-0001"
        self.assertEqual(self.create(rid)[0], 201)
        port = str(self.server.server_address[1])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli.main(["decide", "--id", rid, "--status", "approved", "--comment", "via cli", "--reviewer", "r", "--port", port])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["status"], "approved")
        record = self.call("GET", f"/approvals/{rid}")[1]
        self.assertEqual(record["response"]["comment"], "via cli")
        self.assertEqual(record["response"]["reviewer"], "r")

        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["list", "--json"]), 0)
        self.assertEqual(json.loads(out.getvalue()), [])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["doctor", "--port", port]), 0)

    def test_sse_auth_and_stream_limit(self) -> None:
        code, body = self.call("GET", "/events", auth=False)
        self.assertEqual((code, body["code"]), (401, "unauthorized"))

        def open_stream() -> socket.socket:
            sock = socket.create_connection(self.server.server_address, timeout=5)
            sock.sendall(
                f"GET /events?since=0 HTTP/1.1\r\nHost: localhost\r\n"
                f"Authorization: Bearer {TOKEN}\r\n\r\n".encode("utf-8")
            )
            sock.settimeout(3)
            return sock

        def read_headers(sock: socket.socket) -> bytes:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            return data

        streams: list[socket.socket] = []
        try:
            for _ in range(MAX_SSE_STREAMS):
                sock = open_stream()
                self.assertIn(b"200 OK", read_headers(sock).split(b"\r\n", 1)[0])
                streams.append(sock)
            overflow = open_stream()
            try:
                data = read_headers(overflow)
                self.assertIn(b"503", data.split(b"\r\n", 1)[0])
                while b'"sse_limit"' not in data:
                    chunk = overflow.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                self.assertIn(b'"code":"sse_limit"', data)
            finally:
                overflow.close()
        finally:
            for sock in streams:
                sock.close()
        time.sleep(0.5)

    def test_prefix_normalized_locked_fields(self) -> None:
        rid = "req-prefix-0001"
        self.assertEqual(self.create(rid, locked_fields=["payload.amount", "$.nested.tier"])[0], 201)
        for tampered in (
            {"recipient": "ops@example.org", "amount": 999, "nested": {"tier": "gold"}},
            {"recipient": "ops@example.org", "amount": 100, "nested": {"tier": "bronze"}},
        ):
            code, body = self.call(
                "POST", f"/approvals/{rid}/decision", make_response(rid, "adjusted", payload=tampered)
            )
            self.assertEqual((code, body["code"]), (403, "locked_field"))

        edited = {"recipient": "finance@example.org", "amount": 100, "nested": {"tier": "gold"}}
        code, body = self.call(
            "POST", f"/approvals/{rid}/decision", make_response(rid, "adjusted", payload=edited)
        )
        self.assertEqual((code, body["status"]), (200, "adjusted"))
        self.assertEqual(self.call("GET", f"/approvals/{rid}")[1]["response"]["payload"], edited)

    def test_response_field_types(self) -> None:
        rid = "req-types-0001"
        self.assertEqual(self.create(rid)[0], 201)
        for field, value in (("edited", "false"), ("comment", 42), ("reviewer", ["x"])):
            code, body = self.call(
                "POST", f"/approvals/{rid}/decision", make_response(rid, **{field: value})
            )
            self.assertEqual((code, body["code"]), (400, "bad_request"))
        self.assertEqual(self.call("GET", f"/approvals/{rid}")[1]["status"], "pending")


if __name__ == "__main__":
    unittest.main()
