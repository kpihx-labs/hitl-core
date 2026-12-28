"""End-to-end simulation: inbound event -> policy route -> hitl-core -> signed decision."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from hitl_sdk import ApprovalRequest, ApprovalResponse, ExternalBackend, sign_response
from hitl_core.server import create_server

TOKEN = "e2e-token"
SECRET = "e2e-signing-secret"


class Ingress:
    """Tiny agnostic policy router used by this end-to-end scenario."""

    @staticmethod
    def route(event: dict[str, Any]) -> tuple[str, ApprovalRequest | None]:
        subject = str(event.get("subject") or "").lower()
        if subject.startswith("urgent"):
            req = ApprovalRequest(
                service="mail-proxy",
                action="message-send",
                actor="operator-1",
                rationale="Urgent message requires human review",
                payload=dict(event),
                locked_fields=["from"],
                risk_level="high",
            )
            return "hitl_required", req
        return "auto_reply", None


class EndToEndScenario(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["HITL_DATA_DIR"] = cls.tmp.name
        os.environ["HITL_TOKEN"] = TOKEN
        os.environ["HITL_SIGNING_SECRET"] = SECRET
        cls.server = create_server("127.0.0.1", 0)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def _post(self, path: str, body: dict, status: int = 201) -> dict:
        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(body).encode(),
            method="POST",
            headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            self.assertEqual(resp.status, status)
            return json.loads(resp.read().decode())

    def test_urgent_mail_full_loop(self):
        decision, req = Ingress.route(
            {"from": "sender@example.org", "subject": "URGENT invoice", "body": "Please review now"}
        )
        self.assertEqual(decision, "hitl_required")
        assert req is not None
        backend = ExternalBackend(self.base, TOKEN, SECRET, timeout=3, poll_interval=0.05)

        result: list[ApprovalResponse] = []
        errors: list[Exception] = []

        def client():
            try:
                result.append(backend.request_approval(req))
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        t = threading.Thread(target=client, daemon=True)
        t.start()
        # Wait until approval is pending (ExternalBackend posts asynchronously)
        for _ in range(80):
            try:
                api_req = urllib.request.Request(
                    f"{self.base}/approvals/{req.request_id}",
                    headers={"Authorization": f"Bearer {TOKEN}"},
                )
                with urllib.request.urlopen(api_req, timeout=2) as r:
                    state = json.loads(r.read().decode())
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    time.sleep(0.05)
                    continue
                raise
            if state["status"] == "pending":
                break
            time.sleep(0.05)
        else:
            self.fail("approval did not become pending")

        approved_payload = dict(req.payload)
        resp = ApprovalResponse(
            request_id=req.request_id,
            status="approved",
            payload=approved_payload,
            comment="looks legit",
            reviewer="operator",
        )
        sign_response(resp, SECRET)
        self._post(f"/approvals/{req.request_id}/decision", resp.to_dict(), status=200)
        t.join(timeout=3)
        self.assertEqual(errors, [])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].status, "approved")

        audit = Path(self.tmp.name) / "audit.jsonl"
        self.assertTrue(audit.exists())
        lines = [json.loads(x) for x in audit.read_text().splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 2)

    def test_pending_listing_for_browser_channel(self):
        req = ApprovalRequest(service="browser-channel", action="review", payload={"body": "hi"})
        self._post("/approvals", req.to_dict())
        api_req = urllib.request.Request(
            f"{self.base}/approvals",
            headers={"Authorization": f"Bearer {TOKEN}"},
        )
        with urllib.request.urlopen(api_req, timeout=5) as resp:
            data = json.loads(resp.read().decode())
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["items"][0]["request_id"], req.request_id)
        resp_obj = ApprovalResponse(request_id=req.request_id, status="rejected", reviewer="operator")
        sign_response(resp_obj, SECRET)
        self._post(f"/approvals/{req.request_id}/decision", resp_obj.to_dict(), status=200)

    def test_auto_reply_needs_no_hitl(self):
        decision, req = Ingress.route({"from": "a@example.org", "subject": "Ping", "body": "status?"})
        self.assertEqual(decision, "auto_reply")
        self.assertIsNone(req)

    def test_tampered_decision_rejected(self):
        req = ApprovalRequest(service="test", action="send", payload={"to": "a@example.org"}, locked_fields=["to"])
        self._post("/approvals", req.to_dict())
        resp = ApprovalResponse(
            request_id=req.request_id,
            status="adjusted",
            payload={"to": "other@example.org"},
            reviewer="operator",
        )
        sign_response(resp, SECRET)
        req_http = urllib.request.Request(
            f"{self.base}/approvals/{req.request_id}/decision",
            data=json.dumps(resp.to_dict()).encode(),
            method="POST",
            headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            with urllib.request.urlopen(req_http, timeout=5) as resp:
                resp.read()
        self.assertIn(ctx.exception.code, (400, 403))


if __name__ == "__main__":
    unittest.main()
