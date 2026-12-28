"""Tests for the time-windowed HITL auth policy integration in hitl-core."""

from __future__ import annotations

import contextlib
import io
import json
import time
import unittest

from hitl_sdk import ApprovalResponse, verify_response

from hitl_core import cli
from hitl_core.store import verify_signature
from test_core import SECRET, DaemonTestCase, make_response


class TestAuthPolicy(DaemonTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(self.call("PUT", "/auth-policy", {})[0], 200)
        self.assertEqual(self.call("POST", "/unlock-reset", {})[0], 200)
        self.baseline_events = len(self.store.list_events(since=0))

    def set_policy(self, policy: dict) -> dict:
        code, body = self.call("PUT", "/auth-policy", policy)
        self.assertEqual(code, 200)
        return body

    def audit(self) -> list[dict]:
        return [
            json.loads(line)
            for line in self.store.audit_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def test_create_bypass_via_active_window(self) -> None:
        now = time.time()
        self.set_policy(
            {
                "windows": [
                    {
                        "id": "maintenance",
                        "start": now - 60,
                        "end": now + 600,
                        "actor": "agent",
                        "action": "refund",
                        "scope": "billing",
                    }
                ]
            }
        )
        rid = "req-bypass-window-0001"
        code, body = self.create(rid)
        self.assertEqual(code, 201)
        self.assertTrue(body["bypassed"])
        response = body["response"]
        self.assertEqual(response["request_id"], rid)
        self.assertEqual(response["status"], "approved")
        self.assertEqual(response["reviewer"], "policy")
        self.assertTrue(response["comment"].startswith("bypass:window:maintenance"))
        self.assertFalse(response["edited"])
        self.assertTrue(verify_response(ApprovalResponse.from_dict(response), SECRET))
        verify_signature(response, SECRET)

        code, record = self.call("GET", f"/approvals/{rid}")
        self.assertEqual(code, 200)
        self.assertEqual(record["status"], "approved")
        self.assertEqual(record["response"], response)
        self.assertEqual(self.call("GET", "/health")[1]["pending"], 0)

        # Idempotent re-create returns the same signed bypass response.
        code, again = self.create(rid)
        self.assertEqual(code, 201)
        self.assertTrue(again["bypassed"])
        self.assertEqual(again["response"]["signature"], response["signature"])

        types = [entry["type"] for entry in self.audit()[self.baseline_events:]]
        self.assertEqual(types, ["auth.policy_set", "approval.created", "approval.bypass"])
        events = [e for e in self.store.list_events(since=0) if e["type"] == "approval.bypass"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["status"], "approved")
        self.assertEqual(events[0]["response"], response)

    def test_explicit_unlock_after_human_approval(self) -> None:
        self.set_policy({"sudo_cache_sec": 300})
        rid = "req-human-approve-0001"
        self.assertEqual(self.create(rid)[0], 201)
        code, _ = self.call("POST", f"/approvals/{rid}/decision", make_response(rid, "approved"))
        self.assertEqual(code, 200)

        # Decisions never open the bypass cache implicitly; unlock is explicit.
        state = self.call("GET", "/auth-policy")[1]
        self.assertFalse(state["cache_active"])
        self.assertEqual(self.create("req-unverified-0001")[1].get("bypassed"), None)

        code, state = self.call("POST", "/unlock", {"actor": "agent", "ttl_sec": 300})
        self.assertEqual(code, 200)
        self.assertTrue(state["cache_active"])
        self.assertEqual(state["cache_actor"], "agent")

        code, body = self.create("req-cached-0001")
        self.assertEqual(code, 201)
        self.assertTrue(body["bypassed"])
        self.assertEqual(body["response"]["status"], "approved")
        self.assertEqual(body["response"]["comment"], "bypass:sudo_cache")
        self.assertTrue(verify_response(ApprovalResponse.from_dict(body["response"]), SECRET))

        code, other = self.create("req-cached-other-actor-0001", actor="someone-else")
        self.assertEqual(code, 201)
        self.assertNotIn("bypassed", other)
        self.assertEqual(self.call("GET", "/approvals/req-cached-other-actor-0001")[1]["status"], "pending")

        audit = self.audit()
        self.assertIn("auth.unlock", [e["type"] for e in audit])
        unlock = next(e for e in audit if e["type"] == "auth.unlock")
        self.assertEqual(unlock["actor"], "agent")
        self.assertIn("approval.bypass", [e["type"] for e in audit])

    def test_explicit_lock_overrides_window_and_cache(self) -> None:
        now = time.time()
        self.set_policy(
            {
                "sudo_cache_sec": 300,
                "windows": [{"id": "open", "start": now - 60, "end": now + 600}],
            }
        )
        self.assertEqual(self.call("POST", "/unlock", {"actor": "agent", "ttl_sec": 60})[0], 200)
        code, state = self.call("POST", "/lock", {})
        self.assertEqual(code, 200)
        self.assertTrue(state["explicit_lock"])
        self.assertFalse(state["cache_active"])

        code, body = self.create("req-locked-0001")
        self.assertEqual(code, 201)
        self.assertNotIn("bypassed", body)
        self.assertEqual(self.call("GET", "/approvals/req-locked-0001")[1]["status"], "pending")

        types = [e["type"] for e in self.audit()]
        self.assertIn("auth.lock", types)
        self.assertNotIn("approval.bypass", types)

    def test_put_auth_policy_programs_window_live(self) -> None:
        code, first = self.create("req-live-0001")
        self.assertEqual(code, 201)
        self.assertNotIn("bypassed", first)

        now = time.time()
        state = self.set_policy(
            {"windows": [{"id": "live", "start": now - 30, "end": now + 300}]}
        )
        self.assertEqual(state["policy"]["windows"][0]["id"], "live")
        code, second = self.create("req-live-0002")
        self.assertEqual(code, 201)
        self.assertTrue(second["bypassed"])
        self.assertEqual(second["response"]["comment"], "bypass:window:live")

        self.set_policy({})
        code, third = self.create("req-live-0003")
        self.assertEqual(code, 201)
        self.assertNotIn("bypassed", third)
        self.assertEqual([e["type"] for e in self.audit()[self.baseline_events:]].count("auth.policy_set"), 2)

    def test_unlock_and_lock_endpoints(self) -> None:
        self.set_policy({"sudo_cache_sec": 300, "max_unlock_sec": 600})
        self.assertEqual(self.call("POST", "/lock", {})[0], 200)
        rid = "req-unlock-before-0001"
        code, body = self.create(rid)
        self.assertEqual(code, 201)
        self.assertNotIn("bypassed", body)

        code, state = self.call("POST", "/unlock", {"actor": "agent", "ttl_sec": 120})
        self.assertEqual(code, 200)
        self.assertTrue(state["cache_active"])
        self.assertEqual(state["cache_actor"], "agent")
        self.assertEqual(state["cache_ttl_sec"], 120)
        code, body = self.create("req-unlock-after-0001")
        self.assertEqual(code, 201)
        self.assertTrue(body["bypassed"])
        self.assertEqual(body["response"]["comment"], "bypass:sudo_cache")

        code, err = self.call("POST", "/unlock", {"actor": "agent", "ttl_sec": 9999})
        self.assertEqual((code, err["code"]), (400, "bad_request"))

        code, state = self.call("POST", "/unlock-reset", {})
        self.assertEqual(code, 200)
        self.assertFalse(state["explicit_lock"])
        self.assertFalse(state["cache_active"])
        code, body = self.create("req-unlock-reset-0001")
        self.assertEqual(code, 201)
        self.assertNotIn("bypassed", body)
        types = [e["type"] for e in self.audit()]
        for expected in ("auth.lock", "auth.unlock", "auth.unlock_reset"):
            self.assertIn(expected, types)

    def test_unlock_ttl_is_enforced(self) -> None:
        self.set_policy({"sudo_cache_sec": 0, "max_unlock_sec": 600})
        self.assertEqual(self.call("POST", "/unlock", {"actor": "agent", "ttl_sec": 30})[0], 200)
        self.store.set_meta("auth_cache_since", str(time.time() - 60))
        code, state = self.call("GET", "/auth-policy", None)
        self.assertEqual(code, 200)
        self.assertFalse(state["cache_active"])
        self.assertEqual(state["cache_ttl_sec"], 30)
        code, body = self.create("req-expired-ttl-0001")
        self.assertEqual((code, body.get("bypassed")), (201, None))

    def test_auth_required_on_policy_endpoints(self) -> None:
        calls = (
            ("GET", "/auth-policy", None),
            ("PUT", "/auth-policy", {}),
            ("POST", "/unlock", {}),
            ("POST", "/lock", {}),
            ("POST", "/unlock-reset", {}),
        )
        for method, path, body in calls:
            with self.subTest(method=method, path=path):
                code, err = self.call(method, path, body, auth=False)
                self.assertEqual((code, err["code"]), (401, "unauthorized"))

    def test_cli_policy_and_unlock_commands(self) -> None:
        policy_path = self.data_dir / "policy.jsonc"
        policy_path.write_text(json.dumps({"sudo_cache_sec": 300}), encoding="utf-8")
        port = str(self.server.server_address[1])

        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["policy", "set", str(policy_path), "--port", port]), 0)
        self.assertEqual(json.loads(out.getvalue())["policy"]["sudo_cache_sec"], 300)

        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["policy", "show", "--port", port]), 0)
        self.assertEqual(json.loads(out.getvalue())["policy"]["sudo_cache_sec"], 300)

        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["unlock", "--actor", "agent", "--ttl", "60", "--port", port]), 0)
        self.assertTrue(json.loads(out.getvalue())["cache_active"])

        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["lock", "--port", port]), 0)
        self.assertTrue(json.loads(out.getvalue())["explicit_lock"])

        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["unlock-reset", "--port", port]), 0)
        self.assertFalse(json.loads(out.getvalue())["explicit_lock"])


if __name__ == "__main__":
    unittest.main()
