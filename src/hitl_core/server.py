"""Stdlib HTTP daemon exposing the universal HITL approval queue and event stream."""

from __future__ import annotations

import hmac
import json
import os
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from hitl_sdk import ApprovalError as SdkApprovalError
from hitl_sdk import ApprovalRequest, AuthVerifier

from .auth import AuthManager, load_policy_file
from .store import ApprovalError, ApprovalStore, canonical_json

MAX_BODY_BYTES = 1024 * 1024
SSE_POLL_SECONDS = 0.2
SSE_HEARTBEAT_SECONDS = 15.0
MAX_SSE_STREAMS = 16


class HitlHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        store: ApprovalStore,
        token: str,
        auth: AuthManager | None = None,
        verifier: AuthVerifier | None = None,
    ) -> None:
        super().__init__(server_address, HitlHandler)
        self.store = store
        self.token = token
        self.auth = auth if auth is not None else AuthManager(
            store,
            load_policy_file(os.environ.get("HITL_AUTH_POLICY_FILE")),
            verifier=verifier,
        )
        self.stop_event = threading.Event()
        self._sse_lock = threading.Lock()
        self._sse_streams = 0

    def acquire_sse_slot(self) -> bool:
        with self._sse_lock:
            if self._sse_streams >= MAX_SSE_STREAMS:
                return False
            self._sse_streams += 1
            return True

    def release_sse_slot(self) -> None:
        with self._sse_lock:
            self._sse_streams = max(0, self._sse_streams - 1)


class HitlHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: HitlHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        payload = canonical_json(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return

    def _require_auth(self) -> bool:
        token = self.server.token
        if not token:
            self._send_json(503, {"ok": False, "error": "HITL_TOKEN is not configured", "code": "no_token"})
            return False
        supplied = self.headers.get("Authorization") or ""
        if not hmac.compare_digest(supplied, f"Bearer {token}"):
            self._send_json(401, {"ok": False, "error": "unauthorized", "code": "unauthorized"})
            return False
        return True

    def _read_json(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ApprovalError("invalid Content-Length") from exc
        if length <= 0 or length > MAX_BODY_BYTES:
            raise ApprovalError("invalid or oversized request body")
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(body, dict):
            raise ApprovalError("JSON body must be an object")
        return body

    def _dispatch(self, method: str) -> None:
        parts = urlsplit(self.path)
        path = parts.path.rstrip("/") or "/"
        query = parse_qs(parts.query)
        try:
            if method == "GET" and path == "/health":
                self._send_json(200, {"ok": True, "pending": len(self.server.store.list_pending())})
                return
            if method == "POST" and path == "/approvals":
                if not self._require_auth():
                    return
                body = self._read_json()
                self.server.auth.authorize_create(ApprovalRequest.from_dict(body))
                result = self.server.store.create(body, self.server.auth)
                body: dict[str, Any] = {
                    "ok": True,
                    "request_id": result["request_id"],
                    "expires_at": result["expires_at"],
                }
                if result.get("bypassed"):
                    body["bypassed"] = True
                    body["response"] = result["response"]
                self._send_json(201, body)
                return
            if method == "GET" and path == "/approvals":
                if not self._require_auth():
                    return
                pending = [
                    record for record in self.server.store.list_pending()
                    if isinstance(record, dict)
                ]
                self._send_json(200, {"ok": True, "items": pending, "count": len(pending)})
                return
            if method == "GET" and path.startswith("/approvals/"):
                if not self._require_auth():
                    return
                request_id = path[len("/approvals/"):].split("/")[0]
                if not request_id:
                    raise ApprovalError("missing request_id", "not_found", 404)
                record = self.server.store.get(request_id)
                if record is None:
                    self._send_json(404, {"ok": False, "error": "approval not found", "code": "not_found"})
                    return
                self._send_json(200, record)
                return
            if method == "POST" and path.startswith("/approvals/") and path.endswith("/decision"):
                if not self._require_auth():
                    return
                request_id = path[len("/approvals/"):-len("/decision")]
                body = self._read_json()
                record = self.server.store.get(request_id)
                if record is not None:
                    self.server.auth.authorize_decision(record["request"])
                result = self.server.store.decide(request_id, body, self.server.auth)
                self._send_json(200, {"ok": True, "status": result["status"]})
                return
            if method == "GET" and path == "/events":
                if not self._require_auth():
                    return
                self._stream_events(query)
                return
            if method == "GET" and path == "/auth-policy":
                if not self._require_auth():
                    return
                self._send_json(200, {"ok": True, **self.server.auth.state()})
                return
            if method == "PUT" and path == "/auth-policy":
                if not self._require_auth():
                    return
                self._send_json(200, {"ok": True, **self.server.auth.set_policy(self._read_json())})
                return
            if method == "POST" and path == "/unlock":
                if not self._require_auth():
                    return
                body = self._read_json()
                state = self.server.auth.unlock(
                    actor=str(body.get("actor", "*") or "*"),
                    ttl_sec=body.get("ttl_sec"),
                )
                self._send_json(200, {"ok": True, **state})
                return
            if method == "POST" and path == "/lock":
                if not self._require_auth():
                    return
                self._send_json(200, {"ok": True, **self.server.auth.lock()})
                return
            if method == "POST" and path == "/unlock-reset":
                if not self._require_auth():
                    return
                self._send_json(200, {"ok": True, **self.server.auth.unlock_reset()})
                return
            self._send_json(404, {"ok": False, "error": "not found", "code": "not_found"})
        except ApprovalError as exc:
            self._send_json(exc.http_status, {"ok": False, "error": str(exc), "code": exc.code})
        except SdkApprovalError as exc:
            self._send_json(400, {"ok": False, "error": str(exc), "code": "bad_request"})
        except (ValueError, UnicodeDecodeError) as exc:
            self._send_json(400, {"ok": False, "error": f"invalid JSON: {exc}", "code": "bad_request"})
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return
        except Exception:
            self._send_json(500, {"ok": False, "error": "internal error", "code": "internal"})

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def _stream_events(self, query: dict[str, list[str]]) -> None:
        if not self.server.acquire_sse_slot():
            self._send_json(503, {"ok": False, "error": "too many active SSE streams", "code": "sse_limit"})
            return
        try:
            store = self.server.store
            last_id = store.list_events(limit=1)
            default_since = last_id[0]["id"] if last_id else 0
            try:
                since = int(query.get("since", [str(default_since)])[0])
            except ValueError as exc:
                raise ApprovalError("invalid since parameter") from exc
            request_id = query.get("request_id", [None])[0]

            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            last_heartbeat = time.monotonic()
            try:
                while not self.server.stop_event.is_set():
                    for event in store.list_events(since=since):
                        since = max(since, event["id"])
                        if request_id and event["request_id"] != request_id:
                            continue
                        frame = (
                            f"id: {event['id']}\n"
                            f"event: {event['type']}\n"
                            f"data: {json.dumps(event, separators=(',', ':'))}\n\n"
                        )
                        self.wfile.write(frame.encode("utf-8"))
                        self.wfile.flush()
                    if time.monotonic() - last_heartbeat >= SSE_HEARTBEAT_SECONDS:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                        last_heartbeat = time.monotonic()
                    time.sleep(SSE_POLL_SECONDS)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError, sqlite3.Error):
                return
        finally:
            self.server.release_sse_slot()


def create_server(
    host: str | None = None,
    port: int | None = None,
    store: ApprovalStore | None = None,
    token: str | None = None,
    auth: AuthManager | None = None,
    verifier: AuthVerifier | None = None,
) -> HitlHTTPServer:
    host = host or os.environ.get("HITL_HOST", "127.0.0.1")
    port = int(port if port is not None else os.environ.get("HITL_PORT", "7678"))
    return HitlHTTPServer(
        (host, port),
        store or ApprovalStore(),
        token if token is not None else os.environ.get("HITL_TOKEN", ""),
        auth=auth,
        verifier=verifier,
    )


def serve(host: str | None = None, port: int | None = None) -> None:
    server = create_server(host=host, port=port)
    host, port = server.server_address[:2]
    print(f"hitl-core listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
