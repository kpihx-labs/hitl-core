"""Durable SQLite queue and append-only audit log for external HITL approvals."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import sqlite3
import threading
import time
from contextlib import closing, contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator, Mapping

from hitl_sdk import ApprovalError as SdkApprovalError
from hitl_sdk import ApprovalRequest, ApprovalResponse

DECISION_STATUSES = frozenset({"approved", "rejected", "adjusted"})
REVIEW_MODES = frozenset({"card", "diff", "text"})
RISK_LEVELS = frozenset({"low", "medium", "high", "critical"})

DECISION_FIELDS = (
    "request_id",
    "status",
    "payload",
    "comment",
    "edited",
    "reviewer",
    "nonce",
    "timestamp",
)
REQUEST_FIELDS = (
    "request_id",
    "service",
    "action",
    "actor",
    "rationale",
    "payload",
    "original_payload",
    "display_context",
    "locked_fields",
    "review_mode",
    "risk_level",
    "expires_at",
    "created_at",
    "callback_url",
)
META_SCHEMA = "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)"

class ApprovalError(Exception):
    """Fail-closed error carrying an API code and HTTP status."""

    def __init__(self, message: str, code: str = "bad_request", http_status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = http_status


def canonical_json(value: Any) -> str:
    """Deterministic JSON used for both storage and HMAC calculation."""
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ApprovalError(f"non-serializable value: {exc}") from exc


def signing_secret() -> str:
    secret = os.environ.get("HITL_SIGNING_SECRET", "")
    if not secret:
        raise ApprovalError("HITL_SIGNING_SECRET is not configured", "no_secret", 503)
    return secret


def decision_signing_dict(response: Mapping[str, Any]) -> dict[str, Any]:
    return {field: response.get(field) for field in DECISION_FIELDS}


def sign_response(response: Mapping[str, Any], secret: str | None = None) -> str:
    key = secret if secret is not None else signing_secret()
    body = canonical_json(decision_signing_dict(response)).encode("utf-8")
    return hmac.new(key.encode("utf-8"), body, hashlib.sha256).hexdigest()


def verify_signature(response: Mapping[str, Any], secret: str | None = None) -> None:
    key = secret if secret is not None else signing_secret()
    supplied = response.get("signature")
    if not isinstance(supplied, str) or not supplied:
        raise ApprovalError("missing signature", "bad_signature", 401)
    digest = supplied[7:] if supplied.startswith("sha256=") else supplied

    candidates = [decision_signing_dict(response)]
    present = {field: response[field] for field in DECISION_FIELDS if field in response}
    if present != candidates[0]:
        candidates.append(present)

    for candidate in candidates:
        expected = hmac.new(
            key.encode("utf-8"), canonical_json(candidate).encode("utf-8"), hashlib.sha256
        ).hexdigest()
        if hmac.compare_digest(expected, digest.lower()):
            return
    raise ApprovalError("invalid HMAC signature", "bad_signature", 401)


def _as_number(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ApprovalError(f"{label} must be a finite number", "bad_request", 400)
    return float(value)


def _normalize_request(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ApprovalError("approval request must be a JSON object")
    data = {field: raw.get(field) for field in REQUEST_FIELDS}
    request_id = data["request_id"]
    if not isinstance(request_id, str) or len(request_id) < 8:
        raise ApprovalError("request_id must be a string of at least 8 characters")
    for field in ("service", "action"):
        if not isinstance(data[field], str) or not data[field]:
            raise ApprovalError(f"{field} must be a non-empty string")
    for field in ("actor", "rationale"):
        if data[field] is None:
            data[field] = ""
        elif not isinstance(data[field], str):
            raise ApprovalError(f"{field} must be a string")
    for field in ("payload", "original_payload", "display_context"):
        if data[field] is None:
            data[field] = {}
        if not isinstance(data[field], Mapping):
            raise ApprovalError(f"{field} must be an object")
    if data["locked_fields"] is None:
        data["locked_fields"] = []
    if not isinstance(data["locked_fields"], list) or not all(
        isinstance(item, str) for item in data["locked_fields"]
    ):
        raise ApprovalError("locked_fields must be a list of strings")
    if data["review_mode"] not in REVIEW_MODES:
        raise ApprovalError("invalid review_mode")
    if data["risk_level"] not in RISK_LEVELS:
        raise ApprovalError("invalid risk_level")
    if data["callback_url"] is not None and not isinstance(data["callback_url"], str):
        raise ApprovalError("callback_url must be a string or null")
    if data["created_at"] is None:
        data["created_at"] = time.time()
    data["created_at"] = _as_number(data["created_at"], "created_at")
    data["expires_at"] = _as_number(data["expires_at"], "expires_at")
    canonical_json(data)
    return data


def _normalize_response(raw: Any, request_id: str) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ApprovalError("approval response must be a JSON object")
    if raw.get("request_id") != request_id:
        raise ApprovalError("response request_id does not match URL", "bad_request", 400)
    status = raw.get("status")
    if status not in DECISION_STATUSES:
        raise ApprovalError("status must be approved, rejected or adjusted")
    nonce = raw.get("nonce")
    if not isinstance(nonce, str) or not nonce:
        raise ApprovalError("missing nonce", "bad_request", 400)
    data = {field: raw.get(field) for field in (*DECISION_FIELDS, "signature")}
    if not isinstance(data["payload"], Mapping):
        raise ApprovalError("payload must be an object")
    if data["edited"] is None:
        data["edited"] = status == "adjusted"
    elif not isinstance(data["edited"], bool):
        raise ApprovalError("edited must be a boolean")
    for field in ("comment", "reviewer"):
        if data[field] is None:
            data[field] = ""
        elif not isinstance(data[field], str):
            raise ApprovalError(f"{field} must be a string")
    canonical_json(data)
    return data


def _parse_timestamp(value: Any) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
        return float(value)
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError as exc:
            raise ApprovalError("invalid timestamp", "bad_timestamp", 400) from exc
    raise ApprovalError("missing or invalid timestamp", "bad_timestamp", 400)


def _check_freshness(data: Mapping[str, Any], now: float) -> None:
    try:
        skew = float(os.environ.get("HITL_TIMESTAMP_SKEW_SECONDS", "300"))
    except ValueError as exc:
        raise ApprovalError("invalid timestamp skew configuration", "stale_timestamp", 500) from exc
    if not math.isfinite(skew):
        raise ApprovalError("invalid timestamp skew configuration", "stale_timestamp", 500)
    ts = _parse_timestamp(data.get("timestamp"))
    if skew > 0 and abs(now - ts) > skew:
        raise ApprovalError("decision timestamp outside allowed skew", "stale_timestamp", 400)


def _field_value(data: Any, path: str) -> Any:
    parts = [part for part in path.split(".") if part]
    if parts and parts[0] in ("payload", "$"):
        parts = parts[1:]
    cur: Any = data
    for part in parts:
        if not isinstance(cur, Mapping) or part not in cur:
            return None
        cur = cur[part]
    return cur


def validate_locked_fields(request: Mapping[str, Any], edited_payload: Any) -> None:
    """Reject any decision that alters a locked field of the original payload."""
    original = request.get("original_payload") or {}
    edited = edited_payload if isinstance(edited_payload, Mapping) else {}
    for field in request.get("locked_fields") or []:
        before = _field_value(original, field)
        after = _field_value(edited, field)
        if canonical_json(before) != canonical_json(after):
            raise ApprovalError(f"locked field changed: {field}", "locked_field", 403)


@contextmanager
def _transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise


class ApprovalStore:
    """SQLite-backed approval queue with one-time decisions and append-only audit."""

    def __init__(self, data_dir: str | Path | None = None) -> None:
        raw_dir = data_dir or os.environ.get("HITL_DATA_DIR")
        self.data_dir = Path(raw_dir).expanduser() if raw_dir else Path.home() / ".local/share/hitl-core"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "approvals.db"
        self.audit_path = self.data_dir / "audit.jsonl"
        self._lock = threading.RLock()
        self._init_db()
        self._reconcile_audit()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def _init_db(self) -> None:
        with closing(self._connect()) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
                CREATE TABLE IF NOT EXISTS approvals (
                    request_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL DEFAULT 'pending',
                    request_json TEXT NOT NULL,
                    response_json TEXT,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    decided_at REAL
                );
                CREATE TABLE IF NOT EXISTS used_nonces (
                    nonce TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    type TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    data_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                """
            )

    @staticmethod
    def _create_event(
        conn: sqlite3.Connection,
        event_type: str,
        request_id: str,
        data: dict[str, Any],
        now: float,
    ) -> dict[str, Any]:
        cursor = conn.execute(
            "INSERT INTO events (type, request_id, data_json, created_at) VALUES (?, ?, ?, ?)",
            (event_type, request_id, canonical_json(data), now),
        )
        return {
            "event_id": cursor.lastrowid,
            "type": event_type,
            "timestamp": now,
            "request_id": request_id,
            **data,
        }

    @staticmethod
    def _audit_record(row: sqlite3.Row) -> dict[str, Any]:
        record = {
            "event_id": row["id"],
            "type": row["type"],
            "timestamp": row["created_at"],
            "request_id": row["request_id"],
        }
        record.update(json.loads(row["data_json"]))
        return record

    def _append_audit(self, record: dict[str, Any]) -> None:
        with open(self.audit_path, "a", encoding="utf-8") as handle:
            handle.write(canonical_json(record) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def _reconcile_audit(self) -> None:
        """Restore any committed events whose audit line was lost to a crash."""
        recorded: set[int] = set()
        if self.audit_path.exists():
            for line in self.audit_path.read_text(encoding="utf-8").splitlines():
                try:
                    recorded.add(json.loads(line)["event_id"])
                except (ValueError, KeyError):
                    continue
        with closing(self._connect()) as conn:
            rows = conn.execute("SELECT * FROM events ORDER BY id").fetchall()
        for row in rows:
            if row["id"] not in recorded:
                self._append_audit(self._audit_record(row))

    def init_meta(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute(META_SCHEMA)

    def get_meta(self, key: str) -> str | None:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row is not None else None

    def set_meta(self, key: str, value: Any) -> None:
        with self._lock, closing(self._connect()) as conn, _transaction(conn):
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, "" if value is None else str(value)),
            )

    def emit_auth_event(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        now = time.time()
        with self._lock, closing(self._connect()) as conn, _transaction(conn):
            event = self._create_event(conn, event_type, "", dict(data), now)
        self._append_audit(event)
        return event

    def _make_bypass_response(self, data: Mapping[str, Any], reason: str) -> dict[str, Any]:
        secret = signing_secret()
        response = ApprovalResponse(
            request_id=data["request_id"],
            status="approved",
            payload=dict(data["payload"]),
            comment=f"bypass:{reason}",
            edited=False,
            reviewer="policy",
        )
        out = response.to_dict()
        out["signature"] = sign_response(out, secret)
        return out

    def create(self, req: Any, auth: Any = None) -> dict[str, Any]:
        data = _normalize_request(req)
        now = time.time()
        if data["expires_at"] <= now:
            raise ApprovalError("approval request already expired", "expired", 410)
        events: list[dict[str, Any]] = []
        created = False
        bypass_response: dict[str, Any] | None = None
        with self._lock, closing(self._connect()) as conn, _transaction(conn):
            row = conn.execute(
                "SELECT status, request_json, response_json FROM approvals WHERE request_id = ?",
                (data["request_id"],),
            ).fetchone()
            if row is not None:
                existing = json.loads(row["request_json"])
                stable = lambda r: {k: v for k, v in r.items() if k not in ("created_at", "expires_at")}
                if stable(existing) != stable(data):
                    raise ApprovalError("request_id already exists with different content", "conflict", 409)
                data = existing
                if row["status"] == "approved" and row["response_json"]:
                    stored = json.loads(row["response_json"])
                    if stored.get("reviewer") == "policy" and str(stored.get("comment", "")).startswith("bypass:"):
                        bypass_response = stored
            else:
                reason = ""
                if auth is not None:
                    try:
                        bypass, reason = auth.evaluate(ApprovalRequest.from_dict(data))
                    except SdkApprovalError as exc:
                        raise ApprovalError(str(exc)) from exc
                if bypass:
                    bypass_response = self._make_bypass_response(data, reason)
                    conn.execute(
                        "INSERT INTO approvals (request_id, status, request_json, response_json, "
                        "created_at, expires_at, decided_at) VALUES (?, 'approved', ?, ?, ?, ?, ?)",
                        (data["request_id"], canonical_json(data), canonical_json(bypass_response),
                         now, data["expires_at"], now),
                    )
                    conn.execute(
                        "INSERT INTO used_nonces (nonce, request_id, created_at) VALUES (?, ?, ?)",
                        (bypass_response["nonce"], data["request_id"], now),
                    )
                    events.append(self._create_event(
                        conn, "approval.created", data["request_id"],
                        {"status": "approved", "request": data, "response": bypass_response}, now,
                    ))
                    events.append(self._create_event(
                        conn, "approval.bypass", data["request_id"],
                        {"status": "approved", "reason": reason, "request": data,
                         "response": bypass_response, "reviewer": "policy"}, now,
                    ))
                else:
                    conn.execute(
                        "INSERT INTO approvals (request_id, status, request_json, created_at, expires_at) "
                        "VALUES (?, 'pending', ?, ?, ?)",
                        (data["request_id"], canonical_json(data), now, data["expires_at"]),
                    )
                    events.append(self._create_event(
                        conn, "approval.created", data["request_id"],
                        {"status": "pending", "request": data, "response": None}, now,
                    ))
                created = True
        for event in events:
            self._append_audit(event)
        result: dict[str, Any] = {
            "ok": True,
            "request_id": data["request_id"],
            "expires_at": data["expires_at"],
            "created": created,
        }
        if bypass_response is not None:
            result["bypassed"] = True
            result["response"] = bypass_response
        return result

    def get(self, request_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM approvals WHERE request_id = ?", (request_id,)).fetchone()
        if row is None:
            return None
        return {
            "status": row["status"],
            "request": json.loads(row["request_json"]),
            "response": json.loads(row["response_json"]) if row["response_json"] else None,
        }

    def decide(self, request_id: str, response: Any, auth: Any = None) -> dict[str, Any]:
        signing_secret()
        data = _normalize_response(response, request_id)
        verify_signature(data)
        _check_freshness(data, time.time())

        result: dict[str, Any] | None = None
        event: dict[str, Any] | None = None
        expired = False
        with self._lock, closing(self._connect()) as conn, _transaction(conn):
            row = conn.execute("SELECT * FROM approvals WHERE request_id = ?", (request_id,)).fetchone()
            if row is None:
                raise ApprovalError("unknown approval request", "not_found", 404)
            if row["status"] != "pending":
                raise ApprovalError("approval already decided", "already_decided", 409)
            request = json.loads(row["request_json"])
            now = time.time()
            if request["expires_at"] <= now:
                conn.execute(
                    "UPDATE approvals SET status = 'expired', decided_at = ? WHERE request_id = ?",
                    (now, request_id),
                )
                event = self._create_event(
                    conn, "approval.expired", request_id,
                    {"status": "expired", "request": request, "response": None}, now,
                )
                expired = True
            else:
                validate_locked_fields(request, data.get("payload"))
                used = conn.execute("SELECT 1 FROM used_nonces WHERE nonce = ?", (data["nonce"],)).fetchone()
                if used is not None:
                    raise ApprovalError("nonce already used", "replay", 409)
                conn.execute(
                    "INSERT INTO used_nonces (nonce, request_id, created_at) VALUES (?, ?, ?)",
                    (data["nonce"], request_id, now),
                )
                conn.execute(
                    "UPDATE approvals SET status = ?, response_json = ?, decided_at = ? WHERE request_id = ?",
                    (data["status"], canonical_json(data), now, request_id),
                )
                event = self._create_event(
                    conn, "approval.decided", request_id,
                    {
                        "status": data["status"],
                        "request": request,
                        "response": data,
                        "reviewer": data["reviewer"],
                        "comment": data["comment"],
                        "nonce": data["nonce"],
                        "signature": data["signature"],
                    },
                    now,
                )
                result = {"ok": True, "request_id": request_id, "status": data["status"]}
        if event is not None:
            self._append_audit(event)
        if expired:
            raise ApprovalError("approval request expired", "expired", 410)
        assert result is not None
        if auth is not None and result["status"] in ("approved", "adjusted"):
            auth.on_decision(request, result["status"])
        return result

    def list_pending(self) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT request_json FROM approvals WHERE status = 'pending' AND expires_at > ? "
                "ORDER BY created_at, request_id",
                (time.time(),),
            ).fetchall()
        return [json.loads(row["request_json"]) for row in rows]

    def list_events(self, since: int = 0, limit: int | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM events WHERE id > ? ORDER BY id"
        params: list[Any] = [since]
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)
        with closing(self._connect()) as conn:
            rows = conn.execute(sql, params).fetchall()
        events = []
        for row in rows:
            record = self._audit_record(row)
            events.append(
                {
                    "id": row["id"],
                    "type": row["type"],
                    "request_id": row["request_id"],
                    "status": record.get("status"),
                    "request": record.get("request"),
                    "response": record.get("response"),
                    "created_at": row["created_at"],
                }
            )
        return events
