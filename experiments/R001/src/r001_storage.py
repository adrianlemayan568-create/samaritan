"""Append-only SQLite persistence for the isolated R001 experiment.

This module is deliberately outside the production Samaritan package.
It persists retrieval evidence and parser outputs without changing their
meaning or modifying the production database.
"""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import uuid
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from r001_ingestion import (
    MAX_RESPONSE_BYTES,
    CapturedResponse,
    DiagnosticResponsePrefix,
    ParsingResult,
    RetrievalAttempt,
)


_SCHEMA = """
CREATE TABLE IF NOT EXISTS retrieval_attempts (
    attempt_id TEXT PRIMARY KEY,
    request_method TEXT NOT NULL CHECK (length(request_method) > 0),
    requested_url TEXT NOT NULL CHECK (length(requested_url) > 0),
    request_parameters_json TEXT NOT NULL,
    request_headers_json TEXT NOT NULL,
    started_at_utc TEXT NOT NULL,
    completed_at_utc TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (
        outcome IN ('response_received', 'timeout', 'connection_error', 'response_too_large')
    ),
    error_type TEXT,
    error_message TEXT,
    CHECK (completed_at_utc >= started_at_utc),
    CHECK (
        (outcome IN ('timeout', 'connection_error') AND error_type IS NOT NULL)
        OR
        (outcome IN ('response_received', 'response_too_large') AND error_type IS NULL)
    )
) STRICT;

CREATE TABLE IF NOT EXISTS response_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    attempt_id TEXT NOT NULL UNIQUE
        REFERENCES retrieval_attempts(attempt_id),
    http_status INTEGER NOT NULL CHECK (http_status BETWEEN 100 AND 599),
    response_headers_json TEXT NOT NULL,
    raw_response_body BLOB NOT NULL,
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    captured_at_utc TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS diagnostic_prefixes (
    attempt_id TEXT PRIMARY KEY
        REFERENCES retrieval_attempts(attempt_id),
    http_status INTEGER NOT NULL CHECK (http_status BETWEEN 100 AND 599),
    response_headers_json TEXT NOT NULL,
    prefix_bytes BLOB NOT NULL,
    prefix_sha256 TEXT NOT NULL CHECK (length(prefix_sha256) = 64),
    maximum_bytes INTEGER NOT NULL CHECK (
        maximum_bytes > 0 AND maximum_bytes <= 5242880
    ),
    body_size_at_least_bytes INTEGER NOT NULL,
    complete INTEGER NOT NULL DEFAULT 0 CHECK (complete = 0),
    captured_at_utc TEXT NOT NULL,
    CHECK (length(prefix_bytes) = maximum_bytes),
    CHECK (body_size_at_least_bytes >= maximum_bytes + 1)
) STRICT;

CREATE TABLE IF NOT EXISTS parsing_results (
    parsing_result_id TEXT PRIMARY KEY,
    snapshot_id TEXT NOT NULL REFERENCES response_snapshots(snapshot_id),
    parsed_at_utc TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (
        outcome IN ('parsed', 'empty_result', 'http_error', 'redirect',
                    'unexpected_status', 'invalid_catalog')
    ),
    error_type TEXT,
    error_message TEXT,
    UNIQUE (parsing_result_id, snapshot_id),
    CHECK (outcome != 'parsed' OR (error_type IS NULL AND error_message IS NULL)),
    CHECK (outcome != 'invalid_catalog' OR error_type IS NOT NULL)
) STRICT;

CREATE TABLE IF NOT EXISTS normalized_events (
    parsing_result_id TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    event_ordinal INTEGER NOT NULL CHECK (event_ordinal >= 0),
    event_id TEXT NOT NULL CHECK (length(event_id) > 0),
    occurred_at_ms INTEGER NOT NULL,
    magnitude REAL,
    place TEXT,
    longitude REAL NOT NULL CHECK (longitude BETWEEN -180.0 AND 180.0),
    latitude REAL NOT NULL CHECK (latitude BETWEEN -90.0 AND 90.0),
    depth_km REAL NOT NULL,
    PRIMARY KEY (parsing_result_id, event_ordinal),
    UNIQUE (parsing_result_id, event_id),
    FOREIGN KEY (parsing_result_id, snapshot_id)
        REFERENCES parsing_results(parsing_result_id, snapshot_id)
) STRICT;

CREATE TRIGGER IF NOT EXISTS response_snapshot_requires_response_attempt
BEFORE INSERT ON response_snapshots
WHEN (SELECT outcome FROM retrieval_attempts WHERE attempt_id = NEW.attempt_id)
     IS NOT 'response_received'
BEGIN
    SELECT RAISE(ABORT, 'snapshot requires a response_received attempt');
END;

CREATE TRIGGER IF NOT EXISTS diagnostic_prefix_requires_oversized_attempt
BEFORE INSERT ON diagnostic_prefixes
WHEN (SELECT outcome FROM retrieval_attempts WHERE attempt_id = NEW.attempt_id)
     IS NOT 'response_too_large'
BEGIN
    SELECT RAISE(ABORT, 'diagnostic prefix requires a response_too_large attempt');
END;

CREATE TRIGGER IF NOT EXISTS normalized_event_requires_parsed_result
BEFORE INSERT ON normalized_events
WHEN (SELECT outcome FROM parsing_results
      WHERE parsing_result_id = NEW.parsing_result_id) IS NOT 'parsed'
BEGIN
    SELECT RAISE(ABORT, 'normalized events require a parsed result');
END;
"""

_APPEND_ONLY_TABLES = (
    "retrieval_attempts",
    "response_snapshots",
    "diagnostic_prefixes",
    "parsing_results",
    "normalized_events",
)


def _utc_text(value: datetime, field_name: str) -> str:
    if not isinstance(value, datetime):
        raise TypeError(f"{field_name} must be a datetime")
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValueError(f"{field_name} must be timezone-aware UTC")
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _json_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _json_value(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_json_value(item) for item in value]
    return value


def _json_text(value: Any) -> str:
    return json.dumps(
        _json_value(value),
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    )


def _sha256(raw_bytes: bytes) -> str:
    return hashlib.sha256(raw_bytes).hexdigest()


def _finite_or_none(value: float | None, field_name: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{field_name} must be numeric or None")
    if not math.isfinite(value):
        raise ValueError(f"{field_name} must be finite")
    return float(value)


def connect_database(database_path: str | Path) -> sqlite3.Connection:
    """Open the isolated R001 database with foreign-key enforcement enabled."""
    connection = sqlite3.connect(str(database_path))
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA recursive_triggers = ON")
    enabled = connection.execute("PRAGMA foreign_keys").fetchone()
    if enabled != (1,):
        connection.close()
        raise sqlite3.DatabaseError("SQLite foreign-key enforcement is unavailable")
    return connection


def initialize_database(connection: sqlite3.Connection) -> None:
    """Create the five R001 tables and append-only guards."""
    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("connection must be a sqlite3.Connection")
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA recursive_triggers = ON")
    if connection.execute("PRAGMA foreign_keys").fetchone() != (1,):
        raise sqlite3.DatabaseError("foreign-key enforcement must be enabled")

    version = connection.execute("PRAGMA user_version").fetchone()[0]
    if version not in (0, 1):
        raise sqlite3.DatabaseError(f"unsupported R001 database version: {version}")

    append_only_triggers = []
    for table in _APPEND_ONLY_TABLES:
        append_only_triggers.append(
            f"""
            CREATE TRIGGER IF NOT EXISTS {table}_reject_update
            BEFORE UPDATE ON {table}
            BEGIN
                SELECT RAISE(ABORT, '{table} is append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS {table}_reject_delete
            BEFORE DELETE ON {table}
            BEGIN
                SELECT RAISE(ABORT, '{table} is append-only');
            END;
            """
        )

    newline = chr(10)
    schema_script = (
        "BEGIN IMMEDIATE;" + newline
        + _SCHEMA
        + newline
        + newline.join(append_only_triggers)
        + newline
        + "PRAGMA user_version = 1;"
        + newline
        + "COMMIT;"
    )
    try:
        connection.executescript(schema_script)
    except sqlite3.Error:
        if connection.in_transaction:
            connection.rollback()
        raise


class R001Repository:
    """Persist R001 retrievals and parse results in an append-only database."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        if not isinstance(connection, sqlite3.Connection):
            raise TypeError("connection must be a sqlite3.Connection")
        self.connection = connection
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.execute("PRAGMA recursive_triggers = ON")
        if self.connection.execute("PRAGMA foreign_keys").fetchone() != (1,):
            raise sqlite3.DatabaseError("foreign-key enforcement must be enabled")

    def record_retrieval(
        self,
        attempt: RetrievalAttempt,
        response: CapturedResponse | DiagnosticResponsePrefix | None,
    ) -> None:
        """Atomically persist one completed attempt and its corresponding evidence."""
        if not isinstance(attempt, RetrievalAttempt):
            raise TypeError("attempt must be a RetrievalAttempt")

        started = _utc_text(attempt.started_at_utc, "started_at_utc")
        completed = _utc_text(attempt.completed_at_utc, "completed_at_utc")
        if completed < started:
            raise ValueError("completed_at_utc cannot precede started_at_utc")

        if attempt.outcome == "response_received":
            if not isinstance(response, CapturedResponse):
                raise ValueError("response_received attempts require a complete response")
            if response.attempt_id != attempt.attempt_id:
                raise ValueError("response attempt_id does not match retrieval attempt")
            if _sha256(response.raw_bytes) != response.sha256:
                raise ValueError("response SHA-256 does not match exact response bytes")
            captured_at = _utc_text(response.retrieved_at_utc, "retrieved_at_utc")
            response_headers = _json_text(response.response_headers)
            evidence_kind = "snapshot"
        elif attempt.outcome == "response_too_large":
            if not isinstance(response, DiagnosticResponsePrefix):
                raise ValueError("response_too_large attempts require a diagnostic prefix")
            if response.attempt_id != attempt.attempt_id:
                raise ValueError("prefix attempt_id does not match retrieval attempt")
            if response.complete is not False:
                raise ValueError("diagnostic prefix must be marked incomplete")
            if response.maximum_bytes > MAX_RESPONSE_BYTES:
                raise ValueError("diagnostic prefix exceeds the experiment limit")
            if len(response.prefix_bytes) != response.maximum_bytes:
                raise ValueError("diagnostic prefix must contain exactly maximum_bytes")
            if response.body_size_at_least_bytes < response.maximum_bytes + 1:
                raise ValueError("diagnostic body-size lower bound is inconsistent")
            if _sha256(response.prefix_bytes) != response.prefix_sha256:
                raise ValueError("prefix SHA-256 does not match retained prefix bytes")
            captured_at = _utc_text(response.retrieved_at_utc, "retrieved_at_utc")
            response_headers = _json_text(response.response_headers)
            evidence_kind = "prefix"
        elif attempt.outcome in {"timeout", "connection_error"}:
            if response is not None:
                raise ValueError("transport failures cannot contain response evidence")
            evidence_kind = "none"
        else:
            raise ValueError(f"unsupported retrieval outcome: {attempt.outcome!r}")

        with self.connection:
            self.connection.execute(
                """
                INSERT INTO retrieval_attempts (
                    attempt_id, request_method, requested_url,
                    request_parameters_json, request_headers_json,
                    started_at_utc, completed_at_utc, outcome,
                    error_type, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    attempt.attempt_id,
                    attempt.request_method,
                    attempt.requested_url,
                    _json_text(attempt.request_parameters),
                    _json_text(attempt.request_headers),
                    started,
                    completed,
                    attempt.outcome,
                    attempt.error_type,
                    attempt.error_message,
                ),
            )

            if evidence_kind == "snapshot":
                self.connection.execute(
                    """
                    INSERT INTO response_snapshots (
                        snapshot_id, attempt_id, http_status,
                        response_headers_json, raw_response_body,
                        sha256, captured_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        response.snapshot_id,
                        response.attempt_id,
                        response.status_code,
                        response_headers,
                        sqlite3.Binary(response.raw_bytes),
                        response.sha256,
                        captured_at,
                    ),
                )
            elif evidence_kind == "prefix":
                self.connection.execute(
                    """
                    INSERT INTO diagnostic_prefixes (
                        attempt_id, http_status, response_headers_json,
                        prefix_bytes, prefix_sha256, maximum_bytes,
                        body_size_at_least_bytes, complete, captured_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        response.attempt_id,
                        response.status_code,
                        response_headers,
                        sqlite3.Binary(response.prefix_bytes),
                        response.prefix_sha256,
                        response.maximum_bytes,
                        response.body_size_at_least_bytes,
                        captured_at,
                    ),
                )

    def record_parsing_result(
        self,
        result: ParsingResult,
        *,
        parsed_at_utc: datetime | None = None,
        parsing_result_id: str | None = None,
    ) -> str:
        """Append one parse execution and its normalized events; return its ID."""
        if not isinstance(result, ParsingResult):
            raise TypeError("result must be a ParsingResult")
        parsed_at = _utc_text(
            parsed_at_utc or datetime.now(timezone.utc),
            "parsed_at_utc",
        )
        result_id = parsing_result_id or str(uuid.uuid4())

        if result.outcome == "parsed":
            if result.error_type is not None or result.error_message is not None:
                raise ValueError("parsed results cannot contain error details")
            for event in result.events:
                if event.source_snapshot_id != result.snapshot_id:
                    raise ValueError("normalized event snapshot provenance does not match result")
                _finite_or_none(event.magnitude, "magnitude")
                for field_name in ("longitude", "latitude", "depth_km"):
                    _finite_or_none(getattr(event, field_name), field_name)
        elif result.events:
            raise ValueError("non-parsed results cannot contain normalized events")
        if result.outcome == "invalid_catalog" and not result.error_type:
            raise ValueError("invalid_catalog results require error_type")

        with self.connection:
            self.connection.execute(
                """
                INSERT INTO parsing_results (
                    parsing_result_id, snapshot_id, parsed_at_utc,
                    outcome, error_type, error_message
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    result_id,
                    result.snapshot_id,
                    parsed_at,
                    result.outcome,
                    result.error_type,
                    result.error_message,
                ),
            )
            for ordinal, event in enumerate(result.events):
                self.connection.execute(
                    """
                    INSERT INTO normalized_events (
                        parsing_result_id, snapshot_id, event_ordinal,
                        event_id, occurred_at_ms, magnitude, place,
                        longitude, latitude, depth_km
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        result_id,
                        result.snapshot_id,
                        ordinal,
                        event.event_id,
                        event.time_ms,
                        _finite_or_none(event.magnitude, "magnitude"),
                        event.place,
                        float(event.longitude),
                        float(event.latitude),
                        float(event.depth_km),
                    ),
                )
        return result_id
