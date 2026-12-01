"""Persistence and database-integrity tests for isolated R001 storage."""

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

import r001_ingestion as ingestion
from r001_storage import R001Repository, initialize_database


RAW_CATALOG = b"""{
  "type": "FeatureCollection",
  "features": [{
    "type": "Feature",
    "id": "synthetic-event-1",
    "properties": {"time": 1794000000000, "mag": 4.2, "place": "Synthetic place"},
    "geometry": {"type": "Point", "coordinates": [36.8, -1.3, 10.5]}
  }]
}"""


@pytest.fixture
def database():
    connection = sqlite3.connect(":memory:")
    initialize_database(connection)
    yield connection
    connection.close()


@pytest.fixture
def repository(database):
    return R001Repository(database)


def make_attempt(outcome="response_received", attempt_id="attempt-1"):
    start = datetime(2026, 11, 1, tzinfo=timezone.utc)
    return ingestion.create_retrieval_attempt(
        requested_url="https://example.invalid/catalog?limit=1",
        request_parameters={"limit": 1},
        request_headers=(("Accept", "application/json"),),
        started_at_utc=start,
        completed_at_utc=start + timedelta(seconds=1),
        outcome=outcome,
        error_type="TimeoutError" if outcome == "timeout" else (
            "ConnectionError" if outcome == "connection_error" else None
        ),
        error_message="synthetic transport failure" if outcome in {
            "timeout", "connection_error"
        } else None,
        attempt_id=attempt_id,
    )


def make_response(attempt_id="attempt-1", snapshot_id="snapshot-1", body=RAW_CATALOG):
    return ingestion.capture_response(
        raw_bytes=body,
        status_code=200,
        response_headers=(("Content-Type", "application/geo+json"),),
        retrieved_at_utc=datetime(2026, 11, 1, 0, 0, 2, tzinfo=timezone.utc),
        attempt_id=attempt_id,
        snapshot_id=snapshot_id,
    )


def make_prefix(attempt_id="attempt-large"):
    return ingestion._diagnostic_prefix(
        body=b"0123456789",
        maximum_bytes=5,
        status_code=200,
        response_headers=(("Content-Type", "application/json"),),
        retrieved_at_utc=datetime(2026, 11, 1, 0, 0, 2, tzinfo=timezone.utc),
        attempt_id=attempt_id,
    )


def test_initialize_creates_exactly_five_experiment_tables(database):
    names = {
        row[0]
        for row in database.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )
    }

    assert names == {
        "retrieval_attempts",
        "response_snapshots",
        "diagnostic_prefixes",
        "parsing_results",
        "normalized_events",
    }
    assert database.execute("PRAGMA foreign_keys").fetchone() == (1,)
    assert database.execute("PRAGMA user_version").fetchone() == (1,)


def test_complete_response_is_persisted_byte_for_byte(repository, database):
    attempt = make_attempt()
    response = make_response()

    repository.record_retrieval(attempt, response)

    row = database.execute(
        "SELECT raw_response_body, sha256, attempt_id FROM response_snapshots"
    ).fetchone()
    assert bytes(row[0]) == RAW_CATALOG
    assert row[1] == ingestion.calculate_sha256(RAW_CATALOG)
    assert row[2] == attempt.attempt_id


@pytest.mark.parametrize("outcome", ["timeout", "connection_error"])
def test_transport_failure_persists_attempt_without_snapshot(repository, database, outcome):
    attempt = make_attempt(outcome=outcome, attempt_id=f"{outcome}-attempt")

    repository.record_retrieval(attempt, None)

    assert database.execute(
        "SELECT outcome FROM retrieval_attempts WHERE attempt_id = ?",
        (attempt.attempt_id,),
    ).fetchone() == (outcome,)
    assert database.execute("SELECT COUNT(*) FROM response_snapshots").fetchone() == (0,)
    assert database.execute("SELECT COUNT(*) FROM diagnostic_prefixes").fetchone() == (0,)


def test_oversized_response_persists_only_incomplete_prefix(repository, database):
    attempt = make_attempt("response_too_large", "attempt-large")
    prefix = make_prefix()

    repository.record_retrieval(attempt, prefix)

    row = database.execute(
        "SELECT prefix_bytes, prefix_sha256, maximum_bytes, "
        "body_size_at_least_bytes, complete FROM diagnostic_prefixes"
    ).fetchone()
    assert bytes(row[0]) == b"01234"
    assert row[1] == ingestion.calculate_sha256(b"01234")
    assert row[2:] == (5, 6, 0)
    assert database.execute("SELECT COUNT(*) FROM response_snapshots").fetchone() == (0,)


def test_response_outcome_requires_complete_response(repository, database):
    with pytest.raises(ValueError, match="complete response"):
        repository.record_retrieval(make_attempt(), None)

    assert database.execute("SELECT COUNT(*) FROM retrieval_attempts").fetchone() == (0,)


def test_attempt_and_response_must_have_matching_identity(repository, database):
    response = make_response(attempt_id="different-attempt")

    with pytest.raises(ValueError, match="does not match"):
        repository.record_retrieval(make_attempt(), response)

    assert database.execute("SELECT COUNT(*) FROM retrieval_attempts").fetchone() == (0,)


def test_tampered_response_hash_is_rejected_before_persistence(repository, database):
    from dataclasses import replace

    response = replace(make_response(), sha256="0" * 64)

    with pytest.raises(ValueError, match="SHA-256"):
        repository.record_retrieval(make_attempt(), response)

    assert database.execute("SELECT COUNT(*) FROM retrieval_attempts").fetchone() == (0,)


def test_database_trigger_rejects_snapshot_for_transport_failure(database):
    attempt = make_attempt("timeout", "timeout-trigger")
    with database:
        database.execute(
            """
            INSERT INTO retrieval_attempts VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
            """,
            (
                attempt.attempt_id, attempt.request_method, attempt.requested_url,
                "{}", "[]", "2026-11-01T00:00:00.000000Z",
                "2026-11-01T00:00:01.000000Z", "timeout",
                "TimeoutError", "synthetic",
            ),
        )

    with pytest.raises(sqlite3.IntegrityError, match="response_received"):
        database.execute(
            """
            INSERT INTO response_snapshots VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            ("snapshot-invalid", attempt.attempt_id, 200, "[]", b"", "0" * 64,
             "2026-11-01T00:00:02.000000Z"),
        )


def test_parsing_result_and_normalized_event_keep_snapshot_provenance(repository, database):
    attempt = make_attempt()
    response = make_response()
    repository.record_retrieval(attempt, response)
    result = ingestion.parse_captured_response(response)

    result_id = repository.record_parsing_result(
        result,
        parsed_at_utc=datetime(2026, 11, 1, 0, 0, 3, tzinfo=timezone.utc),
        parsing_result_id="parse-1",
    )

    assert result_id == "parse-1"
    row = database.execute(
        "SELECT parsing_result_id, snapshot_id, event_ordinal, event_id, "
        "occurred_at_ms, magnitude, place, longitude, latitude, depth_km "
        "FROM normalized_events"
    ).fetchone()
    assert row == (
        "parse-1", "snapshot-1", 0, "synthetic-event-1",
        1794000000000, 4.2, "Synthetic place", 36.8, -1.3, 10.5,
    )


def test_parsing_cannot_be_persisted_without_source_snapshot(repository, database):
    result = ingestion.ParsingResult("missing-snapshot", "empty_result", (), None, None)

    with pytest.raises(sqlite3.IntegrityError):
        repository.record_parsing_result(result)

    assert database.execute("SELECT COUNT(*) FROM parsing_results").fetchone() == (0,)


def test_multiple_parse_executions_for_one_snapshot_are_retained(repository, database):
    response = make_response()
    repository.record_retrieval(make_attempt(), response)
    result = ingestion.parse_captured_response(response)

    first = repository.record_parsing_result(result, parsing_result_id="parse-first")
    second = repository.record_parsing_result(result, parsing_result_id="parse-second")

    assert first != second
    assert database.execute(
        "SELECT COUNT(*) FROM parsing_results WHERE snapshot_id = 'snapshot-1'"
    ).fetchone() == (2,)
    assert database.execute(
        "SELECT COUNT(*) FROM normalized_events WHERE snapshot_id = 'snapshot-1'"
    ).fetchone() == (2,)


def test_parse_failure_is_persisted_without_normalized_events(repository, database):
    response = make_response(body=b"not json")
    repository.record_retrieval(make_attempt(), response)
    result = ingestion.parse_captured_response(response)

    assert result.outcome == "invalid_catalog"
    result_id = repository.record_parsing_result(result, parsing_result_id="parse-invalid")
    stored = database.execute(
        "SELECT outcome, error_type, error_message FROM parsing_results "
        "WHERE parsing_result_id = ?",
        (result_id,),
    ).fetchone()
    assert stored == (
        "invalid_catalog",
        "CatalogValidationError",
        "response body is not valid UTF-8 JSON",
    )
    assert database.execute(
        "SELECT COUNT(*) FROM normalized_events WHERE parsing_result_id = ?",
        (result_id,),
    ).fetchone() == (0,)

    with pytest.raises(sqlite3.IntegrityError, match="normalized events require a parsed result"):
        database.execute(
            """
            INSERT INTO normalized_events (
                parsing_result_id, snapshot_id, event_ordinal, event_id,
                occurred_at_ms, magnitude, place, longitude, latitude, depth_km
            ) VALUES (?, ?, 0, 'forbidden-event', 1, NULL, NULL, 0, 0, 0)
            """,
            (result_id, response.snapshot_id),
        )


def test_duplicate_attempt_identity_is_rejected_atomically(repository, database):
    repository.record_retrieval(make_attempt(), make_response())

    duplicate = make_attempt(attempt_id="attempt-1")
    duplicate_response = make_response(snapshot_id="snapshot-duplicate")

    with pytest.raises(sqlite3.IntegrityError):
        repository.record_retrieval(duplicate, duplicate_response)

    assert database.execute("SELECT COUNT(*) FROM retrieval_attempts").fetchone() == (1,)
    assert database.execute("SELECT COUNT(*) FROM response_snapshots").fetchone() == (1,)


def test_retrieval_records_are_append_only(repository, database):
    repository.record_retrieval(make_attempt(), make_response())
    repository.record_retrieval(
        make_attempt("response_too_large", "attempt-large"),
        make_prefix(),
    )
    result = ingestion.parse_captured_response(make_response())
    repository.record_parsing_result(result, parsing_result_id="parse-append")

    tables = (
        "retrieval_attempts",
        "response_snapshots",
        "diagnostic_prefixes",
        "parsing_results",
        "normalized_events",
    )
    for table in tables:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            database.execute(f"UPDATE {table} SET rowid = rowid")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            database.execute(f"DELETE FROM {table}")


def test_reinitialization_is_idempotent(database):
    initialize_database(database)
    initialize_database(database)

    assert database.execute("PRAGMA user_version").fetchone() == (1,)
    assert database.execute(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' "
        "AND name NOT LIKE 'sqlite_%'"
    ).fetchone() == (5,)


def test_replace_cannot_bypass_append_only_guards(repository, database):
    repository.record_retrieval(make_attempt(), make_response())

    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        database.execute(
            """
            INSERT OR REPLACE INTO response_snapshots (
                snapshot_id, attempt_id, http_status, response_headers_json,
                raw_response_body, sha256, captured_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "snapshot-1", "attempt-1", 200, "[]", b"replacement",
                ingestion.calculate_sha256(b"replacement"),
                "2026-11-01T00:00:02.000000Z",
            ),
        )

    row = database.execute(
        "SELECT raw_response_body FROM response_snapshots WHERE snapshot_id = 'snapshot-1'"
    ).fetchone()
    assert bytes(row[0]) == RAW_CATALOG


def test_unknown_database_schema_version_is_rejected(database):
    database.execute("PRAGMA user_version = 99")

    with pytest.raises(sqlite3.DatabaseError, match="unsupported R001 database version"):
        initialize_database(database)
