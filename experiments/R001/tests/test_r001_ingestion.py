"""Acceptance tests for the isolated R001 ingestion experiment."""

from email.message import Message
from io import BytesIO
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request

import pytest

import r001_ingestion as ingestion


FIXTURES = Path(__file__).parent / "fixtures"


class FakeResponse:
    def __init__(self, body=b"", status=200, headers=None):
        self.stream = BytesIO(body)
        self.status = status
        self.headers = headers if headers is not None else Message()
        self.closed = False

    def getcode(self):
        return self.status

    def read(self, size=-1):
        return self.stream.read(size)

    def close(self):
        self.closed = True
        self.stream.close()


class FakeOpener:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.calls = []

    def open(self, request, timeout):
        self.calls.append((request, timeout))
        if self.error is not None:
            raise self.error
        return self.response


def install_opener(monkeypatch, opener):
    monkeypatch.setattr(ingestion, "build_opener", lambda *handlers: opener)


def test_valid_catalog_is_normalized_with_snapshot_provenance():
    raw = (FIXTURES / "valid_catalog.json").read_bytes()

    events = ingestion.parse_catalog(raw, "snapshot-A")

    assert len(events) == 1
    event = events[0]
    assert event.event_id == "us7000synthetic1"
    assert event.time_ms == 1794000000000
    assert event.magnitude == 4.2
    assert event.place == "Synthetic location A"
    assert (event.longitude, event.latitude, event.depth_km) == (36.8219, -1.2921, 10.5)
    assert event.source_snapshot_id == "snapshot-A"


def test_missing_optional_values_remain_none():
    raw = (FIXTURES / "missing_optional_fields.json").read_bytes()

    event = ingestion.parse_catalog(raw, "snapshot-B")[0]

    assert event.magnitude is None
    assert event.place is None


def test_exact_response_bytes_and_sha256_are_preserved():
    raw = b'{"type":"FeatureCollection","features":[]}\n'
    captured = ingestion.capture_response(
        raw_bytes=raw,
        status_code=200,
        response_headers=(),
        retrieved_at_utc=ingestion.datetime.now(ingestion.timezone.utc),
        attempt_id="attempt-A",
    )

    assert captured.raw_bytes == raw
    assert captured.sha256 == ingestion.calculate_sha256(raw)


def test_sha256_is_over_exact_bytes_not_reserialized_json():
    compact = b'{"a":1}'
    spaced = b'{ "a": 1 }'

    assert ingestion.calculate_sha256(compact) != ingestion.calculate_sha256(spaced)


def test_http_error_status_is_captured_not_discarded(monkeypatch):
    raw = b'{"error":"synthetic failure"}'
    headers = Message()
    headers.add_header("Content-Type", "application/json")
    error_response = HTTPError(
        "https://example.invalid/catalog",
        503,
        "Service Unavailable",
        headers,
        BytesIO(raw),
    )
    opener = FakeOpener(error=error_response)
    install_opener(monkeypatch, opener)

    attempt, captured = ingestion.fetch_catalog("https://example.invalid/catalog")

    assert attempt.outcome == "response_received"
    assert captured is not None
    assert captured.status_code == 503
    assert captured.raw_bytes == raw
    assert ingestion.parse_captured_response(captured).outcome == "http_error"


def test_http_204_is_empty_result_not_invalid_json(monkeypatch):
    opener = FakeOpener(FakeResponse(b"", status=204))
    install_opener(monkeypatch, opener)

    attempt, captured = ingestion.fetch_catalog("https://example.invalid/catalog")

    assert attempt.outcome == "response_received"
    assert captured is not None
    assert captured.raw_bytes == b""
    result = ingestion.parse_captured_response(captured)
    assert result.outcome == "empty_result"
    assert result.error_type is None


def test_redirect_is_recorded_without_following(monkeypatch):
    headers = Message()
    headers.add_header("Location", "https://example.invalid/elsewhere")
    opener = FakeOpener(FakeResponse(b"redirect body", status=302, headers=headers))
    install_opener(monkeypatch, opener)

    attempt, captured = ingestion.fetch_catalog("https://example.invalid/catalog")

    assert len(opener.calls) == 1
    assert attempt.outcome == "response_received"
    assert captured.status_code == 302
    assert ("Location", "https://example.invalid/elsewhere") in captured.response_headers
    assert ingestion.parse_captured_response(captured).outcome == "redirect"


def test_redirect_handler_does_not_construct_follow_up_request():
    handler = ingestion._NoRedirectHandler()
    request = Request("https://example.invalid/start")

    redirected = handler.redirect_request(
        request, None, 302, "Found", Message(), "https://example.invalid/next"
    )

    assert redirected is None


def test_timeout_creates_attempt_without_snapshot(monkeypatch):
    install_opener(monkeypatch, FakeOpener(error=TimeoutError("synthetic timeout")))

    attempt, captured = ingestion.fetch_catalog("https://example.invalid/catalog")

    assert attempt.outcome == "timeout"
    assert attempt.error_type == "TimeoutError"
    assert attempt.error_message == "synthetic timeout"
    assert captured is None
    assert attempt.completed_at_utc >= attempt.started_at_utc


def test_connection_error_creates_attempt_without_snapshot(monkeypatch):
    error = URLError(ConnectionRefusedError("synthetic connection failure"))
    install_opener(monkeypatch, FakeOpener(error=error))

    attempt, captured = ingestion.fetch_catalog("https://example.invalid/catalog")

    assert attempt.outcome == "connection_error"
    assert attempt.error_type == "ConnectionRefusedError"
    assert captured is None


def test_repeated_executions_create_unique_attempt_and_snapshot_ids(monkeypatch):
    class TwoResponseOpener:
        def __init__(self):
            self.count = 0

        def open(self, request, timeout):
            self.count += 1
            return FakeResponse(b'{"type":"FeatureCollection","features":[]}', 200)

    opener = TwoResponseOpener()
    install_opener(monkeypatch, opener)

    attempt_a, response_a = ingestion.fetch_catalog("https://example.invalid/catalog")
    attempt_b, response_b = ingestion.fetch_catalog("https://example.invalid/catalog")

    assert attempt_a.attempt_id != attempt_b.attempt_id
    assert response_a.snapshot_id != response_b.snapshot_id
    assert response_a.attempt_id == attempt_a.attempt_id
    assert response_b.attempt_id == attempt_b.attempt_id


def test_repeated_response_headers_are_preserved_in_order():
    headers = Message()
    headers.add_header("X-Trace", "first")
    headers.add_header("X-Trace", "second")
    captured = ingestion.capture_response(
        raw_bytes=b"",
        status_code=200,
        response_headers=ingestion._header_pairs(headers),
        retrieved_at_utc=ingestion.datetime.now(ingestion.timezone.utc),
        attempt_id="attempt-headers",
    )

    assert captured.response_headers == (("X-Trace", "first"), ("X-Trace", "second"))


def test_attempt_records_query_parameters_and_request_headers(monkeypatch):
    opener = FakeOpener(FakeResponse(b"", 204))
    install_opener(monkeypatch, opener)
    headers = (("User-Agent", "R001-test"), ("Accept", "application/json"))

    attempt, _ = ingestion.fetch_catalog(
        "https://example.invalid/query",
        request_parameters={"format": "geojson", "limit": 10},
        request_headers=headers,
    )

    request, timeout = opener.calls[0]
    assert request.full_url == "https://example.invalid/query?format=geojson&limit=10"
    assert attempt.requested_url == request.full_url
    assert dict(attempt.request_parameters) == {"format": "geojson", "limit": 10}
    assert attempt.request_headers == headers
    assert attempt.request_method == "GET"
    assert timeout == ingestion.DEFAULT_TIMEOUT_SECONDS


def test_oversized_body_becomes_bounded_diagnostic_prefix(monkeypatch):
    maximum = 32
    body = b"x" * (maximum + 9)
    opener = FakeOpener(FakeResponse(body, 200))
    install_opener(monkeypatch, opener)

    attempt, diagnostic = ingestion.fetch_catalog(
        "https://example.invalid/catalog",
        maximum_response_bytes=maximum,
    )

    assert attempt.outcome == "response_too_large"
    assert isinstance(diagnostic, ingestion.DiagnosticResponsePrefix)
    assert len(diagnostic.prefix_bytes) == maximum
    assert diagnostic.prefix_bytes == body[:maximum]
    assert diagnostic.prefix_sha256 == ingestion.calculate_sha256(body[:maximum])
    assert diagnostic.body_size_at_least_bytes == maximum + 1
    assert diagnostic.complete is False
    with pytest.raises(TypeError):
        ingestion.parse_captured_response(diagnostic)


def test_malformed_http_200_is_captured_before_parse_failure(monkeypatch):
    raw = (FIXTURES / "malformed_catalog.json").read_bytes()
    install_opener(monkeypatch, FakeOpener(FakeResponse(raw, 200)))

    attempt, captured = ingestion.fetch_catalog("https://example.invalid/catalog")

    assert attempt.outcome == "response_received"
    assert captured.raw_bytes == raw
    assert captured.sha256 == ingestion.calculate_sha256(raw)
    result = ingestion.parse_captured_response(captured)
    assert result.outcome == "invalid_catalog"
    assert result.error_type == "CatalogValidationError"


def test_parse_rejects_duplicate_event_ids():
    raw = b"""{
      "type":"FeatureCollection",
      "features":[
        {"type":"Feature","id":"same","properties":{"time":1},"geometry":{"type":"Point","coordinates":[0,0,0]}},
        {"type":"Feature","id":"same","properties":{"time":2},"geometry":{"type":"Point","coordinates":[1,1,1]}}
      ]
    }"""

    with pytest.raises(ingestion.CatalogValidationError, match="duplicate event ID"):
        ingestion.parse_catalog(raw, "snapshot-duplicate")


def test_capture_rejects_naive_timestamp():
    from datetime import datetime

    with pytest.raises(ValueError, match="timezone-aware UTC"):
        ingestion.capture_response(
            raw_bytes=b"",
            status_code=200,
            response_headers=(),
            retrieved_at_utc=datetime(2026, 11, 1),
            attempt_id="attempt-naive",
        )


def test_capture_rejects_non_bytes_body():
    with pytest.raises(TypeError, match="raw_bytes must be bytes"):
        ingestion.capture_response(
            raw_bytes="not bytes",
            status_code=200,
            response_headers=(),
            retrieved_at_utc=ingestion.datetime.now(ingestion.timezone.utc),
            attempt_id="attempt-type",
        )



def test_approved_query_is_fixed_and_uses_five_mib_limit():
    assert ingestion.USGS_ENDPOINT == "https://earthquake.usgs.gov/fdsnws/event/1/query"
    assert dict(ingestion.APPROVED_REQUEST_PARAMETERS) == {
        "format": "geojson",
        "starttime": "2026-11-01T00:00:00",
        "endtime": "2026-11-08T00:00:00",
        "orderby": "time-asc",
        "limit": 10,
    }
    assert ingestion.MAX_RESPONSE_BYTES == 5 * 1024 * 1024


def test_approved_fetch_uses_fixed_query_without_live_network(monkeypatch):
    opener = FakeOpener(FakeResponse(b"", 204))
    install_opener(monkeypatch, opener)

    attempt, response = ingestion.fetch_approved_catalog()

    request, _ = opener.calls[0]
    assert request.full_url == (
        "https://earthquake.usgs.gov/fdsnws/event/1/query?"
        "format=geojson&starttime=2026-11-01T00%3A00%3A00&"
        "endtime=2026-11-08T00%3A00%3A00&orderby=time-asc&limit=10"
    )
    assert attempt.request_parameters == ingestion.APPROVED_REQUEST_PARAMETERS
    assert response.status_code == 204
