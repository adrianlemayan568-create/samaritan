"""Isolated USGS catalog capture and normalization for experiment R001.

This module is intentionally outside the production `samaritan` package.
It preserves retrieval evidence separately from catalog parsing.
"""

from __future__ import annotations

import hashlib
import json
import math
import socket
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.message import Message
from types import MappingProxyType
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


USGS_ENDPOINT = "https://earthquake.usgs.gov/fdsnws/event/1/query"
APPROVED_REQUEST_PARAMETERS = MappingProxyType(
    {
        "format": "geojson",
        "starttime": "2026-11-01T00:00:00",
        "endtime": "2026-11-08T00:00:00",
        "orderby": "time-asc",
        "limit": 10,
    }
)
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 20.0
DEFAULT_REQUEST_HEADERS = (
    ("User-Agent", "Samaritan-R001/1.0"),
    ("Accept", "application/geo+json, application/json"),
)
_ATTEMPT_OUTCOMES = {
    "response_received",
    "timeout",
    "connection_error",
    "response_too_large",
}
_PARSING_OUTCOMES = {
    "parsed",
    "empty_result",
    "http_error",
    "redirect",
    "unexpected_status",
    "invalid_catalog",
}


class CatalogValidationError(ValueError):
    """Raised when a captured body is not a valid supported GeoJSON catalog."""


@dataclass(frozen=True, slots=True)
class RetrievalAttempt:
    attempt_id: str
    request_method: str
    requested_url: str
    request_parameters: Mapping[str, Any]
    request_headers: tuple[tuple[str, str], ...]
    started_at_utc: datetime
    completed_at_utc: datetime
    outcome: str
    error_type: str | None
    error_message: str | None


@dataclass(frozen=True, slots=True)
class CapturedResponse:
    snapshot_id: str
    attempt_id: str
    raw_bytes: bytes
    status_code: int
    response_headers: tuple[tuple[str, str], ...]
    retrieved_at_utc: datetime
    sha256: str


@dataclass(frozen=True, slots=True)
class DiagnosticResponsePrefix:
    attempt_id: str
    status_code: int
    response_headers: tuple[tuple[str, str], ...]
    retrieved_at_utc: datetime
    prefix_bytes: bytes
    prefix_sha256: str
    maximum_bytes: int
    body_size_at_least_bytes: int
    complete: bool


@dataclass(frozen=True, slots=True)
class NormalizedEvent:
    event_id: str
    time_ms: int
    magnitude: float | None
    place: str | None
    longitude: float
    latitude: float
    depth_km: float
    source_snapshot_id: str


@dataclass(frozen=True, slots=True)
class ParsingResult:
    snapshot_id: str
    outcome: str
    events: tuple[NormalizedEvent, ...]
    error_type: str | None
    error_message: str | None

    def __post_init__(self) -> None:
        if self.outcome not in _PARSING_OUTCOMES:
            raise ValueError(f"unsupported parsing outcome: {self.outcome!r}")
        if self.outcome == "parsed" and self.error_type is not None:
            raise ValueError("parsed results cannot contain an error")
        if self.outcome != "parsed" and self.events:
            raise ValueError("non-parsed results cannot contain normalized events")


class _NoRedirectHandler(HTTPRedirectHandler):
    """Return redirects as responses instead of following them."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _require_utc(value: datetime, field_name: str) -> None:
    if not isinstance(value, datetime):
        raise TypeError(f"{field_name} must be a datetime")
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValueError(f"{field_name} must be timezone-aware UTC")


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise TypeError("mapping keys must be strings")
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    raise TypeError(f"unsupported metadata value: {type(value).__name__}")


def calculate_sha256(raw_bytes: bytes) -> str:
    """Return the SHA-256 hex digest of the exact supplied bytes."""
    if not isinstance(raw_bytes, bytes):
        raise TypeError("raw_bytes must be bytes")
    return hashlib.sha256(raw_bytes).hexdigest()


def create_retrieval_attempt(
    *,
    requested_url: str,
    request_parameters: Mapping[str, Any],
    request_headers: Sequence[tuple[str, str]],
    started_at_utc: datetime,
    completed_at_utc: datetime,
    outcome: str,
    error_type: str | None = None,
    error_message: str | None = None,
    request_method: str = "GET",
    attempt_id: str | None = None,
) -> RetrievalAttempt:
    """Create a validated immutable record for one completed request attempt."""
    _require_utc(started_at_utc, "started_at_utc")
    _require_utc(completed_at_utc, "completed_at_utc")
    if completed_at_utc < started_at_utc:
        raise ValueError("completed_at_utc cannot precede started_at_utc")
    if not isinstance(requested_url, str) or not requested_url:
        raise ValueError("requested_url must be a non-empty string")
    if not isinstance(request_parameters, Mapping):
        raise TypeError("request_parameters must be a mapping")
    if not isinstance(request_method, str) or not request_method:
        raise ValueError("request_method must be a non-empty string")
    if outcome not in _ATTEMPT_OUTCOMES:
        raise ValueError(f"unsupported attempt outcome: {outcome!r}")
    if outcome in {"timeout", "connection_error"} and not error_type:
        raise ValueError("transport failures require error_type")
    if outcome in {"response_received", "response_too_large"} and error_type:
        raise ValueError("successful response capture cannot have error_type")
    headers = tuple((str(name), str(value)) for name, value in request_headers)
    if any(chr(13) in name or chr(10) in name or chr(13) in value or chr(10) in value for name, value in headers):
        raise ValueError("request headers cannot contain newline characters")
    return RetrievalAttempt(
        attempt_id=attempt_id or str(uuid.uuid4()),
        request_method=request_method.upper(),
        requested_url=requested_url,
        request_parameters=_freeze(request_parameters),
        request_headers=headers,
        started_at_utc=started_at_utc,
        completed_at_utc=completed_at_utc,
        outcome=outcome,
        error_type=error_type,
        error_message=error_message,
    )


def _header_pairs(headers: Message | None) -> tuple[tuple[str, str], ...]:
    if headers is None:
        return ()
    raw_items = getattr(headers, "raw_items", None)
    items = raw_items() if callable(raw_items) else headers.items()
    return tuple((str(name), str(value)) for name, value in items)


def capture_response(
    *,
    raw_bytes: bytes,
    status_code: int,
    response_headers: Sequence[tuple[str, str]],
    retrieved_at_utc: datetime,
    attempt_id: str,
    snapshot_id: str | None = None,
) -> CapturedResponse:
    """Capture a complete HTTP response body regardless of HTTP status."""
    if not isinstance(raw_bytes, bytes):
        raise TypeError("raw_bytes must be bytes")
    if isinstance(status_code, bool) or not isinstance(status_code, int) or not 100 <= status_code <= 599:
        raise ValueError("status_code must be an HTTP status integer")
    _require_utc(retrieved_at_utc, "retrieved_at_utc")
    if not isinstance(attempt_id, str) or not attempt_id:
        raise ValueError("attempt_id must be a non-empty string")
    headers = tuple((str(name), str(value)) for name, value in response_headers)
    return CapturedResponse(
        snapshot_id=snapshot_id or str(uuid.uuid4()),
        attempt_id=attempt_id,
        raw_bytes=raw_bytes,
        status_code=status_code,
        response_headers=headers,
        retrieved_at_utc=retrieved_at_utc,
        sha256=calculate_sha256(raw_bytes),
    )


def _diagnostic_prefix(
    *,
    body: bytes,
    maximum_bytes: int,
    status_code: int,
    response_headers: tuple[tuple[str, str], ...],
    retrieved_at_utc: datetime,
    attempt_id: str,
) -> DiagnosticResponsePrefix:
    prefix = body[:maximum_bytes]
    return DiagnosticResponsePrefix(
        attempt_id=attempt_id,
        status_code=status_code,
        response_headers=response_headers,
        retrieved_at_utc=retrieved_at_utc,
        prefix_bytes=prefix,
        prefix_sha256=calculate_sha256(prefix),
        maximum_bytes=maximum_bytes,
        body_size_at_least_bytes=len(body),
        complete=False,
    )


def _append_query_parameters(url: str, parameters: Mapping[str, Any]) -> str:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise ValueError("requested_url must be an absolute HTTP or HTTPS URL")
    encoded = urlencode(list(parameters.items()), doseq=True)
    query = "&".join(part for part in (parts.query, encoded) if part)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _read_bounded(stream, maximum_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    target = maximum_bytes + 1
    while total < target:
        chunk = stream.read(min(64 * 1024, target - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _transport_failure(exc: BaseException) -> tuple[str, str, str]:
    reason = exc.reason if isinstance(exc, URLError) else exc
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return "timeout", type(reason).__name__, str(reason)
    return "connection_error", type(reason).__name__, str(reason)


def fetch_catalog(
    requested_url: str,
    *,
    request_parameters: Mapping[str, Any] | None = None,
    request_headers: Sequence[tuple[str, str]] = DEFAULT_REQUEST_HEADERS,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    maximum_response_bytes: int = MAX_RESPONSE_BYTES,
) -> tuple[RetrievalAttempt, CapturedResponse | DiagnosticResponsePrefix | None]:
    """Perform exactly one GET request and preserve its response or failure.

    Redirects are not followed. A response larger than the configured limit
    produces a bounded diagnostic prefix, never a parseable complete snapshot.
    """
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
        raise TypeError("timeout_seconds must be numeric")
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be finite and positive")
    if isinstance(maximum_response_bytes, bool) or not isinstance(maximum_response_bytes, int):
        raise TypeError("maximum_response_bytes must be an integer")
    if maximum_response_bytes < 1:
        raise ValueError("maximum_response_bytes must be positive")
    if maximum_response_bytes > MAX_RESPONSE_BYTES:
        raise ValueError("maximum_response_bytes cannot exceed the 5 MiB experiment limit")
    parameters = dict(request_parameters or {})
    if any(not isinstance(key, str) for key in parameters):
        raise TypeError("request parameter names must be strings")
    # Validate metadata before any network activity begins.
    _freeze(parameters)
    headers = tuple((str(name), str(value)) for name, value in request_headers)
    if any("\\r" in name or "\\n" in name or "\\r" in value or "\\n" in value for name, value in headers):
        raise ValueError("request headers cannot contain newline characters")
    full_url = _append_query_parameters(requested_url, parameters)
    started = datetime.now(timezone.utc)
    attempt_id = str(uuid.uuid4())
    request = Request(full_url, method="GET")
    for name, value in headers:
        request.add_header(name, value)
    opener = build_opener(_NoRedirectHandler())

    try:
        try:
            response = opener.open(request, timeout=float(timeout_seconds))
        except HTTPError as http_response:
            # HTTPError is also a readable response object. Preserve 3xx/4xx/5xx.
            response = http_response

        try:
            status_code = int(response.getcode())
            response_headers = _header_pairs(response.headers)
            body = _read_bounded(response, maximum_response_bytes)
        finally:
            response.close()

        retrieved = datetime.now(timezone.utc)
        if len(body) > maximum_response_bytes:
            attempt = create_retrieval_attempt(
                requested_url=full_url,
                request_parameters=parameters,
                request_headers=headers,
                started_at_utc=started,
                completed_at_utc=retrieved,
                outcome="response_too_large",
                attempt_id=attempt_id,
            )
            prefix = _diagnostic_prefix(
                body=body,
                maximum_bytes=maximum_response_bytes,
                status_code=status_code,
                response_headers=response_headers,
                retrieved_at_utc=retrieved,
                attempt_id=attempt_id,
            )
            return attempt, prefix

        attempt = create_retrieval_attempt(
            requested_url=full_url,
            request_parameters=parameters,
            request_headers=headers,
            started_at_utc=started,
            completed_at_utc=retrieved,
            outcome="response_received",
            attempt_id=attempt_id,
        )
        captured = capture_response(
            raw_bytes=body,
            status_code=status_code,
            response_headers=response_headers,
            retrieved_at_utc=retrieved,
            attempt_id=attempt_id,
        )
        return attempt, captured

    except (TimeoutError, socket.timeout, URLError, ConnectionError, OSError) as exc:
        outcome, error_type, error_message = _transport_failure(exc)
        completed = datetime.now(timezone.utc)
        attempt = create_retrieval_attempt(
            requested_url=full_url,
            request_parameters=parameters,
            request_headers=headers,
            started_at_utc=started,
            completed_at_utc=completed,
            outcome=outcome,
            error_type=error_type,
            error_message=error_message,
            attempt_id=attempt_id,
        )
        return attempt, None


def fetch_approved_catalog(
    *,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    maximum_response_bytes: int = MAX_RESPONSE_BYTES,
) -> tuple[RetrievalAttempt, CapturedResponse | DiagnosticResponsePrefix | None]:
    """Fetch the fixed, approved R001 USGS query exactly once."""
    return fetch_catalog(
        USGS_ENDPOINT,
        request_parameters=APPROVED_REQUEST_PARAMETERS,
        timeout_seconds=timeout_seconds,
        maximum_response_bytes=maximum_response_bytes,
    )


def _finite_number(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CatalogValidationError(f"{field_name} must be numeric")
    try:
        number = float(value)
    except (OverflowError, ValueError) as exc:
        raise CatalogValidationError(f"{field_name} is outside the supported range") from exc
    if not math.isfinite(number):
        raise CatalogValidationError(f"{field_name} must be finite")
    return number


def _optional_magnitude(properties: Mapping[str, Any]) -> float | None:
    value = properties.get("mag")
    if value is None:
        return None
    return _finite_number(value, "properties.mag")


def _optional_place(properties: Mapping[str, Any]) -> str | None:
    value = properties.get("place")
    if value is None:
        return None
    if not isinstance(value, str):
        raise CatalogValidationError("properties.place must be a string or null")
    return value


def _normalize_feature(feature: Any, snapshot_id: str) -> NormalizedEvent:
    if not isinstance(feature, dict) or feature.get("type") != "Feature":
        raise CatalogValidationError("each feature must be a GeoJSON Feature")
    event_id = feature.get("id")
    if not isinstance(event_id, str) or not event_id.strip():
        raise CatalogValidationError("feature.id must be a non-empty string")

    properties = feature.get("properties")
    if not isinstance(properties, dict):
        raise CatalogValidationError("feature.properties must be an object")
    time_ms = properties.get("time")
    if isinstance(time_ms, bool) or not isinstance(time_ms, int):
        raise CatalogValidationError("properties.time must be an integer Unix timestamp in milliseconds")

    geometry = feature.get("geometry")
    if not isinstance(geometry, dict) or geometry.get("type") != "Point":
        raise CatalogValidationError("feature.geometry must be a GeoJSON Point")
    coordinates = geometry.get("coordinates")
    if not isinstance(coordinates, list) or len(coordinates) != 3:
        raise CatalogValidationError("Point coordinates must contain exactly three values: longitude, latitude, and depth")
    longitude = _finite_number(coordinates[0], "longitude")
    latitude = _finite_number(coordinates[1], "latitude")
    depth_km = _finite_number(coordinates[2], "depth")
    if not -180 <= longitude <= 180:
        raise CatalogValidationError("longitude must be between -180 and 180")
    if not -90 <= latitude <= 90:
        raise CatalogValidationError("latitude must be between -90 and 90")

    return NormalizedEvent(
        event_id=event_id,
        time_ms=time_ms,
        magnitude=_optional_magnitude(properties),
        place=_optional_place(properties),
        longitude=longitude,
        latitude=latitude,
        depth_km=depth_km,
        source_snapshot_id=snapshot_id,
    )


def _reject_json_constant(value: str):
    raise CatalogValidationError(f"non-standard JSON numeric constant is not permitted: {value}")


def parse_catalog(raw_bytes: bytes, snapshot_id: str) -> tuple[NormalizedEvent, ...]:
    """Parse a complete captured GeoJSON FeatureCollection strictly."""
    if not isinstance(raw_bytes, bytes):
        raise TypeError("raw_bytes must be bytes")
    if not isinstance(snapshot_id, str) or not snapshot_id:
        raise ValueError("snapshot_id must be a non-empty string")
    try:
        decoded = raw_bytes.decode("utf-8")
        payload = json.loads(decoded, parse_constant=_reject_json_constant)
    except CatalogValidationError:
        raise
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CatalogValidationError("response body is not valid UTF-8 JSON") from exc

    if not isinstance(payload, dict) or payload.get("type") != "FeatureCollection":
        raise CatalogValidationError("catalog must be a GeoJSON FeatureCollection")
    features = payload.get("features")
    if not isinstance(features, list):
        raise CatalogValidationError("FeatureCollection.features must be a list")

    events: list[NormalizedEvent] = []
    seen_ids: set[str] = set()
    for feature in features:
        event = _normalize_feature(feature, snapshot_id)
        if event.event_id in seen_ids:
            raise CatalogValidationError(f"duplicate event ID: {event.event_id}")
        seen_ids.add(event.event_id)
        events.append(event)
    return tuple(events)


def parse_captured_response(response: CapturedResponse) -> ParsingResult:
    """Classify a complete HTTP response, then parse only eligible responses."""
    if not isinstance(response, CapturedResponse):
        raise TypeError("response must be a complete CapturedResponse")
    status = response.status_code
    if status == 204:
        return ParsingResult(response.snapshot_id, "empty_result", (), None, None)
    if 300 <= status <= 399:
        return ParsingResult(response.snapshot_id, "redirect", (), None, None)
    if status >= 400:
        return ParsingResult(response.snapshot_id, "http_error", (), None, None)
    if status != 200:
        return ParsingResult(response.snapshot_id, "unexpected_status", (), None, None)
    try:
        events = parse_catalog(response.raw_bytes, response.snapshot_id)
    except CatalogValidationError as exc:
        return ParsingResult(
            response.snapshot_id,
            "invalid_catalog",
            (),
            type(exc).__name__,
            str(exc),
        )
    return ParsingResult(response.snapshot_id, "parsed", events, None, None)
