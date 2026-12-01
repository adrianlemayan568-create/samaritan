"""Integrity-focused tests for the isolated R001 ingestion experiment."""

from datetime import datetime, timedelta, timezone
import json

import pytest

import r001_ingestion as ingestion


def feature_bytes(*, coordinates=(0, 0, 0), timestamp=1, magnitude=None, place=None):
    feature = {
        "type": "Feature",
        "id": "synthetic-event",
        "properties": {"time": timestamp, "mag": magnitude, "place": place},
        "geometry": {"type": "Point", "coordinates": list(coordinates)},
    }
    return json.dumps({"type": "FeatureCollection", "features": [feature]}).encode("utf-8")


@pytest.mark.parametrize("longitude", [-181, 181])
def test_longitude_outside_range_is_rejected(longitude):
    with pytest.raises(ingestion.CatalogValidationError, match="longitude"):
        ingestion.parse_catalog(feature_bytes(coordinates=(longitude, 0, 0)), "snapshot")


@pytest.mark.parametrize("latitude", [-91, 91])
def test_latitude_outside_range_is_rejected(latitude):
    with pytest.raises(ingestion.CatalogValidationError, match="latitude"):
        ingestion.parse_catalog(feature_bytes(coordinates=(0, latitude, 0)), "snapshot")


@pytest.mark.parametrize(
    "coordinates",
    [
        (float("nan"), 0, 0),
        (float("inf"), 0, 0),
        (0, float("-inf"), 0),
        (0, 0, float("nan")),
    ],
)
def test_non_finite_coordinates_are_rejected(coordinates):
    with pytest.raises(ingestion.CatalogValidationError):
        ingestion.parse_catalog(feature_bytes(coordinates=coordinates), "snapshot")


@pytest.mark.parametrize("timestamp", ["1794000000000", True, 1.5, None])
def test_invalid_timestamp_types_are_rejected(timestamp):
    with pytest.raises(ingestion.CatalogValidationError, match="integer Unix timestamp"):
        ingestion.parse_catalog(feature_bytes(timestamp=timestamp), "snapshot")


@pytest.mark.parametrize("magnitude", [True, "4.2", float("nan"), float("inf")])
def test_invalid_magnitude_values_are_rejected(magnitude):
    with pytest.raises(ingestion.CatalogValidationError):
        ingestion.parse_catalog(feature_bytes(magnitude=magnitude), "snapshot")


@pytest.mark.parametrize("place", [42, False, []])
def test_invalid_place_values_are_rejected(place):
    with pytest.raises(ingestion.CatalogValidationError, match="properties.place"):
        ingestion.parse_catalog(feature_bytes(place=place), "snapshot")


@pytest.mark.parametrize("constant", [b"NaN", b"Infinity", b"-Infinity"])
def test_non_standard_json_numeric_constants_are_rejected(constant):
    raw = b'{"type":"FeatureCollection","features":[],"unexpected":' + constant + b"}"
    with pytest.raises(ingestion.CatalogValidationError, match="non-standard JSON"):
        ingestion.parse_catalog(raw, "snapshot")


def test_invalid_utf8_is_rejected():
    with pytest.raises(ingestion.CatalogValidationError, match="UTF-8 JSON"):
        ingestion.parse_catalog(b"\xff\xfe", "snapshot")


def test_feature_must_be_a_geojson_feature():
    raw = b'{"type":"FeatureCollection","features":[{"type":"NotFeature"}]}'
    with pytest.raises(ingestion.CatalogValidationError, match="GeoJSON Feature"):
        ingestion.parse_catalog(raw, "snapshot")


def test_geometry_must_be_a_point():
    raw = b'''{"type":"FeatureCollection","features":[
      {"type":"Feature","id":"x","properties":{"time":1},
       "geometry":{"type":"LineString","coordinates":[]}}
    ]}'''
    with pytest.raises(ingestion.CatalogValidationError, match="GeoJSON Point"):
        ingestion.parse_catalog(raw, "snapshot")


def test_coordinates_must_have_exactly_three_values():
    with pytest.raises(ingestion.CatalogValidationError, match="three"):
        ingestion.parse_catalog(feature_bytes(coordinates=(1, 2)), "snapshot")


def test_event_id_must_be_non_empty():
    raw = b'''{"type":"FeatureCollection","features":[
      {"type":"Feature","id":"  ","properties":{"time":1},
       "geometry":{"type":"Point","coordinates":[0,0,0]}}
    ]}'''
    with pytest.raises(ingestion.CatalogValidationError, match="non-empty"):
        ingestion.parse_catalog(raw, "snapshot")


def test_request_metadata_is_recursively_immutable():
    metadata = {"filters": {"limit": 10}, "tags": ["one", "two"]}
    attempt = ingestion.create_retrieval_attempt(
        requested_url="https://example.invalid/query",
        request_parameters=metadata,
        request_headers=(("Accept", "application/json"),),
        started_at_utc=datetime(2026, 11, 1, tzinfo=timezone.utc),
        completed_at_utc=datetime(2026, 11, 1, 0, 0, 1, tzinfo=timezone.utc),
        outcome="response_received",
    )

    with pytest.raises(TypeError):
        attempt.request_parameters["new"] = "value"
    with pytest.raises(TypeError):
        attempt.request_parameters["filters"]["limit"] = 20
    assert attempt.request_parameters["tags"] == ("one", "two")


def test_attempt_requires_utc_aware_timestamps():
    with pytest.raises(ValueError, match="timezone-aware UTC"):
        ingestion.create_retrieval_attempt(
            requested_url="https://example.invalid",
            request_parameters={},
            request_headers=(),
            started_at_utc=datetime(2026, 11, 1),
            completed_at_utc=datetime(2026, 11, 1, tzinfo=timezone.utc),
            outcome="response_received",
        )


def test_attempt_rejects_non_utc_offset():
    local_offset = timezone(timedelta(hours=3))
    with pytest.raises(ValueError, match="timezone-aware UTC"):
        ingestion.create_retrieval_attempt(
            requested_url="https://example.invalid",
            request_parameters={},
            request_headers=(),
            started_at_utc=datetime(2026, 11, 1, tzinfo=local_offset),
            completed_at_utc=datetime(2026, 11, 1, 0, 0, 1, tzinfo=local_offset),
            outcome="response_received",
        )


def test_attempt_completion_cannot_precede_start():
    start = datetime(2026, 11, 1, 0, 0, 1, tzinfo=timezone.utc)
    finish = datetime(2026, 11, 1, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="cannot precede"):
        ingestion.create_retrieval_attempt(
            requested_url="https://example.invalid",
            request_parameters={},
            request_headers=(),
            started_at_utc=start,
            completed_at_utc=finish,
            outcome="response_received",
        )


def test_transport_failure_requires_error_type():
    with pytest.raises(ValueError, match="require error_type"):
        ingestion.create_retrieval_attempt(
            requested_url="https://example.invalid",
            request_parameters={},
            request_headers=(),
            started_at_utc=datetime(2026, 11, 1, tzinfo=timezone.utc),
            completed_at_utc=datetime(2026, 11, 1, 0, 0, 1, tzinfo=timezone.utc),
            outcome="timeout",
        )


def test_response_rejects_boolean_status_code():
    with pytest.raises(ValueError, match="HTTP status"):
        ingestion.capture_response(
            raw_bytes=b"",
            status_code=True,
            response_headers=(),
            retrieved_at_utc=datetime.now(timezone.utc),
            attempt_id="attempt",
        )


def test_sha256_requires_bytes():
    with pytest.raises(TypeError, match="must be bytes"):
        ingestion.calculate_sha256(bytearray(b"data"))


def test_diagnostic_prefix_cannot_claim_completeness():
    prefix = ingestion._diagnostic_prefix(
        body=b"0123456789",
        maximum_bytes=5,
        status_code=200,
        response_headers=(),
        retrieved_at_utc=datetime.now(timezone.utc),
        attempt_id="attempt",
    )

    assert prefix.prefix_bytes == b"01234"
    assert prefix.body_size_at_least_bytes == 6
    assert prefix.complete is False
    assert prefix.prefix_sha256 == ingestion.calculate_sha256(b"01234")


@pytest.mark.parametrize(
    "headers",
    [
        (("Bad\\rName", "value"),),
        (("Bad\\nName", "value"),),
        (("X-Test", "bad\\rvalue"),),
        (("X-Test", "bad\\nvalue"),),
    ],
)
def test_request_headers_reject_actual_carriage_returns_and_newlines(headers):
    with pytest.raises(ValueError, match="cannot contain newline characters"):
        ingestion.fetch_catalog(
            "https://example.invalid",
            request_headers=headers,
        )
