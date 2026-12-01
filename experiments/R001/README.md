# R001 — USGS Earthquake Catalog Ingestion

## Status

Reconstruction from the previously approved R001 specification. The original untracked working files were not recovered from the restored IBM or the searched temporary locations. This branch therefore contains newly reconstructed work, not a recovery of the original files.

## Experiment identity

- Experiment: R001
- Source: USGS Earthquake Catalog
- Interface: FDSN Event Web Service
- Endpoint: https://earthquake.usgs.gov/fdsnws/event/1/query
- Format: GeoJSON
- Request method: GET
- Approved UTC interval: 2026-11-01T00:00:00 through 2026-11-08T00:00:00
- Ordering: time-asc
- Result limit: 10

The limit selects the earliest ten matching records, not a representative sample of the entire interval. Any conclusions are subject to this selection bias.

## Scope and isolation

R001 is an isolated experiment under `experiments/R001/`. It does not modify production application modules, production schemas, or production ingestion behavior. Its tests use synthetic fixtures and do not make live network requests. A live USGS request is a separate, explicitly invoked validation step.

The experiment uses Python's standard library for HTTP, JSON, and SQLite handling. Its database is separate from the production Samaritan database and is ignored by Git (`*.db`, `*.sqlite`, and `*.sqlite3`). No production database or schema is used.

## Retrieval contract

- One HTTP request attempt per invocation; no automatic retries.
- Every completed execution records a retrieval-attempt record.
- An attempt records method, exact request URL, query parameters, application-level request headers, UTC-aware start and completion times, outcome, and any transport error.
- HTTP responses are retained regardless of status, including 3xx, 4xx, and 5xx responses.
- Redirects are not automatically followed.
- Response headers are stored as ordered name/value pairs so repeated header names are not collapsed.
- The exact response body bytes are hashed with SHA-256 before decoding or parsing.
- Malformed HTTP 200 bodies remain captured; parsing is a separate operation.
- HTTP 204 is classified as an empty response, not malformed GeoJSON.
- Timeout and connection failures produce attempt records without fabricated response snapshots.
- Complete response bodies are limited to 5 MiB. If more than 5 MiB is read, only the first 5 MiB are retained as a diagnostic prefix. The prefix is marked incomplete, has its own prefix hash, and cannot be parsed as a complete snapshot. The recorded body size is a lower bound, not an invented exact size.
- No retry, silent truncation, overwrite, or substitution of a diagnostic prefix for a complete snapshot is permitted.

## Normalization

Each GeoJSON feature is validated before becoming a `NormalizedEvent`:

- Event ID from `Feature.id`.
- Occurrence time from `properties.time`, retained as Unix milliseconds.
- Magnitude and place remain nullable when absent or null.
- Coordinates are read in GeoJSON order: longitude, latitude, depth in kilometres.
- Original numeric values and units are retained; no unsupported precision or interpretation is added.
- Duplicate event IDs within one catalog are rejected.
- Every normalized event retains the source snapshot ID.

## Experimental SQLite persistence

The isolated persistence layer is implemented in `src/r001_storage.py` and uses exactly five tables:

1. `retrieval_attempts` — one record for every completed retrieval attempt.
2. `response_snapshots` — complete response bodies stored as SQLite BLOBs with their exact-byte SHA-256 digests.
3. `diagnostic_prefixes` — bounded, explicitly incomplete prefixes for oversized responses.
4. `parsing_results` — separate records for each parse execution against a captured snapshot.
5. `normalized_events` — parsed records linked to both their parsing result and source snapshot.

Foreign keys are enabled. Database triggers reject updates and deletes on all five evidence tables; recursive triggers are enabled so `INSERT OR REPLACE` cannot silently bypass the delete guard through the repository's configured connections. Retrieval attempts and their corresponding response evidence are written in one transaction. Each parse execution and its normalized events are also written transactionally.

These controls provide append-only behavior through the experiment's configured SQLite connections. They are not tamper-proof storage: someone with direct filesystem/database-administration access could alter the database or its schema. The database is experimental evidence storage, not a cryptographically immutable archive.

The persistence layer has synthetic tests in `tests/test_r001_persistence.py`. These tests have been authored but have **not yet been executed on the IBM**.

## Interpretation limits

A USGS catalog identifier identifies a catalog record. It does not, by itself, prove a distinct physical occurrence, independent confirmation, measurement correctness, completeness, causation, or any wider real-world conclusion. R001 ingests and preserves source records; it does not infer independence or causal relationships.

Synthetic fixtures validate parser and integrity behavior. They are not evidence that the live provider was contacted or that the provider's measurements are correct.

## Implementation and verification status

The ingestion source, storage source, acceptance tests, integrity tests, and persistence tests in this directory are reconstructed from the approved specification. They have not yet been executed on the IBM. The next verification step is to run the experiment tests explicitly:

```bash
PYTHONPATH=experiments/R001/src python -m pytest -q experiments/R001/tests/
```

The repository's default pytest configuration only discovers `tests/`, so the isolated R001 tests must be invoked explicitly. No test result is claimed until the tests are actually run.

The live USGS request must be performed separately and its exact response bytes, request metadata, retrieval timestamp, status, headers, and checksum retained.
