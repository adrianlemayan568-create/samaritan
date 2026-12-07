# Foundation Hardening — FH-01 Source Authorization

**Status:** Draft design for review  
**Target base:** `8caadc4e726948c2b5dfb8074071e03c2343e9e4`  
**Working branch:** `foundation-hardening`  
**Scope:** First production hardening slice; local imports only

## 1. Purpose

Introduce explicit, auditable authorization for evidence submitted under a registered source identity. Registration must not imply approval. The first supported collection scope is local import. Remote collection will use the same authorization model later, with a separately reviewed remote-collection scope and endpoint policy.

This change must not alter the meaning or validation rules of existing analytical contracts, the EvidenceSet model, correlation, hypothesis generation, proposition construction, criterion evaluation, or diagnosticity.

## 2. Current verified baseline

At the target commit:

- `Source` contains source ID, source type, name, creation time, and schema version.
- `Repository.register_source` inserts a source and rejects duplicate IDs.
- `IngestionService.ingest` accepts a caller-supplied source ID and receipt timestamp.
- The ingestion service validates and normalizes payloads, then persists observations; malformed payloads are quarantined.
- Observation and quarantine records have foreign keys to registered sources.
- The database schema is version 2 and the schema verifier compares the complete expected table, column, index, foreign-key, and SQL-definition sets.
- No source-approval lifecycle or authorization-decision history exists.
- Existing observation records do not identify an authorization decision.

The existing `Source` contract will remain unchanged in this slice.

## 3. Security and trust model

### 3.1 Initial operator model

The initial deployment assumes one trusted local human operator. Operator attribution is recorded, but is **not represented as cryptographically or independently authenticated identity**.

A label such as `local-operator` is attribution only. A caller executing arbitrary Python in the same process or under the same OS account is outside the protection offered by this application-level authorization model. Strong multi-user authentication is a later deployment concern.

### 3.2 Principals

Keep these concepts distinct:

- **Human operator:** the person who makes an authorization decision or initiates a local import.
- **Collection service:** a future machine principal used for on-demand and scheduled remote collection. It is not introduced by FH-01.
- **Source:** the claimed origin associated with evidence.
- **Authorization decision:** the recorded policy decision permitting or denying a defined activity.
- **Evidence receipt:** Samaritan's own recording of when evidence crossed its ingestion boundary.

A source identity, operator attribution, or checksum does not prove the factual origin or truth of an imported file.

### 3.3 Fail-closed legacy treatment

A source with no authorization decision is **pending review**. Existing registered sources are not automatically approved during migration. Historical observations remain readable and retain their existing source references, but no new observation may be accepted through the new ingestion boundary without a valid authorization decision.

This avoids silently granting authority to all sources that happened to be registered before FH-01.

## 4. Authorization lifecycle

The latest append-only decision determines the current authorization state:

- **No decision:** pending review; no collection is permitted.
- **Approved:** collection is permitted only for the scopes recorded in that decision.
- **Disabled:** collection is temporarily prohibited. A later explicit approval may restore it.
- **Revoked:** collection is prohibited. Reinstatement must require a separately reviewed, explicit operator action and a new auditable decision; it must never happen implicitly through import.

Registration and approval are separate operations. Importing data must never approve its source.

The initial supported scope is the stable identifier `local_import`. Remote retrieval, scheduling, and other scopes are intentionally unavailable until separately specified.

## 5. Persistence design proposal

Use two normalized, append-only tables rather than storing scopes as JSON:

### `source_authorization_decisions`

Each decision row records:

- `decision_sequence INTEGER PRIMARY KEY AUTOINCREMENT` — database-assigned ordering, independent of wall-clock time.
- `authorization_decision_id TEXT UNIQUE NOT NULL` — externally referenced UUID.
- `source_id TEXT NOT NULL` — foreign key to `sources`.
- `decision TEXT NOT NULL` — one of `approved`, `disabled`, or `revoked`.
- `decided_at TEXT NOT NULL` — timezone-aware UTC timestamp.
- `actor_type TEXT NOT NULL` and `actor_id TEXT NOT NULL` — attribution fields.
- `actor_assurance TEXT NOT NULL` — explicitly `unverified_local_attribution` for the initial single-operator deployment.
- `rationale TEXT NOT NULL` — non-empty explanation.
- `schema_version INTEGER NOT NULL`.

### `source_authorization_scopes`

Each row records one scope granted by one decision:

- `authorization_decision_id TEXT NOT NULL` — foreign key to the decision.
- `scope TEXT NOT NULL` — stable scope identifier.
- Composite primary key `(authorization_decision_id, scope)`.

An approved decision must have at least one scope. Disabled and revoked decisions must grant no scopes. Enforce these invariants in the contract/repository transaction and with database triggers where SQLite permits. The first implementation recognizes only `local_import`; unknown scopes must be rejected rather than silently accepted.

Updates and deletes must be rejected through configured SQLite connections for both tables. Repository APIs expose decision history and current state without rewriting earlier decisions. Latest state is the row with greatest `decision_sequence`, not the greatest timestamp.

### Observation linkage

Add nullable `authorization_decision_id` to `observations`:

- Existing historical observations retain NULL because their historical authorization cannot be reconstructed.
- Every newly accepted observation must reference the exact decision that permitted it.
- A database insert trigger must reject a new observation if the referenced decision does not belong to the same source, is not the latest decision for that source, is not approved, or lacks the `local_import` scope.
- The repository must check authorization and insert the observation in one write transaction. The database trigger is the final persistence-boundary guard against check/use races and direct repository bypass.
- The nullable column is a migration compatibility measure, not permission for new unlinked observations.

This design avoids depending on SQLite JSON extensions for scope enforcement. The exact migration and trigger syntax must be tested against the SQLite version available on the IBM.

## 6. Ingestion behaviour

Authorization must be checked before payload parsing and before ordinary malformed-payload quarantine.

- Approved source + `local_import` scope: payload validation may proceed.
- Pending, disabled, or revoked source: reject before parsing; do not create an accepted observation or a malformed-payload quarantine record.
- Approved source without the required scope: reject before parsing.
- Unknown source: reject as an authorization/source-registration failure; do not misclassify it as malformed telemetry.
- Database or persistence failures continue to propagate and must not be relabelled as payload-validation failures.
- The exact decision ID used is persisted with the accepted observation.

The current caller-supplied `received_at` is not independently trustworthy. FH-01 must not claim to solve receipt-time authenticity. A separate FH-02 change will establish collector/ingestion-boundary receipt time and distinguish it from source event time.

## 7. Migration requirements

Advance the database schema from version 2 to version 3.

Migration must:

1. Create both authorization tables, their indexes, foreign keys, and append-only/invariant triggers.
2. Add the nullable authorization-decision reference to observations.
3. Preserve all existing source, observation, quarantine, entity, event, relationship, and EvidenceSet rows.
4. Leave legacy observations unlinked rather than inventing authorization provenance.
5. Leave all existing sources without decisions pending review.
6. Update required table/column/index/foreign-key/SQL-definition verification.
7. Run atomically; a failed migration must leave the prior database usable at schema version 2.
8. Continue to reject unknown schema versions and unrecognized pre-existing structures.

The version-1-to-version-2 migration must continue to work, including a version-1 database migrated through version 2 to version 3.

## 8. Required acceptance tests

### Contract and decision history
- Invalid source IDs, decision IDs, timestamps, state values, scopes, actor attribution, and empty rationales are rejected.
- Registration alone leaves a source pending.
- Approval creates a new decision without mutating registration.
- Disable and revoke append decisions; earlier decisions remain retrievable.
- Disabled sources can only be restored by an explicit new approval.
- Revoked-source reinstatement follows an explicit reviewed path; no import operation can reinstate it.
- Decision ordering remains deterministic when timestamps are equal or move backwards.
- Approved decisions require at least one recognized scope; disabled/revoked decisions grant none.

### Ingestion boundary
- Approved source with `local_import` scope can submit valid evidence.
- Pending, disabled, and revoked sources cannot submit accepted evidence.
- Approved source without `local_import` scope cannot submit accepted evidence.
- Unknown sources cannot submit accepted evidence.
- Authorization rejection does not create a malformed-payload quarantine record.
- Malformed payload from an authorized source continues to be quarantined.
- Accepted observation records the exact decision ID.
- A decision revoked or disabled between an initial check and persistence cannot authorize a later insert.
- Direct repository insertion cannot bypass the authorization linkage requirement for new observations.
- Historical observations without decision IDs remain readable.

### Migration and integrity
- Fresh initialization creates schema version 3.
- Version 2 migrates to 3 without data loss.
- Version 1 migrates through version 2 to 3 without data loss.
- Failed migration rolls back cleanly.
- Schema verifier detects missing or altered authorization objects.
- Append-only triggers reject update and delete attempts.
- Foreign-key and SQLite integrity checks pass.

### Regression
- Existing ingestion, repository, database, E001–E003, and complete production test suites continue to pass after fixtures are updated to explicitly authorize sources.
- Existing analytical contracts and outcomes remain unchanged.

## 9. Explicit non-goals

FH-01 does not implement:

- Remote HTTP collection or endpoint/hostname authorization.
- Scheduled collection or a background daemon.
- Multi-user authentication, passwords, roles, or cryptographic operator identity.
- Proof that a locally imported file originated from its claimed source.
- Cryptographically tamper-proof storage against an administrator with direct filesystem access.
- Raw-byte remote response storage or parser reproducibility; these belong to FH-02/FH-03.
- AI model integration or autonomous execution.

## 10. Review decisions

The working defaults are:

1. **Revocation:** an explicit, separately reviewed reinstatement may be recorded against the same source ID, but it must be a new decision with a mandatory rationale. Import itself can never reinstate a source.
2. **Authorization-attempt records:** defer attempt-level records to FH-02 so one coherent acquisition-attempt model covers local and remote collection. FH-01 records authorization decisions and links accepted observations to them.
3. **Extensibility:** use normal subclass-compatible boundaries (`isinstance` where type validation is required); do not use exact-type checks merely to block custom repository/database subclasses. Persistence invariants must still hold for supported implementations.

No production code changes are specified by this draft. Implementation follows review of these invariants and the migration plan.
