# Gate 0.6.3.2 — Final design-closure contract

**Authority:** This is the single authoritative closure layer, amended by §9 for the latest independent reassessment. §9 controls over earlier inconsistent wording.
**Status:** Normative design amendment only. Runtime prototype and implementation acceptance remain outstanding.
**Scope:** H-01–H-04 and M-01–M-04.
**Precedence:** This document and §9 supersede conflicting D-02.1/D-02.2, D-07, D-09 and D-10 wording for the subjects expressly covered. Unaffected D-05/D-06 requirements remain in force.
**Artifacts:** schemas/gate-0.6.3.2/lock-order.v1.json, lock-concurrency-fixtures.v1.json, audit-registry-v2.schema.json and fixture-catalog.v1.json.

## 0. Binding decisions

1. There is one complete global lock order in §1. No document-specific prefix or alternative order is permitted.
2. The only permitted D-07 registration design is a customer-controlled authentication broker integrated with a trusted PostgreSQL authentication extension. An application-callable registration function and broker-only post-login SQL registration are prohibited.
3. Every new D-02.1 or D-07 authority-changing mutation MUST emit registry-v2 mutation events. Registry v1 remains read-only for historical verification and explicitly classified legacy informational events; it MUST NOT be used for new authority mutations.
4. Registry, event-envelope, mutation-envelope, manifest and event-payload versions are distinct tokens and are carried explicitly. No verifier may infer one version from another.
5. Commit timestamps are captured from PostgreSQL WAL commit records through a durable logical-decoding slot. track_commit_timestamp and pg_xact_commit_timestamp() are not the durability mechanism.
6. Incident disposition never clears a quarantined stream. Recovery always uses a new stream identity and contract.
7. Rollback-request v2 remains unchanged. Its dataset descriptor digest is verified from the immutable registry record bound by object ID and immutable version ID; it is not added to the closed request envelope.
8. Schema-defined absence is explicit JSON null or a closed enum sentinel. Omitted fields are never interpreted as absence.

## 1. H-01 — One complete global lock hierarchy

### 1.1 Normative hierarchy

Every transaction changing or authorizing governed state MUST acquire locks in this order. This list is complete; references to remaining D-02 locks are not normative.

| Rank | Lock class | Row ordering within class |
|---:|---|---|
| 0 | Protected login-binding rows | login_binding_id UUID bytes ascending |
| 1 | Protected identity-mapping rows | mapping_id UUID bytes ascending |
| 2 | Session-registration and epoch rows | registration UUID, then backend identity tuple |
| 3 | Tenant/business-unit scope mutex rows | tenant UUID bytes, then BU UUID bytes |
| 4 | Risk-acceptance rows | risk-acceptance UUID, then version |
| 5 | Accountable-role assignment rows | role-assignment UUID |
| 6 | Verifier-identity trust rows | verifier identity UUID |
| 7 | Verifier-key trust rows | verifier key ID byte order |
| 8 | Publisher-key trust rows | publisher key ID byte order |
| 9 | Promotion/rollback policy rows | policy UUID, then version |
| 10 | Evidence registry and quarantine rows | object type, object UUID, immutable version UUID |
| 11 | Candidate rows | candidate UUID bytes ascending |
| 12 | Governed request rows | request UUID bytes ascending |
| 13 | Approval-grant rows | grant UUID bytes ascending |
| 14 | Approval-decision rows | approval UUID bytes ascending |
| 15 | Release and active-release-pointer rows | release UUID bytes ascending; pointer last |
| 16 | Anchor-contract and stream-condition rows | contract UUID, stream UUID |
| 17 | Audit-chain-head rows | tenant UUID, BU UUID; global chain last |
| 18 | Mutation-manifest idempotency row | mutation UUID bytes ascending |
| 19 | Transactional outbox rows | stream UUID, sequence, event UUID |

Ranks 0–2 are acquired FOR UPDATE for lifecycle mutations and FOR SHARE for authorization reads. Scope mutexes at rank 3 are FOR UPDATE. Each later class uses FOR SHARE for read/eligibility and FOR UPDATE for mutation, except immutable approval decisions, which are never updated. Outbox rows are inserted only after all authority locks; workers do not hold source-transaction locks.

The immutable commit-time ledger is written by a separate WAL-decoder transaction and is not locked by a source transaction. A governed operation reads a committed ledger snapshot only after acquiring the anchor-contract/stream lock at rank 16.

### 1.2 D-02.2 supersession

The former D-02.2 scope-mutex-first order is expressly superseded. Ranks 0–2 are mandatory identity bootstrap locks; rank 3 is the first scope lock. No function may acquire a scope mutex and subsequently acquire a login-binding, mapping or session-registration lock.

Resolve authenticated identity and all mapping-derived scopes while ranks 0–2 are held. Then acquire every affected scope mutex in canonical order before any rank-4-or-later lock.

### 1.3 Implicit locks and execution rules

- Before writes, pre-lock every referenced parent row and every row a foreign-key check, trigger, cascade or deferred constraint can lock, at its assigned rank. Foreign-key KEY SHARE locks count in that class.
- Triggers and RLS policy functions MUST NOT acquire locks outside this hierarchy. Triggers may validate already-locked rows but may not initiate another lock sequence. RLS predicates are side-effect-free and acquire no locks.
- Privileged writes pass through reviewed functions using one shared lock-acquisition routine. Direct DML, ad-hoc advisory locks, dynamic lock order and trigger-driven cross-scope writes are prohibited.
- Multi-scope mutations lock all identity rows first, then all scope mutexes in canonical byte order, then each later class in rank order. Do not interleave classes by scope.
- No application or worker transaction may hold rank 16 or later and call an authority function requiring ranks 0–15.
- DDL/catalog locks are outside the online protocol. Migrations run in a maintenance window with governed writes disabled.
- Deadlock/serialization failure aborts the complete transaction. A bounded retry restarts at rank 0 and repeats authentication, epoch and eligibility checks.

The machine-readable rank map is normative. Independent acceptance requires two-session race/deadlock fixtures for mapping reassignment versus approval/promotion and disablement versus grant use, including FK, trigger, RLS and multi-scope paths.

## 2. H-02 — Trusted fresh-authentication registration protocol

### 2.1 Selected mechanism

The only acceptable path is a customer-controlled authentication broker plus a trusted PostgreSQL authentication extension. The extension validates the assertion during authentication and retains a backend-local, non-SQL-mutable pending-authentication context. A trusted pre-execution hook then materializes the protected registration before the first user SQL command is allowed to execute. No SQL-callable registration API exists for application, runtime, verifier, approver or broker roles. The broker MUST NOT authenticate a user and then ask that user's SQL session to call a registration function.

The broker creates one dedicated physical PostgreSQL backend per authenticated principal session. Transaction pooling is prohibited. Session pooling is permitted only while the same authenticated client remains bound to the same physical backend; a backend is never reassigned to another principal.

### 2.2 Fresh authentication and signed assertion

For every new backend, the broker MUST validate a fresh upstream IdP assertion: signature, exact issuer, audience, subject, iat/nbf/exp, unique jti, auth_time, required MFA/authentication context and current revocation status. auth_time MUST be later than the login binding's most recent re-enable/credential-rotation time. Token refresh or cached broker session is not fresh authentication.

The broker resolves exactly one active protected mapping and current mapping version, login epoch, credential generation and canonical human principal. During the PostgreSQL authentication exchange, the trusted extension supplies a server-generated single-use challenge bound to the new backend's server-observed database OID, role OID, PID and backend start time.

The broker signs a closed assertion containing exactly: assertion_schema, issuer, audience_cluster_id, database_oid, role_oid, backend_pid, backend_start, server_challenge, assertion_jti, idp_issuer, idp_subject, idp_jti, login_binding_id, mapping_id, mapping_version, login_epoch, credential_generation, authn_generation, auth_time, issued_at, expires_at and broker_key_id.

Assertion lifetime is at most 30 seconds. It is bound to one PostgreSQL cluster and one backend. Signature is Ed25519 over RFC 8785 canonical UTF-8 bytes with domain prefix CEPHAS-POWEROPS-SESSION-REGISTRATION-V1 followed by 0x00. Broker keys are customer-controlled, versioned and pinned in extension configuration. Unknown, expired or revoked keys fail authentication.

### 2.3 Extension verification and atomic one-time consumption

During authentication completion, the extension independently derives live database OID, SESSION_USER role OID, PID and backend start from PostgreSQL server state. It verifies exact equality with the assertion and verifies the challenge is outstanding, unexpired and issued for this backend. It stores the verified assertion only in backend-local extension memory; it MUST NOT expose or accept that context through GUCs, startup parameters, temporary tables or caller-controlled SQL arguments.

Before the first user SQL command executes, an extension-owned pre-execution hook covering both executor and utility-command paths MUST run one protected registration transaction in the same transaction context as that first command:
- locks login binding and mapping at ranks 0–1 and session/epoch state at rank 2;
- rechecks active status, current login epoch, mapping version and credential generation;
- inserts assertion_jti and idp_jti into protected replay tables with unique constraints;
- inserts exactly one active session-registration row;
- commits replay consumption and registration atomically with the first command.

No user command may execute if the hook cannot complete the registration write. If the first command's transaction aborts, the registration and replay inserts roll back together; the backend-local assertion remains bound to that same backend only and the hook may retry on a later command after rechecking current epochs. It cannot be transferred to another backend or re-issued to an already authenticated backend. If validation, a unique constraint, insert or commit fails, the command is rejected and the extension terminates the backend. Failed registration MUST NOT leave a reusable assertion or active registration.

The session-registration key is database_oid, role_oid, backend_pid, backend_start and session_nonce. A separate partial unique constraint MUST enforce at most one active registration for database_oid, role_oid, backend_pid and backend_start regardless of nonce. Unique constraints also cover assertion_jti and (idp_issuer,idp_jti) for the replay-retention window.

### 2.4 Freshness, lifecycle and governed-operation checks

- An existing backend can never obtain a new assertion for itself. Assertions are issued only during creation of a new physical backend after fresh upstream authentication.
- Reject auth_time predating re-enablement, credential rotation, IdP revocation cutoff or latest required step-up.
- Every governed operation compares captured login epoch and mapping version with current protected rows under ranks 0–2 and checks exact live backend identity and active registration.
- Disablement increments login epoch and/or mapping version before commit; that commit is the revocation linearization point.
- Re-enablement increments login epoch again and requires credential rotation or independently approved revalidation plus new upstream authentication. Old registrations and grants never reactivate.
- Disconnect, termination, restart, role change, mapping reassignment, credential refresh, authn-generation change or broker revocation retires registration.
- PID reuse cannot match because backend start and nonce are bound. An old backend cannot re-register after re-enablement because registration is possible only during a new authentication handshake for a new backend.
- If the PostgreSQL 16 extension cannot demonstrate trusted assertion validation, atomic replay consumption and active-backend uniqueness, the gate remains rejected. There is no fallback to application-callable SQL registration.

Required tests: valid, expired, wrong-cluster/database/role/PID/backend-start, challenge replay, assertion-JTI replay, IdP-JTI replay, wrong issuer/subject, stale auth_time, old credential generation, revoked IdP token, revoked broker key, mapping/epoch race, concurrent duplicate assertion, first-command hook on SELECT and utility commands, first-command transaction abort/retry, failed registration commit, backend termination, PID reuse and attempted registration from an already authenticated stale backend. The last test must prove no SQL-callable stale-session path exists. The PostgreSQL 16 prototype must demonstrate that the chosen pre-execution hooks can enforce this ordering without permitting a command to run before registration.

## 3. H-03 / M-02 / M-04 — Complete authority mutation registry v2

### 3.1 Version hierarchy and verifier selection

| Layer | Exact token | Meaning |
|---|---|---|
| Registry | cephas.powerops.audit-payload-registry.v2 | Catalogue of event schemas and mutation mappings |
| Event envelope | cephas.powerops.audit-event-envelope.v2 | Common outer event structure |
| Mutation envelope | cephas.powerops.mutation.v1 | Mutation identity and ordering semantics |
| Mutation manifest | cephas.powerops.mutation-manifest.v1 | Canonical immutable before/after manifest |
| Event payload | One cephas.powerops.audit-payload.*.v2 token per event | Event-specific closed fields |

Every event carries registry_token, registry_version, event_envelope_schema_token, mutation_schema_version, manifest_schema_token, event_payload_schema_token, event_type and mutation_type. The verifier selects registry by registry_token plus registry_version, then validates envelope token, manifest token, mutation/event mapping and exact payload token. Unknown combinations fail closed.

Registry v1 and its payloads remain byte-for-byte frozen and verify historical v1 records only, plus explicitly classified legacy informational records. Every new mutation changing, granting, revoking, superseding, quarantining, approving, executing or expanding authority uses registry v2. A v1 event cannot satisfy a v2 mutation's expected event set.

### 3.2 Complete mutation coverage

The registry is exhaustive for D-02.1 and D-07 authority objects. Any unlisted authority mutation is blocked pending a new independently reviewed registry version.

| Mutation type(s) | Event type(s) |
|---|---|
| verifier_identity.created / activated / changed / suspended / disabled / revoked | trust.verifier-identity-created / activated / changed / suspended / disabled / revoked |
| verifier_key.activated / expired / revoked / compromised | trust.verifier-key-activated / expired / revoked / compromised |
| publisher_key.activated / expired / revoked / compromised | trust.publisher-key-activated / expired / revoked / compromised |
| risk_acceptance.created / amended / expired / revoked / superseded | risk.risk-acceptance-created / amended / expired / revoked / superseded |
| accountable_role.appointed / replaced / removed | authority.accountable-role-appointed / replaced / removed |
| evidence.registered / quarantined / released / superseded / reverified | evidence.registered / quarantined / released / superseded / reverified |
| promotion_policy.activated / retired | policy.promotion-policy-activated / retired |
| approval_grant.created / activated / changed / revoked / expired | Existing five approval.grant-* v2 events |
| approval.recorded / invalidated | approval.decision-recorded / invalidated |
| login_binding.disabled / reenabled | Existing two identity.login-binding-* v2 events |
| identity_mapping.created / changed / disabled / reassigned | Existing four identity.mapping-* v2 events |
| promotion_request.created / approved / invalidated / executed | governed-request.promotion-created / approved / invalidated; release.promoted |
| rollback_request.created / approved / invalidated / executed | governed-request.rollback-created / approved / invalidated; release.rolled-back |
| security_incident.quarantined / reconciled | Existing two security.incident-* v2 events |
| anchor_contract.activated / retired | anchor.contract-activated / retired |

Each atomic mutation emits exactly one event per distinct affected scope key. The manifest enumerates the complete scope-to-event-type set before writes. Multi-scope order is tenant UUID bytes then BU UUID bytes. mutation_event_index is contiguous from zero; mutation_event_count equals the manifest expected count. A verifier rejects missing, duplicate, extra, reordered, wrong-scope, wrong-event-type or wrong-payload-token events.

A trust/key/policy mutation affecting multiple scopes enumerates every affected tenant/BU. If a control-plane mutation affects no tenant/BU, it emits exactly one separately chained global event with scope_kind=global and tenant_id=null and business_unit_id=null. Tenant events use scope_kind=tenant_business_unit and both UUIDs non-null. No mutation has an empty expected event set.

### 3.3 Absence and state-transition semantics

The companion JSON Schema file is closed: additionalProperties is false at every object level. Every field is required unless its schema explicitly permits null.

- Creation has prior_version=null and prior_state_sha256=null; resulting version/digest is mandatory.
- Existing-object mutation has non-null prior/resulting versions/digests and resulting version greater than prior.
- Nullable prior status is allowed only for creation and is exactly null, never omitted or empty.
- expires_at=null means explicitly non-expiring, only where policy permits it.
- session_termination_state is one of not_required, no_active_sessions, pending, completed or failed. affected_session_count=0 requires no_active_sessions or not_required; a positive count forbids those two values.
- incident_id=null is allowed only when no incident was opened; otherwise it references an immutable incident.
- Session/request/object counts are non-negative integers backed by a deterministic query snapshot digest in the manifest.
- identity.mapping-created requires prior_mapping_version=null, prior_status=null and resulting_mapping_version=1. Other mapping events require non-null prior version/status.
- approval.grant-created requires prior_grant_version=null, prior_status=null, resulting_grant_version=1 and status=pending. expires_at=null is non-expiring only under explicit policy.
- A no-active-session disablement uses session_termination_state=no_active_sessions, never omission.
- For security.incident-reconciled, if prior_stream_condition=quarantined then resulting_stream_condition MUST equal quarantined. Recovery uses a new contract and stream ID.

Grant creation is absent -> pending only. Activation is pending -> active only. Change is active -> active or pending -> pending unless a separate activation event is emitted. Revocation is pending/active -> revoked. Expiry is pending/active -> expired only after expiry time. No transition leaves revoked/expired; re-grant creates a new grant ID.

Approval decisions are immutable and bind one exact request version/digest and grant ID/version. Correction requires a separate invalidation event and a new approval ID; no row is overwritten. Promotion/rollback request transitions are draft -> submitted -> approved -> executed, or a non-executed state -> invalidated. Execution creates a new release transition and never mutates historical release bytes or reactivates an old row.

### 3.4 Manifest and atomicity

The manifest schema token is cephas.powerops.mutation-manifest.v1; the common mutation token is cephas.powerops.mutation.v1. The manifest contains exact mutation/operation IDs, mutation type, actor principal/login binding/mapping version, reason, canonical creation time, complete affected mapping IDs, scope keys, typed immutable object references, changed-object prior/resulting versions and digests, expected event list and event count.

Manifest bytes are RFC 8785 canonical UTF-8 without BOM or trailing newline. Its digest is SHA-256 of those bytes. The event envelope carries registry token/version explicitly; the manifest token is not a registry token. One transaction writes changed rows, immutable manifest, all scope-chain events, chain-head updates and transactional outbox rows. Any failure rolls back the complete mutation. The outbox worker cannot asynchronously repair a missing authority event.

The companion registry JSON Schema contains the common envelope, manifest and all 55 event-specific v2 payload schemas. The fixture catalog contains 55 positive event payloads, 278 exact negative payload variants, mutation-reconstruction negative scenarios, and a 1,404-byte canonical mutation-manifest golden fixture with SHA-256 6eaa3b02ca572028fc70a71defeeb5014ccd64271bc0d2fa6b25f5b7e2e63ea5. An author-side JSON parse and fixture-structure preflight found zero structural errors; this is not a substitute for a standards-compliant JSON Schema validator, two independent canonicalizers/verifiers or PostgreSQL concurrency/recovery tests. A row is not implementation-closed until those independent tests pass.

## 4. H-04 — Durable PostgreSQL commit-time ledger from WAL

### 4.1 Superseded mechanism

track_commit_timestamp and pg_xact_commit_timestamp() are not sufficient durability mechanisms because commit timestamp metadata may be truncated. They are not authoritative inputs to the unanchored-window calculation.

### 4.2 WAL capture protocol

The customer PostgreSQL deployment MUST provide logical decoding through a persistent logical replication slot and a decoder/output plugin exposing the actual WAL commit-record timestamp, commit LSN, transaction ID and committed event/outbox rows. PostgreSQL logical replication Begin metadata carries commit timestamp and transaction identity; the selected plugin MUST preserve these values without substituting worker or insertion timestamps.

Every transactional audit/outbox row stores immutable event UUID, full transaction ID xid8 captured in the source transaction, expected low 32-bit WAL xid, exact scope/stream/sequence and event digest, source database system identifier and timeline identity. The decoder correlates committed WAL rows to event UUID and xid8, and rejects mismatched WAL xid, xid8 low bits, event identity, system identifier or timeline.

### 4.3 Durable ledger and slot-ack ordering

The decoder writes an immutable commit-time ledger row to a separately protected durable ledger store containing event UUID, source system identifier, timeline, full xid8, WAL xid, commit LSN, commit timestamp, scope, stream, sequence, event digest, decoder version and ledger insertion identity.

Required order:
1. Decode source WAL commit record and exact event/outbox rows.
2. Validate transaction/event identity and obtain timestamp from the WAL commit record.
3. Commit immutable ledger row to durable ledger store.
4. Read back and verify committed ledger row and unique key/digest.
5. Only then advance logical slot confirmed_flush_lsn / acknowledge source WAL.

Never acknowledge or advance the slot before ledger commit and read-back verification. Crash after step 3 but before step 5 is idempotently replayed against the same event key and commit tuple. Crash before step 3 replays retained WAL. No worker clock or later timestamp can substitute.

### 4.4 WAL retention, crash recovery and truncation

The logical slot restart LSN pins required WAL until ledger acknowledgement. Monitor slot lag, retained WAL volume, disk headroom and decoder health. If the ledger cannot keep pace or the WAL safety threshold is reached, governed approvals/promotions/rollbacks fail closed before required WAL can be lost. Do not advance the slot to restore disk space while unledgered events exist.

Restart replays from the last acknowledged slot position. Commit-timestamp metadata truncation is irrelevant while the WAL commit record remains retained and decoded. Wraparound uses stored full xid8, source system identifier, timeline and commit LSN; 32-bit xid is only a correlation component. Ledger uniqueness includes source system identifier + timeline + commit LSN + event UUID.

Backups preserve durable ledger and logical-slot restart/ack position. WAL archives needed to replay unledgered commits are retained for the backup/restore horizon. Restore reconciles each event/outbox row against immutable ledger entry and source timeline; it never generates a new timestamp for an old event.

If original WAL or ledger entry is unavailable, original commit time is unknown. The stream remains unanchored and authority-expanding operations fail closed. No restore, insertion, worker, current or provider timestamp may be substituted. Recovery requires a separately approved new stream/contract with continuity evidence. Loss of all original WAL before ledger capture is an unrecoverable integrity incident, not permission to fabricate a timestamp.

## 5. M-01 — Terminal quarantine

Incident reconciliation changes incident disposition only. It MUST NOT change old stream condition from quarantined to healthy, pending or any other value. For a quarantined prior stream, security.incident-reconciled encodes prior_stream_condition=quarantined and resulting_stream_condition=quarantined. A new stream identity and contract is the only recovery path. Historical per-event verification facts remain unchanged.

## 6. M-03 — Dataset descriptor digest without changing rollback v2

Rollback-request v2 remains frozen and binds target_dataset_snapshot_object_id and target_dataset_snapshot_object_version_id, raw byte length and raw dataset SHA-256.

The protected immutable dataset registry stores object ID/version, exact canonical descriptor bytes (RFC 8785 UTF-8, no BOM/trailing newline), descriptor schema token, descriptor SHA-256, raw stored byte length and digest, and tenant/BU/candidate/model bindings.

At creation, approval and execution, retrieve the exact registry record by request-bound object ID/version, recompute descriptor digest from retained canonical descriptor bytes, verify descriptor schema and every request-bound field, and independently hash exact raw dataset bytes. The descriptor digest is therefore obtained through the immutable version-bound registry record; it is not a missing request field and MUST NOT be added to rollback-request v2. Missing bytes/version or digest mismatch invalidates the request and denies execution.

## 7. Independent acceptance evidence

| Finding | Closure artifact | Evidence required before acceptance |
|---|---|---|
| H-01 | §1 and lock-order JSON | Two-session lock/race/deadlock tests including FK, trigger, RLS and multi-scope paths |
| H-02 | §2 | PostgreSQL 16 extension/broker prototype, one-time assertion/replay tests, partial unique active-backend constraint and stale-backend denial |
| H-03 | §3 and audit schemas | Complete D-02.1/D-07 matrix, exact schema selection, positive/negative fixtures, two independent reconstructions |
| H-04 | §4 | WAL decoder/slot/ledger crash-replay, no-ack-before-ledger proof, restart, wraparound, WAL archive and restore tests |
| M-01 | §5 | Attempted quarantine-clearing transition rejected |
| M-02 | Schema and fixture artifacts | All schemas parse and fixtures pass/fail as labelled |
| M-03 | §6 | Descriptor digest independently reproduced from immutable bytes at all lifecycle points |
| M-04 | §3.3–3.4 | Null/absence and state-transition fixtures for every event |

No finding is accepted by author declaration. These documents and static fixtures define the contract only. Implementation evidence and independent review remain separate.

## 8. Governance

Documentation-only design closure. No PostgreSQL extension, broker, schema, migration, role/privilege change, serializer, audit writer, WAL decoder, ledger, outbox worker, external anchor provider or production deployment is implemented or authorized.

PR #20 MUST remain Draft, open and unmerged. Synthetic-data-first, customer-hosted/customer-controlled, advisory-only PoV boundaries remain unchanged. No live IBEDC telemetry, SCADA/ADMS/DMS control, switching, dispatch, meter commands, billing adjustments/refunds, journal postings or automatic production model deployment is authorized. F-03/F-05 and production certification remain open pending separate implementation and independent acceptance gates.


## 9. Reassessment remediation — binding amendments

This section is a normative amendment responding to the independent rejection of commit `eefae3b4903633ba618e412e99a310aae1045796`. It controls over earlier inconsistent statements in this file and D-02.1/D-02.2 only for the subjects expressly amended below. It does not claim runtime proof.

### 9.1 F-01 — Protocol-complete execution gate (PostgreSQL 16)

The earlier extension-only proposal is withdrawn as insufficient. ExecutorStart and ProcessUtility hooks are defence-in-depth, not the sole enforcement boundary. The supported target is a customer-maintained, source-pinned PostgreSQL 16 server build carrying a reviewed CEPHAS protocol/authentication patch. An unpatched stock PostgreSQL 16 server is not a supported governed deployment for this control.

The patch MUST gate every execution-bearing frontend protocol path before user code runs:
- Simple Query (`Q`): registration gate inside the command transaction before parsing/executing the first statement.
- Extended Query Execute (`E`): registration gate after the portal execution transaction has begun and before portal execution.
- Function Call (`F`): registration gate in the direct FunctionCall handler before function OID lookup/invocation; a first-message FunctionCall MUST be rejected unless registration can be committed atomically with that call.
- Utility statements, including DDL and COPY command setup, remain covered by the Q/E execution gate and ProcessUtility defence-in-depth. COPY data messages cannot initiate a command without the already-gated Q/E command.

The protocol dispatcher MUST fail closed for any execution-bearing message type not explicitly enumerated in the reviewed patch. ExecutorStart and ProcessUtility hooks independently assert that the backend has a committed registration before proceeding. Prepared statements, portals, simple-query multi-statements, extended-query pipelining, COPY and direct FunctionCall receive dedicated tests. This patch-level gate—not a claim that extension hooks see every protocol path—is the authority boundary.

### 9.2 F-02 — Exact broker authentication exchange

The prior generic authentication-extension wording is replaced with a named custom SASL mechanism, `CEPHAS-BROKER-V1`, implemented in the same pinned PostgreSQL 16 source patch. It is not claimed to be registerable by a loadable extension alone.

Sequence:
1. The customer-controlled broker is the PostgreSQL protocol client and opens a new dedicated physical backend connection over verified TLS. It has already performed fresh IdP authentication and resolves the one active protected identity mapping.
2. During PostgreSQL startup authentication, the patched server selects only `CEPHAS-BROKER-V1` for governed roles and emits a server-generated 256-bit nonce plus cluster ID, database OID, role OID, backend PID and backend start timestamp in the SASL challenge. The challenge is bound to the TLS connection and expires after 30 seconds.
3. The broker returns a broker-key-signed Ed25519 assertion containing the exact challenge tuple, IdP issuer/subject/JTI, login-binding ID, mapping ID/version, login epoch, credential generation, authn generation, auth_time, issued_at, expires_at and broker key ID. Signature preimage is RFC 8785 canonical UTF-8 with the existing domain prefix `CEPHAS-POWEROPS-SESSION-REGISTRATION-V1\0`.
4. The patched server verifies the signature, key status, challenge, expiry and exact server-observed backend tuple before AuthenticationOk. It stores the verified assertion only in backend-local memory. No GUC, startup parameter, temporary table or SQL-callable registration function is accepted as authority input.
5. The protocol execution gate described in §9.1 materializes registration and replay consumption in the same transaction as the first Q/E/F command. If that transaction aborts, both inserts roll back; the assertion remains bound to that backend and may retry only after rechecking current epochs. A failed registration terminates the backend.

The patch MUST reject password, SCRAM, certificate-only or other fallback authentication for governed roles unless those methods are explicitly disabled by customer policy. A broker reconnect creates a new physical backend and repeats fresh authentication. Transaction pooling and backend reassignment are prohibited. No already-authenticated backend can request a replacement challenge or re-register itself.

### 9.2.1 F-02 — Corrected registration linearization and complete SASL contract

**This subsection supersedes §9.2 step 5 and every earlier statement requiring registration/replay consumption to commit in the same transaction as the first user command.** The same-transaction design is withdrawn because an explicit first `BEGIN` would leave registration uncommitted while the next command requires committed registration.

#### A. Single registration linearization point

The registration linearization point is the successful durable COMMIT of one server-owned registration transaction, executed by the patched PostgreSQL backend **before it begins, parses, plans or executes any user SQL command**. Registration is not part of the user's transaction and is never rolled back by user `ROLLBACK`.

The protocol dispatcher MUST invoke this transaction before handing any user-originated message to a command handler that can parse, plan, execute, invoke a function, or cause a user-visible side effect. The minimum guarded message set is Simple Query `Q`, Parse `P`, Bind `B`, Execute `E`, and direct FunctionCall `F`. The gate runs before `exec_simple_query`, parse analysis/planning, portal binding/execution, or function OID lookup/invocation. ExecutorStart and ProcessUtility remain defence-in-depth. COPY data messages are accepted only after a gated COPY command. Unknown or future execution-bearing message types fail closed until explicitly added to the reviewed patch.

The server MUST run registration while the backend is idle and no user transaction or portal execution transaction is active. The patch uses a narrowly scoped internal registration mode, starts a top-level transaction, writes the protected registration and replay rows, commits, clears the internal mode, and only then dispatches the original frontend message. Internal registration code MUST NOT call user SQL, user-defined functions, application hooks or untrusted triggers. The internal-mode flag is backend-local and cannot be set by SQL, GUC, startup parameters or the client.

The protected registration transaction MUST lock login binding, identity mapping and session/epoch records in prescribed rank order; recheck active status, login epoch, mapping version, credential generation, IdP revocation cutoff and backend identity; insert assertion JTI and (IdP issuer, IdP JTI) into protected replay tables with unique constraints; insert exactly one active session-registration row bound to cluster/database/role/PID/backend-start/session nonce; and commit all rows atomically.

The successful COMMIT is the sole registration linearization point. No user command is parsed, planned, executed or invoked before it. An explicit first `BEGIN` is dispatched only after registration commits. A first `ROLLBACK` cannot undo registration. A multi-statement `Q` is gated once before its first statement. A first `F` call is gated before function lookup/invocation. Extended-query `P/B` messages are gated before parse/plan work; `E` independently asserts committed registration before portal execution.

#### B. Failure and abort semantics

- If authentication, assertion verification, replay insertion, registration insertion, lock acquisition or registration COMMIT fails, the server MUST return a fatal authentication/authorization error and terminate the backend. It MUST NOT dispatch the pending user message.
- If registration COMMIT outcome is uncertain, the backend MUST terminate without dispatch. A possibly committed registration is harmless because it is bound to the terminated backend; reconnect requires fresh IdP authentication and new assertion/JTIs.
- If registration commits and the subsequent user command fails or its transaction is rolled back, registration and replay consumption remain committed. The same backend may issue a later command only while its live backend identity and captured epochs remain current.
- If the registration transaction aborts, no active registration is left and the backend terminates. Retry requires a new physical backend and fresh upstream authentication.
- The backend-local assertion is consumed exactly once by successful registration. An authenticated backend cannot request a replacement challenge, re-register, or refresh captured epochs.

#### C. Exact PostgreSQL SASL wire exchange

The patched server and customer broker MUST implement this exact exchange for governed roles; no password/SCRAM/certificate fallback is permitted unless a separately versioned policy explicitly excludes that role from this protocol.

1. Server sends AuthenticationSASL (`R`, auth code 10) with the single C-string mechanism `CEPHAS-BROKER-V1\0`, followed by the terminating empty mechanism C-string.
2. Broker sends SASLInitialResponse (`p`) with the mechanism C-string, signed 32-bit network-byte-order initial-response length zero, and no initial-response bytes.
3. Server sends AuthenticationSASLContinue (`R`, auth code 11). SASL data is UTF-8 RFC 8785 canonical JSON with exactly `challenge_schema`, `cluster_id`, `database_oid`, `role_oid`, `backend_pid`, `backend_start`, `nonce_base64url`, `issued_at`, `expires_at`. Nonce is 32 cryptographically random bytes encoded base64url without padding. Challenge is TLS-connection-bound, backend-bound and valid for at most 30 seconds.
4. Broker sends SASLResponse (`p`) whose data is UTF-8 RFC 8785 canonical JSON containing the closed assertion fields from §9.2 plus `idp_expires_at` and `signature_base64url`. The signed preimage is canonical UTF-8 of assertion fields excluding signature, prefixed by exact domain bytes `CEPHAS-POWEROPS-SESSION-REGISTRATION-V1\0`. Assertion binds exact challenge tuple, IdP issuer/subject/JTI/expiry, login-binding ID, mapping ID/version, login epoch, credential generation, authn generation, auth_time, issued_at, expires_at and broker key ID.
5. After signature, key-status, challenge, expiry, issuer/audience, MFA/auth_time, revocation and backend-binding checks pass, server sends AuthenticationSASLFinal (`R`, auth code 12) with exact ASCII SASL data `CEPHAS-BROKER-V1-OK`.
6. Server sends AuthenticationOk (`R`, auth code 0), followed by normal startup completion messages. AuthenticationOk confirms authentication only; it does not mean protected session registration has committed. First `Q/P/B/E/F` remains blocked until §9.2.1(A) commits registration.

Malformed framing, unexpected message order, invalid UTF-8/JSON, duplicate JSON keys, unknown assertion fields, invalid canonicalization, bad signature, wrong TLS/backend tuple, challenge replay, expired challenge/assertion, unknown/revoked broker key, duplicate JTI, stale epoch/version, IdP replay or unsupported fallback MUST produce ErrorResponse with SQLSTATE `28000`, severity FATAL, followed by connection termination. Error details MUST NOT disclose which identity predicate failed.

#### D. Replay retention, cleanup and disaster recovery

The broker assertion MUST include original IdP token expiry as `idp_expires_at`. Assertion and challenge lifetimes are each at most 30 seconds. The verifier accepts no clock-skew grace beyond the explicit customer-configured maximum of 30 seconds; participants MUST use monitored time synchronization.

- Assertion JTI rows are retained until at least `assertion.expires_at + 30 seconds`.
- IdP replay rows keyed by `(idp_issuer,idp_jti)` are retained until at least `idp_expires_at + 30 seconds`.
- Replay rows are durable, append-only during their retention horizon, protected from runtime/broker-role UPDATE/DELETE, and committed synchronously with registration.
- Cleanup may delete a replay row only when database time is strictly later than `retain_until`, through a privileged maintenance function that records cleanup counts and the highest retained/expired horizon. Cleanup MUST NOT shorten a horizon due to token revocation, role disablement or cache eviction.
- The in-memory challenge is single-use and destroyed on success, failure or backend termination. A challenge from one TLS connection/backend cannot be replayed on another.
- Backup/restore MUST preserve every replay row through `retain_until`. After restore, governed authentication remains disabled until replay rows and cleanup high-watermark are restored and verified from a protected backup/WORM replay journal. If completeness cannot be proven, authentication remains fail-closed; operators MUST NOT truncate replay rows or re-enable the broker.
- Failover/restore without provable replay continuity quarantines governed authentication and requires separately reviewed recovery/new-cluster identity procedure. A WAL archive without replay-table commit horizon is insufficient.

#### E. Required PostgreSQL 16 runtime proof

The source-pinned PostgreSQL 16 patch MUST prove with real protocol clients: first `Q`; first `P/B`; first `E`; first `F`; explicit first `BEGIN`; first `ROLLBACK`; multi-statement `Q`; prepared statements/portals; COPY; registration transaction abort; registration COMMIT failure/uncertain commit; user-command abort after registration commit; duplicate assertion JTI; duplicate IdP JTI; replayed challenge; expired challenge/assertion; stale login epoch after disable/re-enable; concurrent duplicate backend registration; stale backend/PID reuse; unsupported SASL fallback; replay cleanup boundary; and backup/restore replay continuity.

**Evidence boundary:** this amendment resolves the specification's transaction-ordering contradiction and defines the wire/replay contract. It does not claim the PostgreSQL C patch or broker implementation exists. Runtime F-02 acceptance remains blocked until the source-pinned PG16 patch and real-protocol tests are present and independently reviewed.

### 9.3 H-03 — Exhaustive authority lifecycle events

Registry v2 explicitly includes these previously omitted transitions:

| Mutation | Event | State transition |
|---|---|---|
| `verifier_key.superseded` | `trust.verifier-key-superseded` | active → superseded; names successor key and reason |
| `accountable_role.suspended` | `authority.accountable-role-suspended` | active → suspended |
| `approval_grant.suspended` | `approval.grant-suspended` | active/pending → suspended |
| `promotion_policy.revoked` | `policy.promotion-policy-revoked` | active → revoked |
| `session_registration.created` | `identity.session-registration-created` | absent → active |
| `session_registration.retired` | `identity.session-registration-retired` | active → retired |

These are separate closed payload schemas and positive fixtures. Suspension, supersession and revocation cannot be smuggled through generic change/retirement events. Registry, fixture and schema catalogues MUST contain exactly one matching entry for every event. New authority mutation types are denied unless registered in a separately reviewed registry version.

### 9.3.1 F-03 — Accountable-role grant is a distinct canonical event

D-02.1's accountable-role mutation vocabulary is closed and maps one-to-one:

| D-02.1 operation | Canonical mutation type | Canonical registry-v2 event |
|---|---|---|
| Appointment | `accountable_role.appointed` | `authority.accountable-role-appointed` |
| Direct grant | `accountable_role.granted` | `authority.accountable-role-granted` |
| Replacement | `accountable_role.replaced` | `authority.accountable-role-replaced` |
| Suspension | `accountable_role.suspended` | `authority.accountable-role-suspended` |
| Removal | `accountable_role.removed` | `authority.accountable-role-removed` |

A direct grant MUST emit `accountable_role.granted`; it MUST NOT be represented as appointment, replacement, generic change or suspension. Appointment MUST emit only `accountable_role.appointed`. The grant payload is a closed, separately registered schema and fixture. It binds the same immutable assignment/principal/role/scope identity fields as appointment, but mutation and event tokens are distinct. Both creation events use absent → active state; operation intent is distinguished by canonical mutation/event identity, not caller interpretation.

The database mutation dispatcher MUST map each D-02.1 operation to exactly its corresponding canonical mutation type before protected state changes. It MUST reject unknown, ambiguous, multi-mapped or unregistered mutation types before writing role-assignment state. Registry, schema, fixture catalogue and mutation dispatcher must contain exactly one entry for each operation above.

### 9.4 F-04 — Enforced scope and state semantics

Every event-specific schema composes the shared `commonScopeConstraints` definition. A global event requires both tenant and BU identifiers to be JSON null; a tenant/BU event requires both to be UUID strings. No event schema may redefine or bypass these constraints.

Login epochs are integers. The semantic verifier and database transition function MUST enforce `resulting_login_epoch > prior_login_epoch`; JSON Schema alone cannot compare two instance values. Approval-grant change is limited to active → active or pending → pending. Suspension and revocation use their own event types. Grant/object versions MUST strictly increase, enforced by the semantic verifier and database transition function. Negative fixtures cover malformed scope, equal/decreasing epochs and suspension through grant-change.

### 9.4.1 F-04 — Manifest expected-event scope is schema-enforced

Every `mutationManifest.expected_events.items` object MUST compose the same `commonScopeConstraints` definition used by event payloads. A global expected event requires `tenant_id=null` and `business_unit_id=null`; a tenant/business-unit expected event requires both identifiers to be UUID strings. Either malformed combination is rejected by the Draft 2020-12 validator itself.

Semantic reconstruction additionally requires each event's local scope to equal its expected-event entry and to be present in the manifest's affected-scope set. This is an enforced schema and reconstruction rule, not an undocumented convention.

### 9.5 F-05 — D-02.1 identity-bootstrap carve-out

Ranks 0–2 are the exclusive identity-bootstrap exception to D-02.1: they may read and lock only protected login-binding, identity-mapping and session-registration/epoch rows required to derive the authenticated principal and complete affected scope set. They MUST NOT read, evaluate, lock or mutate any D-02 eligibility object, candidate, evidence, policy, grant, approval, release, anchor or audit-chain state. After the identity/scope set is resolved, all rank-3 scope mutexes are acquired in canonical tenant/BU UUID byte order. Only after all scope mutexes are held may the transaction read or mutate D-02 eligibility objects at rank 4 or later. This wording is the sole interpretation of D-02.1 and is consistent with the 20-rank machine-readable hierarchy.

### 9.6 F-06 — PostgreSQL 16 WAL consumer and failover boundary

The logical-decoding output plugin is read-only and MUST NOT write the ledger. It only emits committed source transaction identity, commit timestamp, commit LSN and immutable event/outbox rows. A separately running customer-controlled logical-decoding consumer writes the durable ledger to a distinct protected store, reads back and verifies the committed row, and only then acknowledges the source slot. The consumer is idempotent on source system identifier, timeline, commit LSN and event UUID.

PostgreSQL 16 does not provide built-in logical-slot synchronization to a standby. Therefore, if a primary failover cannot prove continuity of the exact logical slot restart LSN, confirmed flush LSN, catalog_xmin horizon, source system identifier and timeline, the old stream is immediately marked unavailable/quarantined and cannot be continued on the promoted standby. A WAL archive alone is not sufficient evidence that logical decoding can be resumed if required catalog history or slot state is missing. The system MUST NOT synthesize old commit timestamps from pg_waldump, worker time or restore time. The old stream remains immutable; recovery starts a new stream identity/anchor contract after independent reconciliation. Seamless PostgreSQL 16 failover is unsupported unless a separate, tested continuity mechanism proves every required slot/catalog/WAL invariant.

### 9.7 M-02 — Standards validation and JCS evidence

CI acceptance requires JSON Schema Draft 2020-12 validation with format assertion enabled for every positive fixture and every negative payload fixture. It also requires two independently implemented RFC 8785 canonicalizers to produce identical canonical UTF-8 bytes and SHA-256 for golden vectors covering UTF-16 property ordering, control-character escaping, number serialization and nested arrays/objects. The new `jcs-golden-vectors.v1.json` is a test corpus, not a claim that independent verification has run. The existing ASCII manifest vector remains unchanged.

### 9.7.1 M-02/M-04 — Mandatory fixture execution and semantic verifier

CI MUST execute every fixture in the catalogue and fail if a fixture is unrecognized, skipped, duplicated by ID or lacks an asserted result.

- Every positive event fixture is passed to its event-specific Draft 2020-12 schema.
- Every schema-negative payload is passed to the same event schema and MUST be rejected.
- Every `semantic-reconstruction` negative is schema-validated and passed to event-to-manifest reconstruction; it MUST be rejected for manifest/event mismatch.
- Every `semantic:` negative is schema-validated and passed to the semantic assertion declared in `x-semanticAssertions`; it MUST be rejected by that assertion, not an unrelated schema failure.
- Every state-transition negative is schema-validated and passed to the lifecycle verifier; quarantine is terminal for a stream identity and reconciliation cannot make it healthy.
- Every manifest golden fixture is schema-validated and canonicalized by both independent JCS implementations; both must reproduce pinned UTF-8 bytes and SHA-256.
- Every mutation-reconstruction negative descriptor is converted into an executable adversarial case: missing/duplicate event, wrong scope, wrong event type/token, actor substitution, manifest digest mismatch, non-contiguous ordering and v1/v2 substitution.

The harness reports and asserts executed fixture totals. A threshold such as `checked >= 200` is insufficient. Every semantic assertion must have at least one valid positive and one schema-valid negative fixture. The four declared assertions cover disablement epoch, re-enablement epoch, grant-change version and grant-suspension version monotonicity.

### 9.8 Evidence boundary and gate disposition

The above closes the identified normative omissions and schema defects at design/artifact level. It does NOT establish that the PostgreSQL 16 source patch, SASL exchange, protocol dispatch guard, transactional registration, lock concurrency, logical-decoding consumer or failover behavior has been implemented or tested. Gate 0.6.3.2 remains **NOT READY for implementation acceptance** until a separate executable PostgreSQL 16 prototype and independent test evidence satisfy §§9.1–9.7. No production deployment, merge or utility-control capability is authorized by this amendment.

## 10. Consolidated proposed normative amendment — independent architectural review response

**Status: PROPOSED, NOT EFFECTIVE.** Author-side response to the independent review of 0.6.3.3A–G at 3857db03416971a4e607d2c917c39ac78cc02bc6, received 2026-12-01. Disposition: APPROVE WITH CONDITIONS; 11 High and one Medium finding; no security-critical implementation, gate closure, merge or deployment authorized. Sections 0–9 remain byte-for-byte unchanged and controlling until the reviewer explicitly accepts the complete amendment. Candidate 3.3A–G artifacts remain evidence, not competing normative authorities. This section is the single amendment work item, not a new gate series. Entries marked BLOCKED require evidence or a binding decision before resubmission as implementation-ready. A green stock-server CI does not close runtime findings.

### 10.1 Scope and invariants

Proposed restricted prototype: exact PostgreSQL REL_16_16 / c0534eb02de050ac1035ad7b3ad7c3f02980f153, one governed database, one customer-operated broker, one governed mechanism, one physical backend per authenticated principal session, no transaction pooling, no parallel governed execution, no HA admission, no online trust/identity configuration change, no application-callable registration SQL. Host/root/unrestricted superuser are trusted infrastructure; broker attests fresh IdP identity, witness administrators separately trusted. No production data or controls; AMI/GIS roadmap and separate Revenue Assurance PoV are outside this gate. Only bounded preparatory work under review section 6A may proceed. Preserve historical bytes, quarantine terminality, 20-rank hierarchy and all existing authority conditions except explicitly accepted replacements.

### 10.2 NA-01 — startup and registration (F-33A-01, -02, -08; F-02)

**Proposed replacement for the first-user-message trigger and V1 exchange references in §9.2.1(A–C), effective only upon acceptance:** TLS verified → SASL assertion verified → actual startup identity verified → normal startup transaction durably completed → separate trusted idle registration transaction durably committed → final live identity/freshness check → ReadyForQuery. AuthenticationOk is authentication only. No SQL parsing, planning, execution, function invocation, caller-directed startup callback or side effect before registration. Disable readiness on failure. Preserve Q/P/B/E/F checks and ExecutorStart/ProcessUtility defense-in-depth; COPY requires already gated command; unknown execution-bearing messages deny. No user transaction contains registration; no user ROLLBACK undoes it.

The protected provisioning record must bind cluster UUID, exact database name/OID and identity generation, role name/OID and identity generation, login-binding UUID, mapping version and configuration generation. Resolve exact allowed name pair from protected immutable configuration before SASL; backend stores the configuration identity and challenge together, never accepts caller OID/generation. After actual catalog initialization and under registration rank-0–2 locks, compare the live OIDs, configuration and all protected generations with that saved snapshot. New physical backend/fresh assertion on any change. Online rename/drop/recreate/reassign or replacement identity forbidden; offline fenced maintenance advances generations even if OIDs/names are reused, verifies catalog and replay history and requires fresh authentication. Define auditable configuration publication and proof of fencing before implementation.

Registration transaction writes both replay keys, exact active registration, immutable mutation manifest, all mandatory scope events, chain-head updates and outbox in one commit. Check authority and database time after every blocking wait and immediately before commit initiation; equality with expiry denies. Commit initiation is not durability; successful durable COMMIT is sole linearization. A commit can straddle expiry: do not expose readiness if expiry is reached while committing or before the final readiness check. Consume replay permanently through retention even when a commit succeeds but readiness fails. Do not invent a precise physical commit timestamp using precommit clock; WAL ledger is authoritative for committed transaction evidence. Reviewer must accept this conservative boundary and require crossing-expiry tests. If commit outcome uncertain or backend disconnects, terminate, no dispatch or same-backend retry; potentially committed session is inert because fresh live backend identity and epochs are mandatory, and later trusted reconciliation retires it without releasing replay keys. Crash/disconnect retirement must be audited, idempotent, not revive the row or transfer it to another backend. Parallel denial must be trusted server-side, no GUC-only restriction; no worker credential inheritance, and every governed authority entry checks live backend registration. Separate maintenance/autovacuum reachability review required.

**Status:** proposed lifecycle selected; BLOCKED on exact source hook inventory, identity maintenance/fencing, final commit/expiry semantics approval, complete actor/audit atomicity and runtime proof. Required real-wire tests include pre-ready SQL attempts, startup options/hooks, OID reuse, stale configuration, concurrent disablement, early disconnect, crash before/during/after commit, exact expiry and first Q/P/B/E/F/BEGIN/ROLLBACK/COPY/worker paths.

### 10.3 NA-02 — freeze broker V3 candidate (F-33A-03, -10)

Propose exact closed challenge/assertion field sets and signature domain in schemas/gate-0.6.3.3/broker-v3.schema.json and broker-v3-vector.json at the reviewed SHA; no silent extensions. Mechanism CEPHAS-BROKER-V3, one advertised C-string plus empty terminator; p initial body exactly mechanism C-string + int32 network-order zero. R code 11 canonical challenge, p canonical assertion 1..16384 payload bytes (wire length field 5..16388), R code 12 exact CEPHAS-BROKER-V3-OK, then AuthenticationOk; no V1/V2/SCRAM/password fallback in governed admission. AuthenticationOk is not readiness. TLS 1.3 direct broker-to-server, mutually authenticated broker ingress, no early data or resumption, server certificate and hostname validation. RFC 9266 exporter label EXPORTER-Channel-Binding, empty context, 32 bytes on the actual TLS connection. Signed bytes ASCII CEPHAS-POWEROPS-SESSION-REGISTRATION-V3 + NUL + JCS of assertion excluding signature. Challenge and assertion bind trust generation and manifest digest; locally derived verified witness receipt must match. Exact protected configuration tuple stays backend-private, associated with single-use challenge and revalidated under locks; never inferred from client input. Independent 32-byte session nonce generated by server, never challenge or exporter reuse.

Bound raw UTF-8 before allocation; mechanism-specific cap only, keep stock SCRAM limit. Reject duplicate decoded keys before map conversion, trailing bytes, noncanonical JCS, unknown fields, invalid Unicode, out-of-range integers, noncanonical base64url, invalid calendar/time. Visible ASCII IdP JTI 16–256 bytes; broker key ID 1–128 bytes; no normalization/truncation. Clock monitored; no acceptance grace in prototype; challenge/assertion <=30s, bounded by original IdP expiry; exact integer microsecond time comparison. Generic FATAL 28000 for complete malformed governed auth frames; disconnect/truncated transport where response impossible terminates. Preserve issuer, audience, MFA, auth_time and revocation checks from §9.2.1; no loss of earlier requirements. Customer IdP compatibility remains discovery condition, not assumed.

**Status:** exact existing V3 candidate selected for review, BLOCKED on pinned raw parser/provider, pq_getmessage framing/error analysis, configuration binding reachability, real wire and actual customer IdP compatibility. No change to schema bytes in this amendment draft.

### 10.4 NA-03 — parser, JCS and OpenSSL (F-33A-03)

Author compatibility probe (GCC 14.2.0, local Debian environment, 2026-12-01) compiled with -std=c11 -Wall -Wextra -Werror and pkg-config openssl json-c. OpenSSL headers 3.5.7, loaded library 3.5.5; explicit default provider; EVP_PKEY_new_raw_public_key_ex with ED25519 and provider=default; EVP_DigestVerifyInit_ex with NULL digest; one-shot EVP_DigestVerify accepted RFC 8032 empty-message known answer (1) and rejected mutated signature (0). This proves API behavior only on the observed environment. The header/runtime mismatch disqualifies this environment as reproducible dependency pin. json-c 0.18 strict + UTF-8 validation accepted {"a":1,"\u0061":2} and collapsed the duplicate to 2; direct parse-to-map is not acceptable. Probe source recorded under docs/prototypes/gate-0.6.3.3/dependency-compatibility-probe.c. No claim of secure parsing, supported exact build, provider certification or real TLS export.

Proposed API selection is pure Ed25519, explicit default provider and NULL digest as tested; only return 1 accepts. Exact supported OpenSSL 3.x source release, matching headers/library, build options, artifact/source digests and provider configuration MUST be pinned and independently verified. Parser must reject decoded-key duplicates before map construction; evaluate supported C parser with explicit rejection or bounded raw tokenizer before conversion, strict Unicode/UTF-8 and allocation limits. Select and pin full RFC 8785 implementation (wire and nested audit data), test two independent canonicalizers, UTF-16 ordering, numeric boundaries and Unicode; do not claim generic JCS from ASCII-only serializer. Time parser requires integer microsecond validation, no leap seconds or floating point timestamp conversion. Real TLS 1.3 exporter, cross-connection replay and provider failure tests mandatory.

**BLOCKED:** exact C parser, JCS implementation and consistent OpenSSL source/build pin remain unselected. Do not authorize critical runtime coding using the probe environment or json-c alone.

### 10.5 NA-04 — independently recoverable witness (F-33A-04)

Propose minimal separately administered customer witness: dedicated append-only persistent service, distinct database/host/backup/administrators from governed PG; compare-and-append against exact generation and digest under serialized transaction, unique cluster/generation, immutable history, WAL-logged persistence and synchronous durable commit before signed ACK. Separate pinned root and receipt signing keys under customer custody. Signed read matches fresh 32-byte nonce, cluster, generation, full signed-manifest digest and <=30s validity. Preserve history/key IDs, no revoked-key reactivation; no cached floor fallback.

Independent floor proposal for offline-only updates: two distinct customer security custodians maintain signed immutable generation+digest checkpoints in separately protected offline custody, with predecessor digest and authorization record; each must confirm the latest checkpoint independently of restored witness/local DB. At genesis/update: fence all governed admission and terminate live backends, verify both latest checkpoint records and existing witness, append durable successor, obtain matching signed receipt, record exact successor in both independent checkpoint stores under two-person authorization, install local manifest and reconcile epochs/replay, verify all three sources agree before reopening. No admission during partial checkpoint publication. Recovery with missing/disagreeing/latest-unknown evidence remains quarantined; no decrease, unilateral reset or recovery based solely on witness response. Exceptional witness-key replacement/genesis require two-person controlled re-provision and signed history linkage. This proposal assumes independent custody and trustworthy checkpoint retention; does not claim resistance to colluding trusted administrators. A separately administered PostgreSQL-backed append-only CAS service is a candidate persistence backend, not sufficient by itself for rollback assurance. Fencing mechanism, checkpoint media/retention/key custody and exact service implementation must be selected, tested and independently accepted.

**BLOCKED:** no actual witness, independent checkpoint store, durable CAS, recovery procedure implementation, enforced fencing or rollback-resistant operational proof. Required concurrency, crash before/after commit/ACK, stale restore, timeout, key rotation and recovery tests remain.

### 10.6 NA-05 — rank-2 refinement (F-33A-07)

Preserve schemas/gate-0.6.3.2/lock-order.v1.json unchanged until explicit approval. READ COMMITTED; lock all rows in each class before next; pre-lock FK parents at assigned rank; no advisory locks, no user-trigger/RLS lock acquisition. Propose stable pre-provisioned replay guard rows in three disjoint namespaces, with deterministic SHA-256 domain-separated key-to-bucket mapping and numeric bucket order; collisions only serialize unrelated operations, never replace unique indexes. Existing rank-2 session rows are locked in original canonical order, followed by all needed assertion, IdP and backend guard rows before inserts; registration takes one key per namespace, retirement does not acquire new lower-rank locks, cleanup offline only. Do not use absent-row SELECT FOR UPDATE. Parent rows and all affected sessions resolved in ranks 0–2; rank 3 scope mutexes acquired for complete affected scope set, then eligibility ranks 4–16 as required, chain head rank 17, manifest rank 18, outbox rank 19. Unique-index conflict is fatal authentication denial; deadlock aborts entire registration and terminates backend, reconnect with fresh authentication; no rank-0 retry on same registration backend. Exact unique-index acquisition/implicit locks require source verification; guard strategy must be reviewed for deadlock and resource denial, not assumed correct.

Machine-readable proposed refinement (not an alteration of the existing lock file):
- rank 2.0: existing session_registration_epoch rows, registration UUID then database/role/PID/start; existing lock modes.
- rank 2.1: assertion guard bucket, exclusive row lock, ascending bucket.
- rank 2.2: IdP issuer/JTI guard bucket, exclusive row lock, ascending bucket.
- rank 2.3: active backend guard bucket, exclusive row lock, ascending bucket.
- rank 2.4: replay and registration unique-key reservations in assertion → IdP → backend order, no lower-rank lock acquired thereafter.

**BLOCKED:** exact relation/index identifiers, key encoding/bucket count, physical lock graph, FK parents, proof of guard ordering, replay unique-index waits, retirement/disablement races, different scopes, multi-session, deadlock and uncertain commit. Existing lock order remains controlling.

### 10.7 NA-06/07 — audit, immutable state and actor semantics (F-33A-06, -10, -12)

Preserve all 62 historical routes, legacy audit bytes and V2 fixtures; propose explicit six-token route selection from audit-transition-candidate-v3.schema.json at review SHA: for new session_registration.created/retired, registry v3, envelope v3, mutation v2, manifest v2, exact respective v3 payload; remaining 60 routes retain exact V2 tuple. Historical read dispatch uses original V2; never infer version, rewrite historical bytes or accept new V3 writes via V2 historical route. No new writes until complete approved registry. Candidate schemas are not complete operational registry.

State binds complete cluster/backend tuple, exact independent 32-byte nonce (canonical base64url, bytea length 32 in DB), login/mapping/credential/authn/trust generation, trust manifest digest, broker key, unmodified issuer/JTI, registration time, tenant/BU, lifecycle, original subject; also bind immutable protected provisioning snapshot and identity generations through an explicit state-schema revision or immutable referenced digest, not by silently extending current session-state.v1. Creation absent→active; retirement active→retired only, immutable identity fields unchanged. Derive original subject/actor and scope from locked mapping; lifecycle service principal must be separately provisioned, protected, scope-authorized; link admin-initiated retirement to verified initiating mutation, never invent actor or accept arbitrary caller causality. Disconnect retirement uses trusted lifecycle actor and recorded backend termination evidence. Scope sets and event order from complete changed objects; every manifest enumerates exact changed objects, including both replay rows on creation, and expected events; state digests hash complete canonical closed objects. Distinct replay and session retention. Replay cleanup only offline, strict DB now > retain_until, retain immutable journal/horizon and audit; define separate cleanup mutation/event schema and authorized maintenance actor before any deletion; cleanup must never erase historical session or event evidence. Duplicate mutation ID with different canonical content rejects; exact replay idempotency cannot authorize a second registration.

**BLOCKED:** complete authoritative registry and manifest schemas for changed replay objects, cleanup and trust lifecycle, actor provisioning, causal existence checks, integrated state/manifest/event/outbox reconstruction and signed transition. Existing candidate test schema and stock DDL are useful but insufficient. Do not mark AC-01–03 closed. One integrated adversarial corpus must bind V3 assertion, exporter, configuration/identity, replay, scope, actor, registration, full manifest/event, chain and retirement; mutate every bound field and preserve historical verification.

### 10.8 NA-08 — native storage (F-33A-05, -07)

Fixed protected logged relations owned by NOLOGIN authority owner; actual stable relation/index IDs and schema fingerprints provisioned offline; no PUBLIC/runtime/broker DML, DDL, TRUNCATE, ownership or membership paths. Parent mapping/binding and identity generations locked/rechecked before writes; no arbitrary caller SQL, search_path, trigger/rule/RLS function, extension callback, or low-level heap insertion treated as complete constraint enforcement. Candidate native path must explicitly perform NOT NULL/CHECK, unique and partial unique index predicates, parent/FK lock/existence, relation ownership and schema identity, WAL and synchronous local flush, transaction abort/error cleanup, all rank-ordered implicit locks, and atomic authority/audit/outbox commit. Verify all constraints actually enforce on native path, not just stock SQL. Enforce trusted backend-local internal mode and deny on unregistered worker/mismatched identity. Source-pinned API and exact catalog DDL/index map must be approved before native writes. Fsync on; local flush not proof of failover continuity; no HA admission.

**BLOCKED:** exact implementation-level relation/index/FK/write APIs and lock map; actual patched-server constraint, replay race, parent deletion, schema substitution, privilege denial, rollback, crash/WAL/uncertain commit tests not run.

### 10.9 NA-09 — WAL consumer and audit continuity (F-33A-09; F-06)

Preserve §4 and §9.6: read-only output plugin emits committed source system identifier, timeline, full xid8 plus WAL xid, commit LSN/time and immutable event/outbox records. Separate customer consumer validates exact version tuple, canonical manifest/event/state and complete mutation reconstruction; verifies predecessor, signed transition/stream contract and scope sequence; transactionally insert immutable ledger row keyed by source system identifier/timeline/commit LSN/event UUID, exact digest and commit tuple. Existing duplicate accepted only if exact byte-equivalent record; mismatch quarantines. Commit durable ledger, read back and verify, then acknowledge source slot only through fully verified contiguous commit boundary; no advance past incomplete transaction. Crash before durable write replays WAL; crash after commit before ACK replays idempotently. Monitor lag/retained WAL/disk; fail closed before required WAL loss, no slot advancement to free disk. Recovery uses exact timeline, source commit identity and retained WAL/ledger; missing original evidence quarantines, never substitute later clock. Separate independently verified checkpoint and signed transition binds old stream ID, exact prior head/sequence, new stream ID, cluster/scope, contract/version and approved actor; global and empty chains separately defined, event IDs globally unique, chain-head CAS under rank 17, atomic outbox. Terminal quarantine never reopened; external ACK separate from pre-bound stream/contract. Reference chain test is not proof.

**BLOCKED:** actual closed transition/ledger schemas, complete consumer/semantic integration, slot and WAL capture, persistent checkpoint provider, signed global/empty transition, crash/restart/failover proof.

### 10.10 NA-10 — historical sequence precision (F-33A-11)

At database boundary read bigint as canonical positive decimal text, validate digits/no leading zero, range 1..9223372036854775807 with arbitrary precision integer (BigInt in reference JS, checked int64 in C); compare and increment exactly, overflow denies. Never pass historical sequence through Number until proof value <= 9007199254740991. For historical legacy serializer, reproduce original numeric descriptor exactly for safe values; if historical record exceeds safe range, do NOT reinterpret old bytes or claim lossless verification from rounded values: require independently preserved original canonical preimage/commit evidence and reviewed historical compatibility verifier; absent that evidence quarantine. New version must specify exact decimal-string sequence field before digesting (no silent alteration of candidate numeric format), predecessor comparison uses exact integer; no rewrite. Boundary tests at 9007199254740991, 9007199254740992 and 9223372036854775807 and overflow required.

**BLOCKED:** exact boundary fixture and approved new envelope sequence representation, historical oversized-record handling; no legacy serializer modification.

### 10.11 NA-11 — prior findings traceability (F-33A-12)

| Earlier finding | Required closure evidence | Disposition |
| --- | --- | --- |
| F-02 runtime registration | NA-01/02/03/05/08; patched PG16.16 real TLS/SASL, pre-ready durable registration, actual execution and worker denial, replay/expiry/crash tests | OPEN |
| F-03 audit completeness | NA-06/07/09; full versioned catalogue, trust and cleanup, complete actor/causal/event/replay reconstruction and persistent atomic writer | OPEN |
| F-04 scope/state | NA-05/06/07/08; actual protected parent/scope derivation, all changed objects and multi-scope ordering, adversarial runtime enforcement | OPEN |
| M-02 version consistency | NA-02/03/06/09/10; exact dispatch, all fixtures and raw canonical bytes, integrated semantic verifier | PARTIAL design evidence, OPEN acceptance |
| M-04 audit/manifest consistency | NA-06/07/08/09; durable atomic state+manifest+events+head+outbox and complete verifier, crash proof | PARTIAL design evidence, OPEN acceptance |
| F-06 WAL consumer | NA-09; actual decoder, independent immutable durable ledger readback before slot ACK, recovery evidence | OPEN |

### 10.12 Review submission boundary and remaining work

This amendment addresses all eleven IDs in one location, but is deliberately incomplete at the exact blockers stated above. Do not resubmit it as a closed authoritative amendment or request runtime authorization yet. Required next preparatory work: resolve and pin dependency choices with reproducible compatibility tests; pinned source hook/constraint/framing call graph; machine-readable exact rank-2 contract; concrete independently recoverable witness implementation candidate; complete versioned audit/state/manifest/cleanup/ledger schemas and integrated reference tests, including exact sequence fixtures. Preserve baseline CI #371/#372 (100/100 on 3857db0) as evidence only for that SHA, not this proposed amendment. No runtime patch, branch merge, production deployment, customer data or control authorized. Reviewer must explicitly accept the final consolidated amendment before a bounded prototype; final independent runtime acceptance remains separate.

### 10.13 Preparatory evidence and CI conservation — 2026-12-01

**NA-10 local reference experiment (not independent closure).** Node.js v22.16.0, no external dependencies. Executed ten assertions in a disposable local process. All ten passed. Proposed decimal-text parsing accepts only ASCII positive integers of at most 19 digits, no leading zeros; converts to BigInt and enforces PostgreSQL signed bigint maximum. Increment at maximum fails closed. Historical numeric serialization permitted only within Number.MAX_SAFE_INTEGER. Unsafe historical sequences remain blocked pending preserved original preimage and independently reviewed compatibility verifier; the historical serializer is unchanged.

Reproduction (reference experiment only; not application implementation):

~~~js
const assert = require('node:assert/strict');
const MAX = 9223372036854775807n, SAFE = 9007199254740991n;
function parse(s) {
  if (typeof s !== 'string' || s.length > 19 ||
      !/^[1-9][0-9]*$/.test(s) || /[^0-9]/.test(s))
    throw new Error('invalid sequence');
  const n = BigInt(s);
  if (n > MAX) throw new Error('overflow');
  return n;
}
function next(s) {
  const n = parse(s);
  if (n === MAX) throw new Error('overflow');
  return (n + 1n).toString();
}
function legacyNumber(s) {
  const n = parse(s);
  if (n > SAFE) throw new Error('legacy precision unavailable');
  return Number(n);
}
assert.equal(legacyNumber('9007199254740991'), 9007199254740991);
assert.equal(next('9007199254740991'), '9007199254740992');
assert.throws(() => legacyNumber('9007199254740992'));
assert.equal(next('9007199254740992'), '9007199254740993');
assert.equal(parse('9223372036854775807'), MAX);
assert.throws(() => next('9223372036854775807'));
assert.throws(() => parse('9223372036854775808'));
for (const s of ['0','01','+1','-1','1.0','1e3','1\n',' 1','1 ','','１２'])
  assert.throws(() => parse(s));
assert.throws(() => parse(9007199254740992));
assert.equal(parse('9007199254740993') - parse('9007199254740992'), 1n);
~~~

The local experiment establishes boundary arithmetic only. Actual PostgreSQL bigint transport, complete historical chain verification and approved new sequence schema remain open. Do not mark F-33A-11 or NA-10 closed.

**CI conservation policy for this draft PR.** CI #373 succeeded on 293e6128b796da36576e2a159815e1c1074aeefa. During normative drafting, use PR comments where adequate, and explicit [skip ci] commit annotation only on verified Markdown-only changes to this draft branch. Do not change workflow triggers, required check names, branch protection or report skipped checks as successful. No blanket docs-directory exclusion (docs/prototypes includes executable C/SQL). Executable, schema, migration or workflow changes require consolidated local validation and an unskipped full workflow. Local experiments documented here do not create a CI pass. Before independent final amendment reassessment and any implementation authorization, run full CI on exact consolidated amendment HEAD; before eventual merge, require full CI on exact eligible head and independent approval. No skipped-check merge, no author-side override. The API reports protected=false for the checked branches and an empty ruleset list, but detailed protection endpoint access was denied/unsupported; no comprehensive protection claim is made. PR stays draft/open/unmerged. This commit is Markdown only; CI deliberately deferred.

### 10.14 NA-03 dependency-selection evidence — 2026-12-01

**Status: preparatory evaluation only; not an effective normative amendment.** Baseline 77cd6c32a3b6e211d8e7434301d5cdb6eb87726a. No application, schema, migration, workflow or PostgreSQL patch change. Preserve the §10.4 blocker until the exact dependencies and build are independently accepted.

**Parser shortlist:** Jansson, length-aware json_loadb with JSON_REJECT_DUPLICATES, strict end-of-input checking, no JSON_ALLOW_NUL and no permissive flags. Official API: https://jansson.readthedocs.io/en/stable/apiref.html . Inspected tagged header files at https://github.com/akheron/jansson/blob/v2.14/src/jansson.h (blob 391c85e9cce2f48f1283a372a86cd09f7f4ee216) and https://github.com/akheron/jansson/blob/v2.15.1/src/jansson.h (blob 3ca0d73f896ad80a78298eddaf78793c64d79258). Both define JSON_REJECT_DUPLICATES=0x1, JSON_DISABLE_EOF_CHECK=0x2, JSON_COMPACT=0x20, JSON_SORT_KEYS=0x80. Candidate acquisition version 2.15.1, subject to full source release verification, security review and reproducible build; observed/tested version is **2.14 only**, not 2.15.1. Do not infer complete safety from API flags.

Local Debian runtime, libjansson4 package 2.14-2+b3, loaded library /usr/lib/x86_64-linux-gnu/libjansson.so.4.14.0 SHA-256 424135d01f0f2f957bd61d6a56f5f0cf7afa146a677a216173f1a20e8cd1ad8e. Python ctypes called actual C exports json_loadb/json_delete; no installed development header, no compiled C integration. 16/16 expected parser outcomes:
- accepted: valid object, array root, escaped valid key, valid non-ASCII string, whitespace-bearing object;
- rejected: literal duplicate, escaped decoded duplicate, nested escaped duplicate, invalid UTF-8, overlong UTF-8, lone surrogate, raw NUL, escaped NUL, trailing second object, trailing NUL, truncated object.
Parser acceptance is not authentication acceptance. Array root, whitespace/noncanonical bytes and schema-incompatible non-ASCII must be rejected by the later exact closed-schema/canonical byte checks. Require 16 KiB raw cap before allocation, lexical depth limit and resource allocation limits before recursive parse, exact schema/type/value checks, raw canonical byte equality, strict calendar/time microseconds, single-use nonce/identity/TLS checks. Full parser fuzzing, memory/allocator bounds, nesting limit, invalid flag regression and source build remain unproved.

**Canonicalization experiment:** Jansson compact+sorted output, Python compact ASCII-key sorting and Node.js v22.16.0 explicit lexicographic key ordering all reproduced the existing restricted ASCII/safe-integer V3 assertion signing preimage: 1097 bytes, SHA-256 f4d34e3f6a36abaf11690f59a93fc22cf148707bf4308678369760c598eae16e. The existing signature verified through Python cryptography against the fixture public key. These are fixture-specific checks, not three fully general JCS implementations. Jansson serializer failed all three intentionally selected general RFC 8785 conformance probes: UTF-16 ordering of U+1F600 versus U+E000 (orders by UTF-8 instead); integer-valued real 1.0 emitted as 1.0 instead of 1; control U+000F emitted as uppercase \u000F instead of lowercase \u000f. **Do not select JSON_SORT_KEYS|JSON_COMPACT as general JCS**. A restricted wire serializer could be valid only on an explicitly closed ASCII/safe-integer domain, but reviewer requires full RFC 8785 implementation and this does not remove that condition. Full C-compatible canonicalizer remains unselected. Evaluate a maintained implementation with exact UTF-16 ordering, recursive ordering, ECMAScript number formatting and strict escaping (RFC 8785 https://www.rfc-editor.org/rfc/rfc8785.html); pin source, license, transitive dependencies, compiler/build flags; run standard Appendix B number vectors, Unicode and nested-object corpus, and compare two independently implemented JCS oracles. Existing Node libraries remain reference test dependencies, not a proposal to embed Node in PostgreSQL.

**OpenSSL candidate:** select 3.5 LTS release family and propose exact acquisition release 3.5.9 (official downloads https://openssl-library.org/source/ lists release 2026-09-29 and LTS end 2030-04-08). Obtain official archive SHA-256 and verify detached release signature using independently validated publisher key; archive checksum endpoint could not be retrieved in this session. No verified source archive/build pin or downloaded source claimed. Local gcc 14.2.0 and OpenSSL headers 3.5.7/runtime 3.5.5 mismatch persists, despite package metadata reporting libssl-dev and libssl3t64 3.5.7-1~deb13u2. Actual loaded libcrypto.so.3 SHA-256 817bad46d13343da6b96045a0629d2d675f21f5d5aacf5546ab9d424fb601e2c. Package versions alone do not establish runtime identity. Reject mismatched headers/loaded libraries; isolated source build must record source digest, Configure flags, compiler, installed header/library digests, runtime provider identity, dynamic linkage and explicit default-provider property selection. Keep tested pure Ed25519 one-shot EVP API; no FIPS claim. Run RFC 8032 known answer, altered signature, unavailable provider and actual TLS 1.3 exporter tests on the exact matched build before approval.

Reproduction of local parser/serialization probes from repository root (reference test, not runtime code; use only the local 2.14 library with observed ABI and flags; in C integration use actual pinned header and json_decref):

~~~python
import ctypes as c, ctypes.util, json, hashlib, base64, subprocess
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

j = c.CDLL(ctypes.util.find_library("jansson"))
libc = c.CDLL(None)
j.jansson_version_str.restype = c.c_char_p
assert j.jansson_version_str() == b"2.14"
j.json_loadb.argtypes = [c.c_char_p, c.c_size_t, c.c_size_t, c.c_void_p]
j.json_loadb.restype = c.c_void_p
j.json_delete.argtypes = [c.c_void_p]
j.json_delete.restype = None
j.json_dumps.argtypes = [c.c_void_p, c.c_size_t]
j.json_dumps.restype = c.c_void_p
libc.free.argtypes = [c.c_void_p]
libc.free.restype = None

cases = [
 ("valid", b'{"a":1}', True),
 ("duplicate", b'{"a":1,"a":2}', False),
 ("escaped duplicate", br'{"a":1,"\u0061":2}', False),
 ("nested duplicate", br'{"o":{"a":1,"\u0061":2}}', False),
 ("invalid UTF8", b'{"a":"\xff"}', False),
 ("overlong UTF8", b'{"a":"\xc0\xaf"}', False),
 ("unpaired surrogate", br'{"a":"\ud800"}', False),
 ("raw NUL", b'{"a":"a\x00b"}', False),
 ("escaped NUL", br'{"a":"a\u0000b"}', False),
 ("trailing object", b'{"a":1}{}', False),
 ("trailing NUL", b'{"a":1}\x00', False),
 ("truncated", b'{"a":', False),
 ("array root", b'[]', True),
 ("escaped valid key", br'{"\u0061":1}', True),
 ("valid Unicode", b'{"a":"\xe2\x82\xac"}', True),
 ("whitespace", b' {"a":1} ', True),
]
for name, raw, expected in cases:
    p = j.json_loadb(raw, len(raw), 1, None)
    got = bool(p)
    if p:
        j.json_delete(p)
    assert got == expected, name

def dump(raw):
    p = j.json_loadb(raw, len(raw), 1, None)
    assert p
    try:
        out = j.json_dumps(p, 0x20 | 0x80)
        assert out
        try:
            return c.string_at(out)
        finally:
            libc.free(out)
    finally:
        j.json_delete(p)

v = json.loads(Path("schemas/gate-0.6.3.3/broker-v3-vector.json").read_text())
a = dict(v["assertion"])
sig = base64.urlsafe_b64decode(a.pop("signature_base64url") + "==")
raw = json.dumps(a).encode()
py = json.dumps(a, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
node = subprocess.check_output([
    "node", "-e",
    'const fs=require("fs"),a=JSON.parse(fs.readFileSync(0,"utf8"));'
    'process.stdout.write(JSON.stringify(Object.fromEntries('
    'Object.entries(a).sort(([a],[b])=>a<b?-1:a>b?1:0))))'
], input=raw)
assert py == dump(raw) == node
pre = b"CEPHAS-POWEROPS-SESSION-REGISTRATION-V3\x00" + py
assert len(pre) == v["preimage_length"] == 1097
assert hashlib.sha256(pre).hexdigest() == v["preimage_sha256"]
Ed25519PublicKey.from_public_bytes(bytes.fromhex(v["public_key_hex"])).verify(sig, pre)
for raw, expected in [
    ('{"\ue000":1,"😀":2}'.encode(), '{"😀":2,"\ue000":1}'.encode()),
    (b'{"n":1.0}', b'{"n":1}'),
    (br'{"s":"\u000f"}', br'{"s":"\u000f"}'),
]:
    assert dump(raw) != expected  # Known nonconformance, NOT a JCS pass.
~~~

Local execution used the exact signed assertion fields retrieved from the pinned fixture, not a checked-out full repository. The repository-root reproduction above substitutes reading the existing fixture file for those copied values. No full suite or source build performed. **NA-03 remains BLOCKED**: supported parser candidate identified and its older runtime behavior verified; general JCS candidate and matching OpenSSL acquisition/build attestations still outstanding. Do not grant runtime implementation authorization on this basis. Next preparatory action: obtain verified source artifacts and a conforming full canonicalizer candidate, then run bounded C integration tests; no repeated CI for Markdown-only evidence. No change to §0–9 or historical schemas.

### 10.15 NA-03 source acquisition locks and numeric conformance experiment — 2026-12-01

**Status: preparatory evidence only; no implementation authorization.** Parent 6ec6ee9e83f74c637e5df5be0fd7f0c0fdc817a5. Preserve §10.4 and §10.14 blockers.

#### Release acquisition identifiers

Retrieved official upstream GitHub release metadata and annotated tag objects through the GitHub API. These expected hashes are acquisition metadata, NOT local archive verification or an independent publisher-signature check.

| Candidate | Annotated tag object | Source commit | Release asset SHA-256 (API metadata) |
| --- | --- | --- | --- |
| Jansson v2.15.1 | 1749b187dc516909df82a2769a990078230c6a76 | dbb5fb3636e155fccfce4cd215de752779bd6971 | 0c7114dc0b2d22a670724a1f95922029d7077c19dbf79a584cb8084d2f267f2f |
| OpenSSL openssl-3.5.9 | d0ca66a1abe52545f14eca635c648932fcde5615 | 45e844fa2a14ec92d146bd8f5778ac130b6625fb | 603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a |

Sources: https://api.github.com/repos/akheron/jansson/releases/tags/v2.15.1 and https://api.github.com/repos/openssl/openssl/releases/tags/openssl-3.5.9 . Jansson release date 2026-07-01; asset jansson-2.15.1.tar.gz, 623952 bytes. OpenSSL release date 2026-09-29; asset openssl-3.5.9.tar.gz, 53279637 bytes. GitHub reports the Jansson tag verified/valid and the OpenSSL tag unverified/unknown_key; these are API statuses, not author-side cryptographic verification. Detached signature metadata: Jansson .tar.gz.asc SHA-256 0565dadd1dec2b4e4b0025477ad929a5711795fc6ad6369e9f81cf4253d7f3d2; OpenSSL .tar.gz.asc SHA-256 bdccf2057a7c4ae377b40e832cb8c632ae8b532d4fb64cc7b843066eee748f89. Local curl attempts failed with host-resolution errors (GitHub and raw.githubusercontent.com); browser asset access also failed. No archive obtained, no source build performed. Do not claim the release assets or signatures have been locally verified.

Next acquisition acceptance: download the two exact release assets and detached signatures in authorized developer environment; verify sizes and SHA-256 against these metadata; independently verify publisher key fingerprints and detached signatures, and verify expected source provenance before unpacking/building. Build in isolated prefix with fixed compiler/configuration, reproducible logs and test results, matching OpenSSL headers and actual loaded libraries/provider, no system library fallback. Maintain licenses, SBOM and complete build/artifact digests. Recheck upstream security advisories before accepting these versions. No approval of an unavailable artifact.

#### C-compatible JCS candidate architecture

Propose a narrowly bounded in-process C implementation: pinned Jansson parser with JSON_REJECT_DUPLICATES and pre-parse size/depth/resource controls; separate recursive JCS serializer; exact UTF-16 code-unit property ordering, RFC 8785 escaping and verified shortest IEEE binary64 number conversion with ECMAScript notation thresholds. Consider Ryu's C d2s_buffered_n as the number component, not the entire JCS implementation. RFC 8785 cites Ryu at commit 27d3c55; resolved full upstream SHA 27d3c5514a029225a960fc49a9dda9d58508b40c, GitHub commit verification reported valid. Inspected ryu/ryu.h blob 558822ab8bf16e55d6f05317c8afb9babd85e406, exposes bounded caller-buffer d2s_buffered_n(double,char*); Apache 2.0 or Boost 1.0 licensing indicated. Source https://github.com/ulfjack/ryu/tree/27d3c5514a029225a960fc49a9dda9d58508b40c ; RFC https://www.rfc-editor.org/rfc/rfc8785.html . Require security/maintenance review, full pinned-source inventory, exact output buffer bound and build evidence before adopting. The historical RFC-cited commit is a reconnaissance baseline, not a claim that this old commit is the preferred supported release. No Ryu code compiled in this experiment.

Keep duplicate decoded-key rejection before map construction, preserve Unicode scalars without normalization, disallow lone surrogate, invalid UTF-8, nonfinite numbers and out-of-domain integer rounding, retain exact raw canonical-byte check on signed wire objects. Jansson integer/real representation must not silently round protected identity/generation values. Full generic JCS input policy (including U+0000 behavior and large binary64 values) must be reconciled with strict application-specific schema constraints. Do not claim the strict broker subset accepts all general JCS inputs. No embedding Node, external process or C++ runtime into PostgreSQL is selected; the standalone C++ experiment below is a numeric oracle candidate only. No security-critical patch work.

#### Actual standalone numerical compatibility experiment

Local g++ (Debian 14.2.0-19) 14.2.0, C++17, -O2 -Wall -Wextra -Werror. Used std::to_chars scientific shortest representation with explicit ECMAScript decimal/exponent formatting, rejecting nonfinite binary64 and normalizing signed zero. Independent comparison against Node.js v22.16.0 JSON.stringify on identical binary64 bit patterns. Executed 26 fixed RFC Appendix B cases (including invalid nonfinite values), 11372 distinct positive/negative neighboring bit patterns around powers of ten, and 100000 deterministic pseudorandom 64-bit patterns. 111398 total comparisons; zero mismatches with V8, zero mismatches with fixed expectations. Input corpus SHA-256 f0a78eeb1bdc250f79c1056f22b3a2b849bd4a7218fd353085f863513d75352d; newline-delimited output SHA-256 db1bd1ea1b46ce21ff8ea3eb21ff696400ff2c8597d958b8266643c9e3374a01. Not exhaustive binary64 proof; this is NOT a test of Ryu, Jansson 2.15.1 or complete RFC 8785 implementation. V8 is one independent number oracle; existing two-library JCS tests and RFC fixtures still required.

Reproduction: save following standalone source as number_probe.cpp in a disposable local directory. Compile g++ -std=c++17 -O2 -Wall -Wextra -Werror number_probe.cpp -o number_probe.

~~~cpp
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <limits>
static_assert(sizeof(double)==8 && std::numeric_limits<double>::is_iec559);
std::string format(double x) {
 if(!std::isfinite(x)) return "REJECT";
 if(x==0) return "0";
 bool neg=std::signbit(x); if(neg)x=-x;
 char buf[128]; auto r=std::to_chars(buf,buf+sizeof(buf),x,std::chars_format::scientific);
 if(r.ec!=std::errc()) throw std::runtime_error("to_chars");
 std::string s(buf,r.ptr); auto ep=s.find('e'); if(ep==std::string::npos)throw std::runtime_error("exponent");
 int e=std::stoi(s.substr(ep+1)); std::string d=s.substr(0,ep);auto dot=d.find('.');if(dot!=std::string::npos)d.erase(dot,1);
 std::string out;
 if(e>=-6&&e<21){int n=e+1;if(n<=0)out="0."+std::string(-n,'0')+d;else if((size_t)n>=d.size())out=d+std::string(n-d.size(),'0');else out=d.substr(0,n)+"."+d.substr(n);}
 else {out=d.substr(0,1);if(d.size()>1)out+="."+d.substr(1);out+="e";if(e>=0)out+="+";out+=std::to_string(e);}
 return neg?"-"+out:out;
}
int main(){std::string h;while(std::cin>>h){uint64_t u=std::stoull(h,nullptr,16);double d;std::memcpy(&d,&u,8);std::cout<<format(d)<<'\n';}}
~~~

Reproduce corpus and compare from same directory with Python 3 and Node 22.16.0 (path to binary adjusted from local temporary directory; test data unchanged):

~~~python
import random,struct,subprocess,hashlib
r=random.Random(8785)
known={
'0000000000000000':'0','8000000000000000':'0','0000000000000001':'5e-324','8000000000000001':'-5e-324',
'7fefffffffffffff':'1.7976931348623157e+308','ffefffffffffffff':'-1.7976931348623157e+308',
'4340000000000000':'9007199254740992','c340000000000000':'-9007199254740992','4430000000000000':'295147905179352830000',
'7fffffffffffffff':'REJECT','7ff0000000000000':'REJECT',
'44b52d02c7e14af5':'9.999999999999997e+22','44b52d02c7e14af6':'1e+23','44b52d02c7e14af7':'1.0000000000000001e+23',
'444b1ae4d6e2ef4e':'999999999999999700000','444b1ae4d6e2ef4f':'999999999999999900000','444b1ae4d6e2ef50':'1e+21',
'3eb0c6f7a0b5ed8c':'9.999999999999997e-7','3eb0c6f7a0b5ed8d':'0.000001',
'41b3de4355555553':'333333333.3333332','41b3de4355555554':'333333333.33333325','41b3de4355555555':'333333333.3333333','41b3de4355555556':'333333333.3333334','41b3de4355555557':'333333333.33333343',
'becbf647612f3696':'-0.0000033333333333333333','43143ff3c1cb0959':'1424953923781206.2'}
bound=set()
for e in range(-323,309):
    u=int.from_bytes(struct.pack('>d',10.0**e),'big')
    for delta in range(-4,5):
        if 0<=u+delta<2**63:
            bound.add(f'{u+delta:016x}')
            bound.add(f'{(u+delta)|2**63:016x}')
randoms=[f'{r.getrandbits(64):016x}' for _ in range(100000)]
inputs=list(known)+sorted(bound)+randoms
raw=('\n'.join(inputs)+'\n').encode()
cpp=subprocess.check_output(['./number_probe'],input=raw).decode().splitlines()
node=subprocess.check_output(['node','-e','const fs=require("fs");for(const h of fs.readFileSync(0,"utf8").trim().split(/\\s+/)){const x=Buffer.from(h,"hex").readDoubleBE();console.log(Number.isFinite(x)?JSON.stringify(x):"REJECT");}'],input=raw).decode().splitlines()
assert len(cpp)==len(node)==len(inputs)==111398
assert all(cpp[i]==v for i,v in enumerate(known.values()))
assert cpp==node
print(hashlib.sha256(raw).hexdigest())
print(hashlib.sha256(('\n'.join(cpp)+'\n').encode()).hexdigest())
~~~

#### Remaining NA-03 decision and next work

Acquisition identifiers are established from upstream metadata; exact source archive and build verification remain BLOCKED by developer environment access. Numeric compatibility experiment passed; full in-process C canonicalizer is NOT implemented or selected as an approved dependency. Resolve parser/serializer resource bounds, Ryu source selection/build and integration, recursive UTF-16/string/nested-object and malformed-input corpus, two independent complete JCS oracles and exact OpenSSL build/provider/exporter checks before claiming NA-03 resolution. If access remains blocked, continue other permitted preparatory work (NA-05 machine-readable lock refinement and NA-08 native storage source reconnaissance) while tracking this explicit acquisition blocker. Do not repeatedly run CI to compensate for unavailable verified sources. This commit is Markdown only and deliberately skips full CI under §10.13; final consolidated executable/acceptance HEAD requires full CI. PR remains draft, no merge or deployment.

### 10.16 NA-05 / NA-08 — source-verified lock and native-storage refinement — 2026-12-01

**Status: PROPOSED, NOT EFFECTIVE.** Parent 54ccff1c7898b0c13e839647ca7c1d4489d1cda5. Preserve sections 0–9 and the existing lock-order.v1.json (blob 35328bc6037e7bd8814e5f5a2c01e30dbe0f4356). No PostgreSQL patch, migration, privilege or workflow change. Independent review approval of the consolidated amendment remains mandatory.

#### A. Exact pinned source findings

Inspected upstream PostgreSQL REL_16_16 commit c0534eb02de050ac1035ad7b3ad7c3f02980f153, not a different major version. All paths below resolve under https://github.com/postgres/postgres/blob/c0534eb02de050ac1035ad7b3ad7c3f02980f153/ . Source review is not execution evidence.

| Source path | Blob SHA | Lines / finding |
| --- | --- | --- |
| src/backend/catalog/indexing.c | 522da0ac8556f7971ad907cbc57ee667e0cef2b3 | 130–139 asserts no expressions, partial predicates, exclusion or deferred uniqueness; 170–179 index insertion. CatalogTupleInsert is unsuitable for the candidate partial unique active-backend index. |
| src/backend/executor/execMain.c | 6ba5fbd3cd236ac63975bde630dae42b36396789 | 2010–2092 ExecConstraints handles NOT NULL and CHECK via ExecRelCheck. Does not replace FK validation or index insertion. |
| src/backend/executor/execIndexing.c | 2aaf2b1398fc15ad29767526d874c93d378a6933 | 156–204 opens indexes with RowExclusiveLock; 364–380 evaluates partial predicate; 414–438 selects uniqueness mode and calls index_insert. Immediate unique index requires UNIQUE_CHECK_YES, not partial/speculative checking. |
| src/backend/executor/nodeModifyTable.c | e2c0cbc5097cf0f23dc4fc2f5689dd22c17a1357 | 1026 ExecConstraints; 1161 table_tuple_insert; 1167 ExecInsertIndexTuples; distinct operations. Do not invoke general ExecInsert without reviewing trigger, policy and callback reachability. |
| src/backend/access/heap/heapam_handler.c | 5a17112c91ea5c1e3f0b0d76a15dc74acb90b83b | 241–252 heapam_tuple_insert calls heap_insert; heap write alone is insufficient. |
| src/backend/access/index/indexam.c | 715e91e25f011158a0fa2d179a7b9bc831fc75df | 138 index_open; 218 index_insert. Native index AM entry requires correct tuple/index state and reviewed AM/opclass. |
| src/backend/access/nbtree/nbtinsert.c | d33f814a938acb282f9cd7c8841ad511a75469da | 187–237 unique check can wait for another transaction via XactLockTableWait or speculative token; releases buffer before wait and searches again. Unique-index conflicts are transaction waits, not mere logical key comparisons. |
| src/backend/utils/adt/ri_triggers.c | 8fc563150a383f3b648e99d89e51fb9c91c650ca | 267 RI_FKey_check; 390–431 parent lookup FOR KEY SHARE; 452 RI_FKey_check_ins. FK semantics are implemented through triggers and checks, not automatically by heap insertion. |
| src/backend/commands/trigger.c | 6809931dfab460ab7c2b42f9dd862501ef4a89cb | 5099 AfterTriggerEndQuery; 6409–6450 RI trigger classification. Generic trigger dispatch cannot establish absence of caller-controlled callbacks. |
| src/backend/access/transam/xact.c | 662078daf9180b47c36cf21fd0f1e5a21a6e4569 | 1440–1485 forceSyncCommit selects XLogFlush before commit-tree publication; actual fsync/WAL/crash proof still required. |

Repository inspection: migrations/0002_powerops_session_identity_rls.sql (blob f2bb6100610e50ace2fe28b22ce0ce94755cbba4) defines powerops_security.db_principal_scopes keyed by db_role name with text tenant/business-unit fields. Migration 0005 (blob 308f829c96dabbf3b46453dc6091692539a97fd8) adds text principal_id. These are not the proposed protected UUID/versioned login-binding, identity-mapping and provisioning parent relations. Candidate fixture v2 (blob 5e13fead1caaa4166c18a8503c48b503ce4dd90a) has no parent FKs. It would be incorrect to claim existing parent identities, real OIDs or complete referential enforcement.

#### B. NA-05 decision proposal: deliberately simpler rank-2 writer serialization

For the initial single-database, non-HA prototype, propose replacing the *unapproved* three-bucket design in §10.6 with one pre-provisioned singleton row guard, acquired immediately after **all** required rank 0 and 1 parent locks, before any session/epoch row. This serializes all rank-2 mutation paths, avoids having to prove separate guard coverage for every replay key, registration UUID collision, full tuple and partial-active tuple in the initial prototype. It does not supersede binding lock-order.v1.json until independent approval. No claim that this is a scalable final architecture. Readers take SHARE, writers UPDATE; no lock upgrade. Every path touching rank 2 participates, including retirement, disablement touching sessions, reconciler, provisioning/cleanup when permitted; no bypass by legacy maintenance functions. Every writer takes the guard before its first rank-2 row read or write. All rank-0/1 parent identities for all affected sessions and scopes, including trusted lifecycle actor and causal reference requirements at their assigned ranks, must be determined and acquired without returning to a lower rank; if discovery reveals another lower-rank dependency, abort, no in-transaction retry or same-backend registration retry. Scope locks are still acquired after rank-2 resolution; no later rank-2 lock. Guard held to commit/abort. No online maintenance, no untrusted DML, no advisory locks.

The following machine-readable **candidate** is included inline to avoid prematurely changing the normative schema or triggering CI. It specifies proposed logical relation/index names, NOT existing catalog OIDs. The proposed schema name and guard/parent objects do not exist in deployed migrations; they require final DDL, protected offline provisioning and exact source/API validation.

~~~json
{
  "schema_token": "cephas.powerops.rank2-refinement-candidate.v1",
  "status": "proposed_not_effective",
  "parent_lock_order_blob": "35328bc6037e7bd8814e5f5a2c01e30dbe0f4356",
  "isolation": "READ COMMITTED",
  "prototype": "single_database_single_instance",
  "rank": 2,
  "subranks": [
    {
      "subrank": 0,
      "relation": "powerops_authority.rank2_guard",
      "index": "rank2_guard_pk",
      "key": {"guard_id": 1},
      "reader_lock": "FOR SHARE",
      "writer_lock": "FOR UPDATE",
      "missing_row": "deny_and_quarantine",
      "lock_upgrade": "forbidden"
    },
    {
      "subrank": 1,
      "class": "session_registration_epoch",
      "order": "registration_uuid_bytes_then_backend_tuple",
      "read_lock": "FOR SHARE",
      "write_lock": "FOR UPDATE"
    },
    {
      "subrank": 2,
      "relation": "powerops_authority.assertion_replay",
      "unique_index": "assertion_replay_pk",
      "key": ["assertion_jti"]
    },
    {
      "subrank": 3,
      "relation": "powerops_authority.idp_replay",
      "unique_index": "idp_replay_pk",
      "key": ["idp_issuer", "idp_jti"],
      "comparison": "exact_ASCII_bytes_C_collation"
    },
    {
      "subrank": 4,
      "relation": "powerops_authority.session_registration",
      "index_order": ["session_registration_pk", "session_backend_nonce_uq", "session_active_backend_uq"],
      "active_predicate": "registration_state = 'active'",
      "conflict": "abort_entire_registration_and_terminate_backend"
    }
  ],
  "parent_locks": "all_rank0_then_all_rank1_before_guard",
  "scope_locks": "all_rank3_after_complete_rank2_plan",
  "relation_index_locks": "preopen_complete_approved_set_in_fixed_order_no_upgrade",
  "retry_registration": "fresh_physical_backend_and_fresh_authentication_only",
  "cleanup": "offline_fenced_only",
  "authority_serialization": "no_advisory_locks",
  "runtime_proof": "outstanding"
}
~~~

**Important ordering nuance:** the rank-2 reservations are not permission to insert durable authority state before scope and remaining eligibility locks. Under exclusive guard, check exact replay/active-key absence and construct the immutable plan; acquire all required later locks and validate state before performing atomic writes. Physical unique-index insertion may occur after rank-3–19 locks only if the approved proof establishes exclusive guard coverage for every competing writer, preopened relation/index locks and no new lower-rank FK/tuple acquisition. Otherwise redesign or deny. The JSON subranks identify the intended reservation and insertion order, not a claim that an index reservation API exists. No speculative insertion, ON CONFLICT update, missing-row SELECT FOR UPDATE or assumption that the guard replaces real unique indexes. A unique violation after precheck is fatal; abort all rows/audit/outbox, terminate backend. Existing committed conflicting key also denies. Guard loss, inconsistent catalog, unapproved writer or unknown lock dependency denies. Global writer guard may hold during later audit locks; measure latency, starvation and admission pressure, timeouts must fail closed. Broader bucket concurrency is deferred until reviewed as a separate change.

#### C. Abstract local lock-schedule evidence (not PostgreSQL)

Executed a finite shared/exclusive-lock model in a standalone JavaScript tool environment. Four plans per scenario (two writers, two readers), acquire ordered rank 0, 1, guard, session row, scope, chain head, manifest and outbox locks, release all on completion, no upgrades. Enumerated reachable schedules with overlapping/disjoint parents, scopes and session rows.

| Scenario | Reachable states | Deadlocked states |
| --- | ---: | ---: |
| Same parent | 464 | 0 |
| Different parents | 2368 | 0 |
| Shared scope | 1312 | 0 |
| Common session row across different parents/scopes | 2368 | 0 |
| Total | 6512 | 0 |

This is a deliberately limited abstract model: does not represent PostgreSQL heavyweight relation locks, XID waits, FK triggers, MVCC, deadlock detector, multiple parent/session rows, aborts, maintenance or callback paths. Does not prove the native protocol deadlock-free. No actual PostgreSQL concurrency test performed. Reproduction logic: enumerate vectors of four program counters, each step acquires next lock if no incompatible lock held by another unfinished plan; commit releases all; visit distinct states; terminal unfinished vector without enabled step is a model deadlock. Plans use writer X / reader S for ranks 0,1,guard,session; X for rank3,17,18,19. In same-parent use one binding/mapping/scope; in different-parent use four distinct bindings/mappings and scopes s,t,s,t; shared-scope bindings a,b,a,c mappings m,n,m,o, one scope; common-session four distinct bindings/mappings/scopes and common session resource. Manifest/outbox keys distinct by transaction. Real multi-row and XID-wait evidence remains mandatory.

#### D. NA-08 protected relation and native execution contract candidate

Proposed namespace powerops_authority, NOLOGIN non-superuser owner powerops_authority_owner, no reachable membership for runtime/broker roles. Names below are logical design targets, not assertions of existing relations. All protected mutable tables logged, ordinary heap and immediate btree indexes only, no partitions, inheritance, generated/default callbacks, expression indexes, exclusion constraints, deferred uniqueness, arbitrary collations/opclasses, untrusted triggers/rules/RLS functions or extension-provided access methods. No user-supplied SQL/search_path. Existing runtime RLS protection must not be weakened. New private schema and privileges require separate implementation and real-login privilege closure.

| Logical relation | Required keys and constraints | Assigned lock responsibility |
| --- | --- | --- |
| login_binding | immutable UUID PK; cluster/db/role generation and login epoch; active status | rank 0; exact protected parent |
| identity_mapping | immutable (mapping UUID, version) PK, binding UUID parent, original principal and tenant/BU, credential/authn generation and active status | rank 1; exact mapping parent |
| rank2_guard | singleton guard_id=1 PK, no runtime insertion/update/deletion | rank 2.0 |
| session/epoch | protected epoch record and existing session UUID | rank 2.1; complete epoch schema outstanding |
| assertion_replay | assertion UUID PK; finite expiry and retain_until >= expiry + 30s | rank 2.2 |
| idp_replay | exact C-collated issuer/JTI composite PK; ASCII/length and finite retention constraints | rank 2.3 |
| session_registration | UUID PK; unique full backend+nonce; partial unique active backend; closed lifecycle/state, nonce bytea 32, trust/identity/scope and captured epochs | rank 2.4 |
| scope_mutex / anchor_contract / chain_head / mutation_manifest / outbox | existing normative class responsibilities; exact successor DDL and version bindings required | ranks 3,16,17,18,19 |

Protected parent identity must include cluster/database/role generations and configuration generation from NA-01, exact UUID binding and immutable mapping-version reference. Proposed native equivalent FK checks: acquire parent rows at rank 0/1 with approved lock mode, re-read latest committed identity/active status under READ COMMITTED after any wait, verify child composite identity matches exact immutable version and scope, hold parent locks through durable commit. Parent deletion/key change forbidden online; disablement/reassignment through same ordered authority path and retirement; maintenance offline must verify retained references and immutable history. No FK from long-lived session to expiring replay rows. If actual SQL FK constraints are introduced, their system RI triggers and implicit KEY SHARE behavior must be explicitly reconciled with native checks and prelocked parents; native bypass of generic trigger dispatch does not automatically enforce FK. Do not claim equivalent referential integrity until deletion/update/restore tests pass.

Proposed implementation sequence, subject to further source-specific review:
1. Establish backend-local trusted internal mode only after approved startup/authentication; preopen fixed complete relation/index set by protected provisioned OIDs in deterministic order with compatible required locks; no late lock upgrade or dynamic lookup. Validate namespace, owner, persistence, AM, tuple descriptor/type OIDs, exact constraint expressions, index columns/opclass/collation/predicate/valid/ready/live/immediate flags, ACLs and dependency closure against versioned provisioning inventory. Missing or changed metadata denies. Relation/OID stability must be fenced against DDL; a name match alone is insufficient. No catalog self-certification.
2. Acquire all parent and rank-2 guard/row locks; resolve complete scope and later lock plan. Construct server-owned tuples with checked types, finite integer microseconds and exact byte constraints. Check every NOT NULL and CHECK predicate and approved immutable parent reference; reject any unapproved callable expression. ExecConstraints/ExecRelCheck and ExecInsertIndexTuples are source anchors, not preapproved callable APIs: audit EState/ResultRelInfo initialization, expression dependencies, error-detail leakage, trigger/policy hooks and resource lifetimes. If using a dedicated reviewed internal equivalent, prove equivalence constraint by constraint.
3. Only after all authority locks and freshness/eligibility checks, insert heap tuples through reviewed WAL-logged table/heap path, insert all index entries using immediate uniqueness enforcement; explicitly evaluate partial-active predicate, no catalog insertion shortcut, no skipped invalid indexes. Retirement UPDATE needs its own reviewed tuple/index maintenance path, including HOT eligibility and old active-index entry semantics; do not treat it as insert. Any constraint/index/FK/metadata or error cleanup failure aborts the entire transaction. Translate outward auth failure to generic FATAL 28000 without exposing row details; protected internal diagnostics subject to audit policy.
4. Write complete changed-object manifest, events, chain-head CAS and outbox in same transaction under ranks 17–19. Recheck exact live identity and expiry after blocking waits and before commit initiation; ForceSyncCommit, fsync enabled and logged relations, no local sync override by caller. On successful commit clear internal mode and verify readiness conditions; uncertain commit means terminate, fresh upstream authentication, later trusted retirement. No user rollback undoes registration. Real WAL, crash, recovery and F-06 external ledger proof still required.

#### E. Acceptance matrix and next preparatory work

| Required evidence | Status |
| --- | --- |
| Exact source/API reconnaissance above | Partial evidence obtained |
| Machine-readable rank-2 proposal | Inline candidate, review required |
| Abstract lock model | 6512 reachable states, zero modeled deadlocks |
| Final relation/index/FK schema, actual OIDs and protected configuration inventory | OPEN |
| Exact preopen relation/index ordering, implicit-lock graph and all call paths | OPEN |
| Real concurrent duplicate assertion/IdP/backend, different scopes, retirement, disablement, parent conflict and deadlock tests | OPEN |
| Native constraint/index and FK-equivalent proof using actual patched server | BLOCKED pending normative approval |
| Crash/uncertain commit, durable audit/outbox and WAL/restore/failover | OPEN |

NA-05 and NA-08 remain open; this is meaningful preparatory evidence, not authorization to write security-critical PostgreSQL code. Next consolidate NA-06/07 complete immutable replay/session/actor/cleanup reconstruction and NA-09 signed audit transition/ledger schema, using exact existing contracts; persistent witness and dependency source acquisition remain explicit blockers. All prior independent findings remain tracked. No change to production source, existing schemas, workflow settings or protection. Markdown-only update deliberately skips CI under §10.13. Final exact amendment HEAD requires full validation and independent approval. PR stays draft/open/unmerged.

### 10.17 NA-06 / NA-07 — immutable mutation reconstruction and replay cleanup — 2026-12-01

**Status: PROPOSED, NOT EFFECTIVE.** Parent 81c4281fa17d953719bc4540940d531791d0e758. No executable or historical schema changes. Preserve §0–9, all previous findings and existing authoritative version hierarchy until independent acceptance. This is a consolidation within the same amendment, not a new engineering gate.

#### A. Exact current-contract findings

Inspected audit-registry-v2.schema.json (blob 91c44aeaa1af6cbd4ae4c4b06d914cee52465d55), audit-transition-candidate-v3.schema.json (ae57862abe2d1654a1a3ce68fd40853eb47b63bb), session-audit-candidate-v3.schema.json (ab11d2d878d665a276cc0400492a1f2c360f99ed) and src/gate-0.6.3.2-semantic-verifier.js (20db6c78b2e9dc6361de7aed026e19bcefa807e8) at parent. V2 catalogue has 62 routes including two session lifecycle events. Existing semantic verifier eventMatchesManifest explicitly requires registry v2, envelope v2, mutation v1 and manifest v1; it does not implement V3 dispatch. reconstructMutationEvents checks manifest validity, count, contiguous order, canonical manifest hash and event/manifest consistency, but it does not independently reconstruct protected changed-object state, actor or causal facts. Do not extend V2 behavior silently or claim production reconstruction. The candidate manifest v2 changed_objects requires non-null resulting_version and resulting_state_sha256; it cannot accurately represent physical replay-row deletion. Candidate session-state.v1 lacks original principal and immutable provisioning snapshot digest. These are additional integration blockers, not reasons to reinterpret historical records.

#### B. Proposed route transition and exact dispatch

Freeze existing V1/V2 artifacts, fixtures and serializers byte-for-byte. Preserve 62 historical V2 routes, 60 proposed unchanged V2 write routes, and two proposed session lifecycle V3 write routes. Add two proposed offline replay-cleanup routes only after explicit independent approval:

| Mutation | Event | Exact proposed payload token | Scope |
| --- | --- | --- | --- |
| session_registration.created | identity.session-registration-created | cephas.powerops.audit-payload.identity-session-registration-created.v3 | one verified tenant/BU |
| session_registration.retired | identity.session-registration-retired | cephas.powerops.audit-payload.identity-session-registration-retired.v3 | one verified tenant/BU |
| assertion_replay.cleaned | identity.assertion-replay-cleaned | cephas.powerops.audit-payload.identity-assertion-replay-cleaned.v3 | historical creation scope |
| idp_replay.cleaned | identity.idp-replay-cleaned | cephas.powerops.audit-payload.identity-idp-replay-cleaned.v3 | historical creation scope |

All four prospective V3 routes require registry_token cephas.powerops.audit-payload-registry.v3, registry_version 3, event_envelope_schema_token cephas.powerops.audit-event-envelope.v3, mutation_schema_version cephas.powerops.mutation.v2, manifest_schema_token cephas.powerops.mutation-manifest.v2 and exact payload token, mutation and event pair from catalogue. This is a proposed explicit revision of the **unapproved** V3 candidate and manifest v2, not a change to an active contract; retain prior candidate files for historical review. Freeze final schema revision at a reviewed commit before any writes. No inference from token suffix or fallback. V2 verifier remains separate; V3 writer cannot call historical verification mode to bypass new-route requirements. Candidate inventory = 64 logical routes (62 retained plus two proposed cleanup routes); NOT a complete final catalogue. Broker trust genesis, generation advance, exceptional recovery/key replacement, identity provisioning creation/change and credential-generation lifecycle require reviewed mutation coverage with complete state and scopes. They remain blocked under NA-04/NA-01; do not allow unregistered operations. When those changes affect multiple tenant/BU scopes, emit one ordered event per distinct affected scope; global event only where no tenant/BU affected. Existing §3.2 canonical scope ordering remains binding. No silent global substitution or empty event set.

#### C. Immutable facts and proposed closed object contracts

Before accepting a mutation, independently reconstruct exact protected before/after facts from server-owned authority rows, signed assertion and trust evidence, verified catalog configuration, locked principal mappings and verified initiating mutations. Consumer must reconstruct from the immutable committed evidence and its independently trusted checkpoints, not trust the incoming manifest's own assertions as authority. Store exact canonical preimages or immutable content-addressed evidence with retention and access controls; SHA-256 alone cannot reconstruct missing bytes. No raw IdP credential or private key in audit records. Preserve JTI exact value as required by replay and existing audit contract; protect personal identifiers within customer boundary.

Proposed session-state.v2 revision of candidate v1: retain all previous fields and add subject_principal_id, immutable provisioning snapshot digest and signed assertion digest. The provisioning snapshot binds cluster UUID, exact database/role OIDs and generations, allowed identity names, login binding, mapping/version and configuration generation; final exact schema and name representation to reconcile with NA-01. Store/reconstruct all fields with exact closed type bounds from the V3 broker and approved state schema; never use the challenge/exporter as the independent server session nonce. The signed assertion digest covers complete canonical signed assertion, including signature. Verification additionally requires actual TLS exporter, challenge, broker key/time/epoch and trust witness evidence; fixture values do not prove those facts. Original principal survives retirement; role, identity, trust, scope, assertion and replay identifiers remain immutable. Only active -> retired allowed; no reuse or reactivation. User cannot nominate actor, scope, changed object or causal record.

Replay-state.v1 proposed closed fields: schema_token, kind (assertion_replay or idp_replay), exact key (closed tagged object: assertion_jti OR idp_issuer and idp_jti), registration_id, creation_mutation_id, expires_at, retain_until, scope_kind, tenant_id, business_unit_id. At creation bind assertion expiry or original IdP expiry respectively; retain_until at least respective expiry plus 30 seconds; database authoritative microsecond arithmetic; no shortening. Live table uniqueness remains assertion JTI or exact issuer/JTI, not a hash. Audit object identity for replay occurrence is a domain-separated digest of canonical tagged key and creation mutation UUID (occurrence identity), with exact typed original key retained; a future occurrence cannot overwrite an old immutable journal entry. No conflation of live uniqueness and historical occurrence identity. Digest collision or duplicate identity disagreement quarantines. Final domain/schema tokens and native storage columns require explicit reconciliation. Candidate v2 stock DDL is insufficient: it lacks provenance and historical scope on replay rows. No foreign key from long-lived sessions to expiring replay rows.

Proposed immutable cleanup record fields: schema_token, kind, exact key, creation_mutation_id, prior_replay_sha256, retain_until, deleted_at, cleanup_mutation_id, scope_kind, tenant_id, business_unit_id; immutable link to complete original replay-state preimage and creation evidence. Audit record occurrence identity separate from live row. One replay occurrence per cleanup mutation in initial prototype. Offline enforced fence, two-person authorized maintenance policy, provisioned lifecycle service actor and verified original scope required; live authority closed. Database time strictly greater than retain_until, not equal. Atomically remove live row and create immutable cleanup record plus manifest/event/head/outbox. Preserve highest cleanup/retention horizon and exact original records for independent recovery verification; deletion does not retire or delete session or shorten any other replay retention. Recovery must prove unexpired row completeness and journal/ledger continuity before admission; unknown evidence quarantines. Exact tombstone retention/cleanup policy and recovery journal storage remain NA-04/09 blockers.

#### D. Manifest, causality and reconstruction rules

Revise only the **unapproved** V3 candidate manifest: closed changed_objects union by operation create/update/delete. Creation requires null prior pair and non-null resulting version/digest; update requires non-null pairs and strictly advanced version; delete requires non-null prior pair, exactly null resulting pair, plus separately enumerated immutable cleanup-record creation in the same manifest. Null is not omitted, empty or fabricated digest. Deletion permitted only for approved replay-cleanup route, not session, authority, historical or audit objects. Keep V1 manifest and all original state semantics unchanged. Exact new affected_object_refs must reference both prior/resulting versions with explicit null for absent side, avoiding legacy v1 single-version ambiguity; no unlisted changed object. Canonical order by defined object type then canonical object identity bytes, duplicate IDs and duplicate scope/event entries denied. Explicit typed key ordering, closed schemas and canonical preimage semantics must be finalized with NA-03/NA-09. Manifest binds actor, complete affected mapping IDs (including actor where required by actual protected mapping relationships), complete object references, before/after digests, verified causal evidence, exact ordered expected scope events and count. All facts derived independently from actual committed state. Compare exact route tuple, mutation/operation IDs, reason, scope, actor, changed-object list and manifest SHA-256; reject any missing/extra/reordered/substituted evidence even if attacker recomputes manifest hash. Existing digest field name mutation_payload_sha256 retains hash of exact canonical manifest semantics. Define authoritative mutation and event envelope schemas before implementation; illustrative fixture below uses a separate candidate representation and does not replace existing schemas.

| Mutation | Required changed objects | Actor and causal condition |
| --- | --- | --- |
| session_registration.created | session absent->active + assertion replay absent->present + IdP replay absent->present | locked authenticated principal, exact provisioning and signed assertion; no initiating mutation |
| session_registration.retired | exact session active->retired, no replay deletion | scope-authorized provisioned lifecycle principal, preserve original subject; actual committed initiating mutation or verified backend termination evidence |
| assertion_replay.cleaned | exact assertion replay present->absent + immutable cleanup record absent->present | scope-authorized maintenance principal; original committed creation; fence and strict expiry |
| idp_replay.cleaned | exact IdP replay present->absent + immutable cleanup record absent->present | same as above, independent IdP retention |

Administrative revocation cause must resolve by immutable committed mutation identity, exact route/version, affected mapping/binding and scope, epoch/version advancement and event/manifest digest, not merely a non-null UUID. For login_binding.disabled, identity_mapping.disabled/changed/reassigned and security_incident.reconciled inspect exact historical schema/semantic facts; an unrelated valid mutation is insufficient. Disablement epoch commit is immediate revocation linearization; session retirement cannot defer deny. No old backend regains authority. Credential/trust rotation and recovery require approved cause routes and independently verified trust/provisioning facts; presently blocked. Disconnect/termination requires trusted recorded live-backend termination proof, not caller reason string. Lifecycle actor and original authenticated subject are distinct. Resolve every actor's mapping and authorized scope under existing rank order; no fake system actor. If multi-scope causal changes need further lower-rank locks, abort and replan outside transaction; actual registration cannot retry on same backend.

Idempotency: exact immutable mutation identity and canonical content replay may reconstruct the same committed ledger entry; same identity/different content quarantines. Idempotent audit processing never authorizes new registration/replay use. Duplicate assertion or issuer/JTI within retention denies authentication regardless of mutation ID. Preserve transaction atomicity under ranks 17–19 and WAL-before-slot-ACK. Physical replay deletion is not logical disappearance of evidence.

#### E. Actual local reference experiment

Executed a standalone Python 3.13.5 reference probe using installed cryptography Ed25519 API and restricted ASCII/safe-integer compact sorted JSON, not a general RFC 8785 implementation. Used the exact existing broker-v3-vector.json signed assertion fields, public key and signature (copied from pinned repository fixture). Independently matched signature preimage length 1097 and SHA-256 f4d34e3f6a36abaf11690f59a93fc22cf148707bf4308678369760c598eae16e; signature verified. Synthetic trusted configuration, principal/scope, lifecycle actor, committed identity_mapping.disabled cause and offline fence facts were supplied explicitly; not live TLS, database or witness evidence.

Four reconstructed reference mutations: registration (3 changed objects), administrative retirement (1), assertion cleanup (2), IdP cleanup (2). 343 counted assertions: 4 positive reconstructions and 339 negative rejections. Mutations to every signed assertion field were signature-rejected. Negative tests covered every top-level manifest/event field substitution and deletion, omitted changed objects/references/expected event, duplicate event, equality/before retention boundary, absent fence, wrong committed cause/mapping/scope, and changes to each changed-object descriptor field in both manifest/event with recomputed manifest hash. Fixture collection digest 4c870b5eac91c94c12074ac9a31045b8bf98a6d96e5ba3647bd927d9b490fc16. Local standalone probe source SHA-256 2f2c3b7d71e8c2f3031eea5ffa8e7a802b75dc50b07cb51c806e101bf17c9130; source supplied separately with author response, not added as executable repository code in this Markdown-only commit.

Important limitation: the probe compares exact canonical candidate output with expected reconstruction from synthetic trusted fixture facts. Positive equality and tamper rejection are reference consistency tests, not verification of independent production inputs, final JSON Schemas or the existing registry semantic verifier. The prototype's candidate fields/tokens and cleanup identity digest construction are illustrative and not yet the authoritative production encoding. It does not demonstrate actual database row reconstruction, historical V2 fixture re-execution, complete V3 schema closure, lifecycle authorization, real exporter or fresh witness verification, all causal cases, durable outbox/chain, replay journal, or WAL consumer. Do not count these assertions as CI tests or independent acceptance. Reproducible algorithm: verify existing signature over domain+NUL+restricted canonical assertion; generate distinct synthetic nonce and protected subject/provisioning state; derive both replay rows with exact key/expiry/horizon; project sorted before/after object identities and hashes into complete candidate manifest; emit matching event with manifest hash; independently reconstruct expected fixture from trusted facts; compare exact canonical bytes; mutate fields and recalculate attacker-controlled hash without changing expected facts. Offline cleanup requires time strictly greater than horizon and commits physical absence plus immutable evidence. Full source provided separately for exact reproduction.

#### F. Acceptance disposition and next permitted work

NA-06/07 remain OPEN, with concrete incompatibilities identified and proposed four-route session/replay transition and reference evidence. Required next: complete closed versioned state/manifest/event schemas, trust/provisioning lifecycle route inventory and causal validation, authoritative actor derivation, integrated exact-version dispatcher and independent changed-object reconstruction, protected storage and committed evidence transport; rerun all historical V2 fixtures with unchanged verifier. NA-09 is next preparatory priority: exact signed transition/checkpoint and immutable ledger schema, source-pinned logical decoding/commit LSN/timeline/xid evidence and ledger-before-ACK/recovery reference protocol. Persistent witness, source acquisition and runtime proof remain blocked. All eleven amendments still require one consolidated independent decision. No production code, schema file, migration, lock order, workflow/protection change or deployment. Markdown-only commit deliberately skips CI; final consolidated executable/acceptance HEAD requires full unskipped CI. PR remains draft/open/unmerged.

### 10.18 NA-09 — committed WAL identity, durable ledger and recovery protocol — 2026-12-02

**Status: PROPOSED, NOT EFFECTIVE.** Parent 43254ffcaa90db1f14fb96d7d01552f5075d39db. This is the next section of the same consolidated amendment. Sections 0–9, including §4 and §9.6 F-06, remain binding. No PostgreSQL patch, decoding plugin, replication consumer, production ledger or deployment authorized.

#### A. Pinned PostgreSQL source reconnaissance

Inspected exact upstream REL_16_16 commit c0534eb02de050ac1035ad7b3ad7c3f02980f153. Links resolve under https://github.com/postgres/postgres/blob/c0534eb02de050ac1035ad7b3ad7c3f02980f153/ . These are source reads, not a custom build.

| Path | Blob SHA | Finding |
| --- | --- | --- |
| src/include/replication/output_plugin.h | 3ac67293861d1bf8be8a2ca3069c4f184f18bcf0 | Lines 55–80, begin and commit callbacks; commit callback receives commit_lsn. |
| src/include/replication/reorderbuffer.h | 02dfbd215f6db1b81d90be4aefba3a2d2b1052ae | Lines 288, 305–348: WAL xid, final_lsn, end_lsn, actual commit timestamp. final_lsn can change during spill; use only correct committed context. |
| src/backend/replication/logical/decode.c | f41d54ab75576dfe1eca47638b33026d0abb7dfb | Line 725: ReorderBufferCommit receives record start and end positions and decoded commit time. |
| src/backend/replication/logical/reorderbuffer.c | 0ea604937b8efbe0af95b934da765514e46a5ca7 | Lines 2695–2697: assigns commit LSN, end LSN and commit time. |
| src/backend/replication/logical/proto.c | 504f94d4a77feb399106d3d3184140d64e8132eb | Lines 60–125: begin includes final_lsn, time and xid; commit includes separate commit_lsn, end_lsn and time. |
| src/backend/replication/pgoutput/pgoutput.c | ad13f58e64950971048b233938ce5f95650b7190 | Lines 609–646: example begin/commit writer, not proof stock pgoutput supplies our complete authority evidence. |
| src/backend/replication/walsender.c | 37b45d8d28619af452dcd3a8ca1000d533835809 | Lines 415–470 IDENTIFY_SYSTEM returns system identifier, current timeline, position, database name; 2137–2167 reads feedback positions; 2228–2245 calls LogicalConfirmReceivedLocation with flushPtr. |
| src/backend/replication/logical/logical.c | 0767999eafcc50134153adc5732e42ea6aa344c5 | Lines 647–674 requested start older than confirmed_flush is advanced to confirmed_flush; 1773–1889 catalog_xmin/restart horizon candidates depend on confirmation. |
| src/backend/replication/slot.c | 47769c1d5f7afb79b3a6a75f68fcf60a008f61e3 | Lines 1374–1604 slot invalidation for lost WAL; a persistent slot alone does not guarantee infinite retention. |

Key consequences: commit-record LSN is ledger identity, whereas end-of-commit-record LSN is candidate feedback boundary; do not conflate them, acknowledge partial data, or substitute server keepalive walEnd. A requested older start position can silently move forward to confirmed_flush. Reconcile protected durable ledger high water with actual slot state before streaming. IDENTIFY_SYSTEM returns current timeline, not proof of the original timeline of every historical commit record. Initial prototype permits one primary and one independently provisioned timeline/slot epoch only; require independently established record-origin/timeline continuity, not inference from current timeline. Any failover, promotion, unknown historical timeline, slot recreation, restore or discontinuity blocks admission and quarantines the old stream pending independent reconciliation. Actual timeline tracking and slot continuity evidence remain open.

#### B. Proposed closed canonical transaction and ledger representation

Use a versioned restricted integer/string representation: unsigned 64-bit system identifier, full xid8, commit and end LSN as canonical unsigned decimal strings, with checked conversion from PostgreSQL native types (no floating-point or JavaScript Number). Validate nonzero system identifier, xid validity, WAL xid = full xid low 32 bits, positive uint32 timeline and database OID; LSN exact byte position, commit_lsn < end_lsn; enforce ordered decoded boundary, not arithmetic adjacency of LSNs. Commit timestamp is signed decimal microseconds since PostgreSQL epoch 2000-01-01 UTC from actual WAL commit record; exact signed int64 and valid finite database timestamp domain; no worker clock, local conversion rounding or synthesized time. Exact binary decoding and date range implementation remain mandatory. Timestamp need not increase monotonically; chain order follows proven WAL commit order, never wall-clock ordering. Preserve original values.

Candidate closed transaction contract (field inventory, not yet executable JSON Schema):

- token cephas.powerops.decoded-commit.candidate.v1; source identity {cluster_id, system_id, timeline, database_oid, slot_name, slot_epoch, plugin_build_sha256, publication_contract_sha256}; commit identity {full_xid, wal_xid, commit_lsn, end_lsn, commit_time_pg_us}; ordered immutable change evidence references, ordered event/outbox/manifest references, exact counts and evidence digests; previous emitted verified boundary; source emission/coverage attestation. All keys required; closed nested objects; canonical encoding and signed preimages must be frozen after NA-03/06/07. No arbitrary source-supplied timestamps, mutable URLs or SQL.
- Candidate transaction receipt key (system_id, timeline, database_oid, slot_epoch, commit_lsn); unique committed boundary within exact source/epoch; full transaction digest, end_lsn, full_xid, WAL xid/time, expected event/change counts, verified predecessor receipt digest and decoder/semantic verifier build identities. Store immutable bytes or protected content-addressed preimages. No independently unverified client-supplied prior pointer.
- Candidate event ledger key (system_id, timeline, commit_lsn, event_uuid) per §4.4; additionally unique event UUID across governed streams; full source/transaction tuple, exact stream/scope and sequence, previous/event/manifest/state digests, receipt digest and ledger insertion identity. Event/outbox pairing must be one-to-one for expected events. Distinct transaction/event tables enable all-or-none receipt, event rows, chain transitions and ledger high-water update in one separately durable transaction. No circular hash: receipt digest commits source transaction bytes and ordered event identities/digests, not ledger row digests that reference the receipt. Ledger insertion identity/time is separately stored metadata and cannot substitute WAL time.
- Canonical replay of same source transaction/event identity is acceptable only if all committed bytes, counts and digest references match; do not generate new insertion identity on replay. Collision, conflicting identity, missing/extra/reordered event or mismatching manifest/state quarantines. Protected immutable receipt and event rows, single writer fenced per source/slot epoch, transactional durable high water; no update/delete by consumer, no mutable ledger replacement. Storage provider, append-only enforcement, durable commit/readback and independent rollback floor remain to be selected and verified with NA-04. Ordinary database durability alone is not independently rollback-resistant.

#### C. Decoder coverage and acknowledgement contract

Use a dedicated customer-operated read-only logical output plugin and separate consumer as required by F-06. Initial scope: one primary, one database, one persistent logical slot, committed transactions only, no streaming/two-phase prepared transaction support, no logical replication origin replay without reviewed contract. Disable/exclude those paths with explicit reviewed controls, not silent dropping. Plugin must observe all protected authority relation changes, event/manifest/outbox writes and required relation identity metadata; reject unexpected authority table DDL, schema substitution, TRUNCATE or missing relation/history. If row images or immutable evidence are unavailable, fail closed. A plugin filtering only outbox rows cannot independently establish complete mutation reconstruction. Actual row image/replica identity, subtransaction/top-level xid correlation, relation-version provenance and snapshot bootstrap remain unresolved. Retain original commit callback metadata; never acknowledge a Begin or change callback.

Proposed progression: authenticate source, verify pinned source/slot contract, independent initial checkpoint and all protected relation metadata; reconstruct a complete committed transaction using exact version dispatcher and expected changed-object facts (NA-06/07); validate chain predecessor and source commit tuple; durably append all receipt/event rows and advance ledger high-water in one transaction; read back and verify from durable store (not an in-memory queue); send feedback only up to the verified end_lsn. No auto-ack by library, background timer, keepalive handling, SQL slot-advance call or alternate consumer. Feedback write/flush/apply positions conservatively report no progress beyond verified boundary; source walsender uses flush position for logical confirmation. Heartbeat response may reuse last verified boundary but never advance it. Single fenced consumer; competing process or unresolved consumer lease denies.

A contiguous verified decoder prefix means every relevant committed transaction in source stream order is covered, not that WAL byte positions are adjacent. A decoder may omit transactions without relevant changes only under a reviewed, independently justified coverage contract; do not accept a self-declared empty transaction as proof of no governed changes. Initial prototype intentionally advances only at verified relevant transaction ends; no advance across idle/filtered intervals based solely on server walEnd. Bound resulting lag/disk headroom operationally; fail closed before WAL loss. Require actual plugin tests for hidden/omitted authority mutations, transaction ordering, empty/filtered transactions, catalog changes, aborted/subtransactions, spill and unsupported modes. Never synthesize a receipt for an unobserved transaction.

Recovery:
1. Independently confirm source identity/timeline/slot epoch, ledger recovery floor, retained original WAL and slot restart_lsn, confirmed_flush_lsn, catalog_xmin and validity; compare actual confirmed position against verified durable ledger high water and retained receipt boundary history. No admission if missing original evidence or ledger behind slot confirmation; no automatic slot recreation or advancing start to reconcile. Even if ledger ahead of slot, replay retained decoded prefix and exact receipts before feedback advancement; conservative initial restart requests only the proven confirmed boundary. Catalog horizon and source WAL availability must be demonstrated, not inferred from an archive filename.
2. Crash before ledger commit: rollback incomplete batch; source slot cannot have advanced for that batch. Replay original WAL.
3. Crash after ledger commit before readback/feedback: re-read committed receipt and exact event rows; idempotent replay, no new timestamp, then feedback.
4. Crash after feedback send or uncertain source receipt: query actual slot; if lower, replay/verify; if equal and verified ledger present, continue; if ahead/unknown/conflict, quarantine. Source slot persistence may lag feedback, so repeated delivery remains safe. No claim exactly-once transport.
5. Monitor lag bytes/time, WAL retention, max_slot_wal_keep_size, restart horizon and disk thresholds, ledger availability and verified floor. Define exact admission thresholds and operator alerts before runtime. Never sacrifice unledgered WAL to free disk; stop authority-expanding operations early. Terminal quarantine is not reversible; independently authorized new stream/contract after continuity reconciliation. No HA admission in initial PG16 scope.

#### D. Signed audit continuity contract candidate

Propose separate closed transition authorization (not a self-signed receipt from untrusted producer): schema token cephas.powerops.audit-stream-transition.candidate.v1; customer cluster/source identity and slot epoch; scope (global with null tenant/BU, or exact tenant/BU UUIDs); previous stream ID or explicit null for genesis; previous contract version/digest; exact old sequence as decimal string (NA-10), old head digest or reviewed explicit genesis sentinel; independently established checkpoint identity/digest; new distinct stream UUID and new contract/version/digest; reason, issued_at, authorization ID, two independently authorized customer roles and their signer key IDs/signatures. Domain ASCII CEPHAS-POWEROPS-AUDIT-STREAM-TRANSITION-CANDIDATE-V1 + NUL + JCS of closed unsigned transition, signatures excluded; exact final encoding and key custody require independent decision. Verify scope-specific predecessor from protected external checkpoint (not self-supplied prior head); verify both authorized signer identities and exact approval; reject replayed authorization ID or duplicate new stream; no cross-scope reuse. Empty genesis requires separately authorized initial checkpoint with zero prior sequence and explicit no prior stream; never use genesis to reset nonempty chain. Nonempty continuation preserves exact historic bytes and sequence, new event predecessor binds old verified head; new chain head CAS and outbox atomic. Old quarantined stream stays immutable, no reopening. Independent external acceptance/ACK is separate from pre-bound stream/contract to avoid circular references. Signature reference experiment below verifies a single synthetic key only; it does not establish dual-control signing, persisted checkpoint or recovery-floor provenance.

#### E. Executed local process-crash reference experiment

2026-12-02 local Python 3.13.5, SQLite 3.46.1, cryptography 46.0.4. No local PostgreSQL binaries. Standalone source probe.py SHA-256 e51c406780b62035859909634e5b106671e0d186e424fb70ce11f6cbbfd70fd0, supplied separately with author response. Executed actual subprocess exits using os._exit(73) against separate disposable SQLite databases (WAL journal mode, synchronous FULL) for ledger and **mock** source-feedback state. Four process-exit points before ledger COMMIT, after COMMIT, after readback, after mock feedback. Reopened stores, checked durable head and feedback, reprocessed identical transaction twice, verified exact event counts. 16 counted checks across those four scenarios; subprocess exit codes separately asserted. Further 24 counted checks include out-of-order transaction rejection, seven transaction identity/content substitutions, empty synthetic verified receipt, old replay cannot rewind feedback, corrupted event readback rejection, mock slot ahead of ledger rejection, six invalid uint64 encodings and exact maximum, signature verification and four modified checkpoint field rejections. Total 40/40 passed.

The test simulates independent decoder expectations using fixed synthetic transaction digests; no real logical decoding, network, source replication slot, actual WAL/XID correlation, complete schema, real actor/causal verification, durable external ledger provider, true power-loss/storage fault or failover testing. Single-process test driver, no concurrent writer/fencing proof. SQLite synchronous commit and process exits establish local reference persistence behavior only; mock feedback store is not PostgreSQL acknowledgement. Numeric and canonical byte helper is restricted fixture serialization, not general RFC 8785. Single ephemeral Ed25519 key does not prove two-person checkpoint approval. Source and results downloadable separately, not introduced as executable repository files in this documentation-only commit. This is not F-06 closure or evidence that customer WAL retention is safe.

#### F. Acceptance disposition and next preparatory target

NA-09 remains OPEN. Required: authoritative closed transaction/ledger/transition schemas, source-pinned plugin and consumer design including row coverage/identity and actual timeline origin, pinned dependency build, independently durable ledger/recovery floor selection, signed scope/empty/global transition and dual-control proof, exact slot/feedback protocol, real crash/restart/failover and WAL retention/lag tests. Preserve earlier NA-06/07 and all F-06 conditions. Next preparatory priority NA-04 — separately administered persistent witness and independent two-person recovery checkpoint, followed by a consolidated gap assessment across NA-01–11, not another speculative gate series. Final amendment must be complete and independently accepted before the security-critical PostgreSQL runtime prototype. No schema/migration/source/workflow change. Markdown-only update deliberately skips CI; final eligible exact amendment HEAD requires full unskipped CI. PR remains draft/open/unmerged.

### 10.19 NA-04 — persistent witness and independent recovery authority — 2026-12-02

**Status: PROPOSED, NOT EFFECTIVE.** Parent 7cb26064904be51c066a4b352dd96a2fcf6cdeca. This section refines the unapproved proposal in §10.5. Existing binding sections 0–9, historical schemas and lock hierarchy remain unchanged. No security-critical implementation authorization, provider deployment, customer infrastructure change or gate closure.

#### A. Candidate persistence and trust boundaries

Reviewed schemas/gate-0.6.3.3/trust-witness-v1.schema.json at the parent: closed signed manifest and nonce-bound witness receipt, safe integer generation, predecessor manifest digest, bounded broker key list and explicit active/revoked status. Preserve those candidate bytes and their existing signature domains. They do not themselves prove persistent generation continuity, independent latest checkpoint, custody, fencing or recovery. Choose a separately operated customer PostgreSQL-backed service as the proposed persistence architecture for the first restricted non-HA prototype; exact supported service/database version, build, deployment and privileges remain unselected and require independent review. Do not conflate the governed PostgreSQL instance with witness storage. Independent host, credentials, administrators, backups and recovery channels required. The witness cannot safely derive its recovery floor exclusively from its own database, from the governed database or from signed receipts generated by itself.

Logical protected relations: immutable manifest history keyed by (cluster UUID, generation), unique canonical signed-manifest digest, immutable predecessor digest and full canonical bytes; protected per-cluster head with generation and digest, changed only by reviewed compare-and-append transaction; immutable authorization and operation identity history; separate protected signer configuration with approved key IDs and validity; independently recorded checkpoint publication and fence/reconciliation evidence. Proposed CAS: authenticate authorized offline request, verify exact closed signed successor and custody authorization, begin durable transaction, lock existing head or preprovisioned singleton genesis guard, compare expected prior tuple, require next generation exactly prior+1 and matching predecessor digest, preserve all historical key IDs/public key material and terminal revocation, reject conflicts and unknown state, insert immutable successor and update head atomically, synchronously commit with fsync enabled, independently read back exact bytes before generating receipt. Same operation/digest may be recovered idempotently without advancing twice; different content for an already committed generation is an incident. A signature alone cannot authorize a fork. No update/delete of history by normal service roles. Exact SQL privileges, ownership, default privileges, trigger/function dependencies, WAL/backup, process locking, network timeouts and real database testing remain outstanding. SQLite experiment below is not selection of SQLite as customer witness backend.

The candidate manifest's 128 broker-key limit combined with permanent historical key retention is a real finite-lifetime constraint: do not silently discard revoked key IDs to fit the limit. On capacity exhaustion deny further rotations and require independently reviewed successor schema/history-commitment migration before reopening. All keys, dates and identity values must pass exact schema, semantic, raw canonical byte and pinned provider verification; active key validity windows and revocation cutoffs checked. Reject malformed/duplicate identifiers and changed key bytes under existing ID. Root or witness signer replacement is a separate offline ceremony, not ordinary broker-key rotation; require two-person authority, proof of possession, new unique key IDs, old/new key linkage to independently verified latest head and signed custody checkpoint, explicit new signer configuration, preservation of historical verification keys, verified fence and reconciliation. No fallback to stale witness signer or automatic replacement. Actual approved signer-rotation schema, key provisioning and runtime proof remain open.

#### B. Proposed independent checkpoint and admission fence

The recovery floor must be acquired through two genuinely independent customer security custodians, each able to establish latest accepted generation from independently protected immutable retention outside ordinary witness/governed-system restore authority. Two signatures on a stale checkpoint are not proof of latest state. The two custodians must have distinct principals, signing keys, administrators, retention and recovery access; no unilateral key or checkpoint substitution. Maintain signed append-only records with independently verifiable monotonic latest identity (e.g. separately administered WORM retention plus independently maintained latest-head evidence). No exact WORM provider/media selected; verify retention enforcement and restore permissions, separation of duties, key custody and availability before approval. If either custodian cannot establish latest accepted state, keep fenced. Dual copies in one backup domain are insufficient.

Candidate checkpoint fields (closed contract inventory, NOT approved executable schema): schema cephas.powerops.witness-checkpoint-candidate.v1, cluster_id, generation, manifest_sha256 of full signed manifest, previous_checkpoint_sha256 or explicit genesis null, witness_key_id, unique authorization_id and two distinct signatures by pre-provisioned custodian keys in canonical key order. Domain CEPHAS-POWEROPS-WITNESS-CHECKPOINT-CANDIDATE-V1 + NUL + JCS of complete unsigned checkpoint body. Final schema additionally needs exact issuance time, independent custody/provenance references, manifest/root/signer configuration binding, authorization identity/role evidence, policy and fence epoch binding; resolve these before approving actual preimage. Preserve exact historical signed bytes. Test signer IDs are synthetic and not proof of two-person governance.

Proposed offline state machine:
1. Establish fail-closed admission fence externally to ordinary witness/local database restores, terminate live governed backends, prevent new authentication at all governed ingress paths; verify fence epoch, active-backend census, broker/maintenance access and no HA path. Actual PostgreSQL/host fencing control must be independently designed and tested. A boolean in the same restorable database is not a fence.
2. Establish latest independently authenticated checkpoint from both custodians and compare exact witness/local head and retained history. Confirm expected successor manifest and authorization. At genesis require explicitly authorized empty state, never treat missing history as genesis.
3. CAS append successor to witness; durably commit and read back; obtain fresh exact nonce-bound receipt. Lost reply is ambiguous until durable head is verified, never retry blind.
4. Publish exact successor checkpoint in each independent custody domain. Partial publication, missing acknowledgement, inconsistent checkpoint or unknown outcome keeps admission fenced. Do not resolve disagreement by choosing lower generation or signing a replacement that hides history. Recovery from partial publication needs protected predecessor, approved successor and independently verified publication evidence; if evidence missing or competing successors exist, quarantine and independent incident resolution.
5. Install exact local signed manifest and signer configuration; reconcile protected identity/authentication epochs, replay journal/horizon, retired sessions, immutable audit and external ledger/stream state. All evidence from independently verified authoritative sources; no untrusted caller assertion.
6. Independently verify witness head, fresh receipt, both latest custody checkpoints, local manifest, exact fence epoch and reconciliation. Only then explicitly authorize reopening. No automatic un-fence, no cached fallback. Every governed registration must bind the approved current trust generation/digest and fresh nonce-bound receipt (max 30 seconds, strict equality expiry deny), recheck locked state before commit/ready. Revocation and freshness races require runtime proof. Network failure or inability to establish floor denies admission. During normal admission the currently accepted independent latest floor must be protected from rollback and trust configuration must be frozen; do not assume two remote offline custodians can respond synchronously to every authentication. Exact online trusted-floor distribution, freshness and revocation protocol still require review.

#### C. Actual local persistence experiment

Executed standalone Python 3.13.5 / SQLite 3.46.1 / cryptography 46.0.4 reference probe on 2026-12-02. Source SHA-256 59482084ba88b5b7dec8246b8012d8e9e8268377b78655e7abd97966dffcad0a; results SHA-256 c967f45e80f58305eab13269492826dfe42878fb3a34b01964c303da29fc105b. Source and results supplied separately with author response. No executable repository changes. Separate disposable SQLite files for witness and two checkpoint histories, WAL mode and synchronous FULL; generated synthetic Ed25519 root/witness/custodian/broker keys. Compare-and-append uses BEGIN IMMEDIATE, committed history and exact predecessor; update/delete triggers protect against normal SQL mutation in fixture, not privileged file/schema administration. Restricted ASCII/safe-integer sorted JSON fixture serialization, not a complete RFC 8785 implementation. Actual subprocess termination via os._exit(73) before and after witness commit, reopened persistent stores and checked expected heads. Two competing child processes attempting different signed successors from same predecessor: exactly one CAS success; durable generation advanced once. SQLite backup snapshots used to exercise stale witness/custodian restoration. Test source is available for reproduction.

46/46 counted assertions passed, including genesis and admission, both process exit/reopen scenarios, witness-ahead/partial-custodian/fenced/unreconciled denial, stale/missing/altered/future/expired/overlong receipt rejection, stale CAS and skipped generation/predecessor conflict, revoked-key reactivation/removal and key ID substitution rejection, duplicate keys, single/duplicate signer and checkpoint tampering rejection, fresh receipt from stale restored witness, one-custodian rollback, concurrent CAS, and normal UPDATE/DELETE rejection.

**Critical negative-boundary demonstration:** restoring all three local files to generation 1 while retaining independently supplied latest generation-2 checkpoint correctly denies. Restoring all three files AND supplying the old generation-1 checkpoint as the trusted latest instead makes the old admission succeed in the fixture. This is an explicitly tested limitation, not a security pass against coordinated rollback. An external independently trustworthy latest floor is essential. The probe's fence, reconciliation and latest checkpoint are supplied trusted fixture facts, not actual operationally enforced controls. Custodian files share one machine and process/key trust domain. It does not test independent WORM custody, real two-person authorization, actual root/witness-key rotation, full schemas, production signing keys, source build, network timeout, host failure/power loss, malicious administrator, complete manifest history verification, PostgreSQL storage or native admission fencing. The race demonstrates local SQLite serialization only. No claim of production persistence or independently accepted rollback protection.

#### D. Acceptance disposition and next decision

NA-04 remains OPEN. Candidate persistence architecture, offline publication/reconciliation sequence and local reference evidence are now documented; independently protected latest-head provider, signer/key ceremony, complete closed contracts, exact witness service/database design, append-only privilege proof, real operational fence and crash/restore/recovery tests remain required. Resolve partial-publication recovery and capacity-bound key history without erasing prior evidence. Preserve NA-09 external ledger/recovery floor and NA-06/07 trust lifecycle mutation coverage; no trust mutation without approved canonical registry, manifest, state and audit route. No security-critical PostgreSQL or witness implementation authorized.

**Next preparatory milestone: consolidated NA-01–NA-11 gap assessment against the actual independent review.** Produce one precise evidence/condition matrix and distinguish prerequisite design decisions from runtime acceptance evidence. Do not present incomplete candidate amendments as reviewer-ready for unconditional implementation. Dependency acquisition and full JCS, native startup/framing/lock/constraint maps, complete registry/ledger contracts and independent persistence/fence choices remain substantive blockers. No further speculative gate series. Markdown-only update deliberately skips CI under §10.13; final eligible exact consolidated amendment HEAD requires full unskipped CI and explicit independent disposition. PR remains draft/open/unmerged.

### 10.20 Consolidated independent-review gap assessment — 2026-12-02

**Author-side disposition: NOT READY FOR IMPLEMENTATION AUTHORIZATION.** Original independent Architectural Design Review, Gate 0.6.3.3A–G, reviewed exact 3857db03416971a4e607d2c917c39ac78cc02bc6, APPROVE WITH CONDITIONS, §§3, 5, 6 and 10. Reopened the supplied original review text and compared all eleven amendment requirements and twelve F-33A findings with this document at 72cba67b2cff6b4fac816634a0ebeb396707ac58. The reviewer permits bounded preparatory work only. This assessment is not a new gate or independent disposition.

Verified original controlling document prefix (§0–9) is unchanged from reviewed baseline. Verified unchanged blobs for historical audit-registry-v2.schema.json (91c44aeaa1af6cbd4ae4c4b06d914cee52465d55), lock-order.v1.json (35328bc6037e7bd8814e5f5a2c01e30dbe0f4356), fixture-catalog.v1.json (cf7c48477976e8e0aeeacd9ce7f5a0135337afb2), existing semantic verifier (20db6c78b2e9dc6361de7aed026e19bcefa807e8) and CI workflow (9b68445a540f5f367845ffd7064b7c6f1ca3e569). Last verified full CI #373 passed on 293e6128b796da36576e2a159815e1c1074aeefa; it is not CI on the current document HEAD.

#### A. Condition matrix: design authorization versus runtime acceptance

| NA / original finding | Current evidence and candidate location | Mandatory remaining design work before implementation authorization | Separate runtime acceptance evidence |
| --- | --- | --- | --- |
| NA-01 / F-33A-01,02,08 | §10.2 proposes own top-level durable registration before ReadyForQuery, protected generation, worker denial | Complete source hook/callback/HBA/startup option reachability; exact identity configuration and fencing; explicitly resolve actual-commit expiry requirement versus precommit and postcommit readiness checks; reviewer accepts precedence and boundary | Real startup wire/identity lifecycle, stale OID and config, commit interruption, all Q/P/B/E/F/COPY and worker bypass tests |
| NA-02 / F-33A-03,10 | §10.3 and signed V3 schema/vector | Freeze approved exact wire schema and mechanism-specific message limit, error/framing path and complete TLS/exporter/provisioning binding; actual IdP JTI capability remains discovery restriction | Actual TLS/SASL clients, malformed frames, duplicate keys, exporter and signature failures, no downgrade |
| NA-03 / F-33A-03 | §§10.4,14,15; Jansson candidate, upstream acquisition digests, numeric experiment | Verify exact source archives/publisher keys, source and artifact pins, select full JCS implementation and matched OpenSSL provider build; raw parser resource bounds/time | Full C parser/canonicalization corpus, sanitizer/fuzz results, reproducible dependency build, provider/exporter/negative vectors |
| NA-04 / F-33A-04 | §§10.5,19; local persistent CAS, signed receipts/checkpoints | Select concrete independent checkpoint/latest-floor provider and custody; enforce fence outside restored databases, partial-publication recovery, signer ceremony and lifecycle schema | Actual separately administered witness, durable CAS, timeout/ambiguous commit, rotation, stale-node/failover and recovery drills |
| NA-05 / F-33A-07 | §§10.6,16; candidate singleton guard and abstract model | Accept one precise rank-2 proposal; complete relation/index acquisition and all implicit FK/unique/XID waits; prove no late lock or uncovered writer; bounded lock-time policy | Multi-session real-login replay conflicts, retirement/disablement, cross-scope deadlock, uncertain commit; throughput |
| NA-06 / F-33A-06,10,12 | §§10.7,17; 62 existing routes plus proposed two cleanup routes | Complete closed, versioned catalogue/manifest/outer envelope/state and event dispatch; trust/provisioning lifecycle inventory; exact deletion/reference semantics and historical compatibility; freeze reviewed schema files | Execute all historical fixtures and integrated V3 corpus; actual transactional event/outbox and version dispatch |
| NA-07 / F-33A-06,10,12 | §10.17; four reference mutations, synthetic expected facts | Exact protected principal/scope, complete changed-object and immutable before/after preimages, causal existence, cleanup and retention/recovery contract; derive facts from authoritative sources | Actual protected actor/parent state, full semantic reconstruction, field mutations and cleanup races |
| NA-08 / F-33A-05,07 | §10.16; source anchors, stock SQL candidate | Complete native relation/index/FK/constraint and ownership design; exact safe APIs/call graph for insertion AND retirement update; privilege closure and preopen/implicit lock map | Patched server tests, real-role denial, constraint/index/parent bypass, abort/crash/WAL/restore |
| NA-09 / F-33A-09 | §10.18; source anchors, mock feedback and durable local reference ledger | Freeze closed commit/ledger/transition schemas, original timeline/slot and row coverage, complete decoder protocol and exact independent persistence/floor, signed global/empty transition, lag thresholds | Real plugin/consumer, ledger-before-ACK, omissions/subtransactions, crash/restore/slot and failover evidence; F-06 remains open |
| NA-10 / F-33A-11 (Medium) | §§10.10,13; local exact integer reference | Freeze decimal-string new sequence representation and exact legacy oversized-record verifier or explicit quarantine policy backed by original preimage provenance; do not change legacy serializer | Real bigint transport and boundary chain/predecessor tests |
| NA-11 / F-33A-12 | §10.11 plus this matrix | Reconcile original findings to final exact accepted contracts; no disappearance via renaming | F-02/F-03/F-04/M-02/M-04 and F-06 independent exact-commit closure only |

Ten high-priority and one medium-priority amendments tracked. No amendment independently accepted as a binding replacement. Twelve original architectural findings still tracked: F-33A-01 through -12. The original 11 High/1 Medium findings are not the same count as the amendment priorities. No percentage-based production-readiness claim.

#### B. Cross-contract decisions that must be resolved in the final amendment

1. **Startup precedence and expiry.** Original §9.2.1 first-message trigger remains binding until approval; the pre-ReadyForQuery candidate is the preferred proposed replacement, not an active runtime choice. Reviewer explicitly requires expiry at actual commit boundary. Precommit validation plus postcommit readiness denial is not mathematically equivalent to prohibiting an expired registration commit; obtain an explicit approved semantic decision on durable but unusable registration, exact authoritative time and orphan retirement before implementation.
2. **Protocol version.** V1 remains controlling; prefer exact V3 candidate for future approved replacement, never implement a V1/V2 fallback or mix old and new fields. Complete framing/identity reachability before freeze.
3. **Lock strategy.** Prefer the simpler singleton rank-2 guard of §10.16 over the unapproved bucket strategy of §10.6 for initial prototype only. This is an author recommendation requiring review, not an amendment to lock-order.v1.json. Final contract must demonstrate physical insertion and implicit lock ordering, not rename waits as reservations.
4. **Registry and deletion.** Preserve 62 historical V2 routes; candidate write inventory currently 60 V2 + four V3 routes, not exhaustive. §10.17 supersedes the earlier incomplete candidate inventory only as a proposal. Candidate v2 manifest currently cannot express null resulting pair for deletion; candidate state.v1 lacks subject/provisioning binding. Publish one closed successor contract and retain original candidates as review evidence, not active ambiguous schemas. No unregistered trust/provisioning mutation.
5. **Trust and ledger recovery.** PostgreSQL-backed witness/ledger are candidate persistence architectures only. Separate durable stores do not themselves establish an independent latest floor. Two valid signatures can both be stale. Select and document actual independently protected custody and latest-floor mechanism, online admission interface, fence and recovery procedure. Resolve key history capacity without discarding revoked identity evidence.
6. **Audit sequence and WAL position.** Preserve historic preimages; new sequence/LSN candidates use checked decimal text. Commit LSN identifies transaction; verified end LSN is feedback boundary. Never advance on keepalive positions or use present timeline as proof of historic record origin. No unsupported HA continuity.

No candidate supersedes sections 0–9 until independent approval. The final reviewable amendment must specify exactly which clauses and schema revisions become effective; contradictory candidates remain non-authoritative evidence.

#### C. Local evidence reproducibility recheck (actual, 2026-12-02)

Re-executed the three available standalone Python reference probes from prior work in the local environment, using disposable stores and no GitHub Actions. Source SHA-256 values matched those documented in §§10.17–19. All processes exited successfully.

| Probe | Counted checks | Result |
| --- | ---: | --- |
| NA-04 persistent witness | 46 | Reproduced |
| NA-06/07 state/manifest reference | 343 (4 positive, 339 negative) | Reproduced |
| NA-09 mock-WAL ledger recovery | 40 | Reproduced |
| Total | 429 | Reproduced |

NA-04 result SHA-256 c967f45e80f58305eab13269492826dfe42878fb3a34b01964c303da29fc105b; NA-06/07 result SHA-256 f750ce688e4e06e93cda0335e003456424e07ff31f3a9248a3d534012cdf88ed, original fixture digest 4c870b5eac91c94c12074ac9a31045b8bf98a6d96e5ba3647bd927d9b490fc16; NA-09 result SHA-256 ffc26ed92e3cd6d4e9022060c9d7dc69e2cdfe581855d3cc3a7859299d333019. These checks include negative-boundary demonstrations and reference consistency assertions, not 429 independently verified production tests. No re-execution of other historical probes or full CI claimed. The probe sources/results are currently available as author-side artifacts, not committed reproducible repository test suite. Consolidate source, exact dependencies and evidence with the eventual executable package; do not treat external ephemeral artifacts as durable release evidence.

#### D. Consolidated completion order (not new gates)

1. Resolve NA-01/02 source feasibility and the commit-expiry normative decision; pinned source analysis of actual startup settings, preload hooks, authentication order, mechanism framing and worker paths. In parallel acquire exact unmodified PG16.16 and selected dependencies in an authorized developer environment; NA-03 remains blocked if source access is unavailable. Do not substitute installed version metadata for verified source build.
2. Resolve independent customer witness/checkpoint and ledger custody/recovery design with explicit threat assumptions (NA-04/09); select concrete persistent provider and fence approach, not another in-memory model.
3. Reconcile complete closed audit/state/replay/provisioning/cleanup/transition/ledger schemas and exact integer handling (NA-06/07/09/10), then finalize physical protected relations and lock graph (NA-05/08). Contracts and storage must agree; no partial version migration.
4. Consolidate exact binding text, executable reference fixtures and dependency/build evidence, map NA-11 and every original finding. Run local validations first, then one full unskipped CI on exact eligible consolidated HEAD and obtain independent review. Retain prior CI as historical evidence only. If blocker persists, submit a transparent blocker/decision request, not an implementation-ready approval request.

Immediate next permitted engineering action: NA-01/02 consolidated pinned-source startup/execution and SASL framing reachability, with explicit source-level unknowns and expiry decision. No runtime patch, new speculative subgate, deployment, merge or live customer integration. Implementation authorization remains withheld until reviewer accepts the complete normative amendment; runtime and production acceptance remain separate. This update is Markdown only, CI deliberately deferred; existing workflow and branch protection unchanged. PR #20 remains draft/open/unmerged.

### 10.21 WS-01 — pinned startup, SASL and execution-boundary reconnaissance — 2026-12-02

**Status: PROPOSED, NOT EFFECTIVE.** Parent 171f38e7a8ba8c80e9c4f8b1dd1c5970565fbabc. NA-01/02 and F-33A-01/02/03/08 remain open. This is permitted preparatory reconnaissance, not authorization to patch PostgreSQL or a new gate. Sections 0–9 remain controlling. The independent reviewer must accept the final replacement contract explicitly.

#### A. Source inventory and newly identified reachability

All source references are from exact PostgreSQL REL_16_16 commit c0534eb02de050ac1035ad7b3ad7c3f02980f153, at https://github.com/postgres/postgres/blob/c0534eb02de050ac1035ad7b3ad7c3f02980f153/ . Fifteen distinct files inspected. Source-level findings do not establish compiled reachability or runtime enforcement.

| Path | Blob SHA | Relevant source evidence |
| --- | --- | --- |
| src/backend/postmaster/postmaster.c | 9271015d068675205a1b837f66133455a02c904d | 1954 ProcessStartupPacket; 2188–2335 parses startup fields, accepts generic options, defaults database, applies namespace rewriting and truncates names; replication selects WAL sender; 5609–5650 background-worker connection entry points. |
| src/backend/utils/init/postinit.c | 35aa077a8501006a5c4d166093f46bd612bae2e4 | 190–250 authentication timeout and exchange; 313–414 database permissions and encoding setup; 866–935 client vs worker/standalone branches; 915–916 authentication before session role; 980–997 physical WAL sender early return; 1194–1241 settings, initialization, preloads and startup commit; 1249–1340 client/catalog settings. |
| src/backend/libpq/auth.c | ea149e478b08040be8cb199f38dcb111ebdb84be | 392–430 HBA selection and certificate prerequisite; 625–664 post-auth certificate check/hook/AuthenticationOk; 670–695 SASL final and OK need not flush; 2705–2778 CheckCertAuth compares peer CN/DN to requested user through usermap. |
| src/backend/libpq/hba.c | 75fd2a88939bb18881782b826f34d5c2ee646744 | 1700–1757 authentication choices; 2086–2147 hostssl clientcert policy; 2486–2584 selection and implicit rejection; 3065 entry point. |
| src/backend/libpq/auth-sasl.c | 684680897bcd39031a13a92b6f75afa219669499 | 29 generic cap 1024; 52–170 mechanism advertisement, type read, pq_getmessage before mechanism-specific parsing, accepts optional initial -1, mechanism init before input length validation. |
| src/backend/libpq/pqcomm.c | 16378e8a73336198842658df7003ee6c6379bdd8 | 1197–1283 reads signed length word, compares maxlen including four-byte length, subtracts four before allocation; invalid/truncated frame COMMERROR and EOF, read state may remain unfinished. |
| src/backend/libpq/pqformat.c | d712c80b5e76b7b488211291bbb63c51203c7cad | 511–524 bounded message byte access; 611–648 raw string and end checks can raise protocol errors. |
| src/backend/utils/init/miscinit.c | c4d065cd600da1293d3d5336c9b56ebccf315b7e | 817 authenticated identity assignment; 1847–1922 load_libraries/load_file, shared/session/local preload paths. |
| src/backend/tcop/postgres.c | 7ba3e283dc3f3442cd3f04c30540d0277f74eb02 | 4299–4350 InitPostgres, NormalProcessing, parameter reporting, cancellation key, WAL sender init; 4658 first/recurring ReadyForQuery; 4673–4737 read, interrupts, SIGHUP and dispatch; 4749/4779/4794/4814 P/B/E/F, 4972–4974 COPY message branches. |
| src/backend/access/transam/xact.c | 662078daf9180b47c36cf21fd0f1e5a21a6e4569 | 871–887 transaction stop timestamp captured from clock; 1410 commit record emitted with that timestamp; 1470–1477 synchronous WAL flush followed by commit tree publication; 2277 invokes RecordTransactionCommit. |
| src/backend/access/transam/parallel.c | 16a5b8ca47ce4dc6f27ae3fbe917700ac42e0952 | 168 context creation, 206 DSM init, 576–623 launch and dynamic worker registration; 1288 worker main; 1408–1477 entry-point library lookup, restores leader identity without verification, connects by OID with BGWORKER_BYPASS_ALLOWCONN, restores libraries/GUC/transaction. |
| src/backend/postmaster/bgworker.c | 0dd22b23511a1fa13ac4e6bfeb80f21a18f7189f | 744 worker startup, 959 dynamic registration entry. |
| src/backend/postmaster/autovacuum.c | 246ac2bec88a4dffa1e0c376d98789cde706217d | 492 launcher InitPostgres; 1712 worker connects with fixed identity and override_allow_connections true, then maintenance. |
| src/backend/executor/execMain.c | 6ba5fbd3cd236ac63975bde630dae42b36396789 | 129–148 ExecutorStart invokes optional hook before standard executor. |
| src/backend/tcop/utility.c | 570802ff26b9255d9ad82f95c25ea68034470653 | 506–547 ProcessUtility invokes optional hook before standard utility. |

#### B. Startup policy and ordered interception candidate (NA-01/02)

**New source finding:** the stock parser accepts repeated startup keys by assignment or list append, defaults a missing database, may rewrite the role name and truncates overlength names before HBA lookup. Checking the final Port structure alone cannot establish exact original identity. Propose validating a governed StartupMessage's original bounded name/value sequence *before* those transformations, not by comparing only the resulting strings. Require exactly one explicit nonempty user and database, exact case-sensitive byte equality to provisioned allowed names; restrict prototype names to visible ASCII and actual compiled PostgreSQL name length, never truncate. Disable db_user_namespace. Optional client_encoding must be exactly UTF8 and optional application_name fixed cephas-broker; absent values derive from protected configuration. Reject duplicate keys even if identical; all other startup keys, options, replication, arbitrary GUCs and unrecognized _pq_ protocol options denied on governed interactive ingress. Require exact negotiated protocol version, TLS 1.3 direct authenticated broker connection; reject weaker transport/negotiation/downgrade and unsupported startup modes. Stock SSL negotiation and cancellation are distinct protocol messages: cancellation can never enter governed registration/authority, needs separate target/authentication and abuse review. This is a candidate allowlist, not actual patched parser; real broker compatibility remains to be tested.

Provision a dedicated governed interactive admission class, classified from trusted endpoint/configuration and peer identity, not caller database/role text alone. HBA must select only the custom governed mechanism for this class; deny alternative interactive socket, host, password, trust, SCRAM, certificate-only, replication or maintenance routes into governed authority. **Certificate identity distinction:** stock clientcert=verify-full/CheckCertAuth checks certificate CN/DN against requested PostgreSQL user (possibly usermap); one broker certificate is not automatically a per-human login certificate. Propose dedicated broker CA/explicit broker certificate identity verification (approved immutable broker identity and revocation policy), with separate signed user assertion and protected mapping. clientcert verification alone does not establish user authority. No wildcard or general trust bypass; final exact HBA method/token, certificate validation, TLS configuration and reload behavior need review.

Important cross-contract exception: F-06 requires a dedicated read-only logical replication consumer. Do not prohibit all WAL senders globally and then assume the consumer works, nor allow interactive broker logins to request replication. Separate narrowly authorized noninteractive audit-replication identity/ingress with exact replication-command allowlist and protected no-governed-authority enforcement must be designed jointly with NA-09. Stock database WAL sender can fall back to exec_simple_query in PostgresMain; simply granting REPLICATION is insufficient. This path remains blocked until reviewed. Offline maintenance and trusted internal housekeeping are separate from governed user admission.

Proposed minimal interception map, in order:
1. Postmaster ingress/StartupMessage raw validation and trusted classification before name default/rewrite/truncation, generic settings or replication dispatch. TLS negotiation must establish actual protected channel, verify approved broker peer and enforce timeout; no resumed/early-data governed authentication. Exact source SSL exporter/provider/failure map remains NA-03.
2. HBA selection and ClientAuthentication governed SASL path: bind immutable provisioned cluster/database/role generation/name/OID tuple and backend-local context, exact V3 signed assertion, verified witness floor and fresh actual exporter. Provisional authentication is not registered authority. Check any inherited ClientAuthentication_hook cannot invoke untrusted code; shared preload libraries/configuration and callback dependencies need complete allowlist before admission.
3. InitPostgres actual role/db confirmation: compare live role after InitializeSessionUserId and actual DB identity after catalog lock/lookup, before caller-influenced settings or callbacks. Guard role/database identity generations and offline fenced lifecycle; no OID-only equivalence. Review RelationCacheInitializePhase3/initialize_acl/CheckMyDatabase, encoding/locale and GUC hook dependencies; CheckMyDatabase itself changes settings. Disallow governed role/database/global pg_db_role_setting overrides unless fully fixed and reviewed; deny startup processing of arbitrary client options. Pin server config, disable session/local preload loading for governed sessions rather than trusting a caller-set empty string, review InitializeSearchPath/InitializeClientEncoding/InitializeSession and all shared/library hooks. Do not skip required PostgreSQL initialization; exact safe built-in path must be shown. Revalidate under approved rank order in registration transaction. No online identity/config change or uncontrolled SIGHUP policy reload.
4. After normal startup transaction success, before NormalProcessing/client readiness and any command loop, perform own top-level protected registration and replay+manifest/event/head/outbox atomic commit. Candidate integration point is near end of InitPostgres/return to PostgresMain, but exact placement and processing-mode requirements must be resolved in source design. Never use a user statement transaction, extension SQL entry point or a registration that can be undone by client rollback. Do not treat AuthenticationOk or buffered SASL final as release of authority. Explicit private backend state distinguishes authenticating, identity-confirmed, registering, durably-registered, admission-ready and terminated; no user-controlled GUC or inherited worker state.
5. Before first ReadyForQuery and first ReadCommand, require successful durable commit, trusted clock and final live identity/epoch checks with readiness freshness. Reject rather than expose usable connection on failure; before any Q/P/B/E/F dispatch check admission and exact backend identity. Subsequent authority entry points still perform existing rank-ordered live registration, mapping and eligibility checks; no parse-time authorization cache. Pre-ready pipelined bytes must not execute until readiness validated; proposed initial broker waits for ReadyForQuery. Determine whether protocol requires rejecting any queued pre-ready commands versus safely gating them; no claim TCP buffering can establish sender timing. Review Parse/Bind planning callbacks, Execute prepared portals, fastpath F, COPY subprotocol, utility transaction commands, SQL functions and nested executor. Insert trusted checks before optional ExecutorStart/ProcessUtility hook dispatch as defense-in-depth, not only in replaceable plugin hook. ConfigReloadPending in main loop is a distinct control path; forbid unauthorized change, abort/close on changed protected configuration. All unknown execution-bearing paths deny. Error/signal/disconnect cleanup must never re-enter registered-ready state or reuse assertion. No same-backend retry.
6. Worker isolation: deny governed CreateParallelContext/DSM and LaunchParallelWorkers before launch, also worker initialization and authority access for all unregistered worker classes. ParallelWorkerMain restores leader user state and loads library entry point before connecting; it bypasses normal connection checks. GUC-only max_parallel_workers_per_gather=0 is not enforcement. Review parallel query and maintenance (including index build/vacuum), dynamic/static worker entry points, logical replication/apply and extensions. Standalone/bootstrap/autovacuum are not governed logins, have privileged internal identity; offline maintenance and trusted housekeeping require exact relation/operation whitelist and no protected authority mutation or forged registration. No blanket bypass for any background worker or superuser-like process; actual privilege/trusted-host boundary remains explicit. Do not disable essential maintenance without a safe operational replacement. Runtime tests and broader entry-point reachability remain open.

#### C. Exact framing arithmetic and error boundary (NA-02)

Proposed V3 mechanism is 16 ASCII bytes CEPHAS-BROKER-V3. Server R10 list is mechanism plus NUL plus final list NUL (18 data bytes), not an initial assertion. Client initial message p: 16 mechanism bytes + NUL + network-order signed int32 zero = 21-byte body; length word exactly 25; total type+length+body 26 bytes. No -1, nonzero initial response, alternate mechanism, extra or missing terminator. Continuation p after R11 challenge: payload length 1..16384, length word 5..16388, total bytes 6..16389. Exact raw canonical UTF-8 assertion; schema and signature validation independent of framing. Server R12 payload exact ASCII CEPHAS-BROKER-V3-OK; R0 AuthenticationOk not readiness. No extra rounds or fallback. The stock 1024 cap includes the four-byte length word (maximum 1020-byte body), so leave stock mechanism branch unchanged; governed initial exact 25 and continuation cap 16388 are mechanism-specific, selected from trusted HBA before reading body, not from untrusted client mechanism name.

Stock pq_getmessage can return EOF after COMMERROR on invalid length or truncated data; generic SASL code raises protocol violation for wrong type and generic extraction routines can raise ERROR. A mechanism exchange callback alone cannot establish generic FATAL 28000 or pre-allocation length enforcement. Candidate dedicated bounded governed reader under SASL framework: read type/4-byte length with timeout, validate expected phase/type and exact min/max before reading/allocating body, verify complete body without string-truncation, cap scratch allocations; no attacker-length draining on invalid header. Normalize complete malformed governed frames to generic FATAL 28000 when safe to send error and terminate connection; EOF/truncated/unrecoverable transport or unsafe read state terminates without resync, internal detail redacted. Exact handling of PqCommReadingMsg, interrupt/error/timeout and socket flush requires source review before approval; no broad replacement of SCRAM errors or global cap. Streaming TCP can split or coalesce frames; parse one framed message at a time, never reject valid transport coalescence merely because a reference function accepts a single frame. Full live client/server negative corpus and exact response behavior outstanding.

#### D. Commit expiry — explicit decision required

Pinned xact.c proves GetCurrentTransactionStopTimestamp samples clock before XactLogCommitRecord; XLogFlush and commit-tree publication follow. WAL record timestamp is not the wall-clock instant of durable completion. No ordinary precommit check can guarantee physical flush finishes before a deadline. A postcommit check cannot roll back already committed rows. Do not claim equivalence or use a later clock value as historical WAL commit timestamp.

Recommend explicit normative semantics for restricted prototype: validate authority and strict expiry using trusted database clock after blocking waits and immediately before commit path, preserve exact WAL commit timestamp, synchronously commit all registration/replay/audit/outbox rows, then require final trusted freshness/identity validation before admission-ready and first ReadyForQuery. If commit crosses expiry or clock/identity uncertain, durable rows remain inert, no readiness, replay consumption retained through required horizon, trusted retirement/audit via separate authorized operation. If durable completion time cannot be established, conservatively require fresh time observation after successful durable COMMIT, strictly before expiry with monitored nonregressing clock; any later delay/expiry before readiness denies. This is proposed **admission deadline**, not a guarantee that an expired registration row can never commit. Distinguish fresh registration admission from longer-lived governed operation epoch/eligibility policy; do not silently impose assertion expiry as arbitrary session TTL or relax existing freshness policy. Reviewer must explicitly choose this interpretation versus a redesigned strict actual-commit deadline contract. Until then NA-01 remains blocked. Test time equality, precommit expiry, WAL timestamp before expiry but flush after, final readiness delay, clock rollback, commit error/uncertain result, stale identity and later retirement, with actual patched server only after approval.

#### E. Executed local reference evidence

Python 3.13.5 standalone reference.py, source SHA-256 61dedbec3be444ff4adbd1bdf8e86790f0224c12b25f43abdbee50bdbfa0deaf; results.json SHA-256 4ea43720a9d045a9af03dd5ea68f978cb62be1006125933e75b1845c616f67a0. 48/48 counted assertions passed; source/results delivered separately with author response. Exact initial frame, invalid initial response/terminator/mechanism/type/length, truncation, continuation boundary including 0/1/1020/1021/16384/16385 bytes, length word 25 and 16388, logical decoded startup pair allowlist (including duplicates, missing/overlength/altered identity, options and replication), synthetic admission deadline cases (commit/ready at or after expiry, invalid clock/identity/commit) checked. Single-frame function rejects concatenated input only as wrong unit of test; actual stream parser must handle coalescence. Arbitrary filler accepted for framing tests is not an accepted assertion. This was a reference parser of whole message bytes and decoded pair lists, not actual raw StartupMessage, streaming transport, TLS, PostgreSQL or authentication validation. Durable/commit/final timestamps in the model are synthetic; no actual commit-completion measurement. Does not prove source reachability, raw bounded allocation, error safety, GUC/hook isolation or worker denial.

#### F. Remaining WS-01 deliverables and next permitted action

Partial source inventory materially narrows NA-01/02, including new explicit raw startup ambiguity, broker-certificate identity, WAL sender exception and worker inherited-authority conditions. Not a completed hook inventory: exact HBA/auth method plumbing, TLS exporter/provider configuration, GUC check/assign hooks, built-in initialization and library callback closure, actual replication command restrictions, complete worker/maintenance reachability and final reviewed expiry semantics remain open. Continue WS-01 with exact source-level closure of these paths and acquisition of pinned unmodified PostgreSQL/dependencies under NA-03; if dependency download unavailable use approved developer environment and supply verified archives/build evidence. No runtime patch, no weakening of controls, no merge, deployment or customer data. Markdown-only commit deliberately skips CI; final exact eligible amendment HEAD requires full unskipped CI and independent acceptance.

### 10.22 WS-01 remaining limitations — TLS, callback and audit-ingress refinement — 2026-12-02

**Status: PROPOSED, NOT EFFECTIVE.** Parent 3070e5d5f83e74f495b8a6c454229c1f9f88a287. No security-critical runtime implementation authorization. This addresses the remaining source-level work from §10.21F, not a new gate. Original controlling sections 0–9 remain authoritative.

#### A. Additional exact-source findings

All paths below were inspected at pinned PostgreSQL REL_16_16 commit c0534eb02de050ac1035ad7b3ad7c3f02980f153; resolve under https://github.com/postgres/postgres/blob/c0534eb02de050ac1035ad7b3ad7c3f02980f153/ . Eleven distinct files inspected in this pass.

| Source | Blob | Finding |
| --- | --- | --- |
| src/backend/libpq/be-secure-openssl.c | e54aaf57b2e8aa5fc660078989da9ce208d09bef | 121 stock SSL_CTX_new(SSLv23_method()); 205/228 protocol bounds; 265–270 disables tickets/cache; 292 cipher list; 335 requests peer certificate without requiring presentation at TLS layer; 446/476 SSL_new/accept; 586–682 peer extraction/validity. Stock context is not explicit isolated provider selection. |
| src/include/libpq/hba.h | 189f6d0df24815e508e359993b893a68c1dadaa0 | 25–43 UserAuth enum must match UserAuthName in hba.c; 67–72 client certificate mode; 108/124 HBA record fields. New auth method requires coordinated enum/parser/name/dispatch changes. |
| src/backend/utils/misc/guc.c | d955397e94c48e491c9bc59c7557c935f2ecd9be | 275 config processing; 1497 initialization; 1556 environment inputs; 1634–1713 boot value check/assign hooks even before caller settings; 2001 onward reset hooks. Merely forbidding client options does not eliminate GUC callbacks. |
| src/backend/utils/misc/guc_tables.c | e3ddb8baad7b74d921520d9ae4b49a6d619353a7 | 3945 client_encoding; 4033 dynamic_library_path; 4108–4139 preload settings, local_preload_libraries is PGC_USERSET; 4141–4200 search_path, role and session_authorization have check/assign hooks; 4988–5000 SSL bounds are reloadable. |
| src/backend/utils/fmgr/dfmgr.c | b85d52c913c3a347204bcb449966365d0487a645 | 144 load_file, 184 internal load; 230–291 dlopen RTLD_NOW/RTLD_GLOBAL before module magic check, then _PG_init. Library compatibility check is not a security allowlist and is too late to prevent loader constructors. |
| src/backend/replication/walsender.c | 37b45d8d28619af452dcd3a8ca1000d533835809 | 1737–1929 command path can return false for non-replication SQL in database WAL sender, includes create/drop slot, physical/logical start, base backup, timeline history, SHOW. |
| src/backend/replication/repl_gram.y | 0c874e33cf6ab00fef55ade3b3750cd13166fe8f | 261–279 physical and logical START_REPLICATION productions; logical accepts slot, start point and plugin options. |
| src/include/nodes/replnodes.h | 4321ba8f866a34e7d428e4c9a55996efec61f5c0 | 79–87 StartReplicationCmd carries kind, slot, startpoint, options; typed validation possible before dispatch. |
| src/backend/access/nbtree/nbtsort.c | c2665fce411af94913aaeb7b23ea78849656724a | 1483/1630 parallel index-build context/launch, independent of parallel query settings. |
| src/backend/commands/vacuumparallel.c | a79067fd461deaff4fbb599decf6552d251a2342 | 281/659 parallel vacuum context/launch. |
| src/backend/commands/analyze.c | bda364552cacc020b4dd4f9986ca5c0843ef633b | 1083–1092 invokes type-specific typanalyze function by OID; later compute_stats callbacks. ANALYZE is not inherently callback-free. |

#### B. SB-01/02: proposed exact governed TLS and authentication integration

Recommend dedicated immutable ingress classification: governed interactive broker, dedicated read-only audit decoder, separately fenced offline maintenance, and explicitly identified trusted internal processes. Classification cannot originate in client-supplied startup names alone. Governed interactive HBA custom method candidate token cephas-broker-v3, distinct enum and dispatch, hostssl-only, require independently authenticated approved broker certificate. Coordinate HBA parser/name array, enum, validation, set_authn_id/logging semantics and authentication dispatch. Do not modify stock SCRAM/global message limit. Certificate CN/DN comparison to human login is not broker identity verification. Broker and human authority remain separate. All unmatched interactive ingress fails closed; no alternate method or implicit fallback. Exact HBA implementation and generated build reachability remain unproved.

OpenSSL 3.5.9 remains acquisition candidate, NOT a verified build. Candidate exact API: explicit customer-approved isolated OSSL_LIB_CTX and loaded default provider; SSL_CTX_new_ex(libctx, "provider=default", TLS_server_method()) with matching client context; require header/runtime/artifact identity and fail closed on unexpected library/provider/configuration. Stock PostgreSQL SSL_CTX_new uses default context, so this needs explicit source/build design, not an assumption about stock provider use. TLS minimum and maximum TLS1_3_VERSION; disable tickets, cache and early data, reject SSL_session_reused and non-NOT_SENT early-data status. Explicitly select reviewed TLS 1.3 ciphersuites separately from the legacy SSL_CTX_set_cipher_list path. Verify actual handshake complete, SSL_version, SSL_get_verify_result, required verified peer certificate and pinned identity/approved credential policy. Server broker identity must be provisioned separately from requested human login. Client verifies server hostname and CA. Exact certificate SAN/pin/rotation/revocation contract, secure config file identity, ciphersuite selection and library load provenance still require approval. Do not claim FIPS validation.

For each actual connection export exactly 32 bytes with SSL_export_keying_material(ssl, out, 32, "EXPORTER-Channel-Binding", 24, NULL, 0, 1); label length must be computed from literal (24 bytes), no terminating NUL. Require return 1. Use actual verified session, empty context as RFC 9266, compare signed assertion binding with constant-time CRYPTO_memcmp. No cached exporter, TLS-terminating proxy, resumption or early data. Reuse existing V3 domain, pinned pure Ed25519 verification and independent server session nonce. Raw framing/canonical JSON and trust/freshness checks remain distinct. This is source/API-level proposal only; no modified server.

#### C. SB-03/05: callback and worker control requirements

Propose immutable server-side approved build/configuration inventory as admission prerequisite. Baseline initial prototype contains no third-party shared/session/local preloads, no unreviewed dynamic extension loads, no custom GUC hooks, no tenant-created native libraries, no unapproved extension dependencies. Explicitly inventory built-in startup check/assign hooks and all reachable functions in trusted initialization, not merely nonempty GUC values. Protect config files, includes, environment, auto.conf, library paths and loaded binaries under trusted host boundary; prohibit unreviewed SIGHUP or ALTER SYSTEM changes while admitting governed sessions. Verify exact empty or reviewed pg_db_role_setting entries before application, preserve native required identity/encoding/locale init. Fail closed on divergence. No blanket disabling of built-in safety checks. Complete hook inventory and source map for fixed built-in initialization remain open; no claim of complete closure.

Disable unreviewed dynamic code before dlopen; checking PG_MODULE_MAGIC or _PG_init afterward is not containment. Restrict SQL LOAD, extension creation, untrusted procedural languages and catalog/DDL/function/operator/type/index/foreign-data-wrapper paths through reviewed privileges and protected dependency inventory. Do not remove unrelated tenant functionality silently; initial PoV scope excludes unapproved extensions and custom executable callbacks. Native registration is private and invokes only reviewed fixed dependencies. Need actual catalog closure and real-login tests.

Worker isolation must cover parallel index build and parallel vacuum in addition to query execution; enforce centrally at creation, launch, worker init and all authority entry points. Trusted housekeeping must be separately reviewed, not blanket privileged bypass. ANALYZE may call arbitrary registered typanalyze/compute_stats code; allow only reviewed built-in type/AM/function dependency closure on permitted relations. Maintenance and autovacuum must remain safe and support transaction-ID wraparound prevention; do not disable globally without approved operational replacement. Exclude unapproved background workers and replication apply paths, prevent authority inheritance, verify no unregistered worker can write protected state or invoke governed functions. Exact maintenance privilege model, full call graph and runtime adversarial tests remain open.

#### D. SB-04: dedicated F-06 consumer ingress candidate

Preserve §4, §9.6 and §10.18 ledger-before-feedback requirement. Audit replication identity is not an interactive governed principal and receives no session registration/authority. Use separately provisioned authenticated consumer identity bound to exact source database, slot epoch, plugin build/configuration and fenced consumer authorization; separate broker and audit ingress identities/credentials. Role REPLICATION alone is NOT a complete restriction. Stock database WAL sender allows SQL fallback.

Proposed server-private restricted dispatch: before parsing arbitrary SQL, accept only bounded replication command frames on authenticated audit ingress. Parse through pinned replication grammar; accept only IDENTIFY_SYSTEM and START_REPLICATION of logical kind with exact preprovisioned slot and independently reconciled start boundary; validate typed StartReplicationCmd and closed reviewed plugin options (no unknown/duplicate/unsupported modes). Deny ordinary SQL including SHOW, extended-query and fastpath messages, physical replication, base backup, create/drop/advance slot, timeline history and all other commands. Preprovision slot and plugin through separately authorized fenced maintenance. No automatic slot creation, SQL fallback, caller-chosen plugin, arbitrary slot movement or unrestricted query privilege. Use approved stream/feedback subprotocol only after start accepted. Separate read-only observation of required slot/catalog metadata through reviewed management evidence, not arbitrary SQL on the replication socket. Missing proof of slot identity or original timeline means quarantine. Exact grammar/AST and stream-state machine, slot metadata interface, source coverage and error/cleanup paths remain to be completed.

Crucial boundary: PostgreSQL normally trusts authorized replication feedback. The proposed consumer is trusted customer-operated infrastructure; mTLS and command allowlist cannot prove that a compromised authorized consumer really committed its ledger. Require separately reviewed consumer integrity, fenced exclusive credential custody, ledger readback and acknowledgement invariant, independent high-water/slot reconciliation and durable audit. If a stronger threat model requires resistance to malicious authorized consumer feedback, an independently authenticated ledger-bound ACK enforcement protocol is a new explicit design decision, not a claim of stock protocol protection. No bypass of ledger-before-ACK or change to F-06 acceptance requirements. Real plugin, consumer and replication tests remain blocked.

#### E. Actual standalone C TLS compatibility experiment (22 checks)

Local GCC compiled tls_probe.c using -std=c11 -Wall -Wextra -Werror and pkg-config OpenSSL flags. In-process BIO pairs performed actual mutual certificate TLS 1.3 handshakes using disposable Ed25519 test CA/server/broker certificates, explicit OSSL_LIB_CTX and default provider. Source SHA-256 874ce6c6c4280135245052a5907f9be7e6c2ab222a8beb649ec24fc545ab75a6; runner SHA-256 0c231197d78c707945eab139399ea0ff1e3e36d8df517fbf476dbd77bbf5b43c; results SHA-256 023aeaeff7dbf351d6dccf6b96a8669375b6edcbd692743b03680c6795515d93. All 22 CHECK assertions passed. Source/runner/results supplied separately; temporary keys and certificates automatically deleted. Tested provider load, valid TLS1.3/mutual verification, peer certificate presence and expected/other broker hostname checks, observed non-resumed/no-early-data connection, matching 32-byte exporter on both peers, different label/context and independent second-session exporter separation, wrong server hostname, untrusted client certificate and TLS1.2 rejection. Probe used strlen(label) and exporter context length zero. Not a real PostgreSQL socket, HBA, SASL, signature-binding or certificate revocation test. Did not attempt actual resumption or early-data attack; observed flags on ordinary handshake only. No production certificate keys or data. No source/build conformance claim.

**Dependency blocker reconfirmed:** installed headers/pkg-config report OpenSSL 3.5.7, loaded library/CLI reports 3.5.5. Both are different from proposed 3.5.9. Retried exact upstream OpenSSL release URL; curl exited with DNS resolution failure for github.com. No archive or detached signature obtained; no exact PostgreSQL, Jansson or full JCS build verified this turn. Do not approve mismatched environment. Use an authorized developer build environment to obtain pinned source archives, verify published digests and independently validated publisher signing keys, then complete reproducible isolated builds and C JCS conformance. No repeated GitHub CI to compensate for unavailable source access.

#### F. Current remaining limitations and disposition

SB-01 HBA/dispatch and SB-02 TLS API specified further; actual pinned build, cert policy and live wire tests outstanding. SB-03/05 callback/worker paths now include config initialization/reset, loader constructors, parallel maintenance and type-analysis callbacks; exact full dependency closure remains open. SB-04 restricted audit ingress proposal now explicitly denies SQL fallback and unauthorized replication commands; actual slot/decoder integration and trusted-consumer assurance remain open. SB-06 acquisition blocked; SB-07 expiry decision still requires explicit reviewer acceptance per §10.21D. These are design/preparation results, not closure of NA-01/02/03 or F-02/F-06. Preserve all previous review conditions and the customer-hosted, single-instance synthetic-only boundary.

Next concrete work: obtain verified source artifacts in authorized developer environment, complete exact dependency selection and build evidence (NA-03), then consolidate remaining fixed callback/privilege and audit-ingress contracts against actual approved build. Independent reviewer must resolve the admission-deadline interpretation and approve final amendment before runtime implementation. Do not open another speculative gate, merge, deploy, weaken controls or touch customer operational data. Markdown-only commit deliberately skips CI; full unskipped exact-head CI remains required at final eligible consolidated review.

### 10.23 WS-01 / NA-03 — verified source acquisition handoff — 2026-12-02

**Status: BLOCKED on actual release acquisition and independently approved publisher keys.** Parent abfa0db2dc414215b79a1d2d3ad6d7bba1981826. No runtime implementation or new gate. Rechecked the exact Jansson and OpenSSL upstream release metadata against §10.15; four asset digests and sizes matched. Rechecked official PostgreSQL checksum sidecar at https://ftp.postgresql.org/pub/source/v16.16/postgresql-16.16.tar.bz2.sha256; exact pinned checksum and filename matched. Official HTTPS checksum is not a detached publisher signature. No new release selection. Local hostname resolution checks for github.com, codeload.github.com, openssl-library.org and www.postgresql.org produced no addresses. Attempts to access binary release URLs through available web retrieval also failed. Actual archive contents and publisher signatures remain unverified. Local OpenSSL runtime 3.5.5 versus pkg-config 3.5.7 remains inconsistent with approved-candidate 3.5.9. Do not build against it.

Prepared a standalone, locally tested acquisition handoff package for an authorized developer Linux/WSL2 environment. Delivered separately to owner (not executable files in this repository). Exact evidence hashes:

| Artifact | SHA-256 |
| --- | --- |
| verify_sources.py | d72d3f0cfa6c2953f6814c9a684be11d9632609b560588b9df6c684f240c44a8 |
| test_verify_sources.py | bbdaaf70cc4760521f0694a0a63535e813f67747e0b79504de3411c952aee536 |
| results.txt | 876ab4e500c67bda24a5497d1cfe45c8e9906eb4ddeb484e4c28a945d3a7dcae |
| README.md | 58f84a0e2d12d12b3c8056f039245260399fef18118a6bea8d865d93a97d0dbc |

Actual local validation: Python 3.13.5, GnuPG/gpgv 2.4.7; Python compilation succeeded; 21/21 unittest cases passed. Tests include correct/incorrect SHA-256 and sizes, missing/symlink input, exact PostgreSQL sidecar syntax and digest, extra/path-substituted records, no silent overwrite, missing/duplicate/weak-hash/expired/wrong-signer status, and real detached signature verification with a disposable Ed25519 GnuPG fixture key plus wrong signer and altered content rejection. Fixture keys automatically removed. This tests the acquisition utility, not actual release signatures, archive extraction, source provenance or dependency builds.

Acquisition procedure: use trusted non-root developer environment; independently validate exact publisher primary fingerprints, ownership, signing-subkey binding, applicable release policy and current revocation/expiry status; supply dedicated approved binary public-key rings. Download exact pinned archives and signatures over HTTPS or supply files obtained through approved acquisition channels. Verify all five pinned SHA-256 values, four published asset sizes and PostgreSQL checksum sidecar. Verify both detached signatures using gpgv with isolated keyring environment, exactly one valid signature, independently approved full primary fingerprint, SHA-256/384/512 signature hash and no invalid/expired/revoked status. A supplied keyring alone does not establish publisher trust. No automated key retrieval or blind trust-on-first-use. Tool fails nonzero on invalid/missing input, never overwrites existing source bytes, refuses existing success report and emits a new acquisition report only after all checks. Use private evidence directory, prevent concurrent untrusted local modification and rehash before extraction. Report labels source commits as expected, not verified provenance.

Before actual build, verify upstream source commit/tag provenance and reconcile extracted archives against pins; document generated distribution-file differences explicitly. Recheck security advisories, pin toolchain/transitive dependencies, build OpenSSL/Jansson in isolated prefixes, run upstream tests, verify actual linkage, headers/runtime and provider identity. Build unmodified PG16.16 with approved crypto dependency, run disposable regressions as non-root, preserve toolchain/configuration and artifact hashes, repeat clean builds and record reproducibility differences/SBOM. Full JCS implementation selection and conformance remain separate unresolved requirements. No build was attempted or claimed; concrete configure commands and flags must be reviewed against actual acquired source and selected toolchain. No fallback to system library or unverified versions. No production credentials or customer data required.

**Immediate external prerequisite:** owner or authorized developer supplies independently approved publisher keys and exact source-acquisition report plus verified source artifacts/provenance using the handoff. Without this, stop dependency-build work rather than repeatedly claim progress from synthetic reference tests. Other bounded design work may proceed without silently relaxing NA-03; no implementation approval request yet. Author-side documentation only; no repository executable changes, workflow change, merge or deployment. Final eligible amendment HEAD still requires full unskipped CI and independent acceptance.


### 10.24 NA-03 — owner-supplied local acquisition evidence and proposed security pin update — 2026-12-02

**Status: acquisition integrity and detached signatures owner-reported successful; source provenance and builds remain OPEN.** Parent c802ecef680340373f5219a04036911fc1d938bd. Ubuntu 24.04.5 LTS on WSL2, GCC 13.3.0, GNU Make 4.3, Python 3.12.3, GnuPG/gpgv 2.4.4, as reported by owner console output. Actual archives are on owner's machine, not independently accessed here. No complete automated acquisition report from §10.23 utility yet; prior utility retains historical 3.5.9 pin and must not be used unchanged to certify 3.5.10.

Owner supplied successful SHA-256 checks for PostgreSQL 16.16 archive (both pinned digest and upstream sidecar), Jansson 2.15.1 archive and detached signature, OpenSSL 3.5.9 archive and detached signature, and OpenSSL 3.5.10 archive and detached signature. Owner supplied GnuPG GOODSIG/VALIDSIG status for all three signed releases. Jansson signer primary B5D6953E6D5059ED7ADA0F2FD3657D24D058434C, RSA SHA-256 (hash algorithm 8), 2026-07-01. Both OpenSSL releases signed by C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2 under primary B146647E45A7B33947AB226B2A2C87D161692D40, RSA SHA-512 (hash algorithm 10), 2026-09-29 and 2026-12-01 respectively. No bad/expired/revoked signer status in supplied verification output. Older expired and revoked OpenSSL keys are not acceptable signing authorities for new candidate. TRUST_UNDEFINED reflects isolated GnuPG keyring, not a bad signature or independent identity certification. Preserve raw logs, approved fingerprint evidence and key material in private build evidence; no blanket ownertrust import. Independent reviewer still validates publisher provenance/custody.

Propose OpenSSL 3.5.10 in place of 3.5.9 for the initial reviewed build candidate, retaining 3.5.9 as historical evidence. Security-maintenance update proposed, not an effective change to controlling §§0–9. Verified official upstream GitHub release metadata published 2026-12-01T14:29:51Z; tag openssl-3.5.10 annotated tag object 777d7e2866af4d21e9b1080c696ba5422b953d4f, dereferenced commit 938b2b47eb2a7c2d12fd0f23aa14b560249883ca. API tag verification reason unknown_key; no claim of verified signed Git tag from API. Detached release archive signature verified by owner separately as above. Release archive 53,337,293 bytes SHA-256 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03; detached signature 931 bytes SHA-256 4e5d2a47208b18db1859b1c612bdb09b57a53c2941b643ace215081a0582798d. Source: https://api.github.com/repos/openssl/openssl/releases/tags/openssl-3.5.10 and https://api.github.com/repos/openssl/openssl/git/tags/777d7e2866af4d21e9b1080c696ba5422b953d4f . PostgreSQL and Jansson pins unchanged.

Next permitted action: fetch exact upstream tags into isolated local Git repositories, compare dereferenced commits with pinned values, inspect archive members and reconcile tracked source bytes, file types and executable modes with pinned Git trees without running source code. Review distribution-generated files and exclusions explicitly; do not ignore unexplained differences or treat commit equality as archive equivalence. Recheck security advisories and approve toolchain/transitive dependency pins before isolated unmodified builds. Preserve exact evidence, not only terminal success lines. Final C JCS selection and reproducibility remain open. No source compilation, runtime patch, merge, deployment or CI performed by this amendment. PR #20 remains draft/open/unmerged; Markdown-only update with CI deferred, no workflow/protection change, final eligible exact-head full CI required.


### 10.25 NA-03 — release reconciliation assessment and proposed clean-source build route — 2026-12-02

Owner-reported HEAD values match all three §10.24 source pins. Author inspected the entire supplied source-reconciliation-20261202T220900773641Z.json (SHA-256 d59f41ab7590002ec01eba0973529f243c081b64a8b402b2528ad9c6883c2b61; schema cephas.powerops.source-reconciliation.v1; timestamp 2026-12-02T22:08:44.331841+00:00). No reported errors, changed entries or unusual entries; status REVIEW_REQUIRED. This is owner-generated evidence, not author access to original archives or independent reproduction.

| Release | Matching | Changed | Git only | Archive only | Unusual |
| --- | ---: | ---: | ---: | ---: | ---: |
| PostgreSQL 16.16 | 6917 | 0 | 1 | 1608 | 0 |
| OpenSSL 3.5.10 | 5785 | 0 | 69 | 0 | 0 |
| Jansson 2.15.1 | 316 | 0 | 53 | 21 | 0 |

All 1752 unmatched paths classified by category, no silent acceptance of generated bytes. PostgreSQL Git-only README.git explicitly removed by upstream GNUmakefile.in distdir recipe (blob 9c18c562330c5beefb239db52359c7fa27012c1b). Archive-only: 1174 HTML-tree entries, 294 manual pages, 2 documentation stamps, .gitrevision and INSTALL, 136 build-related generated entries (catalog/bootstrap data, generated SQL/headers, parsers/scanners, node functions, keyword tables and related stamps). Top-level distprep and documentation generation are specified by upstream Makefiles (doc/src/sgml/Makefile 71cbef230f34a6ad6b41a667c7d2977fb6560378; src/backend/catalog/Makefile db0024a21b2d837cf43e72e5d3e60ff64cf2c7bf; src/backend/nodes/Makefile 0a95e683d0f9608658e17da63905f37e0689881a). Path classification does not verify generated contents. Prefer initial unmodified build from exact clean Git tree with local recorded Bison/Flex/Perl generators; do not execute or consume archive-only generated inputs.

OpenSSL: 44 dotfile/development configuration paths, 13 dev/ release tooling paths, 11 gitlinks, util/mktar.sh. Upstream .gitattributes a292d2b25de962aae4b44f2dfad23a21d00f5465 specifies export-ignore; util/mktar.sh 353ff716d307aeaf60bf4152ca815f7bf738f7d7 uses git archive --worktree-attributes. Verify exact exported regular-member path set locally before using signed distribution; gitlink omissions must not lead to silent external test skips or fetching moving submodule revisions. No FIPS claim. Jansson: 36 encoding-flags fixture/runner paths, 17 other development/test/Android/configuration paths omitted. Archive-only 19 Autotools-generated configuration/helper files and 2 scripts/clang-format-check log/TRS files. Upstream release.sh c2551f8281f3afd2e1a4ebb6223003f4a48a6872 invokes autoreconf and make distcheck; test/suites/Makefile.am a53eb07f13c81c52b6c73c1ba26b1be83ef61e38 EXTRA_DIST lists invalid, invalid-unicode, valid but not encoding-flags. Recommend pinned clean Git tree CMake build, with tests enabled, including separately verifying encoding-flags coverage and preserving actual tests/skips. CMakeLists.txt fb001f584b816404d09d4b01b5325078cfeeee9e declares shared-library option, documentation option and JANSSON_WITHOUT_TESTS. No claim of generated byte equivalence or upstream complete-test success.

Proposed bounded preparatory route: validate exact Git object/tree and checkout cleanliness (including ignored files), verify OpenSSL export member set and preserve evidence; inventory installed compiler, linker, build generators and package versions; check security advisories; record fixed configuration and dependency linkage; use fresh non-root isolated build directories. Retain signed archives as evidence, not silently replace source pins. Never run upstream release signing scripts. Archive equivalence remains incomplete; using Git sources and generating build inputs is an explicit proposed approach, subject to review and recorded provenance, not a waiver of NA-03. No actual source compilation, implementation authorization, merge or deployment. Markdown-only evidence update, CI deferred until eligible consolidated candidate.


### 10.26 NA-03 — OpenSSL baseline regression acceptance withheld — 2026-12-03

Parent b79fcc6c1307c965d5e5c7bc7acce89ea4a14409. Owner-reported clean working-tree outputs match all three pinned commits; Bison 3.8.2, Flex 2.6.4, CMake 3.28.3, Perl 5.38.2, pkg-config 1.8.1, GNU ld 2.42, 4 logical CPUs, 3.8 GiB memory, 1 GiB swap. Linux filesystem reported 953 GB available (not proof of physical Windows-host capacity). Owner-reported OpenSSL git archive export and verified release archive each contain 5785 regular-file/symlink paths, symmetric difference empty; this corroborates §10.25's matching-file comparison. Actual raw build inventory, complete test logs and source artifacts not independently received.

Owner reports unmodified OpenSSL 3.5.10 build in build/openssl-3.5.10.TT0cqK/compile, with tests reached. Full upstream test summary: Files=349, Tests=4528, 2142 wallclock seconds, Result: FAIL. 25-test_req.t test 69, 70-test_quic_multistream.t test 1, 70-test_quic_radix.t test 1 failed. Do not infer that the remaining reported tests all executed successfully: skip/TODO details need raw logs. Targeted verbose retests in evidence/openssl-retest.Q6ic4Q: test_req exit status 2; test_quic_multistream exit status 2; test_quic_radix exit status 0 (Files=1, Tests=1, Result: PASS). The latter is an observed non-reproduction, not resolution or demonstrated flakiness cause. Original failures remain part of evidence. Build/installation acceptance NOT GRANTED. The prescribed fail-fast build command stops before installation; no successful installation/linkage result supplied.

Next acceptance requirements: preserve original test log, configure/build logs, three verbose retest logs and summary, and configuration/toolchain/runtime evidence. Inspect exact failing assertions and error stacks; do not infer expired certificates, QUIC networking, resource exhaustion or upstream bugs from suite names alone. Identify and demonstrate cause of each failure, including intermittent radix outcome, with targeted reproduction and documented remediation. No source/test changes, test exclusion, clock manipulation, reduced cryptographic protections, feature disabling or silent version downgrade to obtain a pass. Any necessary source/configuration/version change requires explicit reviewed pin and fresh evidence. Require complete unmodified applicable upstream suite success for final candidate configuration, audit all skips/TODOs (including omitted external dependency tests), then verify isolated install and actual loaded library/provider/headers, relevant Ed25519/TLS exporter probes and reproducibility. Do not use failed build for PostgreSQL linking. Jansson standalone preparation can proceed separately without claiming NA-03 closure. Independent reassessment and effective amendment approval remain outstanding.

Author-side evidence record only. No actual diagnostic logs acquired or fixes executed in this step, no new CI, no merge, no deployment or runtime implementation authorization. Preserve earlier reviewer conditions and final eligible exact-head CI.


### 10.27 NA-03 — actual regression-log diagnosis — 2026-12-03

Reviewed owner-uploaded openssl-acceptance-evidence.tar(1).gz SHA-256 e3a4de037d66c110799491bd0abce55712470b62d5edd470f578a054eae1905a; read seven regular evidence files (original configure/build/tests logs, three verbose retests and summary). No source execution. Original tests.log lines 3038–3042 show freshly generated self-issued certificate rejected as not yet valid (error 9, test 69); test_req.log lines 1966–1974 show test 69 subsequently passed, lines 1976–1989 show newly generated certificate rejected as not yet valid in test 73. test_quic_multistream.log line 38 reports test/sm2_internal_test modification time 34 seconds in future. This supports unstable wall-clock hypothesis; does not prove root cause or QUIC equivalence. Original multistream failure tests.log lines 3113–3134: expected error 10 but actual UINT64_MAX, reason MAX_STREAM_DATA valid only in 0/1-RTT, dyn script 26, seed 1796281483. Retest seed 1796284915, five failed internal iterations 49,53,59,213,217, with op deadline timeouts, txp generate internal error, connection close-code mismatch and null stream. Initial dynamic frame fault-resize diagnostics occurred even in passing iterations; do not count all diagnostic ERROR lines as failed tests. Original radix tests.log lines 3345–3349: poll_cleanup_wait failed, SSL_poll cleanup workers wedged, exit 134; retest PASS does not close finding.

Proposed first remediation: verify Windows trusted time sync and guest/host agreement, restart Ubuntu when no jobs are running (full WSL shutdown affects Docker and other distributions; do not do without coordination), collect clock and environment samples; do not set artificial time or disable validity checks. Repeat unmodified failing recipes, preserve original and retest evidence, replay both observed seeds for multistream and run default seed. Monitor wall/monotonic divergence and scheduler/resource state; if unresolved, reproduce in dedicated native Linux/VM and investigate upstream with exact logs. No claim that clock remediation resolves QUIC. Original logs contain explicit non-FIPS, platform/feature and external-test skips; complete skip review still required. Acceptance withheld. No build/install/CI changes or runtime authorization; owner action needed to diagnose local environment. 


### 10.28 NA-03 — clock-retake evidence and environment isolation decision — 2026-12-04

Reviewed owner-supplied openssl-clock-diagnostics.tar.gz SHA-256 ff5caccbc40d5e17a4773ad3ac32450e89ab129ef65fcb6ecf412fa10026268b, directory openssl-clock-retest.zD6eN0. Original build unchanged per reported location. Retest start/end UTC 06:28:32/06:37:34. Owner-reported preliminary 60-second clock samples had cumulative wall-minus-monotonic difference +0.012 to +0.057 seconds, NTP active/synchronized; this does not prove clock stability under load. Windows host sync/restart evidence not supplied.

Certificate-request.log lines 1155–1168 and 1292–1303: freshly generated self-signed CA certificate fails validity at depth 0 (test 44), then the same CA fails at depth 1 (test 99); 2/113 failed, exit 2, 32 wallclock seconds. Failure moved among assertions across original/previous/current runs; supports time instability hypothesis but exact failing time samples not captured. QUIC original seed 1796281483 verified explicitly in log lines 464/601/1875; internal iterations 45/50 failed in scripts 12/13, operations 6/2, txp generate internal error and deadline timeouts. 426 wallclock seconds, exit 2. Distinct from original script 26 failure; seeded inputs do not guarantee identical thread scheduling or reproduction. Second seed suite passed (30 wallclock seconds; QLOG verification skipped because not running CI tests); radix suite passed (8 wallclock seconds, 14 internal iterations). No assertion that original radix or second-seed failures are resolved. Do not count nested TAP failures as additional top-level suites.

Acceptance remains withheld. First establish actual Windows host trusted UTC sync and reset WSL utility VM after saving/stopping all affected workloads (full shutdown impacts Docker/other distributions; owner chooses/coordinates). Then one targeted certificate diagnostic under high-frequency realtime/monotonic sampling; record full samples and test logs, not just final status; monitor monotonic as well as wall jumps, sampling gaps and divergence. No manipulation of timestamps, certificate lifetimes or verification policy. If clock jumps persist or unexplained certificate failures recur, stop repeated WSL qualification attempts and move unmodified baseline to stable dedicated Linux VM/native host, preserve pins and repeat environment/provenance and regression evidence. QUIC remains separately unresolved; no inference that host reset fixes QUIC. Fresh full suite and skip inventory, installation/linkage/provider and reproducibility still mandatory. No source/test modification, installation or CI run requested. This author-side documentation does not authorize runtime implementation or production use.


### 10.29 NA-03 — regression pass reported; environment qualification failed — 2026-12-04

Owner reported monitored certificate-request exit 0 with zero detected anomalies; original-seed QUIC multistream retest exit 0 (Files=1, Tests=2, one QLOG subtest skipped by upstream harness, 18 wallclock seconds, evidence openssl-quic-final.raU0yH). Previously reported second-seed and radix retests passed, but separate successes do not establish permanent resolution.

Owner subsequently reported complete monitored OpenSSL regression command exit 0 with ten detected clock anomalies in evidence/openssl-full-qualification.q38bcsoc. The supplied ten tuples (wall delta seconds, monotonic delta seconds, difference seconds) are:
(-0.285278403,0.067207606,-0.352486009);
(0.3835828,0.05575614,0.32782666);
(-0.011031296,0.050773111,-0.061804407);
(-0.010686761,0.050171504,-0.060858265);
(-0.419581934,0.064878107,-0.484460041);
(0.534624333,0.056849584,0.477774749);
(-0.206397187,0.068127962,-0.274525149);
(-0.034273058,0.065842924,-0.100115982);
(-0.223897828,0.050266433,-0.274164261);
(-0.134627758,0.061617833,-0.196245592 approximately).
Eight negative observed wall deltas; max backward wall delta approximately 0.420 seconds, max absolute wall-minus-monotonic delta approximately 0.484 seconds. Observations are sampled clock values, not absolute UTC accuracy measurements or a proven hypervisor/NTP root cause. Full tests.log, clock.csv and summary.txt not yet independently examined; cannot confirm final suite counts or skip inventory. Preserve prior failure evidence and this regression exit-0 evidence separately. Successful test process does not satisfy environment criterion; wrapper intentionally exits nonzero when anomalies occur. Host synchronization/restart evidence still not supplied.

Decision: acceptance withheld; stop repetitive qualification on this WSL environment. Recommend dedicated stable Linux VM or native Linux host, with adequate physical resources, trusted time synchronization, recorded toolchain and controlled isolated source acquisition/build. Preserve exact pinned sources, revalidate transferred artifacts/signatures and clean checkout provenance; build afresh on replacement host and rerun unmodified applicable full suite with sustained clock monitoring, host/guest UTC checks and sampling-gap assessment; document all skips and unresolved external tests. Do not reuse WSL-built binaries as replacement-host qualification evidence. No clock manipulation, disabling synchronization, test exclusions, source changes or relaxed security thresholds. Standalone Jansson preparatory work may proceed without accepting the failed environment; OpenSSL installation for governed baseline and PostgreSQL linking remain withheld. No CI requested, no runtime implementation or deployment authorized. Author-side documentation only, pending raw evidence and independent reassessment.


### 10.30 NA-03 — Jansson standalone regression evidence — 2026-12-04

Owner-supplied complete pasted terminal transcript SHA-256 3f3e28406971048c7ec42b9d926fa6b4e852d9b7ec3530183f0b6374910c7d50. Clean pinned Git checkout dbb5fb3636e155fccfce4cd215de752779bd6971 checked by owner script before CMake configuration; GCC 13.3.0, Release, JANSSON_BUILD_SHARED_LIBS=ON, JANSSON_BUILD_DOCS=OFF, JANSSON_WITHOUT_TESTS=OFF, USE_DTOA=ON. Configure, compile, shared library, registered tests completed. Build jansson-2.15.1.8h2tuz, evidence directory same basename. Author counted 215 individual Passed entries: 19 API, 12 encoding-flags, 68 valid, 98 invalid, 18 invalid-unicode; 0 failed, reported total 4.20s. No skipped entries in supplied CTest result; configuration-selected inventory and conditional omissions must still be checked against test-inventory.json and upstream definitions. Not independent execution or full final qualification. The WSL time-instability finding remains open.

One GCC -Wstringop-truncation warning at src/error.c:25; examined exact upstream blob 14d0047d92646880945574f2823fb77aaff825b9 and src/jansson.h JSON_ERROR_SOURCE_LENGTH=80. For a valid NUL-terminated source and non-overlapping valid destination, short branch length<80 copies length+1 <=80 including terminator; long branch extra=length-80+4, copies 77 bytes after three-byte ellipsis, total 80 including terminator. Static arithmetic explains the diagnostic under these assumptions, not proof of safety across all call sites, invalid inputs or sanitizers. Do not suppress warning or patch upstream simply for a clean log. Assess call-site assumptions, exercise boundary cases and memory-safety tooling in final dependency qualification.

Next bounded work: standalone exact-build parser probes with json_loadb and JSON_REJECT_DUPLICATES, checking duplicate decoded member names at every depth, malformed UTF-8, surrogate escapes, trailing bytes and embedded NUL handling; record exact library/header versions and actual resolved library, hash artifacts. Distinguish library parse behaviour from CEPHAS preallocation bounds, max nesting 4, closed schema and safe-integer restrictions, JCS canonicalization, and integrated broker validation. Passing upstream tests is not sufficient for those controls. Preserve CMakeCache, test inventory, raw logs and linkage. Reproducible clean build in qualified environment, warning assessment, canonicalizer and full independent amendment acceptance outstanding. No installation, OpenSSL qualification waiver, PostgreSQL linked build, runtime implementation, merge or deployment. Markdown-only record, no CI requested; final eligible full CI remains mandatory.


### 10.31 NA-03 — strict parser probe results and bounded-parser preparatory work — 2026-12-04

Owner-reported Jansson runtime 2.15.1, fifteen of fifteen additional parser checks passed, evidence/jansson-security.nyWVtK. Three valid inputs and twelve negative inputs covering literal/decoded duplicate keys including nested objects and arrays, invalid UTF-8, lone surrogate, escaped NUL, trailing data/comma, integer and real overflow, malformed JSON. Combined with §10.30, 230 reported upstream plus standalone checks passed; not an independently executed combined suite. Actual linkage.txt, compiled probe binary and original source/log hashes not yet supplied; runtime version reported but exact loaded library path/hash not independently inspected. No closed schema, canonical byte equality, raw buffer cap, application nesting/allocator budget or authentication claim.

Reviewed the candidate V3 closed wire schema and §10.4/10.14 bounds. Prepared separate standalone C candidate probe, not repository runtime code: bounded_probe.c SHA-256 b86d749b00831b97d03ff7dfa3c2382f8a81f13b2f3497e3f508da545c209036; preflight-results.txt SHA-256 8eb57d458ec084f89dede65bd5c7cbcc036cc2c174ea0dc26958a1a29dc4d320. Actual local GCC preflight-only compile with -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -g, 16/16 passed, no sanitizer report observed. Preflight checks explicit byte length 1..16384, rejects raw NUL, quote/escape-aware matching container stack of four levels (root counts as one), balanced delimiters; syntax remains Jansson's responsibility. This is a whole-buffer probe, not proof of preallocation wire limits or allocator budget. Full conditional Jansson-linked test code is prepared but not compiled or executed here against 2.15.1. It uses json_loadb with JSON_REJECT_DUPLICATES, object root, recursive integer-only safe-range check (+/-9007199254740991); tests deliberately allow whitespace and lexical -0 and unknown/null fields at this layer to demonstrate outstanding canonical-byte and schema checks. Reject JSON real lexical form for candidate integer-only wire profile, not general JCS input policy. No claim full RFC 8785, schema validation, fuzzing, upstream memory safety or signature verification. User to compile and run against exact headers and library, verify actual loaded path/hash, supply logs. No custom allocator/global hooks introduced. Final clock-qualified environment, reproducible builds, resource/fault-injection testing, exact closed-schema and JCS implementation and two independent complete canonicalizers remain outstanding. No changes to controlling design or executable repository files; Markdown-only evidence, no CI requested, no runtime implementation or merge/deployment authorization.


### 10.32 NA-03 — exact-build bounded probe and V3 schema portability experiment — 2026-12-04

Owner-reported bounded probe 45/45 (16 preflight plus 29 linked checks; previous author estimate 44 corrected), Jansson headers/runtime both 2.15.1. Evidence directory jansson-bounded.nvztUy; source SHA-256 b86d749b00831b97d03ff7dfa3c2382f8a81f13b2f3497e3f508da545c209036 matches delivered source independently hashed here; reported binary f0b7e2e2ad68e791dab4a6bb843c4cee96260e4539b805fa227dc5dee341352f and results d59c40b15cc122b3b9b1bfd97cb4dc9f2e2b1a913b07176ef305963165ef81a6. No independently inspected linkage.txt or binary; no full library sanitizer claim. Combined separately reported upstream 215 + parser 15 + bounded 45 = 275 checks, not independent coverage or final acceptance. Four deliberate layer-boundary positives (-0, whitespace, unknown field, null) remain excluded from authentication acceptance.

Actual author local Python jsonschema 4.26.0 Draft202012Validator with FormatChecker, explicit challenge/assertion definitions rather than validating against empty root $defs container. Reconstructed exact pinned schema and vector bytes from GitHub results, verified Git blob hashes b929e7af1a002e043ab8cab93b6302d575e98aca and a573fc75b2d05cadbb9f06786ca9e8cdc6478e45 respectively. Invalid calendar control confirmed date-time assertion active. Standalone schema_probe.py SHA-256 db469be940c3b1003ed5fb69f00f5bd0ee26cc901000c073ffa17534508149ae; original results.json SHA-256 4ffdd69b91328544504a39d55db34cb2d45771b70f173c302f2d7edf3bd01585; portable-results.json SHA-256 964c09a22d463beb0721f7b767337b861cb5f7c726da0f2a2f93da0313f5e839. 286/286 structural expected outcomes (golden, required properties, closed sets, types, boundaries, calendar and base64url pad bits), 16/16 intentional layer-boundary outcomes (schema accepts integral-valued reals, changed identity and expiration ordering; no claim those authenticate), 5/24 terminal-LF rejection cases. Original schema 307/326 expected outcomes: Python validator accepted 19 forbidden terminal LF values, including UUID/digest/base64url/time fields. Actual Node RegExp on same 24 original patterns rejected all 24 terminal-LF mutations. This is regex-engine/format portability divergence, not evidence of a deployed bypass or defect in ECMAScript semantics. Proposed in-memory-only variant appends (?![\s\S]) after bare terminal dollar anchors, consistent with existing visible-ASCII rule. Python reference rerun 326/326. Preserve existing schema/vector bytes until executable/schema amendment is independently reviewed and consolidated, locally validated and subjected to mandatory full CI. Runtime should use explicit length/exact character/decoded-byte checks independent of validator regex dialect; require cross-engine whole-value tests, format assertions and actual C integration. The package includes original pinned files and both reports, not a replacement schema. Remaining gaps: full JCS, allocator and fuzzing, actual source-pinned C integration, signature/trust/time binding, clock-qualified environment and final OpenSSL/Jansson/PG reproducibility. No runtime implementation, schema or workflow mutation, installation, merge or deployment. Markdown-only record; no CI requested.


### 10.33 NA-03 — decoded-AST canonicalization reference qualification — 2026-12-04

Actual author-side native prototype and independent ECMAScript oracle executed locally. GCC/G++ 14.2.0, Python 3.13.5, Node 22.16.0. C11 serializer consumes a length-aware decoded AST, validates UTF-8 scalar values, performs recursive UTF-16 code-unit key ordering, rejects duplicate decoded member names, uses lowercase RFC 8785 escaping and preserves array order. C++17 std::to_chars shortest scientific adapter reformats binary64 values to ECMAScript decimal/exponent thresholds and rejects nonfinite numbers; C++ is a reference-only component, not an approved server dependency. Both compile with -O2 -Wall -Wextra -Werror; test-only shared library loaded by Python ctypes. Exact synthetic V3 fixture verified against Git blob a573fc75b2d05cadbb9f06786ca9e8cdc6478e45. Source SHA-256: jcs.c 040b5c70e0f81f3fd251e010ca5ed843103e1d8a0ff2dae2a9c3a06e46c9bbe3; number.cpp f88c4dfc402ba3a6232001e5df6ae4e90c17443955d4152b53c0c0b38645e918; qualify.py a52acff8a3aade0b378190ebb2491533ef23d58df1d4d67ea9906946b0c0285f; oracle.js 2e930af65de9da72bac8b3e61c98a3731548fe114d9c17c42bbfc3d4db11bd91; results.json 27f51ca2d8ec7a2a05f241b3ff13050645956735c17c04844b877a284f13d200.

21,040/21,040 comparisons against independent Node serializer: 26 fixed RFC 8785 Appendix B binary64 cases, 20,000 deterministic random binary64 bit patterns (including rejection of nonfinite), 1,014 complete values (14 fixed, 1,000 deterministic random), covering nested structures, control escaping, embedded U+0000, supplementary plane ordering and Unicode preservation. Oracle input SHA-256 6c9be03a2b86c12aeb8f53ea5b05023a82bba31e9a53de8f8377471093997516, output e429c10e24f91c9213fe0c86811d45ac8196d6f669ebcbabb192120eb267ba02. Separately 14 invalid decoded-tree checks, 8 output-capacity checks and 4 reference wire-byte equality checks passed. Python cryptography independently verified the synthetic public Ed25519 fixture against reconstructed domain+NUL+canonical unsigned assertion, 1097 bytes, SHA-256 f4d34e3f6a36abaf11690f59a93fc22cf148707bf4308678369760c598eae16e; five separately mutated fields failed signature verification. No live authentication, OpenSSL pin validation or independent trust witness. Original test harness initially split oracle output at Unicode line separators; corrected to LF framing, then full rerun passed. Source package, README, fixture, results and checksums supplied outside repository.

This is reference serialization on trusted, correctly allocated decoded ASTs, not a raw wire parser. Node oracle accepts already-validated fixtures and is not a duplicate-key-rejecting parser. Python conversion of numbers to binary64 is reference-only and cannot be used to silently round protected integers. The reference limits (1 MiB output, depth 64, 65536 nodes, at most 16384 children) are not the strict broker profile. No claim of exhaustive conformance, sanitizer, fuzzing, allocator fault injection or production safety. U+0000 general serialization is distinct from the broker wire restriction; actual length-aware Jansson AST bridge and generic JCS input-policy compatibility still require evaluation. Next permitted preparatory work: acquire and pin appropriate pure-C Ryu implementation (or independently justified C number component), compare against both reference serializers, connect exact Jansson build under bounded ownership/allocator rules, verify actual wire bytes/closed schema before Ed25519 and test memory/fault/fuzz and cross-language corpus. Maintain WSL clock blocker, no dependency acceptance or custom server coding authorization. No schema, workflow or executable repository modifications. Markdown-only evidence under established CI-saving policy; final consolidated eligible HEAD needs unskipped full CI and independent reassessment.


### 10.34 NA-03 — pure-C notation adapter and exact-source integration preparation — 2026-12-04

Inspected historical RFC 8785-cited Ryu reference commit 27d3c5514a029225a960fc49a9dda9d58508b40c, d2s.c blob aa0da52da71a71e594da0333fb487676b4500aa8, ryu.h blob 558822ab8bf16e55d6f05317c8afb9babd85e406 and associated table/header and licence blob inventory. The historical reference is not an approved maintained dependency or security attestation. d2s_buffered_n emits normalized scientific form and has no capacity argument; pinned source uses a 25-byte allocation for its allocating wrapper. Candidate adapter supplies a 32-byte buffer, rejects nonfinite inputs, normalizes signed zero, checks digit/exponent format and length and reformats to ECMAScript thresholds with explicit capacity checks. Binary64 static assertions; no fast-math. Local Git checkout failed due to DNS resolution; no actual Ryu compilation, publisher verification or Jansson 2.15.1 build in author container (development headers unavailable).

Actual GCC/G++ local run: C number_ryu.c adapter with test-only d2s_buffered_n shim backed by C++17 std::to_chars; prior C AST serializer and independent Node oracle. 21,040/21,040 comparisons, original synthetic 1097-byte preimage and SHA-256 unchanged, five signature mutations rejected, prior 14 invalid-tree and 8 capacity checks and 4 wire reference checks passed. Direct ASan/UBSan executable tests: 19/19 scientific-format inputs (8 positive, 11 malformed), 8/8 insufficient output capacities, 4/4 zero/nonfinite conditions, no sanitizer report observed. This tests adapter notation, not Ryu shortest-digit correctness or whole-library memory safety. Source SHA-256 number_ryu.c 65d78bf881af55a61b4a09956e403318a8d78b5cece65411a586807ca149d78a; local-shim-results.json 27f51ca2d8ec7a2a05f241b3ff13050645956735c17c04844b877a284f13d200 (same reference result bytes as prior experiment), adapter-test-results.txt d58bc70e2473a7b5cc38dd0ddfa2b495fb4ff08001b66eb877c22755fc77d90e.

Prepared native Jansson wire_bridge.c SHA-256 bbafe9677a3d11a4f82bad015bcc446034f4fe59b5b01b736a88d41111e1f492 and wire_test.py fff2571141f01f8190fc4db2dca881b35a31bd98ded1257030f14a90e082b7e9, exact-source script run.sh 3341adae0822a30d4cc30a7ce2b3834c80b29f34a66c7db8e9bb452bfbbb043e. Bash/Python syntax checked, actual pinned build NOT executed. 39 fixed plus 2000 randomized canonical/noncanonical strict-wire cases prepared. Native bridge requires header/runtime 2.15.1, 16KiB raw cap/four container levels, strict length-aware Jansson parsing with duplicate rejection, fixed bridge AST arena, length-aware keys and strings, integer-only safe domain and raw canonical equality. Unknown fields, null and empty object deliberately remain admissible at this layer, not schema/authentication acceptance. Arena does not bound Jansson parser or sort allocations, and preflight is after caller buffer allocation; full resource budget and wire framing not demonstrated. Script checks pinned Ryu commit and clean checkout, required Git blobs, licence files, fixture hash and resolved Jansson library path, records actual library/header and result hashes, rejects C++ dependency. No automatic system installs, no shim in owner Ryu build, no executable repo edits.

Owner package powerops_pure_c_jcs.zip SHA-256 385b89417b15789664dcb3b51eaa86a4f7e5a81e84e483d03126d5bc540418cd, archive verified and manifest checked. Next action: owner obtains exact historical Ryu reference and runs script against existing Jansson build; retain actual raw logs, no warning suppression. Full native schema verification, whole-library allocator/fault/fuzz/sanitizer qualification, pure-C dependency selection/security review, two independent canonicalizer acceptance, matched OpenSSL provider/exporter and stable Linux environment/reproducibility remain outstanding. No production implementation authorization, no installation/merge/deployment, no workflow or schema changes. Markdown-only update, CI deferred until consolidated eligible HEAD.


### 10.35 NA-03 — actual Ryu/Jansson integration evidence and native schema prototype — 2026-12-04

Owner supplied successful pure-c-jcs.cHA9bL transcript: pinned Ryu 27d3c5514a029225a960fc49a9dda9d58508b40c checkout and package checksums passed; GCC 13.3.0, Node 22.23.5, Python 3.12.3. Actual Ryu-linked 21,040 comparisons (26 fixed numbers, 20,000 random, 1,014 complete values), zero reported failures; independent oracle input/output hashes match §10.33. 14 negative-tree, 8 capacity and 4 wire equality checks, five synthetic signature mutations rejected, preimage 1097 bytes and original hash reproduced. Actual Jansson-linked strict-wire 2039/2039, zero reported failures. ldd output resolves libjansson.so.4 to isolated owner build; no C++ runtime listed. Reported SHA-256: Jansson header 899dc9038f70430e7c5fc6d76cfc85bd0bd7dab04e600ef8be882e097838c627, config header 18de81fcdf50aaa28756be871b65b78a807787b3311a4a9a203afd21d00035b0, actual library d729d96e18777eb6dae364e57b793aed6072e55251776a7047b36672283d3610; libjcs_reference.so b15b95ec23245419f3354ed81ba04fc6a025077e3f755875c44f3819d67e5e7c, libwire_bridge.so 34b781cd803575960b7b3a67d7138fce494eb0feb3b1643b0dd1da3a86c9bda0, results.json 302e33c637ba2f09190016c673e49ecfb12fccd8b2bc4dead832badb14e8c417, wire-results.json 0880a64c1dd0d8d54e4d53bfb0ef812d9355f4c5c609d2936c1d0c2bbfaa097d. Owner transcript reviewed; binaries and complete evidence directory not independently acquired. Synthetic signature test uses Python cryptography, not the approved pinned OpenSSL provider. This does not close WSL, allocation, reproducibility, maintained dependency selection, full JCS or independent approval requirements.

Author locally generated native C exact field-set rules (11 challenge, 27 assertion) from pinned schema blob b929e7af1a002e043ab8cab93b6302d575e98aca. Verified pinned vector blob a573fc75b2d05cadbb9f06786ca9e8cdc6478e45. Decoded-field prototype uses explicit length/type, closed required field inventory, duplicate-field guard, integer bounds, lowercase UUID/digest, visible ASCII, base64url alphabet/pad bits, Gregorian calendar years 1..9999 with exact microsecond UTC shape and no leap seconds. Strict profile rejects real lexical numbers, including integral-valued real; no regex dialect dependence. 573/573 local decoded-field expected outcomes passed in GCC shared library and repeated with UBSan enabled, no sanitizer report observed. Source schema.c SHA-256 1329428f71be65225329a29f94b334780cea9c6edad78770e0d26e1e98c5beef, rules.inc 62fe1998ac36c8466b1cbfaf9a0e6332080a560a4927afa37050e4be549b1a0a, native-results.json 419520753f3db294fc5b4cfb81bd578ef827efd44ffb79b1bbbb82ec16854519. Tests intentionally accept structurally valid changed identity/expiry ordering, which must not authenticate. No general schema engine, trust/time or signature acceptance.

Prepared test-only two-pass composition of existing canonical wire bridge and Jansson object parse with native schema validation; schema_bridge.c SHA-256 2124a16f2873ec11855793d923ad2e2e80aa2d1f3dd0ad41affd0b887b787428; run.sh cd729618b4e473d1942b32356d6825a4a1795c8cd6b7034ad303b0698e6f7175. Script checks owner exact library/header and prior bridge hashes before compilation; 575 combined wire/schema cases prepared, not yet run; author environment lacks exact Jansson headers. Caller buffer must be valid and immutable throughout call; double parse is not proposed as final runtime architecture, and memory budget remains unresolved. Package powerops_native_schema.zip SHA-256 56ee2e17c59fd958e245dd695bf636fc9a9f2f6a3ef91a857f31f864519a9ab4 supplied separately. No executable repository or schema changes. No CI requested. Clock-qualified environment, full sanitizer/fuzz/allocation failure testing, integrated semantics/signature/trust and independent reassessment remain mandatory; no implementation or deployment authorization.


### 10.36 NA-03 — integrated native schema evidence and semantic reference — 2026-12-04

Owner transcript native-schema.TFiPC2 reports package and exact dependency hashes verified, 573/573 decoded-field and 575/575 combined wire/schema checks, zero failures. ldd resolves previously qualified bridge and isolated Jansson build. Reported SHA-256 libschema.so 7130f4ed7eb38e48d8ad832d9320c69e2a2382298bb7682f35a34d124f9b19db, libschema_bridge.so 060ab7991dfdb18feaac04bbd61217ee98b6a0e90c245d2c39caf8f74cbcefa8, native-results.json 419520753f3db294fc5b4cfb81bd578ef827efd44ffb79b1bbbb82ec16854519 (matches prior reference), wire-schema-results.json 4046fe4e55454a46b78b4cf336024f0d9adbca5e5b24a2ee0c952fe5df617df1. Transcript reviewed; actual binary files not independently inspected. Standalone reference qualification only, not authentication acceptance.

Actual author-side standalone C reference compiled GCC14.2.0 with -std=c11 -Wall -Wextra -Werror -O2 -shared -fPIC -fsanitize=undefined -fno-sanitize-recover=all against unchanged decoded-field schema sources. Python3.13.5 harness executed 1082/1082 checks: 1000 deterministic Gregorian calendar comparisons against Python integer timedelta arithmetic, 82 other semantic/invalid-calendar checks, no UBSan report observed. Exact integer microseconds from year 0001 epoch (not PostgreSQL epoch). Checks include challenge/backend tuple, current expected identity/epoch/issuer/subject/trust/exporter values, required synthetic prerequisites, strict no-grace temporal bounds, assertion/challenge lifetime at most 30 seconds, IdP expiry, auth_time strictly after cutoff, future issue and exact expiry boundary rejection. Expected values copied once from the public known-answer fixture, independent of subsequent mutations, not actual protected runtime observations. Eight prerequisite bits abstract external validation and are not verified by the reference. Proposed reference permits assertion expiry after challenge expiry provided both remain unexpired at the observation and other bounds hold; not an approved decision about commit/admission deadline. No claim of actual signature verification, raw TLS exporter comparison, challenge issuance, clock qualification, replay consumption, database commit, or witness freshness. Final runtime requires independent authoritative facts, no client supplied prerequisite flags; actual expiry/commit semantics remain subject to NA-01 review.

semantics.c SHA-256 de6eda1e58d521c76dd3e99b39edc0105b46367508d99185c47635535d862f30; qualify.py 0b377639bc4ec186a0ff29d5e5dc82d2764ea34becf89038ba6e5e8ae1e52830; results.json 7cd64b4376b111b09854213aeeef9b5c8cdcfc3114e2ab6f55b6c58a6a000ab1. Package powerops_semantic_reference.zip SHA-256 7dcec7250a4b066dc44e82d33d5d82eb37d7accfb56efea32ebce57455b17e0e. Next bounded work: single-parse resource ownership and explicit allocator/failure/fuzz qualification, actual cryptographic/protected-source integration only within permitted preparatory scope. WSL clock issue, final dependency selection and reproducibility, OpenSSL and PostgreSQL qualification, full consolidated amendment and independent acceptance remain open. No executable repository, schema or workflow changes; Markdown-only evidence, CI deferred, no implementation authorization or deployment.


### 10.37 NA-03 — semantic reproduction and single-parse bounded-resource reference — 2026-12-04

Owner reports 1082/1082 semantic reference checks passed, scope explicitly synthetic decoded-field consistency and integer calendar arithmetic, no authentication. No new binary hashes or detailed results supplied; reproduction is owner-reported, not an independently examined executable. Prior clock and actual cryptographic/trust/replay blockers unchanged.

Reviewed exact pinned Jansson 2.15.1 src/memory.c blob 869dd1a3b40c94fdc556b71b27b77bed7fd768d5: json_set_alloc_funcs sets process-global malloc/free and disables direct realloc; jsonp_realloc then emulates allocation/copy/free and preserves old storage on allocation failure. Prepared isolated single-threaded test process only, hooks installed once before any Jansson operation and never restored. Fixed aligned 256 KiB cumulative parser arena, includes headers/padding, never reuses freed space during a request, sticky allocation failure, cleanup verifies no outstanding allocations, consumed bytes wiped before reset. Invalid release or leak poisons process. Experimental budget, not approved PostgreSQL design: global hooks cannot be safely assumed suitable for shared/concurrent/reentrant processes or server ERROR/longjmp unwinding. Linear free scan has bounded storage but not proven CPU budget. Caller buffer, stack, hash seeding and any other non-hook resources are outside arena. Static arena sanitizer tests do not detect all intra-arena corruption; target Jansson library itself not instrumented.

Actual author local GCC14.2.0 tests: 1090/1090 allocator checks with ASan+UBSan (alignment, injected allocation failures, budget and overflow); 319/319 compatibility checks against installed Jansson 2.14 via ctypes (NOT pinned 2.15.1), including baseline challenge 47 allocation attempts/4000 bytes, assertion 108 attempts/9088 bytes, every allocation position injected and each followed by successful valid-input recovery, malformed cases and small budgets; 3006/3006 closed-schema flat canonical equality comparisons with independent Python restricted-domain serializer under UBSan. No sanitizer diagnostics observed. The latter uses only closed V3 ASCII strings/keys and positive safe integer decimal representation, not general RFC8785; prior Ryu serializer remains necessary for general data.

Prepared single.c one json_loadb call, preflight, borrowed fields kept within root lifetime, native closed-schema validation, fixed-buffer canonical equality, decref before arena reset, no decoded pointers returned. Author exact-build bridge not compiled or executed (2.15.1 headers unavailable here). Package runs separate isolated Python processes, verifies prior exact owner header/library hashes and linkage, repeats 575 wire/schema cases and deterministic 7000 mutation/positive checks plus allocation failure/recovery and stress cases; count varies by actual baseline allocation attempts. This is not coverage-guided fuzzing or actual authentication. Source SHA-256 pool.c 501c1ea5d69cce8498af213c0603c1487120908d47123a722fc1ca6002eb7db7; flat.c 7d88212b92fdd6bdfd60a3a6b1b8027998475d314a0052425bf2d3d80d3ded4b; single.c 969d4948c33fd548ff295a3a55bba8ee178b017f66bbbfd2934422dd9639dafd; fault_test.py fe1bbd6549809801c5082f94e9590cdef2fc32bd243a5a445d0145e92ee09920; run.sh 6bbc123ef99c351b18d6d378f9f79de14af233d17d7d92bb18adda183edc11bd. Local evidence pool-local.log fb7149e55ebfe510e07cb4fa7cc83f7deb809dd80ee01a666625087f73316bbf; allocator-local.json 0c9bf46d7daffb8b7daac777483b7cc0e2095e210f4373261c0bd6891e735e4e; flat-local.json 05e7995c3af8abe34e39e25e688ff6f8a668345187a9c350ed8fc5fb67d6a3b7. Delivered powerops_single_parse.zip SHA-256 2d6dcbaa29816617723f2cfe85a32b2e4b11bd78f380268aa3dc838267eaac7e. Next bounded owner work exact 2.15.1 single-parse qualification, preserve raw logs; then review production resource ownership, actual wire bounds, fault/unwind, CPU budgets, whole-library instrumentation and coverage-guided fuzzing. Full authentication integration, stable environment, dependencies, actual server and independent reassessment still blocked. Markdown-only evidence, no CI requested, no production implementation/merge/deployment authorization.
