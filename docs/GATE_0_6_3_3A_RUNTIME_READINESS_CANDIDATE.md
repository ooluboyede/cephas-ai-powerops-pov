# Gate 0.6.3.3A — Runtime readiness design candidate and acceptance matrix

Status: DESIGN CANDIDATE — independent decision and executable proof outstanding.
Parent: bedf94b316ebdfd42a022252c82ba30ba4268bfa. PR #20 remains draft.
Source baseline: PostgreSQL REL_16_16, c0534eb02de050ac1035ad7b3ad7c3f02980f153, as recorded in POSTGRESQL_16_16_SOURCE_LOCK_AND_PATCH_RECONNAISSANCE.md. No new upstream build/source inspection is claimed here.

## 1. Scope and precedence

This is a proposed amendment for review, not an automatically effective replacement of the controlling GATE_0_6_3_2_FINAL_DESIGN_CLOSURE.md §9.2.1. Its durable server-owned registration commit before user Q/P/B/E/F, replay retention, lifecycle epochs, lock ordering, audit, and disaster recovery requirements remain mandatory. On approval, reconcile the wire changes below into that controlling document and publish closed schemas and vectors in one change before implementing C. No parallel normative contracts. No runtime or production acceptance is requested on the strength of this document.

Threat boundary: customer-controlled PostgreSQL host, privileged maintenance administrators and broker signing service are trusted infrastructure, not ordinary tenant roles. Host/root or unrestricted PostgreSQL superuser compromise is outside this boundary and must be disclosed; do not claim resistance to such administrators. Ordinary application, broker login, tenant and verifier roles cannot alter authority or replay storage. The broker is an explicitly trusted attester of fresh IdP authentication; its signing key cannot be exposed to application code.

## 2. Decisions proposed for seven blockers

### RE-01 TLS binding and versioning

Choose TLS 1.3 with direct broker-to-database TLS termination, certificate and hostname validation, no early data, no resumption for the prototype, no TLS-terminating intermediary and no plaintext/GSS/password fallback. Broker must own the actual PostgreSQL wire client and obtain exporter bytes from that connection's TLS object; a separate signing service must not sign caller-supplied channel bindings. Use RFC 9266 tls-exporter: ASCII label EXPORTER-Channel-Binding, zero-length context, 32 output bytes from the established TLS connection. Compare the binding in constant time against the server-local result. Neither endpoint logs exporter material or assertions.

Because adding a signed field changes the closed assertion contract, propose CEPHAS-BROKER-V2 rather than silently extending V1. Preserve §9.2.1(C) framing and its challenge field set; replace the mechanism and final marker with CEPHAS-BROKER-V2 and CEPHAS-BROKER-V2-OK. Challenge schema token cephas.powerops.session-challenge.v2; assertion_schema token cephas.powerops.session-registration.v2. Assertion field set is §2.2/§9.2.1(C) plus exactly tls_exporter_base64url (32 decoded bytes, canonical unpadded encoding); server_challenge is the nonce_base64url string from the challenge. Assertion fields bind the challenge backend identifiers and nonce; signed preimage is ASCII CEPHAS-POWEROPS-SESSION-REGISTRATION-V2, one zero byte, then RFC 8785 canonical UTF-8 assertion object excluding signature_base64url. The TLS exporter is derived locally, never sent as a challenge field. No V1 negotiation/fallback. Retain the 30-second maximum lifetime and replay rules; recheck expiration at registration commit boundary. Version change requires explicit independent acceptance before implementation. Real wire test must prove cross-connection replay denial even with same server certificate and valid signature.

### RE-02 Cryptography

Require a pinned, supported OpenSSL 3.x build/provider with TLS 1.3 and pure Ed25519 enabled. Verify a raw 32-byte Ed25519 public key and 64-byte signature with one-shot EVP_DigestVerify and NULL digest (not prehashed Ed25519 or generic ECDSA). Only return value 1 accepts. Startup/provider self-test must verify a known valid and invalid vector; unsupported providers, failed initialization and failed verification deny. Pin exact dependency and provider configuration in the build manifest after compatibility testing; no FIPS certification claim. Separate broker signing keys from offline commercial licence keys and database audit keys. References: https://www.rfc-editor.org/rfc/rfc9266.html and https://docs.openssl.org/3.6/man7/EVP_SIGNATURE-ED25519/ .

### RE-03 Strict canonical data

Require strict UTF-8, no BOM or trailing bytes, exactly one object, decoded-key duplicate rejection at every nesting level before conversion to any PostgreSQL JSON representation. No unknown/missing/null fields; enforce closed types, lengths, timestamp format and exact identifier types. Use integers only for numeric fields, within schema range and IEEE 754 exact integer range; reject fractions, overflow, invalid surrogate pairs, invalid base64url and noncanonical encodings. Require byte-for-byte equality of input and RFC 8785 reserialization, then remove only signature field and canonicalize for verification. Limit both SASL JSON messages to 16 KiB before parser allocation and nesting to 4; bounded strings and identifiers must be specified in closed schema before implementation. Do not use jsonb as the duplicate detector. Select and pin a C parser/canonicalizer only after duplicate-key, Unicode/UTF-16 ordering, escape and numerical vectors match two independent reference implementations; no library compatibility is asserted here. Reference: https://www.rfc-editor.org/rfc/rfc8785.html .

### RE-04 Trust lifecycle

Customer-controlled root trust and immutable cluster UUID. Proposed signed trust manifest contains monotonically increasing generation, cluster UUID, validity window and broker keys indexed by immutable key ID, with public bytes and validity/revocation state. No private broker key resides in PostgreSQL. Load from owner-controlled files, no symlinks, reject unsafe permissions, validate complete manifest before publishing an immutable generation. Maintain durable trusted generation floor outside restorable database state; rollback, stale/expired manifest, missing floor or invalid signature quarantines governed authentication. Serialize trust reload/revocation against registration: revalidate current generation/key under trusted lock immediately before registration COMMIT; retirement of an already registered credential must advance applicable protected epoch and trigger reconciliation, not simply remove a file. Reload failure closes new governed authentication rather than silently continuing on stale trust; existing governed mutations must fail when trust validity cannot be established. Specify and test exact secure storage/floor provider, atomic publication and crash recovery before claiming readiness closure.

### RE-05 Registration storage and durability

Propose protected logged relations with fixed identifiers installed by privileged offline migration, owned by a NOLOGIN authority owner, no grants to PUBLIC, ordinary runtime or broker roles. Server-private C path only, no dynamic SQL or caller search_path, no user triggers, rules, expressions or extension callbacks on these objects. Use reviewed native relation/index operations (not general SPI execution of user SQL), and explicitly prove constraints, indexes, lock order and WAL behavior; ordinary SQL privileges do not constrain unrestricted superusers. Protect against schema substitution and unauthorized DDL, TRUNCATE, replication or maintenance paths within the stated trust boundary. Registration transaction must run idle, acquire prescribed identity/epoch locks, enforce unique replay and active-backend keys, check current trust and time, force synchronous local WAL flush, atomically write session/replay and required audit records, then durably COMMIT before dispatch. Uncertain outcome terminates backend; no retry on same backend. Synchronous local commit alone is not failover continuity: preserve §9.2.1(D) and F-06 quarantine on missing evidence. Exact catalog DDL, internal APIs, lock map (including trust lock and implicit relation/index locks) and crash/failover proof remain required.

### RE-06 HBA and bypass prevention

For the initial non-production governed instance, deny by default: all interactive/database SQL client logins use the dedicated broker method over TLS; no weaker HBA rule, local socket or alternate database bypass. Administrative provisioning/recovery is a separate offline maintenance mode with governed client traffic disabled and auditable lifecycle. No ordinary runtime role has superuser, role-creation, replication, BYPASSRLS, or ability to become an authority owner. Enforce selected HBA method independently in the patched authentication dispatcher before AuthenticationOk; unknown classification/configuration fails closed. Recheck actual role/database OIDs after catalog initialization and before registration, and test startup/authentication ordering: do not assume database OID is available at every auth hook. If unavailable for the signed challenge, block implementation pending a reviewed startup protocol amendment rather than substitute client names. Deny role switching or ownership paths that convey governed authority; existing final mutation authorization remains mandatory. Inspect HBA include/reload, first-match precedence, direct socket, replication, background worker and maintenance entry paths.

### RE-07 Parallel execution

Initial prototype deliberately disables parallel execution on governed sessions, including parallel query and parallel maintenance, at trusted server execution boundaries, not merely a user-settable GUC. No assertion, exporter, key or replay authority may enter dynamic shared memory or worker context. Reject worker-originated governed mutations and require backend-local committed registration plus fresh authority checks. Demonstrate attempted SET/SET LOCAL, prepared plans, parallel-capable functions, maintenance operations and worker launch cannot bypass the restriction. Parallel support is deferred until a separately reviewed propagation protocol and worker revocation tests exist. Verify internal autovacuum/maintenance separation and document performance impact.

## 3. Source map and runtime proof gates

Use exact blob anchors in the source-lock document. These are target areas, not newly verified line-level patch locations.

| Component | Candidate source area | Evidence before acceptance |
| --- | --- | --- |
| TLS exporter | backend/libpq/be-secure-openssl.c; libpq-be.h | exact SSL object lifetime; two independent TLS connections; hostname and fallback tests |
| Authentication | backend/libpq/auth.c, auth-sasl.c; include/libpq/sasl.h | real R/p SASL trace; pre-AuthenticationOk denial; startup OID proof |
| HBA | backend/libpq/hba.c; include/libpq/hba.h | first-match, reload, local socket and role bypass tests |
| Registration | backend/tcop/postgres.c; proposed private registration module | durable commit before any parse/plan/execute; no user hooks; relation/index and lock proof |
| Fastpath | backend/tcop/fastpath.c | F guarded before OID lookup/invocation |
| Parallel | backend/executor and worker launch paths (exact symbols unresolved) | no governed worker launch or mutation even under user-controlled settings |
| Audit | existing authority dispatcher and logical decoding consumer | semantic verifier invoked on every required mutation; consumer durable ledger before ack and failover quarantine |

Mandatory test matrix (in addition to all existing §9.2.1(E) and D-02/D-05/D-06 tests):
T01 valid TLS 1.3 + signed V2; wrong exporter; different TLS connection; unsupported TLS/provider; V1 downgrade.
T02 malformed JSON/duplicate decoded keys, Unicode, noncanonical encoding, oversized payload; wrong key and signature; known-answer tests.
T03 stale/revoked/rolled-back trust, concurrent reload and registration, expired assertion while waiting for lock, crash during trust publication.
T04 Q/P/B/E/F first message (including illegal initial protocol messages), first BEGIN/ROLLBACK, multi-statement Q, COPY, portal reuse, commit failure and crash injection. Assert no user side effects before durable commit; denial cannot leave usable registration.
T05 replay uniqueness under concurrent attempts, stale epochs, PID/OID reuse, retirement, backup/restore replay horizon and failover quarantine.
T06 alternate HBA, local/replication paths, SET ROLE, SECURITY DEFINER, direct table mutation, schema replacement and untrusted callbacks; final fresh authorization and audit atomicity.
T07 parallel GUC override, cached plan, worker invocation, maintenance worker separation.
T08 full upstream assertion-enabled regression, check-world, TAP real-wire tests, sanitizers/fuzzing for parser and framing, binary provenance and exact-commit CI.

Each test record requires exact code SHA, upstream SHA, compiler/provider versions, command, exit status, log digest and expected versus observed result. A contract test is not a runtime test. The previous run #351 belongs to 052f41e522e4f31dd8fe797c6beeffbd6959a747, not this candidate.

## 4. Exit decision and remaining blockers

Request reviewer decision on design choices only, with explicit rejection/conditions and file/section references. Do not mark RE-01–07 closed until the source/API reconnaissance, closed wire schemas and vectors, exact provider/parser selection, DDL/lock map, trust persistence design and upstream startup/parallel feasibility are resolved. Then request separate prototype implementation authorization. Runtime F-02, F-06, semantic dispatcher integration and prior independent findings remain subject to exact-commit executable acceptance. No workflow dispatch, merge or deployment is requested here. Consolidate local validation before the next code CI run.

## Appendix A — Non-normative product roadmap (not a security acceptance dependency)

IBEDC discovery input supplied by project owner: AMI is in use; SIM-connected distribution-transformer metering cabinet observed (LONGi, LGC-631TS 200, 200/5 A, 240/415 V, 50 Hz, 2019), similar metering reported at feeders and substations. Actual internal meter model, protocol, connectivity and capabilities are unverified. The MAP schedule supplied by owner identifies approved customer-meter offerings across PLC, M-Bus, RF, GSM/GPRS and cellular, including DIN-rail forms; it is not an installed inventory or proof of a single HES. Do not assume all vendors/manufacturers, meters or assets are integrated.

Gate 0.7.0 network asset model; 0.7.1 universal AMI/HES/MDMS adapters; 0.7.2 GIS topology; 0.7.3 substation intelligence; 0.7.4 feeder intelligence; 0.7.5 distribution-transformer intelligence; 0.7.6 outage and fault estimation; 0.7.7 predictive maintenance; 0.7.8 optional SCADA/sensors; 0.7.9 command centre; 0.8.0 independent PoV readiness. Proposed, not implemented. Retain global multi-utility compatibility and existing repository; separate Revenue Assurance Agent PoV stays separate.

Model asset hierarchy and connectivity with versioned topology, tenant-scoped identities, source identifiers and effective dates. Vendor capability profiles must record evidence and unknowns; do not infer application protocol from transport. Ingest authorized read-only exports/APIs first. Canonical telemetry includes source and ingest timestamps, units, phase, quality, measurement basis (primary/secondary), CT/PT ratio provenance, event ID and deduplication key. Never apply a CT/PT multiplier twice. Missing/delayed/duplicate readings and communication failure are distinct from confirmed electrical outages. Fault localization is probabilistic and needs topology and corroboration; thermal/oil condition needs actual condition measurements or labeled estimation. Simulate non-SCADA, partial and SCADA-enabled networks. No real asset access, cabinet opening, meter commands, switching, dispatch, billing changes, refunds, journal posts or automatic model deployment. Customer-hosted, customer-controlled, synthetic-first. Discovery requires authorization, actual HES/MDMS APIs and vendor/model inventory, data coverage/latency, CT/PT verification, GIS connectivity and privacy/security approval. Add sensors only for verified gaps.

Approval sought now: design direction and evidence plan, not runtime acceptance or a customer deployment.
