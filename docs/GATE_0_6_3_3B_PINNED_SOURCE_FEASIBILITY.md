# Gate 0.6.3.3B — Pinned PostgreSQL source feasibility findings

Status: PARTIAL SOURCE RECONNAISSANCE COMPLETE; runtime design acceptance BLOCKED.
Parent: bfa2ae64a6fc8f3cba8b1a748ae554a3abdbd5c6. PR #20.
Upstream: postgres/postgres at c0534eb02de050ac1035ad7b3ad7c3f02980f153 (REL_16_16 as recorded in source-lock document). This report records direct reads of repository blobs at that SHA, not a built or patched server. No independent acceptance claimed. Gate 0.6.3.3A remains a candidate; controlling §9.2.1 remains unchanged.

## 1. Inspected source evidence

All paths relative to src/; line numbers refer to pinned upstream. Links resolve at https://github.com/postgres/postgres/tree/c0534eb02de050ac1035ad7b3ad7c3f02980f153/src .

| Path | Blob SHA | Relevant source locations |
| --- | --- | --- |
| backend/utils/init/postinit.c | 35aa077a8501006a5c4d166093f46bd612bae2e4 | 915–916 authentication then session user; 1019 database lookup; 1060–1090 lock and recheck area; 1122 MyDatabaseId assignment; 1180–1250 startup processing and commit |
| backend/utils/init/miscinit.c | c4d065cd600da1293d3d5336c9b56ebccf315b7e | 762–830 InitializeSessionUserId: AUTHNAME/AUTHOID lookup and SetAuthenticatedUserId |
| backend/libpq/auth.c | ea149e478b08040be8cb199f38dcb111ebdb84be | 392 ClientAuthentication; 640–670 hook and AuthenticationOk at 660 |
| backend/libpq/auth-sasl.c | 684680897bcd39031a13a92b6f75afa219669499 | 29 stock SASL cap; 52–170 framing and mechanism callback |
| backend/libpq/be-secure-openssl.c | e54aaf57b2e8aa5fc660078989da9ce208d09bef | 446 SSL_new; 476 SSL_accept; 691–695 SSL teardown |
| include/libpq/libpq-be.h | 3b2ce9908f81d685af82de64ed554524ac38f5a7 | 217 ssl_in_use, 227 SSL pointer |
| backend/tcop/postgres.c | 7ba3e283dc3f3442cd3f04c30540d0277f74eb02 | 4299 InitPostgres; 4658 ReadyForQuery; 4690–4735 pre-dispatch flow; 4725/4749/4779/4794/4814 Q/P/B/E/F |
| backend/access/transam/xact.c | 662078daf9180b47c36cf21fd0f1e5a21a6e4569 | 1128 ForceSyncCommit; 1440–1480 forceSyncCommit branch and XLogFlush |
| backend/access/transam/parallel.c | 16a5b8ca47ce4dc6f27ae3fbe917700ac42e0952 | 168–205 CreateParallelContext; 576–620 LaunchParallelWorkers |

## 2. Blocking findings and candidate remedies

### SF-01 HIGH — authentication precedes authoritative database and role initialization
InitPostgres calls PerformAuthentication before InitializeSessionUserId; normal database lookup, database lock/recheck and MyDatabaseId assignment occur later. PostgresMain passes InvalidOid for both input OIDs. ClientAuthentication emits AuthenticationOk before returning. Consequently a patch relying on MyDatabaseId or authenticated SESSION_USER inside the stock SASL callback is unsound. Neither client names nor an InvalidOid placeholder satisfies the signed binding.

Preferred candidate for separate review: resolve provisional role and database OIDs from trusted shared catalogs before issuing the challenge (not from client-supplied numeric fields); bind both OIDs and the server-observed startup identity, then require exact equality after normal role and database initialization, and recheck protected identities/epochs at durable registration. Do not move normal role initialization or database locking before auth without reviewing upstream startup semantics. Provisional lookup alone does not prove stability: rename/drop/recreate and OID reuse must fail, including re-use of protected mapping generation; define a reviewed lifecycle lock/identity scheme. Before exposing challenge to an unauthenticated peer, require a customer-controlled broker-only ingress and mutually authenticated TLS with independently pinned broker certificate identity, without treating mTLS as substitute for the signed assertion. Unknown role/database behavior must not become an enumeration oracle. Consider deferred AuthenticationOk or a separately reviewed two-stage protocol if stable identity cannot be established. Do not change the current wire contract silently. This candidate is not approved or implemented.

Exit evidence: source patch map for startup catalog availability and locks, exact closed assertion schema, role/database rename/drop/recreate concurrency tests, invalid OID/unknown identity rejection, and proof no mismatched backend reaches startup ready or registration. Explicitly test OID reuse. Reviewer must choose/approve the startup strategy before implementation.

### SF-02 HIGH — startup runs code before first frontend SQL dispatch
InitPostgres processes client startup options and stored role/database settings, initializes session state and can invoke process_session_preload_libraries before committing the startup transaction. PostgresMain requests session libraries for ordinary connections. A Q/P/B/E/F guard alone cannot establish that no user-directed code executes before registration.

Candidate: reject governed startup options except a reviewed minimal allowlist before any application; forbid tenant-controlled stored settings, session/local preload libraries, untrusted extensions and GUC hooks in governed sessions, including role/database ALTER settings; inventory trusted shared preload hooks. Disable session library loading for governed clients via server-owned condition. Gate startup initialization before any side-effect-bearing caller-controlled callback, not just SQL dispatch. Review CheckMyDatabase, process_startup_options, process_settings, InitializeSession and hook paths. Keep the customer-host/superuser trust boundary explicit. Test adversarial startup options, stored settings, callback execution and privileged lifecycle changes. Do not claim hook inventory is complete.

### SF-03 HIGH — generic SASL framing limit and errors contradict proposed wire contract
Pinned auth-sasl.c defines PG_MAX_SASL_MESSAGE_LENGTH as 1024 and passes it to pq_getmessage before invoking the mechanism. A 16 KiB JSON limit inside the callback cannot work with this stock cap. Generic wrong-message errors use ERRCODE_PROTOCOL_VIOLATION; the current contract requires normalized FATAL 28000. Reuse framing only with reviewed mechanism-specific limits (initial frame exact mechanism C-string plus four-byte zero length, subsequent p body 1..16384 bytes), before allocation; retain existing bounds for SCRAM and other mechanisms. Account for protocol length header and validate exact zero initial response, not the generic -1 absent response. Audit pq_getmessage and lower-level parse/error paths; explicitly distinguish transport disconnects/no possible response from complete malformed messages. Establish exact FATAL normalization contract and demonstrate no authentication downgrade. No global limit expansion. Wire tests include 1024, 1025, 16384, 16385 byte lengths, malformed headers and truncation. No claim the stock implementation already supports this mechanism.

## 3. Feasible source anchors, conditional on runtime proof

RE-01: SSL object exists on Port after SSL_accept; propose private exporter wrapper adjacent to be-secure-openssl.c, called only on completed TLS 1.3 connection, with exporter and TLS version/resumption checks. Broker uses same live connection, not user-provided bytes. OpenSSL exporter/provider integration is not built or tested.

RE-05: ForceSyncCommit is available and RecordTransactionCommit forces XLogFlush when forceSyncCommit is set. Candidate for local durable registration transaction, with fsync enabled and logged relations. This does not prove crash durability or replica continuity. Must test startup transaction separation, idle state, ERROR/FATAL cleanup, actual WAL flush and crash/uncertain commit. Protected DDL, index enforcement, trigger exclusion, trust-floor provider and lock map are still open. Do not use ordinary INSERT through a user SQL path as evidence.

RE-07: CreateParallelContext precedes shared-memory initialization; LaunchParallelWorkers is a worker launch anchor. Candidate server-private deny before context creation and defensive launch check; do not depend on GUC alone. Confirm all query, index and maintenance paths and direct/dynamic background-worker registration routes. Worker mutation entry must independently require registered backend identity. Full parallel and hook reachability still open.

Protocol: PostgresMain has a pre-switch anchor after interrupts and skip-to-Sync handling. Guard Q/P/B/E/F before handlers. Inspect remaining messages, initial illegal protocol state, COPY, replication/walsender and error recovery separately. Registration may be moved earlier to a reviewed post-startup idle transaction before ReadyForQuery if this reduces startup/first-command risk; that change requires versioned amendment, proof of durable commit and no caller code beforehand. No change to normative ordering made in this report.

## 4. Review disposition and executable evidence worklist

| Blocker | Disposition | Required next evidence |
| --- | --- | --- |
| RE-01 | partial source anchor | SF-01 protocol decision, TLS exporter build and cross-connection test |
| RE-02 | open | exact OpenSSL/provider pin and known-answer tests |
| RE-03 | open | SF-03 framing, closed schemas, bounded parser selection and independent JCS vectors |
| RE-04 | open | trust manifest schema, monotonic floor provider, atomic reload/recovery and lock ordering |
| RE-05 | partial source anchor | SF-01/02, protected DDL, native write/index semantics, transaction and crash proof |
| RE-06 | open | SF-01/02, HBA and startup/worker path inventory and bypass tests |
| RE-07 | partial source anchor | parallel query/maintenance and worker reachability plus deny tests |

Next package: reconcile SF-01–03 in one normative amendment with closed wire schemas, test vectors, and source-specific implementation preflight; exact parser/provider and DDL/trust design still required. Submit design for independent decision only when blockers have executable or reviewed design evidence appropriate to the gate. Existing F-02/F-06 and semantic-dispatcher runtime obligations remain. Earlier CI #351 applies only to 052f41e522e4f31dd8fe797c6beeffbd6959a747. No new CI, compiler run, source patch or runtime tests performed by this report. No merge, no live customer data or control. AMI/GIS roadmap unchanged and non-normative for security review.
