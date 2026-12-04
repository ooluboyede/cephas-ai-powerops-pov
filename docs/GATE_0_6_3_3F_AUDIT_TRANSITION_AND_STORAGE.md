# Gate 0.6.3.3F — Candidate audit transition and disposable storage checks

Parent 4d3f0f84e273425cd9bfbf4f0f467c58e1b009c6; PR #20 remains draft. CI #365 and #366 succeeded on the parent. This is design and test material only, not runtime acceptance.

## AR-01–03: explicit version routing
The candidate routes all 62 existing mutations. Historical V2 registry, manifest V1, payloads and fixtures remain unchanged. Proposed new session creation/retirement writes use registry V3, envelope V3, mutation V2, manifest V2 and their exact V3 payload tokens. The other 60 routes retain exact V2 tuples. This intentionally mixed-version approach requires independent approval, not a global V3 migration. Unknown version tuples fail closed. The two session schemas retain the common audit fields and bind the full 32-byte nonce, cluster, trust generation/digest, broker key and actor kind. A causal initiating mutation is mandatory in the reference verifier for revocation, rotation and reconciliation retirement. Session manifest V2 is single-scope/single-event. The test verifies all historical positive fixtures, exact version tuples, both canonicalizers, actual closed synthetic session-state digests and manifest/event reconstruction. Actor facts and state are synthetic trusted test inputs, not runtime authority. Replay-row state reconstruction, cleanup and trust mutations, causal-reference existence, protected actor provisioning and integration with the complete audit verifier remain open.

## AR-04: audit continuity
Never rewrite historical bytes or chain heads. The actual versioned outer-event serializer, predecessor binding, exact digest preimage, stream transition and WAL ledger capture still require implementation and verification. No production write enabled. No fabricated timestamps or reopening quarantined streams. F-06 remains mandatory.

## DB-05: disposable stock PostgreSQL storage
Separate candidate SQL adds explicit trust-manifest digest and tenant/business-unit scope. The test uses a newly created disposable database on the existing local CI PostgreSQL service only, and removes its test database and roles. It checks nonce length, active backend uniqueness, replay keys and retention horizon, rollback of a failed synthetic replay transaction, persisted digest and direct access/role-switch denial from a real unprivileged login. This does not exercise the patched PostgreSQL server, parent FKs, native C writes, actual registration atomicity, concurrent lock graph or audit/outbox/WAL recovery. No production migration.

## TS-03: trust witness
The independent customer-controlled monotonic witness contract is retained. A persistence provider, rollback-resistant recovery and all-node fencing have not been selected or demonstrated. Do not infer an external floor from a local file, ordinary backup or signature alone.

## QA-02: boundaries
All artifacts are candidates. Do not mark AC-01–03, SF-01–03 or RE-01–07 closed until actual integrated evidence and independent acceptance. No local PG or complete Node dependency suite available in author environment; exact-commit CI is required. No runtime patch, customer data, live IBEDC integration, merge or deployment. AMI/GIS roadmap unchanged.
