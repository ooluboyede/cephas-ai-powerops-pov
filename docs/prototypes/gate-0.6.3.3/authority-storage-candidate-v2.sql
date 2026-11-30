-- DESIGN CANDIDATE ONLY. Not a migration. Never run against a customer database.
-- Disposable PostgreSQL 16 fixture: owner must be created offline and have no
-- membership reachable from runtime roles. Integrating existing authority
-- relation OIDs, FK and audit dispatch is deliberately NOT performed here.
BEGIN;
CREATE ROLE powerops_authority_fixture_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE SCHEMA powerops_authority_fixture AUTHORIZATION powerops_authority_fixture_owner;
REVOKE ALL ON SCHEMA powerops_authority_fixture FROM PUBLIC;
SET LOCAL ROLE powerops_authority_fixture_owner;

CREATE TABLE powerops_authority_fixture.assertion_replay (
    assertion_jti uuid PRIMARY KEY,
    expires_at timestamptz NOT NULL,
    retain_until timestamptz NOT NULL,
    CHECK (isfinite(expires_at) AND isfinite(retain_until)),
    CHECK (retain_until >= expires_at + interval '30 seconds')
);

CREATE TABLE powerops_authority_fixture.idp_replay (
    idp_issuer text COLLATE "C" NOT NULL,
    idp_jti text COLLATE "C" NOT NULL,
    idp_expires_at timestamptz NOT NULL,
    retain_until timestamptz NOT NULL,
    PRIMARY KEY (idp_issuer, idp_jti),
    CHECK (octet_length(idp_issuer) BETWEEN 1 AND 512),
    CHECK (octet_length(idp_jti) BETWEEN 16 AND 256),
    CHECK (isfinite(idp_expires_at) AND isfinite(retain_until)),
    CHECK (retain_until >= idp_expires_at + interval '30 seconds')
);

CREATE TABLE powerops_authority_fixture.session_registration (
    session_registration_id uuid PRIMARY KEY,
    cluster_id uuid NOT NULL,
    database_oid oid NOT NULL CHECK (database_oid <> 0::oid),
    role_oid oid NOT NULL CHECK (role_oid <> 0::oid),
    backend_pid integer NOT NULL CHECK (backend_pid > 0),
    backend_start timestamptz NOT NULL CHECK (isfinite(backend_start)),
    session_nonce bytea NOT NULL CHECK (octet_length(session_nonce) = 32),
    login_binding_id uuid NOT NULL,
    mapping_id uuid NOT NULL,
    mapping_version bigint NOT NULL CHECK (mapping_version BETWEEN 1 AND 9007199254740991),
    captured_login_epoch bigint NOT NULL CHECK (captured_login_epoch BETWEEN 1 AND 9007199254740991),
    authn_generation bigint NOT NULL CHECK (authn_generation BETWEEN 1 AND 9007199254740991),
    credential_generation bigint NOT NULL CHECK (credential_generation BETWEEN 1 AND 9007199254740991),
    trust_generation bigint NOT NULL CHECK (trust_generation BETWEEN 1 AND 9007199254740991),
    trust_manifest_sha256 text COLLATE "C" NOT NULL CHECK (octet_length(trust_manifest_sha256) = 64 AND trust_manifest_sha256 ~ '^[a-f0-9]{64}
    broker_key_id text COLLATE "C" NOT NULL CHECK (octet_length(broker_key_id) BETWEEN 1 AND 128),
    assertion_jti uuid NOT NULL,
    idp_issuer text COLLATE "C" NOT NULL CHECK (octet_length(idp_issuer) BETWEEN 1 AND 512),
    idp_jti text COLLATE "C" NOT NULL CHECK (octet_length(idp_jti) BETWEEN 16 AND 256),
    registered_at timestamptz NOT NULL CHECK (isfinite(registered_at)),
    registration_state text NOT NULL CHECK (registration_state IN ('active','retired')),
    retired_at timestamptz,
    retirement_reason text NOT NULL,
    UNIQUE (cluster_id, database_oid, role_oid, backend_pid, backend_start, session_nonce),
    CHECK ((registration_state = 'active' AND retired_at IS NULL AND retirement_reason = 'not_retired')
       OR (registration_state = 'retired' AND retired_at IS NOT NULL AND isfinite(retired_at)
           AND retired_at >= registered_at AND retirement_reason IN
           ('disconnect','terminated','revoked','credential_rotated','trust_rotated','reconciled')))
);
CREATE UNIQUE INDEX fixture_one_active_backend
ON powerops_authority_fixture.session_registration
(cluster_id, database_oid, role_oid, backend_pid, backend_start)
WHERE registration_state = 'active';
REVOKE ALL ON ALL TABLES IN SCHEMA powerops_authority_fixture FROM PUBLIC;
RESET ROLE;
COMMIT;
-- No SQL registration function, trigger, grant to runtime, or production
-- migration. Audit integration, final parent identity mapping, native
-- enforcement and runtime proofs remain mandatory.
),
    tenant_id uuid NOT NULL,
    business_unit_id uuid NOT NULL,
    broker_key_id text COLLATE "C" NOT NULL CHECK (octet_length(broker_key_id) BETWEEN 1 AND 128),
    assertion_jti uuid NOT NULL,
    idp_issuer text COLLATE "C" NOT NULL CHECK (octet_length(idp_issuer) BETWEEN 1 AND 512),
    idp_jti text COLLATE "C" NOT NULL CHECK (octet_length(idp_jti) BETWEEN 16 AND 256),
    registered_at timestamptz NOT NULL CHECK (isfinite(registered_at)),
    registration_state text NOT NULL CHECK (registration_state IN ('active','retired')),
    retired_at timestamptz,
    retirement_reason text NOT NULL,
    UNIQUE (cluster_id, database_oid, role_oid, backend_pid, backend_start, session_nonce),
    CHECK ((registration_state = 'active' AND retired_at IS NULL AND retirement_reason = 'not_retired')
       OR (registration_state = 'retired' AND retired_at IS NOT NULL AND isfinite(retired_at)
           AND retired_at >= registered_at AND retirement_reason IN
           ('disconnect','terminated','revoked','credential_rotated','trust_rotated','reconciled')))
);
CREATE UNIQUE INDEX fixture_one_active_backend
ON powerops_authority_fixture.session_registration
(cluster_id, database_oid, role_oid, backend_pid, backend_start)
WHERE registration_state = 'active';
REVOKE ALL ON ALL TABLES IN SCHEMA powerops_authority_fixture FROM PUBLIC;
RESET ROLE;
COMMIT;
-- No SQL registration function, trigger, grant to runtime, or production
-- migration. Audit integration, final parent identity mapping, native
-- enforcement and runtime proofs remain mandatory.
