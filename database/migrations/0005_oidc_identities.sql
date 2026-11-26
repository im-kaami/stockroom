-- 0005_oidc_identities
--
-- IMMUTABLE once applied anywhere (see 0001). The runner wraps this file in one
-- transaction together with the ledger insert, so do not add BEGIN/COMMIT here.
--
-- Adds the database foundation for optional shared OIDC sign-in for already-provisioned
-- Stockroom accounts:
--
--   1. public.app_user_oidc_identities
--      Admin-managed mapping from a stable external OIDC (issuer, subject) pair to an
--      existing public.app_users row. Primary key (issuer, subject) prevents duplicate
--      or ambiguous mappings; user_id references app_users(id) ON DELETE RESTRICT.
--      inventory_app receives SELECT only: the web application cannot auto-provision
--      accounts or alter identity mappings.
--
--   2. public.auth_oidc_states
--      Ephemeral, single-use authorization flow transactions (PKCE verifier, nonce,
--      hashed state, hashed browser-binding cookie, expiry). Excluded from backups and
--      data fingerprints just like auth_sessions and auth_login_throttle.
--      inventory_app receives SELECT, INSERT, DELETE only (no UPDATE, no TRUNCATE):
--      a flow row is inserted at /api/auth/oidc/start and atomically consumed with
--      DELETE ... RETURNING at /api/auth/oidc/callback, or removed on expiry.
--
-- No rows are seeded and OIDC remains disabled by default until explicitly configured.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_app') THEN
        RAISE EXCEPTION 'Role inventory_app does not exist. Run scripts/Update-Database.ps1 -Apply, which provisions it before migrations.';
    END IF;
    IF to_regclass('public.app_users') IS NULL OR to_regclass('public.auth_sessions') IS NULL THEN
        RAISE EXCEPTION 'Migration 0002 (authentication tables) has not been applied.';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_attribute
        WHERE attrelid = 'public.auth_sessions'::regclass
          AND attname = 'user_password_changed_at'
          AND NOT attisdropped
    ) THEN
        RAISE EXCEPTION 'Migration 0004 (session password revision) has not been applied.';
    END IF;
END
$$;

SET LOCAL lock_timeout = '10s';

CREATE TABLE IF NOT EXISTS public.app_user_oidc_identities (
    issuer      text        NOT NULL,
    subject     text        NOT NULL,
    user_id     bigint      NOT NULL
        REFERENCES public.app_users(id) ON DELETE RESTRICT,
    created_at  timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (issuer, subject),
    -- Written with explicit >= / <= (not BETWEEN inside AND) so pg_dump/pg_restore reproduces identical constraint text.
    CONSTRAINT app_user_oidc_identities_issuer_valid CHECK (
        length(issuer) >= 1
        AND length(issuer) <= 512
        AND issuer = btrim(issuer)
        AND issuer !~ '[\x00-\x1F\x7F]'
        AND issuer ~ '^https?://[^/?#\s]+(/[^?#\s]*)?$'
    ),
    CONSTRAINT app_user_oidc_identities_subject_valid CHECK (
        length(subject) >= 1
        AND length(subject) <= 255
        AND subject = btrim(subject)
        AND subject !~ '[\x00-\x1F\x7F]'
    )
);

CREATE INDEX IF NOT EXISTS app_user_oidc_identities_user_id
    ON public.app_user_oidc_identities (user_id);

COMMENT ON TABLE public.app_user_oidc_identities IS
    'Admin-only mapping of stable OIDC (issuer, subject) identities to existing app_users accounts; no auto-provisioning or email matching';

CREATE TABLE IF NOT EXISTS public.auth_oidc_states (
    state_hash      bytea       PRIMARY KEY,
    binding_hash    bytea       NOT NULL,
    nonce           text        NOT NULL,
    code_verifier   text        NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at      timestamptz NOT NULL,
    CONSTRAINT auth_oidc_states_state_hash_len CHECK (octet_length(state_hash) = 32),
    CONSTRAINT auth_oidc_states_binding_hash_len CHECK (octet_length(binding_hash) = 32),
    CONSTRAINT auth_oidc_states_nonce_len CHECK (length(nonce) >= 16 AND length(nonce) <= 256),
    CONSTRAINT auth_oidc_states_verifier_len CHECK (length(code_verifier) >= 43 AND length(code_verifier) <= 128),
    CONSTRAINT auth_oidc_states_expiry_valid CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS auth_oidc_states_expires_at
    ON public.auth_oidc_states (expires_at);

COMMENT ON TABLE public.auth_oidc_states IS
    'Ephemeral single-use OIDC authorization code + PKCE state; excluded from backups and fingerprints';

REVOKE ALL ON public.app_user_oidc_identities FROM PUBLIC, inventory_app;
REVOKE ALL ON public.auth_oidc_states FROM PUBLIC, inventory_app;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_analytics') THEN
        REVOKE ALL ON public.app_user_oidc_identities FROM inventory_analytics;
        REVOKE ALL ON public.auth_oidc_states FROM inventory_analytics;
    END IF;
END
$$;

GRANT SELECT ON public.app_user_oidc_identities TO inventory_app;
GRANT SELECT, INSERT, DELETE ON public.auth_oidc_states TO inventory_app;

-- Self-check: both tables exist with least-privilege grants for inventory_app and zero access for PUBLIC / analytics.
DO $$
DECLARE
    priv text;
BEGIN
    IF to_regclass('public.app_user_oidc_identities') IS NULL OR to_regclass('public.auth_oidc_states') IS NULL THEN
        RAISE EXCEPTION 'OIDC tables were not created by migration 0005';
    END IF;

    IF NOT has_table_privilege('inventory_app', 'public.app_user_oidc_identities', 'SELECT') THEN
        RAISE EXCEPTION 'inventory_app must have SELECT on public.app_user_oidc_identities';
    END IF;
    FOREACH priv IN ARRAY ARRAY['INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'] LOOP
        IF has_table_privilege('inventory_app', 'public.app_user_oidc_identities', priv) THEN
            RAISE EXCEPTION 'inventory_app must not have % on public.app_user_oidc_identities', priv;
        END IF;
    END LOOP;

    FOREACH priv IN ARRAY ARRAY['SELECT', 'INSERT', 'DELETE'] LOOP
        IF NOT has_table_privilege('inventory_app', 'public.auth_oidc_states', priv) THEN
            RAISE EXCEPTION 'inventory_app must have % on public.auth_oidc_states', priv;
        END IF;
    END LOOP;
    FOREACH priv IN ARRAY ARRAY['UPDATE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'] LOOP
        IF has_table_privilege('inventory_app', 'public.auth_oidc_states', priv) THEN
            RAISE EXCEPTION 'inventory_app must not have % on public.auth_oidc_states', priv;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1
        FROM pg_class c
        CROSS JOIN LATERAL aclexplode(c.relacl) e
        WHERE c.oid IN ('public.app_user_oidc_identities'::regclass, 'public.auth_oidc_states'::regclass)
          AND e.grantee = 0
    ) THEN
        RAISE EXCEPTION 'PUBLIC must hold no privileges on OIDC tables';
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_analytics') THEN
        FOREACH priv IN ARRAY ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'] LOOP
            IF has_table_privilege('inventory_analytics', 'public.app_user_oidc_identities', priv)
               OR has_table_privilege('inventory_analytics', 'public.auth_oidc_states', priv) THEN
                RAISE EXCEPTION 'inventory_analytics must not have % on OIDC tables', priv;
            END IF;
        END LOOP;
    END IF;
END
$$;
