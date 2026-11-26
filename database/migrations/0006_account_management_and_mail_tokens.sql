-- 0006_account_management_and_mail_tokens
--
-- IMMUTABLE once applied anywhere (see 0001). The runner wraps this file in one
-- transaction together with the ledger insert, so do not add BEGIN/COMMIT here.
--
-- Adds the database foundation for invite-only browser account administration,
-- verified email login/verification, self-service password change, and
-- forgot-password recovery while preserving OIDC (0005) and least privilege:
--
--   1. public.app_users (durable, backed up and hashed):
--      - email (optional, normalized lowercase, unique when set)
--      - email_verified_at (paired with email so app_users.email holds ONLY verified addresses)
--      - can_manage_accounts (orthogonal capability; NEVER writable by inventory_app; CLI-only)
--      - invited_by_user_id (immutable provenance for invite-created accounts; NULL for CLI accounts)
--
--   2. public.auth_account_invites (ephemeral, excluded from backup data, NO sequence):
--      - Invite-row-first onboarding tokens (SHA-256 hashed); app_users row is created only
--        when the recipient accepts the invite and sets their own password.
--
--   3. public.auth_action_tokens (ephemeral, excluded from backup data, NO sequence):
--      - Single-use SHA-256 hashed tokens for 'email_verify' and 'password_reset',
--        bound to app_users.password_changed_at.
--
--   4. public.auth_action_throttle (ephemeral, excluded from backup data, NO sequence):
--      - Scoped rate limiting for password change, reset, email verify, and invite flows,
--        kept isolated from public.auth_login_throttle.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_app') THEN
        RAISE EXCEPTION 'Role inventory_app does not exist. Run scripts/Update-Database.ps1 -Apply, which provisions it before migrations.';
    END IF;
    IF to_regclass('public.app_users') IS NULL
       OR to_regclass('public.auth_sessions') IS NULL
       OR to_regclass('public.auth_login_throttle') IS NULL THEN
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
    IF to_regclass('public.app_user_oidc_identities') IS NULL
       OR to_regclass('public.auth_oidc_states') IS NULL THEN
        RAISE EXCEPTION 'Migration 0005 (OIDC identity tables) has not been applied.';
    END IF;
END
$$;

SET LOCAL lock_timeout = '10s';

-- ---- 1. Extend public.app_users ---------------------------------------------------------

ALTER TABLE public.app_users ADD COLUMN IF NOT EXISTS email varchar(254);
ALTER TABLE public.app_users ADD COLUMN IF NOT EXISTS email_verified_at timestamptz;
ALTER TABLE public.app_users ADD COLUMN IF NOT EXISTS can_manage_accounts boolean NOT NULL DEFAULT false;
ALTER TABLE public.app_users ADD COLUMN IF NOT EXISTS invited_by_user_id bigint;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.app_users'::regclass AND conname = 'app_users_invited_by_user_id_fkey'
    ) THEN
        ALTER TABLE public.app_users
            ADD CONSTRAINT app_users_invited_by_user_id_fkey
            FOREIGN KEY (invited_by_user_id) REFERENCES public.app_users(id) ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.app_users'::regclass AND conname = 'app_users_email_format'
    ) THEN
        ALTER TABLE public.app_users
            ADD CONSTRAINT app_users_email_format CHECK (
                email IS NULL OR (
                    length((email)::text) >= 3
                    AND length((email)::text) <= 254
                    AND (email)::text = lower(btrim((email)::text))
                    AND (email)::text !~ '[\x00-\x1F\x7F\s]'::text
                    AND (email)::text ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'::text
                )
            );
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.app_users'::regclass AND conname = 'app_users_email_verified_pair'
    ) THEN
        ALTER TABLE public.app_users
            ADD CONSTRAINT app_users_email_verified_pair CHECK (
                (email IS NULL) = (email_verified_at IS NULL)
            );
    END IF;
END
$$;

CREATE UNIQUE INDEX IF NOT EXISTS app_users_email_key
    ON public.app_users (email)
    WHERE (email IS NOT NULL);

CREATE INDEX IF NOT EXISTS app_users_invited_by_user_id
    ON public.app_users (invited_by_user_id)
    WHERE (invited_by_user_id IS NOT NULL);

COMMENT ON COLUMN public.app_users.email IS
    'Optional normalized lowercase verified email address; paired with email_verified_at';
COMMENT ON COLUMN public.app_users.email_verified_at IS
    'Timestamp when email was verified; non-null if and only if email is non-null';
COMMENT ON COLUMN public.app_users.can_manage_accounts IS
    'Orthogonal account-administration capability; granted/revoked exclusively by DB-admin CLI scripts';
COMMENT ON COLUMN public.app_users.invited_by_user_id IS
    'Immutable provenance of invite-created accounts; NULL for CLI-created accounts';

-- Extend the identity protection trigger to also keep invited_by_user_id immutable.
CREATE OR REPLACE FUNCTION public.app_users_protect_identity() RETURNS trigger
LANGUAGE plpgsql AS $fn$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'app_users rows are never deleted; disable the account instead'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.username IS DISTINCT FROM OLD.username
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.invited_by_user_id IS DISTINCT FROM OLD.invited_by_user_id THEN
        RAISE EXCEPTION 'app_users id, username, created_at and invited_by_user_id are immutable'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$fn$;
REVOKE ALL ON FUNCTION public.app_users_protect_identity() FROM PUBLIC;

-- ---- 2. Ephemeral account invites (no sequence) -----------------------------------------

CREATE TABLE IF NOT EXISTS public.auth_account_invites (
    id                 varchar(32)  PRIMARY KEY,
    token_hash         bytea        NOT NULL,
    username           varchar(64)  NOT NULL,
    display_name       varchar(100) NOT NULL,
    email              varchar(254) NOT NULL,
    role               varchar(16)  NOT NULL,
    invited_by_user_id bigint       NOT NULL
        REFERENCES public.app_users(id) ON DELETE RESTRICT,
    created_at         timestamptz  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at         timestamptz  NOT NULL,
    accepted_at        timestamptz,
    accepted_user_id   bigint
        REFERENCES public.app_users(id) ON DELETE RESTRICT,
    revoked_at         timestamptz,
    CONSTRAINT auth_account_invites_token_hash_key UNIQUE (token_hash),
    CONSTRAINT auth_account_invites_id_format CHECK ((id)::text ~ '^[0-9a-f]{32}$'::text),
    CONSTRAINT auth_account_invites_token_hash_len CHECK (octet_length(token_hash) = 32),
    CONSTRAINT auth_account_invites_username_format CHECK ((username)::text ~ '^[a-z0-9._-]{3,64}$'::text),
    CONSTRAINT auth_account_invites_display_name_present CHECK (length(btrim((display_name)::text)) > 0),
    CONSTRAINT auth_account_invites_email_format CHECK (
        length((email)::text) >= 3
        AND length((email)::text) <= 254
        AND (email)::text = lower(btrim((email)::text))
        AND (email)::text !~ '[\x00-\x1F\x7F\s]'::text
        AND (email)::text ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'::text
    ),
    CONSTRAINT auth_account_invites_role_valid CHECK ((role)::text = ANY (ARRAY['viewer'::text, 'operator'::text])),
    CONSTRAINT auth_account_invites_expiry_valid CHECK (expires_at > created_at),
    CONSTRAINT auth_account_invites_accept_pair CHECK ((accepted_at IS NULL) = (accepted_user_id IS NULL)),
    CONSTRAINT auth_account_invites_not_both_accepted_and_revoked CHECK (NOT (accepted_at IS NOT NULL AND revoked_at IS NOT NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS auth_account_invites_active_username_key
    ON public.auth_account_invites (username)
    WHERE (accepted_at IS NULL AND revoked_at IS NULL);

CREATE UNIQUE INDEX IF NOT EXISTS auth_account_invites_active_email_key
    ON public.auth_account_invites (email)
    WHERE (accepted_at IS NULL AND revoked_at IS NULL);

CREATE INDEX IF NOT EXISTS auth_account_invites_expires_at
    ON public.auth_account_invites (expires_at);

COMMENT ON TABLE public.auth_account_invites IS
    'Ephemeral invite-only account onboarding tokens (SHA-256 hashed); excluded from backups and fingerprints';

-- ---- 3. Ephemeral action tokens (email_verify & password_reset, no sequence) ------------

CREATE TABLE IF NOT EXISTS public.auth_action_tokens (
    token_hash               bytea       PRIMARY KEY,
    purpose                  varchar(24) NOT NULL,
    user_id                  bigint      NOT NULL
        REFERENCES public.app_users(id) ON DELETE RESTRICT,
    target_email             varchar(254),
    user_password_changed_at timestamptz NOT NULL,
    created_at               timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at               timestamptz NOT NULL,
    CONSTRAINT auth_action_tokens_token_hash_len CHECK (octet_length(token_hash) = 32),
    CONSTRAINT auth_action_tokens_purpose_valid CHECK ((purpose)::text = ANY (ARRAY['email_verify'::text, 'password_reset'::text])),
    CONSTRAINT auth_action_tokens_target_email_format CHECK (
        target_email IS NULL OR (
            length((target_email)::text) >= 3
            AND length((target_email)::text) <= 254
            AND (target_email)::text = lower(btrim((target_email)::text))
            AND (target_email)::text !~ '[\x00-\x1F\x7F\s]'::text
            AND (target_email)::text ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'::text
        )
    ),
    CONSTRAINT auth_action_tokens_purpose_target CHECK (
        ((purpose)::text = 'email_verify'::text AND target_email IS NOT NULL)
        OR ((purpose)::text = 'password_reset'::text AND target_email IS NULL)
    ),
    CONSTRAINT auth_action_tokens_expiry_valid CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS auth_action_tokens_user_purpose
    ON public.auth_action_tokens (user_id, purpose);

CREATE INDEX IF NOT EXISTS auth_action_tokens_expires_at
    ON public.auth_action_tokens (expires_at);

COMMENT ON TABLE public.auth_action_tokens IS
    'Ephemeral single-use hashed tokens for email verification and password reset; excluded from backups and fingerprints';

-- ---- 4. Ephemeral scoped action throttle (no sequence) ----------------------------------

CREATE TABLE IF NOT EXISTS public.auth_action_throttle (
    scope             varchar(32) NOT NULL,
    throttle_key      varchar(64) NOT NULL,
    attempt_count     integer     NOT NULL DEFAULT 0,
    window_started_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    locked_until      timestamptz,
    PRIMARY KEY (scope, throttle_key),
    CONSTRAINT auth_action_throttle_scope_valid CHECK (
        (scope)::text = ANY (ARRAY[
            'password_change'::text,
            'password_reset_req'::text,
            'password_reset_confirm'::text,
            'email_verify_req'::text,
            'email_verify_confirm'::text,
            'invite_create'::text,
            'invite_accept'::text
        ])
    ),
    CONSTRAINT auth_action_throttle_key_present CHECK (length((throttle_key)::text) > 0),
    CONSTRAINT auth_action_throttle_count_non_negative CHECK (attempt_count >= 0)
);

COMMENT ON TABLE public.auth_action_throttle IS
    'Ephemeral scoped rate limiting for account lifecycle endpoints; excluded from backups and fingerprints';

-- ---- 5. Least-privilege grants ----------------------------------------------------------

REVOKE ALL ON public.app_users, public.auth_account_invites, public.auth_action_tokens, public.auth_action_throttle FROM PUBLIC, inventory_app;
REVOKE ALL ON SEQUENCE public.app_users_id_seq FROM PUBLIC, inventory_app;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_analytics') THEN
        REVOKE ALL ON public.auth_account_invites, public.auth_action_tokens, public.auth_action_throttle FROM inventory_analytics;
        REVOKE ALL ON SEQUENCE public.app_users_id_seq FROM inventory_analytics;
    END IF;
END
$$;

GRANT SELECT ON public.app_users TO inventory_app;
GRANT INSERT (username, display_name, role, password_hash, email, email_verified_at, invited_by_user_id)
    ON public.app_users TO inventory_app;
GRANT UPDATE (role, password_hash, disabled, password_changed_at, email, email_verified_at)
    ON public.app_users TO inventory_app;
GRANT USAGE ON SEQUENCE public.app_users_id_seq TO inventory_app;

GRANT SELECT, INSERT, DELETE ON public.auth_account_invites TO inventory_app;
GRANT UPDATE (token_hash, expires_at, accepted_at, accepted_user_id, revoked_at)
    ON public.auth_account_invites TO inventory_app;

GRANT SELECT, INSERT, DELETE ON public.auth_action_tokens TO inventory_app;

GRANT SELECT, INSERT, DELETE ON public.auth_action_throttle TO inventory_app;
GRANT UPDATE (attempt_count, window_started_at, locked_until)
    ON public.auth_action_throttle TO inventory_app;

-- ---- 6. Self-check ----------------------------------------------------------------------

DO $$
DECLARE
    priv text;
    col text;
BEGIN
    IF to_regclass('public.auth_account_invites') IS NULL
       OR to_regclass('public.auth_action_tokens') IS NULL
       OR to_regclass('public.auth_action_throttle') IS NULL THEN
        RAISE EXCEPTION 'Account lifecycle tables were not created by migration 0006';
    END IF;

    -- Ephemeral tables must own no sequences (preserves backup/restore sequence fingerprint parity).
    IF EXISTS (
        SELECT 1 FROM pg_sequences
        WHERE schemaname = 'public'
          AND sequencename NOT IN ('items_id_seq', 'stock_movements_id_seq', 'app_users_id_seq')
    ) THEN
        RAISE EXCEPTION 'Unexpected sequence created in schema public by migration 0006';
    END IF;

    -- app_users: SELECT at table level; NO table-level INSERT/UPDATE/DELETE/TRUNCATE.
    IF NOT has_table_privilege('inventory_app', 'public.app_users', 'SELECT') THEN
        RAISE EXCEPTION 'inventory_app must have SELECT on public.app_users';
    END IF;
    FOREACH priv IN ARRAY ARRAY['INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'] LOOP
        IF has_table_privilege('inventory_app', 'public.app_users', priv) THEN
            RAISE EXCEPTION 'inventory_app must not have table-level % on public.app_users', priv;
        END IF;
    END LOOP;

    -- app_users: exact column-level INSERT allowlist (can_manage_accounts explicitly excluded).
    FOREACH col IN ARRAY ARRAY['username', 'display_name', 'role', 'password_hash', 'email', 'email_verified_at', 'invited_by_user_id'] LOOP
        IF NOT has_column_privilege('inventory_app', 'public.app_users', col, 'INSERT') THEN
            RAISE EXCEPTION 'inventory_app must have INSERT on public.app_users.%', col;
        END IF;
    END LOOP;
    FOREACH col IN ARRAY ARRAY['id', 'can_manage_accounts', 'disabled', 'created_at', 'password_changed_at'] LOOP
        IF has_column_privilege('inventory_app', 'public.app_users', col, 'INSERT') THEN
            RAISE EXCEPTION 'inventory_app must not have INSERT on public.app_users.%', col;
        END IF;
    END LOOP;

    -- app_users: exact column-level UPDATE allowlist (can_manage_accounts and identity columns excluded).
    FOREACH col IN ARRAY ARRAY['role', 'password_hash', 'disabled', 'password_changed_at', 'email', 'email_verified_at'] LOOP
        IF NOT has_column_privilege('inventory_app', 'public.app_users', col, 'UPDATE') THEN
            RAISE EXCEPTION 'inventory_app must have UPDATE on public.app_users.%', col;
        END IF;
    END LOOP;
    FOREACH col IN ARRAY ARRAY['id', 'username', 'display_name', 'created_at', 'can_manage_accounts', 'invited_by_user_id'] LOOP
        IF has_column_privilege('inventory_app', 'public.app_users', col, 'UPDATE') THEN
            RAISE EXCEPTION 'inventory_app must not have UPDATE on public.app_users.%', col;
        END IF;
    END LOOP;

    -- app_users_id_seq: USAGE only.
    IF NOT has_sequence_privilege('inventory_app', 'public.app_users_id_seq', 'USAGE')
       OR has_sequence_privilege('inventory_app', 'public.app_users_id_seq', 'UPDATE') THEN
        RAISE EXCEPTION 'inventory_app must have USAGE (and not UPDATE) on public.app_users_id_seq';
    END IF;

    -- auth_account_invites: SELECT/INSERT/DELETE + narrow column UPDATE.
    FOREACH priv IN ARRAY ARRAY['SELECT', 'INSERT', 'DELETE'] LOOP
        IF NOT has_table_privilege('inventory_app', 'public.auth_account_invites', priv) THEN
            RAISE EXCEPTION 'inventory_app must have % on public.auth_account_invites', priv;
        END IF;
    END LOOP;
    FOREACH priv IN ARRAY ARRAY['UPDATE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'] LOOP
        IF has_table_privilege('inventory_app', 'public.auth_account_invites', priv) THEN
            RAISE EXCEPTION 'inventory_app must not have table-level % on public.auth_account_invites', priv;
        END IF;
    END LOOP;
    FOREACH col IN ARRAY ARRAY['token_hash', 'expires_at', 'accepted_at', 'accepted_user_id', 'revoked_at'] LOOP
        IF NOT has_column_privilege('inventory_app', 'public.auth_account_invites', col, 'UPDATE') THEN
            RAISE EXCEPTION 'inventory_app must have UPDATE on public.auth_account_invites.%', col;
        END IF;
    END LOOP;
    FOREACH col IN ARRAY ARRAY['id', 'username', 'display_name', 'email', 'role', 'invited_by_user_id', 'created_at'] LOOP
        IF has_column_privilege('inventory_app', 'public.auth_account_invites', col, 'UPDATE') THEN
            RAISE EXCEPTION 'inventory_app must not have UPDATE on public.auth_account_invites.%', col;
        END IF;
    END LOOP;

    -- auth_action_tokens: SELECT/INSERT/DELETE only (immutable rows).
    FOREACH priv IN ARRAY ARRAY['SELECT', 'INSERT', 'DELETE'] LOOP
        IF NOT has_table_privilege('inventory_app', 'public.auth_action_tokens', priv) THEN
            RAISE EXCEPTION 'inventory_app must have % on public.auth_action_tokens', priv;
        END IF;
    END LOOP;
    FOREACH priv IN ARRAY ARRAY['UPDATE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'] LOOP
        IF has_table_privilege('inventory_app', 'public.auth_action_tokens', priv) THEN
            RAISE EXCEPTION 'inventory_app must not have % on public.auth_action_tokens', priv;
        END IF;
    END LOOP;

    -- auth_action_throttle: SELECT/INSERT/DELETE + narrow column UPDATE.
    FOREACH priv IN ARRAY ARRAY['SELECT', 'INSERT', 'DELETE'] LOOP
        IF NOT has_table_privilege('inventory_app', 'public.auth_action_throttle', priv) THEN
            RAISE EXCEPTION 'inventory_app must have % on public.auth_action_throttle', priv;
        END IF;
    END LOOP;
    FOREACH priv IN ARRAY ARRAY['UPDATE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'] LOOP
        IF has_table_privilege('inventory_app', 'public.auth_action_throttle', priv) THEN
            RAISE EXCEPTION 'inventory_app must not have table-level % on public.auth_action_throttle', priv;
        END IF;
    END LOOP;
    FOREACH col IN ARRAY ARRAY['attempt_count', 'window_started_at', 'locked_until'] LOOP
        IF NOT has_column_privilege('inventory_app', 'public.auth_action_throttle', col, 'UPDATE') THEN
            RAISE EXCEPTION 'inventory_app must have UPDATE on public.auth_action_throttle.%', col;
        END IF;
    END LOOP;
    FOREACH col IN ARRAY ARRAY['scope', 'throttle_key'] LOOP
        IF has_column_privilege('inventory_app', 'public.auth_action_throttle', col, 'UPDATE') THEN
            RAISE EXCEPTION 'inventory_app must not have UPDATE on public.auth_action_throttle.%', col;
        END IF;
    END LOOP;

    -- PUBLIC has zero privileges on all new tables and sequence.
    IF EXISTS (
        SELECT 1
        FROM pg_class c
        CROSS JOIN LATERAL aclexplode(c.relacl) e
        WHERE c.oid IN (
            'public.auth_account_invites'::regclass,
            'public.auth_action_tokens'::regclass,
            'public.auth_action_throttle'::regclass,
            'public.app_users_id_seq'::regclass
        )
          AND e.grantee = 0
    ) THEN
        RAISE EXCEPTION 'PUBLIC must hold no privileges on account lifecycle tables or app_users_id_seq';
    END IF;

    -- inventory_analytics has zero privileges on all new tables and app_users_id_seq.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_analytics') THEN
        FOREACH priv IN ARRAY ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'] LOOP
            IF has_table_privilege('inventory_analytics', 'public.auth_account_invites', priv)
               OR has_table_privilege('inventory_analytics', 'public.auth_action_tokens', priv)
               OR has_table_privilege('inventory_analytics', 'public.auth_action_throttle', priv) THEN
                RAISE EXCEPTION 'inventory_analytics must not have % on account lifecycle tables', priv;
            END IF;
        END LOOP;
        IF has_sequence_privilege('inventory_analytics', 'public.app_users_id_seq', 'USAGE')
           OR has_sequence_privilege('inventory_analytics', 'public.app_users_id_seq', 'SELECT') THEN
            RAISE EXCEPTION 'inventory_analytics must not have access to public.app_users_id_seq';
        END IF;
    END IF;
END
$$;
