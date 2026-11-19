-- 0002_authentication_and_actor
--
-- IMMUTABLE once applied anywhere (see 0001). Adds sign-in storage and the
-- "who did it" columns on stock movements. The runner wraps this file in one
-- transaction together with the ledger insert, so do not add BEGIN/COMMIT here.
--
-- Nothing is seeded: no account, no password, no hash. Accounts are created with
-- scripts/Manage-Users.ps1. Historical stock_movements rows are never rewritten or
-- deleted; they keep NULL actor columns.
--
-- Privileges for inventory_app (exactly this set):
--   app_users            SELECT only
--   auth_sessions        SELECT, INSERT, DELETE, UPDATE (last_seen_at)
--   auth_login_throttle  SELECT, INSERT, DELETE, UPDATE (failure_count, window_started_at, locked_until)
--   stock_movements      unchanged from 0001 (SELECT, INSERT: append only)

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_app') THEN
        RAISE EXCEPTION 'Role inventory_app does not exist. Run scripts/Update-Database.ps1 -Apply, which provisions it before migrations.';
    END IF;
END
$$;

-- ---- accounts ------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS public.app_users (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username varchar(64) NOT NULL,
    display_name varchar(100) NOT NULL,
    role varchar(16) NOT NULL,
    password_hash text NOT NULL,
    disabled boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    password_changed_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT app_users_username_key UNIQUE (username),
    -- Lets stock_movements prove that its copied actor_username belongs to actor_user_id.
    CONSTRAINT app_users_id_username_key UNIQUE (id, username),
    CONSTRAINT app_users_username_format CHECK (username ~ '^[a-z0-9._-]{3,64}$'),
    CONSTRAINT app_users_display_name_present CHECK (length(btrim(display_name)) > 0),
    -- Written with explicit text casts so pg_dump/pg_restore reproduces the identical definition.
    CONSTRAINT app_users_role_valid CHECK ((role)::text = ANY (ARRAY['viewer'::text, 'operator'::text])),
    CONSTRAINT app_users_password_hash_argon2id CHECK (password_hash ~ '^\$argon2id\$' AND length(password_hash) <= 512),
    CONSTRAINT app_users_password_changed_not_before_created CHECK (password_changed_at >= created_at)
);

-- A username never changes and an account is never deleted (disable it instead).
-- The application cannot do either anyway; this also stops a slip in an admin session.
CREATE OR REPLACE FUNCTION public.app_users_protect_identity() RETURNS trigger
LANGUAGE plpgsql AS $fn$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'app_users rows are never deleted; disable the account instead'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.username IS DISTINCT FROM OLD.username
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'app_users id, username and created_at are immutable'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$fn$;
REVOKE ALL ON FUNCTION public.app_users_protect_identity() FROM PUBLIC;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'public.app_users'::regclass AND tgname = 'app_users_protect_identity') THEN
        CREATE TRIGGER app_users_protect_identity
            BEFORE UPDATE OR DELETE ON public.app_users
            FOR EACH ROW EXECUTE FUNCTION public.app_users_protect_identity();
    END IF;
END
$$;

-- ---- sessions and sign-in throttling (ephemeral: excluded from backup data) --------------

CREATE TABLE IF NOT EXISTS public.auth_sessions (
    token_hash bytea PRIMARY KEY,
    user_id bigint NOT NULL REFERENCES public.app_users(id) ON DELETE RESTRICT,
    csrf_token text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at timestamptz NOT NULL,
    CONSTRAINT auth_sessions_token_hash_length CHECK (octet_length(token_hash) = 32),
    CONSTRAINT auth_sessions_csrf_token_length CHECK (length(csrf_token) BETWEEN 16 AND 512),
    CONSTRAINT auth_sessions_seen_not_before_created CHECK (last_seen_at >= created_at),
    CONSTRAINT auth_sessions_expires_after_created CHECK (expires_at > created_at)
);
CREATE INDEX IF NOT EXISTS auth_sessions_user_id ON public.auth_sessions (user_id);
CREATE INDEX IF NOT EXISTS auth_sessions_expires_at ON public.auth_sessions (expires_at);

-- Keyed by the attempted username (known or not), so there is deliberately no foreign key.
CREATE TABLE IF NOT EXISTS public.auth_login_throttle (
    username_key varchar(64) PRIMARY KEY,
    failure_count integer NOT NULL DEFAULT 0,
    window_started_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    locked_until timestamptz,
    CONSTRAINT auth_login_throttle_key_present CHECK (length(username_key) > 0),
    CONSTRAINT auth_login_throttle_failures_not_negative CHECK (failure_count >= 0)
);

-- ---- who made each movement --------------------------------------------------------------

ALTER TABLE public.stock_movements ADD COLUMN IF NOT EXISTS actor_user_id bigint;
ALTER TABLE public.stock_movements ADD COLUMN IF NOT EXISTS actor_username varchar(64);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.stock_movements'::regclass AND conname = 'stock_movements_actor_user_id_fkey') THEN
        ALTER TABLE public.stock_movements ADD CONSTRAINT stock_movements_actor_user_id_fkey
            FOREIGN KEY (actor_user_id) REFERENCES public.app_users(id) ON DELETE RESTRICT;
    END IF;
    -- MATCH SIMPLE: checked only when both columns are set, which the next check guarantees.
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.stock_movements'::regclass AND conname = 'stock_movements_actor_pair_fkey') THEN
        ALTER TABLE public.stock_movements ADD CONSTRAINT stock_movements_actor_pair_fkey
            FOREIGN KEY (actor_user_id, actor_username) REFERENCES public.app_users(id, username) ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.stock_movements'::regclass AND conname = 'stock_movements_actor_both_or_neither') THEN
        ALTER TABLE public.stock_movements ADD CONSTRAINT stock_movements_actor_both_or_neither
            CHECK ((actor_user_id IS NULL) = (actor_username IS NULL));
    END IF;
    -- NOT VALID on purpose: new inserts must name an actor while the historical rows keep
    -- NULL. Never run VALIDATE CONSTRAINT on this one; it would fail on those rows.
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.stock_movements'::regclass AND conname = 'stock_movements_actor_required') THEN
        ALTER TABLE public.stock_movements ADD CONSTRAINT stock_movements_actor_required
            CHECK (actor_user_id IS NOT NULL) NOT VALID;
    END IF;
END
$$;

-- ---- privileges --------------------------------------------------------------------------
-- Revoke first so a drifted database converges on exactly this set. stock_movements keeps
-- the 0001 grant (SELECT, INSERT on every column, including the two new ones).

-- app_users_id_seq is deliberately left with its default ACL (owner only): the application
-- never inserts accounts. Revoking from nobody would only add an explicit-but-equal ACL
-- that a dump/restore turns back into the default.
REVOKE ALL ON public.app_users, public.auth_sessions, public.auth_login_throttle FROM PUBLIC;
REVOKE ALL ON public.app_users, public.auth_sessions, public.auth_login_throttle FROM inventory_app;

GRANT SELECT ON public.app_users TO inventory_app;

GRANT SELECT, INSERT, DELETE ON public.auth_sessions TO inventory_app;
GRANT UPDATE (last_seen_at) ON public.auth_sessions TO inventory_app;

GRANT SELECT, INSERT, DELETE ON public.auth_login_throttle TO inventory_app;
GRANT UPDATE (failure_count, window_started_at, locked_until) ON public.auth_login_throttle TO inventory_app;
