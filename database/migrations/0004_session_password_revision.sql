-- 0004_session_password_revision
--
-- IMMUTABLE once applied anywhere (see 0001). The runner wraps this file in one
-- transaction together with the ledger insert, so do not add BEGIN/COMMIT here.
--
-- Problem fixed: sign-in verified a password, and later inserted the session with
-- created_at = the sign-in transaction's start time. Lookup accepted a session when
-- created_at >= app_users.password_changed_at. A sign-in that started AFTER a password
-- reset began, but verified the OLD hash before the reset committed, therefore produced a
-- session that survived the reset (and a legitimate sign-in with the NEW password that
-- started a moment earlier was refused).
--
-- Fix: every session stores the app_users.password_changed_at value that was read in the
-- same SELECT as the password hash it verified (user_password_changed_at). A session is
-- valid only while that value is EXACTLY equal to the account's current
-- password_changed_at. A password change always sets a new value (scripts/Manage-Users.ps1
-- ResetPassword does), so every session that was not created from the new revision stops
-- matching, whatever the timing.
--
-- Existing sessions are deleted: they carry no revision, and auth_sessions is ephemeral
-- (its rows are excluded from backups; a recovery signs everybody out anyway). Everyone
-- must sign in again once after this migration.
--
-- Privileges: unchanged on purpose. inventory_app already holds a TABLE-level SELECT,
-- INSERT, DELETE grant on auth_sessions (0002), which covers the new column, and only
-- UPDATE (last_seen_at) at column level, so the new column can be written only by INSERT
-- and never changed afterwards. The self-check at the end fails the migration if that is
-- not the case.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_app') THEN
        RAISE EXCEPTION 'Role inventory_app does not exist. Run scripts/Update-Database.ps1 -Apply, which provisions it before migrations.';
    END IF;
    IF to_regclass('public.auth_sessions') IS NULL OR to_regclass('public.app_users') IS NULL THEN
        RAISE EXCEPTION 'Migration 0002 (authentication tables) has not been applied.';
    END IF;
END
$$;

-- Fail fast instead of queueing every sign-in behind a long-running transaction.
SET LOCAL lock_timeout = '10s';

-- Keep new sessions out between the delete and the column change, so the NOT NULL column
-- can be added to a table that is provably empty.
LOCK TABLE public.auth_sessions IN ACCESS EXCLUSIVE MODE;
DELETE FROM public.auth_sessions;

ALTER TABLE public.auth_sessions ADD COLUMN IF NOT EXISTS user_password_changed_at timestamptz NOT NULL;

COMMENT ON COLUMN public.auth_sessions.user_password_changed_at IS
    'app_users.password_changed_at as read together with the verified password hash; the session is valid only while it equals the current value';

-- Self-check: the column exists as designed, the table is empty, and the application role
-- can write the column at INSERT only.
DO $$
DECLARE
    column_info record;
BEGIN
    SELECT a.attnotnull, format_type(a.atttypid, a.atttypmod) AS type_name,
           (SELECT count(*) FROM pg_attrdef d WHERE d.adrelid = a.attrelid AND d.adnum = a.attnum) AS default_count
    INTO column_info
    FROM pg_attribute a
    WHERE a.attrelid = 'public.auth_sessions'::regclass AND a.attname = 'user_password_changed_at' AND NOT a.attisdropped;
    IF NOT FOUND OR NOT column_info.attnotnull OR column_info.type_name <> 'timestamp with time zone' OR column_info.default_count <> 0 THEN
        RAISE EXCEPTION 'auth_sessions.user_password_changed_at must be NOT NULL timestamptz without a default';
    END IF;
    IF EXISTS (SELECT 1 FROM public.auth_sessions) THEN
        RAISE EXCEPTION 'auth_sessions must be empty after migration 0004';
    END IF;
    IF NOT has_column_privilege('inventory_app', 'public.auth_sessions', 'user_password_changed_at', 'INSERT')
       OR NOT has_column_privilege('inventory_app', 'public.auth_sessions', 'user_password_changed_at', 'SELECT') THEN
        RAISE EXCEPTION 'inventory_app must be able to SELECT and INSERT auth_sessions.user_password_changed_at (table grant from 0002 missing)';
    END IF;
    IF has_column_privilege('inventory_app', 'public.auth_sessions', 'user_password_changed_at', 'UPDATE')
       OR has_column_privilege('inventory_app', 'public.auth_sessions', 'user_password_changed_at', 'REFERENCES') THEN
        RAISE EXCEPTION 'inventory_app must not be able to UPDATE or REFERENCE auth_sessions.user_password_changed_at';
    END IF;
END
$$;
