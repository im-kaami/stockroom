-- 0007_org_access_sync
--
-- IMMUTABLE once applied anywhere (see 0001). The runner wraps this file in one
-- transaction together with the ledger insert, so do not add BEGIN/COMMIT here.
--
-- Adds database state and dirty-tracking triggers for automatic InsightForge
-- organization access sync:
--
--   1. public.org_access_sync_state (singleton row id = 1, durable and backed up):
--      - dirty / dirty_version: bumped whenever an eligible user's access state or
--        OIDC identity changes.
--      - last_allocated_generation: monotonic positive integer allocated before each
--        outbound snapshot delivery.
--      - last_synced_generation / last_synced_dirty_version / last_synced_at / last_error:
--        updated after outbound delivery attempts.
--      - inventory_app receives SELECT, UPDATE only (no INSERT, DELETE, TRUNCATE).
--      - inventory_analytics and PUBLIC receive ZERO privileges.
--
--   2. public.mark_org_access_sync_dirty() trigger function:
--      - SECURITY DEFINER with locked search_path = public, pg_catalog.
--      - Fires AFTER INSERT/DELETE on public.app_users, AFTER UPDATE of eligibility/role
--        columns (disabled, email, email_verified_at, role, can_manage_accounts) when
--        distinct on public.app_users, and AFTER INSERT/UPDATE/DELETE on
--        public.app_user_oidc_identities.
--      - Does NOT mark dirty on login, password_hash, password_changed_at, throttle, or
--        session-only updates.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_app') THEN
        RAISE EXCEPTION 'Role inventory_app does not exist. Run scripts/Update-Database.ps1 -Apply, which provisions it before migrations.';
    END IF;
    IF to_regclass('public.app_users') IS NULL OR to_regclass('public.app_user_oidc_identities') IS NULL THEN
        RAISE EXCEPTION 'Migrations 0002-0006 (app_users and app_user_oidc_identities) have not been applied.';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_attribute
        WHERE attrelid = 'public.app_users'::regclass
          AND attname = 'can_manage_accounts'
          AND NOT attisdropped
    ) THEN
        RAISE EXCEPTION 'Migration 0006 (account lifecycle columns) has not been applied.';
    END IF;
END
$$;

SET LOCAL lock_timeout = '10s';

CREATE TABLE IF NOT EXISTS public.org_access_sync_state (
    id                        smallint    PRIMARY KEY,
    dirty                     boolean     NOT NULL DEFAULT true,
    dirty_version             bigint      NOT NULL DEFAULT 1,
    last_allocated_generation bigint      NOT NULL DEFAULT 0,
    last_synced_generation    bigint      NOT NULL DEFAULT 0,
    last_synced_dirty_version bigint      NOT NULL DEFAULT 0,
    last_synced_at            timestamptz,
    last_error                text,
    updated_at                timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT org_access_sync_state_singleton CHECK (id = 1),
    CONSTRAINT org_access_sync_state_dirty_version_positive CHECK (dirty_version >= 1),
    CONSTRAINT org_access_sync_state_alloc_gen_non_negative CHECK (last_allocated_generation >= 0),
    CONSTRAINT org_access_sync_state_synced_gen_non_negative CHECK (last_synced_generation >= 0),
    CONSTRAINT org_access_sync_state_synced_dv_non_negative CHECK (last_synced_dirty_version >= 0)
);

COMMENT ON TABLE public.org_access_sync_state IS
    'Singleton state for automatic InsightForge organization access sync; monotonic generation and dirty tracking';

INSERT INTO public.org_access_sync_state (id)
VALUES (1)
ON CONFLICT (id) DO NOTHING;

CREATE OR REPLACE FUNCTION public.mark_org_access_sync_dirty() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_catalog
AS $fn$
BEGIN
    UPDATE public.org_access_sync_state
    SET dirty = true,
        dirty_version = dirty_version + 1,
        updated_at = now()
    WHERE id = 1;
    RETURN NULL;
END
$fn$;

REVOKE ALL ON FUNCTION public.mark_org_access_sync_dirty() FROM PUBLIC;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_trigger
        WHERE tgrelid = 'public.app_users'::regclass
          AND tgname = 'app_users_mark_org_access_sync_dirty_row'
    ) THEN
        CREATE TRIGGER app_users_mark_org_access_sync_dirty_row
            AFTER INSERT OR DELETE ON public.app_users
            FOR EACH ROW
            EXECUTE FUNCTION public.mark_org_access_sync_dirty();
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_trigger
        WHERE tgrelid = 'public.app_users'::regclass
          AND tgname = 'app_users_mark_org_access_sync_dirty_update'
    ) THEN
        CREATE TRIGGER app_users_mark_org_access_sync_dirty_update
            AFTER UPDATE OF disabled, email, email_verified_at, role, can_manage_accounts ON public.app_users
            FOR EACH ROW
            WHEN (
                OLD.disabled IS DISTINCT FROM NEW.disabled
                OR OLD.email IS DISTINCT FROM NEW.email
                OR OLD.email_verified_at IS DISTINCT FROM NEW.email_verified_at
                OR OLD.role IS DISTINCT FROM NEW.role
                OR OLD.can_manage_accounts IS DISTINCT FROM NEW.can_manage_accounts
            )
            EXECUTE FUNCTION public.mark_org_access_sync_dirty();
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_trigger
        WHERE tgrelid = 'public.app_user_oidc_identities'::regclass
          AND tgname = 'app_user_oidc_identities_mark_org_access_sync_dirty'
    ) THEN
        CREATE TRIGGER app_user_oidc_identities_mark_org_access_sync_dirty
            AFTER INSERT OR UPDATE OR DELETE ON public.app_user_oidc_identities
            FOR EACH ROW
            EXECUTE FUNCTION public.mark_org_access_sync_dirty();
    END IF;
END
$$;

REVOKE ALL ON public.org_access_sync_state FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_app') THEN
        REVOKE ALL ON public.org_access_sync_state FROM inventory_app;
        GRANT SELECT, UPDATE ON public.org_access_sync_state TO inventory_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_analytics') THEN
        REVOKE ALL ON public.org_access_sync_state FROM inventory_analytics;
        REVOKE ALL ON FUNCTION public.mark_org_access_sync_dirty() FROM inventory_analytics;
    END IF;
END
$$;

-- Self-check: verify table, singleton row, least-privilege grants, zero analytics/PUBLIC access, and no new sequences.
DO $$
DECLARE
    priv text;
BEGIN
    IF to_regclass('public.org_access_sync_state') IS NULL THEN
        RAISE EXCEPTION 'public.org_access_sync_state was not created by migration 0007';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM public.org_access_sync_state WHERE id = 1) THEN
        RAISE EXCEPTION 'public.org_access_sync_state singleton row (id=1) is missing';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_sequences
        WHERE schemaname = 'public'
          AND sequencename NOT IN ('items_id_seq', 'stock_movements_id_seq', 'app_users_id_seq')
    ) THEN
        RAISE EXCEPTION 'Unexpected sequence created in schema public by migration 0007';
    END IF;

    FOREACH priv IN ARRAY ARRAY['SELECT', 'UPDATE'] LOOP
        IF NOT has_table_privilege('inventory_app', 'public.org_access_sync_state', priv) THEN
            RAISE EXCEPTION 'inventory_app must have % on public.org_access_sync_state', priv;
        END IF;
    END LOOP;
    FOREACH priv IN ARRAY ARRAY['INSERT', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'] LOOP
        IF has_table_privilege('inventory_app', 'public.org_access_sync_state', priv) THEN
            RAISE EXCEPTION 'inventory_app must not have % on public.org_access_sync_state', priv;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1
        FROM pg_class c
        CROSS JOIN LATERAL aclexplode(c.relacl) e
        WHERE c.oid = 'public.org_access_sync_state'::regclass
          AND e.grantee = 0
    ) THEN
        RAISE EXCEPTION 'PUBLIC must hold no privileges on public.org_access_sync_state';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_proc p
        CROSS JOIN LATERAL aclexplode(p.proacl) e
        WHERE p.oid = 'public.mark_org_access_sync_dirty()'::regprocedure
          AND e.grantee = 0
    ) THEN
        RAISE EXCEPTION 'PUBLIC must hold no privileges on public.mark_org_access_sync_dirty()';
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_analytics') THEN
        FOREACH priv IN ARRAY ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'] LOOP
            IF has_table_privilege('inventory_analytics', 'public.org_access_sync_state', priv)
               OR has_table_privilege('inventory_analytics', 'public.app_users', priv) THEN
                RAISE EXCEPTION 'inventory_analytics must not have % on access sync or app_users tables', priv;
            END IF;
        END LOOP;
        IF has_function_privilege('inventory_analytics', 'public.mark_org_access_sync_dirty()'::regprocedure, 'EXECUTE') THEN
            RAISE EXCEPTION 'inventory_analytics must not have EXECUTE on public.mark_org_access_sync_dirty()';
        END IF;
    END IF;
END
$$;
