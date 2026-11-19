-- 0003_analytics_views
--
-- IMMUTABLE once applied anywhere (see 0001). Read-only reporting surface for the
-- separate role inventory_analytics. The runner wraps this file in one transaction
-- together with the ledger insert, so do not add BEGIN/COMMIT here.
--
-- The role is created NOLOGIN by scripts/Update-Database.ps1 before migrations and
-- gets a password, a login and its session limits only from
-- scripts/Set-AnalyticsAccess.ps1 -Enable. Nothing here sets a password.
--
-- Design: two views owned by the migration owner (inventory_admin). They run with the
-- owner's rights, so the analytics role needs no privilege on any table. It receives
-- USAGE on the analytics schema and SELECT on the two views, and nothing else.
-- Neither view exposes fx_snapshot, movement reasons, actors or any account data.
--
-- Not promised: PostgreSQL grants PUBLIC USAGE on schema public and TEMPORARY on the
-- database, and every role inherits those. They give no access to any table data.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_analytics') THEN
        RAISE EXCEPTION 'Role inventory_analytics does not exist. Run scripts/Update-Database.ps1 -Apply, which provisions it NOLOGIN before migrations.';
    END IF;
END
$$;

CREATE SCHEMA IF NOT EXISTS analytics;
REVOKE ALL ON SCHEMA analytics FROM PUBLIC;

-- One row per item. status: archived beats out (quantity 0) beats low (quantity <=
-- minimum_stock) beats in. Same rule as the web interface.
CREATE OR REPLACE VIEW analytics.item_stock AS
SELECT i.id,
       i.sku,
       i.name,
       i.quantity,
       i.minimum_stock,
       i.unit_cost,
       i.cost_currency,
       round(i.quantity * i.unit_cost, 2) AS stock_value,
       CASE WHEN i.archived THEN 'archived'
            WHEN i.quantity = 0 THEN 'out'
            WHEN i.quantity <= i.minimum_stock THEN 'low'
            ELSE 'in'
       END AS status,
       i.archived,
       i.created_at
FROM public.items i;

-- One row per item per UTC day that has movements. receipts and issues are both
-- positive; net = receipts - issues; no reason text and no actor.
CREATE OR REPLACE VIEW analytics.stock_movement_daily AS
SELECT m.item_id,
       i.sku,
       (m.created_at AT TIME ZONE 'UTC')::date AS day,
       coalesce(sum(m.change) FILTER (WHERE m.change > 0), 0)::bigint AS receipts,
       coalesce(-sum(m.change) FILTER (WHERE m.change < 0), 0)::bigint AS issues,
       sum(m.change)::bigint AS net,
       count(*)::bigint AS movement_count
FROM public.stock_movements m
JOIN public.items i ON i.id = m.item_id
GROUP BY m.item_id, i.sku, (m.created_at AT TIME ZONE 'UTC')::date;

-- Privileges: revoke first so a drifted database converges on exactly this set.
REVOKE ALL ON analytics.item_stock, analytics.stock_movement_daily FROM PUBLIC;
REVOKE ALL ON analytics.item_stock, analytics.stock_movement_daily FROM inventory_analytics;
REVOKE ALL ON SCHEMA analytics FROM inventory_analytics;
GRANT USAGE ON SCHEMA analytics TO inventory_analytics;
GRANT SELECT ON analytics.item_stock, analytics.stock_movement_daily TO inventory_analytics;

DO $$
BEGIN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO inventory_analytics', current_database());
END
$$;

-- Self-check: fail the migration (and roll it back) if the role is not the narrow
-- account this design assumes. Data privileges are tested (table, column and sequence
-- privileges on public, EXECUTE on functions of public and analytics); inherited PUBLIC
-- USAGE on schema public and PUBLIC EXECUTE on pg_catalog built-ins are not.
DO $$
DECLARE
    r pg_roles%ROWTYPE;
    leaked text;
BEGIN
    SELECT * INTO r FROM pg_roles WHERE rolname = 'inventory_analytics';
    IF r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls THEN
        RAISE EXCEPTION 'inventory_analytics must not have superuser, createdb, createrole, replication or bypassrls';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_auth_members WHERE member = r.oid) THEN
        RAISE EXCEPTION 'inventory_analytics must not be a member of any role';
    END IF;
    IF has_schema_privilege('inventory_analytics', 'public', 'CREATE')
       OR has_schema_privilege('inventory_analytics', 'analytics', 'CREATE') THEN
        RAISE EXCEPTION 'inventory_analytics can create objects in a schema; revoke CREATE (including from PUBLIC) first';
    END IF;
    -- Tables, views and the like: table-level privileges AND column-level grants (a GRANT SELECT (col)
    -- leaves has_table_privilege false but still exposes that column; has_any_column_privilege sees both).
    SELECT string_agg(c.relname, ', ' ORDER BY c.relname) INTO leaked
    FROM pg_class c
    WHERE c.relnamespace = 'public'::regnamespace
      AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
      AND (has_any_column_privilege('inventory_analytics', c.oid, 'SELECT')
           OR has_any_column_privilege('inventory_analytics', c.oid, 'INSERT')
           OR has_any_column_privilege('inventory_analytics', c.oid, 'UPDATE')
           OR has_any_column_privilege('inventory_analytics', c.oid, 'REFERENCES')
           OR has_table_privilege('inventory_analytics', c.oid, 'DELETE')
           OR has_table_privilege('inventory_analytics', c.oid, 'TRUNCATE')
           OR has_table_privilege('inventory_analytics', c.oid, 'TRIGGER'));
    IF leaked IS NOT NULL THEN
        RAISE EXCEPTION 'inventory_analytics holds privileges on public relations: %', leaked;
    END IF;
    SELECT string_agg(c.relname, ', ' ORDER BY c.relname) INTO leaked
    FROM pg_class c
    WHERE c.relnamespace = 'public'::regnamespace
      AND c.relkind = 'S'
      AND (has_sequence_privilege('inventory_analytics', c.oid, 'USAGE')
           OR has_sequence_privilege('inventory_analytics', c.oid, 'SELECT')
           OR has_sequence_privilege('inventory_analytics', c.oid, 'UPDATE'));
    IF leaked IS NOT NULL THEN
        RAISE EXCEPTION 'inventory_analytics holds privileges on public sequences: %', leaked;
    END IF;
    -- Functions and procedures defined in the application schemas. Only these are audited: built-in
    -- functions in pg_catalog (and extension functions there) are executable by PUBLIC by design and
    -- cannot be revoked, so including them would make the check impossible to pass.
    SELECT string_agg(n.nspname || '.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')', ', '
                      ORDER BY n.nspname, p.proname, p.oid) INTO leaked
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname IN ('public', 'analytics')
      AND has_function_privilege('inventory_analytics', p.oid, 'EXECUTE');
    IF leaked IS NOT NULL THEN
        RAISE EXCEPTION 'inventory_analytics can execute functions in public or analytics (revoke EXECUTE from PUBLIC and the role): %', leaked;
    END IF;
END
$$;
