-- 0001_inventory_baseline
--
-- IMMUTABLE once applied anywhere: its SHA-256 is recorded in public.schema_migrations
-- and every later run refuses to continue if this file changes. Add 0002_*.sql instead.
--
-- Adopts the inventory schema that already exists in live databases and builds it
-- from nothing in a fresh one. Every statement is idempotent and nothing is dropped,
-- so existing items, stock_movements and the historical learning_notes table keep
-- their rows. The runner (scripts/Update-Database.ps1) wraps this file in one
-- transaction together with the ledger insert, so do not add BEGIN/COMMIT here.
--
-- Roles and passwords are NOT created here. The runner provisions inventory_app
-- from APP_DB_PASSWORD before any migration; this file only grants it privileges.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_app') THEN
        RAISE EXCEPTION 'Role inventory_app does not exist. Run scripts/Update-Database.ps1 -Apply, which provisions it before migrations.';
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS public.items (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sku varchar(64) NOT NULL UNIQUE CHECK (length(trim(sku)) > 0),
    name varchar(200) NOT NULL CHECK (length(trim(name)) > 0),
    quantity integer NOT NULL DEFAULT 0 CHECK (quantity >= 0),
    minimum_stock integer NOT NULL DEFAULT 0 CHECK (minimum_stock >= 0),
    unit_cost numeric(12,2) NOT NULL CHECK (unit_cost >= 0),
    archived boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Existing costs remain unlabelled; new API writes explicitly record USD.
ALTER TABLE public.items ADD COLUMN IF NOT EXISTS cost_currency varchar(3) CHECK (cost_currency = 'USD');
ALTER TABLE public.items ADD COLUMN IF NOT EXISTS fx_snapshot jsonb;

CREATE TABLE IF NOT EXISTS public.stock_movements (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    item_id bigint NOT NULL REFERENCES public.items(id) ON DELETE RESTRICT,
    change integer NOT NULL CHECK (change <> 0),
    reason varchar(500) NOT NULL CHECK (length(trim(reason)) > 0),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS stock_movements_item_date
    ON public.stock_movements (item_id, created_at);

-- Application privileges. Revoke first so adopting a drifted database converges on
-- exactly this set (REVOKE on a table also clears its column privileges).
DO $$
BEGIN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO inventory_app', current_database());
END
$$;
GRANT USAGE ON SCHEMA public TO inventory_app;
REVOKE ALL ON public.items, public.stock_movements FROM inventory_app;
REVOKE ALL ON SEQUENCE public.items_id_seq, public.stock_movements_id_seq FROM inventory_app;
GRANT SELECT, INSERT ON public.items, public.stock_movements TO inventory_app;
GRANT UPDATE (cost_currency, fx_snapshot) ON public.items TO inventory_app;
GRANT UPDATE (quantity) ON public.items TO inventory_app;
GRANT UPDATE (name, minimum_stock, unit_cost, archived) ON public.items TO inventory_app;
GRANT USAGE, SELECT ON SEQUENCE public.items_id_seq, public.stock_movements_id_seq TO inventory_app;

-- The API no longer reads the historical practice table. Databases that still have it
-- lose the application's old SELECT grant; fresh databases never had it. The table,
-- its rows and the inventory_learning role's access are left untouched.
DO $$
BEGIN
    IF to_regclass('public.learning_notes') IS NOT NULL THEN
        REVOKE ALL ON public.learning_notes FROM inventory_app;
    END IF;
END
$$;
