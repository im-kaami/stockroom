BEGIN;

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

SELECT format('CREATE ROLE inventory_app LOGIN PASSWORD %L', :'app_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_app')
\gexec
SELECT format('ALTER ROLE inventory_app PASSWORD %L', :'app_password')
\gexec
GRANT CONNECT ON DATABASE inventory TO inventory_app;
GRANT USAGE ON SCHEMA public TO inventory_app;
GRANT SELECT, INSERT ON public.items, public.stock_movements TO inventory_app;
GRANT UPDATE (cost_currency, fx_snapshot) ON public.items TO inventory_app;
GRANT UPDATE (quantity) ON public.items TO inventory_app;
GRANT UPDATE (name, minimum_stock, unit_cost, archived) ON public.items TO inventory_app;
GRANT USAGE, SELECT ON SEQUENCE public.items_id_seq, public.stock_movements_id_seq TO inventory_app;
GRANT SELECT ON public.learning_notes TO inventory_app;

COMMIT;
