-- One-time inventory-only transfer into Azure Database for PostgreSQL 17.
-- Must be executed as the table owner (AZURE_PG_ADMIN_USER) via:
--   psql --single-transaction -X -v ON_ERROR_STOP=1 \
--     -v expected_item_count=... \
--     -v expected_sum_quantity=... \
--     -v expected_max_item_id=... \
--     -v expected_movement_count=... \
--     -v expected_sum_change=... \
--     -v expected_max_movement_id=... \
--     -v expected_null_actor_count=... \
--     -v expected_sample_import_count=... \
--     -v items_csv_path=... \
--     -v movements_csv_path=... \
--     -v sample_import_hash=... \
--     -f import-inventory.sql

\set VERBOSITY terse
SET client_min_messages = warning;

SET LOCAL lock_timeout = '15s';
SET LOCAL statement_timeout = '120s';

-- Store expected manifest metrics into transaction-local GUCs for DO blocks.
SELECT
    set_config('transfer.expected_item_count', :'expected_item_count', true) AS _g1,
    set_config('transfer.expected_sum_quantity', :'expected_sum_quantity', true) AS _g2,
    set_config('transfer.expected_max_item_id', :'expected_max_item_id', true) AS _g3,
    set_config('transfer.expected_movement_count', :'expected_movement_count', true) AS _g4,
    set_config('transfer.expected_sum_change', :'expected_sum_change', true) AS _g5,
    set_config('transfer.expected_max_movement_id', :'expected_max_movement_id', true) AS _g6,
    set_config('transfer.expected_null_actor_count', :'expected_null_actor_count', true) AS _g7,
    set_config('transfer.expected_sample_import_count', :'expected_sample_import_count', true) AS _g8
\gset

-- Lock target tables upfront so guards, snapshot, load, and assertions are race-free.
LOCK TABLE public.items IN ACCESS EXCLUSIVE MODE;
LOCK TABLE public.stock_movements IN ACCESS EXCLUSIVE MODE;
LOCK TABLE public.app_users IN SHARE ROW EXCLUSIVE MODE;

-- Empty-target guard: NEVER truncate; refuse if either inventory table already has data.
DO $guard$
DECLARE
    existing_items bigint;
    existing_movements bigint;
BEGIN
    SELECT count(*) INTO existing_items FROM public.items;
    SELECT count(*) INTO existing_movements FROM public.stock_movements;
    IF existing_items > 0 OR existing_movements > 0 THEN
        RAISE EXCEPTION 'Empty-target guard tripped: public.items has % row(s) and public.stock_movements has % row(s). Refusing to import.',
            existing_items, existing_movements;
    END IF;
END
$guard$;

-- Snapshot pre-existing public.app_users so pre-commit checks prove zero mutation of operator rows.
CREATE TEMP TABLE _pre_app_users ON COMMIT DROP AS
SELECT id, username, display_name, role, password_hash, disabled, created_at, password_changed_at
FROM public.app_users;

-- Staging tables (dropped automatically at transaction end).
CREATE TEMP TABLE _staging_items (
    id bigint NOT NULL,
    sku varchar(64) NOT NULL,
    name varchar(200) NOT NULL,
    quantity integer NOT NULL,
    minimum_stock integer NOT NULL,
    unit_cost numeric(12,2) NOT NULL,
    archived boolean NOT NULL,
    created_at timestamptz NOT NULL,
    cost_currency varchar(3),
    fx_snapshot jsonb
) ON COMMIT DROP;

CREATE TEMP TABLE _staging_movements (
    id bigint NOT NULL,
    item_id bigint NOT NULL,
    change integer NOT NULL,
    reason varchar(500) NOT NULL,
    created_at timestamptz NOT NULL,
    actor_username varchar(64)
) ON COMMIT DROP;

-- psql's \copy meta-command does not interpolate variables in its arguments; construct
-- safely-quoted \copy commands via format(%L, ...) and \gset, then invoke them.
SELECT
    format(
        E'\\copy _staging_items (id, sku, name, quantity, minimum_stock, unit_cost, archived, created_at, cost_currency, fx_snapshot) FROM %L WITH (FORMAT csv, HEADER true, NULL ''\\N'', ENCODING ''UTF8'')',
        :'items_csv_path'
    ) AS _items_copy_cmd,
    format(
        E'\\copy _staging_movements (id, item_id, change, reason, created_at, actor_username) FROM %L WITH (FORMAT csv, HEADER true, NULL ''\\N'', ENCODING ''UTF8'')',
        :'movements_csv_path'
    ) AS _movements_copy_cmd
\gset

:_items_copy_cmd
:_movements_copy_cmd

-- Validate staged data completely BEFORE touching any live table.
DO $validate_stage$
DECLARE
    exp_item_count bigint := current_setting('transfer.expected_item_count')::bigint;
    exp_sum_quantity bigint := current_setting('transfer.expected_sum_quantity')::bigint;
    exp_max_item_id bigint := current_setting('transfer.expected_max_item_id')::bigint;
    exp_movement_count bigint := current_setting('transfer.expected_movement_count')::bigint;
    exp_sum_change bigint := current_setting('transfer.expected_sum_change')::bigint;
    exp_max_movement_id bigint := current_setting('transfer.expected_max_movement_id')::bigint;
    exp_null_actors bigint := current_setting('transfer.expected_null_actor_count')::bigint;
    exp_sample_actors bigint := current_setting('transfer.expected_sample_import_count')::bigint;

    stg_item_count bigint;
    stg_distinct_item_ids bigint;
    stg_sum_quantity bigint;
    stg_max_item_id bigint;
    stg_movement_count bigint;
    stg_distinct_movement_ids bigint;
    stg_sum_change bigint;
    stg_max_movement_id bigint;
    stg_null_actors bigint;
    stg_sample_actors bigint;
    stg_other_actors bigint;
    stg_orphan_movements bigint;
    stg_qty_mismatches bigint;
BEGIN
    SELECT count(*), count(DISTINCT id), coalesce(sum(quantity), 0), coalesce(max(id), 0)
    INTO stg_item_count, stg_distinct_item_ids, stg_sum_quantity, stg_max_item_id
    FROM _staging_items;

    IF stg_item_count <> exp_item_count
       OR stg_distinct_item_ids <> exp_item_count
       OR stg_sum_quantity <> exp_sum_quantity
       OR stg_max_item_id <> exp_max_item_id
       OR stg_item_count <= 0 THEN
        RAISE EXCEPTION 'Staged items mismatch: count=% (distinct=%), sum_quantity=%, max_id=% vs expected count=%, sum_quantity=%, max_id=%',
            stg_item_count, stg_distinct_item_ids, stg_sum_quantity, stg_max_item_id,
            exp_item_count, exp_sum_quantity, exp_max_item_id;
    END IF;

    SELECT
        count(*),
        count(DISTINCT id),
        coalesce(sum(change), 0),
        coalesce(max(id), 0),
        count(*) FILTER (WHERE actor_username IS NULL),
        count(*) FILTER (WHERE actor_username = 'sample-import'),
        count(*) FILTER (WHERE actor_username IS NOT NULL AND actor_username <> 'sample-import')
    INTO
        stg_movement_count,
        stg_distinct_movement_ids,
        stg_sum_change,
        stg_max_movement_id,
        stg_null_actors,
        stg_sample_actors,
        stg_other_actors
    FROM _staging_movements;

    IF stg_movement_count <> exp_movement_count
       OR stg_distinct_movement_ids <> exp_movement_count
       OR stg_sum_change <> exp_sum_change
       OR stg_max_movement_id <> exp_max_movement_id
       OR stg_movement_count <= 0 THEN
        RAISE EXCEPTION 'Staged stock_movements mismatch: count=% (distinct=%), sum_change=%, max_id=% vs expected count=%, sum_change=%, max_id=%',
            stg_movement_count, stg_distinct_movement_ids, stg_sum_change, stg_max_movement_id,
            exp_movement_count, exp_sum_change, exp_max_movement_id;
    END IF;

    IF stg_other_actors <> 0
       OR stg_null_actors <> exp_null_actors
       OR stg_sample_actors <> exp_sample_actors THEN
        RAISE EXCEPTION 'Staged actor distribution mismatch: null=%, sample-import=%, other=% vs expected null=%, sample-import=%, other=0',
            stg_null_actors, stg_sample_actors, stg_other_actors,
            exp_null_actors, exp_sample_actors;
    END IF;

    SELECT count(*)
    INTO stg_orphan_movements
    FROM _staging_movements m
    LEFT JOIN _staging_items i ON i.id = m.item_id
    WHERE i.id IS NULL;

    IF stg_orphan_movements <> 0 THEN
        RAISE EXCEPTION 'Staged stock_movements contain % row(s) referencing missing item_id(s).', stg_orphan_movements;
    END IF;

    SELECT count(*)
    INTO stg_qty_mismatches
    FROM _staging_items i
    LEFT JOIN (
        SELECT item_id, sum(change) AS total_change
        FROM _staging_movements
        GROUP BY item_id
    ) m ON m.item_id = i.id
    WHERE i.quantity <> coalesce(m.total_change, 0);

    IF stg_qty_mismatches <> 0 THEN
        RAISE EXCEPTION 'Staged data has % item(s) where items.quantity <> sum(stock_movements.change).', stg_qty_mismatches;
    END IF;
END
$validate_stage$;

-- Ensure disabled viewer user 'sample-import' exists for simulated-history movement attribution.
INSERT INTO public.app_users (username, display_name, role, password_hash, disabled)
VALUES ('sample-import', 'Sample Import (simulated history)', 'viewer', :'sample_import_hash', true)
ON CONFLICT (username) DO NOTHING;

DO $check_sample_user$
DECLARE
    u record;
BEGIN
    SELECT id, role, disabled
    INTO u
    FROM public.app_users
    WHERE username = 'sample-import';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'User sample-import was not found after insert.';
    END IF;
    IF u.role <> 'viewer' OR u.disabled IS NOT TRUE THEN
        RAISE EXCEPTION 'User sample-import must have role=''viewer'' and disabled=true (found role=%, disabled=%).',
            u.role, u.disabled;
    END IF;
END
$check_sample_user$;

-- Load public.items preserving exact IDs and columns.
INSERT INTO public.items (
    id, sku, name, quantity, minimum_stock, unit_cost,
    archived, created_at, cost_currency, fx_snapshot
)
OVERRIDING SYSTEM VALUE
SELECT
    id, sku, name, quantity, minimum_stock, unit_cost,
    archived, created_at, cost_currency, fx_snapshot
FROM _staging_items
ORDER BY id;

-- Temporarily drop NOT VALID actor-required check so the historical NULL-actor rows can be
-- imported faithfully, then immediately re-add the exact NOT VALID constraint (NEVER validate).
ALTER TABLE public.stock_movements DROP CONSTRAINT stock_movements_actor_required;

INSERT INTO public.stock_movements (
    id, item_id, change, reason, created_at, actor_user_id, actor_username
)
OVERRIDING SYSTEM VALUE
SELECT
    m.id,
    m.item_id,
    m.change,
    m.reason,
    m.created_at,
    CASE
        WHEN m.actor_username = 'sample-import' THEN u.id
        ELSE NULL
    END,
    CASE
        WHEN m.actor_username = 'sample-import' THEN u.username
        ELSE NULL
    END
FROM _staging_movements m
CROSS JOIN (
    SELECT id, username
    FROM public.app_users
    WHERE username = 'sample-import'
) u
ORDER BY m.id;

ALTER TABLE public.stock_movements ADD CONSTRAINT stock_movements_actor_required
    CHECK (actor_user_id IS NOT NULL) NOT VALID;

-- Advance identity sequences so subsequent inserts receive max(id) + 1.
SELECT setval(pg_get_serial_sequence('public.items', 'id'), (SELECT max(id) FROM public.items), true) AS _items_seq \gset
SELECT setval(pg_get_serial_sequence('public.stock_movements', 'id'), (SELECT max(id) FROM public.stock_movements), true) AS _movements_seq \gset

-- Pre-commit verification inside the same transaction; any failure rolls everything back.
DO $verify_live$
DECLARE
    exp_item_count bigint := current_setting('transfer.expected_item_count')::bigint;
    exp_sum_quantity bigint := current_setting('transfer.expected_sum_quantity')::bigint;
    exp_max_item_id bigint := current_setting('transfer.expected_max_item_id')::bigint;
    exp_movement_count bigint := current_setting('transfer.expected_movement_count')::bigint;
    exp_sum_change bigint := current_setting('transfer.expected_sum_change')::bigint;
    exp_max_movement_id bigint := current_setting('transfer.expected_max_movement_id')::bigint;
    exp_null_actors bigint := current_setting('transfer.expected_null_actor_count')::bigint;
    exp_sample_actors bigint := current_setting('transfer.expected_sample_import_count')::bigint;

    live_item_count bigint;
    live_sum_quantity bigint;
    live_max_item_id bigint;
    live_movement_count bigint;
    live_sum_change bigint;
    live_max_movement_id bigint;
    live_null_actors bigint;
    live_sample_actors bigint;
    live_other_actors bigint;
    live_mismatched_actor_pairs bigint;
    live_qty_mismatches bigint;

    sample_user_id bigint;
    con_rec record;
    pre_user_count bigint;
    live_user_count bigint;
    pre_had_sample boolean;
    changed_pre_users bigint;
    items_seq_rec record;
    movements_seq_rec record;
BEGIN
    SELECT id INTO sample_user_id FROM public.app_users WHERE username = 'sample-import';

    SELECT count(*), coalesce(sum(quantity), 0), coalesce(max(id), 0)
    INTO live_item_count, live_sum_quantity, live_max_item_id
    FROM public.items;

    IF live_item_count <> exp_item_count
       OR live_sum_quantity <> exp_sum_quantity
       OR live_max_item_id <> exp_max_item_id THEN
        RAISE EXCEPTION 'Live public.items verification failed: count=%, sum_quantity=%, max_id=%',
            live_item_count, live_sum_quantity, live_max_item_id;
    END IF;

    SELECT
        count(*),
        coalesce(sum(change), 0),
        coalesce(max(id), 0),
        count(*) FILTER (WHERE actor_user_id IS NULL AND actor_username IS NULL),
        count(*) FILTER (WHERE actor_user_id = sample_user_id AND actor_username = 'sample-import'),
        count(*) FILTER (
            WHERE NOT (actor_user_id IS NULL AND actor_username IS NULL)
              AND NOT (actor_user_id = sample_user_id AND actor_username = 'sample-import')
        ),
        count(*) FILTER (
            WHERE (actor_user_id IS NULL) <> (actor_username IS NULL)
        )
    INTO
        live_movement_count,
        live_sum_change,
        live_max_movement_id,
        live_null_actors,
        live_sample_actors,
        live_other_actors,
        live_mismatched_actor_pairs
    FROM public.stock_movements;

    IF live_movement_count <> exp_movement_count
       OR live_sum_change <> exp_sum_change
       OR live_max_movement_id <> exp_max_movement_id THEN
        RAISE EXCEPTION 'Live public.stock_movements verification failed: count=%, sum_change=%, max_id=%',
            live_movement_count, live_sum_change, live_max_movement_id;
    END IF;

    IF live_null_actors <> exp_null_actors
       OR live_sample_actors <> exp_sample_actors
       OR live_other_actors <> 0
       OR live_mismatched_actor_pairs <> 0 THEN
        RAISE EXCEPTION 'Live actor verification failed: null=%, sample-import=%, other=%, mismatched_pairs=%',
            live_null_actors, live_sample_actors, live_other_actors, live_mismatched_actor_pairs;
    END IF;

    SELECT count(*)
    INTO live_qty_mismatches
    FROM public.items i
    LEFT JOIN (
        SELECT item_id, sum(change) AS total_change
        FROM public.stock_movements
        GROUP BY item_id
    ) m ON m.item_id = i.id
    WHERE i.quantity <> coalesce(m.total_change, 0);

    IF live_qty_mismatches <> 0 THEN
        RAISE EXCEPTION 'Live data has % per-item quantity <> sum(change) mismatch(es).', live_qty_mismatches;
    END IF;

    SELECT convalidated, pg_get_constraintdef(oid) AS condef
    INTO con_rec
    FROM pg_constraint
    WHERE conrelid = 'public.stock_movements'::regclass
      AND conname = 'stock_movements_actor_required';

    IF NOT FOUND
       OR con_rec.convalidated IS DISTINCT FROM false
       OR con_rec.condef <> 'CHECK ((actor_user_id IS NOT NULL)) NOT VALID' THEN
        RAISE EXCEPTION 'Constraint stock_movements_actor_required mismatch: found=%, convalidated=%, def=%',
            FOUND, coalesce(con_rec.convalidated::text, 'NULL'), coalesce(con_rec.condef, 'NULL');
    END IF;

    SELECT count(*), EXISTS (SELECT 1 FROM _pre_app_users WHERE username = 'sample-import')
    INTO pre_user_count, pre_had_sample
    FROM _pre_app_users;

    SELECT count(*) INTO live_user_count FROM public.app_users;

    IF live_user_count > pre_user_count + 1
       OR (NOT pre_had_sample AND live_user_count <> pre_user_count + 1)
       OR (pre_had_sample AND live_user_count <> pre_user_count) THEN
        RAISE EXCEPTION 'app_users row count changed unexpectedly: before=%, after=%, pre_had_sample=%',
            pre_user_count, live_user_count, pre_had_sample;
    END IF;

    SELECT count(*)
    INTO changed_pre_users
    FROM (
        (
            SELECT id, username, display_name, role, password_hash, disabled, created_at, password_changed_at
            FROM _pre_app_users
            EXCEPT
            SELECT id, username, display_name, role, password_hash, disabled, created_at, password_changed_at
            FROM public.app_users
            WHERE id IN (SELECT id FROM _pre_app_users)
        )
        UNION ALL
        (
            SELECT id, username, display_name, role, password_hash, disabled, created_at, password_changed_at
            FROM public.app_users
            WHERE id IN (SELECT id FROM _pre_app_users)
            EXCEPT
            SELECT id, username, display_name, role, password_hash, disabled, created_at, password_changed_at
            FROM _pre_app_users
        )
    ) diffs;

    IF changed_pre_users <> 0 THEN
        RAISE EXCEPTION 'Pre-existing app_users row(s) changed during import (% diff row(s)).', changed_pre_users;
    END IF;

    SELECT last_value, is_called INTO items_seq_rec FROM public.items_id_seq;
    IF items_seq_rec.last_value <> exp_max_item_id OR items_seq_rec.is_called IS NOT TRUE THEN
        RAISE EXCEPTION 'items_id_seq state mismatch: last_value=%, is_called=%',
            items_seq_rec.last_value, items_seq_rec.is_called;
    END IF;

    SELECT last_value, is_called INTO movements_seq_rec FROM public.stock_movements_id_seq;
    IF movements_seq_rec.last_value <> exp_max_movement_id OR movements_seq_rec.is_called IS NOT TRUE THEN
        RAISE EXCEPTION 'stock_movements_id_seq state mismatch: last_value=%, is_called=%',
            movements_seq_rec.last_value, movements_seq_rec.is_called;
    END IF;
END
$verify_live$;

-- Emit a single non-sensitive summary row of imported counts/sums/sequences/constraint state.
SELECT
    (SELECT count(*) FROM public.items) AS item_count,
    (SELECT coalesce(sum(quantity), 0) FROM public.items) AS sum_quantity,
    (SELECT coalesce(max(id), 0) FROM public.items) AS max_item_id,
    (SELECT count(*) FROM public.stock_movements) AS movement_count,
    (SELECT coalesce(sum(change), 0) FROM public.stock_movements) AS sum_change,
    (SELECT coalesce(max(id), 0) FROM public.stock_movements) AS max_movement_id,
    (SELECT count(*) FROM public.stock_movements WHERE actor_user_id IS NULL AND actor_username IS NULL) AS null_actor_count,
    (SELECT count(*) FROM public.stock_movements WHERE actor_username = 'sample-import') AS sample_import_count,
    (SELECT count(*) FROM public.app_users) AS app_user_count,
    (SELECT last_value FROM public.items_id_seq) AS items_seq_last,
    (SELECT last_value FROM public.stock_movements_id_seq) AS movements_seq_last,
    (SELECT convalidated FROM pg_constraint WHERE conrelid = 'public.stock_movements'::regclass AND conname = 'stock_movements_actor_required') AS actor_req_validated;
