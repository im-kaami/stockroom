-- Read-only fingerprint of the inventory database, used by Backup-Database.ps1
-- and Test-DatabaseRestore.ps1. Prints exactly one JSON line.
--
-- Run: psql -X -q -A -t -v ON_ERROR_STOP=1 -f -   (ASCII only: it is piped
-- through Windows PowerShell 5.1.) Nothing is written: the transaction is
-- READ ONLY and every value comes from a single REPEATABLE READ snapshot.
--
-- Hashed tables: items and stock_movements (required), plus two optional
-- tables that are hashed only when they exist in public:
--   learning_notes    legacy practice table (absent from fresh databases)
--   schema_migrations migration ledger (absent before migrations are adopted)
-- An absent optional table has no key under 'tables' (it is not reported as
-- empty). A database with only the original three tables therefore yields
-- exactly the same JSON shape and hashes as before the optional tables were
-- introduced, so older backup manifests stay comparable.
-- 'coverage' lists any table or schema this file does not hash, so a future
-- table cannot be skipped silently.

BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL TimeZone = 'UTC';
SET LOCAL DateStyle = 'ISO, MDY';
SET LOCAL IntervalStyle = 'postgres';
SET LOCAL extra_float_digits = 1;

SELECT EXISTS (SELECT 1 FROM pg_class
               WHERE relnamespace = 'public'::regnamespace AND relname = 'learning_notes' AND relkind IN ('r', 'p')) AS has_notes,
       EXISTS (SELECT 1 FROM pg_class
               WHERE relnamespace = 'public'::regnamespace AND relname = 'schema_migrations' AND relkind IN ('r', 'p')) AS has_migrations
\gset

-- Same row hash formula as items and stock_movements (rows ordered by id).
\if :has_notes
SELECT jsonb_build_object('rows', count(*),
           'sha256', encode(sha256(convert_to(coalesce(string_agg(t::text, E'\n' ORDER BY t.id), ''), 'UTF8')), 'hex'))::text AS notes_json
FROM public.learning_notes t
\gset
\else
\set notes_json null
\endif

-- The migration ledger has no fixed key column here, so rows are ordered by
-- their text form (C collation).
\if :has_migrations
SELECT jsonb_build_object('rows', count(*),
           'sha256', encode(sha256(convert_to(coalesce(string_agg(t::text, E'\n' ORDER BY (t::text) COLLATE "C"), ''), 'UTF8')), 'hex'))::text AS migrations_json
FROM public.schema_migrations t
\gset
\else
\set migrations_json null
\endif

WITH
items_h AS (
    SELECT count(*) AS n,
           encode(sha256(convert_to(coalesce(string_agg(t::text, E'\n' ORDER BY t.id), ''), 'UTF8')), 'hex') AS h
    FROM public.items t
),
movements_h AS (
    SELECT count(*) AS n,
           encode(sha256(convert_to(coalesce(string_agg(t::text, E'\n' ORDER BY t.id), ''), 'UTF8')), 'hex') AS h
    FROM public.stock_movements t
),
rel AS (
    SELECT c.oid, c.relname, c.relkind, c.relowner, c.relacl
    FROM pg_class c
    WHERE c.relnamespace = 'public'::regnamespace
),
cols AS (
    SELECT format('%s.%s|pos=%s|%s|notnull=%s|default=%s|identity=%s|generated=%s|collation=%s',
                  r.relname, a.attname,
                  row_number() OVER (PARTITION BY r.oid ORDER BY a.attnum),
                  format_type(a.atttypid, a.atttypmod),
                  a.attnotnull,
                  coalesce(pg_get_expr(d.adbin, d.adrelid), ''),
                  a.attidentity, a.attgenerated,
                  coalesce(co.collname, '')) AS line
    FROM rel r
    JOIN pg_attribute a ON a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped
    LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
    LEFT JOIN pg_collation co ON co.oid = a.attcollation
    WHERE r.relkind IN ('r', 'p')
),
cons AS (
    SELECT format('%s|%s|%s|%s', r.relname, k.conname, k.contype, pg_get_constraintdef(k.oid)) AS line
    FROM pg_constraint k
    JOIN rel r ON r.oid = k.conrelid
),
idx AS (
    SELECT format('%s|%s|%s', i.tablename, i.indexname, i.indexdef) AS line
    FROM pg_indexes i
    WHERE i.schemaname = 'public'
),
owners AS (
    SELECT format('%s|%s|owner=%s|acl_is_default=%s', r.relname, r.relkind, r.relowner::regrole, r.relacl IS NULL) AS line
    FROM rel r
    UNION ALL
    SELECT format('schema:%s|owner=%s|acl_is_default=%s', n.nspname, n.nspowner::regrole, n.nspacl IS NULL)
    FROM pg_namespace n
    WHERE n.nspname = 'public'
),
rel_acl AS (
    SELECT format('%s|grantor=%s|grantee=%s|%s|grantable=%s',
                  r.relname, e.grantor::regrole, e.grantee::regrole, e.privilege_type, e.is_grantable) AS line
    FROM rel r
    CROSS JOIN LATERAL aclexplode(r.relacl) e
    WHERE r.relacl IS NOT NULL
),
col_acl AS (
    SELECT format('%s.%s|grantor=%s|grantee=%s|%s|grantable=%s',
                  r.relname, a.attname, e.grantor::regrole, e.grantee::regrole, e.privilege_type, e.is_grantable) AS line
    FROM rel r
    JOIN pg_attribute a ON a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL
    CROSS JOIN LATERAL aclexplode(a.attacl) e
),
schema_acl AS (
    SELECT format('%s|grantor=%s|grantee=%s|%s|grantable=%s',
                  n.nspname, e.grantor::regrole, e.grantee::regrole, e.privilege_type, e.is_grantable) AS line
    FROM pg_namespace n
    CROSS JOIN LATERAL aclexplode(n.nspacl) e
    WHERE n.nspname = 'public' AND n.nspacl IS NOT NULL
),
objects AS (
    SELECT format('relkind=%s|count=%s', r.relkind, count(*)) AS line FROM rel r GROUP BY r.relkind
    UNION ALL
    SELECT format('user_triggers|count=%s', count(*)) FROM pg_trigger WHERE NOT tgisinternal
    UNION ALL
    SELECT format('public_functions|count=%s', count(*)) FROM pg_proc WHERE pronamespace = 'public'::regnamespace
    UNION ALL
    SELECT format('extension|%s|%s', extname, extversion) FROM pg_extension
),
seq_def AS (
    SELECT format('%s|type=%s|start=%s|increment=%s|min=%s|max=%s|cache=%s|cycle=%s',
                  r.relname, format_type(s.seqtypid, NULL), s.seqstart, s.seqincrement,
                  s.seqmin, s.seqmax, s.seqcache, s.seqcycle) AS line
    FROM pg_sequence s
    JOIN rel r ON r.oid = s.seqrelid
),
seq_state AS (
    SELECT format('%s|last_value=%s', q.sequencename, coalesce(q.last_value::text, 'null')) AS line
    FROM pg_sequences q
    WHERE q.schemaname = 'public'
)
SELECT jsonb_build_object(
    'tables', jsonb_strip_nulls(jsonb_build_object(
        'items', jsonb_build_object('rows', (SELECT n FROM items_h), 'sha256', (SELECT h FROM items_h)),
        'stock_movements', jsonb_build_object('rows', (SELECT n FROM movements_h), 'sha256', (SELECT h FROM movements_h)),
        'learning_notes', :'notes_json'::jsonb,
        'schema_migrations', :'migrations_json'::jsonb
    )),
    'invariants', jsonb_build_object(
        'items_where_quantity_differs_from_movement_sum',
            (SELECT count(*) FROM public.items i
             WHERE i.quantity <> coalesce((SELECT sum(m.change) FROM public.stock_movements m WHERE m.item_id = i.id), 0)),
        'items_total_quantity', (SELECT coalesce(sum(quantity), 0) FROM public.items),
        'movements_total_change', (SELECT coalesce(sum(change), 0) FROM public.stock_movements)
    ),
    'sequences', (SELECT coalesce(jsonb_agg(line ORDER BY line COLLATE "C"), '[]'::jsonb) FROM seq_state),
    'schema', jsonb_build_object(
        'columns', (SELECT coalesce(jsonb_agg(line ORDER BY line COLLATE "C"), '[]'::jsonb) FROM cols),
        'constraints', (SELECT coalesce(jsonb_agg(line ORDER BY line COLLATE "C"), '[]'::jsonb) FROM cons),
        'indexes', (SELECT coalesce(jsonb_agg(line ORDER BY line COLLATE "C"), '[]'::jsonb) FROM idx),
        'owners', (SELECT coalesce(jsonb_agg(line ORDER BY line COLLATE "C"), '[]'::jsonb) FROM owners),
        'relation_privileges', (SELECT coalesce(jsonb_agg(line ORDER BY line COLLATE "C"), '[]'::jsonb) FROM rel_acl),
        'column_privileges', (SELECT coalesce(jsonb_agg(line ORDER BY line COLLATE "C"), '[]'::jsonb) FROM col_acl),
        'schema_privileges', (SELECT coalesce(jsonb_agg(line ORDER BY line COLLATE "C"), '[]'::jsonb) FROM schema_acl),
        'objects', (SELECT coalesce(jsonb_agg(line ORDER BY line COLLATE "C"), '[]'::jsonb) FROM objects),
        'sequence_definitions', (SELECT coalesce(jsonb_agg(line ORDER BY line COLLATE "C"), '[]'::jsonb) FROM seq_def)
    ),
    'database', (
        SELECT jsonb_build_object(
            'encoding', pg_encoding_to_char(d.encoding),
            'collate', d.datcollate,
            'ctype', d.datctype,
            'owner', d.datdba::regrole::text)
        FROM pg_database d WHERE d.datname = current_database()
    ),
    'coverage', jsonb_build_object(
        'tables_not_hashed',
            (SELECT coalesce(jsonb_agg(relname ORDER BY relname COLLATE "C"), '[]'::jsonb)
             FROM rel WHERE relkind IN ('r', 'p') AND relname NOT IN ('items', 'stock_movements', 'learning_notes', 'schema_migrations')),
        'schemas_not_covered',
            (SELECT coalesce(jsonb_agg(nspname ORDER BY nspname COLLATE "C"), '[]'::jsonb)
             FROM pg_namespace
             WHERE nspname NOT LIKE 'pg\_%' AND nspname NOT IN ('information_schema', 'public'))
    ),
    'info', jsonb_build_object(
        'server_version', version(),
        'session_timezone', current_setting('TimeZone'),
        'server_timezone_default', (SELECT setting FROM pg_settings WHERE name = 'TimeZone'),
        'database_acl', (SELECT d.datacl::text FROM pg_database d WHERE d.datname = current_database()),
        'roles', (SELECT coalesce(jsonb_agg(jsonb_build_object(
                        'name', rolname, 'login', rolcanlogin, 'superuser', rolsuper,
                        'createdb', rolcreatedb, 'createrole', rolcreaterole, 'inherit', rolinherit,
                        'replication', rolreplication, 'bypassrls', rolbypassrls)
                        ORDER BY rolname COLLATE "C"), '[]'::jsonb)
                  FROM pg_roles WHERE rolname !~ '^pg_'),
        'role_memberships', (SELECT coalesce(jsonb_agg(format('%s|member=%s', g.rolname, m.rolname)
                        ORDER BY format('%s|member=%s', g.rolname, m.rolname) COLLATE "C"), '[]'::jsonb)
                  FROM pg_auth_members am
                  JOIN pg_roles g ON g.oid = am.roleid
                  JOIN pg_roles m ON m.oid = am.member
                  WHERE g.rolname !~ '^pg_')
    )
)::text;

COMMIT;
