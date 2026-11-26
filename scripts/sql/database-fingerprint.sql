-- Read-only fingerprint of the inventory database, used by Backup-Database.ps1
-- and Test-DatabaseRestore.ps1. Prints exactly one JSON line.
--
-- Run: psql -X -q -A -t -v ON_ERROR_STOP=1 -f -   (ASCII only: it is piped
-- through Windows PowerShell 5.1.) Nothing is written: the transaction is
-- READ ONLY and every value comes from a single REPEATABLE READ snapshot.
--
-- Hashed tables: items and stock_movements (required), plus optional tables
-- that are hashed only when they exist in public:
--   learning_notes            legacy practice table (absent from fresh databases)
--   schema_migrations         migration ledger (absent before migrations are adopted)
--   app_users                 accounts, FULL rows including password hashes. Only the
--                             row count and a SHA-256 appear in the output.
--   app_user_oidc_identities  admin-managed OIDC (issuer, subject) mappings (migration 0005).
-- auth_sessions, auth_login_throttle, auth_oidc_states, auth_account_invites,
-- auth_action_tokens and auth_action_throttle are covered by the schema sections
-- but their ROWS are deliberately not hashed: they are ephemeral, a backup excludes their
-- data, and a recovery signs everybody out.
-- An absent optional table has no key under 'tables' (it is not reported as
-- empty). A database with only the original three tables therefore yields
-- exactly the same JSON shape and hashes as before the optional tables were
-- introduced, so older backup manifests stay comparable.
--
-- Only when stock_movements has the actor columns (migration 0002):
--   tables.stock_movements.original_columns_sha256  hash of the five original
--       columns only. Adding NULL columns changes the whole-row text, so this is
--       what equals the older 'sha256' of an unchanged history.
--   invariants.movements_with_actor / movements_without_actor /
--   movements_actor_username_mismatch
-- Only when schema analytics exists (migration 0003), more entries under
-- 'schema': analytics_objects, analytics_columns, analytics_view_definitions
-- (pg_get_viewdef, whitespace collapsed) and analytics_privileges.
--
-- Only when public.app_users exists (migration 0002), one more entry under 'schema':
-- routine_definitions: every non-internal trigger of public and analytics tables (enabled state and
-- definition) and every function of those schemas (owner, attributes, SHA-256 of the definition, ACL).
-- Manifests written before this entry existed lack it: scripts/DatabaseRecovery.Common.ps1 lists it in
-- $script:LegacyOptionalSchemaKeys and then compares nothing for it, and says so; a manifest that has
-- the entry is compared strictly.
--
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
               WHERE relnamespace = 'public'::regnamespace AND relname = 'schema_migrations' AND relkind IN ('r', 'p')) AS has_migrations,
       EXISTS (SELECT 1 FROM pg_class
               WHERE relnamespace = 'public'::regnamespace AND relname = 'app_users' AND relkind IN ('r', 'p')) AS has_users,
       EXISTS (SELECT 1 FROM pg_class
               WHERE relnamespace = 'public'::regnamespace AND relname = 'app_user_oidc_identities' AND relkind IN ('r', 'p')) AS has_oidc_identities,
       EXISTS (SELECT 1 FROM pg_class
               WHERE relnamespace = 'public'::regnamespace AND relname = 'org_access_sync_state' AND relkind IN ('r', 'p')) AS has_org_access_sync_state,
       EXISTS (SELECT 1 FROM pg_attribute
               WHERE attrelid = to_regclass('public.stock_movements') AND attname = 'actor_user_id' AND NOT attisdropped) AS has_actor,
       EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'analytics') AS has_analytics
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

\if :has_users
SELECT jsonb_build_object('rows', count(*),
           'sha256', encode(sha256(convert_to(coalesce(string_agg(t::text, E'\n' ORDER BY t.id), ''), 'UTF8')), 'hex'))::text AS users_json
FROM public.app_users t
\gset
\else
\set users_json null
\endif

\if :has_oidc_identities
SELECT jsonb_build_object('rows', count(*),
           'sha256', encode(sha256(convert_to(coalesce(string_agg(t::text, E'\n' ORDER BY t.issuer COLLATE "C", t.subject COLLATE "C"), ''), 'UTF8')), 'hex'))::text AS oidc_identities_json
FROM public.app_user_oidc_identities t
\gset
\else
\set oidc_identities_json null
\endif

\if :has_org_access_sync_state
SELECT jsonb_build_object('rows', count(*),
           'sha256', encode(sha256(convert_to(coalesce(string_agg(t::text, E'\n' ORDER BY t.id), ''), 'UTF8')), 'hex'))::text AS org_access_sync_state_json
FROM public.org_access_sync_state t
\gset
\else
\set org_access_sync_state_json null
\endif

-- ROW(...)::text prints exactly like the table row did before the actor columns were
-- added, so for an unchanged history this equals the pre-0002 'sha256'.
\if :has_actor
SELECT encode(sha256(convert_to(coalesce(string_agg(ROW(t.id, t.item_id, t.change, t.reason, t.created_at)::text, E'\n' ORDER BY t.id), ''), 'UTF8')), 'hex') AS movements_original_sha256
FROM public.stock_movements t
\gset
SELECT jsonb_build_object(
    'movements_with_actor', count(*) FILTER (WHERE m.actor_user_id IS NOT NULL),
    'movements_without_actor', count(*) FILTER (WHERE m.actor_user_id IS NULL),
    'movements_actor_username_mismatch', count(*) FILTER (WHERE m.actor_user_id IS NOT NULL
        AND m.actor_username IS DISTINCT FROM (SELECT u.username FROM public.app_users u WHERE u.id = m.actor_user_id)))::text AS actor_json
FROM public.stock_movements m
\gset
\else
\set movements_original_sha256 null
\set actor_json '{}'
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
),
-- Schema analytics (empty when the schema does not exist, and then not reported at all).
ans AS (
    SELECT n.oid, n.nspowner, n.nspacl FROM pg_namespace n WHERE n.nspname = 'analytics'
),
arel AS (
    SELECT c.oid, c.relname, c.relkind, c.relowner, c.relacl, c.reloptions
    FROM pg_class c
    JOIN ans ON c.relnamespace = ans.oid
),
a_objects AS (
    SELECT format('schema:analytics|owner=%s|acl_is_default=%s', n.nspowner::regrole, n.nspacl IS NULL) AS line
    FROM ans n
    UNION ALL
    SELECT format('%s|relkind=%s|owner=%s|acl_is_default=%s|options=%s',
                  r.relname, r.relkind, r.relowner::regrole, r.relacl IS NULL, coalesce(r.reloptions::text, ''))
    FROM arel r
    UNION ALL
    SELECT format('functions|count=%s', count(*)) FROM pg_proc p JOIN ans ON p.pronamespace = ans.oid
    UNION ALL
    SELECT format('standalone_types|count=%s', count(*)) FROM pg_type t JOIN ans ON t.typnamespace = ans.oid
        WHERE t.typtype <> 'c' AND t.typcategory <> 'A'
),
a_cols AS (
    SELECT format('%s.%s|pos=%s|%s|notnull=%s|collation=%s',
                  r.relname, a.attname,
                  row_number() OVER (PARTITION BY r.oid ORDER BY a.attnum),
                  format_type(a.atttypid, a.atttypmod), a.attnotnull, coalesce(co.collname, '')) AS line
    FROM arel r
    JOIN pg_attribute a ON a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped
    LEFT JOIN pg_collation co ON co.oid = a.attcollation
    WHERE r.relkind IN ('r', 'p', 'v', 'm', 'f')
),
a_viewdef AS (
    SELECT format('%s|%s', r.relname, regexp_replace(pg_get_viewdef(r.oid, true), '\s+', ' ', 'g')) AS line
    FROM arel r
    WHERE r.relkind = 'v'
),
a_privs AS (
    SELECT format('schema:analytics|grantor=%s|grantee=%s|%s|grantable=%s',
                  e.grantor::regrole, e.grantee::regrole, e.privilege_type, e.is_grantable) AS line
    FROM ans n
    CROSS JOIN LATERAL aclexplode(n.nspacl) e
    WHERE n.nspacl IS NOT NULL
    UNION ALL
    SELECT format('%s|grantor=%s|grantee=%s|%s|grantable=%s',
                  r.relname, e.grantor::regrole, e.grantee::regrole, e.privilege_type, e.is_grantable)
    FROM arel r
    CROSS JOIN LATERAL aclexplode(r.relacl) e
    WHERE r.relacl IS NOT NULL
    UNION ALL
    SELECT format('%s.%s|grantor=%s|grantee=%s|%s|grantable=%s',
                  r.relname, a.attname, e.grantor::regrole, e.grantee::regrole, e.privilege_type, e.is_grantable)
    FROM arel r
    JOIN pg_attribute a ON a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL
    CROSS JOIN LATERAL aclexplode(a.attacl) e
),
-- Triggers and functions in public and analytics (reported only when public.app_users exists).
-- A trigger line carries its enabled state (tgenabled: O origin, D disabled, R replica, A always)
-- and the full definition; a function line carries owner, attributes and a SHA-256 of the exact
-- pg_get_functiondef text (so one changed character in a body changes the line), and one more
-- line per ACL entry. Aggregates are not hashed (pg_get_functiondef does not accept them); they
-- are still counted by 'objects'.
r_triggers AS (
    SELECT format('trigger|%s.%s|%s|enabled=%s|%s', n.nspname, c.relname, t.tgname, t.tgenabled,
                  regexp_replace(pg_get_triggerdef(t.oid), '\s+', ' ', 'g')) AS line
    FROM pg_trigger t
    JOIN pg_class c ON c.oid = t.tgrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE NOT t.tgisinternal AND n.nspname IN ('public', 'analytics')
),
r_functions AS (
    SELECT format('function|%s.%s(%s)|owner=%s|language=%s|kind=%s|security_definer=%s|volatility=%s|strict=%s|leakproof=%s|parallel=%s|config=%s|acl_is_default=%s|definition_sha256=%s',
                  n.nspname, p.proname, pg_get_function_identity_arguments(p.oid), p.proowner::regrole, l.lanname,
                  p.prokind, p.prosecdef, p.provolatile, p.proisstrict, p.proleakproof, p.proparallel,
                  coalesce(p.proconfig::text, ''), p.proacl IS NULL,
                  encode(sha256(convert_to(pg_get_functiondef(p.oid), 'UTF8')), 'hex')) AS line
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    JOIN pg_language l ON l.oid = p.prolang
    WHERE n.nspname IN ('public', 'analytics') AND p.prokind <> 'a'
    UNION ALL
    SELECT format('function_acl|%s.%s(%s)|grantor=%s|grantee=%s|%s|grantable=%s',
                  n.nspname, p.proname, pg_get_function_identity_arguments(p.oid),
                  e.grantor::regrole, e.grantee::regrole, e.privilege_type, e.is_grantable)
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    CROSS JOIN LATERAL aclexplode(p.proacl) e
    WHERE n.nspname IN ('public', 'analytics') AND p.prokind <> 'a' AND p.proacl IS NOT NULL
)
SELECT jsonb_build_object(
    'tables', jsonb_strip_nulls(jsonb_build_object(
        'items', jsonb_build_object('rows', (SELECT n FROM items_h), 'sha256', (SELECT h FROM items_h)),
        'stock_movements', jsonb_build_object('rows', (SELECT n FROM movements_h), 'sha256', (SELECT h FROM movements_h),
            'original_columns_sha256', nullif(:'movements_original_sha256', 'null')),
        'learning_notes', :'notes_json'::jsonb,
        'schema_migrations', :'migrations_json'::jsonb,
        'app_users', :'users_json'::jsonb,
        'app_user_oidc_identities', :'oidc_identities_json'::jsonb,
        'org_access_sync_state', :'org_access_sync_state_json'::jsonb
    )),
    'invariants', jsonb_build_object(
        'items_where_quantity_differs_from_movement_sum',
            (SELECT count(*) FROM public.items i
             WHERE i.quantity <> coalesce((SELECT sum(m.change) FROM public.stock_movements m WHERE m.item_id = i.id), 0)),
        'items_total_quantity', (SELECT coalesce(sum(quantity), 0) FROM public.items),
        'movements_total_change', (SELECT coalesce(sum(change), 0) FROM public.stock_movements)
    ) || :'actor_json'::jsonb,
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
    ) || CASE WHEN :'has_analytics'::boolean THEN jsonb_build_object(
        'analytics_objects', (SELECT coalesce(jsonb_agg(line ORDER BY line COLLATE "C"), '[]'::jsonb) FROM a_objects),
        'analytics_columns', (SELECT coalesce(jsonb_agg(line ORDER BY line COLLATE "C"), '[]'::jsonb) FROM a_cols),
        'analytics_view_definitions', (SELECT coalesce(jsonb_agg(line ORDER BY line COLLATE "C"), '[]'::jsonb) FROM a_viewdef),
        'analytics_privileges', (SELECT coalesce(jsonb_agg(line ORDER BY line COLLATE "C"), '[]'::jsonb) FROM a_privs)
    ) ELSE '{}'::jsonb END
      || CASE WHEN :'has_users'::boolean THEN jsonb_build_object(
        'routine_definitions', (SELECT coalesce(jsonb_agg(line ORDER BY line COLLATE "C"), '[]'::jsonb)
                                FROM (SELECT line FROM r_triggers UNION ALL SELECT line FROM r_functions) r)
    ) ELSE '{}'::jsonb END,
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
            (SELECT coalesce(jsonb_agg(x ORDER BY x COLLATE "C"), '[]'::jsonb)
             FROM (SELECT relname AS x FROM rel
                   WHERE relkind IN ('r', 'p')
                     AND relname NOT IN ('items', 'stock_movements', 'learning_notes', 'schema_migrations',
                                         'app_users', 'app_user_oidc_identities', 'org_access_sync_state',
                                         'auth_sessions', 'auth_login_throttle', 'auth_oidc_states',
                                         'auth_account_invites', 'auth_action_tokens', 'auth_action_throttle')
                   UNION ALL
                   SELECT 'analytics.' || relname FROM arel WHERE relkind <> 'v') u),
        'schemas_not_covered',
            (SELECT coalesce(jsonb_agg(nspname ORDER BY nspname COLLATE "C"), '[]'::jsonb)
             FROM pg_namespace
             WHERE nspname NOT LIKE 'pg\_%' AND nspname NOT IN ('information_schema', 'public', 'analytics'))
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
