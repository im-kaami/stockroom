<#
.SYNOPSIS
Loads a deterministic sample catalogue (1800 items, simulated stock history) into the Compose database.

.DESCRIPTION
Dry run is the default: it reads the database (read-only), generates the catalogue, checks every
refusal condition and prints the plan. Nothing is written, not even a file. Pass -Apply to import.

What -Apply does, in this order (any failure stops the run before the next step):
  1. Preflight (read-only): schema version 4 or later, no item whose SKU starts with SMP (any case),
     no movement whose reason starts "Simulated history; imported by sample-import", and the importer
     account either absent or already valid (disabled, role viewer, the expected display name).
  2. Backup-Database.ps1 and Test-DatabaseRestore.ps1 (strict restore drill, in a throwaway isolated
     container). Both must pass before anything is written. The backup manifest's hashes of the
     original items and movements must equal the database as it is now.
  3. The importer account 'sample-import' is created with scripts/Manage-Users.ps1 (role viewer, random
     secret passed through a process environment variable, never printed or stored), then disabled.
     An existing valid account is reused. Its id and username are what the generated movements carry as
     their actor; no real person is credited. Its created_at is the real creation time.
  4. ONE transaction: lock items and stock_movements (SHARE ROW EXCLUSIVE, bounded lock timeout, so
     readers keep working and writers wait), stage the generated rows in temporary tables, insert items
     and movements as the inventory_app role (the same privileges the application has: no schema change,
     existing ids untouched), then assert before COMMIT that
        - the hashes of the original items and original movement columns equal their values before the
          transaction and equal the verified backup,
        - 1800 new items exist with exactly 1260 in stock, 270 low, 150 out, 120 archived, 150 per category,
        - every new item's quantity equals the sum of its movements, which number 6 to 14, whose running
          balance never drops below zero, with item created_at before the first movement,
        - archived items hold zero, the total balance is non-negative and equals the generated total,
        - every new movement names the importer account (id and username, never NULL) and carries the
          "Simulated history; imported by sample-import [batch ...]" reason, inside the 180 day window.
     Any failed assertion or error rolls the whole transaction back: either everything is imported or
     nothing is.
  5. Read-only verification after the commit, and a local report in the backup directory
     (sample-import-<time>-<id>.json, git-ignored): seed, generator and script hashes, counts, batch tag,
     backup file names and hashes, restore drill report. It holds no secret.

Undoing a committed import is deliberately not scripted. History is append-only: the application cannot
delete movements and this script never DELETEs them. Recovery is a restore of the backup named in the
report (see docs/sample-data-import.md), or a controlled administrator procedure keyed on the batch tag.

The seed fixes every name, cost, quantity and movement. The anchor date (default: today, UTC) fixes the
calendar: movements fall in the 180 days before it, never later than its midnight.

Exit code: 0 success (or a successful dry run), 1 refusal or failure (stderr: REFUSED: or ERROR:).

.PARAMETER ProjectName
Compose project that owns the database. Default cloud-inventory. An isolated test may pass its own.

.PARAMETER BackupDirectory
Where the backup, the restore drill report and the import report are written. Default: backups/.

.PARAMETER Apply
Actually import. Without it the run is a dry run.

.PARAMETER Seed
Generator seed, 1..2147483647. Default 20261119.

.PARAMETER AnchorDate
UTC date yyyy-MM-dd, not in the future. Default: today (UTC).

.PARAMETER ExpectedDatasetSha256
Optional. The dataset hash printed by the reviewed dry run; the run is refused if the generated
catalogue hashes differently.

.PARAMETER LockTimeoutSeconds
How long the transaction waits for the table locks. Default 15.

.PARAMETER StatementTimeoutSeconds
Upper bound for each statement of the transaction. Default 300.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Import-SampleData.ps1 -AnchorDate 2026-11-19

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Import-SampleData.ps1 -AnchorDate 2026-11-19 -ExpectedDatasetSha256 <hash from the dry run> -Apply
#>
[CmdletBinding()]
param(
    [string]$ProjectName = 'cloud-inventory',
    [string]$BackupDirectory,
    [switch]$Apply,
    [int64]$Seed = 20261119,
    [string]$AnchorDate,
    [string]$ExpectedDatasetSha256,
    [ValidateRange(1, 120)][int]$LockTimeoutSeconds = 15,
    [ValidateRange(10, 1800)][int]$StatementTimeoutSeconds = 300
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
# Capture before dot-sourcing: the recovery helpers have their own script-scope $BackupDirectory default.
$requestedBackupDirectory = $BackupDirectory
. (Join-Path $PSScriptRoot 'DatabaseOperations.Common.ps1')
. (Join-Path $PSScriptRoot 'DatabaseRecovery.Common.ps1')
. (Join-Path $PSScriptRoot 'sample-data\SampleCatalog.Generator.ps1')

$ScriptPath = $PSCommandPath
$GeneratorPath = Join-Path $PSScriptRoot 'sample-data\SampleCatalog.Generator.ps1'
$ActorUsername = $script:SampleActorUsername
$ActorDisplayName = $script:SampleActorDisplayName
$ActorRole = $script:SampleActorRole
$ActorSecretVariable = 'SAMPLE_IMPORT_ACCOUNT_SECRET'
$MinimumSchemaVersion = 4

$startedAt = (Get-Date).ToUniversalTime()
$report = [ordered]@{
    tool = 'scripts/Import-SampleData.ps1'; status = 'NOT-STARTED'; startedUtc = $startedAt.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
    project = $ProjectName; apply = [bool]$Apply
}
$reportPath = $null
$secretValue = $null

function Write-Step {
    param([string]$Text)
    Write-Host $Text
}

function New-HexSecretText {
    param([int]$Bytes)
    $buffer = New-Object byte[] $Bytes
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($buffer) } finally { $rng.Dispose() }
    return (-join ($buffer | ForEach-Object { $_.ToString('x2') }))
}

function Stop-Refused {
    param([string]$Message)
    throw "REFUSED: $Message"
}

function Invoke-ReadOnlySql {
    param([Parameter(Mandatory)][string]$ContainerId, [Parameter(Mandatory)][string]$Sql)
    $result = Invoke-AdminPsql -ContainerId $ContainerId -Sql $Sql -ReadOnly
    if ($result.ExitCode -ne 0) { throw (Format-OpsError $result) }
    return $result.StdOut
}

function Get-JsonCount {
    # A count from a parsed JSON object; 0 when that key is absent.
    param($Object, [string]$Name)
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) { return 0 }
    return [int]$property.Value
}

function ConvertFrom-ResultLine {
    param([string]$Text, [string]$Prefix = 'RESULT ')
    $line = @($Text -split "`n" | Where-Object { $_.StartsWith($Prefix) }) | Select-Object -Last 1
    if (-not $line) { return $null }
    return ($line.Substring($Prefix.Length) | ConvertFrom-Json)
}

# The hash formula of scripts/sql/database-fingerprint.sql (items: whole rows; stock_movements: the five
# original columns), with the same session settings, so a value here equals a value in a backup manifest.
$HashSqlPreamble = @'
SET LOCAL TimeZone = 'UTC';
SET LOCAL DateStyle = 'ISO, MDY';
SET LOCAL IntervalStyle = 'postgres';
SET LOCAL extra_float_digits = 1;
'@

$PreflightSql = @'
\set ON_ERROR_STOP on
SELECT 'RESULT ' || json_build_object(
    'schema_version', (SELECT max(version) FROM public.schema_migrations),
    'items', (SELECT count(*) FROM public.items),
    'movements', (SELECT count(*) FROM public.stock_movements),
    'max_item_id', (SELECT coalesce(max(id), 0) FROM public.items),
    'max_movement_id', (SELECT coalesce(max(id), 0) FROM public.stock_movements),
    'smp_items', (SELECT count(*) FROM public.items WHERE upper(sku) LIKE 'SMP%'),
    'simulated_movements', (SELECT count(*) FROM public.stock_movements WHERE reason LIKE 'Simulated history; imported by sample-import%'),
    'app_role_exists', EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_app'),
    'admin_is_superuser', (SELECT rolsuper FROM pg_roles WHERE rolname = current_user),
    'actor', (SELECT row_to_json(u) FROM (SELECT id, username, display_name, role, disabled FROM public.app_users WHERE username = '{{ACTOR_USERNAME}}') u)
)::text;
'@

$PostCommitSql = @'
BEGIN;
{{HASH_PREAMBLE}}
SELECT 'RESULT ' || jsonb_build_object(
    'items_total', (SELECT count(*) FROM public.items),
    'movements_total', (SELECT count(*) FROM public.stock_movements),
    'new_items', (SELECT count(*) FROM public.items WHERE upper(sku) LIKE 'SMP%'),
    'new_movements', (SELECT count(*) FROM public.stock_movements m JOIN public.items i ON i.id = m.item_id WHERE upper(i.sku) LIKE 'SMP%'),
    'tagged_movements', (SELECT count(*) FROM public.stock_movements WHERE reason LIKE '{{REASON_PREFIX}}: %'),
    'new_quantity_total', (SELECT coalesce(sum(quantity), 0) FROM public.items WHERE upper(sku) LIKE 'SMP%'),
    'new_change_total', (SELECT coalesce(sum(m.change), 0) FROM public.stock_movements m JOIN public.items i ON i.id = m.item_id WHERE upper(i.sku) LIKE 'SMP%'),
    'new_quantity_mismatches', (SELECT count(*) FROM public.items i WHERE upper(i.sku) LIKE 'SMP%' AND i.quantity <> coalesce((SELECT sum(m.change) FROM public.stock_movements m WHERE m.item_id = i.id), 0)),
    'all_quantity_mismatches', (SELECT count(*) FROM public.items i WHERE i.quantity <> coalesce((SELECT sum(m.change) FROM public.stock_movements m WHERE m.item_id = i.id), 0)),
    'null_actor_new_movements', (SELECT count(*) FROM public.stock_movements m JOIN public.items i ON i.id = m.item_id WHERE upper(i.sku) LIKE 'SMP%' AND (m.actor_user_id IS NULL OR m.actor_username IS NULL)),
    'states', (SELECT coalesce(jsonb_object_agg(s, n), '{}'::jsonb) FROM (SELECT CASE WHEN archived THEN 'archived' WHEN quantity = 0 THEN 'out' WHEN quantity <= minimum_stock THEN 'low' ELSE 'in' END AS s, count(*) AS n FROM public.items WHERE upper(sku) LIKE 'SMP%' GROUP BY 1) q),
    'items_rows', (SELECT count(*) FROM public.items t WHERE t.id <= {{MAX_ITEM_ID}}),
    'items_sha256', (SELECT encode(sha256(convert_to(coalesce(string_agg(t::text, E'\n' ORDER BY t.id), ''), 'UTF8')), 'hex') FROM public.items t WHERE t.id <= {{MAX_ITEM_ID}}),
    'movements_rows', (SELECT count(*) FROM public.stock_movements t WHERE t.id <= {{MAX_MOVEMENT_ID}}),
    'movements_sha256', (SELECT encode(sha256(convert_to(coalesce(string_agg(ROW(t.id, t.item_id, t.change, t.reason, t.created_at)::text, E'\n' ORDER BY t.id), ''), 'UTF8')), 'hex') FROM public.stock_movements t WHERE t.id <= {{MAX_MOVEMENT_ID}}),
    'first_new_item_id', (SELECT min(id) FROM public.items WHERE upper(sku) LIKE 'SMP%'),
    'first_new_movement_id', (SELECT min(m.id) FROM public.stock_movements m JOIN public.items i ON i.id = m.item_id WHERE upper(i.sku) LIKE 'SMP%')
)::text;
COMMIT;
'@

# ---- the import transaction -----------------------------------------------------------------
# Placeholders {{NAME}} are replaced with values this script has validated (digits, hex, fixed words).
# $pre$ and $post$ are dollar-quote tags, not PowerShell variables: the here-strings are single-quoted.
$TransactionSqlHead = @'
\set ON_ERROR_STOP on
\set VERBOSITY terse
BEGIN;
SET LOCAL lock_timeout = '{{LOCK_TIMEOUT}}s';
SET LOCAL statement_timeout = '{{STATEMENT_TIMEOUT}}s';
SET LOCAL idle_in_transaction_session_timeout = '900s';
SET LOCAL client_min_messages = warning;
{{HASH_PREAMBLE}}
-- Readers keep working; every other writer waits until COMMIT or ROLLBACK (or this lock times out).
LOCK TABLE public.items, public.stock_movements IN SHARE ROW EXCLUSIVE MODE;

DO $pre$
DECLARE
    v_actor record;
    v_items_rows bigint; v_items_sha text; v_max_item bigint;
    v_mov_rows bigint; v_mov_sha text; v_max_mov bigint;
BEGIN
    SELECT id, username, display_name, role, disabled INTO v_actor FROM public.app_users WHERE username = '{{ACTOR_USERNAME}}' FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: the importer account {{ACTOR_USERNAME}} does not exist'; END IF;
    IF NOT v_actor.disabled OR v_actor.role <> '{{ACTOR_ROLE}}' OR v_actor.display_name <> '{{ACTOR_DISPLAY}}' THEN
        RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: the importer account is not disabled with role {{ACTOR_ROLE}} and the expected display name';
    END IF;
    PERFORM set_config('sample.actor_id', v_actor.id::text, true);
    IF EXISTS (SELECT 1 FROM public.items WHERE upper(sku) LIKE 'SMP%') THEN
        RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: items with an SMP prefix already exist';
    END IF;
    IF EXISTS (SELECT 1 FROM public.stock_movements WHERE reason LIKE 'Simulated history; imported by sample-import%') THEN
        RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: simulated sample-import movements already exist';
    END IF;
    SELECT count(*), coalesce(max(t.id), 0), encode(sha256(convert_to(coalesce(string_agg(t::text, E'\n' ORDER BY t.id), ''), 'UTF8')), 'hex')
      INTO v_items_rows, v_max_item, v_items_sha FROM public.items t;
    SELECT count(*), coalesce(max(t.id), 0), encode(sha256(convert_to(coalesce(string_agg(ROW(t.id, t.item_id, t.change, t.reason, t.created_at)::text, E'\n' ORDER BY t.id), ''), 'UTF8')), 'hex')
      INTO v_mov_rows, v_max_mov, v_mov_sha FROM public.stock_movements t;
    IF v_items_rows <> {{EXPECT_ITEMS_ROWS}} OR v_items_sha <> '{{EXPECT_ITEMS_SHA}}' THEN
        RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: the items table differs from the verified backup (rows %, hash %)', v_items_rows, v_items_sha;
    END IF;
    IF v_mov_rows <> {{EXPECT_MOVEMENTS_ROWS}} OR v_mov_sha <> '{{EXPECT_MOVEMENTS_SHA}}' THEN
        RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: stock_movements differs from the verified backup (rows %, hash %)', v_mov_rows, v_mov_sha;
    END IF;
    PERFORM set_config('sample.pre_items_rows', v_items_rows::text, true);
    PERFORM set_config('sample.pre_items_sha', v_items_sha, true);
    PERFORM set_config('sample.pre_max_item', v_max_item::text, true);
    PERFORM set_config('sample.pre_mov_rows', v_mov_rows::text, true);
    PERFORM set_config('sample.pre_mov_sha', v_mov_sha, true);
    PERFORM set_config('sample.pre_max_mov', v_max_mov::text, true);
END
$pre$;

CREATE TEMP TABLE sample_stage_items (
    seq integer PRIMARY KEY, sku varchar(64) NOT NULL, name varchar(200) NOT NULL, quantity integer NOT NULL,
    minimum_stock integer NOT NULL, unit_cost numeric(12,2) NOT NULL, archived boolean NOT NULL,
    created_at timestamptz NOT NULL, category text NOT NULL, state text NOT NULL
) ON COMMIT DROP;
COPY sample_stage_items (seq, sku, name, quantity, minimum_stock, unit_cost, archived, created_at, category, state) FROM STDIN;
'@

$TransactionSqlMiddle = @'
CREATE TEMP TABLE sample_stage_movements (
    item_seq integer NOT NULL, move_seq integer NOT NULL, change integer NOT NULL, reason varchar(500) NOT NULL,
    created_at timestamptz NOT NULL, PRIMARY KEY (item_seq, move_seq)
) ON COMMIT DROP;
COPY sample_stage_movements (item_seq, move_seq, change, reason, created_at) FROM STDIN;
'@

$TransactionSqlTail = @'
DO $stage$
DECLARE v_items bigint; v_qty bigint; v_moves bigint; v_change bigint;
BEGIN
    SELECT count(*), coalesce(sum(quantity), 0) INTO v_items, v_qty FROM sample_stage_items;
    SELECT count(*), coalesce(sum(change), 0) INTO v_moves, v_change FROM sample_stage_movements;
    IF v_items <> {{ITEM_COUNT}} OR v_qty <> {{TOTAL_QUANTITY}} OR v_moves <> {{MOVEMENT_COUNT}} OR v_change <> {{TOTAL_QUANTITY}} THEN
        RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: the staged rows differ from the generated catalogue (items %, quantity %, movements %, change %)', v_items, v_qty, v_moves, v_change;
    END IF;
END
$stage$;

GRANT SELECT ON sample_stage_items, sample_stage_movements TO inventory_app;

-- From here the inserts run with exactly the privileges of the application's own role.
SET LOCAL ROLE inventory_app;
INSERT INTO public.items (sku, name, quantity, minimum_stock, unit_cost, archived, created_at, cost_currency, fx_snapshot)
SELECT sku, name, quantity, minimum_stock, unit_cost, archived, created_at, 'USD', NULL
FROM sample_stage_items ORDER BY seq;
INSERT INTO public.stock_movements (item_id, change, reason, created_at, actor_user_id, actor_username)
SELECT i.id, m.change, m.reason, m.created_at, current_setting('sample.actor_id')::bigint, '{{ACTOR_USERNAME}}'
FROM sample_stage_movements m
JOIN sample_stage_items s ON s.seq = m.item_seq
JOIN public.items i ON i.sku = s.sku
ORDER BY m.created_at, m.item_seq, m.move_seq;
RESET ROLE;

DO $post$
DECLARE
    v_n bigint; v_a bigint; v_b bigint; v_c bigint; v_d bigint; v_e bigint; v_f bigint; v_g bigint;
    v_sha text;
    v_actor bigint := current_setting('sample.actor_id')::bigint;
    v_anchor timestamptz := '{{ANCHOR}}'::timestamptz;
BEGIN
    -- 1. The original rows are byte-for-byte what they were, and equal the verified backup.
    SELECT count(*), encode(sha256(convert_to(coalesce(string_agg(t::text, E'\n' ORDER BY t.id), ''), 'UTF8')), 'hex')
      INTO v_n, v_sha FROM public.items t WHERE t.id <= current_setting('sample.pre_max_item')::bigint;
    IF v_n <> current_setting('sample.pre_items_rows')::bigint OR v_sha <> current_setting('sample.pre_items_sha') THEN
        RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: original items changed (rows %, hash %)', v_n, v_sha;
    END IF;
    SELECT count(*), encode(sha256(convert_to(coalesce(string_agg(ROW(t.id, t.item_id, t.change, t.reason, t.created_at)::text, E'\n' ORDER BY t.id), ''), 'UTF8')), 'hex')
      INTO v_n, v_sha FROM public.stock_movements t WHERE t.id <= current_setting('sample.pre_max_mov')::bigint;
    IF v_n <> current_setting('sample.pre_mov_rows')::bigint OR v_sha <> current_setting('sample.pre_mov_sha') THEN
        RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: original movements changed (rows %, hash %)', v_n, v_sha;
    END IF;
    SELECT count(*) INTO v_n FROM public.items;
    IF v_n <> current_setting('sample.pre_items_rows')::bigint + {{ITEM_COUNT}} THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: unexpected items row count %', v_n; END IF;
    SELECT count(*) INTO v_n FROM public.stock_movements;
    IF v_n <> current_setting('sample.pre_mov_rows')::bigint + {{MOVEMENT_COUNT}} THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: unexpected movements row count %', v_n; END IF;

    -- 2. The new items: count, SKU shape, exact states, archived at zero, USD without an exchange snapshot.
    SELECT count(*),
           count(*) FILTER (WHERE archived AND quantity = 0),
           count(*) FILTER (WHERE NOT archived AND quantity = 0),
           count(*) FILTER (WHERE NOT archived AND quantity > 0 AND quantity <= minimum_stock),
           count(*) FILTER (WHERE NOT archived AND quantity > minimum_stock),
           count(*) FILTER (WHERE archived AND quantity <> 0),
           count(*) FILTER (WHERE sku !~ '^SMP-[A-Z]{3}-[0-9]{5}$' OR id <= current_setting('sample.pre_max_item')::bigint
                              OR cost_currency IS DISTINCT FROM 'USD' OR fx_snapshot IS NOT NULL OR unit_cost <= 0),
           coalesce(sum(quantity), 0)
      INTO v_n, v_a, v_b, v_c, v_d, v_e, v_f, v_g
      FROM public.items WHERE upper(sku) LIKE 'SMP%';
    IF v_n <> {{ITEM_COUNT}} THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: % new items instead of {{ITEM_COUNT}}', v_n; END IF;
    IF v_a <> {{N_ARCHIVED}} OR v_b <> {{N_OUT}} OR v_c <> {{N_LOW}} OR v_d <> {{N_IN}} THEN
        RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: states archived/out/low/in are %/%/%/% instead of {{N_ARCHIVED}}/{{N_OUT}}/{{N_LOW}}/{{N_IN}}', v_a, v_b, v_c, v_d;
    END IF;
    IF v_e <> 0 THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: % archived items hold stock', v_e; END IF;
    IF v_f <> 0 THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: % new items have a bad SKU, id, currency, exchange snapshot or cost', v_f; END IF;
    IF v_g <> {{TOTAL_QUANTITY}} OR v_g < 0 THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: total balance % instead of {{TOTAL_QUANTITY}}', v_g; END IF;
    SELECT count(*) INTO v_n FROM (SELECT substr(sku, 5, 3) AS c, count(*) AS n FROM public.items WHERE upper(sku) LIKE 'SMP%' GROUP BY 1) g;
    SELECT count(*) INTO v_a FROM (SELECT substr(sku, 5, 3) AS c, count(*) AS n FROM public.items WHERE upper(sku) LIKE 'SMP%' GROUP BY 1) g WHERE n <> {{PER_CATEGORY}};
    IF v_n <> {{CATEGORY_COUNT}} OR v_a <> 0 THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: categories are not {{CATEGORY_COUNT}} x {{PER_CATEGORY}}'; END IF;

    -- 3. Every stored field equals the generated one (nothing a trigger or default could have altered).
    SELECT count(*) INTO v_n
      FROM sample_stage_items s JOIN public.items i ON i.sku = s.sku
     WHERE i.name = s.name AND i.quantity = s.quantity AND i.minimum_stock = s.minimum_stock AND i.unit_cost = s.unit_cost
       AND i.archived = s.archived AND i.created_at = s.created_at
       AND CASE WHEN i.archived THEN 'archived' WHEN i.quantity = 0 THEN 'out' WHEN i.quantity <= i.minimum_stock THEN 'low' ELSE 'in' END = s.state;
    IF v_n <> {{ITEM_COUNT}} THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: only % of {{ITEM_COUNT}} stored items equal the generated ones', v_n; END IF;
    SELECT count(*) INTO v_n
      FROM sample_stage_movements s JOIN sample_stage_items si ON si.seq = s.item_seq JOIN public.items i ON i.sku = si.sku
      JOIN public.stock_movements m ON m.item_id = i.id AND m.created_at = s.created_at AND m.change = s.change AND m.reason = s.reason;
    IF v_n <> {{MOVEMENT_COUNT}} THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: only % of {{MOVEMENT_COUNT}} stored movements equal the generated ones', v_n; END IF;

    -- 4. Movements: totals, running balance, first movement, actor, reason and time window.
    WITH nm AS (
        SELECT m.* FROM public.stock_movements m JOIN public.items i ON i.id = m.item_id WHERE upper(i.sku) LIKE 'SMP%'
    ), run AS (
        SELECT nm.*, sum(nm.change) OVER (PARTITION BY nm.item_id ORDER BY nm.created_at, nm.id) AS balance,
               row_number() OVER (PARTITION BY nm.item_id ORDER BY nm.created_at, nm.id) AS rn
        FROM nm
    )
    SELECT count(*),
           count(*) FILTER (WHERE balance < 0),
           count(*) FILTER (WHERE rn = 1 AND change <= 0),
           count(*) FILTER (WHERE actor_user_id IS DISTINCT FROM v_actor OR actor_username IS DISTINCT FROM '{{ACTOR_USERNAME}}'),
           count(*) FILTER (WHERE reason NOT LIKE '{{REASON_PREFIX}}: %'),
           count(*) FILTER (WHERE created_at >= v_anchor OR created_at < v_anchor - interval '{{WINDOW_DAYS}} days' OR created_at > now()),
           coalesce(sum(change), 0)
      INTO v_n, v_a, v_b, v_c, v_d, v_e, v_g
      FROM run;
    IF v_n <> {{MOVEMENT_COUNT}} THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: % new movements instead of {{MOVEMENT_COUNT}}', v_n; END IF;
    IF v_a <> 0 THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: % movements leave a negative running balance', v_a; END IF;
    IF v_b <> 0 THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: % items do not start with a receipt', v_b; END IF;
    IF v_c <> 0 THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: % new movements lack the importer actor', v_c; END IF;
    IF v_d <> 0 THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: % new movements lack the simulated-history reason', v_d; END IF;
    IF v_e <> 0 THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: % new movements lie outside the {{WINDOW_DAYS}} day window', v_e; END IF;
    IF v_g <> {{TOTAL_QUANTITY}} THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: movements total % instead of {{TOTAL_QUANTITY}}', v_g; END IF;
    SELECT count(*) INTO v_n
      FROM public.items i
     WHERE upper(i.sku) LIKE 'SMP%'
       AND (i.quantity <> coalesce((SELECT sum(m.change) FROM public.stock_movements m WHERE m.item_id = i.id), 0)
            OR (SELECT count(*) FROM public.stock_movements m WHERE m.item_id = i.id) NOT BETWEEN {{MIN_MOVEMENTS}} AND {{MAX_MOVEMENTS}}
            OR i.created_at > (SELECT min(m.created_at) FROM public.stock_movements m WHERE m.item_id = i.id));
    IF v_n <> 0 THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: % new items break quantity = sum of movements, {{MIN_MOVEMENTS}} to {{MAX_MOVEMENTS}} movements, or created_at <= first movement', v_n; END IF;
    SELECT count(*) INTO v_n
      FROM public.items i
     WHERE upper(i.sku) LIKE 'SMP%' AND i.archived
       AND (SELECT m.change FROM public.stock_movements m WHERE m.item_id = i.id ORDER BY m.created_at DESC, m.id DESC LIMIT 1) >= 0;
    IF v_n <> 0 THEN RAISE EXCEPTION 'SAMPLE-IMPORT-ERROR: % archived items do not end with a write-off', v_n; END IF;
END
$post$;

SELECT 'RESULT ' || jsonb_build_object(
    'pre_items_rows', current_setting('sample.pre_items_rows')::bigint, 'pre_items_sha256', current_setting('sample.pre_items_sha'),
    'pre_movements_rows', current_setting('sample.pre_mov_rows')::bigint, 'pre_movements_sha256', current_setting('sample.pre_mov_sha'),
    'pre_max_item_id', current_setting('sample.pre_max_item')::bigint, 'pre_max_movement_id', current_setting('sample.pre_max_mov')::bigint,
    'actor_id', current_setting('sample.actor_id')::bigint,
    'first_new_item_id', (SELECT min(id) FROM public.items WHERE upper(sku) LIKE 'SMP%'),
    'last_new_item_id', (SELECT max(id) FROM public.items WHERE upper(sku) LIKE 'SMP%'),
    'transaction_started', to_char(transaction_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
)::text;
COMMIT;
'@

function Format-SqlTemplate {
    param([Parameter(Mandatory)][string]$Template, [Parameter(Mandatory)][System.Collections.IDictionary]$Values)
    $text = $Template
    foreach ($key in $Values.Keys) { $text = $text.Replace("{{$key}}", [string]$Values[$key]) }
    if ($text -match '\{\{[A-Z_]+\}\}') { throw "Unreplaced placeholder in SQL: $($Matches[0])" }
    return $text
}

function Invoke-ChildScript {
    # Runs another repository script in a new Windows PowerShell process and returns ExitCode, StdOut, StdErr.
    param([Parameter(Mandatory)][string]$Script, [string[]]$Arguments = @())
    $all = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot $Script)) + $Arguments
    Invoke-Native -FilePath (Join-Path $PSHOME 'powershell.exe') -Arguments $all -AllowFailure
}

function Show-Tail {
    param([string]$Text, [int]$Lines = 6)
    $all = @($Text -split "`n" | Where-Object { $_.Trim() })
    foreach ($line in ($all | Select-Object -Last $Lines)) { Write-Host "    $line" }
}

function Get-ImporterAccount {
    param([string]$ContainerId)
    $sql = "SELECT 'RESULT ' || coalesce((SELECT row_to_json(u)::text FROM (SELECT id, username, display_name, role, disabled FROM public.app_users WHERE username = '$ActorUsername') u), 'null');"
    return (ConvertFrom-ResultLine (Invoke-ReadOnlySql -ContainerId $ContainerId -Sql $sql))
}

function Assert-ImporterAccountValid {
    param($Actor)
    if (-not $Actor.disabled) { Stop-Refused "the account '$ActorUsername' exists but is not disabled. Disable it with scripts/Manage-Users.ps1 -Operation Disable -Username $ActorUsername, or investigate who enabled it." }
    if ($Actor.role -cne $ActorRole) { Stop-Refused "the account '$ActorUsername' exists with role '$($Actor.role)', expected '$ActorRole'. It is not this importer's account." }
    if ($Actor.display_name -cne $ActorDisplayName) { Stop-Refused "the account '$ActorUsername' exists with display name '$($Actor.display_name)', expected '$ActorDisplayName'. It is not this importer's account." }
}

function New-ImporterAccount {
    param([string]$ProjectName, [string]$ContainerId)
    $script:secretValue = New-HexSecretText 32
    [Environment]::SetEnvironmentVariable($ActorSecretVariable, $script:secretValue, 'Process')
    try {
        $add = Invoke-ChildScript 'Manage-Users.ps1' @('-Operation', 'Add', '-Username', $ActorUsername, '-DisplayName', $ActorDisplayName, '-Role', $ActorRole, '-PasswordEnvironmentVariable', $ActorSecretVariable, '-ProjectName', $ProjectName)
        if ($add.ExitCode -ne 0) { throw "Creating the importer account failed: $($add.StdErr.Replace($script:secretValue, '***')) $($add.StdOut.Replace($script:secretValue, '***'))" }
        Write-Host "    $(($add.StdOut -split "`n" | Select-Object -Last 1))"
    }
    finally {
        [Environment]::SetEnvironmentVariable($ActorSecretVariable, $null, 'Process')
    }
    $disabled = $false
    for ($attempt = 1; $attempt -le 2 -and -not $disabled; $attempt++) {
        $off = Invoke-ChildScript 'Manage-Users.ps1' @('-Operation', 'Disable', '-Username', $ActorUsername, '-ProjectName', $ProjectName)
        if ($off.ExitCode -eq 0) { $disabled = $true; Write-Host "    $(($off.StdOut -split "`n" | Select-Object -Last 1))" }
    }
    if (-not $disabled) { throw "The importer account was created but could not be disabled. Run: scripts/Manage-Users.ps1 -Operation Disable -Username $ActorUsername -ProjectName $ProjectName" }
}

function Write-ImportReport {
    if (-not $script:reportPath) { return }
    $report.finishedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
    try { Write-Utf8File -Path $script:reportPath -Text ($report | ConvertTo-Json -Depth 8) }
    catch { Write-Host "Could not write the import report: $($_.Exception.Message)" -ForegroundColor Yellow }
}

# ---- main ------------------------------------------------------------------------------------

$exitCode = 1
$transactionStarted = $false
$committed = $false
try {
    Assert-OpsProjectName -ProjectName $ProjectName
    if ($Seed -lt 1 -or $Seed -gt 2147483647) { throw 'Invalid -Seed. Use 1 to 2147483647.' }
    $todayUtc = [datetime]::SpecifyKind([datetime]::UtcNow.Date, [DateTimeKind]::Utc)
    if ($AnchorDate) {
        $parsed = [datetime]::MinValue
        if (-not [datetime]::TryParseExact($AnchorDate, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) { throw 'Invalid -AnchorDate. Use yyyy-MM-dd.' }
        $anchor = [datetime]::SpecifyKind($parsed, [DateTimeKind]::Utc)
    }
    else { $anchor = $todayUtc }
    if ($anchor -gt $todayUtc) { throw "-AnchorDate $($anchor.ToString('yyyy-MM-dd')) is in the future (UTC today is $($todayUtc.ToString('yyyy-MM-dd')))." }
    if ($ExpectedDatasetSha256 -and $ExpectedDatasetSha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw '-ExpectedDatasetSha256 must be 64 lowercase hex characters.' }
    Set-RecoverySource -BackupDirectory $requestedBackupDirectory
    $backupDirectory = $script:BackupDirectory

    $mode = 'DRY RUN'; if ($Apply) { $mode = 'APPLY' }
    Write-Step "Sample catalogue import [$mode] project '$ProjectName'"
    $null = Invoke-NativeProcess -FilePath 'docker' -Arguments @('version', '--format', '{{.Server.Version}}')
    $database = Get-ProjectContainer -ProjectName $ProjectName -Service 'db'

    # ---- 1. generate -------------------------------------------------------------------------
    Write-Step '1. Generate the catalogue (deterministic)'
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $catalog = New-SampleCatalog -Seed $Seed -AnchorUtc $anchor
    $generatorHash = Get-FileSha256 $GeneratorPath
    $scriptHash = Get-FileSha256 $ScriptPath
    $counts = $catalog.StateCounts
    $problems = @()
    if ($catalog.ItemCount -ne $script:SampleItemCount) { $problems += "item count $($catalog.ItemCount)" }
    foreach ($state in $script:SampleStateCounts.Keys) { if ($counts[$state] -ne $script:SampleStateCounts[$state]) { $problems += "state $state = $($counts[$state])" } }
    if ($problems.Count -gt 0) { throw "The generator output is not the specified catalogue: $($problems -join '; ')" }
    if ($ExpectedDatasetSha256 -and $ExpectedDatasetSha256 -cne $catalog.DatasetSha256) {
        Stop-Refused "the generated dataset hash is $($catalog.DatasetSha256), not the reviewed $ExpectedDatasetSha256. Seed, anchor date or generator changed since the dry run."
    }
    $minTime = ($catalog.Movements | Measure-Object -Property CreatedAtUtc -Minimum).Minimum
    $maxTime = ($catalog.Movements | Measure-Object -Property CreatedAtUtc -Maximum).Maximum
    Write-Host ("  {0} items, {1} movements in {2:N1}s. Seed {3}, anchor {4}, batch tag {5}" -f $catalog.ItemCount, $catalog.MovementCount, $timer.Elapsed.TotalSeconds, $Seed, $anchor.ToString('yyyy-MM-dd'), $catalog.BatchTag)
    Write-Host ("  states: in stock {0}, low {1}, out of stock {2}, archived {3}; total quantity {4}" -f $counts['in'], $counts['low'], $counts['out'], $counts['archived'], $catalog.TotalQuantity)
    Write-Host ("  movements dated {0:yyyy-MM-dd HH:mm} to {1:yyyy-MM-dd HH:mm} UTC; dataset sha256 {2}" -f $minTime, $maxTime, $catalog.DatasetSha256)
    Write-Host ("  categories: " + (($catalog.Items | Group-Object CategoryCode | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '))
    $today = [datetime]::UtcNow.Date
    if (($today - $anchor.Date).TotalDays -gt 1) { Write-Host "  NOTE: the anchor date is $([int]($today - $anchor.Date).TotalDays) days old; 'last 30 days' reports will see the history shifted accordingly." -ForegroundColor Yellow }
    $report.generator = [ordered]@{
        version = $catalog.Generator; seed = $Seed; anchorDate = $anchor.ToString('yyyy-MM-dd'); batchTag = $catalog.BatchTag
        generatorSha256 = $generatorHash; importScriptSha256 = $scriptHash; datasetSha256 = $catalog.DatasetSha256
        items = $catalog.ItemCount; movements = $catalog.MovementCount; totalQuantity = $catalog.TotalQuantity
        states = [ordered]@{ in = $counts['in']; low = $counts['low']; out = $counts['out']; archived = $counts['archived'] }
    }

    # ---- 2. preflight ------------------------------------------------------------------------
    Write-Step '2. Preflight (read-only)'
    $pre = ConvertFrom-ResultLine (Invoke-ReadOnlySql -ContainerId $database.Id -Sql (Format-SqlTemplate $PreflightSql @{ ACTOR_USERNAME = $ActorUsername }))
    if ($null -eq $pre) { throw 'The preflight query returned no result.' }
    Write-Host ("  schema version {0}; items {1} (max id {2}); movements {3} (max id {4}); app role present: {5}" -f $pre.schema_version, $pre.items, $pre.max_item_id, $pre.movements, $pre.max_movement_id, $pre.app_role_exists)
    if ($null -eq $pre.schema_version -or [int]$pre.schema_version -lt $MinimumSchemaVersion) { Stop-Refused "the database is at schema version $($pre.schema_version); version $MinimumSchemaVersion or later is required (scripts/Update-Database.ps1 -Apply)." }
    if (-not $pre.app_role_exists -or -not $pre.admin_is_superuser) { Stop-Refused 'the inventory_app role must exist and the admin connection must be able to act as it.' }
    if ([int]$pre.smp_items -gt 0) { Stop-Refused "$($pre.smp_items) item(s) with an SMP SKU prefix already exist. A catalogue was imported before, or the prefix is taken. Nothing was changed." }
    if ([int]$pre.simulated_movements -gt 0) { Stop-Refused "$($pre.simulated_movements) movement(s) with the 'Simulated history; imported by sample-import' reason already exist. Nothing was changed." }
    $actor = $pre.actor
    if ($null -ne $actor) {
        Assert-ImporterAccountValid $actor
        Write-Host "  importer account '$ActorUsername' exists (id $($actor.id)), disabled, role $($actor.role): it will be reused"
    }
    else { Write-Host "  importer account '$ActorUsername' does not exist: it will be created with Manage-Users.ps1 (role $ActorRole), then disabled" }
    $report.preflight = [ordered]@{ items = [int]$pre.items; movements = [int]$pre.movements; maxItemId = [long]$pre.max_item_id; maxMovementId = [long]$pre.max_movement_id; schemaVersion = [int]$pre.schema_version }

    if (-not $Apply) {
        Write-Host ''
        Write-Host 'DRY RUN complete: nothing was changed. Every refusal condition passed.' -ForegroundColor Green
        Write-Host "To import, run the same command with -Apply (add -ExpectedDatasetSha256 $($catalog.DatasetSha256) to pin this exact dataset)."
        $exitCode = 0
    }
    else {
        $reportPath = Join-Path $backupDirectory ("sample-import-{0}.json" -f (New-RunSuffix))
        $report.status = 'STARTED'

        # ---- 3. backup and strict restore drill ---------------------------------------------
        Write-Step '3. Backup and strict restore drill (must both pass before anything is written)'
        New-Item -ItemType Directory -Path $backupDirectory -Force | Out-Null
        $childArguments = @('-ProjectName', $ProjectName, '-BackupDirectory', $backupDirectory)
        $backup = Invoke-ChildScript 'Backup-Database.ps1' $childArguments
        Show-Tail $backup.StdOut 8
        if ($backup.ExitCode -ne 0) { throw "Backup-Database.ps1 failed (exit $($backup.ExitCode)). Nothing was changed." }
        $dumpMatch = [regex]::Match($backup.StdOut, '(?m)^\s*Dump:\s+(.+?)\s*$')
        if (-not $dumpMatch.Success) { throw 'Backup-Database.ps1 did not report the dump path.' }
        $dumpPath = $dumpMatch.Groups[1].Value
        $manifestFile = [IO.Path]::ChangeExtension($dumpPath, '.manifest.json')
        if (-not (Test-Path -LiteralPath $dumpPath) -or -not (Test-Path -LiteralPath $manifestFile)) { throw "The backup files are missing: $dumpPath" }
        $manifest = Get-Content -LiteralPath $manifestFile -Raw | ConvertFrom-Json
        $report.backup = [ordered]@{ dump = $dumpPath; manifest = $manifestFile; dumpSha256 = [string]$manifest.dump.sha256; sizeBytes = [int64]$manifest.dump.sizeBytes }
        $drill = Invoke-ChildScript 'Test-DatabaseRestore.ps1' (@('-BackupPath', $dumpPath) + $childArguments)
        Show-Tail $drill.StdOut 5
        if ($drill.ExitCode -ne 0 -or $drill.StdOut -notmatch 'RESTORE DRILL PASSED') { throw "The strict restore drill did not pass (exit $($drill.ExitCode)). Nothing was changed; the backup is $dumpPath" }
        $drillReport = [regex]::Match($drill.StdOut, '(?m)^\s*Report:\s+(.+?)\s*$')
        $report.backup.restoreDrill = 'PASSED'
        if ($drillReport.Success) { $report.backup.restoreDrillReport = $drillReport.Groups[1].Value }
        $fingerprint = $manifest.sourceFingerprint
        $backupItemsRows = [int]$fingerprint.tables.items.rows
        $backupItemsSha = [string]$fingerprint.tables.items.sha256
        $movementTable = $fingerprint.tables.stock_movements
        $backupMovementsRows = [int]$movementTable.rows
        $backupMovementsSha = [string]$movementTable.PSObject.Properties['original_columns_sha256'].Value
        foreach ($hash in @($backupItemsSha, $backupMovementsSha)) { if ($hash -cnotmatch '\A[0-9a-f]{64}\z') { throw 'The backup manifest does not hold the expected row hashes.' } }
        if ($backupItemsRows -ne [int]$pre.items -or $backupMovementsRows -ne [int]$pre.movements) {
            throw "The database changed between the preflight and the backup (items $($pre.items) vs $backupItemsRows, movements $($pre.movements) vs $backupMovementsRows). Nothing was changed; run again."
        }
        Write-Host "  restore point: $dumpPath"

        # ---- 4. importer account ----------------------------------------------------------
        Write-Step '4. Importer account'
        $accountCreated = $false
        if ($null -eq $actor) {
            New-ImporterAccount -ProjectName $ProjectName -ContainerId $database.Id
            $accountCreated = $true
        }
        $actor = Get-ImporterAccount -ContainerId $database.Id
        if ($null -eq $actor) { throw "The importer account '$ActorUsername' does not exist after creation." }
        Assert-ImporterAccountValid $actor
        Write-Host "  '$ActorUsername' id $($actor.id), role $($actor.role), disabled"
        $report.account = [ordered]@{ username = $ActorUsername; id = [long]$actor.id; role = [string]$actor.role; displayName = [string]$actor.display_name; disabled = [bool]$actor.disabled; createdByThisRun = $accountCreated }

        # ---- 5. transaction ----------------------------------------------------------------
        Write-Step '5. Import transaction (locks, staging, inserts as inventory_app, assertions, commit)'
        $values = [ordered]@{
            LOCK_TIMEOUT = $LockTimeoutSeconds; STATEMENT_TIMEOUT = $StatementTimeoutSeconds; HASH_PREAMBLE = $HashSqlPreamble
            ACTOR_USERNAME = $ActorUsername; ACTOR_ROLE = $ActorRole; ACTOR_DISPLAY = $ActorDisplayName
            EXPECT_ITEMS_ROWS = $backupItemsRows; EXPECT_ITEMS_SHA = $backupItemsSha
            EXPECT_MOVEMENTS_ROWS = $backupMovementsRows; EXPECT_MOVEMENTS_SHA = $backupMovementsSha
            ITEM_COUNT = $catalog.ItemCount; MOVEMENT_COUNT = $catalog.MovementCount; TOTAL_QUANTITY = $catalog.TotalQuantity
            N_IN = $counts['in']; N_LOW = $counts['low']; N_OUT = $counts['out']; N_ARCHIVED = $counts['archived']
            CATEGORY_COUNT = $script:SampleCategoryCount; PER_CATEGORY = $script:SampleItemsPerCategory
            MIN_MOVEMENTS = $script:SampleMinMovements; MAX_MOVEMENTS = $script:SampleMaxMovements; WINDOW_DAYS = $script:SampleWindowDays
            ANCHOR = $anchor.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
            REASON_PREFIX = $catalog.ReasonPrefix
        }
        # The only free text that reaches SQL is the reason prefix: it is built from fixed words and the batch tag.
        if ($catalog.ReasonPrefix -cnotmatch "\ASimulated history; imported by sample-import \[batch [a-z0-9-]+\]\z") { throw 'Unexpected characters in the reason prefix.' }
        $sql = (Format-SqlTemplate $TransactionSqlHead $values) + "`n" + (ConvertTo-SampleCopyItems $catalog) + "\.`n" +
            (Format-SqlTemplate $TransactionSqlMiddle $values) + "`n" + (ConvertTo-SampleCopyMovements $catalog) + "\.`n" +
            (Format-SqlTemplate $TransactionSqlTail $values)
        $transactionTimer = [Diagnostics.Stopwatch]::StartNew()
        $transactionStarted = $true
        $result = Invoke-AdminPsql -ContainerId $database.Id -Sql $sql
        $transactionTimer.Stop()
        if ($result.ExitCode -ne 0) {
            $text = $result.StdErr
            $m = [regex]::Match($text, 'SAMPLE-IMPORT-ERROR:\s*([^\r\n]+)')
            if ($m.Success) { throw "The transaction was rolled back: $($m.Groups[1].Value.Trim())" }
            throw "The transaction failed and was rolled back (psql exit $($result.ExitCode)): $((Format-OpsError $result))"
        }
        $txResult = ConvertFrom-ResultLine $result.StdOut
        if ($null -eq $txResult) { throw 'The transaction did not report a result; its outcome is unknown. Check the database before running again.' }
        $committed = $true
        Write-Host ("  committed in {0:N1}s. New item ids {1}..{2}; originals (ids <= {3} / {4}) unchanged" -f $transactionTimer.Elapsed.TotalSeconds, $txResult.first_new_item_id, $txResult.last_new_item_id, $txResult.pre_max_item_id, $txResult.pre_max_movement_id)
        $report.transaction = [ordered]@{ seconds = [math]::Round($transactionTimer.Elapsed.TotalSeconds, 2); preItemsSha256 = $txResult.pre_items_sha256; preMovementsSha256 = $txResult.pre_movements_sha256; firstNewItemId = $txResult.first_new_item_id; lastNewItemId = $txResult.last_new_item_id }
        $report.status = 'COMMITTED'

        # ---- 6. verification after commit ----------------------------------------------------
        Write-Step '6. Verification after commit (read-only)'
        $post = ConvertFrom-ResultLine (Invoke-ReadOnlySql -ContainerId $database.Id -Sql (Format-SqlTemplate $PostCommitSql @{
            HASH_PREAMBLE = $HashSqlPreamble; REASON_PREFIX = $catalog.ReasonPrefix; MAX_ITEM_ID = [long]$pre.max_item_id; MAX_MOVEMENT_ID = [long]$pre.max_movement_id }))
        $checks = [ordered]@{
            'items total' = ([int]$post.items_total -eq [int]$pre.items + $catalog.ItemCount)
            'movements total' = ([int]$post.movements_total -eq [int]$pre.movements + $catalog.MovementCount)
            'new items' = ([int]$post.new_items -eq $catalog.ItemCount)
            'new movements' = (([int]$post.new_movements -eq $catalog.MovementCount) -and ([int]$post.tagged_movements -eq $catalog.MovementCount))
            'balance equals movements' = (([long]$post.new_quantity_total -eq $catalog.TotalQuantity) -and ([long]$post.new_change_total -eq $catalog.TotalQuantity) -and ([int]$post.new_quantity_mismatches -eq 0))
            'no NULL actor' = ([int]$post.null_actor_new_movements -eq 0)
            'states' = (((Get-JsonCount $post.states 'in') -eq $counts['in']) -and ((Get-JsonCount $post.states 'low') -eq $counts['low']) -and ((Get-JsonCount $post.states 'out') -eq $counts['out']) -and ((Get-JsonCount $post.states 'archived') -eq $counts['archived']))
            'original items unchanged' = (([string]$post.items_sha256 -ceq $backupItemsSha) -and ([int]$post.items_rows -eq $backupItemsRows))
            'original movements unchanged' = (([string]$post.movements_sha256 -ceq $backupMovementsSha) -and ([int]$post.movements_rows -eq $backupMovementsRows))
        }
        $failedChecks = @($checks.Keys | Where-Object { -not $checks[$_] })
        foreach ($name in $checks.Keys) { Write-Host ("  [{0}] {1}" -f $(if ($checks[$name]) { 'PASS' } else { 'FAIL' }), $name) }
        $report.verification = [ordered]@{ checks = $checks; allQuantityMismatchesInDatabase = [int]$post.all_quantity_mismatches; newItemIds = "$($post.first_new_item_id)..$($txResult.last_new_item_id)" }
        if ($failedChecks.Count -gt 0) { $report.status = 'COMMITTED-VERIFICATION-FAILED'; throw "Post-commit verification failed: $($failedChecks -join ', '). The import is COMMITTED; restore from $dumpPath if it must be undone." }
        Write-Host ''
        Write-Host 'IMPORT COMPLETE.' -ForegroundColor Green
        Write-Host "  Report:  $reportPath"
        Write-Host "  Restore point (taken and drilled before the import): $dumpPath"
        $exitCode = 0
    }
}
catch {
    $message = $_.Exception.Message
    if ($secretValue) { $message = $message.Replace($secretValue, '***') }
    [Console]::Error.WriteLine($(if ($message.StartsWith('REFUSED:')) { $message } else { "ERROR: $message" }))
    if ($report.status -eq 'STARTED') {
        $report.status = 'FAILED-BEFORE-IMPORT'
        if ($transactionStarted -and -not $committed) {
            # Ask the database what the outcome was; never guess.
            try {
                $probe = ConvertFrom-ResultLine (Invoke-ReadOnlySql -ContainerId (Get-ProjectContainer -ProjectName $ProjectName -Service 'db').Id -Sql "SELECT 'RESULT ' || json_build_object('smp_items', (SELECT count(*) FROM public.items WHERE upper(sku) LIKE 'SMP%'))::text;")
                if ([int]$probe.smp_items -eq 0) { $report.status = 'ROLLED-BACK'; [Console]::Error.WriteLine('The database holds no SMP item: the import did not commit, nothing was imported.') }
                else { $report.status = 'COMMITTED-OUTCOME-UNCERTAIN'; [Console]::Error.WriteLine("The database holds $($probe.smp_items) SMP item(s). Verify before running again.") }
            }
            catch { $report.status = 'OUTCOME-UNKNOWN' }
        }
    }
    $report.error = $message
    $exitCode = 1
}
finally {
    if ($secretValue) { [Environment]::SetEnvironmentVariable($ActorSecretVariable, $null, 'Process') }
    if ($reportPath) { Write-ImportReport; if ($exitCode -ne 0) { Write-Host "Import report: $reportPath" } }
}
exit $exitCode
