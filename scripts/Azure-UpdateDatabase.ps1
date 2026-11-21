<#
.SYNOPSIS
Applies Stockroom's numbered SQL migrations (database/migrations) to an Azure Database
for PostgreSQL 17 Flexible Server using a non-superuser admin account.

.DESCRIPTION
Dry run is the default and changes nothing. Pass -Apply to provision roles and apply
pending migrations.

The whole run executes in ONE remote psql session (strict TLS verify-full by default),
holding a session advisory lock from initial ledger validation through the final
migration. No superuser-only statements (ALTER SYSTEM, SET log_statement, etc.) are
issued, making this script fully compatible with Azure Flexible Server's azure_pg_admin
non-superuser admin role.

Order of events:
  1. inspect connection TLS state via pg_stat_ssl
  2. acquire the migration advisory lock (fail immediately if another run holds it)
  3. validate every applied row in public.schema_migrations against database/migrations
     (exact SHA-256 checksum parity with Update-Database.ps1; fails before any write)
  4. -Apply only: provision or validate inventory_app (LOGIN, non-superuser) and
     inventory_analytics (NOLOGIN, non-superuser), revoke inherited PUBLIC CREATE on
     schema public (so 0003_analytics_views.sql assertions pass cleanly), create
     public.schema_migrations, and grant SELECT on it to inventory_app
  5. -Apply only: run each pending migration in its own transaction coupled to its
     public.schema_migrations INSERT

Exit code: 0 success, 1 any failure (message on stderr).

.PARAMETER DbHost
Azure Database for PostgreSQL Flexible Server FQDN (e.g. myserver.postgres.database.azure.com).

.PARAMETER DbName
Target database name. Default: inventory.

.PARAMETER Port
PostgreSQL TCP port. Default: 5432.

.PARAMETER AdminUser
Flexible Server administrator username (member of azure_pg_admin).

.PARAMETER AdminPassword
Administrator password as SecureString. Falls back to environment variable
AZURE_PG_ADMIN_PASSWORD or an interactive hidden prompt.

.PARAMETER AppUser
Application login role name. Default: inventory_app.

.PARAMETER AppPassword
Application role password as SecureString. Falls back to AZURE_PG_APP_PASSWORD.
Required on -Apply when the application role does not yet exist or when
-RotateAppPassword is specified.

.PARAMETER RotateAppPassword
Rotates the password of an existing application role during -Apply.

.PARAMETER AnalyticsRole
Read-only analytics role name (created NOLOGIN when missing). Default: inventory_analytics.

.PARAMETER SslMode
libpq SSL mode. Default: verify-full.

.PARAMETER SslRootCert
Optional path to a root CA bundle (or 'system').

.PARAMETER MigrationsPath
Folder containing NNNN_*.sql migration files. Default: database/migrations in the repository.

.PARAMETER Apply
Actually change the database. Without -Apply, runs in read-only dry-run mode.

.PARAMETER ClientMode
PostgreSQL client resolution mode: Auto (native PG 17 or Docker postgres:17), Native, or Docker.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Azure-UpdateDatabase.ps1 -DbHost stockroom-pg.postgres.database.azure.com -AdminUser stockroomadmin

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Azure-UpdateDatabase.ps1 -DbHost stockroom-pg.postgres.database.azure.com -AdminUser stockroomadmin -Apply
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$DbHost,
    [string]$DbName = 'inventory',
    [Parameter(Mandatory)][string]$AdminUser,
    [securestring]$AdminPassword,
    [string]$AppUser = 'inventory_app',
    [securestring]$AppPassword,
    [switch]$RotateAppPassword,
    [string]$AnalyticsRole = 'inventory_analytics',
    [ValidateSet('disable', 'allow', 'prefer', 'require', 'verify-ca', 'verify-full')][string]$SslMode = 'verify-full',
    [string]$SslRootCert = '',
    [string]$MigrationsPath,
    [switch]$Apply,
    [int]$Port = 5432,
    [ValidateSet('Auto', 'Native', 'Docker')][string]$ClientMode = 'Auto'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'Azure-Postgres.Common.ps1')

function Get-MigrationSet {
    # Exact parity with scripts/Update-Database.ps1: UTF-8, strip leading BOM, CRLF->LF,
    # reject bare CR, backslash meta-commands, and manual transaction control; SHA-256 hex.
    param([Parameter(Mandatory)][string]$Folder)
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) { throw "Migrations folder not found: $Folder" }
    $files = @(Get-ChildItem -LiteralPath $Folder -File -Filter '*.sql' | Sort-Object Name)
    if ($files.Count -eq 0) { throw "No .sql migration files in $Folder" }
    $strictUtf8 = New-Object Text.UTF8Encoding($false, $true)
    $migrations = @()
    $expected = 1
    foreach ($file in $files) {
        if ($file.Name -cnotmatch '\A(\d{4})_([a-z0-9_]+)\.sql\z') {
            throw "Migration file name '$($file.Name)' must look like 0001_short_name.sql (four digits, lowercase letters, digits, underscores)."
        }
        $version = [int]$Matches[1]
        if ($version -ne $expected) {
            throw "Migration numbering must run 0001, 0002, ... without gaps or duplicates: expected $('{0:D4}' -f $expected) but found $($file.Name)."
        }
        $expected++
        try { $text = $strictUtf8.GetString([IO.File]::ReadAllBytes($file.FullName)) }
        catch { throw "$($file.Name) is not valid UTF-8." }
        $text = $text.TrimStart([char]0xFEFF).Replace("`r`n", "`n")
        if ($text.Contains("`r")) { throw "$($file.Name) contains a bare carriage return; use LF or CRLF line endings." }
        if (-not $text.Trim()) { throw "$($file.Name) is empty." }
        $lineNumber = 0
        foreach ($line in ($text -split "`n")) {
            $lineNumber++
            if ($line -match '^\s*\\') {
                throw "$($file.Name) line ${lineNumber}: psql backslash commands are not allowed in migrations."
            }
            if ($line -match '(?i)^\s*(BEGIN\s*(TRANSACTION|WORK)?\s*;|START\s+TRANSACTION\b|COMMIT\b|ROLLBACK\b|ABORT\s*;|END\s+(TRANSACTION|WORK)\s*;)') {
                throw "$($file.Name) line ${lineNumber}: transaction control is not allowed; the runner wraps each migration in one transaction."
            }
        }
        $hash = Get-AzureTextSha256 -Text $text
        $migrations += [pscustomobject]@{
            Version  = $version
            Label    = '{0:D4}' -f $version
            Name     = [IO.Path]::GetFileNameWithoutExtension($file.Name)
            Checksum = $hash
            Sql      = $text
        }
    }
    return $migrations
}

function ConvertTo-Utf8Hex {
    param([AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    return (-join ((New-Object Text.UTF8Encoding($false)).GetBytes($Text) | ForEach-Object { $_.ToString('x2') }))
}

function Assert-AppPasswordPolicy {
    param([Parameter(Mandatory)][string]$Password)
    if ($Password.Length -lt 12 -or $Password.Length -gt 256) {
        throw 'App password must be between 12 and 256 characters.'
    }
    if ($Password -match '[\x00-\x1F\x7F]') {
        throw 'App password must not contain control characters.'
    }
}

# ---- SQL building blocks (non-superuser Azure Flexible Server compatible) ------------------

$TlsReportSql = @'
SELECT format('TLS ssl=%s version=%s cipher=%s bits=%s',
              coalesce(ssl::text, 'false'),
              coalesce(nullif(version, ''), 'none'),
              coalesce(nullif(cipher, ''), 'none'),
              coalesce(bits::text, '0'))
FROM pg_stat_ssl
WHERE pid = pg_backend_pid();
'@

$LockSql = @'
DO $lock$
BEGIN
    IF NOT pg_try_advisory_lock(hashtextextended('cloud-inventory:schema-migrations', 0)) THEN
        RAISE EXCEPTION 'Another migration run holds the migration lock. Wait for it to finish, then run again. Nothing was changed.';
    END IF;
END
$lock$;
'@

$VerifySql = @'
DO $verify$
DECLARE
    known jsonb := current_setting('inventory.known_migrations')::jsonb;
    ledger record;
    file_entry record;
    later record;
    applied_list text := ',';
    highest integer := 0;
BEGIN
    IF to_regclass('public.schema_migrations') IS NOT NULL THEN
        FOR ledger IN EXECUTE 'SELECT version, name, checksum FROM public.schema_migrations ORDER BY version' LOOP
            SELECT k.version, k.name, k.checksum INTO file_entry
            FROM jsonb_to_recordset(known) AS k(version integer, name text, checksum text)
            WHERE k.version = ledger.version;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'The database has applied migration % (%), which is not in the migrations folder. The database is newer than this code, or a file is missing. Nothing was changed.',
                    lpad(ledger.version::text, 4, '0'), ledger.name;
            END IF;
            IF file_entry.name <> ledger.name OR file_entry.checksum <> ledger.checksum THEN
                RAISE EXCEPTION 'Migration % was changed after it was applied (ledger: % %, file: % %). Applied migrations are immutable: restore the original file and add a new numbered migration. Nothing was changed.',
                    lpad(ledger.version::text, 4, '0'), ledger.name, ledger.checksum, file_entry.name, file_entry.checksum;
            END IF;
            applied_list := applied_list || ledger.version || ',';
            highest := greatest(highest, ledger.version);
        END LOOP;
    END IF;
    FOR later IN
        SELECT k.version FROM jsonb_to_recordset(known) AS k(version integer, name text, checksum text)
        WHERE k.version < highest AND position(',' || k.version || ',' IN applied_list) = 0
        ORDER BY k.version
    LOOP
        RAISE EXCEPTION 'Migration % is not applied but migration % already is. Out-of-order migrations are refused. Nothing was changed.',
            lpad(later.version::text, 4, '0'), lpad(highest::text, 4, '0');
    END LOOP;
    PERFORM set_config('inventory.applied_versions', applied_list, false);
END
$verify$;
'@

function New-AzureDryRunScript {
    param([string]$KnownJson, [string]$AppRoleName, [string]$AnalyticsRoleName, [bool]$RotatePassword)
    $rotateDesc = if ($RotatePassword) { 'exists (password would be rotated)' } else { 'exists (password left unchanged)' }
    @"
\set ON_ERROR_STOP on
\set VERBOSITY terse
SET client_min_messages = warning;
\set known '$KnownJson'
BEGIN TRANSACTION READ ONLY;
$TlsReportSql
$LockSql
SELECT set_config('inventory.known_migrations', :'known', false) AS ignored \gset
$VerifySql
SELECT format('LEDGER %s', CASE WHEN to_regclass('public.schema_migrations') IS NULL THEN 'absent (would be created)' ELSE 'present' END);
SELECT format('PUBLIC_CREATE %s',
              CASE WHEN EXISTS (
                  SELECT 1
                  FROM pg_namespace n
                  CROSS JOIN LATERAL aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) e
                  WHERE n.nspname = 'public' AND e.grantee = 0 AND e.privilege_type = 'CREATE'
              ) THEN 'granted-to-public (would be revoked)' ELSE 'revoked' END);
SELECT format('ROLE $AppRoleName %s', CASE WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$AppRoleName') THEN '$rotateDesc' ELSE 'missing (would be created LOGIN; requires -AppPassword or AZURE_PG_APP_PASSWORD)' END);
SELECT format('ROLE $AnalyticsRoleName %s', CASE WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$AnalyticsRoleName') THEN 'exists (left unchanged)' ELSE 'missing (would be created NOLOGIN)' END);
SELECT format('MIGRATION %s %s', k.name,
       CASE WHEN position(',' || k.version || ',' IN current_setting('inventory.applied_versions')) > 0 THEN 'applied' ELSE 'pending' END)
FROM jsonb_to_recordset(current_setting('inventory.known_migrations')::jsonb) AS k(version integer, name text, checksum text)
ORDER BY k.version;
ROLLBACK;
"@
}

function New-AzureApplyScript {
    param(
        [string]$KnownJson,
        [string]$AppRoleName,
        [string]$AnalyticsRoleName,
        [string]$AppPasswordHex,
        [bool]$RotatePassword,
        $Migrations
    )
    $rotateFlag = if ($RotatePassword) { 'true' } else { 'false' }
    $parts = New-Object Collections.Generic.List[string]
    $parts.Add(@"
\set ON_ERROR_STOP on
\set VERBOSITY terse
SET client_min_messages = warning;
\set known '$KnownJson'
\set app_password_hex '$AppPasswordHex'
$TlsReportSql
SELECT set_config('inventory.known_migrations', :'known', false) AS ignored \gset
$LockSql
$VerifySql
BEGIN;
SELECT set_config('inventory.app_password_hex', :'app_password_hex', true) AS ignored \gset
DO `$prov`$
DECLARE
    app_role text := '$AppRoleName';
    analytics_role text := '$AnalyticsRoleName';
    rotate_pw boolean := $rotateFlag;
    pw_hex text := current_setting('inventory.app_password_hex');
    pw_plain text;
    app_rec pg_roles%ROWTYPE;
BEGIN
    SELECT * INTO app_rec FROM pg_roles WHERE rolname = app_role;
    IF NOT FOUND THEN
        IF length(pw_hex) = 0 THEN
            RAISE EXCEPTION 'Role % does not exist. Supply -AppPassword or set AZURE_PG_APP_PASSWORD before running -Apply.', app_role;
        END IF;
        pw_plain := convert_from(decode(pw_hex, 'hex'), 'UTF8');
        EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L', app_role, pw_plain);
    ELSE
        IF app_rec.rolsuper THEN
            RAISE EXCEPTION 'Application role % must not be a superuser.', app_role;
        END IF;
        IF NOT app_rec.rolcanlogin THEN
            EXECUTE format('ALTER ROLE %I LOGIN', app_role);
        END IF;
        IF rotate_pw THEN
            IF length(pw_hex) = 0 THEN
                RAISE EXCEPTION '-RotateAppPassword was specified, but no app password was provided.';
            END IF;
            pw_plain := convert_from(decode(pw_hex, 'hex'), 'UTF8');
            EXECUTE format('ALTER ROLE %I PASSWORD %L', app_role, pw_plain);
        END IF;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = analytics_role) THEN
        EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', analytics_role);
    END IF;

    -- Ensure PUBLIC cannot create objects in schema public so 0003_analytics_views.sql
    -- privilege self-checks pass cleanly on fresh Azure Flexible Server databases.
    IF EXISTS (
        SELECT 1
        FROM pg_namespace n
        CROSS JOIN LATERAL aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) e
        WHERE n.nspname = 'public' AND e.grantee = 0 AND e.privilege_type = 'CREATE'
    ) THEN
        REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    END IF;
    IF has_schema_privilege(analytics_role, 'public', 'CREATE') THEN
        EXECUTE format('REVOKE CREATE ON SCHEMA public FROM %I', analytics_role);
    END IF;
END
`$prov`$;
CREATE TABLE IF NOT EXISTS public.schema_migrations (
    version integer PRIMARY KEY CHECK (version > 0),
    name text NOT NULL,
    checksum text NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}`$'),
    applied_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
REVOKE ALL ON public.schema_migrations FROM PUBLIC;
REVOKE ALL ON public.schema_migrations FROM "$AppRoleName";
GRANT SELECT ON public.schema_migrations TO "$AppRoleName";
COMMIT;
\unset app_password_hex
"@)

    foreach ($migration in $Migrations) {
        $parts.Add(@"
SELECT EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = $($migration.Version)) AS already \gset
\if :already
\echo MIGRATION $($migration.Name) already-applied
\else
BEGIN;
$($migration.Sql)
INSERT INTO public.schema_migrations (version, name, checksum) VALUES ($($migration.Version), '$($migration.Name)', '$($migration.Checksum)');
COMMIT;
\echo MIGRATION $($migration.Name) applied-now
\endif
"@)
    }
    $parts.Add("SELECT format('SCHEMA_VERSION %s', coalesce(max(version), 0)) FROM public.schema_migrations;")
    return ($parts -join "`n")
}

# ---- main ----------------------------------------------------------------------------------

$exitCode = 0
$adminPlain = $null
$appPlain = $null
$appHex = ''
try {
    Assert-AzurePgHost -DbHost $DbHost
    Assert-AzurePgPort -Port $Port
    Assert-AzurePgIdentifier -Value $DbName -ParameterName 'DbName' -AllowUpperAndHyphen
    Assert-AzurePgIdentifier -Value $AdminUser -ParameterName 'AdminUser' -AllowUpperAndHyphen
    Assert-AzurePgIdentifier -Value $AppUser -ParameterName 'AppUser'
    Assert-AzurePgIdentifier -Value $AnalyticsRole -ParameterName 'AnalyticsRole'
    Assert-AzureSslMode -SslMode $SslMode

    if ($AppUser -cne 'inventory_app' -or $AnalyticsRole -cne 'inventory_analytics') {
        Write-Host "WARNING: Stockroom's immutable migrations 0001-0004 reference 'inventory_app' and 'inventory_analytics' explicitly." -ForegroundColor Yellow
    }

    if (-not $MigrationsPath) { $MigrationsPath = Join-Path (Join-Path $script:AzureRepoRoot 'database') 'migrations' }
    $migrations = @(Get-MigrationSet -Folder $MigrationsPath)

    $adminPlain = Resolve-AzureSecret -SecureValue $AdminPassword -EnvVarName 'AZURE_PG_ADMIN_PASSWORD' -PromptLabel "PostgreSQL admin password for $AdminUser@$DbHost"
    if ($Apply) {
        $appPlain = Resolve-AzureSecret -SecureValue $AppPassword -EnvVarName 'AZURE_PG_APP_PASSWORD' -PromptLabel "Application role password for $AppUser" -AllowEmpty:(-not $RotateAppPassword)
        if (-not [string]::IsNullOrEmpty($appPlain)) {
            Assert-AppPasswordPolicy -Password $appPlain
            $appHex = ConvertTo-Utf8Hex -Text $appPlain
        }
        elseif ($RotateAppPassword) {
            throw '-AppPassword or AZURE_PG_APP_PASSWORD is required when -RotateAppPassword is specified.'
        }
    }

    $conn = New-AzurePgConnection `
        -DbHost $DbHost `
        -Port $Port `
        -DbName $DbName `
        -User $AdminUser `
        -Password $adminPlain `
        -SslMode $SslMode `
        -SslRootCert $SslRootCert `
        -ClientMode $ClientMode `
        -ApplicationName 'stockroom-azure-migrate'

    $mode = if ($Apply) { 'APPLY' } else { 'DRY RUN (read-only)' }
    Write-Host "Target: host=${DbHost}:${Port} database=$DbName admin=$AdminUser sslmode=$SslMode"
    Write-Host "Roles:  app=$AppUser analytics=$AnalyticsRole"
    Write-Host "Mode:   $mode"
    Write-Host "Migrations: $($migrations.Count) file(s) in $MigrationsPath"

    $knownJson = '[' + ((@($migrations | ForEach-Object { '{"version":' + $_.Version + ',"name":"' + $_.Name + '","checksum":"' + $_.Checksum + '"}' })) -join ',') + ']'

    $sessionSql = if ($Apply) {
        New-AzureApplyScript -KnownJson $knownJson -AppRoleName $AppUser -AnalyticsRoleName $AnalyticsRole -AppPasswordHex $appHex -RotatePassword:([bool]$RotateAppPassword) -Migrations $migrations
    }
    else {
        New-AzureDryRunScript -KnownJson $knownJson -AppRoleName $AppUser -AnalyticsRoleName $AnalyticsRole -RotatePassword:([bool]$RotateAppPassword)
    }

    $redact = @($adminPlain, $appPlain, $appHex) | Where-Object { -not [string]::IsNullOrEmpty($_) }
    $result = Invoke-AzurePsql -Connection $conn -Sql $sessionSql -ReadOnly:(-not $Apply) -Redact $redact -AllowFailure

    if ($result.StdOut) { Write-Host $result.StdOut }
    if ($result.ExitCode -ne 0) {
        $msg = Format-AzurePgError -Result $result -Redact $redact
        if ($Apply) {
            $msg += "`nEach migration runs in its own transaction: a failed migration is rolled back while earlier completed migrations remain applied."
        }
        throw $msg
    }

    $tlsLine = @($result.StdOut -split "`n" | Where-Object { $_ -match '^TLS ' }) | Select-Object -Last 1
    if ($tlsLine) {
        Write-Host "Verified $tlsLine"
        if ($SslMode -in @('require', 'verify-ca', 'verify-full') -and $tlsLine -notmatch 'ssl=true') {
            throw "Expected an encrypted TLS connection for -SslMode $SslMode, but pg_stat_ssl reported: $tlsLine"
        }
    }

    if ($Apply) {
        $appliedNow = @($result.StdOut -split "`n" | Where-Object { $_ -match ' applied-now$' }).Count
        $versionLine = @($result.StdOut -split "`n" | Where-Object { $_ -match '^SCHEMA_VERSION ' }) | Select-Object -Last 1
        $schemaVersion = if ($versionLine) { $versionLine.Substring('SCHEMA_VERSION '.Length) } else { 'unknown' }
        Write-Host "APPLY complete: $appliedNow migration(s) applied in this run. Schema version: $schemaVersion."
    }
    else {
        $pending = @($result.StdOut -split "`n" | Where-Object { $_ -match ' pending$' }).Count
        Write-Host "DRY RUN complete: $pending migration(s) pending. No changes were made. Re-run with -Apply to migrate."
    }
}
catch {
    $message = $_.Exception.Message
    foreach ($secret in @($adminPlain, $appPlain, $appHex)) {
        if (-not [string]::IsNullOrEmpty($secret)) { $message = $message.Replace($secret, '***') }
    }
    [Console]::Error.WriteLine("ERROR: $message")
    $exitCode = 1
}
exit $exitCode
