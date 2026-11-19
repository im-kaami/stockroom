<#
.SYNOPSIS
Applies the numbered SQL migrations in database/migrations to the Compose database.

.DESCRIPTION
Dry run is the default and changes nothing. Pass -Apply to change the database.

The whole run uses ONE psql session inside the database container, so the session
advisory lock that serialises runs is held from the first check to the last
migration. Order of events:
  1. take the migration lock (fail at once if another run holds it)
  2. compare every applied ledger row with the files: unknown/future version,
     changed name or checksum, or a pending version below an applied one is an
     error, and nothing has been written yet
  3. -Apply only: provision role inventory_app (create + set password), create role
     inventory_analytics NOLOGIN without a password if it is missing (an existing one is
     never altered), create public.schema_migrations, grant the app SELECT on it and
     nothing else
  4. -Apply only: each pending migration runs in its own transaction together
     with its ledger INSERT, in version order; the first failure stops the run

Migration files: NNNN_snake_case.sql, numbered 0001.. without gaps, UTF-8. The
checksum is SHA-256 of the file with CRLF turned into LF. A file must not contain
transaction control (the runner supplies it) or psql backslash commands.

APP_DB_PASSWORD (32-128 hex characters) is taken from the environment variable of
that name if set. Otherwise only the default project reads it from the repository
.env. It is sent to psql on standard input, never on a command line, and is never
printed.

Exit code: 0 success, 1 any failure (message on stderr).

.PARAMETER ProjectName
Docker Compose project that owns the database. Lowercase letters, digits, '-' and '_'.

.PARAMETER MigrationsPath
Folder of migration files. Default: database/migrations in the repository.

.PARAMETER Apply
Actually change the database. Without it the run is read-only.
#>
[CmdletBinding()]
param(
    [string]$ProjectName = 'cloud-inventory',
    [string]$MigrationsPath,
    [switch]$Apply
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$RepoRoot = Split-Path $PSScriptRoot -Parent
$DefaultProject = 'cloud-inventory'
$DatabaseService = 'db'
$DatabaseName = 'inventory'
$DatabaseAdmin = 'inventory_admin'
$AppRole = 'inventory_app'
$AnalyticsRole = 'inventory_analytics'

function Invoke-Native {
    # Runs a native command; stdout and stderr are captured separately. The caller checks ExitCode.
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$InputText,
        [string[]]$Redact = @()
    )
    # System.Diagnostics.Process keeps Windows PowerShell 5.1 from wrapping native stderr in
    # error records, and lets the input be written as exact UTF-8 bytes (no encoding variable).
    $quoted = foreach ($argument in $Arguments) {
        if ($argument -match '[\s"]' -or $argument -eq '') { '"' + $argument.Replace('"', '\"') + '"' } else { $argument }
    }
    $startInfo = New-Object Diagnostics.ProcessStartInfo
    $startInfo.FileName = $FilePath
    $startInfo.Arguments = ($quoted -join ' ')
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $startInfo
    try {
        try { $null = $process.Start() }
        catch { throw "Cannot start '$FilePath': $($_.Exception.Message)" }
        $outputTask = $process.StandardOutput.ReadToEndAsync()
        $errorTask = $process.StandardError.ReadToEndAsync()
        if ($PSBoundParameters.ContainsKey('InputText')) {
            $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($InputText)
            try { $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length); $process.StandardInput.BaseStream.Flush() }
            catch [IO.IOException] { }  # the process exited early; its exit code explains why
        }
        try { $process.StandardInput.Close() } catch [IO.IOException] { }
        $process.WaitForExit()
        $exitCode = $process.ExitCode
        $standardOutput = $outputTask.Result.Replace("`r`n", "`n").Trim()
        $standardError = $errorTask.Result.Replace("`r`n", "`n").Trim()
    }
    finally { $process.Dispose() }
    foreach ($secret in $Redact) {
        if ($secret) {
            $standardOutput = $standardOutput.Replace($secret, '***')
            $standardError = $standardError.Replace($secret, '***')
        }
    }
    [pscustomobject]@{ ExitCode = $exitCode; StdOut = $standardOutput; StdErr = $standardError }
}

function Assert-ProjectName {
    # \A..\z (not ^..$) so a trailing newline cannot slip through.
    if ($ProjectName -cnotmatch '\A[a-z0-9][a-z0-9_-]{0,62}\z') {
        throw "Invalid -ProjectName. Use 1-63 lowercase letters, digits, '-' or '_', starting with a letter or digit."
    }
}

function Get-MigrationSet {
    # Reads, validates and checksums every migration file. Returns them in version order.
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
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hash = ([BitConverter]::ToString($sha.ComputeHash((New-Object Text.UTF8Encoding($false)).GetBytes($text)))).Replace('-', '').ToLowerInvariant() }
        finally { $sha.Dispose() }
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

function Get-AppPassword {
    $value = $env:APP_DB_PASSWORD
    $source = 'environment variable APP_DB_PASSWORD'
    if (-not $value) {
        if ($ProjectName -ne $DefaultProject) {
            throw "For project '$ProjectName' set the APP_DB_PASSWORD environment variable (32-128 hex characters). Only project '$DefaultProject' reads the repository .env."
        }
        $envFile = Join-Path $RepoRoot '.env'
        if (-not (Test-Path -LiteralPath $envFile -PathType Leaf)) { throw "Set APP_DB_PASSWORD in the environment or in $envFile (a random hexadecimal string)." }
        $line = Get-Content -LiteralPath $envFile | Where-Object { $_ -match '^APP_DB_PASSWORD=' } | Select-Object -Last 1
        if (-not $line) { throw 'Add APP_DB_PASSWORD to .env first (a random hexadecimal string).' }
        $value = $line.Substring('APP_DB_PASSWORD='.Length).Trim()
        if ($value.Length -ge 2 -and (($value[0] -eq '"' -and $value[-1] -eq '"') -or ($value[0] -eq "'" -and $value[-1] -eq "'"))) {
            $value = $value.Substring(1, $value.Length - 2)
        }
        $source = '.env'
    }
    if ($value -notmatch '\A[a-fA-F0-9]{32,128}\z') { throw "APP_DB_PASSWORD (from $source) must contain 32 to 128 hexadecimal characters." }
    return $value
}

function Get-DatabaseContainer {
    # Exactly one running container carrying the exact Compose project and service labels.
    $result = Invoke-Native -FilePath 'docker' -Arguments @(
        'ps', '--no-trunc',
        '--filter', "label=com.docker.compose.project=$ProjectName",
        '--filter', "label=com.docker.compose.service=$DatabaseService",
        '--format', '{{.ID}}|{{.Names}}')
    if ($result.ExitCode -ne 0) { throw "docker ps failed: $($result.StdErr)" }
    $rows = @($result.StdOut -split "`n" | Where-Object { $_.Trim() })
    if ($rows.Count -ne 1) {
        throw "Expected exactly one running '$ProjectName' '$DatabaseService' container, found $($rows.Count). Start it with: docker compose -p $ProjectName up -d --wait $DatabaseService"
    }
    $parts = $rows[0].Trim().Split('|')
    [pscustomobject]@{ Id = $parts[0]; Name = $parts[1] }
}

# ---- SQL building blocks -------------------------------------------------------------------

$LockSql = @'
DO $lock$
BEGIN
    IF NOT pg_try_advisory_lock(hashtextextended('cloud-inventory:schema-migrations', 0)) THEN
        RAISE EXCEPTION 'Another migration run holds the migration lock. Wait for it to finish, then run again. Nothing was changed.';
    END IF;
END
$lock$;
'@

# Reads only. Raises before anything is written when the ledger and the files disagree.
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

function New-DryRunScript {
    param([string]$KnownJson)
    @"
\set ON_ERROR_STOP on
\set VERBOSITY terse
SET client_min_messages = warning;
\set known '$KnownJson'
BEGIN TRANSACTION READ ONLY;
SELECT set_config('inventory.known_migrations', :'known', false) AS ignored \gset
$VerifySql
SELECT format('LEDGER %s', CASE WHEN to_regclass('public.schema_migrations') IS NULL THEN 'absent (would be created)' ELSE 'present' END);
SELECT format('ROLE $AppRole %s', CASE WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$AppRole') THEN 'exists (password would be reset)' ELSE 'missing (would be created)' END);
SELECT format('ROLE $AnalyticsRole %s', CASE WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$AnalyticsRole') THEN 'exists (left unchanged)' ELSE 'missing (would be created NOLOGIN)' END);
SELECT format('MIGRATION %s %s', k.name,
       CASE WHEN position(',' || k.version || ',' IN current_setting('inventory.applied_versions')) > 0 THEN 'applied' ELSE 'pending' END)
FROM jsonb_to_recordset(current_setting('inventory.known_migrations')::jsonb) AS k(version integer, name text, checksum text)
ORDER BY k.version;
ROLLBACK;
"@
}

function New-ApplyScript {
    param([string]$KnownJson, [string]$Password, $Migrations)
    $parts = New-Object Collections.Generic.List[string]
    $parts.Add(@"
\set ON_ERROR_STOP on
\set VERBOSITY terse
SET client_min_messages = warning;
\set known '$KnownJson'
\set app_password '$Password'
SELECT set_config('inventory.known_migrations', :'known', false) AS ignored \gset
$LockSql
$VerifySql
-- Keep the password out of the server log, even if a statement below fails.
SET log_min_error_statement = 'panic';
SET log_statement = 'none';
BEGIN;
SELECT format('CREATE ROLE $AppRole LOGIN PASSWORD %L', :'app_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$AppRole')
\gexec
SELECT format('ALTER ROLE $AppRole PASSWORD %L', :'app_password')
\gexec
-- Reporting role used by migration 0003. Created only when missing and then left alone:
-- no password, no login. scripts/Set-AnalyticsAccess.ps1 -Enable grants those later.
SELECT 'CREATE ROLE $AnalyticsRole NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$AnalyticsRole')
\gexec
CREATE TABLE IF NOT EXISTS public.schema_migrations (
    version integer PRIMARY KEY CHECK (version > 0),
    name text NOT NULL,
    checksum text NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}`$'),
    applied_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
REVOKE ALL ON public.schema_migrations FROM $AppRole;
GRANT SELECT ON public.schema_migrations TO $AppRole;
COMMIT;
RESET log_statement;
RESET log_min_error_statement;
\unset app_password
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
$password = $null
try {
    Assert-ProjectName
    if (-not $MigrationsPath) { $MigrationsPath = Join-Path $RepoRoot 'database\migrations' }
    $migrations = @(Get-MigrationSet -Folder $MigrationsPath)
    $password = Get-AppPassword
    $dockerCheck = Invoke-Native -FilePath 'docker' -Arguments @('version', '--format', '{{.Server.Version}}')
    if ($dockerCheck.ExitCode -ne 0) { throw "Docker is not available: $($dockerCheck.StdErr)" }
    $container = Get-DatabaseContainer

    $mode = if ($Apply) { 'APPLY' } else { 'DRY RUN (read-only)' }
    Write-Host "Target: project=$ProjectName container=$($container.Name) database=$DatabaseName"
    Write-Host "Mode: $mode"
    Write-Host "Migrations: $($migrations.Count) file(s) in $MigrationsPath"

    $knownJson = '[' + ((@($migrations | ForEach-Object { '{"version":' + $_.Version + ',"name":"' + $_.Name + '","checksum":"' + $_.Checksum + '"}' })) -join ',') + ']'

    $dockerArguments = @('exec', '-i')
    if (-not $Apply) { $dockerArguments += @('-e', 'PGOPTIONS=-c default_transaction_read_only=on') }
    $dockerArguments += @($container.Id, 'psql', '-U', $DatabaseAdmin, '-d', $DatabaseName, '-X', '-q', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-f', '-')

    $sessionSql = if ($Apply) { New-ApplyScript -KnownJson $knownJson -Password $password -Migrations $migrations } else { New-DryRunScript -KnownJson $knownJson }
    $result = Invoke-Native -FilePath 'docker' -Arguments $dockerArguments -InputText $sessionSql -Redact @($password)
    if ($result.StdOut) { Write-Host $result.StdOut }
    if ($result.ExitCode -ne 0) {
        $shown = $result.StdErr
        if ($shown.Length -gt 2000) { $shown = $shown.Substring(0, 2000) + '...' }
        if ($Apply) { $shown += "`nEach migration is one transaction: a failed one is rolled back, while migrations that finished earlier in this run stay applied." }
        throw "psql failed with exit code $($result.ExitCode). $shown"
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
    if ($password) { $message = $message.Replace($password, '***') }
    [Console]::Error.WriteLine("ERROR: $message")
    $exitCode = 1
}
exit $exitCode
