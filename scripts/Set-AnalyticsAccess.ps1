<#
.SYNOPSIS
Turns the read-only reporting login inventory_analytics on or off.

.DESCRIPTION
Migration 0003 creates the analytics schema, its two views and the privileges of the role
inventory_analytics, which Update-Database.ps1 provisions NOLOGIN without a password. This
script is the only thing that can let that role sign in.

-Enable   sets the password, allows login and applies the session limits below. Run it
          again with another password to rotate the password.
            CONNECTION LIMIT 3                    enforced by the server
            temp_file_limit = 256MB               enforced: only a superuser can change it,
                                                  so the role cannot lift it
            statement_timeout = 10s               DEFAULTS ONLY
            default_transaction_read_only = on    DEFAULTS ONLY
            search_path = analytics, pg_catalog   DEFAULTS ONLY
          The last three are ordinary role defaults. The role can override each of them
          for its own session (SET statement_timeout = 0, SET default_transaction_read_only
          = off, SET search_path = ...). They protect against mistakes, not against a
          client that holds the password. What actually confines the role are its
          privileges (SELECT on two views and nothing else, no CREATE anywhere); the
          read-only default is not what stops writes.
          The temporary-file limit bounds disk spill of one session's queries. The role
          keeps the default TEMPORARY privilege on the database (PUBLIC has it): it is NOT
          revoked database-wide, because that would also change every other role. Memory
          settings (work_mem) and CPU are not limited by this script.
          The password (32-128 hexadecimal characters) comes from the environment variable
          ANALYTICS_DB_PASSWORD; only for the default project it may instead be a line
          ANALYTICS_DB_PASSWORD=<hex> in the repository .env. It is sent to psql on standard
          input, never as an argument, and is never printed.
-Disable  removes the password and the login right, then ends every session that is
          logged in as inventory_analytics.

The role holds SELECT on the two analytics views and nothing else. Its login, password
and the session limits are role settings: they are NOT part of a backup and must be
applied again with -Enable after a recovery.

Exit code: 0 success, 1 any failure (stderr).

.PARAMETER Enable
Allow the analytics login.

.PARAMETER Disable
Remove the analytics login and end its sessions.

.PARAMETER ProjectName
Docker Compose project that owns the database. Default cloud-inventory.

.EXAMPLE
$env:ANALYTICS_DB_PASSWORD = -join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Set-AnalyticsAccess.ps1 -Enable
#>
[CmdletBinding()]
param(
    [Parameter(ParameterSetName = 'Enable', Mandatory)][switch]$Enable,
    [Parameter(ParameterSetName = 'Disable', Mandatory)][switch]$Disable,
    [string]$ProjectName = 'cloud-inventory'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'DatabaseOperations.Common.ps1')

$AnalyticsRole = 'inventory_analytics'

function Get-AnalyticsPassword {
    $value = $env:ANALYTICS_DB_PASSWORD
    $source = 'environment variable ANALYTICS_DB_PASSWORD'
    if (-not $value) {
        if ($ProjectName -ne $script:OpsDefaultProject) {
            throw "For project '$ProjectName' set the ANALYTICS_DB_PASSWORD environment variable (32-128 hex characters). Only project '$($script:OpsDefaultProject)' reads the repository .env."
        }
        $value = Read-DotEnvValue -Name 'ANALYTICS_DB_PASSWORD'
        if (-not $value) { throw 'Set ANALYTICS_DB_PASSWORD in the environment or in .env first (a random hexadecimal string of 32 to 128 characters).' }
        $source = '.env'
    }
    if ($value -notmatch '\A[a-fA-F0-9]{32,128}\z') { throw "ANALYTICS_DB_PASSWORD (from $source) must contain 32 to 128 hexadecimal characters." }
    return $value
}

$Preflight = @"
DO `$chk`$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$AnalyticsRole') THEN
        RAISE EXCEPTION 'MANAGE-ERROR: role $AnalyticsRole does not exist; run scripts/Update-Database.ps1 -Apply first';
    END IF;
END
`$chk`$;
"@

$exitCode = 0
$password = $null
try {
    Assert-OpsProjectName -ProjectName $ProjectName
    $null = Invoke-NativeProcess -FilePath 'docker' -Arguments @('version', '--format', '{{.Server.Version}}')
    $database = Get-ProjectContainer -ProjectName $ProjectName -Service 'db'

    if ($Enable) {
        $password = Get-AnalyticsPassword
        $sql = @"
\set ON_ERROR_STOP on
\set VERBOSITY terse
SET client_min_messages = warning;
\set analytics_password '$password'
-- Keep the password out of the server log, even if a statement below fails.
SET log_min_error_statement = 'panic';
SET log_statement = 'none';
BEGIN;
$Preflight
DO `$chk`$
BEGIN
    IF to_regclass('analytics.item_stock') IS NULL OR to_regclass('analytics.stock_movement_daily') IS NULL THEN
        RAISE EXCEPTION 'MANAGE-ERROR: the analytics views do not exist; run scripts/Update-Database.ps1 -Apply first';
    END IF;
END
`$chk`$;
SELECT format('ALTER ROLE $AnalyticsRole WITH LOGIN PASSWORD %L CONNECTION LIMIT 3', :'analytics_password')
\gexec
\unset analytics_password
ALTER ROLE $AnalyticsRole RESET ALL;
ALTER ROLE $AnalyticsRole SET temp_file_limit = '256MB';
ALTER ROLE $AnalyticsRole SET statement_timeout = '10s';
ALTER ROLE $AnalyticsRole SET default_transaction_read_only = on;
ALTER ROLE $AnalyticsRole SET search_path = analytics, pg_catalog;
SELECT format('RESULT login=%s connection_limit=%s settings=%s', r.rolcanlogin, r.rolconnlimit, array_to_string(r.rolconfig, ' '))
FROM pg_roles r WHERE r.rolname = '$AnalyticsRole';
COMMIT;
"@
        $result = Invoke-AdminPsql -ContainerId $database.Id -Sql $sql -Redact @($password)
        if ($result.ExitCode -ne 0) { throw (Format-OpsError $result -Redact @($password)) }
        $line = @($result.StdOut -split "`n" | Where-Object { $_ -like 'RESULT *' }) | Select-Object -Last 1
        if (-not $line) { throw 'The database did not confirm the change.' }
        if ($line -notmatch '(^|[\s=])temp_file_limit=256MB(\s|$)') { throw "The database did not record temp_file_limit=256MB for $AnalyticsRole. $line" }
        Write-Host "OK [$ProjectName] analytics access enabled: $($line.Substring(7))"
    }
    else {
        $sql = @"
\set ON_ERROR_STOP on
\set VERBOSITY terse
SET client_min_messages = warning;
BEGIN;
ALTER ROLE $AnalyticsRole WITH NOLOGIN PASSWORD NULL;
COMMIT;
SELECT format('RESULT sessions_ended=%s', count(*) FILTER (WHERE t.ended))
FROM (SELECT pg_terminate_backend(a.pid) AS ended
      FROM pg_stat_activity a
      WHERE a.usename = '$AnalyticsRole' AND a.pid <> pg_backend_pid()) t;
"@
        $roleCheck = Invoke-AdminPsql -ContainerId $database.Id -ReadOnly -Sql ($Preflight + "`nSELECT 'RESULT present';")
        if ($roleCheck.ExitCode -ne 0) {
            $text = Format-OpsError $roleCheck
            if ($text -like '*does not exist*') { Write-Host "OK [$ProjectName] role $AnalyticsRole does not exist; nothing to disable."; exit 0 }
            throw $text
        }
        $result = Invoke-AdminPsql -ContainerId $database.Id -Sql $sql
        if ($result.ExitCode -ne 0) { throw (Format-OpsError $result) }
        # New logins are refused from the moment of COMMIT; confirm the old ones are really gone.
        $remaining = -1
        for ($attempt = 0; $attempt -lt 10; $attempt++) {
            $count = Invoke-AdminPsql -ContainerId $database.Id -ReadOnly -Sql "SELECT count(*) FROM pg_stat_activity WHERE usename = '$AnalyticsRole';"
            if ($count.ExitCode -eq 0 -and $count.StdOut.Trim() -match '\A\d+\z') { $remaining = [int]$count.StdOut.Trim() }
            if ($remaining -eq 0) { break }
            Start-Sleep -Milliseconds 300
        }
        if ($remaining -ne 0) { throw "Login was removed, but $remaining session(s) of $AnalyticsRole are still open." }
        $line = @($result.StdOut -split "`n" | Where-Object { $_ -like 'RESULT *' }) | Select-Object -Last 1
        Write-Host "OK [$ProjectName] analytics access disabled (no password, NOLOGIN); $($line.Substring(7)); remaining sessions=0"
    }
}
catch {
    $message = $_.Exception.Message
    if ($password) { $message = $message.Replace($password, '***') }
    [Console]::Error.WriteLine("ERROR: $message")
    $exitCode = 1
}
exit $exitCode
