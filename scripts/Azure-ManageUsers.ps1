<#
.SYNOPSIS
Creates and manages Stockroom application sign-in accounts on an Azure Database
for PostgreSQL 17 Flexible Server.

.DESCRIPTION
Manages accounts in public.app_users without using any superuser-only PostgreSQL
statements (no SET log_statement or SET log_min_error_statement).

Operations:
  List            show accounts, active session counts, and lock state (never hashes)
  Add             create an account (requires -Username, -Role, and password; optional -DisplayName)
  ResetPassword   set a new password and revoke all active sessions in one transaction
  Disable         block sign-in and revoke all active sessions in one transaction
  Enable          re-enable a disabled account
  SetRole         change viewer/operator role and revoke sessions in one transaction
  Unlock          clear failed-sign-in throttle for a username
  RevokeSessions  revoke all active sessions for a username

Password handling:
  Passwords are read from -Password (SecureString), -PasswordEnvironmentVariable, or
  an interactive hidden double prompt. They are NEVER accepted as plain strings or
  passed on any command line. The password is sent over UTF-8 stdin to Stockroom's
  `backend/manage_users.py hash` (via local Python with argon2 or `docker run --rm -i
  cloud-inventory-backend python manage_users.py hash ...`), and only the resulting
  Argon2id hash is sent to PostgreSQL via psql stdin variables and transaction-local
  settings.

Exit code: 0 success, 1 any failure (stderr).

.PARAMETER Operation
List, Add, ResetPassword, Disable, Enable, SetRole, Unlock, or RevokeSessions.

.PARAMETER Username
3-64 characters of a-z, 0-9, '.', '_', '-' (lowercase).

.PARAMETER DisplayName
Optional 1-100 character display name for Add. Defaults to -Username when omitted.

.PARAMETER Role
viewer or operator (for Add and SetRole).

.PARAMETER Password
Account password as SecureString (Add and ResetPassword).

.PARAMETER PasswordEnvironmentVariable
Optional environment variable name holding the account password (for unattended use).

.PARAMETER DbHost
Azure Database for PostgreSQL Flexible Server FQDN.

.PARAMETER DbName
Target database name. Default: inventory.

.PARAMETER Port
PostgreSQL TCP port. Default: 5432.

.PARAMETER AdminUser
Flexible Server administrator username.

.PARAMETER AdminPassword
Administrator password as SecureString. Falls back to AZURE_PG_ADMIN_PASSWORD or hidden prompt.

.PARAMETER SslMode
libpq SSL mode. Default: verify-full.

.PARAMETER SslRootCert
Optional path to a root CA bundle (or 'system').

.PARAMETER HashMode
How to invoke backend/manage_users.py hash: Auto (local Python with argon2 or Docker backend image), Python, or Docker.

.PARAMETER BackendImage
Docker image name containing backend/manage_users.py. Default: cloud-inventory-backend.

.PARAMETER ClientMode
PostgreSQL client resolution mode: Auto, Native, or Docker.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Azure-ManageUsers.ps1 -Operation Add -Username alice -Role operator -DbHost stockroom-pg.postgres.database.azure.com -AdminUser stockroomadmin

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Azure-ManageUsers.ps1 -Operation List -DbHost stockroom-pg.postgres.database.azure.com -AdminUser stockroomadmin
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateSet('List', 'Add', 'ResetPassword', 'Disable', 'Enable', 'SetRole', 'Unlock', 'RevokeSessions')]
    [string]$Operation,
    [string]$Username,
    [string]$DisplayName,
    [ValidateSet('viewer', 'operator')][string]$Role,
    [securestring]$Password,
    [string]$PasswordEnvironmentVariable,
    [Parameter(Mandatory)][string]$DbHost,
    [string]$DbName = 'inventory',
    [int]$Port = 5432,
    [Parameter(Mandatory)][string]$AdminUser,
    [securestring]$AdminPassword,
    [ValidateSet('disable', 'allow', 'prefer', 'require', 'verify-ca', 'verify-full')][string]$SslMode = 'verify-full',
    [string]$SslRootCert = '',
    [ValidateSet('Auto', 'Python', 'Docker')][string]$HashMode = 'Auto',
    [string]$BackendImage = 'cloud-inventory-backend',
    [ValidateSet('Auto', 'Native', 'Docker')][string]$ClientMode = 'Auto'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'Azure-Postgres.Common.ps1')

# Exact bounds matching backend/auth.py (MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH).
$MinimumPasswordLength = 12
$MaximumPasswordLength = 256

function Test-AccountPasswordPolicy {
    param([string]$Value, [string]$AccountName)
    if ($null -eq $Value -or $Value.Length -lt $MinimumPasswordLength) {
        throw "The password must have at least $MinimumPasswordLength characters."
    }
    if ($Value.Length -gt $MaximumPasswordLength) {
        throw "The password must have at most $MaximumPasswordLength characters."
    }
    if ($Value -match '[\x00-\x1F\x7F]') {
        throw 'The password must not contain control characters (including line breaks and tabs).'
    }
    try { $null = (New-Object Text.UTF8Encoding($false, $true)).GetBytes($Value) }
    catch { throw 'The password contains characters that cannot be encoded as UTF-8.' }
    if ($Value -ceq $AccountName) {
        throw 'The password must not equal the username.'
    }
}

function Get-AccountPasswordPlain {
    if ($null -ne $Password -and $Password.Length -gt 0) {
        $plain = ConvertFrom-AzureSecureString -Value $Password
    }
    elseif ($PasswordEnvironmentVariable) {
        if ($PasswordEnvironmentVariable -cnotmatch '\A[A-Za-z_][A-Za-z0-9_]{0,63}\z') {
            throw '-PasswordEnvironmentVariable must be a plain environment variable name.'
        }
        $plain = [Environment]::GetEnvironmentVariable($PasswordEnvironmentVariable, 'Process')
        if (-not $plain) { throw "Environment variable $PasswordEnvironmentVariable is not set or is empty." }
    }
    else {
        $plain = Resolve-AzureSecret -PromptLabel "New password for $Username" -RequireConfirm
    }
    Test-AccountPasswordPolicy -Value $plain -AccountName $Username
    return $plain
}

function Find-LocalPythonWithArgon2 {
    $candidates = @(
        @{ Exe = 'python'; Prefix = @() },
        @{ Exe = 'python3'; Prefix = @() },
        @{ Exe = 'py'; Prefix = @('-3') }
    )
    foreach ($candidate in $candidates) {
        $cmd = Get-Command $candidate.Exe -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $cmd -or -not $cmd.Source) { continue }
        $probe = Invoke-AzureNativeProcess -FilePath $cmd.Source -Arguments ($candidate.Prefix + @('-c', 'import argon2'))
        if ($probe.ExitCode -eq 0) {
            return [pscustomobject]@{ Executable = $cmd.Source; Prefix = $candidate.Prefix }
        }
    }
    return $null
}

function Get-Argon2PasswordHash {
    <# Delegates hashing to backend/manage_users.py hash over UTF-8 stdin so Argon2id
       parameters remain defined in exactly one place (backend/auth.py). #>
    param([Parameter(Mandatory)][string]$PlainPassword, [Parameter(Mandatory)][string]$AccountName)
    $manageUsersPy = Join-Path (Join-Path $script:AzureRepoRoot 'backend') 'manage_users.py'
    $result = $null

    if ($HashMode -in @('Auto', 'Python')) {
        $py = Find-LocalPythonWithArgon2
        if ($null -ne $py) {
            if (-not (Test-Path -LiteralPath $manageUsersPy -PathType Leaf)) {
                throw "Backend hash helper not found: $manageUsersPy"
            }
            $pyArgs = @($py.Prefix) + @($manageUsersPy, 'hash', '--username', $AccountName)
            $result = Invoke-AzureNativeProcess -FilePath $py.Executable -Arguments $pyArgs -InputText $PlainPassword -Redact @($PlainPassword)
        }
        elseif ($HashMode -eq 'Python') {
            throw 'No local Python installation with argon2-cffi was found (-HashMode Python). Install argon2-cffi or use -HashMode Docker.'
        }
    }

    if ($null -eq $result) {
        $dockerExe = Assert-AzureDockerAvailable
        $imgCheck = Invoke-AzureNativeProcess -FilePath $dockerExe -Arguments @('image', 'inspect', $BackendImage, '--format', '{{.Id}}')
        if ($imgCheck.ExitCode -ne 0) {
            throw "Backend Docker image '$BackendImage' was not found locally (and local Python with argon2 was unavailable). Build it with `docker compose build backend` or install argon2-cffi locally."
        }
        $result = Invoke-AzureNativeProcess -FilePath $dockerExe -Arguments @(
            'run', '--rm', '-i', $BackendImage, 'python', 'manage_users.py', 'hash', '--username', $AccountName
        ) -InputText $PlainPassword -Redact @($PlainPassword)
    }

    if ($result.ExitCode -ne 0) {
        $shown = $result.StdErr
        if ($shown.Length -gt 600) { $shown = $shown.Substring(0, 600) + '...' }
        throw "The backend hash helper failed (exit code $($result.ExitCode)). $shown"
    }
    $hash = $result.StdOut.Trim()
    if ($hash -cnotmatch '\A\$argon2id\$[A-Za-z0-9$=,+/._-]{16,480}\z') {
        throw 'The backend hash helper did not return exactly one Argon2id hash line. Nothing was changed.'
    }
    return $hash
}

function Get-UserOpPreambleSql {
    # Non-superuser compatible: uses stdin psql variables and transaction-local set_config
    # without calling superuser-only SET log_statement or SET log_min_error_statement.
    param([string]$Hash = '', [string]$DisplayHex = '')
    @"
\set ON_ERROR_STOP on
\set VERBOSITY terse
SET client_min_messages = warning;
\set m_username '$Username'
\set m_role '$Role'
\set m_display_hex '$DisplayHex'
\set m_hash '$Hash'
BEGIN;
SELECT set_config('manage.username', :'m_username', true) AS a,
       set_config('manage.role', :'m_role', true) AS b,
       set_config('manage.display_hex', :'m_display_hex', true) AS c,
       set_config('manage.password_hash', :'m_hash', true) AS d,
       set_config('manage.result', '', true) AS e
\gset
\unset m_hash
DO `$op`$
BEGIN
    IF to_regclass('public.app_users') IS NULL OR to_regclass('public.auth_sessions') IS NULL OR to_regclass('public.auth_login_throttle') IS NULL THEN
        RAISE EXCEPTION 'MANAGE-ERROR: the authentication tables do not exist; run scripts/Azure-UpdateDatabase.ps1 -Apply first';
    END IF;
END
`$op`$;
"@
}

$ResultAndCommitSql = @'
SELECT 'RESULT ' || current_setting('manage.result');
COMMIT;
'@

$OperationSql = @{
    Add = @'
DO $op$
BEGIN
    INSERT INTO public.app_users (username, display_name, role, password_hash)
    VALUES (current_setting('manage.username'),
            convert_from(decode(current_setting('manage.display_hex'), 'hex'), 'UTF8'),
            current_setting('manage.role'),
            current_setting('manage.password_hash'));
    PERFORM set_config('manage.result', format('added user %s with role %s', current_setting('manage.username'), current_setting('manage.role')), true);
EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'MANAGE-ERROR: user % already exists', current_setting('manage.username');
END
$op$;
'@
    SetRole = @'
DO $op$
DECLARE u record; n integer := 0;
BEGIN
    SELECT id, role INTO u FROM public.app_users WHERE username = current_setting('manage.username') FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'MANAGE-ERROR: user % does not exist', current_setting('manage.username'); END IF;
    IF u.role = current_setting('manage.role') THEN
        PERFORM set_config('manage.result', format('role of %s is already %s; nothing changed, sessions kept', current_setting('manage.username'), u.role), true);
    ELSE
        UPDATE public.app_users SET role = current_setting('manage.role') WHERE id = u.id;
        DELETE FROM public.auth_sessions WHERE user_id = u.id;
        GET DIAGNOSTICS n = ROW_COUNT;
        PERFORM set_config('manage.result', format('role of %s changed from %s to %s; %s session(s) revoked', current_setting('manage.username'), u.role, current_setting('manage.role'), n), true);
    END IF;
END
$op$;
'@
    Disable = @'
DO $op$
DECLARE u record; n integer := 0;
BEGIN
    SELECT id INTO u FROM public.app_users WHERE username = current_setting('manage.username') FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'MANAGE-ERROR: user % does not exist', current_setting('manage.username'); END IF;
    UPDATE public.app_users SET disabled = true WHERE id = u.id;
    DELETE FROM public.auth_sessions WHERE user_id = u.id;
    GET DIAGNOSTICS n = ROW_COUNT;
    PERFORM set_config('manage.result', format('%s disabled; %s session(s) revoked', current_setting('manage.username'), n), true);
END
$op$;
'@
    Enable = @'
DO $op$
DECLARE u record;
BEGIN
    SELECT id, disabled INTO u FROM public.app_users WHERE username = current_setting('manage.username') FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'MANAGE-ERROR: user % does not exist', current_setting('manage.username'); END IF;
    UPDATE public.app_users SET disabled = false WHERE id = u.id;
    PERFORM set_config('manage.result', format('%s enabled%s', current_setting('manage.username'), CASE WHEN u.disabled THEN '' ELSE ' (was not disabled)' END), true);
END
$op$;
'@
    ResetPassword = @'
DO $op$
DECLARE u record; n integer := 0;
BEGIN
    SELECT id INTO u FROM public.app_users WHERE username = current_setting('manage.username') FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'MANAGE-ERROR: user % does not exist', current_setting('manage.username'); END IF;
    UPDATE public.app_users SET password_hash = current_setting('manage.password_hash'), password_changed_at = CURRENT_TIMESTAMP WHERE id = u.id;
    DELETE FROM public.auth_sessions WHERE user_id = u.id;
    GET DIAGNOSTICS n = ROW_COUNT;
    PERFORM set_config('manage.result', format('password of %s reset; %s session(s) revoked. If the account was locked, run -Operation Unlock', current_setting('manage.username'), n), true);
END
$op$;
'@
    Unlock = @'
DO $op$
DECLARE n integer := 0;
BEGIN
    DELETE FROM public.auth_login_throttle WHERE username_key = current_setting('manage.username');
    GET DIAGNOSTICS n = ROW_COUNT;
    PERFORM set_config('manage.result', format('sign-in throttle for %s cleared (%s row(s))', current_setting('manage.username'), n), true);
END
$op$;
'@
    RevokeSessions = @'
DO $op$
DECLARE u record; n integer := 0;
BEGIN
    SELECT id INTO u FROM public.app_users WHERE username = current_setting('manage.username') FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'MANAGE-ERROR: user % does not exist', current_setting('manage.username'); END IF;
    DELETE FROM public.auth_sessions WHERE user_id = u.id;
    GET DIAGNOSTICS n = ROW_COUNT;
    PERFORM set_config('manage.result', format('%s session(s) revoked for %s', n, current_setting('manage.username')), true);
END
$op$;
'@
}

$ListSql = @'
\set ON_ERROR_STOP on
\set VERBOSITY terse
SELECT u.username, u.display_name, u.role, u.disabled,
       (SELECT count(*) FROM public.auth_sessions s WHERE s.user_id = u.id AND s.expires_at > now()) AS active_sessions,
       coalesce(t.locked_until > now(), false) AS locked,
       to_char(u.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_utc,
       to_char(u.password_changed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS password_changed_utc
FROM public.app_users u
LEFT JOIN public.auth_login_throttle t ON t.username_key = u.username
ORDER BY u.username;
'@

# ---- main ----------------------------------------------------------------------------------

$exitCode = 0
$adminPlain = $null
$accountPlain = $null
$passwordHash = $null
try {
    Assert-AzurePgHost -DbHost $DbHost
    Assert-AzurePgPort -Port $Port
    Assert-AzurePgIdentifier -Value $DbName -ParameterName 'DbName' -AllowUpperAndHyphen
    Assert-AzurePgIdentifier -Value $AdminUser -ParameterName 'AdminUser' -AllowUpperAndHyphen
    Assert-AzureSslMode -SslMode $SslMode

    $needsUsername = $Operation -ne 'List'
    $needsPassword = $Operation -in @('Add', 'ResetPassword')
    $needsRole = $Operation -in @('Add', 'SetRole')

    if ($needsUsername -and -not $Username) { throw "-Username is required for $Operation." }
    if ($Username -and $Username -cnotmatch '\A[a-z0-9._-]{3,64}\z') {
        throw 'Invalid -Username. Use 3-64 characters from a-z, 0-9, ".", "_" and "-" (lowercase).'
    }
    if ($needsRole -and -not $Role) { throw "-Role (viewer or operator) is required for $Operation." }
    if ($Role -and -not $needsRole) { throw '-Role is only valid for Add and SetRole.' }

    if ($Operation -eq 'Add') {
        if ([string]::IsNullOrWhiteSpace($DisplayName)) { $DisplayName = $Username }
        $DisplayName = $DisplayName.Trim()
        if ($DisplayName.Length -lt 1 -or $DisplayName.Length -gt 100) { throw '-DisplayName must have 1 to 100 characters.' }
        if ($DisplayName -match '[\x00-\x1F\x7F]') { throw '-DisplayName must not contain control characters.' }
        try { $null = (New-Object Text.UTF8Encoding($false, $true)).GetBytes($DisplayName) }
        catch { throw '-DisplayName cannot be encoded as UTF-8.' }
    }
    elseif ($DisplayName) {
        throw '-DisplayName is only valid for Add.'
    }
    if (($null -ne $Password -or $PasswordEnvironmentVariable) -and -not $needsPassword) {
        throw '-Password and -PasswordEnvironmentVariable are only valid for Add and ResetPassword.'
    }

    $adminPlain = Resolve-AzureSecret -SecureValue $AdminPassword -EnvVarName 'AZURE_PG_ADMIN_PASSWORD' -PromptLabel "PostgreSQL admin password for $AdminUser@$DbHost"
    $conn = New-AzurePgConnection `
        -DbHost $DbHost `
        -Port $Port `
        -DbName $DbName `
        -User $AdminUser `
        -Password $adminPlain `
        -SslMode $SslMode `
        -SslRootCert $SslRootCert `
        -ClientMode $ClientMode `
        -ApplicationName 'stockroom-azure-users'

    if ($Operation -eq 'List') {
        $listing = Invoke-AzurePsql -Connection $conn -Sql $ListSql -ReadOnly -Csv -AllowFailure
        if ($listing.ExitCode -ne 0) { throw (Format-AzurePgError -Result $listing -Redact @($adminPlain)) }
        $rows = @($listing.StdOut -split "`n" | Where-Object { $_.Trim() } | ConvertFrom-Csv)
        if ($rows.Count -eq 0) {
            Write-Host "No accounts in ${DbHost}/${DbName}."
        }
        else {
            ($rows | Format-Table -AutoSize | Out-String -Width 200).TrimEnd() | Write-Host
        }
    }
    else {
        $displayHex = ''
        if ($Operation -eq 'Add') {
            $displayHex = -join ((New-Object Text.UTF8Encoding($false)).GetBytes($DisplayName) | ForEach-Object { $_.ToString('x2') })
        }
        if ($needsPassword) {
            $accountPlain = Get-AccountPasswordPlain
            $passwordHash = Get-Argon2PasswordHash -PlainPassword $accountPlain -AccountName $Username
        }
        $sql = (Get-UserOpPreambleSql -Hash $(if ($passwordHash) { $passwordHash } else { '' }) -DisplayHex $displayHex) + "`n" + $OperationSql[$Operation] + "`n" + $ResultAndCommitSql
        $redact = @($adminPlain, $accountPlain, $passwordHash) | Where-Object { -not [string]::IsNullOrEmpty($_) }
        $result = Invoke-AzurePsql -Connection $conn -Sql $sql -Redact $redact -AllowFailure
        if ($result.ExitCode -ne 0) { throw (Format-AzurePgError -Result $result -Redact $redact) }
        $line = @($result.StdOut -split "`n" | Where-Object { $_ -like 'RESULT *' }) | Select-Object -Last 1
        if (-not $line) { throw 'The database did not confirm the change.' }
        Write-Host "OK [${DbHost}/${DbName}] $($line.Substring(7))"
    }
}
catch {
    $message = $_.Exception.Message
    foreach ($secret in @($adminPlain, $accountPlain, $passwordHash)) {
        if (-not [string]::IsNullOrEmpty($secret)) { $message = $message.Replace($secret, '***') }
    }
    [Console]::Error.WriteLine("ERROR: $message")
    $exitCode = 1
}
exit $exitCode
