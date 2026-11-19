<#
.SYNOPSIS
Creates and manages application sign-in accounts in the Compose database.

.DESCRIPTION
There is no sign-up and no seeded account. This script is the only way accounts are
created or changed. Operations:

  Add             create an account (needs -Username -DisplayName -Role and a password)
  SetRole         change viewer/operator (needs -Username -Role); revokes the user's sessions
  Disable         block sign-in; revokes the user's sessions
  Enable          allow sign-in again
  ResetPassword   set a new password (needs a password); revokes the user's sessions
  Unlock          clear the failed-sign-in throttle for a username
  RevokeSessions  sign the user out everywhere
  List            show accounts, active session counts and lock state (never hashes)

Usernames are immutable and accounts are never deleted: disable instead.

How a password is handled
  The password is read twice from a hidden prompt, or, for unattended and test use, from
  the environment variable named by -PasswordEnvironmentVariable. It is never accepted as
  an argument and never printed. It goes (UTF-8, no trailing newline) to the standard input of

      docker exec -i <backend container> python manage_users.py hash --username <name>

  which must print exactly one Argon2id hash line and nothing else. Only that hash is then
  sent to the database, again on standard input. The database never sees the password.
  Minimum 12 and maximum 256 characters (the backend's own bounds), no control characters,
  not equal to the username.

Role changes, resets and disabling revoke the user's sessions in the same database
transaction as the change, so a failure leaves neither half applied.

Needs the running Compose services 'db' and (for Add and ResetPassword) 'backend' of the
project, found by their Compose labels. Exit code: 0 success, 1 any failure (stderr).

.PARAMETER Operation
One of the operations above.

.PARAMETER Username
3-64 characters of a-z 0-9 . _ - (lowercase).

.PARAMETER DisplayName
1-100 characters, no control characters. Add only.

.PARAMETER Role
viewer or operator. Add and SetRole only.

.PARAMETER PasswordEnvironmentVariable
Name of an environment variable that holds the password (Add and ResetPassword). Without
it the script prompts twice.

.PARAMETER ProjectName
Docker Compose project. Default cloud-inventory.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Manage-Users.ps1 -Operation Add -Username alice -DisplayName "Alice Example" -Role operator
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateSet('Add', 'SetRole', 'Disable', 'Enable', 'ResetPassword', 'Unlock', 'RevokeSessions', 'List')]
    [string]$Operation,
    [string]$Username,
    [string]$DisplayName,
    [ValidateSet('viewer', 'operator')][string]$Role,
    [string]$PasswordEnvironmentVariable,
    [string]$ProjectName = 'cloud-inventory'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'DatabaseOperations.Common.ps1')

# Same bounds as backend/auth.py (MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH).
$MinimumPasswordLength = 12
$MaximumPasswordLength = 256

function ConvertFrom-SecureStringPlain {
    param([Parameter(Mandatory)][securestring]$Value)
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
}

function Test-PasswordPolicy {
    param([string]$Password, [string]$Name)
    if ($null -eq $Password -or $Password.Length -lt $MinimumPasswordLength) { throw "The password must have at least $MinimumPasswordLength characters." }
    if ($Password.Length -gt $MaximumPasswordLength) { throw "The password must have at most $MaximumPasswordLength characters." }
    if ($Password -match '[\x00-\x1F\x7F]') { throw 'The password must not contain control characters (including line breaks and tabs).' }
    try { $null = (New-Object Text.UTF8Encoding($false, $true)).GetBytes($Password) }
    catch { throw 'The password contains characters that cannot be encoded as UTF-8.' }
    if ($Password -ceq $Name) { throw 'The password must not equal the username.' }
}

function Get-NewPassword {
    if ($PasswordEnvironmentVariable) {
        if ($PasswordEnvironmentVariable -cnotmatch '\A[A-Za-z_][A-Za-z0-9_]{0,63}\z') { throw '-PasswordEnvironmentVariable must be a plain environment variable name.' }
        $value = [Environment]::GetEnvironmentVariable($PasswordEnvironmentVariable, 'Process')
        if (-not $value) { throw "Environment variable $PasswordEnvironmentVariable is not set or is empty." }
    }
    else {
        $first = Read-Host -Prompt "New password for $Username" -AsSecureString
        $second = Read-Host -Prompt 'Repeat the password' -AsSecureString
        $value = ConvertFrom-SecureStringPlain $first
        $repeat = ConvertFrom-SecureStringPlain $second
        if ($value -cne $repeat) { throw 'The two passwords differ. Nothing was changed.' }
    }
    Test-PasswordPolicy -Password $value -Name $Username
    return $value
}

function Get-PasswordHash {
    # Asks the backend's own helper, so hashing parameters live in exactly one place.
    param([Parameter(Mandatory)][string]$Password)
    $backend = Get-ProjectContainer -ProjectName $ProjectName -Service 'backend'
    $result = Invoke-NativeProcess -FilePath 'docker' -Redact @($Password) -InputText $Password -Arguments @(
        'exec', '-i', $backend.Id, 'python', 'manage_users.py', 'hash', '--username', $Username)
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

function Get-SqlPreamble {
    param([string]$Hash = '', [string]$DisplayHex = '')
    @"
\set ON_ERROR_STOP on
\set VERBOSITY terse
SET client_min_messages = warning;
-- Keep hashes out of the server log, even if a statement below fails.
SET log_min_error_statement = 'panic';
SET log_statement = 'none';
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
DO `$op`$
BEGIN
    IF to_regclass('public.app_users') IS NULL OR to_regclass('public.auth_sessions') IS NULL OR to_regclass('public.auth_login_throttle') IS NULL THEN
        RAISE EXCEPTION 'MANAGE-ERROR: the authentication tables do not exist; run scripts/Update-Database.ps1 -Apply first';
    END IF;
END
`$op`$;
"@
}

$ResultAndCommit = @'
SELECT 'RESULT ' || current_setting('manage.result');
COMMIT;
'@

# Each body is one DO block. Variables are read back with current_setting() because psql
# does not substitute :'name' inside a dollar-quoted body.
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
$password = $null
$hash = $null
try {
    Assert-OpsProjectName -ProjectName $ProjectName

    $needsUsername = $Operation -ne 'List'
    $needsPassword = $Operation -in @('Add', 'ResetPassword')
    $needsRole = $Operation -in @('Add', 'SetRole')
    if ($needsUsername -and -not $Username) { throw "-Username is required for $Operation." }
    if ($Username -and $Username -cnotmatch '\A[a-z0-9._-]{3,64}\z') { throw 'Invalid -Username. Use 3-64 characters from a-z, 0-9, ".", "_" and "-" (lowercase).' }
    if ($needsRole -and -not $Role) { throw "-Role (viewer or operator) is required for $Operation." }
    if ($Role -and -not $needsRole) { throw "-Role is only valid for Add and SetRole." }
    if ($Operation -eq 'Add') {
        if (-not $DisplayName) { throw '-DisplayName is required for Add.' }
        $DisplayName = $DisplayName.Trim()
        if ($DisplayName.Length -lt 1 -or $DisplayName.Length -gt 100) { throw '-DisplayName must have 1 to 100 characters.' }
        if ($DisplayName -match '[\x00-\x1F\x7F]') { throw '-DisplayName must not contain control characters.' }
        try { $null = (New-Object Text.UTF8Encoding($false, $true)).GetBytes($DisplayName) } catch { throw '-DisplayName cannot be encoded as UTF-8.' }
    }
    elseif ($DisplayName) { throw '-DisplayName is only valid for Add.' }
    if ($PasswordEnvironmentVariable -and -not $needsPassword) { throw '-PasswordEnvironmentVariable is only valid for Add and ResetPassword.' }

    $null = Invoke-NativeProcess -FilePath 'docker' -Arguments @('version', '--format', '{{.Server.Version}}')
    $database = Get-ProjectContainer -ProjectName $ProjectName -Service 'db'

    if ($Operation -eq 'List') {
        $listing = Invoke-AdminPsql -ContainerId $database.Id -Sql $ListSql -ReadOnly -Csv
        if ($listing.ExitCode -ne 0) { throw (Format-OpsError $listing) }
        $rows = @($listing.StdOut -split "`n" | Where-Object { $_.Trim() } | ConvertFrom-Csv)
        if ($rows.Count -eq 0) { Write-Host "No accounts in project '$ProjectName'." }
        else { ($rows | Format-Table -AutoSize | Out-String -Width 200).TrimEnd() | Write-Host }
    }
    else {
        $displayHex = ''
        if ($Operation -eq 'Add') {
            $displayHex = -join ((New-Object Text.UTF8Encoding($false)).GetBytes($DisplayName) | ForEach-Object { $_.ToString('x2') })
        }
        if ($needsPassword) {
            $password = Get-NewPassword
            $hash = Get-PasswordHash -Password $password
        }
        $sql = (Get-SqlPreamble -Hash $(if ($hash) { $hash } else { '' }) -DisplayHex $displayHex) + "`n" + $OperationSql[$Operation] + "`n" + $ResultAndCommit
        $redact = @($password, $hash) | Where-Object { $_ }
        $result = Invoke-AdminPsql -ContainerId $database.Id -Sql $sql -Redact $redact
        if ($result.ExitCode -ne 0) { throw (Format-OpsError $result -Redact $redact) }
        $line = @($result.StdOut -split "`n" | Where-Object { $_ -like 'RESULT *' }) | Select-Object -Last 1
        if (-not $line) { throw 'The database did not confirm the change.' }
        Write-Host "OK [$ProjectName] $($line.Substring(7))"
    }
}
catch {
    $message = $_.Exception.Message
    foreach ($secret in @($password, $hash)) { if ($secret) { $message = $message.Replace($secret, '***') } }
    [Console]::Error.WriteLine("ERROR: $message")
    $exitCode = 1
}
exit $exitCode
