<#
.SYNOPSIS
Creates and manages application sign-in accounts in the Compose database.

.DESCRIPTION
There is no sign-up and no seeded account. This script is the only way accounts are
created or changed. Operations:

  Add               create an account (needs -Username -DisplayName -Role and a password; optional -AccountAdmin)
  SetRole           change viewer/operator (needs -Username -Role); revokes the user's sessions
  Disable           block sign-in; revokes the user's sessions and pending action tokens
  Enable            allow sign-in again
  ResetPassword     set a new password (needs a password); revokes the user's sessions and pending action tokens
  Unlock            clear the failed-sign-in throttle for a username (and verified email if set)
  RevokeSessions    sign the user out everywhere
  GrantAccountAdmin grant browser account-management capability (can_manage_accounts = true)
  RevokeAccountAdmin revoke browser account-management capability and revoke the user's sessions
  List              show accounts, capability, email, active session counts and lock state (never hashes)
  LinkOidc          link an external OIDC (issuer, subject) to an existing account
  UnlinkOidc        unlink an external OIDC (issuer, subject) from an account and revoke its sessions
  ListOidc          show admin-managed OIDC identity mappings (optionally filtered by -Username)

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

Role changes, resets, disabling, revoking account-admin and unlinking OIDC revoke the user's
sessions in the same database transaction as the change, so a failure leaves neither half applied.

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

.PARAMETER AccountAdmin
Grant browser account-management capability (can_manage_accounts = true) when creating an account. Add only.

.PARAMETER PasswordEnvironmentVariable
Name of an environment variable that holds the password (Add and ResetPassword). Without
it the script prompts twice.

.PARAMETER OidcIssuer
Exact OIDC issuer URL (1-512 chars, http(s)://..., no whitespace or control chars). LinkOidc and UnlinkOidc only.

.PARAMETER OidcSubject
Exact OIDC subject claim (`sub`, 1-255 chars, no leading/trailing whitespace or control chars). LinkOidc and UnlinkOidc only.

.PARAMETER ProjectName
Docker Compose project. Default cloud-inventory.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Manage-Users.ps1 -Operation Add -Username alice -DisplayName "Alice Example" -Role operator

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Manage-Users.ps1 -Operation GrantAccountAdmin -Username alice

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Manage-Users.ps1 -Operation LinkOidc -Username alice -OidcIssuer "https://login.example.com/v2.0" -OidcSubject "sub-12345"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateSet('Add', 'SetRole', 'Disable', 'Enable', 'ResetPassword', 'Unlock', 'RevokeSessions', 'GrantAccountAdmin', 'RevokeAccountAdmin', 'List', 'LinkOidc', 'UnlinkOidc', 'ListOidc')]
    [string]$Operation,
    [string]$Username,
    [string]$DisplayName,
    [ValidateSet('viewer', 'operator')][string]$Role,
    [switch]$AccountAdmin,
    [string]$PasswordEnvironmentVariable,
    [string]$OidcIssuer,
    [string]$OidcSubject,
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

function ConvertTo-Utf8Hex {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    return -join ((New-Object Text.UTF8Encoding($false)).GetBytes($Text) | ForEach-Object { $_.ToString('x2') })
}

function Test-OidcIdentityParameters {
    param([string]$Issuer, [string]$Subject)
    if ([string]::IsNullOrEmpty($Issuer)) { throw '-OidcIssuer is required for LinkOidc and UnlinkOidc.' }
    if ($Issuer -cne $Issuer.Trim()) { throw '-OidcIssuer must not have leading or trailing whitespace.' }
    if ($Issuer.Length -lt 1 -or $Issuer.Length -gt 512) { throw '-OidcIssuer must have 1 to 512 characters.' }
    if ($Issuer -match '[\x00-\x1F\x7F]') { throw '-OidcIssuer must not contain control characters.' }
    if ($Issuer -cnotmatch '\Ahttps?://[^/?#\s]+(/[^?#\s]*)?\z') { throw '-OidcIssuer must be a valid http(s) issuer URL without query, fragment, or whitespace.' }
    try { $null = (New-Object Text.UTF8Encoding($false, $true)).GetBytes($Issuer) } catch { throw '-OidcIssuer cannot be encoded as UTF-8.' }

    if ([string]::IsNullOrEmpty($Subject)) { throw '-OidcSubject is required for LinkOidc and UnlinkOidc.' }
    if ($Subject -cne $Subject.Trim()) { throw '-OidcSubject must not have leading or trailing whitespace.' }
    if ($Subject.Length -lt 1 -or $Subject.Length -gt 255) { throw '-OidcSubject must have 1 to 255 characters.' }
    if ($Subject -match '[\x00-\x1F\x7F]') { throw '-OidcSubject must not contain control characters.' }
    try { $null = (New-Object Text.UTF8Encoding($false, $true)).GetBytes($Subject) } catch { throw '-OidcSubject cannot be encoded as UTF-8.' }
}

function Get-SqlPreamble {
    param(
        [string]$Hash = '',
        [string]$DisplayHex = '',
        [string]$OidcIssuerHex = '',
        [string]$OidcSubjectHex = '',
        [string]$AccountAdminFlag = 'false'
    )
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
\set m_oidc_issuer_hex '$OidcIssuerHex'
\set m_oidc_subject_hex '$OidcSubjectHex'
\set m_account_admin '$AccountAdminFlag'
BEGIN;
SELECT set_config('manage.username', :'m_username', true) AS a,
       set_config('manage.role', :'m_role', true) AS b,
       set_config('manage.display_hex', :'m_display_hex', true) AS c,
       set_config('manage.password_hash', :'m_hash', true) AS d,
       set_config('manage.oidc_issuer_hex', :'m_oidc_issuer_hex', true) AS e,
       set_config('manage.oidc_subject_hex', :'m_oidc_subject_hex', true) AS f,
       set_config('manage.account_admin', :'m_account_admin', true) AS g,
       set_config('manage.result', '', true) AS h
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
DECLARE
    want_admin boolean := current_setting('manage.account_admin') = 'true';
    has_admin_col boolean;
BEGIN
    IF want_admin THEN
        SELECT EXISTS (
            SELECT 1 FROM pg_attribute
            WHERE attrelid = 'public.app_users'::regclass AND attname = 'can_manage_accounts' AND NOT attisdropped
        ) INTO has_admin_col;
        IF NOT has_admin_col THEN
            RAISE EXCEPTION 'MANAGE-ERROR: the account-admin column does not exist; run scripts/Update-Database.ps1 -Apply first';
        END IF;
        EXECUTE 'INSERT INTO public.app_users (username, display_name, role, password_hash, can_manage_accounts) VALUES ($1, $2, $3, $4, true)'
            USING current_setting('manage.username'),
                  convert_from(decode(current_setting('manage.display_hex'), 'hex'), 'UTF8'),
                  current_setting('manage.role'),
                  current_setting('manage.password_hash');
        PERFORM set_config('manage.result', format('added user %s with role %s (account admin)', current_setting('manage.username'), current_setting('manage.role')), true);
    ELSE
        INSERT INTO public.app_users (username, display_name, role, password_hash)
        VALUES (current_setting('manage.username'),
                convert_from(decode(current_setting('manage.display_hex'), 'hex'), 'UTF8'),
                current_setting('manage.role'),
                current_setting('manage.password_hash'));
        PERFORM set_config('manage.result', format('added user %s with role %s', current_setting('manage.username'), current_setting('manage.role')), true);
    END IF;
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
    IF to_regclass('public.auth_action_tokens') IS NOT NULL THEN
        EXECUTE 'DELETE FROM public.auth_action_tokens WHERE user_id = $1' USING u.id;
    END IF;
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
    UPDATE public.app_users
    SET password_hash = current_setting('manage.password_hash'),
        password_changed_at = GREATEST(clock_timestamp(), password_changed_at + interval '1 microsecond')
    WHERE id = u.id;
    DELETE FROM public.auth_sessions WHERE user_id = u.id;
    GET DIAGNOSTICS n = ROW_COUNT;
    IF to_regclass('public.auth_action_tokens') IS NOT NULL THEN
        EXECUTE 'DELETE FROM public.auth_action_tokens WHERE user_id = $1' USING u.id;
    END IF;
    PERFORM set_config('manage.result', format('password of %s reset; %s session(s) revoked. If the account was locked, run -Operation Unlock', current_setting('manage.username'), n), true);
END
$op$;
'@
    Unlock = @'
DO $op$
DECLARE
    n integer := 0;
    v_email text := NULL;
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_attribute
        WHERE attrelid = 'public.app_users'::regclass AND attname = 'email' AND NOT attisdropped
    ) THEN
        EXECUTE 'SELECT email FROM public.app_users WHERE username = $1 AND email IS NOT NULL AND email_verified_at IS NOT NULL'
            INTO v_email USING current_setting('manage.username');
    END IF;
    IF v_email IS NOT NULL THEN
        DELETE FROM public.auth_login_throttle
        WHERE username_key IN (current_setting('manage.username'), encode(sha256(convert_to(v_email, 'UTF8')), 'hex'));
    ELSE
        DELETE FROM public.auth_login_throttle WHERE username_key = current_setting('manage.username');
    END IF;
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
    GrantAccountAdmin = @'
DO $op$
DECLARE
    u_id bigint;
    u_admin boolean;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_attribute
        WHERE attrelid = 'public.app_users'::regclass AND attname = 'can_manage_accounts' AND NOT attisdropped
    ) THEN
        RAISE EXCEPTION 'MANAGE-ERROR: the account-admin column does not exist; run scripts/Update-Database.ps1 -Apply first';
    END IF;
    EXECUTE 'SELECT id, can_manage_accounts FROM public.app_users WHERE username = $1 FOR UPDATE'
        INTO u_id, u_admin USING current_setting('manage.username');
    IF u_id IS NULL THEN
        RAISE EXCEPTION 'MANAGE-ERROR: user % does not exist', current_setting('manage.username');
    END IF;
    IF u_admin THEN
        PERFORM set_config('manage.result', format('%s already has account-admin capability; nothing changed', current_setting('manage.username')), true);
    ELSE
        EXECUTE 'UPDATE public.app_users SET can_manage_accounts = true WHERE id = $1' USING u_id;
        PERFORM set_config('manage.result', format('granted account-admin capability to %s', current_setting('manage.username')), true);
    END IF;
END
$op$;
'@
    RevokeAccountAdmin = @'
DO $op$
DECLARE
    u_id bigint;
    u_admin boolean;
    n integer := 0;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_attribute
        WHERE attrelid = 'public.app_users'::regclass AND attname = 'can_manage_accounts' AND NOT attisdropped
    ) THEN
        RAISE EXCEPTION 'MANAGE-ERROR: the account-admin column does not exist; run scripts/Update-Database.ps1 -Apply first';
    END IF;
    EXECUTE 'SELECT id, can_manage_accounts FROM public.app_users WHERE username = $1 FOR UPDATE'
        INTO u_id, u_admin USING current_setting('manage.username');
    IF u_id IS NULL THEN
        RAISE EXCEPTION 'MANAGE-ERROR: user % does not exist', current_setting('manage.username');
    END IF;
    IF NOT u_admin THEN
        PERFORM set_config('manage.result', format('%s does not have account-admin capability; nothing changed, sessions kept', current_setting('manage.username')), true);
    ELSE
        EXECUTE 'UPDATE public.app_users SET can_manage_accounts = false WHERE id = $1' USING u_id;
        DELETE FROM public.auth_sessions WHERE user_id = u_id;
        GET DIAGNOSTICS n = ROW_COUNT;
        PERFORM set_config('manage.result', format('revoked account-admin capability from %s; %s session(s) revoked', current_setting('manage.username'), n), true);
    END IF;
END
$op$;
'@
    LinkOidc = @'
DO $op$
DECLARE
    u record;
    existing_user_id bigint;
    v_issuer text := convert_from(decode(current_setting('manage.oidc_issuer_hex'), 'hex'), 'UTF8');
    v_subject text := convert_from(decode(current_setting('manage.oidc_subject_hex'), 'hex'), 'UTF8');
BEGIN
    IF to_regclass('public.app_user_oidc_identities') IS NULL THEN
        RAISE EXCEPTION 'MANAGE-ERROR: the OIDC identity table does not exist; run scripts/Update-Database.ps1 -Apply first';
    END IF;
    SELECT id INTO u FROM public.app_users WHERE username = current_setting('manage.username') FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'MANAGE-ERROR: user % does not exist', current_setting('manage.username'); END IF;
    SELECT user_id INTO existing_user_id FROM public.app_user_oidc_identities WHERE issuer = v_issuer AND subject = v_subject FOR UPDATE;
    IF FOUND THEN
        IF existing_user_id = u.id THEN
            PERFORM set_config('manage.result', format('OIDC identity is already linked to %s; nothing changed', current_setting('manage.username')), true);
        ELSE
            RAISE EXCEPTION 'MANAGE-ERROR: OIDC identity is already linked to another user';
        END IF;
    ELSE
        INSERT INTO public.app_user_oidc_identities (issuer, subject, user_id)
        VALUES (v_issuer, v_subject, u.id);
        PERFORM set_config('manage.result', format('linked OIDC identity to %s', current_setting('manage.username')), true);
    END IF;
EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'MANAGE-ERROR: OIDC identity is already linked to another user';
END
$op$;
'@
    UnlinkOidc = @'
DO $op$
DECLARE
    u record;
    removed integer := 0;
    revoked integer := 0;
    v_issuer text := convert_from(decode(current_setting('manage.oidc_issuer_hex'), 'hex'), 'UTF8');
    v_subject text := convert_from(decode(current_setting('manage.oidc_subject_hex'), 'hex'), 'UTF8');
BEGIN
    IF to_regclass('public.app_user_oidc_identities') IS NULL THEN
        RAISE EXCEPTION 'MANAGE-ERROR: the OIDC identity table does not exist; run scripts/Update-Database.ps1 -Apply first';
    END IF;
    SELECT id INTO u FROM public.app_users WHERE username = current_setting('manage.username') FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'MANAGE-ERROR: user % does not exist', current_setting('manage.username'); END IF;
    DELETE FROM public.app_user_oidc_identities WHERE issuer = v_issuer AND subject = v_subject AND user_id = u.id;
    GET DIAGNOSTICS removed = ROW_COUNT;
    IF removed = 0 THEN
        RAISE EXCEPTION 'MANAGE-ERROR: OIDC identity is not linked to user %', current_setting('manage.username');
    END IF;
    DELETE FROM public.auth_sessions WHERE user_id = u.id;
    GET DIAGNOSTICS revoked = ROW_COUNT;
    PERFORM set_config('manage.result', format('unlinked OIDC identity from %s; %s session(s) revoked', current_setting('manage.username'), revoked), true);
END
$op$;
'@
}

$ListSql = @'
\set ON_ERROR_STOP on
\set VERBOSITY terse
SELECT u.username, u.display_name, u.role,
       coalesce((to_jsonb(u)->>'can_manage_accounts')::boolean, false) AS account_admin,
       coalesce(to_jsonb(u)->>'email', '') AS email,
       u.disabled,
       (SELECT count(*) FROM public.auth_sessions s WHERE s.user_id = u.id AND s.expires_at > now()) AS active_sessions,
       (
           coalesce(t.locked_until > now(), false)
           OR EXISTS (
               SELECT 1 FROM public.auth_login_throttle te
               WHERE (to_jsonb(u)->>'email') IS NOT NULL
                 AND (to_jsonb(u)->>'email_verified_at') IS NOT NULL
                 AND te.username_key = encode(sha256(convert_to(to_jsonb(u)->>'email', 'UTF8')), 'hex')
                 AND te.locked_until > now()
           )
       ) AS locked,
       to_char(u.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_utc,
       to_char(u.password_changed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS password_changed_utc
FROM public.app_users u
LEFT JOIN public.auth_login_throttle t ON t.username_key = u.username
ORDER BY u.username;
'@

function Get-ListOidcSql {
    param([string]$FilterUsername = '')
    @"
\set ON_ERROR_STOP on
\set VERBOSITY terse
\set m_username '$FilterUsername'
SELECT u.username, u.role, u.disabled, o.issuer, o.subject,
       to_char(o.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS linked_utc
FROM public.app_user_oidc_identities o
JOIN public.app_users u ON u.id = o.user_id
WHERE (:'m_username' = '' OR u.username = :'m_username')
ORDER BY u.username, o.issuer COLLATE "C", o.subject COLLATE "C";
"@
}

# ---- main ----------------------------------------------------------------------------------

$exitCode = 0
$password = $null
$hash = $null
try {
    Assert-OpsProjectName -ProjectName $ProjectName

    $needsUsername = $Operation -notin @('List', 'ListOidc')
    $needsPassword = $Operation -in @('Add', 'ResetPassword')
    $needsRole = $Operation -in @('Add', 'SetRole')
    $needsOidc = $Operation -in @('LinkOidc', 'UnlinkOidc')
    if ($needsUsername -and -not $Username) { throw "-Username is required for $Operation." }
    if ($Username -and $Username -cnotmatch '\A[a-z0-9._-]{3,64}\z') { throw 'Invalid -Username. Use 3-64 characters from a-z, 0-9, ".", "_" and "-" (lowercase).' }
    if ($needsRole -and -not $Role) { throw "-Role (viewer or operator) is required for $Operation." }
    if ($Role -and -not $needsRole) { throw "-Role is only valid for Add and SetRole." }
    if ($AccountAdmin -and $Operation -ne 'Add') { throw '-AccountAdmin is only valid for Add (use -Operation GrantAccountAdmin for existing accounts).' }
    if ($Operation -eq 'Add') {
        if (-not $DisplayName) { throw '-DisplayName is required for Add.' }
        $DisplayName = $DisplayName.Trim()
        if ($DisplayName.Length -lt 1 -or $DisplayName.Length -gt 100) { throw '-DisplayName must have 1 to 100 characters.' }
        if ($DisplayName -match '[\x00-\x1F\x7F]') { throw '-DisplayName must not contain control characters.' }
        try { $null = (New-Object Text.UTF8Encoding($false, $true)).GetBytes($DisplayName) } catch { throw '-DisplayName cannot be encoded as UTF-8.' }
    }
    elseif ($DisplayName) { throw '-DisplayName is only valid for Add.' }
    if ($PasswordEnvironmentVariable -and -not $needsPassword) { throw '-PasswordEnvironmentVariable is only valid for Add and ResetPassword.' }
    if ($needsOidc) {
        Test-OidcIdentityParameters -Issuer $OidcIssuer -Subject $OidcSubject
    }
    elseif ($OidcIssuer -or $OidcSubject) {
        throw '-OidcIssuer and -OidcSubject are only valid for LinkOidc and UnlinkOidc.'
    }

    $null = Invoke-NativeProcess -FilePath 'docker' -Arguments @('version', '--format', '{{.Server.Version}}')
    $database = Get-ProjectContainer -ProjectName $ProjectName -Service 'db'

    if ($Operation -eq 'List') {
        $listing = Invoke-AdminPsql -ContainerId $database.Id -Sql $ListSql -ReadOnly -Csv
        if ($listing.ExitCode -ne 0) { throw (Format-OpsError $listing) }
        $rows = @($listing.StdOut -split "`n" | Where-Object { $_.Trim() } | ConvertFrom-Csv)
        if ($rows.Count -eq 0) { Write-Host "No accounts in project '$ProjectName'." }
        else { ($rows | Format-Table -AutoSize | Out-String -Width 240).TrimEnd() | Write-Host }
    }
    elseif ($Operation -eq 'ListOidc') {
        $listing = Invoke-AdminPsql -ContainerId $database.Id -Sql (Get-ListOidcSql -FilterUsername $(if ($Username) { $Username } else { '' })) -ReadOnly -Csv
        if ($listing.ExitCode -ne 0) { throw (Format-OpsError $listing) }
        $rows = @($listing.StdOut -split "`n" | Where-Object { $_.Trim() } | ConvertFrom-Csv)
        if ($rows.Count -eq 0) { Write-Host "No OIDC identity mappings in project '$ProjectName'$(if ($Username) { " for '$Username'" })." }
        else { ($rows | Format-Table -AutoSize | Out-String -Width 240).TrimEnd() | Write-Host }
    }
    else {
        $displayHex = ''
        $issuerHex = ''
        $subjectHex = ''
        if ($Operation -eq 'Add') {
            $displayHex = ConvertTo-Utf8Hex -Text $DisplayName
        }
        if ($needsOidc) {
            $issuerHex = ConvertTo-Utf8Hex -Text $OidcIssuer
            $subjectHex = ConvertTo-Utf8Hex -Text $OidcSubject
        }
        if ($needsPassword) {
            $password = Get-NewPassword
            $hash = Get-PasswordHash -Password $password
        }
        $sql = (Get-SqlPreamble -Hash $(if ($hash) { $hash } else { '' }) -DisplayHex $displayHex -OidcIssuerHex $issuerHex -OidcSubjectHex $subjectHex -AccountAdminFlag $(if ($AccountAdmin) { 'true' } else { 'false' })) + "`n" + $OperationSql[$Operation] + "`n" + $ResultAndCommit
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
