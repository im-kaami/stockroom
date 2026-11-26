<#
.SYNOPSIS
Runs the full application test suite against a brand-new, disposable Compose stack.

.DESCRIPTION
Never touches the live stack (project cloud-inventory, ports 3100/8100). In order:

  1. Preflight: Docker, Node and the frontend test dependency are available.
  2. Records the live stack (container/volume identity and a read-only database fingerprint,
     through scripts/DatabaseRecovery.Common.ps1) and a digest of the source tree.
  3. Generates a project name inventory-test-<10 hex>, per-run credentials (process environment
     only, never written to disk or printed) and an EMPTY --env-file so Compose never reads .env.
  4. Starts only the database of compose.test.yaml (fresh volume), writes the database COMMENT
     'disposable-test:<project>', checks the database really is empty, runs
     scripts/Update-Database.ps1 (dry run, then -Apply; schema version 4 or later is required), checks
     the privilege matrix of inventory_app and inventory_analytics, then starts backend and frontend.
  4b. Provisions disposable sign-in accounts with scripts/Manage-Users.ps1 (see below).
  5. Guard phase: with the marker removed, then wrong, every verifier and the DOM test must refuse
     to run (and the database must be byte-for-byte unchanged); live-looking URLs, the live project
     name, a foreign origin (also TEST_AUTH_ORIGIN) and missing credentials are refused too.
  6. Runs verify_readiness, verify_auth, verify_inventory, verify_movements, verify_item_lifecycle,
     verify_currency (in a verifier container on the test network), then Manage-Users lifecycle checks
     over the published port (revoke, disable, role change, password reset, unlock), then the analytics
     role (Set-AnalyticsAccess -Enable, verify_analytics, -Disable, verify_analytics refuses to connect)
     and the DOM test (frontend/tests/interface.test.cjs, host Node, against the published loopback port).
     Each must exit 0 AND print its pass marker; the DOM run must report 0 skipped.

Authentication of the test stack
  The backend of compose.test.yaml runs with AUTH_COOKIE_SECURE=false and the single allowed browser
  origin http://127.0.0.1:3190 (TEST_AUTH_ORIGIN). Every unsafe request of a verifier or of the DOM test
  must send that value as its Origin header, whatever port it really talks to, plus the X-CSRF-Token
  value returned by POST /api/session.

  Accounts are created after the migrations and after the backend is up (Manage-Users.ps1 hashes in the
  backend container). Names are fixed, passwords are random per run (32 hex characters). The runner puts them
  in ITS PROCESS ENVIRONMENT ONLY: never in a file, a command line (docker compose run -e NAME takes the
  value from the environment), the console or the evidence file (all redacted).

      TEST_OPERATOR_USERNAME   test-operator       TEST_OPERATOR_PASSWORD    role operator   (DOM test, verifiers)
      TEST_VIEWER_USERNAME     test-viewer         TEST_VIEWER_PASSWORD      role viewer     (DOM test, verifiers)
      TEST_OPERATOR2_USERNAME  test-operator-two   TEST_OPERATOR2_PASSWORD   role operator   (verify_auth: second actor)
      TEST_LOCKOUT_USERNAME    test-lockout        TEST_LOCKOUT_PASSWORD     role viewer     (verify_auth: throttle)
      test-lifecycle (operator) is used only by the runner for the Manage-Users checks.

  The DOM test inherits TEST_OPERATOR_*, TEST_VIEWER_* and TEST_AUTH_ORIGIN from this process.
  verify_*.py receive them through compose.test.yaml's verifier service (TEST_AUTH_ORIGIN) and
  `-e NAME` pass-through (accounts). backend/test_support.py refuses to run without them.
  7. Re-runs the migration: must apply 0 migrations and leave the database fingerprint equal;
     readiness is verified again.
  7b. In a SECOND disposable project, builds a legacy-shaped database (pre-migration schema, readable
     learning_notes), migrates it, checks rows/roles/privileges, backs it up and runs a strict isolated
     restore drill (inventory_app must be denied learning_notes, as the migrated manifest records).
  8. Re-checks the live stack and the source tree are unchanged.
  9. Removes only resources owned by this run: each container, network and volume is re-inspected
     immediately before deletion and must carry compose project = this run AND the label
     com.cloud-inventory.test-disposable=true AND a name starting with the project name.
     Any cleanup problem fails the run.

Evidence (no credentials) is written to backups/test-application-<project>.json (git-ignored), also
when the run fails.
Exit code 0 only when every step passed.

.PARAMETER LiveStackAbsentOk
Allow the live stack to be absent (fresh checkout). It is then verified to still be absent at the end.

.PARAMETER InstallFrontendDependencies
If frontend/node_modules/linkedom is missing, install it with `npm ci` inside a node:22-alpine
container that mounts ONLY the frontend folder (npm is not required on the host).

.PARAMETER CleanupProject
Only clean up leftovers of an aborted run (same ownership guards), then exit.

.PARAMETER EvidenceDirectory
Where the evidence JSON is written. Default: backups/ in the repository.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Test-Application.ps1
#>
[CmdletBinding()]
param(
    [switch]$LiveStackAbsentOk,
    [switch]$InstallFrontendDependencies,
    [string]$CleanupProject,
    [string]$EvidenceDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$RepoRoot = Split-Path $PSScriptRoot -Parent
$requestedEvidenceDirectory = $EvidenceDirectory
. (Join-Path $PSScriptRoot 'DatabaseRecovery.Common.ps1')
Set-RecoverySource -ProjectName 'cloud-inventory' -BackupDirectory $requestedEvidenceDirectory

$ComposeFile = Join-Path $RepoRoot 'compose.test.yaml'
$DisposableLabel = 'com.cloud-inventory.test-disposable'
$LiveProject = 'cloud-inventory'
$LivePorts = @(3100, 8100)
$ProjectPattern = '\Ainventory-test-[0-9a-f]{10}\z'
$Verifiers = @('verify_auth.py', 'verify_accounts.py', 'verify_inventory.py', 'verify_movements.py', 'verify_item_lifecycle.py', 'verify_currency.py', 'verify_saved_reports.py')
$MinimumSchemaVersion = 7          # 1 baseline, 2 auth + actors, 3 analytics views, 4 session password revision, 5 OIDC identities/state, 6 account lifecycle + mail tokens, 7 org access sync state
$AuthOrigin = 'http://127.0.0.1:3190'   # the only browser Origin the test backend allows (compose.test.yaml)
# Disposable accounts. Key -> environment prefix TEST_<Key>_USERNAME / TEST_<Key>_PASSWORD. ToVerifiers: handed to the verifier containers.
$Accounts = @(
    [pscustomobject]@{ Key = 'ADMIN';     Username = 'test-admin';        Display = 'Test Admin';        Role = 'operator'; AccountAdmin = $true;  ToVerifiers = $true }
    [pscustomobject]@{ Key = 'ADMIN2';    Username = 'test-admin-two';    Display = 'Test Admin Two';    Role = 'viewer';   AccountAdmin = $true;  ToVerifiers = $true }
    [pscustomobject]@{ Key = 'OPERATOR';  Username = 'test-operator';     Display = 'Test Operator';     Role = 'operator'; AccountAdmin = $false; ToVerifiers = $true }
    [pscustomobject]@{ Key = 'OPERATOR2'; Username = 'test-operator-two'; Display = 'Test Operator Two'; Role = 'operator'; AccountAdmin = $false; ToVerifiers = $true }
    [pscustomobject]@{ Key = 'VIEWER';    Username = 'test-viewer';       Display = 'Test Viewer';       Role = 'viewer';   AccountAdmin = $false; ToVerifiers = $true }
    [pscustomobject]@{ Key = 'LOCKOUT';   Username = 'test-lockout';      Display = 'Test Lockout';      Role = 'viewer';   AccountAdmin = $false; ToVerifiers = $true }
    [pscustomobject]@{ Key = 'LIFECYCLE'; Username = 'test-lifecycle';    Display = 'Test Lifecycle';    Role = 'operator'; AccountAdmin = $false; ToVerifiers = $false }
)
$VerifierAccountVariables = @($Accounts | Where-Object { $_.ToVerifiers } | ForEach-Object { "TEST_$($_.Key)_USERNAME"; "TEST_$($_.Key)_PASSWORD" })
$EnvironmentNames = @('TEST_PROJECT_NAME', 'TEST_POSTGRES_PASSWORD', 'TEST_APP_DB_PASSWORD', 'TEST_DB_MARKER',
    'TEST_EXPECTED_SCHEMA_VERSION', 'TEST_ORIGIN', 'APP_DB_PASSWORD', 'TEST_AUTH_ORIGIN',
    'TEST_LIFECYCLE_PASSWORD', 'TEST_LIFECYCLE_PASSWORD_NEW', 'TEST_ANALYTICS_PASSWORD', 'TEST_ANALYTICS_EXPECT', 'ANALYTICS_DB_PASSWORD',
    'COMPOSE_FILE', 'COMPOSE_PROFILES', 'COMPOSE_ENV_FILES', 'COMPOSE_PROJECT_NAME') + @($Accounts | ForEach-Object { "TEST_$($_.Key)_USERNAME"; "TEST_$($_.Key)_PASSWORD" })

# ---- ownership guards and cleanup -----------------------------------------------------------

function Assert-OwnedProjectName {
    param([string]$Name)
    if ($Name -cnotmatch $ProjectPattern -or $Name -eq $LiveProject) {
        throw "Refusing project name '$Name': only inventory-test-<10 lowercase hex> is ever managed by this script."
    }
}

function Get-ProjectTempDirectory {
    param([string]$Name)
    Assert-OwnedProjectName $Name
    $base = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
    $path = [IO.Path]::GetFullPath((Join-Path $base $Name))
    if ((Split-Path $path -Parent) -ne $base -or (Split-Path $path -Leaf) -ne $Name) { throw "Unexpected temporary path $path" }
    return $path
}

function Get-OwnedResourceIds {
    # Everything Docker reports under this exact Compose project label.
    param([string]$Name)
    Assert-OwnedProjectName $Name
    $filter = "label=com.docker.compose.project=$Name"
    [pscustomobject]@{
        Containers = @(Get-DockerIdList @('ps', '-a', '-q', '--no-trunc', '--filter', $filter))
        Networks   = @(Get-DockerIdList @('network', 'ls', '-q', '--no-trunc', '--filter', $filter))
        Volumes    = @(Get-DockerIdList @('volume', 'ls', '-q', '--filter', $filter))
    }
}

function Get-DockerIdList {
    param([string[]]$Arguments)
    return @((Invoke-Docker -Arguments $Arguments).StdOut -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function Test-OwnedResource {
    # Fresh inspect, called immediately before each deletion. Returns $null when owned, otherwise the reason.
    param([string]$Name, [ValidateSet('container', 'network', 'volume', 'image')][string]$Kind, [string]$Id, [string]$ExpectedTag)
    Assert-OwnedProjectName $Name
    $result = Invoke-Docker -AllowFailure -Arguments @($Kind, 'inspect', $Id)
    if ($result.ExitCode -ne 0) { return $null }   # already gone: nothing to delete
    $object = @($result.StdOut | ConvertFrom-Json)[0]
    switch ($Kind) {
        'container' { $labels = $object.Config.Labels; $actualName = ([string]$object.Name).TrimStart('/'); $prefix = "$Name-" }
        'network'   { $labels = $object.Labels; $actualName = [string]$object.Name; $prefix = "${Name}_" }
        'volume'    { $labels = $object.Labels; $actualName = [string]$object.Name; $prefix = "${Name}_" }
        'image'     { $labels = $object.Config.Labels; $actualName = $ExpectedTag; $prefix = "$Name-" }
    }
    if ($Kind -eq 'image' -and @($object.RepoTags) -notcontains "${ExpectedTag}:latest") { return "image $Id is not tagged ${ExpectedTag}:latest" }
    if (-not $actualName.StartsWith($prefix)) { return "$Kind '$actualName' does not start with '$prefix'" }
    if ($Kind -ne 'image' -and (Get-LabelValue $labels 'com.docker.compose.project') -ne $Name) { return "$Kind '$actualName' is not labelled with compose project $Name" }
    if ((Get-LabelValue $labels $DisposableLabel) -ne 'true') { return "$Kind '$actualName' lacks label $DisposableLabel=true" }
    return $null
}

function Remove-OwnedProject {
    # Deletes only what Test-OwnedResource approves; never `down -v`, never a pattern delete.
    param([string]$Name)
    Assert-OwnedProjectName $Name
    $removed = New-Object Collections.Generic.List[string]
    $errors = New-Object Collections.Generic.List[string]
    $found = Get-OwnedResourceIds $Name
    foreach ($id in $found.Containers) {
        $reason = Test-OwnedResource -Name $Name -Kind container -Id $id
        if ($reason) { $errors.Add("refused to remove container $($id.Substring(0, 12)): $reason"); continue }
        $r = Invoke-Docker -AllowFailure -Arguments @('rm', '--force', '--volumes', $id)
        if ($r.ExitCode -eq 0) { $removed.Add("container $($id.Substring(0, 12))") } else { $errors.Add("container $($id.Substring(0, 12)): $($r.StdErr)") }
    }
    foreach ($id in $found.Networks) {
        $reason = Test-OwnedResource -Name $Name -Kind network -Id $id
        if ($reason) { $errors.Add("refused to remove network $($id.Substring(0, 12)): $reason"); continue }
        $r = Invoke-Docker -AllowFailure -Arguments @('network', 'rm', $id)
        if ($r.ExitCode -eq 0) { $removed.Add("network $($id.Substring(0, 12))") } else { $errors.Add("network $($id.Substring(0, 12)): $($r.StdErr)") }
    }
    foreach ($volumeName in $found.Volumes) {
        $reason = Test-OwnedResource -Name $Name -Kind volume -Id $volumeName
        if ($reason) { $errors.Add("refused to remove volume ${volumeName}: $reason"); continue }
        $r = Invoke-Docker -AllowFailure -Arguments @('volume', 'rm', $volumeName)
        if ($r.ExitCode -eq 0) { $removed.Add("volume $volumeName") } else { $errors.Add("volume ${volumeName}: $($r.StdErr)") }
    }
    foreach ($service in @('backend', 'frontend', 'verifier')) {
        $tag = "$Name-$service"
        $reason = Test-OwnedResource -Name $Name -Kind image -Id $tag -ExpectedTag $tag
        if ($reason) { $errors.Add("refused to remove image ${tag}: $reason"); continue }
        if ($null -eq (Get-DockerObject -Kind image -Name $tag)) { continue }
        $r = Invoke-Docker -AllowFailure -Arguments @('rmi', $tag)
        if ($r.ExitCode -eq 0) { $removed.Add("image $tag") } else { $errors.Add("image ${tag}: $($r.StdErr)") }
    }
    $left = Get-OwnedResourceIds $Name
    foreach ($kind in @('Containers', 'Networks', 'Volumes')) {
        if (@($left.$kind).Count -gt 0) { $errors.Add("$kind still present after cleanup: $(@($left.$kind) -join ', ')") }
    }
    foreach ($service in @('backend', 'frontend', 'verifier')) {
        if ($null -ne (Get-DockerObject -Kind image -Name "$Name-$service")) { $errors.Add("image $Name-$service still present after cleanup") }
    }
    # Temporary directory: validated absolute path, known files only, then the empty directory.
    $temp = Get-ProjectTempDirectory $Name
    if (Test-Path -LiteralPath $temp) {
        try {
            foreach ($file in @('compose.env')) {
                $path = Join-Path $temp $file
                if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
            }
            # The legacy scenario keeps its backup artefacts in <temp>\backups: delete only files with the exact
            # names Backup-Database.ps1 and Test-DatabaseRestore.ps1 generate, then the (non-recursive) folder.
            $tempBackups = Join-Path $temp 'backups'
            if (Test-Path -LiteralPath $tempBackups -PathType Container) {
                foreach ($file in @(Get-ChildItem -LiteralPath $tempBackups -File)) {
                    if ($file.DirectoryName -eq $tempBackups -and $file.Name -cmatch '\A(inventory-\d{8}T\d{6}Z-[0-9a-f]{8}\.(dump|manifest\.json)|restore-drill-\d{8}T\d{6}Z-[0-9a-f]{8}\.json)\z') {
                        Remove-Item -LiteralPath $file.FullName -Force
                    }
                }
                Remove-Item -LiteralPath $tempBackups
            }
            # The pre-0002 fixture applies a copy of migration 0001 alone from <temp>\migrations-v1: only files named
            # like migrations, then the (non-recursive) folder.
            $tempMigrations = Join-Path $temp 'migrations-v1'
            if (Test-Path -LiteralPath $tempMigrations -PathType Container) {
                foreach ($file in @(Get-ChildItem -LiteralPath $tempMigrations -File)) {
                    if ($file.DirectoryName -eq $tempMigrations -and $file.Name -cmatch '\A\d{4}_[a-z0-9_]+\.sql\z') { Remove-Item -LiteralPath $file.FullName -Force }
                }
                Remove-Item -LiteralPath $tempMigrations
            }
            Remove-Item -LiteralPath $temp
            $removed.Add('temporary directory')
        }
        catch { $errors.Add("temporary directory ${temp}: $($_.Exception.Message)") }
    }
    [pscustomobject]@{ Removed = @($removed); Errors = @($errors) }
}

if ($CleanupProject) {
    Assert-DockerAvailable
    $cleanup = Remove-OwnedProject $CleanupProject
    foreach ($item in $cleanup.Removed) { Write-Host "removed $item" }
    foreach ($err in $cleanup.Errors) { Write-Host "CLEANUP ERROR: $err" -ForegroundColor Red }
    if ($cleanup.Errors.Count -gt 0) { exit 1 }
    Write-Host "Cleanup of $CleanupProject complete."
    exit 0
}

# ---- run state ------------------------------------------------------------------------------

$suffix = [guid]::NewGuid().ToString('N').Substring(0, 10)
$Project = "inventory-test-$suffix"
Assert-OwnedProjectName $Project
$Marker = "disposable-test:$Project"
$TempDirectory = Get-ProjectTempDirectory $Project
$EmptyEnvFile = Join-Path $TempDirectory 'compose.env'
$EvidencePath = Join-Path $script:BackupDirectory "test-application-$Project.json"
$startedAt = Get-Date
$steps = New-Object Collections.Generic.List[object]
$failures = New-Object Collections.Generic.List[string]
$secrets = @()
$savedEnvironment = @{}
$createdResources = $false
$evidence = [ordered]@{ project = $Project; marker = $Marker; startedUtc = $startedAt.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); status = 'FAILED' }
$state = @{ Origin = $null; DbId = $null; Version = 0 }
$LegacyProject = $null

function Add-Step {
    param([string]$Name, [bool]$Passed, [string]$Detail = '')
    $shown = $Detail
    foreach ($secret in $secrets) { if ($secret) { $shown = $shown.Replace($secret, '***') } }
    $limit = if ($Passed) { 600 } else { 2400 }
    if ($shown.Length -gt $limit) { $shown = $shown.Substring(0, $limit) + '...' }
    Write-Host ("  [{0}] {1}{2}" -f $(if ($Passed) { 'PASS' } else { 'FAIL' }), $Name, $(if ($shown) { " - $shown" } else { '' }))
    $steps.Add([ordered]@{ name = $Name; passed = $Passed; detail = $shown })
    if (-not $Passed) { $failures.Add("$Name $shown".Trim()) }
}

function New-HexSecret {
    param([int]$Bytes)
    $buffer = New-Object byte[] $Bytes
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($buffer) } finally { $rng.Dispose() }
    return (-join ($buffer | ForEach-Object { $_.ToString('x2') }))
}

function Get-ComposeBase {
    return @('compose', '--profile', 'verify', '-f', $ComposeFile, '--env-file', $EmptyEnvFile, '-p', $Project, '--project-directory', $RepoRoot)
}

function Invoke-Compose {
    param([string[]]$Arguments, [switch]$AllowFailure)
    $splat = @{ Arguments = ((Get-ComposeBase) + $Arguments); InputText = '' }
    if ($AllowFailure) { $splat.AllowFailure = $true }
    Invoke-Docker @splat
}

function Get-ProjectContainerId {
    param([string]$Service)
    $result = Invoke-Docker -Arguments @('ps', '-q', '--no-trunc',
        '--filter', "label=com.docker.compose.project=$Project", '--filter', "label=com.docker.compose.service=$Service")
    $ids = @($result.StdOut -split "`n" | Where-Object { $_.Trim() })
    if ($ids.Count -ne 1) { throw "Expected exactly one running $Project '$Service' container, found $($ids.Count)." }
    $reason = Test-OwnedResource -Name $Project -Kind container -Id $ids[0].Trim()
    if ($reason) { throw $reason }
    return $ids[0].Trim()
}

function Invoke-TestSql {
    # Admin SQL over the test database container's local socket, via stdin.
    param([string]$Sql, [switch]$AllowFailure)
    $splat = @{ InputText = $Sql; Arguments = @('exec', '-i', (Get-ProjectContainerId 'db'), 'psql', '-U', $script:DatabaseAdmin, '-d', $script:DatabaseName, '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1') }
    if ($AllowFailure) { $splat.AllowFailure = $true }
    Invoke-Docker @splat
}

function Set-DatabaseMarker {
    param([string]$Value, [switch]$Clear)
    Assert-OwnedProjectName $Project
    if ($Clear) { $sql = 'COMMENT ON DATABASE inventory IS NULL;' }
    elseif ($Value -cmatch '\Adisposable-test:inventory-test-[0-9a-f]{10}\z') { $sql = "COMMENT ON DATABASE inventory IS '$Value';" }
    else { throw "Unexpected marker text '$Value'" }
    $null = Invoke-TestSql $sql
}

function Get-DatabaseMarker {
    return (Invoke-TestSql "SELECT coalesce(shobj_description(oid, 'pg_database'), '<none>') FROM pg_database WHERE datname = current_database();").StdOut.Trim()
}

function Invoke-Migration {
    param([switch]$Apply, [string]$MigrationsPath)
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot 'Update-Database.ps1'), '-ProjectName', $Project)
    if ($MigrationsPath) { $arguments += @('-MigrationsPath', $MigrationsPath) }
    if ($Apply) { $arguments += '-Apply' }
    Invoke-Native -FilePath (Join-Path $PSHOME 'powershell.exe') -Arguments $arguments -AllowFailure
}

function Invoke-ManageUsers {
    # scripts/Manage-Users.ps1 against the current test project. Passwords are passed only as the NAME of an
    # environment variable (-PasswordEnvironmentVariable); the value stays in this process's environment.
    param([string[]]$Arguments)
    $all = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot 'Manage-Users.ps1')) + $Arguments + @('-ProjectName', $Project)
    Invoke-Native -FilePath (Join-Path $PSHOME 'powershell.exe') -Arguments $all -AllowFailure
}

function Invoke-AnalyticsAccess {
    param([ValidateSet('Enable', 'Disable')][string]$Mode)
    Invoke-Native -AllowFailure -FilePath (Join-Path $PSHOME 'powershell.exe') -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
        (Join-Path $PSScriptRoot 'Set-AnalyticsAccess.ps1'), "-$Mode", '-ProjectName', $Project)
}

# ---- privilege matrix (admin view, role by role) ---------------------------------------------------------------

function Get-PrivilegeMatrixSql {
    # One query returning '<number of checks>|<failed labels>'. Expected result: '<n>|' (nothing failed).
    $rows = New-Object Collections.Generic.List[string]
    function Add-TableRule { param([string]$Role, [string]$Relation, [string[]]$Granted, [string[]]$Denied)
        foreach ($p in $Granted) { $rows.Add("('$Role $p $Relation', has_table_privilege('$Role', '$Relation', '$p'))") }
        foreach ($p in $Denied) { $rows.Add("('$Role no $p $Relation', NOT has_table_privilege('$Role', '$Relation', '$p'))") }
    }
    function Add-ColumnRule { param([string]$Role, [string]$Relation, [string]$Column, [bool]$Allowed, [string]$Privilege = 'UPDATE')
        $expr = "has_column_privilege('$Role', '$Relation', '$Column', '$Privilege')"
        if ($Allowed) { $rows.Add("('$Role $Privilege $Relation.$Column', $expr)") } else { $rows.Add("('$Role no $Privilege $Relation.$Column', NOT $expr)") }
    }
    $all = @('SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER')
    function Minus { param([string[]]$From, [string[]]$Without) @($From | Where-Object { $Without -notcontains $_ }) }
    $app = 'inventory_app'
    Add-TableRule $app 'public.app_users' @('SELECT') (Minus $all @('SELECT'))
    Add-TableRule $app 'public.app_user_oidc_identities' @('SELECT') (Minus $all @('SELECT'))
    Add-TableRule $app 'public.org_access_sync_state' @('SELECT', 'UPDATE') (Minus $all @('SELECT', 'UPDATE'))
    Add-TableRule $app 'public.auth_sessions' @('SELECT', 'INSERT', 'DELETE') (Minus $all @('SELECT', 'INSERT', 'DELETE'))
    Add-TableRule $app 'public.auth_login_throttle' @('SELECT', 'INSERT', 'DELETE') (Minus $all @('SELECT', 'INSERT', 'DELETE'))
    Add-TableRule $app 'public.auth_oidc_states' @('SELECT', 'INSERT', 'DELETE') (Minus $all @('SELECT', 'INSERT', 'DELETE'))
    Add-TableRule $app 'public.auth_account_invites' @('SELECT', 'INSERT', 'DELETE') (Minus $all @('SELECT', 'INSERT', 'DELETE'))
    Add-TableRule $app 'public.auth_action_tokens' @('SELECT', 'INSERT', 'DELETE') (Minus $all @('SELECT', 'INSERT', 'DELETE'))
    Add-TableRule $app 'public.auth_action_throttle' @('SELECT', 'INSERT', 'DELETE') (Minus $all @('SELECT', 'INSERT', 'DELETE'))
    Add-TableRule $app 'public.stock_movements' @('SELECT', 'INSERT') (Minus $all @('SELECT', 'INSERT'))
    Add-TableRule $app 'public.items' @('SELECT', 'INSERT') @('DELETE', 'TRUNCATE')
    Add-TableRule $app 'public.schema_migrations' @('SELECT') (Minus $all @('SELECT'))
    foreach ($column in @('last_seen_at')) { Add-ColumnRule $app 'public.auth_sessions' $column $true }
    # user_password_changed_at (migration 0004): written at INSERT only, never updated, readable for the session lookup.
    foreach ($column in @('token_hash', 'user_id', 'csrf_token', 'created_at', 'expires_at', 'user_password_changed_at')) { Add-ColumnRule $app 'public.auth_sessions' $column $false }
    foreach ($privilege in @('SELECT', 'INSERT')) { $rows.Add("('inventory_app $privilege public.auth_sessions.user_password_changed_at', has_column_privilege('inventory_app', 'public.auth_sessions', 'user_password_changed_at', '$privilege'))") }
    $rows.Add("('inventory_app no REFERENCES public.auth_sessions.user_password_changed_at', NOT has_column_privilege('inventory_app', 'public.auth_sessions', 'user_password_changed_at', 'REFERENCES'))")
    $rows.Add("('inventory_analytics no SELECT public.auth_sessions.user_password_changed_at', NOT has_column_privilege('inventory_analytics', 'public.auth_sessions', 'user_password_changed_at', 'SELECT'))")
    $rows.Add("('auth_sessions.user_password_changed_at is NOT NULL timestamptz without a default', EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = 'public.auth_sessions'::regclass AND a.attname = 'user_password_changed_at' AND NOT a.attisdropped AND a.attnotnull AND NOT a.atthasdef AND format_type(a.atttypid, a.atttypmod) = 'timestamp with time zone'))")
    foreach ($column in @('failure_count', 'window_started_at', 'locked_until')) { Add-ColumnRule $app 'public.auth_login_throttle' $column $true }
    Add-ColumnRule $app 'public.auth_login_throttle' 'username_key' $false
    # Schema 6: least-privilege column-level INSERT and UPDATE allowlists on app_users; can_manage_accounts is never writable by inventory_app.
    foreach ($column in @('username', 'display_name', 'role', 'password_hash', 'email', 'email_verified_at', 'invited_by_user_id')) { Add-ColumnRule $app 'public.app_users' $column $true 'INSERT' }
    foreach ($column in @('id', 'can_manage_accounts', 'disabled', 'created_at', 'password_changed_at')) { Add-ColumnRule $app 'public.app_users' $column $false 'INSERT' }
    foreach ($column in @('role', 'password_hash', 'disabled', 'password_changed_at', 'email', 'email_verified_at')) { Add-ColumnRule $app 'public.app_users' $column $true 'UPDATE' }
    foreach ($column in @('id', 'username', 'display_name', 'created_at', 'can_manage_accounts', 'invited_by_user_id')) { Add-ColumnRule $app 'public.app_users' $column $false 'UPDATE' }
    foreach ($column in @('token_hash', 'expires_at', 'accepted_at', 'accepted_user_id', 'revoked_at')) { Add-ColumnRule $app 'public.auth_account_invites' $column $true }
    foreach ($column in @('id', 'username', 'display_name', 'email', 'role', 'invited_by_user_id', 'created_at')) { Add-ColumnRule $app 'public.auth_account_invites' $column $false }
    foreach ($column in @('token_hash', 'purpose', 'user_id', 'target_email', 'user_password_changed_at', 'created_at', 'expires_at')) { Add-ColumnRule $app 'public.auth_action_tokens' $column $false }
    foreach ($column in @('attempt_count', 'window_started_at', 'locked_until')) { Add-ColumnRule $app 'public.auth_action_throttle' $column $true }
    foreach ($column in @('scope', 'throttle_key')) { Add-ColumnRule $app 'public.auth_action_throttle' $column $false }
    foreach ($column in @('issuer', 'subject', 'user_id')) { Add-ColumnRule $app 'public.app_user_oidc_identities' $column $false }
    foreach ($column in @('actor_user_id', 'actor_username')) { Add-ColumnRule $app 'public.stock_movements' $column $false }
    $rows.Add("('inventory_app USAGE on app_users_id_seq', has_sequence_privilege('inventory_app', 'public.app_users_id_seq', 'USAGE'))")
    $rows.Add("('inventory_app no UPDATE on app_users_id_seq', NOT has_sequence_privilege('inventory_app', 'public.app_users_id_seq', 'UPDATE'))")
    $rows.Add("('inventory_app has actor INSERT columns', has_column_privilege('inventory_app', 'public.stock_movements', 'actor_user_id', 'INSERT') AND has_column_privilege('inventory_app', 'public.stock_movements', 'actor_username', 'INSERT'))")
    $rows.Add("('inventory_app no CREATE on public', NOT has_schema_privilege('inventory_app', 'public', 'CREATE'))")
    $rows.Add("('inventory_app no access to schema analytics', NOT has_schema_privilege('inventory_app', 'analytics', 'USAGE'))")
    $analytics = 'inventory_analytics'
    foreach ($table in @('items', 'stock_movements', 'app_users', 'app_user_oidc_identities', 'org_access_sync_state', 'auth_sessions', 'auth_login_throttle', 'auth_oidc_states', 'auth_account_invites', 'auth_action_tokens', 'auth_action_throttle', 'schema_migrations')) {
        Add-TableRule $analytics "public.$table" @() $all
    }
    foreach ($view in @('analytics.item_stock', 'analytics.stock_movement_daily')) { Add-TableRule $analytics $view @('SELECT') (Minus $all @('SELECT')) }
    $rows.Add("('inventory_analytics USAGE on schema analytics', has_schema_privilege('inventory_analytics', 'analytics', 'USAGE'))")
    $rows.Add("('inventory_analytics no CREATE on analytics', NOT has_schema_privilege('inventory_analytics', 'analytics', 'CREATE'))")
    $rows.Add("('inventory_analytics no CREATE on public', NOT has_schema_privilege('inventory_analytics', 'public', 'CREATE'))")
    $rows.Add("('inventory_analytics no sequence USAGE or SELECT', NOT EXISTS (SELECT 1 FROM pg_sequences s WHERE s.schemaname = 'public' AND (has_sequence_privilege('inventory_analytics', format('%I.%I', s.schemaname, s.sequencename), 'USAGE') OR has_sequence_privilege('inventory_analytics', format('%I.%I', s.schemaname, s.sequencename), 'SELECT'))))")
    $rows.Add("('inventory_analytics is not superuser and has no memberships', (SELECT NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls FROM pg_roles WHERE rolname = 'inventory_analytics') AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member = 'inventory_analytics'::regrole))")
    return "SELECT count(*) || '|' || coalesce(string_agg(label, '; ') FILTER (WHERE NOT ok), '') FROM (VALUES`n" + ($rows -join ",`n") + "`n) AS t(label, ok);"
}

function Test-PrivilegeMatrix {
    # Returns [pscustomobject]@{ Passed; Detail }.
    $result = Invoke-TestSql (Get-PrivilegeMatrixSql) -AllowFailure
    if ($result.ExitCode -ne 0) { return [pscustomobject]@{ Passed = $false; Detail = "query failed: $($result.StdErr)" } }
    $line = @($result.StdOut -split "`n" | Where-Object { $_ -match '\A\d+\|' }) | Select-Object -Last 1
    if (-not $line) { return [pscustomobject]@{ Passed = $false; Detail = "no result: $($result.StdOut)" } }
    $count, $failed = $line.Split('|', 2)
    [pscustomobject]@{ Passed = (([int]$count -ge 90) -and ($failed -eq '')); Detail = "$count checks$(if ($failed) { '; FAILED: ' + $failed })" }
}

function Get-MigrationFileCount {
    return @(Get-ChildItem -LiteralPath (Join-Path $RepoRoot 'database\migrations') -File -Filter '*.sql' | Where-Object { $_.Name -cmatch '\A\d{4}_[a-z0-9_]+\.sql\z' }).Count
}

function Invoke-Verifier {
    # ExtraEnvironment values are non-secret and travel as -e NAME=value. The account credentials (and, for
    # verify_analytics only, the analytics password) travel as -e NAME: Compose then reads the value from this
    # process's environment, so no secret ever appears on a command line.
    param([string]$Script, [hashtable]$ExtraEnvironment = @{})
    $arguments = @('run', '--rm', '-T', '--no-deps')
    foreach ($name in $ExtraEnvironment.Keys) { $arguments += @('-e', "$name=$($ExtraEnvironment[$name])") }
    $passThrough = @($VerifierAccountVariables)
    if ($Script -eq 'verify_analytics.py') { $passThrough += 'TEST_ANALYTICS_PASSWORD' }
    foreach ($name in $passThrough) {
        if ($ExtraEnvironment.ContainsKey($name)) { continue }
        if ([Environment]::GetEnvironmentVariable($name, 'Process')) { $arguments += @('-e', $name) }
    }
    $arguments += @('verifier', 'python', $Script)
    Invoke-Compose -AllowFailure -Arguments $arguments
}

# ---- plain HTTP client for the Manage-Users scenario (no cookie jar: cookies and CSRF are handled by hand) -------

Add-Type -AssemblyName System.Net.Http

function Invoke-TestHttp {
    # Talks to the published frontend port of the current test project. Returns Status, Body (parsed JSON or $null),
    # Text and Cookie (the session cookie 'name=value' the response set, or $null).
    param([string]$Method, [string]$Path, $Body = $null, [string]$Cookie, [string]$Csrf, [string]$Origin = $AuthOrigin)
    $handler = New-Object Net.Http.HttpClientHandler
    $handler.UseCookies = $false
    $handler.AllowAutoRedirect = $false
    $client = New-Object Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(30)
    try {
        $request = New-Object Net.Http.HttpRequestMessage((New-Object Net.Http.HttpMethod($Method)), ($state.Origin + $Path))
        if ($null -ne $Body) { $request.Content = New-Object Net.Http.StringContent(($Body | ConvertTo-Json -Compress), [Text.Encoding]::UTF8, 'application/json') }
        if ($Origin) { $null = $request.Headers.TryAddWithoutValidation('Origin', $Origin) }
        if ($Cookie) { $null = $request.Headers.TryAddWithoutValidation('Cookie', $Cookie) }
        if ($Csrf) { $null = $request.Headers.TryAddWithoutValidation('X-CSRF-Token', $Csrf) }
        $response = $client.SendAsync($request).GetAwaiter().GetResult()
        $text = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $parsed = $null
        if ($text) { try { $parsed = $text | ConvertFrom-Json } catch { $parsed = $null } }
        $set = $null
        $headerValues = $null
        if ($response.Headers.TryGetValues('Set-Cookie', [ref]$headerValues)) {
            $first = @($headerValues)[0]
            $pair = $first.Split(';')[0]
            if ($pair -match '\A[^=]+=.+\z' -and $first -notmatch '(?i)max-age=0') { $set = $pair }
        }
        [pscustomobject]@{ Status = [int]$response.StatusCode; Body = $parsed; Text = $text; Cookie = $set }
    }
    finally { $client.Dispose(); $handler.Dispose() }
}

function Connect-TestAccount {
    # Signs in with a password taken from the named environment variable; returns the HTTP result plus Csrf.
    param([string]$Username, [string]$PasswordVariable)
    $password = [Environment]::GetEnvironmentVariable($PasswordVariable, 'Process')
    $result = Invoke-TestHttp -Method POST -Path '/api/session' -Body @{ username = $Username; password = $password }
    $csrf = $null
    if ($result.Status -eq 200 -and $null -ne $result.Body) { $csrf = [string]$result.Body.csrf_token }
    $result | Add-Member -NotePropertyName Csrf -NotePropertyValue $csrf -PassThru
}

function Get-SessionStatus {
    param([string]$Cookie)
    return (Invoke-TestHttp -Method GET -Path '/api/session' -Cookie $Cookie).Status
}

function Test-VerifierPassed {
    param($Result, [string]$Script)
    $name = [IO.Path]::GetFileNameWithoutExtension($Script)
    return ($Result.ExitCode -eq 0) -and (@($Result.StdOut -split "`n" | Where-Object { $_.Trim() -eq "VERIFIER-PASS $name" }).Count -eq 1)
}

function Get-FailureText {
    # What went wrong in a verifier run: exit code, the end of stdout and of stderr. Docker Compose progress lines
    # ('Container ... Creating') and the PowerShell error-record decoration around them are dropped, so the
    # Python traceback survives truncation.
    param($Result)
    $noise = '^\s*(Container |Network |Volume |Image )|^\s*(At [A-Za-z]:|\+ |CategoryInfo|FullyQualifiedErrorId)|docker\.exe\s*:'
    $standardError = (@($Result.StdErr -split "`n" | Where-Object { $_.Trim() -and ($_ -notmatch $noise) }) -join ' | ')
    $standardOutput = (@($Result.StdOut -split "`n" | Where-Object { $_.Trim() }) -join ' | ')
    if ($standardOutput.Length -gt 600) { $standardOutput = '...' + $standardOutput.Substring($standardOutput.Length - 600) }
    if ($standardError.Length -gt 1400) { $standardError = '...' + $standardError.Substring($standardError.Length - 1400) }
    return "exit $($Result.ExitCode): stdout: $standardOutput; stderr: $standardError"
}

function Test-Refused {
    param($Result)
    return ($Result.ExitCode -ne 0) -and (($Result.StdErr + $Result.StdOut) -match 'REFUSED:')
}

function Invoke-DomTest {
    param([hashtable]$EnvironmentOverrides = @{})
    $saved = @{}
    foreach ($name in @('TEST_ORIGIN', 'TEST_PROJECT_NAME', 'TEST_DB_MARKER')) { $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
    try {
        [Environment]::SetEnvironmentVariable('TEST_ORIGIN', $state.Origin, 'Process')
        [Environment]::SetEnvironmentVariable('TEST_PROJECT_NAME', $Project, 'Process')
        [Environment]::SetEnvironmentVariable('TEST_DB_MARKER', $Marker, 'Process')
        foreach ($name in $EnvironmentOverrides.Keys) { [Environment]::SetEnvironmentVariable($name, $EnvironmentOverrides[$name], 'Process') }
        Invoke-Native -FilePath $script:NodePath -AllowFailure -Arguments @('--test', '--test-reporter=tap', (Join-Path $RepoRoot 'frontend\tests\interface.test.cjs'))
    }
    finally {
        foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process') }
    }
}

function Get-TapCount {
    param([string]$Text, [string]$Name)
    $match = [regex]::Match($Text, "(?m)^# $Name (\d+)\s*$")
    if (-not $match.Success) { return -1 }
    return [int]$match.Groups[1].Value
}

function Get-SourceDigest {
    # SHA-256 over relative path + file hash of everything the tests could conceivably write into.
    $files = New-Object Collections.Generic.List[IO.FileInfo]
    foreach ($folder in @('backend', 'frontend', 'database', 'scripts')) {
        $base = Join-Path $RepoRoot $folder
        if (-not (Test-Path -LiteralPath $base)) { continue }
        Get-ChildItem -LiteralPath $base -File -Recurse | Where-Object { $_.FullName -notmatch '\\(node_modules|__pycache__)\\' } | ForEach-Object { $files.Add($_) }
    }
    foreach ($name in @('compose.yaml', 'compose.test.yaml', '.gitattributes', '.gitignore', '.env.example')) {
        $path = Join-Path $RepoRoot $name
        if (Test-Path -LiteralPath $path) { $files.Add((Get-Item -LiteralPath $path)) }
    }
    $lines = @($files | ForEach-Object { '{0}|{1}' -f $_.FullName.Substring($RepoRoot.Length), (Get-FileSha256 $_.FullName) } | Sort-Object)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($lines -join "`n"))))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
    [pscustomobject]@{ Files = $lines.Count; Sha256 = $hash; Lines = $lines }
}

function Compare-SourceLines {
    # Which files were added, removed or changed between two digests (error evidence when the tree moved during the run).
    param($Before, $After)
    $map = { param($lines) $h = @{}; foreach ($l in $lines) { $p = $l.Split('|'); $h[$p[0]] = $p[1] }; $h }
    $b = & $map $Before.Lines; $a = & $map $After.Lines
    $changes = New-Object Collections.Generic.List[string]
    foreach ($key in @(@($a.Keys) + @($b.Keys) | Sort-Object -Unique)) {
        if (-not $b.ContainsKey($key)) { $changes.Add("added $key") }
        elseif (-not $a.ContainsKey($key)) { $changes.Add("removed $key") }
        elseif ($a[$key] -ne $b[$key]) { $changes.Add("changed $key") }
    }
    return @($changes)
}

function Get-LiveSnapshot {
    # Read-only: docker inspect plus the existing read-only fingerprint query. Returns $null when absent and allowed.
    if ($script:SourceComposeProject -ne $LiveProject) { throw 'Recovery helper source is not the live project.' }
    try { $container = Get-SourceContainer }
    catch {
        if ($LiveStackAbsentOk -and $_.Exception.Message -match 'found 0') { return $null }
        throw
    }
    $others = @()
    $listing = Invoke-Docker -Arguments @('ps', '-a', '-q', '--no-trunc', '--filter', "label=com.docker.compose.project=$LiveProject")
    foreach ($id in @($listing.StdOut -split "`n" | Where-Object { $_.Trim() } | Sort-Object)) {
        $object = Get-DockerObject -Kind container -Name $id.Trim()
        $others += ('{0}|{1}|running={2}|started={3}|restarts={4}' -f $object.Id, ([string]$object.Name).TrimStart('/'), $object.State.Running, $object.State.StartedAt, $object.RestartCount)
    }
    $volumes = @((Invoke-Docker -Arguments @('volume', 'ls', '-q', '--filter', "label=com.docker.compose.project=$LiveProject")).StdOut -split "`n" | Where-Object { $_.Trim() } | Sort-Object)
    [pscustomobject]@{
        Identity    = Get-SourceIdentity $container
        Fingerprint = Get-DatabaseFingerprint -Container $container.Id
        Stack       = ($others -join "`n")
        Volumes     = ($volumes -join ',')
    }
}

# A database shaped like the one that existed BEFORE migration 0001: the two inventory tables without the
# currency columns, the practice table learning_notes that inventory_app may still read, and both roles.
$LegacyFixtureSql = @'
CREATE ROLE inventory_app LOGIN;
CREATE ROLE inventory_learning LOGIN;
CREATE TABLE public.items (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sku varchar(64) NOT NULL UNIQUE CHECK (length(trim(sku)) > 0),
    name varchar(200) NOT NULL CHECK (length(trim(name)) > 0),
    quantity integer NOT NULL DEFAULT 0 CHECK (quantity >= 0),
    minimum_stock integer NOT NULL DEFAULT 0 CHECK (minimum_stock >= 0),
    unit_cost numeric(12,2) NOT NULL CHECK (unit_cost >= 0),
    archived boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE public.stock_movements (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    item_id bigint NOT NULL REFERENCES public.items(id) ON DELETE RESTRICT,
    change integer NOT NULL CHECK (change <> 0),
    reason varchar(500) NOT NULL CHECK (length(trim(reason)) > 0),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX stock_movements_item_date ON public.stock_movements (item_id, created_at);
CREATE TABLE public.learning_notes (id integer PRIMARY KEY, note text NOT NULL);
INSERT INTO public.learning_notes VALUES (1, 'legacy practice note');
INSERT INTO public.items (sku, name, quantity, minimum_stock, unit_cost) VALUES
    ('LEGACY-A', 'Legacy item A', 5, 1, 2.50), ('LEGACY-B', 'Legacy item B', 2, 1, 10.00), ('LEGACY-C', 'Legacy item C', 0, 0, 0.99);
INSERT INTO public.stock_movements (item_id, change, reason)
    SELECT id, quantity, 'legacy opening stock' FROM public.items WHERE quantity > 0;
GRANT CONNECT ON DATABASE inventory TO inventory_app, inventory_learning;
GRANT USAGE ON SCHEMA public TO inventory_app, inventory_learning;
GRANT SELECT, INSERT ON public.items, public.stock_movements TO inventory_app;
GRANT UPDATE (quantity) ON public.items TO inventory_app;
GRANT UPDATE (name, minimum_stock, unit_cost, archived) ON public.items TO inventory_app;
GRANT USAGE, SELECT ON SEQUENCE public.items_id_seq, public.stock_movements_id_seq TO inventory_app;
GRANT SELECT ON public.learning_notes TO inventory_app, inventory_learning;
'@

# Hash of the columns that exist both before and after the migration, per table.
$LegacyDigestSql = @'
SELECT 'items|' || count(*) || '|' || coalesce(md5(string_agg(concat_ws('~', id, sku, name, quantity, minimum_stock, unit_cost, archived, created_at), E'\n' ORDER BY id)), '-') FROM public.items
UNION ALL SELECT 'stock_movements|' || count(*) || '|' || coalesce(md5(string_agg(concat_ws('~', id, item_id, change, reason, created_at), E'\n' ORDER BY id)), '-') FROM public.stock_movements
UNION ALL SELECT 'learning_notes|' || count(*) || '|' || coalesce(md5(string_agg(concat_ws('~', id, note), E'\n' ORDER BY id)), '-') FROM public.learning_notes
ORDER BY 1;
'@

function Invoke-LegacyUpgradeScenario {
    # Second, separate disposable project. Temporarily points the shared helpers (which read the script-scope
    # $Project, $Marker and $EmptyEnvFile) at it, and always restores them.
    param([Parameter(Mandatory)][string]$LegacyName)
    Assert-OwnedProjectName $LegacyName
    $legacyMarker = "disposable-test:$LegacyName"
    $legacyTemp = Get-ProjectTempDirectory $LegacyName
    $legacyBackups = Join-Path $legacyTemp 'backups'
    $original = @{ Project = $script:Project; Marker = $script:Marker; EmptyEnvFile = $script:EmptyEnvFile
        EnvProject = [Environment]::GetEnvironmentVariable('TEST_PROJECT_NAME', 'Process'); EnvMarker = [Environment]::GetEnvironmentVariable('TEST_DB_MARKER', 'Process') }
    $detail = [ordered]@{ project = $LegacyName }
    try {
        New-Item -ItemType Directory -Path $legacyBackups -Force | Out-Null
        $script:Project = $LegacyName; $script:Marker = $legacyMarker; $script:EmptyEnvFile = Join-Path $legacyTemp 'compose.env'
        Write-Utf8File -Path $script:EmptyEnvFile -Text "# Intentionally empty: stops Docker Compose from reading the repository .env.`n"
        [Environment]::SetEnvironmentVariable('TEST_PROJECT_NAME', $LegacyName, 'Process')
        [Environment]::SetEnvironmentVariable('TEST_DB_MARKER', $legacyMarker, 'Process')

        $null = Invoke-Compose @('up', '-d', '--wait', '--wait-timeout', '180', 'db')
        $legacyDb = Get-ProjectContainerId 'db'
        Set-DatabaseMarker $legacyMarker
        $null = Invoke-TestSql $LegacyFixtureSql
        $before = @((Invoke-TestSql $LegacyDigestSql).StdOut -split "`n" | Where-Object { $_.Trim() })
        Add-Step 'Legacy scratch database built (pre-migration shape, no ledger)' (($before.Count -eq 3) -and ((Invoke-TestSql "SELECT coalesce(to_regclass('public.schema_migrations')::text, '-') || '|' || (has_table_privilege('inventory_app', 'public.learning_notes', 'SELECT'))::text").StdOut.Trim() -eq '-|true')) "project $LegacyName; $($before -join '; ')"

        # Stage 1: a database that stops at schema version 1 (before authentication and movement actors). The runner applies a
        # byte-identical copy of migration 0001 alone from a scratch folder, so the ledger checksum matches the real file later.
        $v1Folder = Join-Path $legacyTemp 'migrations-v1'
        New-Item -ItemType Directory -Path $v1Folder -Force | Out-Null
        $firstMigration = @(Get-ChildItem -LiteralPath (Join-Path $RepoRoot 'database\migrations') -File -Filter '0001_*.sql')
        if ($firstMigration.Count -ne 1) { throw 'Expected exactly one 0001 migration file.' }
        Copy-Item -LiteralPath $firstMigration[0].FullName -Destination (Join-Path $v1Folder $firstMigration[0].Name)
        $applyV1 = Invoke-Migration -Apply -MigrationsPath $v1Folder
        Add-Step 'Legacy database: schema version 1 (pre-authentication) applies from migration 0001 alone' (($applyV1.ExitCode -eq 0) -and ($applyV1.StdOut -match 'APPLY complete: 1 migration\(s\) applied in this run\. Schema version: 1\.')) ($applyV1.StdOut -split "`n" | Select-Object -Last 1)
        $v1Shape = (Invoke-TestSql "SELECT coalesce(to_regclass('public.app_users')::text, '-') || '|' || coalesce(to_regclass('public.auth_sessions')::text, '-') || '|' || (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'stock_movements' AND column_name LIKE 'actor\_%') || '|' || (SELECT max(version) FROM public.schema_migrations) || '|' || coalesce(to_regclass('analytics.item_stock')::text, '-');").StdOut.Trim()
        Add-Step 'Legacy database at schema 1 has no account tables, no actor columns and no analytics views' ($v1Shape -ceq '-|-|0|1|-') $v1Shape
        # A movement written in the schema-1 era, so there are rows from before AND after the baseline migration.
        $null = Invoke-TestSql @'
BEGIN;
INSERT INTO public.stock_movements (item_id, change, reason) SELECT id, 1, 'schema 1 era delivery' FROM public.items WHERE sku = 'LEGACY-C';
UPDATE public.items SET quantity = quantity + 1 WHERE sku = 'LEGACY-C';
COMMIT;
'@
        $before = @((Invoke-TestSql $LegacyDigestSql).StdOut -split "`n" | Where-Object { $_.Trim() })
        $movementsBefore = (Invoke-TestSql 'SELECT count(*) FROM public.stock_movements;').StdOut.Trim()
        Add-Step 'Legacy database at schema 1 holds movements without any actor information' (($before.Count -eq 3) -and ($movementsBefore -eq '3')) "movements=$movementsBefore; $($before -join '; ')"

        # Stage 2: the real migration set (0002 authentication and actors, 0003 analytics views) on top of that history.
        $apply = Invoke-Migration -Apply
        $expectedApplied = $state.Version - 1
        Add-Step 'Legacy database: migrations after schema 1 apply (authentication, actors, analytics views)' (($apply.ExitCode -eq 0) -and ($apply.StdOut -match "APPLY complete: $expectedApplied migration\(s\) applied in this run\. Schema version: $($state.Version)\.")) ($apply.StdOut -split "`n" | Select-Object -Last 1)
        $after = @((Invoke-TestSql $LegacyDigestSql).StdOut -split "`n" | Where-Object { $_.Trim() })
        Add-Step 'Legacy rows preserved by the migration (items, stock_movements, learning_notes row counts and hashes)' (($before -join "`n") -ceq ($after -join "`n")) ($after -join '; ')
        $accounts = (Invoke-TestSql @"
SELECT (SELECT count(*) FROM public.stock_movements)
 || '|' || (SELECT count(*) FROM public.stock_movements WHERE actor_user_id IS NULL AND actor_username IS NULL)
 || '|' || (SELECT count(*) FROM public.app_users) || '|' || (SELECT count(*) FROM public.auth_sessions) || '|' || (SELECT count(*) FROM public.auth_login_throttle)
 || '|' || (SELECT convalidated FROM pg_constraint WHERE conname = 'stock_movements_actor_required' AND conrelid = 'public.stock_movements'::regclass)
 || '|' || (SELECT count(*) FROM pg_constraint WHERE conrelid = 'public.stock_movements'::regclass AND conname IN ('stock_movements_actor_pair_fkey', 'stock_movements_actor_user_id_fkey', 'stock_movements_actor_both_or_neither'))
 || '|' || (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'inventory_analytics')
 || '|' || (SELECT rolpassword IS NULL FROM pg_authid WHERE rolname = 'inventory_analytics')
 || '|' || (SELECT count(*) FROM analytics.item_stock) || '|' || (SELECT count(*) FROM analytics.stock_movement_daily);
"@).StdOut.Trim()
        Add-Step 'Legacy movements keep NULL actors; account tables exist and are empty; actor_required stays NOT VALID; analytics role is NOLOGIN without a password; views read the legacy data' ($accounts -ceq '3|3|0|0|0|false|3|false|true|3|3') "movements|null actors|users|sessions|throttle|actor_required validated|actor constraints|analytics login|analytics password null|item rows|daily rows = $accounts"
        $privileges = Test-PrivilegeMatrix
        Add-Step 'Legacy database: privilege matrix of inventory_app and inventory_analytics after the migrations' $privileges.Passed $privileges.Detail
        # New writes after the upgrade must name an actor; the old rows stay as they are. Everything here runs in rolled-back transactions.
        $noActor = Invoke-TestSql -AllowFailure @'
BEGIN;
SET LOCAL ROLE inventory_app;
INSERT INTO public.stock_movements (item_id, change, reason) SELECT id, 1, 'no actor' FROM public.items WHERE sku = 'LEGACY-C';
ROLLBACK;
'@
        Add-Step 'Legacy database: inventory_app cannot add a movement without an actor (stock_movements_actor_required)' (($noActor.ExitCode -ne 0) -and ($noActor.StdErr -match 'stock_movements_actor_required')) "exit $($noActor.ExitCode)"
        $withActor = Invoke-TestSql -AllowFailure @'
BEGIN;
INSERT INTO public.app_users (username, display_name, role, password_hash)
    VALUES ('legacy-actor', 'Legacy Actor', 'operator', '$argon2id$v=19$m=65536,t=3,p=4$cGxhY2Vob2xkZXI$cGxhY2Vob2xkZXJwbGFjZWhvbGRlcnBsYWNlaG9sZGVy');
SET LOCAL ROLE inventory_app;
INSERT INTO public.stock_movements (item_id, change, reason, actor_user_id, actor_username)
    SELECT i.id, 1, 'with actor', u.id, u.username FROM public.items i, public.app_users u WHERE i.sku = 'LEGACY-C' AND u.username = 'legacy-actor';
RESET ROLE;
SELECT count(*) FILTER (WHERE actor_user_id IS NOT NULL) || '/' || count(*) FILTER (WHERE actor_user_id IS NULL) FROM public.stock_movements;
ROLLBACK;
'@
        $actorCounts = @($withActor.StdOut -split "`n" | Where-Object { $_ -match '\A\d+/\d+\z' }) | Select-Object -Last 1
        Add-Step 'Legacy database: with an actor the insert works next to the old NULL-actor rows (rolled back afterwards)' (($withActor.ExitCode -eq 0) -and ($actorCounts -ceq '1/3')) "actor/no-actor rows inside the transaction = $actorCounts; $($withActor.StdErr)"
        $afterProbe = @((Invoke-TestSql $LegacyDigestSql).StdOut -split "`n" | Where-Object { $_.Trim() })
        $usersAfterProbe = (Invoke-TestSql 'SELECT count(*) FROM public.app_users;').StdOut.Trim()
        Add-Step 'Legacy database: the probes left no trace' ((($afterProbe -join "`n") -ceq ($before -join "`n")) -and ($usersAfterProbe -eq '0')) "users=$usersAfterProbe"
        $grants = (Invoke-TestSql @"
SELECT (to_regclass('public.learning_notes') IS NOT NULL)::text
 || '|' || (SELECT count(*) FROM pg_roles WHERE rolname IN ('inventory_app', 'inventory_learning'))
 || '|' || has_table_privilege('inventory_app', 'public.learning_notes', 'SELECT')
 || '|' || has_table_privilege('inventory_learning', 'public.learning_notes', 'SELECT')
 || '|' || has_table_privilege('inventory_app', 'public.items', 'SELECT')
 || '|' || has_table_privilege('inventory_app', 'public.schema_migrations', 'SELECT')
 || '|' || has_table_privilege('inventory_app', 'public.schema_migrations', 'INSERT');
"@).StdOut.Trim()
        Add-Step 'Legacy database: learning_notes, both roles and the learning role kept; inventory_app learning_notes access revoked; ledger read-only' ($grants -ceq 'true|2|false|true|true|true|false') "table|roles|app notes|learning notes|app items|app ledger select|app ledger insert = $grants"
        $rerun = Invoke-Migration -Apply
        Add-Step 'Legacy database: re-running the migration applies 0' (($rerun.ExitCode -eq 0) -and ($rerun.StdOut -match "APPLY complete: 0 migration\(s\) applied in this run\. Schema version: $($state.Version)\.")) ($rerun.StdOut -split "`n" | Select-Object -Last 1)

        # Backup and strict restore of the migrated legacy-shaped database, entirely inside the scratch project.
        $backupRun = Invoke-Native -AllowFailure -FilePath (Join-Path $PSHOME 'powershell.exe') -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot 'Backup-Database.ps1'), '-ProjectName', $LegacyName, '-BackupDirectory', $legacyBackups)
        $dumps = @(Get-ChildItem -LiteralPath $legacyBackups -File -Filter 'inventory-*.dump')
        Add-Step 'Legacy database: backup taken in the scratch project' (($backupRun.ExitCode -eq 0) -and ($dumps.Count -eq 1)) "exit $($backupRun.ExitCode), $($dumps.Count) dump(s)$(if ($backupRun.ExitCode -ne 0) { ': ' + $backupRun.StdOut + ' ' + $backupRun.StdErr })"
        if ($dumps.Count -ne 1) { throw 'No legacy backup to restore.' }
        $restore = Invoke-Native -AllowFailure -FilePath (Join-Path $PSHOME 'powershell.exe') -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot 'Test-DatabaseRestore.ps1'), '-ProjectName', $LegacyName, '-BackupDirectory', $legacyBackups, '-BackupPath', $dumps[0].FullName)
        $restoreText = $restore.StdOut
        $failedLines = @($restoreText -split "`n" | Where-Object { $_ -match '\[FAIL\]' })
        $expectations = [ordered]@{
            'strict restore passed'                                = 'RESTORE DRILL PASSED'
            'restored equals the live legacy source'               = '\[PASS\] Restored database equals the live source fingerprint'
            'inventory_app denied learning_notes (migrated ACL)'   = '\[PASS\] inventory_app cannot read learning_notes \(migrated backup: SELECT not granted in manifest\) - denied with SQLSTATE 42501'
            'inventory_learning still reads learning_notes'        = '\[PASS\] inventory_learning reads learning_notes - allowed'
            'inventory_app reads schema_migrations'                = '\[PASS\] inventory_app reads schema_migrations - allowed'
            'inventory_app cannot write schema_migrations'         = '\[PASS\] inventory_app cannot insert into schema_migrations - denied'
            'inventory_app cannot update the 0004 revision column' = '\[PASS\] inventory_app cannot update auth_sessions\.user_password_changed_at - denied with SQLSTATE 42501'
            'admin identity checks skip: the legacy database has no account rows' = '\[SKIP\] inventory_admin cannot change an account username \(trigger, 23001\) - '
        }
        $missingExpectations = @($expectations.Keys | Where-Object { $restoreText -notmatch $expectations[$_] })
        Add-Step 'Legacy database: strict isolated restore passes with the migrated notes privilege expectations' (($restore.ExitCode -eq 0) -and ($failedLines.Count -eq 0) -and ($missingExpectations.Count -eq 0)) $(if (($restore.ExitCode -eq 0) -and ($failedLines.Count -eq 0) -and ($missingExpectations.Count -eq 0)) { "exit 0; checked: $($expectations.Keys -join '; ')" } else { "exit $($restore.ExitCode); failed lines: $($failedLines -join ' | '); missing: $($missingExpectations -join ', '); $($restore.StdErr)" })
        $detail.restoreSkippedChecks = @($restoreText -split "`n" | Where-Object { $_ -match '\[SKIP\]' }).Count
        $detail.migratedRowDigest = $after
    }
    finally {
        $script:Project = $original.Project; $script:Marker = $original.Marker; $script:EmptyEnvFile = $original.EmptyEnvFile
        [Environment]::SetEnvironmentVariable('TEST_PROJECT_NAME', $original.EnvProject, 'Process')
        [Environment]::SetEnvironmentVariable('TEST_DB_MARKER', $original.EnvMarker, 'Process')
    }
    return $detail
}

function Invoke-AccountOperationsScenario {
    # The administrator's account operations must really end live sessions: runs Manage-Users.ps1 against one
    # disposable account while the runner holds sessions for it, over the published port (through nginx).
    $name = 'test-lifecycle'
    $generic = 'Invalid username or password'
    $ops = { param($run, $pattern) ($run.ExitCode -eq 0) -and ($run.StdOut -match $pattern) }
    $short = { param($run) if ($run.ExitCode -eq 0) { ($run.StdOut -split "`n" | Select-Object -Last 1) } else { "exit $($run.ExitCode): $($run.StdOut) $($run.StdErr)" } }

    $a = Connect-TestAccount $name 'TEST_LIFECYCLE_PASSWORD'
    $whoami = if ($a.Cookie) { Invoke-TestHttp -Method GET -Path '/api/session' -Cookie $a.Cookie } else { $null }
    Add-Step 'Account operations: the operator signs in over the published port and the session is valid' (($a.Status -eq 200) -and $a.Cookie -and $a.Csrf -and ($null -ne $whoami) -and ($whoami.Status -eq 200) -and ($whoami.Body.user.username -ceq $name) -and ($whoami.Body.user.role -ceq 'operator')) "HTTP $($a.Status)"

    $run = Invoke-ManageUsers @('-Operation', 'RevokeSessions', '-Username', $name)
    Add-Step 'RevokeSessions ends the live session' ((& $ops $run '1 session\(s\) revoked for test-lifecycle') -and ((Get-SessionStatus $a.Cookie) -eq 401)) (& $short $run)

    $a = Connect-TestAccount $name 'TEST_LIFECYCLE_PASSWORD'
    $run = Invoke-ManageUsers @('-Operation', 'Disable', '-Username', $name)
    $blocked = Connect-TestAccount $name 'TEST_LIFECYCLE_PASSWORD'
    Add-Step 'Disable revokes the session and refuses sign-in with the same generic message as a wrong password' ((& $ops $run 'test-lifecycle disabled; 1 session\(s\) revoked') -and ((Get-SessionStatus $a.Cookie) -eq 401) -and ($blocked.Status -eq 401) -and ($blocked.Body.detail -ceq $generic)) "$(& $short $run); sign-in HTTP $($blocked.Status)"
    $run = Invoke-ManageUsers @('-Operation', 'Enable', '-Username', $name)
    $a = Connect-TestAccount $name 'TEST_LIFECYCLE_PASSWORD'
    Add-Step 'Enable allows sign-in again' ((& $ops $run 'test-lifecycle enabled') -and ($a.Status -eq 200) -and $a.Cookie) (& $short $run)

    $run = Invoke-ManageUsers @('-Operation', 'SetRole', '-Username', $name, '-Role', 'viewer')
    $oldStatus = Get-SessionStatus $a.Cookie
    $v = Connect-TestAccount $name 'TEST_LIFECYCLE_PASSWORD'
    $write = if ($v.Cookie) { Invoke-TestHttp -Method POST -Path '/api/items' -Cookie $v.Cookie -Csrf $v.Csrf -Body @{ sku = 'LIFECYCLE-X'; name = 'x'; initial_quantity = 0; minimum_stock = 0; unit_cost = '1.00' } } else { $null }
    Add-Step 'SetRole viewer revokes the operator session; the new viewer session cannot write' ((& $ops $run 'changed from operator to viewer; 1 session\(s\) revoked') -and ($oldStatus -eq 401) -and ($v.Status -eq 200) -and ($v.Body.user.role -ceq 'viewer') -and ($null -ne $write) -and ($write.Status -eq 403)) "$(& $short $run); old session HTTP $oldStatus; viewer write HTTP $(if ($write) { $write.Status } else { 'n/a' })"
    $run = Invoke-ManageUsers @('-Operation', 'SetRole', '-Username', $name, '-Role', 'operator')
    Add-Step 'SetRole operator revokes the viewer session' ((& $ops $run 'changed from viewer to operator; 1 session\(s\) revoked') -and ((Get-SessionStatus $v.Cookie) -eq 401)) (& $short $run)

    $a = Connect-TestAccount $name 'TEST_LIFECYCLE_PASSWORD'
    $run = Invoke-ManageUsers @('-Operation', 'ResetPassword', '-Username', $name, '-PasswordEnvironmentVariable', 'TEST_LIFECYCLE_PASSWORD_NEW')
    $old = Connect-TestAccount $name 'TEST_LIFECYCLE_PASSWORD'
    $new = Connect-TestAccount $name 'TEST_LIFECYCLE_PASSWORD_NEW'
    Add-Step 'ResetPassword revokes sessions; the old password stops working and the new one signs in' ((& $ops $run 'password of test-lifecycle reset; 1 session\(s\) revoked') -and ((Get-SessionStatus $a.Cookie) -eq 401) -and ($old.Status -eq 401) -and ($new.Status -eq 200) -and $new.Cookie) "$(& $short $run); old password HTTP $($old.Status); new password HTTP $($new.Status)"

    $codes = @(1..6 | ForEach-Object { (Invoke-TestHttp -Method POST -Path '/api/session' -Body @{ username = $name; password = 'wrong-password-for-the-lifecycle-check' }).Status })
    $locked = Connect-TestAccount $name 'TEST_LIFECYCLE_PASSWORD_NEW'
    $run = Invoke-ManageUsers @('-Operation', 'Unlock', '-Username', $name)
    $unlocked = Connect-TestAccount $name 'TEST_LIFECYCLE_PASSWORD_NEW'
    Add-Step 'Six wrong passwords lock the account (401 x5 then 429, correct password refused); Unlock clears the lock' ((($codes -join ',') -ceq '401,401,401,401,401,429') -and ($locked.Status -eq 429) -and (& $ops $run 'sign-in throttle for test-lifecycle cleared \(1 row\(s\)\)') -and ($unlocked.Status -eq 200)) "statuses $($codes -join ','); correct password while locked HTTP $($locked.Status); after Unlock HTTP $($unlocked.Status)"
}

# ---- main -----------------------------------------------------------------------------------

$exitCode = 1
try {
    Write-Host "Application test run $Project"
    Write-Host '1. Preflight'
    Assert-DockerAvailable
    if (-not (Test-Path -LiteralPath $ComposeFile -PathType Leaf)) { throw "Missing $ComposeFile" }
    $nodeCommand = Get-Command node -ErrorAction SilentlyContinue
    if ($null -eq $nodeCommand) { throw 'Node.js is not on PATH. Install Node 20+ (npm is not required).' }
    $script:NodePath = $nodeCommand.Source
    $nodeVersion = (Invoke-Native -FilePath $script:NodePath -Arguments @('--version')).StdOut.Trim()
    $expectedLinkedom = ((Get-Content -LiteralPath (Join-Path $RepoRoot 'frontend\package.json') -Raw | ConvertFrom-Json).devDependencies.linkedom)
    $linkedomPackage = Join-Path $RepoRoot 'frontend\node_modules\linkedom\package.json'
    if (-not (Test-Path -LiteralPath $linkedomPackage)) {
        if (-not $InstallFrontendDependencies) { throw 'frontend/node_modules/linkedom is missing. Re-run with -InstallFrontendDependencies (uses a node:22-alpine container; no host npm needed).' }
        Write-Host '  installing frontend test dependencies with Docker (mounts only the frontend folder)'
        $null = Invoke-Docker -Arguments @('run', '--rm', '--mount', "type=bind,source=$(Join-Path $RepoRoot 'frontend'),target=/app", '-w', '/app', 'node:22-alpine', 'npm', 'ci', '--ignore-scripts', '--no-audit', '--no-fund')
    }
    $installedLinkedom = (Get-Content -LiteralPath $linkedomPackage -Raw | ConvertFrom-Json).version
    Add-Step 'Preflight: Docker, Node and linkedom available' ($installedLinkedom -eq $expectedLinkedom) "node $nodeVersion, linkedom $installedLinkedom (expected $expectedLinkedom), docker $((Invoke-Docker -Arguments @('version','--format','{{.Server.Version}}')).StdOut.Trim())"
    $state.Version = Get-MigrationFileCount
    if ($state.Version -lt $MinimumSchemaVersion) { throw "Found $($state.Version) migration file(s); the application tests require schema version $MinimumSchemaVersion or later (authentication, actors, analytics views)." }
    if (@(Get-OwnedResourceIds $Project | ForEach-Object { $_.Containers + $_.Networks + $_.Volumes }).Count -ne 0) { throw "Project name $Project already has resources." }

    Write-Host '2. Baselines (read-only)'
    $digestBefore = Get-SourceDigest
    $liveBefore = Get-LiveSnapshot
    if ($null -eq $liveBefore) { Add-Step 'Live stack absent (allowed by -LiveStackAbsentOk)' $true }
    else { Add-Step 'Live stack recorded' $true ("db container {0}, {1}" -f $liveBefore.Identity.containerId.Substring(0, 12), (Format-TableCounts $liveBefore.Fingerprint)) }
    Add-Step "Source tree digested" $true "$($digestBefore.Files) files, sha256 $($digestBefore.Sha256)"

    Write-Host '3. Disposable stack'
    foreach ($name in $EnvironmentNames) { $savedEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
    foreach ($name in @('COMPOSE_FILE', 'COMPOSE_PROFILES', 'COMPOSE_ENV_FILES', 'COMPOSE_PROJECT_NAME', 'TEST_ORIGIN')) { [Environment]::SetEnvironmentVariable($name, $null, 'Process') }
    $postgresPassword = New-HexSecret 16
    $appPassword = New-HexSecret 32
    $secrets = @($postgresPassword, $appPassword)
    $values = @{
        TEST_PROJECT_NAME = $Project; TEST_POSTGRES_PASSWORD = $postgresPassword; TEST_APP_DB_PASSWORD = $appPassword
        TEST_DB_MARKER = $Marker; TEST_EXPECTED_SCHEMA_VERSION = [string]$state.Version; APP_DB_PASSWORD = $appPassword
    }
    foreach ($name in $values.Keys) { [Environment]::SetEnvironmentVariable($name, $values[$name], 'Process') }
    # Per-run sign-in credentials: process environment only (see the header). Every password joins $secrets so it is
    # redacted from step details, error messages and the evidence file.
    foreach ($account in $Accounts) {
        $accountPassword = New-HexSecret 16
        $secrets += $accountPassword
        [Environment]::SetEnvironmentVariable("TEST_$($account.Key)_USERNAME", $account.Username, 'Process')
        [Environment]::SetEnvironmentVariable("TEST_$($account.Key)_PASSWORD", $accountPassword, 'Process')
    }
    $lifecycleNewPassword = New-HexSecret 16
    $analyticsPassword = New-HexSecret 16
    $secrets += @($lifecycleNewPassword, $analyticsPassword)
    [Environment]::SetEnvironmentVariable('TEST_LIFECYCLE_PASSWORD_NEW', $lifecycleNewPassword, 'Process')
    [Environment]::SetEnvironmentVariable('ANALYTICS_DB_PASSWORD', $analyticsPassword, 'Process')
    [Environment]::SetEnvironmentVariable('TEST_ANALYTICS_PASSWORD', $analyticsPassword, 'Process')
    [Environment]::SetEnvironmentVariable('TEST_AUTH_ORIGIN', $AuthOrigin, 'Process')
    New-Item -ItemType Directory -Path $TempDirectory | Out-Null
    Write-Utf8File -Path $EmptyEnvFile -Text "# Intentionally empty: stops Docker Compose from reading the repository .env.`n"
    $createdResources = $true

    $null = Invoke-Compose @('up', '-d', '--wait', '--wait-timeout', '180', 'db')
    $state.DbId = Get-ProjectContainerId 'db'
    Add-Step 'Database container healthy on a fresh volume' $true "container $($state.DbId.Substring(0, 12))"
    $table = (Invoke-TestSql "SELECT coalesce(to_regclass('public.items')::text, '-') || '|' || coalesce(to_regclass('public.learning_notes')::text, '-') || '|' || (SELECT count(*) FROM pg_roles WHERE rolname IN ('inventory_app','inventory_learning'));").StdOut.Trim()
    Add-Step 'Fresh database has no tables, no practice table and no application/learning roles' ($table -eq '-|-|0') $table

    Set-DatabaseMarker $Marker
    Add-Step 'Database marked disposable' ((Get-DatabaseMarker) -eq $Marker) $Marker

    Write-Host '4. Migrations'
    $dry = Invoke-Migration
    Add-Step 'Dry run on the empty database reports every migration pending' (($dry.ExitCode -eq 0) -and ($dry.StdOut -match "DRY RUN complete: $($state.Version) migration\(s\) pending")) ($dry.StdOut -split "`n" | Select-Object -Last 1)
    $apply = Invoke-Migration -Apply
    Add-Step 'Apply builds the schema' (($apply.ExitCode -eq 0) -and ($apply.StdOut -match "APPLY complete: $($state.Version) migration\(s\) applied in this run\. Schema version: $($state.Version)\.")) ($apply.StdOut -split "`n" | Select-Object -Last 1)
    if ($apply.ExitCode -ne 0) { throw "Migration failed: $($apply.StdErr)" }
    $schemaShape = (Invoke-TestSql "SELECT (SELECT max(version) FROM public.schema_migrations) || '|' || (SELECT count(*) FROM public.app_users) || '|' || (SELECT count(*) FROM public.auth_sessions) || '|' || (SELECT count(*) FROM public.auth_login_throttle) || '|' || (SELECT count(*) FROM public.stock_movements WHERE actor_user_id IS NOT NULL) || '|' || (SELECT count(*) FROM analytics.item_stock) || '|' || (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'inventory_analytics');").StdOut.Trim()
    Add-Step 'Migrated schema: version, no seeded account/session/throttle row, analytics views present, analytics role NOLOGIN' ($schemaShape -ceq "$($state.Version)|0|0|0|0|0|false") $schemaShape
    $privileges = Test-PrivilegeMatrix
    Add-Step 'Privilege matrix: inventory_app (least-privilege column allowlists on app_users, ephemeral token/session/throttle tables, history append-only) and inventory_analytics (views SELECT only, nothing else)' $privileges.Passed $privileges.Detail

    $null = Invoke-Compose @('build', 'verifier')
    $null = Invoke-Compose @('up', '-d', '--build', '--wait', '--wait-timeout', '300', 'mail', 'backend', 'frontend')
    $portLine = (Invoke-Compose @('port', 'frontend', '80')).StdOut.Trim()
    $portMatch = [regex]::Match($portLine, '\A127\.0\.0\.1:(\d+)\z')
    if (-not $portMatch.Success) { throw "Frontend is not published on loopback only: '$portLine'" }
    $port = [int]$portMatch.Groups[1].Value
    if ($LivePorts -contains $port) { throw "Frontend port $port is a live port." }
    $state.Origin = "http://127.0.0.1:$port"
    $published = @((Invoke-Docker -Arguments @('ps', '--filter', "label=com.docker.compose.project=$Project", '--format', '{{.Names}}|{{.Ports}}')).StdOut -split "`n" | Where-Object { $_.Trim() })
    $dbBackendPublished = @($published | Where-Object { $_ -match '-(db|backend|mail)-\d+\|.*->' })
    Add-Step 'Only the frontend is published, on loopback, ephemeral port' (($dbBackendPublished.Count -eq 0) -and (@($published | Where-Object { $_ -match '-frontend-\d+\|.*127\.0\.0\.1:\d+->80' }).Count -eq 1) -and (-not (($published -join ' ') -match '0\.0\.0\.0|\[::\]'))) ($published -join '; ')
    $internal = Invoke-Docker -Arguments @('network', 'inspect', '--format', '{{.Name}} internal={{.Internal}}', "${Project}_internal")
    Add-Step 'Database, mail and backend live on an internal (no outbound) network' ($internal.StdOut.Trim() -eq "${Project}_internal internal=true") $internal.StdOut.Trim()

    Write-Host '4b. Disposable sign-in accounts (scripts/Manage-Users.ps1, test project only)'
    $failuresBeforeAccounts = $failures.Count
    foreach ($account in $Accounts) {
        $manageArgs = @('-Operation', 'Add', '-Username', $account.Username, '-DisplayName', $account.Display, '-Role', $account.Role, '-PasswordEnvironmentVariable', "TEST_$($account.Key)_PASSWORD")
        if ($account.AccountAdmin) { $manageArgs += '-AccountAdmin' }
        $run = Invoke-ManageUsers $manageArgs
        $expectedPattern = if ($account.AccountAdmin) { "added user $([regex]::Escape($account.Username)) with role $($account.Role) \(account admin\)" } else { "added user $([regex]::Escape($account.Username)) with role $($account.Role)" }
        $added = ($run.ExitCode -eq 0) -and ($run.StdOut -match $expectedPattern)
        $roleLabel = if ($account.AccountAdmin) { "$($account.Role), account admin" } else { $account.Role }
        Add-Step "Account $($account.Username) ($roleLabel) provisioned" $added $(if ($added) { ($run.StdOut -split "`n" | Select-Object -Last 1) } else { "exit $($run.ExitCode): $($run.StdOut) $($run.StdErr)" })
    }
    if ($failures.Count -gt $failuresBeforeAccounts) { throw 'Account provisioning failed; nothing else can sign in.' }
    $accountSql = @'
SELECT string_agg(username || ':' || role || ':' || disabled || ':' || can_manage_accounts || ':' || (password_hash ~ '^\$argon2id\$v=19\$m=')::text, ',' ORDER BY username COLLATE "C") FROM public.app_users;
'@
    $orderedNames = @($Accounts | ForEach-Object { $_.Username }); [Array]::Sort($orderedNames, [StringComparer]::Ordinal)
    $expectedAccounts = ($orderedNames | ForEach-Object {
        $name = $_
        $account = @($Accounts | Where-Object { $_.Username -ceq $name })[0]
        $adminFlag = if ($account.AccountAdmin) { 'true' } else { 'false' }
        "${name}:$($account.Role):false:${adminFlag}:true"
    }) -join ','
    $storedAccounts = (Invoke-TestSql $accountSql).StdOut.Trim()
    Add-Step 'Accounts exist with the intended roles, admin capabilities, enabled, and only an Argon2id hash stored' ($storedAccounts -ceq $expectedAccounts) $storedAccounts
    $evidence.accounts = @($Accounts | ForEach-Object { [ordered]@{ username = $_.Username; role = $_.Role; accountAdmin = $_.AccountAdmin; toVerifiers = $_.ToVerifiers } })

    Write-Host '5. Guard phase: verifiers and DOM test must refuse'
    $fingerprintGuardBefore = Get-DatabaseFingerprint -Container $state.DbId
    Add-Step 'Database is empty before the guard phase' (([int]$fingerprintGuardBefore.tables.items.rows -eq 0) -and ([int]$fingerprintGuardBefore.tables.stock_movements.rows -eq 0)) (Format-TableCounts $fingerprintGuardBefore)
    $allVerifiers = @('verify_readiness.py') + $Verifiers + @('verify_analytics.py')
    foreach ($scenario in @(@('marker removed', ''), @('wrong marker', 'disposable-test:inventory-test-0000000000'))) {
        if ($scenario[1]) { Set-DatabaseMarker $scenario[1] } else { Set-DatabaseMarker -Clear }
        foreach ($script in $allVerifiers) {
            $result = Invoke-Verifier $script
            Add-Step "$script refuses ($($scenario[0]))" (Test-Refused $result) "exit $($result.ExitCode)"
        }
        $dom = Invoke-DomTest
        Add-Step "interface.test.cjs refuses ($($scenario[0]))" (Test-Refused $dom) "exit $($dom.ExitCode)"
    }
    Set-DatabaseMarker $Marker
    foreach ($script in $allVerifiers) {
        $overrides = @{ TEST_DB_MARKER = '' }
        $result = Invoke-Verifier $script $overrides
        Add-Step "$script refuses an empty TEST_DB_MARKER" (Test-Refused $result) "exit $($result.ExitCode)"
    }
    foreach ($script in @('verify_readiness.py', 'verify_inventory.py', 'verify_movements.py')) {
        $result = Invoke-Verifier $script @{ TEST_API_BASE_URL = 'http://backend:8100' }
        Add-Step "$script refuses a live-port API URL" (Test-Refused $result) "exit $($result.ExitCode)"
    }
    $result = Invoke-Verifier 'verify_item_lifecycle.py' @{ TEST_PROXY_BASE_URL = 'http://host.docker.internal:3100' }
    Add-Step 'verify_item_lifecycle.py refuses a live-port proxy URL' (Test-Refused $result) "exit $($result.ExitCode)"
    $result = Invoke-Verifier 'verify_inventory.py' @{ TEST_API_BASE_URL = '' }
    Add-Step 'verify_inventory.py refuses a missing API URL (no default)' (Test-Refused $result) "exit $($result.ExitCode)"
    $result = Invoke-Verifier 'verify_currency.py' @{ DB_HOST = 'host.docker.internal' }
    Add-Step 'verify_currency.py refuses a non-test database host' (Test-Refused $result) "exit $($result.ExitCode)"
    # Authentication guards: the fixed Origin and the provisioned credentials are mandatory.
    foreach ($bad in @('', 'http://evil.example', 'http://127.0.0.1:3190/', 'http://127.0.0.1:3100')) {
        $result = Invoke-Verifier 'verify_auth.py' @{ TEST_AUTH_ORIGIN = $bad }
        Add-Step "verify_auth.py refuses TEST_AUTH_ORIGIN '$bad'" (Test-Refused $result) "exit $($result.ExitCode)"
    }
    foreach ($script in @('verify_readiness.py', 'verify_inventory.py', 'verify_item_lifecycle.py')) {
        $result = Invoke-Verifier $script @{ TEST_AUTH_ORIGIN = 'http://evil.example' }
        Add-Step "$script refuses a foreign TEST_AUTH_ORIGIN" (Test-Refused $result) "exit $($result.ExitCode)"
    }
    foreach ($case in @(
            @('verify_inventory.py', 'TEST_OPERATOR_PASSWORD', ''), @('verify_inventory.py', 'TEST_OPERATOR_USERNAME', ''),
            @('verify_auth.py', 'TEST_LOCKOUT_USERNAME', ''), @('verify_auth.py', 'TEST_VIEWER_PASSWORD', ''),
            @('verify_accounts.py', 'TEST_ADMIN_PASSWORD', ''), @('verify_accounts.py', 'TEST_MAIL_API_URL', ''),
            @('verify_movements.py', 'TEST_OPERATOR_PASSWORD', 'short'), @('verify_item_lifecycle.py', 'TEST_OPERATOR_USERNAME', 'Not A Valid Name'),
            @('verify_currency.py', 'TEST_OPERATOR_USERNAME', ''), @('verify_readiness.py', 'TEST_VIEWER_PASSWORD', ''))) {
        $result = Invoke-Verifier $case[0] @{ $case[1] = $case[2] }
        Add-Step "$($case[0]) refuses $($case[1]) = '$($case[2])'" (Test-Refused $result) "exit $($result.ExitCode)"
    }
    $result = Invoke-Verifier 'verify_analytics.py'
    Add-Step 'verify_analytics.py refuses without TEST_ANALYTICS_EXPECT' (Test-Refused $result) "exit $($result.ExitCode)"
    $result = Invoke-DomTest @{ TEST_ORIGIN = 'http://127.0.0.1:3100' }
    Add-Step 'interface.test.cjs refuses the live frontend origin' (Test-Refused $result) "exit $($result.ExitCode)"
    $result = Invoke-DomTest @{ TEST_ORIGIN = 'http://127.0.0.1:1' }
    Add-Step 'interface.test.cjs refuses a port that is not this project''s frontend' (Test-Refused $result) "exit $($result.ExitCode)"
    $result = Invoke-DomTest @{ TEST_PROJECT_NAME = $LiveProject; TEST_DB_MARKER = "disposable-test:$LiveProject" }
    Add-Step 'interface.test.cjs refuses the live project name' (Test-Refused $result) "exit $($result.ExitCode)"
    $result = Invoke-DomTest @{ TEST_ORIGIN = '' }
    Add-Step 'interface.test.cjs refuses a missing origin (no default)' (Test-Refused $result) "exit $($result.ExitCode)"
    $fingerprintGuardAfter = Get-DatabaseFingerprint -Container $state.DbId
    $guardDiff = @(Compare-Fingerprint $fingerprintGuardBefore $fingerprintGuardAfter)
    Add-Step 'Refusals changed nothing in the test database' (($guardDiff.Count -eq 0) -and ((Get-DatabaseMarker) -eq $Marker)) ($guardDiff -join ' | ')

    Write-Host '6. Verifiers'
    $unitResult = Invoke-Compose -AllowFailure -Arguments @('run', '--rm', '-T', '--no-deps', 'verifier', 'python', '-m', 'unittest', '-v', 'test_mailer', 'test_oidc', 'test_accounts', 'test_session_revocation', 'test_access_sync')
    $unitPassed = ($unitResult.ExitCode -eq 0) -and (($unitResult.StdErr + "`n" + $unitResult.StdOut) -match '(?m)^OK\s*$')
    Add-Step 'Backend unit tests (test_mailer, test_oidc, test_accounts, test_session_revocation, test_access_sync)' $unitPassed $(if ($unitPassed) { 'exit 0 and unittest OK' } else { (Get-FailureText $unitResult) })
    $result = Invoke-Verifier 'verify_readiness.py' @{ TEST_EXPECT_FRESH_DATABASE = '1' }
    Add-Step 'verify_readiness.py (fresh database)' (Test-VerifierPassed $result 'verify_readiness.py') $(if (Test-VerifierPassed $result 'verify_readiness.py') { 'exit 0 and pass marker printed' } else { (Get-FailureText $result) })
    $verifierOutput = [ordered]@{}
    $verifierOutput['unittest'] = ($unitResult.StdOut + "`n" + $unitResult.StdErr).Trim()
    foreach ($script in $Verifiers) {
        $result = Invoke-Verifier $script
        $verifierOutput[$script] = ($result.StdOut + "`n" + $result.StdErr).Trim()
        Add-Step $script (Test-VerifierPassed $result $script) $(if (Test-VerifierPassed $result $script) { 'exit 0 and pass marker printed' } else { (Get-FailureText $result) })
    }
    $evidence.verifierOutput = $verifierOutput

    Write-Host '6b. Account operations (Manage-Users.ps1) against live sessions over the published port'
    Invoke-AccountOperationsScenario

    Write-Host '6c. Analytics role (Set-AnalyticsAccess.ps1 -Enable / verify_analytics.py / -Disable)'
    $enable = Invoke-AnalyticsAccess -Mode Enable
    Add-Step 'Set-AnalyticsAccess.ps1 -Enable (login, connection limit 3)' (($enable.ExitCode -eq 0) -and ($enable.StdOut -match 'analytics access enabled: login=(t|true) connection_limit=3')) $(if ($enable.ExitCode -eq 0) { ($enable.StdOut -split "`n" | Select-Object -Last 1) } else { (Get-FailureText $enable) })
    $result = Invoke-Verifier 'verify_analytics.py' @{ TEST_ANALYTICS_EXPECT = 'enabled' }
    $verifierOutput['verify_analytics.py (enabled)'] = ($result.StdOut + "`n" + $result.StdErr).Trim()
    Add-Step 'verify_analytics.py (role enabled: SELECT on the two views only, everything else denied)' (Test-VerifierPassed $result 'verify_analytics.py') $(if (Test-VerifierPassed $result 'verify_analytics.py') { 'exit 0 and pass marker printed' } else { (Get-FailureText $result) })
    $disable = Invoke-AnalyticsAccess -Mode Disable
    Add-Step 'Set-AnalyticsAccess.ps1 -Disable (NOLOGIN, no remaining sessions)' (($disable.ExitCode -eq 0) -and ($disable.StdOut -match 'analytics access disabled .*remaining sessions=0')) $(if ($disable.ExitCode -eq 0) { ($disable.StdOut -split "`n" | Select-Object -Last 1) } else { (Get-FailureText $disable) })
    $result = Invoke-Verifier 'verify_analytics.py' @{ TEST_ANALYTICS_EXPECT = 'disabled' }
    $verifierOutput['verify_analytics.py (disabled)'] = ($result.StdOut + "`n" + $result.StdErr).Trim()
    Add-Step 'verify_analytics.py (role disabled: sign-in refused)' (Test-VerifierPassed $result 'verify_analytics.py') $(if (Test-VerifierPassed $result 'verify_analytics.py') { 'exit 0 and pass marker printed' } else { (Get-FailureText $result) })

    Write-Host '6d. DOM test'
    $dom = Invoke-DomTest
    $tests = Get-TapCount $dom.StdOut 'tests'; $passed = Get-TapCount $dom.StdOut 'pass'; $failed = Get-TapCount $dom.StdOut 'fail'
    $skipped = Get-TapCount $dom.StdOut 'skipped'; $todo = Get-TapCount $dom.StdOut 'todo'
    $domOk = ($dom.ExitCode -eq 0) -and ($tests -ge 1) -and ($passed -eq $tests) -and ($failed -eq 0) -and ($skipped -eq 0) -and ($todo -eq 0)
    Add-Step 'interface.test.cjs (DOM + API)' $domOk $(if ($domOk) { "tests=$tests pass=$passed skipped=$skipped" } else { "exit $($dom.ExitCode) tests=$tests pass=$passed fail=$failed skipped=$skipped todo=$todo $($dom.StdOut) $($dom.StdErr)" })

    $afterSuite = Get-DatabaseFingerprint -Container $state.DbId
    Add-Step 'The suite really wrote data (not skipped) and balances' (([int]$afterSuite.tables.items.rows -ge 5) -and ([int]$afterSuite.tables.stock_movements.rows -ge 5) -and ([int]$afterSuite.invariants.items_where_quantity_differs_from_movement_sum -eq 0)) (Format-TableCounts $afterSuite)
    $evidence.testDatabaseAfterSuite = $afterSuite.tables
    $actorCounts = $afterSuite.invariants
    $withActor = if ($null -ne $actorCounts.PSObject.Properties['movements_with_actor']) { [int]$actorCounts.movements_with_actor } else { -1 }
    $withoutActor = if ($null -ne $actorCounts.PSObject.Properties['movements_without_actor']) { [int]$actorCounts.movements_without_actor } else { -1 }
    $mismatch = if ($null -ne $actorCounts.PSObject.Properties['movements_actor_username_mismatch']) { [int]$actorCounts.movements_actor_username_mismatch } else { -1 }
    Add-Step 'Every movement the suite recorded names a real account (none without actor, none with a mismatched username)' (($withActor -ge 5) -and ($withoutActor -eq 0) -and ($mismatch -eq 0)) "with actor=$withActor without=$withoutActor mismatched=$mismatch"

    Write-Host '7. Migration rerun'
    $beforeRerun = Get-DatabaseFingerprint -Container $state.DbId
    $rerun = Invoke-Migration -Apply
    Add-Step 'Re-running -Apply applies 0 migrations' (($rerun.ExitCode -eq 0) -and ($rerun.StdOut -match "APPLY complete: 0 migration\(s\) applied in this run\. Schema version: $($state.Version)\.")) ($rerun.StdOut -split "`n" | Select-Object -Last 1)
    $rerunDry = Invoke-Migration
    Add-Step 'Dry run after apply reports 0 pending' (($rerunDry.ExitCode -eq 0) -and ($rerunDry.StdOut -match 'DRY RUN complete: 0 migration\(s\) pending')) ($rerunDry.StdOut -split "`n" | Select-Object -Last 1)
    $afterRerun = Get-DatabaseFingerprint -Container $state.DbId
    $rerunDiff = @(Compare-Fingerprint $beforeRerun $afterRerun)
    Add-Step 'Database fingerprint (data, ledger, schema, ACLs) identical after the rerun' ($rerunDiff.Count -eq 0) ($rerunDiff -join ' | ')
    $result = Invoke-Verifier 'verify_readiness.py'
    Add-Step 'verify_readiness.py after the rerun' (Test-VerifierPassed $result 'verify_readiness.py') $(if (Test-VerifierPassed $result 'verify_readiness.py') { 'exit 0 and pass marker printed' } else { (Get-FailureText $result) })

    Write-Host '7b. Legacy-shaped database: migrate, back up, strict isolated restore (second disposable project)'
    $LegacyProject = 'inventory-test-' + [guid]::NewGuid().ToString('N').Substring(0, 10)
    Assert-OwnedProjectName $LegacyProject
    if (@(Get-OwnedResourceIds $LegacyProject | ForEach-Object { $_.Containers + $_.Networks + $_.Volumes }).Count -ne 0) { throw "Project name $LegacyProject already has resources." }
    $evidence.legacyUpgrade = Invoke-LegacyUpgradeScenario $LegacyProject

    Write-Host '8. Live stack and source tree'
    $liveAfter = Get-LiveSnapshot
    if ($null -eq $liveBefore) { Add-Step 'Live stack still absent' ($null -eq $liveAfter) }
    elseif ($null -eq $liveAfter) { Add-Step 'Live stack unchanged' $false 'the live stack disappeared' }
    else {
        $identityDiff = @(Compare-SourceIdentity $liveBefore.Identity $liveAfter.Identity)
        Add-Step 'Live database container and volume identity unchanged' ($identityDiff.Count -eq 0) ($identityDiff -join ' | ')
        $dataDiff = @(Compare-Fingerprint $liveBefore.Fingerprint $liveAfter.Fingerprint)
        Add-Step 'Live database fingerprint unchanged (rows, hashes, schema, ACLs, sequences)' ($dataDiff.Count -eq 0) ($dataDiff -join ' | ')
        Add-Step 'Live containers (all services) and volumes unchanged' (($liveBefore.Stack -ceq $liveAfter.Stack) -and ($liveBefore.Volumes -ceq $liveAfter.Volumes)) ''
        $evidence.live = [ordered]@{ containerId = $liveBefore.Identity.containerId; volume = $liveBefore.Identity.volumeName; tables = $liveBefore.Fingerprint.tables; unchanged = (($identityDiff.Count -eq 0) -and ($dataDiff.Count -eq 0)) }
    }
    $digestAfter = Get-SourceDigest
    $sourceUnchanged = ($digestBefore.Sha256 -eq $digestAfter.Sha256) -and ($digestBefore.Files -eq $digestAfter.Files)
    $sourceChanges = if ($sourceUnchanged) { @() } else { @(Compare-SourceLines $digestBefore $digestAfter) }
    if (-not $sourceUnchanged) { $evidence.sourceChanges = $sourceChanges }
    Add-Step 'Source tree unchanged (no source writes)' $sourceUnchanged $(if ($sourceUnchanged) { "$($digestAfter.Files) files, sha256 $($digestAfter.Sha256)" } else { "the tree moved during the run (another editor, or a test wrote into it): $($sourceChanges -join '; ')" })
}
catch {
    $message = $_.Exception.Message
    foreach ($secret in $secrets) { if ($secret) { $message = $message.Replace($secret, '***') } }
    Write-Host "  [FAIL] Unhandled: $message" -ForegroundColor Red
    $failures.Add("Unhandled: $message")
}
finally {
    Write-Host '9. Cleanup (owned resources only)'
    $cleanup = [pscustomobject]@{ Removed = @(); Errors = @() }
    foreach ($owned in @($Project, $LegacyProject)) {
        if (-not $owned -or ($owned -eq $Project -and -not $createdResources)) { continue }
        try { $one = Remove-OwnedProject $owned }
        catch { $one = [pscustomobject]@{ Removed = @(); Errors = @("cleanup of $owned raised: $($_.Exception.Message)") } }
        $cleanup = [pscustomobject]@{ Removed = @($cleanup.Removed) + @($one.Removed | ForEach-Object { "$_ ($owned)" }); Errors = @($cleanup.Errors) + @($one.Errors) }
    }
    foreach ($item in $cleanup.Removed) { Write-Host "  removed $item" }
    foreach ($err in $cleanup.Errors) { Write-Host "  CLEANUP ERROR: $err" -ForegroundColor Red; $failures.Add("Cleanup: $err") }
    foreach ($name in $savedEnvironment.Keys) { [Environment]::SetEnvironmentVariable($name, $savedEnvironment[$name], 'Process') }

    $evidence.status = if ($failures.Count -eq 0) { 'PASSED' } else { 'FAILED' }
    $evidence.finishedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
    $evidence.durationSeconds = [math]::Round(((Get-Date) - $startedAt).TotalSeconds, 1)
    $evidence.schemaVersionExpected = $state.Version
    # List.ToArray(): @($list) of ordered dictionaries throws "Argument types do not match" in Windows PowerShell 5.1.
    $evidence.steps = $steps.ToArray()
    $evidence.failures = $failures.ToArray()
    $evidence.cleanup = [ordered]@{ removed = @($cleanup.Removed); errors = @($cleanup.Errors) }
    try {
        New-Item -ItemType Directory -Path $script:BackupDirectory -Force | Out-Null
        $json = $evidence | ConvertTo-Json -Depth 12
        foreach ($secret in $secrets) { if ($secret) { $json = $json.Replace($secret, '***') } }
        Write-Utf8File -Path $EvidencePath -Text $json
    }
    catch { Write-Host "Could not write the evidence file: $($_.Exception.Message)" -ForegroundColor Yellow }
    if ($failures.Count -eq 0) { $exitCode = 0 }
}

Write-Host ''
if ($exitCode -eq 0) {
    Write-Host ("APPLICATION TESTS PASSED ({0} checks, {1:N0}s)" -f $steps.Count, $evidence.durationSeconds) -ForegroundColor Green
}
else {
    Write-Host 'APPLICATION TESTS FAILED' -ForegroundColor Red
    foreach ($failure in $failures) { Write-Host "  - $failure" -ForegroundColor Red }
}
Write-Host "  Evidence: $EvidencePath"
exit $exitCode
