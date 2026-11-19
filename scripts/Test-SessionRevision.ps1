<#
.SYNOPSIS
Proves migration 0004, the sign-in/session fixes in backend/auth.py, the extended recovery
fingerprint, the restore-drill identity checks, the 0003 self-check and the analytics limits in a
brand-new disposable PostgreSQL stack. Never touches the live stack.

.DESCRIPTION
Creates ONE disposable project inventory-sessrev-<10 hex>: a docker network, a volume and a database
container (all labelled com.cloud-inventory.test-disposable=true and with the Compose project label) and,
for the Python checks, a short-lived python:3.12-slim container into which the CURRENT backend/auth.py and
requirements.txt are copied (pip needs network access). Order:

  1. Migrations 0001-0003 are applied; an account and two sessions are seeded.
  2. A backup taken now (schema version 3) has the new fingerprint entry removed from its manifest, which
     is what a backup made before this change looks like. The strict drill must accept it and say that the
     entry was not compared. A modern manifest without the entry must be reported as a difference.
  3. Migration 0004 (dry run, apply, apply again = 0): existing sessions are gone, the column is NOT NULL
     without default, inventory_app can INSERT but not UPDATE it.
  4. backend/check_session_revision.py runs against that database (throttle upsert, concurrent sign-ins,
     exact revision equality, both reset/login interleavings).
  5. Fingerprint tamper detection: disabled trigger, changed function body, changed ACL and owner each
     change the fingerprint; restoring each change makes it identical again.
  6. Backup + strict restore drill pass. With the trigger disabled, or its body replaced, the backup is
     taken but the drill FAILS on the identity checks (SQLSTATE 23001 expected, UPDATE succeeded).
  7. The 0003 self-check rejects a column grant, a sequence grant and an executable function in public that
     the previous check missed, and still passes on the healthy database.
  8. Set-AnalyticsAccess -Enable records temp_file_limit = 256MB; the role cannot change it, can change the
     three ordinary defaults, and a query that spills more than 256 MB is cancelled (SQLSTATE 53400).
  9. Exactly this run's containers, network, volume and temporary files are removed (names and labels
     re-checked); the live stack is not touched.

Evidence (no secrets) goes to backups/test-session-revision-<project>.json. Exit code 0 only when every
step passed.

.PARAMETER CleanupProject
Only remove leftovers of an aborted run (same ownership checks), then exit.

.PARAMETER EvidenceDirectory
Where the evidence JSON is written. Default backups/.
#>
[CmdletBinding()]
param(
    [string]$CleanupProject,
    [string]$EvidenceDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$RepoRoot = Split-Path $PSScriptRoot -Parent
$requestedEvidenceDirectory = $EvidenceDirectory
. (Join-Path $PSScriptRoot 'DatabaseRecovery.Common.ps1')
. (Join-Path $PSScriptRoot 'DatabaseOperations.Common.ps1')
Set-RecoverySource -ProjectName 'cloud-inventory' -BackupDirectory $requestedEvidenceDirectory

$DisposableLabel = 'com.cloud-inventory.test-disposable'
$ProjectPattern = '\Ainventory-sessrev-[0-9a-f]{10}\z'
$PowerShellExe = Join-Path $PSHOME 'powershell.exe'
$PythonImage = 'python:3.12-slim'

function Assert-OwnedProjectName {
    param([string]$Name)
    if ($Name -cnotmatch $ProjectPattern) { throw "Refusing project name '$Name': only inventory-sessrev-<10 lowercase hex> is managed by this script." }
}

function Get-ProjectTempDirectory {
    param([string]$Name)
    Assert-OwnedProjectName $Name
    $base = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
    $path = [IO.Path]::GetFullPath((Join-Path $base $Name))
    if ((Split-Path $path -Parent) -ne $base -or (Split-Path $path -Leaf) -ne $Name) { throw "Unexpected temporary path $path" }
    return $path
}

function Test-OwnedObject {
    # Fresh inspect right before a deletion. Returns $null when owned (or already gone), otherwise the reason.
    param([string]$Name, [ValidateSet('container', 'volume', 'network')][string]$Kind, [string]$ObjectName)
    Assert-OwnedProjectName $Name
    if ($Kind -eq 'network') {
        $found = Invoke-Docker -AllowFailure -Arguments @('network', 'inspect', $ObjectName)
        if ($found.ExitCode -ne 0) { return $null }
        $object = @($found.StdOut | ConvertFrom-Json)[0]
        $labels = $object.Labels
        $actualName = [string]$object.Name
    }
    else {
        $object = Get-DockerObject -Kind $Kind -Name $ObjectName
        if ($null -eq $object) { return $null }
        $labels = if ($Kind -eq 'container') { $object.Config.Labels } else { $object.Labels }
        $actualName = if ($Kind -eq 'container') { ([string]$object.Name).TrimStart('/') } else { [string]$object.Name }
    }
    if ($actualName -cne $ObjectName) { return "$Kind '$actualName' is not the expected '$ObjectName'" }
    if ((Get-LabelValue $labels 'com.docker.compose.project') -ne $Name) { return "$Kind '$actualName' is not labelled with compose project $Name" }
    if ((Get-LabelValue $labels $DisposableLabel) -ne 'true') { return "$Kind '$actualName' lacks label $DisposableLabel=true" }
    return $null
}

function Remove-OwnedStack {
    param([string]$Name)
    Assert-OwnedProjectName $Name
    $removed = New-Object Collections.Generic.List[string]
    $errors = New-Object Collections.Generic.List[string]
    foreach ($containerName in @("$Name-check-1", "$Name-db-1")) {
        $reason = Test-OwnedObject -Name $Name -Kind container -ObjectName $containerName
        if ($reason) { $errors.Add("refused to remove container ${containerName}: $reason"); continue }
        if ($null -eq (Get-DockerObject -Kind container -Name $containerName)) { continue }
        $r = Invoke-Docker -AllowFailure -Arguments @('rm', '--force', '--volumes', $containerName)
        if ($r.ExitCode -eq 0) { $removed.Add("container $containerName") } else { $errors.Add("container ${containerName}: $($r.StdErr)") }
    }
    $volumeName = "${Name}_inventory_data"
    $reason = Test-OwnedObject -Name $Name -Kind volume -ObjectName $volumeName
    if ($reason) { $errors.Add("refused to remove volume ${volumeName}: $reason") }
    elseif ($null -ne (Get-DockerObject -Kind volume -Name $volumeName)) {
        $r = Invoke-Docker -AllowFailure -Arguments @('volume', 'rm', $volumeName)
        if ($r.ExitCode -eq 0) { $removed.Add("volume $volumeName") } else { $errors.Add("volume ${volumeName}: $($r.StdErr)") }
    }
    $networkName = "$Name-net"
    $reason = Test-OwnedObject -Name $Name -Kind network -ObjectName $networkName
    if ($reason) { $errors.Add("refused to remove network ${networkName}: $reason") }
    elseif ((Invoke-Docker -AllowFailure -Arguments @('network', 'inspect', $networkName)).ExitCode -eq 0) {
        $r = Invoke-Docker -AllowFailure -Arguments @('network', 'rm', $networkName)
        if ($r.ExitCode -eq 0) { $removed.Add("network $networkName") } else { $errors.Add("network ${networkName}: $($r.StdErr)") }
    }
    $leftContainers = @((Invoke-Docker -Arguments @('ps', '-a', '-q', '--filter', "label=com.docker.compose.project=$Name")).StdOut -split "`n" | Where-Object { $_.Trim() })
    $leftVolumes = @((Invoke-Docker -Arguments @('volume', 'ls', '-q', '--filter', "label=com.docker.compose.project=$Name")).StdOut -split "`n" | Where-Object { $_.Trim() })
    $leftNetworks = @((Invoke-Docker -Arguments @('network', 'ls', '-q', '--filter', "label=com.docker.compose.project=$Name")).StdOut -split "`n" | Where-Object { $_.Trim() })
    if ($leftContainers.Count -gt 0) { $errors.Add("containers still present: $($leftContainers -join ', ')") }
    if ($leftVolumes.Count -gt 0) { $errors.Add("volumes still present: $($leftVolumes -join ', ')") }
    if ($leftNetworks.Count -gt 0) { $errors.Add("networks still present: $($leftNetworks -join ', ')") }
    # Temporary directory: this script's own files first, then now-empty folders, never a blind recursive delete.
    $temp = Get-ProjectTempDirectory $Name
    if (Test-Path -LiteralPath $temp) {
        try {
            foreach ($file in @(Get-ChildItem -LiteralPath $temp -File -Recurse)) { Remove-Item -LiteralPath $file.FullName -Force }
            foreach ($sub in @(Get-ChildItem -LiteralPath $temp -Directory -Recurse | Sort-Object { $_.FullName.Length } -Descending)) { Remove-Item -LiteralPath $sub.FullName }
            Remove-Item -LiteralPath $temp
            $removed.Add('temporary directory')
        }
        catch { $errors.Add("temporary directory ${temp}: $($_.Exception.Message)") }
    }
    [pscustomobject]@{ Removed = @($removed); Errors = @($errors) }
}

if ($CleanupProject) {
    Assert-DockerAvailable
    $cleanup = Remove-OwnedStack $CleanupProject
    foreach ($item in $cleanup.Removed) { Write-Host "removed $item" }
    foreach ($err in $cleanup.Errors) { Write-Host "CLEANUP ERROR: $err" -ForegroundColor Red }
    if ($cleanup.Errors.Count -gt 0) { exit 1 }
    Write-Host "Cleanup of $CleanupProject complete."
    exit 0
}

# ---- run state ------------------------------------------------------------------------------

$suffix = [guid]::NewGuid().ToString('N').Substring(0, 10)
$Project = "inventory-sessrev-$suffix"
Assert-OwnedProjectName $Project
$DbName = "$Project-db-1"
$CheckName = "$Project-check-1"
$NetworkName = "$Project-net"
$VolumeName = "${Project}_inventory_data"
$TempDirectory = Get-ProjectTempDirectory $Project
$BackupsTemp = Join-Path $TempDirectory 'backups'
$EvidencePath = Join-Path $script:BackupDirectory "test-session-revision-$Project.json"
$steps = New-Object Collections.Generic.List[object]
$failures = New-Object Collections.Generic.List[string]
$secrets = New-Object Collections.Generic.List[string]
$evidence = [ordered]@{ project = $Project; startedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); status = 'FAILED' }

function Add-Step {
    param([string]$Name, [bool]$Passed, [string]$Detail = '')
    $shown = $Detail
    foreach ($secret in $secrets) { if ($secret) { $shown = $shown.Replace($secret, '***') } }
    if ($shown.Length -gt 600) { $shown = $shown.Substring(0, 600) + '...' }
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

function Invoke-Sql {
    param([string]$Sql, [switch]$AllowFailure, [string[]]$Extra = @())
    Invoke-Docker -AllowFailure:$AllowFailure -InputText $Sql -Arguments (@('exec', '-i', $DbName, 'psql', '-U', 'inventory_admin', '-d', 'inventory', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1') + $Extra)
}

function Get-Scalar {
    param([string]$Sql)
    return (Invoke-Sql $Sql).StdOut.Trim()
}

function Invoke-Script {
    param([string]$Script, [string[]]$Arguments = @())
    Invoke-NativeProcess -FilePath $PowerShellExe -Arguments (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot $Script)) + $Arguments) -Redact @($secrets)
}

function Set-ChildEnvironment {
    param([string]$Name, [string]$Value)
    [Environment]::SetEnvironmentVariable($Name, $Value, 'Process')
}

function Wait-DatabaseReady {
    param([string]$Container, [int]$TimeoutSeconds = 120)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $logs = Invoke-Docker -AllowFailure -Arguments @('logs', $Container)
        $text = $logs.StdOut + "`n" + $logs.StdErr
        $ready = ([regex]::Matches($text, 'database system is ready to accept connections')).Count
        if ($text.Contains('PostgreSQL init process complete; ready for start up.') -and $ready -ge 2) {
            $listen = Invoke-Docker -AllowFailure -Arguments @('exec', $Container, 'psql', '-U', 'inventory_admin', '-d', 'inventory', '-X', '-A', '-t', '-c', 'SHOW listen_addresses')
            if ($listen.ExitCode -eq 0 -and $listen.StdOut.Trim() -eq '*') { return }
        }
        Start-Sleep -Milliseconds 500
    }
    throw "Database container $Container was not ready within $TimeoutSeconds seconds."
}

function Get-DrillSummary {
    param($Run)
    $text = $Run.StdOut
    [pscustomobject]@{
        Text   = $text
        Passed = ($Run.ExitCode -eq 0) -and ($text -match 'RESTORE DRILL PASSED')
        Fails  = @($text -split "`n" | Where-Object { $_ -match '\[FAIL\]' })
        Checks = @($text -split "`n" | Where-Object { $_ -match '^\s+\[(PASS|FAIL|SKIP)\]' }).Count
    }
}

function Get-NewestDump {
    param([string]$Directory)
    @(Get-ChildItem -LiteralPath $Directory -Filter 'inventory-*.dump' -File | Sort-Object Name -Descending)[0]
}

function Get-Fingerprint { Get-DatabaseFingerprint -Container $DbName }

function Remove-ManifestEntry {
    # Rewrites a manifest the way an older Backup-Database.ps1 would have written it: the optional entry absent.
    param([string]$ManifestPath, [string]$SchemaKey)
    $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
    $manifest.sourceFingerprint.schema.PSObject.Properties.Remove($SchemaKey)
    # Backup-Database.ps1 marks its manifest read-only; this test rewrites its own copy in a temp folder.
    Set-ItemProperty -LiteralPath $ManifestPath -Name IsReadOnly -Value $false
    Write-Utf8File -Path $ManifestPath -Text ($manifest | ConvertTo-Json -Depth 20)
}

# ---- main ----------------------------------------------------------------------------------

$cleanupResult = $null
$created = $false
try {
    Write-Host "Session revision test run $Project"
    Write-Host '0. Preflight'
    Assert-DockerAvailable
    foreach ($image in @('postgres:17', $PythonImage)) {
        if ($null -eq (Get-DockerObject -Kind image -Name $image)) { throw "Image $image is not available locally." }
    }
    Add-Step 'Preflight: Docker and both images are available' $true ''

    Write-Host '1. Disposable stack and migrations 0001-0003'
    $created = $true
    New-Item -ItemType Directory -Path $BackupsTemp -Force | Out-Null
    $postgresPassword = New-HexSecret 16
    $appPassword = New-HexSecret 32
    $analyticsPassword = New-HexSecret 16
    foreach ($value in @($postgresPassword, $appPassword, $analyticsPassword)) { $secrets.Add($value) }
    $null = Invoke-Docker -Arguments @('network', 'create', '--label', "com.docker.compose.project=$Project", '--label', "$DisposableLabel=true", $NetworkName)
    $null = Invoke-Docker -Arguments @('volume', 'create', '--label', "com.docker.compose.project=$Project", '--label', "$DisposableLabel=true", $VolumeName)
    $null = Invoke-Docker -Arguments @('run', '--detach', '--name', $DbName, '--network', $NetworkName,
        '--label', "com.docker.compose.project=$Project", '--label', 'com.docker.compose.service=db', '--label', "$DisposableLabel=true",
        '-e', 'POSTGRES_USER=inventory_admin', '-e', 'POSTGRES_DB=inventory', '-e', "POSTGRES_PASSWORD=$postgresPassword",
        '--mount', "type=volume,source=$VolumeName,target=/var/lib/postgresql/data", 'postgres:17')
    Wait-DatabaseReady $DbName
    Add-Step 'Disposable database started (labelled, own network and volume, no published ports)' $true $DbName

    Set-ChildEnvironment 'APP_DB_PASSWORD' $appPassword
    $first3 = Join-Path $TempDirectory 'migrations-0001-0003'
    New-Item -ItemType Directory -Path $first3 | Out-Null
    foreach ($file in @('0001_inventory_baseline.sql', '0002_authentication_and_actor.sql', '0003_analytics_views.sql')) {
        Copy-Item -LiteralPath (Join-Path $RepoRoot "database\migrations\$file") -Destination $first3
    }
    $apply3 = Invoke-Script 'Update-Database.ps1' @('-ProjectName', $Project, '-MigrationsPath', $first3, '-Apply')
    Add-Step 'Migrations 0001-0003 apply (including the changed 0003 self-check)' (($apply3.ExitCode -eq 0) -and ($apply3.StdOut -match 'Schema version: 3\.')) ($apply3.StdOut -split "`n" | Select-Object -Last 1)

    $seedHash = '$argon2id$v=19$m=65536,t=3,p=4$c3R1Yi1zYWx0LXN0dWI$c3R1Yi1kaWdlc3Qtc3R1Yi1kaWdlc3Qtc3R1Yi1kaWdlc3Q'
    $null = Invoke-Sql @"
INSERT INTO public.app_users (username, display_name, role, password_hash) VALUES ('sessrev-seed', 'Seed', 'operator', '$seedHash');
INSERT INTO public.items (sku, name, quantity, minimum_stock, unit_cost, cost_currency, archived) VALUES ('SR-1', 'Seed item', 5, 1, 1.00, 'USD', false);
INSERT INTO public.stock_movements (item_id, change, reason, actor_user_id, actor_username)
    SELECT i.id, 5, 'seed', u.id, u.username FROM public.items i, public.app_users u WHERE i.sku = 'SR-1' AND u.username = 'sessrev-seed';
INSERT INTO public.auth_sessions (token_hash, user_id, csrf_token, expires_at)
    SELECT decode(repeat('0' || g::text, 32), 'hex'), u.id, repeat('c', 32), now() + interval '1 hour'
    FROM public.app_users u, generate_series(1, 2) g WHERE u.username = 'sessrev-seed';
"@
    Add-Step 'Seed: one account, one item with an actor movement, two sessions (schema version 3 shape)' ((Get-Scalar 'SELECT count(*) FROM public.auth_sessions') -eq '2') ''

    Write-Host '2. Backup from before this change (manifest without the new fingerprint entry)'
    $fp3 = Get-Fingerprint
    Add-Step 'Fingerprint at schema 3 reports routine_definitions (trigger, function lines)' ($null -ne $fp3.schema.PSObject.Properties['routine_definitions'] -and @($fp3.schema.routine_definitions).Count -ge 3) "$(@($fp3.schema.routine_definitions).Count) lines"
    $legacyDir = Join-Path $BackupsTemp 'legacy'
    $legacyRun = Invoke-Script 'Backup-Database.ps1' @('-ProjectName', $Project, '-BackupDirectory', $legacyDir)
    $legacyDump = Get-NewestDump $legacyDir
    Add-Step 'Backup at schema 3 succeeds' (($legacyRun.ExitCode -eq 0) -and ($null -ne $legacyDump)) "exit $($legacyRun.ExitCode)"
    $legacyManifestPath = [IO.Path]::ChangeExtension($legacyDump.FullName, '.manifest.json')
    Remove-ManifestEntry -ManifestPath $legacyManifestPath -SchemaKey 'routine_definitions'
    $legacyManifest = Get-Content -LiteralPath $legacyManifestPath -Raw | ConvertFrom-Json
    $diff = @(Compare-Fingerprint $legacyManifest.sourceFingerprint $fp3)
    $gaps = @(Get-FingerprintLegacyGaps -Expected $legacyManifest.sourceFingerprint -Actual $fp3)
    Add-Step 'Comparing an old-format manifest with the current fingerprint: no differences, one explicit gap' (($diff.Count -eq 0) -and ($gaps -join ',') -eq 'routine_definitions') "diff=$($diff -join ' | ') gaps=$($gaps -join ',')"
    $drillLegacy = Get-DrillSummary (Invoke-Script 'Test-DatabaseRestore.ps1' @('-ProjectName', $Project, '-BackupDirectory', $legacyDir, '-BackupPath', $legacyDump.FullName))
    $notCompared = $drillLegacy.Text -match 'Schema: routine_definitions - NOT COMPARED'
    Add-Step 'Strict restore drill accepts the old-format backup and says the new entry was not compared' ($drillLegacy.Passed -and $notCompared -and $drillLegacy.Fails.Count -eq 0) "$($drillLegacy.Checks) checks; not-compared note: $notCompared; fails: $($drillLegacy.Fails -join ' | ')"
    $identityPass = @($drillLegacy.Text -split "`n" | Where-Object { $_ -match '\[PASS\] inventory_admin cannot (change an account|delete an account)' }).Count
    Add-Step 'The same drill ran the three admin identity checks (23001) and they passed' ($identityPass -eq 3) "passed=$identityPass"

    Write-Host '3. Migration 0004'
    $dry = Invoke-Script 'Update-Database.ps1' @('-ProjectName', $Project)
    Add-Step 'Dry run lists only 0004 as pending' (($dry.ExitCode -eq 0) -and ($dry.StdOut -match '0004_session_password_revision pending') -and ($dry.StdOut -notmatch '0003_analytics_views pending')) ($dry.StdOut -split "`n" | Select-Object -Last 1)
    $apply4 = Invoke-Script 'Update-Database.ps1' @('-ProjectName', $Project, '-Apply')
    Add-Step 'Apply: 0004 applied, schema version 4' (($apply4.ExitCode -eq 0) -and ($apply4.StdOut -match 'APPLY complete: 1 migration\(s\) applied in this run\. Schema version: 4\.')) ($apply4.StdOut -split "`n" | Select-Object -Last 1)
    $again = Invoke-Script 'Update-Database.ps1' @('-ProjectName', $Project, '-Apply')
    Add-Step 'Applying again applies 0' (($again.ExitCode -eq 0) -and ($again.StdOut -match 'APPLY complete: 0 migration\(s\) applied in this run\. Schema version: 4\.')) ''
    Add-Step 'Existing sessions were revoked by 0004' ((Get-Scalar 'SELECT count(*) FROM public.auth_sessions') -eq '0') ''
    $columnRow = Get-Scalar "SELECT format_type(a.atttypid, a.atttypmod) || '|' || a.attnotnull || '|' || (a.atthasdef) || '|' || a.attnum FROM pg_attribute a WHERE a.attrelid = 'public.auth_sessions'::regclass AND a.attname = 'user_password_changed_at'"
    Add-Step 'auth_sessions.user_password_changed_at is timestamptz NOT NULL without default, last column' ($columnRow -eq 'timestamp with time zone|true|false|7') $columnRow
    $privilegeRow = Get-Scalar "SELECT concat_ws('|', has_column_privilege('inventory_app','public.auth_sessions','user_password_changed_at','SELECT'), has_column_privilege('inventory_app','public.auth_sessions','user_password_changed_at','INSERT'), has_column_privilege('inventory_app','public.auth_sessions','user_password_changed_at','UPDATE'), has_table_privilege('inventory_app','public.auth_sessions','UPDATE'), has_column_privilege('inventory_app','public.auth_sessions','last_seen_at','UPDATE'), has_column_privilege('inventory_analytics','public.auth_sessions','user_password_changed_at','SELECT'))"
    Add-Step 'inventory_app: SELECT and INSERT, no UPDATE on the column; last_seen_at stays the only updatable column; analytics no access' ($privilegeRow -eq 't|t|f|f|t|f') $privilegeRow
    $ledger = Get-Scalar "SELECT string_agg(version || ':' || name, ',' ORDER BY version) FROM public.schema_migrations"
    Add-Step 'Migration ledger holds 0001 to 0004' ($ledger -eq '1:0001_inventory_baseline,2:0002_authentication_and_actor,3:0003_analytics_views,4:0004_session_password_revision') $ledger

    Write-Host '4. Python checks (backend/auth.py of this working tree, in a python:3.12-slim container with backend/requirements.txt)'
    $null = Invoke-Docker -Arguments @('create', '--name', $CheckName, '--network', $NetworkName,
        '--label', "com.docker.compose.project=$Project", '--label', 'com.docker.compose.service=check', '--label', "$DisposableLabel=true",
        '-e', "DB_HOST=$DbName", '-e', 'DB_NAME=inventory', '-e', 'DB_USER=inventory_app', '-e', "DB_PASSWORD=$appPassword",
        '-e', 'ADMIN_DB_USER=inventory_admin', '-e', "ADMIN_DB_PASSWORD=$postgresPassword",
        '-e', 'AUTH_COOKIE_SECURE=false', '-e', 'AUTH_ALLOWED_ORIGINS=http://localhost:8080', '-e', 'PYTHONDONTWRITEBYTECODE=1',
        '--entrypoint', 'sh', $PythonImage, '-c', 'pip install --disable-pip-version-check --root-user-action=ignore --no-cache-dir -q -r /tmp/requirements.txt && python /tmp/check_session_revision.py')
    foreach ($file in @('auth.py', 'check_session_revision.py', 'requirements.txt')) {
        $null = Invoke-Docker -Arguments @('cp', (Join-Path $RepoRoot "backend\$file"), "${CheckName}:/tmp/$file")
    }
    $python = Invoke-Docker -AllowFailure -Arguments @('start', '--attach', $CheckName)
    $pythonText = $python.StdOut + "`n" + $python.StdErr
    foreach ($line in @($pythonText -split "`n" | Where-Object { $_ -match 'check_session_revision' })) { Write-Host "    $($line.Trim())" }
    Add-Step 'check_session_revision.py passed' (($python.ExitCode -eq 0) -and ($pythonText -match '\[check_session_revision\] PASS \d+ checks')) (($pythonText -split "`n" | Where-Object { $_.Trim() } | Select-Object -Last 3) -join ' | ')

    Write-Host '5. Fingerprint tamper detection'
    $baseline = Get-Fingerprint
    $routineCount = @($baseline.schema.routine_definitions).Count
    Add-Step 'Fingerprint at schema 4 lists the trigger and function lines with enabled state, owner, SHA-256 and ACL' ($routineCount -eq 3 -and (@($baseline.schema.routine_definitions) -match '^trigger\|public\.app_users\|app_users_protect_identity\|enabled=O\|').Count -eq 1 -and (@($baseline.schema.routine_definitions) -match 'definition_sha256=[0-9a-f]{64}').Count -eq 1) "$routineCount lines"
    $strictLegacy = $baseline | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    $strictLegacy.schema.PSObject.Properties.Remove('routine_definitions')
    $strictDiff = @(Compare-Fingerprint $strictLegacy $baseline)
    Add-Step 'A schema-4 manifest that lacks routine_definitions is NOT excused: the missing entry is a difference' (($strictDiff.Count -eq 1) -and ($strictDiff[0] -like 'schema:routine_definitions:*') -and (@(Get-FingerprintLegacyGaps -Expected $strictLegacy -Actual $baseline).Count -eq 0)) ($strictDiff -join ' | ')
    $reverse = @(Compare-Fingerprint $baseline $strictLegacy)
    Add-Step 'The other direction (manifest has the entry, database does not report it) is a difference too' (($reverse.Count -eq 1) -and ($reverse[0] -like 'schema:routine_definitions:*')) ($reverse -join ' | ')

    $originalDefinition = Get-Scalar "SELECT pg_get_functiondef('public.app_users_protect_identity()'::regprocedure)"
    $cases = @(
        @{ Name = 'trigger disabled'; Apply = 'ALTER TABLE public.app_users DISABLE TRIGGER app_users_protect_identity'; Revert = 'ALTER TABLE public.app_users ENABLE TRIGGER app_users_protect_identity'; Expect = 'enabled=D' },
        @{ Name = 'function body changed'; Apply = ($originalDefinition -replace "RETURN NEW;", "RETURN NEW; -- tampered"); Revert = $originalDefinition; Expect = 'definition_sha256=' },
        @{ Name = 'function ACL widened to PUBLIC'; Apply = 'GRANT EXECUTE ON FUNCTION public.app_users_protect_identity() TO PUBLIC'; Revert = 'REVOKE ALL ON FUNCTION public.app_users_protect_identity() FROM PUBLIC'; Expect = 'function_acl|' },
        @{ Name = 'function owner changed'; Apply = 'ALTER FUNCTION public.app_users_protect_identity() OWNER TO inventory_app'; Revert = 'ALTER FUNCTION public.app_users_protect_identity() OWNER TO inventory_admin'; Expect = 'owner=inventory_app' },
        @{ Name = 'trigger replaced by one that never fires'; Apply = 'DROP TRIGGER app_users_protect_identity ON public.app_users'; Revert = 'CREATE TRIGGER app_users_protect_identity BEFORE UPDATE OR DELETE ON public.app_users FOR EACH ROW EXECUTE FUNCTION public.app_users_protect_identity()'; Expect = 'app_users_protect_identity' }
    )
    foreach ($case in $cases) {
        $null = Invoke-Sql ($case.Apply + ';')
        $tampered = Get-Fingerprint
        $delta = @(Compare-Fingerprint $baseline $tampered)
        $objectsDelta = @($delta | Where-Object { $_ -like 'schema:routine_definitions:*' -or $_ -like 'schema:objects:*' })
        $mentions = ($delta -join ' ') -match [regex]::Escape($case.Expect)
        $null = Invoke-Sql ($case.Revert + ';')
        $restored = @(Compare-Fingerprint $baseline (Get-Fingerprint))
        Add-Step "Tamper detected and reverted: $($case.Name)" (($objectsDelta.Count -ge 1) -and $mentions -and ($restored.Count -eq 0)) "differences=$($delta.Count); after revert=$($restored.Count)$(if ($restored.Count) { ': ' + ($restored -join ' | ') })"
    }

    Write-Host '6. Backup and strict restore drill, healthy and tampered'
    $modernDir = Join-Path $BackupsTemp 'modern'
    $modernRun = Invoke-Script 'Backup-Database.ps1' @('-ProjectName', $Project, '-BackupDirectory', $modernDir)
    $modernDump = Get-NewestDump $modernDir
    Add-Step 'Backup at schema 4 succeeds and its manifest has routine_definitions' (($modernRun.ExitCode -eq 0) -and ($null -ne $modernDump) -and ((Get-Content -LiteralPath ([IO.Path]::ChangeExtension($modernDump.FullName, '.manifest.json')) -Raw) -match '"routine_definitions"')) "exit $($modernRun.ExitCode)"
    $drillModern = Get-DrillSummary (Invoke-Script 'Test-DatabaseRestore.ps1' @('-ProjectName', $Project, '-BackupDirectory', $modernDir, '-BackupPath', $modernDump.FullName))
    $revisionChecks = @($drillModern.Text -split "`n" | Where-Object { $_ -match '\[PASS\] inventory_app (cannot update auth_sessions\.user_password_changed_at|cannot create a session without a password revision)' }).Count
    $compared = $drillModern.Text -match '\[PASS\] Schema: routine_definitions - \d+ entries'
    Add-Step 'Strict drill of the schema-4 backup passes: routine_definitions compared, revision and identity checks ran' ($drillModern.Passed -and $compared -and $revisionChecks -eq 2 -and $drillModern.Fails.Count -eq 0) "$($drillModern.Checks) checks; revision checks passed: $revisionChecks; fails: $($drillModern.Fails -join ' | ')"

    foreach ($tamper in @(
            @{ Name = 'trigger disabled'; Apply = 'ALTER TABLE public.app_users DISABLE TRIGGER app_users_protect_identity'; Revert = 'ALTER TABLE public.app_users ENABLE TRIGGER app_users_protect_identity' },
            @{ Name = 'trigger function body without the checks'; Apply = "CREATE OR REPLACE FUNCTION public.app_users_protect_identity() RETURNS trigger LANGUAGE plpgsql AS `$fn`$ BEGIN IF TG_OP = 'DELETE' THEN RETURN OLD; END IF; RETURN NEW; END `$fn`$"; Revert = $originalDefinition })) {
        $null = Invoke-Sql ($tamper.Apply + ';')
        $tamperDir = Join-Path $BackupsTemp ('tamper-' + ($tamper.Name -replace '[^a-z]', ''))
        $tamperBackup = Invoke-Script 'Backup-Database.ps1' @('-ProjectName', $Project, '-BackupDirectory', $tamperDir)
        $tamperDump = Get-NewestDump $tamperDir
        $tamperDrill = if ($null -ne $tamperDump) { Get-DrillSummary (Invoke-Script 'Test-DatabaseRestore.ps1' @('-ProjectName', $Project, '-BackupDirectory', $tamperDir, '-BackupPath', $tamperDump.FullName)) } else { $null }
        $null = Invoke-Sql ($tamper.Revert + ';')
        $identityFails = if ($tamperDrill) { @($tamperDrill.Fails | Where-Object { $_ -match 'inventory_admin cannot (change an account|delete an account)' }).Count } else { 0 }
        Add-Step "Drill of a backup taken with the $($tamper.Name) FAILS on the admin identity checks" (($tamperBackup.ExitCode -eq 0) -and ($null -ne $tamperDrill) -and (-not $tamperDrill.Passed) -and ($identityFails -ge 1)) "identity checks failed: $identityFails (of 3)"
    }
    $afterRevert = @(Compare-Fingerprint $baseline (Get-Fingerprint))
    Add-Step 'After the tamper steps the database fingerprint equals the baseline again' ($afterRevert.Count -eq 0) ($afterRevert -join ' | ')

    Write-Host '7. Migration 0003 self-check (extracted from the migration file)'
    $migration3 = (Get-Content -LiteralPath (Join-Path $RepoRoot 'database\migrations\0003_analytics_views.sql') -Raw) -replace "`r`n", "`n"
    $selfCheckStart = $migration3.IndexOf('DO $$' + "`n" + 'DECLARE' + "`n" + '    r pg_roles%ROWTYPE;')
    if ($selfCheckStart -lt 0) { throw 'Cannot locate the self-check block in 0003.' }
    $selfCheck = $migration3.Substring($selfCheckStart)
    $healthy = Invoke-Sql ("BEGIN;`n$selfCheck`nROLLBACK;") -AllowFailure
    Add-Step 'Self-check passes on the healthy database' ($healthy.ExitCode -eq 0) $healthy.StdErr
    $negatives = @(
        @{ Name = 'column-level SELECT on a public table'; Grant = 'GRANT SELECT (name) ON public.items TO inventory_analytics'; Message = 'holds privileges on public relations: items'; OldMisses = "SELECT NOT has_table_privilege('inventory_analytics','public.items','SELECT') AND has_any_column_privilege('inventory_analytics','public.items','SELECT')" },
        @{ Name = 'column-level UPDATE on a public table'; Grant = 'GRANT UPDATE (quantity) ON public.items TO inventory_analytics'; Message = 'holds privileges on public relations: items'; OldMisses = "SELECT NOT has_table_privilege('inventory_analytics','public.items','UPDATE') AND has_any_column_privilege('inventory_analytics','public.items','UPDATE')" },
        @{ Name = 'USAGE on a public sequence'; Grant = 'GRANT USAGE ON SEQUENCE public.items_id_seq TO inventory_analytics'; Message = 'holds privileges on public sequences: items_id_seq'; OldMisses = $null },
        @{ Name = 'EXECUTE on a function in public (default PUBLIC grant)'; Grant = "CREATE FUNCTION public.sessrev_probe() RETURNS integer LANGUAGE sql AS 'SELECT 1'"; Message = 'can execute functions in public or analytics'; OldMisses = $null }
    )
    foreach ($negative in $negatives) {
        $run = Invoke-Sql ("BEGIN;`n$($negative.Grant);`n$selfCheck`nROLLBACK;") -AllowFailure
        $missedBefore = if ($negative.OldMisses) { $null -ne $negative.OldMisses -and ((Invoke-Sql ("BEGIN;`n$($negative.Grant);`n$($negative.OldMisses);`nROLLBACK;")).StdOut -match '(^|\n)t(\n|$)') } else { $true }
        Add-Step "Self-check rejects: $($negative.Name)$(if ($negative.OldMisses) { ' (the old table-level test could not see it)' })" (($run.ExitCode -ne 0) -and ($run.StdErr -like "*$($negative.Message)*") -and $missedBefore) ($run.StdErr -split "`n" | Select-Object -First 1)
    }
    $revoked = Invoke-Sql ("BEGIN;`nCREATE FUNCTION public.sessrev_probe() RETURNS integer LANGUAGE sql AS 'SELECT 1';`nREVOKE ALL ON FUNCTION public.sessrev_probe() FROM PUBLIC;`n$selfCheck`nROLLBACK;") -AllowFailure
    Add-Step 'A function in public with EXECUTE revoked from PUBLIC passes, and pg_catalog built-ins are not flagged' ($revoked.ExitCode -eq 0) $revoked.StdErr
    Add-Step 'All of that was rolled back (no probe function, no stray privilege)' ((Get-Scalar "SELECT (SELECT count(*) FROM pg_proc WHERE proname = 'sessrev_probe') + (SELECT count(*) FROM information_schema.role_column_grants WHERE grantee = 'inventory_analytics' AND table_schema = 'public')") -eq '0') ''

    Write-Host '8. Set-AnalyticsAccess limits'
    Set-ChildEnvironment 'ANALYTICS_DB_PASSWORD' $analyticsPassword
    $enable = Invoke-Script 'Set-AnalyticsAccess.ps1' @('-Enable', '-ProjectName', $Project)
    Set-ChildEnvironment 'ANALYTICS_DB_PASSWORD' $null
    Add-Step 'Set-AnalyticsAccess -Enable reports temp_file_limit=256MB with the other settings' (($enable.ExitCode -eq 0) -and ($enable.StdOut -match 'temp_file_limit=256MB') -and ($enable.StdOut -match 'statement_timeout=10s') -and ($enable.StdOut -match 'connection_limit=3')) ($enable.StdOut + $enable.StdErr)
    $roleConfig = Get-Scalar "SELECT array_to_string(rolconfig, ' ') FROM pg_roles WHERE rolname = 'inventory_analytics'"
    Add-Step 'Role settings stored: temp_file_limit, statement_timeout, read-only default, search_path' (($roleConfig -match 'temp_file_limit=256MB') -and ($roleConfig -match 'statement_timeout=10s') -and ($roleConfig -match 'default_transaction_read_only=on') -and ($roleConfig -match 'search_path=analytics, pg_catalog')) $roleConfig
    function Invoke-AsAnalytics {
        param([string]$Sql)
        Invoke-Docker -AllowFailure -InputText $Sql -Arguments @('exec', '-i', '-e', "PGPASSWORD=$analyticsPassword", $DbName, 'psql', '-h', '127.0.0.1', '-U', 'inventory_analytics', '-d', 'inventory', '-X', '-q', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-v', 'VERBOSITY=sqlstate')
    }
    $show = Invoke-AsAnalytics 'SHOW temp_file_limit;'
    Add-Step 'A real TCP login as inventory_analytics sees temp_file_limit = 256MB' (($show.ExitCode -eq 0) -and ($show.StdOut.Trim() -eq '256MB')) "$($show.StdOut.Trim()) $($show.StdErr)"
    $override = Invoke-AsAnalytics 'SET temp_file_limit = -1;'
    Add-Step 'The role cannot lift temp_file_limit (permission denied, 42501)' (($override.ExitCode -ne 0) -and ($override.StdErr -match '42501')) $override.StdErr
    $defaults = Invoke-AsAnalytics "SET statement_timeout = 0;`nSET default_transaction_read_only = off;`nSET search_path = public;`nSHOW statement_timeout;"
    Add-Step 'The three ordinary defaults ARE overridable by the role (so the documentation must not call them enforced)' (($defaults.ExitCode -eq 0) -and ($defaults.StdOut.Trim() -eq '0')) "$($defaults.StdOut.Trim()) $($defaults.StdErr)"
    $spill = Invoke-AsAnalytics "SET statement_timeout = 0;`nSET work_mem = '64kB';`nSELECT count(*) FROM (SELECT g, md5(g::text) || md5((g + 1)::text) AS m FROM generate_series(1, 9000000) g ORDER BY 2) x;"
    Add-Step 'A query spilling more than 256 MB is cancelled by temp_file_limit (53400)' (($spill.ExitCode -ne 0) -and ($spill.StdErr -match '53400')) ($spill.StdErr -split "`n" | Select-Object -First 1)
    $disable = Invoke-Script 'Set-AnalyticsAccess.ps1' @('-Disable', '-ProjectName', $Project)
    Add-Step 'Set-AnalyticsAccess -Disable still works' ($disable.ExitCode -eq 0) ($disable.StdOut + $disable.StdErr)
}
catch {
    $failures.Add("Unhandled: $($_.Exception.Message)")
    Write-Host "  [FAIL] Unhandled: $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    Write-Host '9. Cleanup'
    Set-ChildEnvironment 'APP_DB_PASSWORD' $null
    Set-ChildEnvironment 'ANALYTICS_DB_PASSWORD' $null
    if ($created) {
        try { $cleanupResult = Remove-OwnedStack $Project }
        catch { $cleanupResult = [pscustomobject]@{ Removed = @(); Errors = @("cleanup raised: $($_.Exception.Message)") } }
        foreach ($item in $cleanupResult.Removed) { Write-Host "  removed $item" }
        foreach ($err in $cleanupResult.Errors) { Write-Host "  CLEANUP ERROR: $err" -ForegroundColor Red; $failures.Add("Cleanup: $err") }
    }
}

$evidence.steps = $steps.ToArray()
$evidence.failures = $failures.ToArray()
$evidence.cleanup = if ($cleanupResult) { [ordered]@{ removed = @($cleanupResult.Removed); errors = @($cleanupResult.Errors) } } else { $null }
$evidence.status = if ($failures.Count -eq 0) { 'PASSED' } else { 'FAILED' }
$evidence.finishedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
try {
    New-Item -ItemType Directory -Path $script:BackupDirectory -Force | Out-Null
    $json = $evidence | ConvertTo-Json -Depth 8
    foreach ($secret in $secrets) { if ($secret) { $json = $json.Replace($secret, '***') } }
    Write-Utf8File -Path $EvidencePath -Text $json
}
catch { Write-Host "Could not write the evidence file: $($_.Exception.Message)" -ForegroundColor Yellow }

Write-Host ''
if ($failures.Count -eq 0) {
    Write-Host "SESSION REVISION TEST PASSED ($($steps.Count) steps)" -ForegroundColor Green
    Write-Host "  Evidence: $EvidencePath"
    exit 0
}
Write-Host 'SESSION REVISION TEST FAILED' -ForegroundColor Red
foreach ($failure in $failures) { Write-Host "  - $failure" -ForegroundColor Red }
Write-Host "  Evidence: $EvidencePath"
exit 1
