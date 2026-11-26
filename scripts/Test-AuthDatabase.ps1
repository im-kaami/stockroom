<#
.SYNOPSIS
Proves migrations 0002/0003/0004, Manage-Users, Set-AnalyticsAccess and the backup/restore
changes in a brand-new disposable PostgreSQL container. Never touches the live stack.

.DESCRIPTION
Creates ONE disposable project inventory-dbsec-<10 hex> (a database container and a stand-in
"backend" container whose manage_users.py hash helper is a TEST STUB, not Argon2). Both carry the
Compose project/service labels, so the real scripts find them with -ProjectName. Order:

  1. Build the pre-0002 schema (migration 0001 only) with legacy-style rows.
  2. The new fingerprint query must print exactly the same text as the committed old one.
  3. Take a backup with the OLD scripts (git commit -LegacyCommit); the NEW restore drill must
     accept it strictly.
  4. Apply 0002, 0003 and 0004 (dry run first, apply, apply again = 0): privileges, constraints, NOT VALID
     actor check, auth_sessions.user_password_changed_at (NOT NULL, no default, INSERT-only), no seeded
     account, historical rows unchanged (original-column hash equals the old
     whole-row hash), analytics views checked against an independent calculation.
  5. Old backup against the migrated source: strict drill must fail, -AllowLiveDrift must pass.
  6. Manage-Users: every operation, refusals, session revocation, an induced failure that must roll
     everything back, and a leak check (no password or hash in any output).
  7. Set-AnalyticsAccess over a real TCP login: read views, denied everywhere else, even after
     SET default_transaction_read_only = off; limits; password; disable ends sessions.
  8. New backup (sessions and throttle data excluded, hashes kept) and a strict restore drill.
  9. Unknown table/schema/analytics object must make the fingerprint refuse.
 10. Remove exactly this run's containers, volume and temp files (labels and names re-checked).
 11. The live stack (if present) is identical before and after (read-only look).

Evidence (no secrets) goes to backups/test-database-security-<project>.json (git-ignored).
Exit code 0 only when every step passed.

.PARAMETER LegacyCommit
Git commit that holds the pre-change scripts. Default a61290a.

.PARAMETER LiveBackupPath
Optional older backup of the live project (dump with manifest beside it). When given, the new
restore drill is run on it with -AllowLiveDrift (read-only against the live stack).

.PARAMETER CleanupProject
Only remove leftovers of an aborted run (same ownership checks), then exit.

.PARAMETER EvidenceDirectory
Where the evidence JSON is written. Default backups/.
#>
[CmdletBinding()]
param(
    [string]$LegacyCommit = 'a61290a',
    [string]$LiveBackupPath,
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
$LiveProject = 'cloud-inventory'
$ProjectPattern = '\Ainventory-dbsec-[0-9a-f]{10}\z'
$PowerShellExe = Join-Path $PSHOME 'powershell.exe'

function Assert-OwnedProjectName {
    param([string]$Name)
    if ($Name -cnotmatch $ProjectPattern) { throw "Refusing project name '$Name': only inventory-dbsec-<10 lowercase hex> is managed by this script." }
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
    param([string]$Name, [ValidateSet('container', 'volume')][string]$Kind, [string]$ObjectName, [string]$ExpectedName)
    Assert-OwnedProjectName $Name
    $object = Get-DockerObject -Kind $Kind -Name $ObjectName
    if ($null -eq $object) { return $null }
    $labels = if ($Kind -eq 'container') { $object.Config.Labels } else { $object.Labels }
    $actualName = if ($Kind -eq 'container') { ([string]$object.Name).TrimStart('/') } else { [string]$object.Name }
    if ($actualName -cne $ExpectedName) { return "$Kind '$actualName' is not the expected '$ExpectedName'" }
    if ((Get-LabelValue $labels 'com.docker.compose.project') -ne $Name) { return "$Kind '$actualName' is not labelled with compose project $Name" }
    if ((Get-LabelValue $labels $DisposableLabel) -ne 'true') { return "$Kind '$actualName' lacks label $DisposableLabel=true" }
    return $null
}

function Remove-OwnedStack {
    param([string]$Name)
    Assert-OwnedProjectName $Name
    $removed = New-Object Collections.Generic.List[string]
    $errors = New-Object Collections.Generic.List[string]
    foreach ($service in @('backend', 'db')) {
        $containerName = "$Name-$service-1"
        $reason = Test-OwnedObject -Name $Name -Kind container -ObjectName $containerName -ExpectedName $containerName
        if ($reason) { $errors.Add("refused to remove container ${containerName}: $reason"); continue }
        if ($null -eq (Get-DockerObject -Kind container -Name $containerName)) { continue }
        $r = Invoke-Docker -AllowFailure -Arguments @('rm', '--force', '--volumes', $containerName)
        if ($r.ExitCode -eq 0) { $removed.Add("container $containerName") } else { $errors.Add("container ${containerName}: $($r.StdErr)") }
    }
    $volumeName = "${Name}_inventory_data"
    $reason = Test-OwnedObject -Name $Name -Kind volume -ObjectName $volumeName -ExpectedName $volumeName
    if ($reason) { $errors.Add("refused to remove volume ${volumeName}: $reason") }
    elseif ($null -ne (Get-DockerObject -Kind volume -Name $volumeName)) {
        $r = Invoke-Docker -AllowFailure -Arguments @('volume', 'rm', $volumeName)
        if ($r.ExitCode -eq 0) { $removed.Add("volume $volumeName") } else { $errors.Add("volume ${volumeName}: $($r.StdErr)") }
    }
    $leftContainers = @((Invoke-Docker -Arguments @('ps', '-a', '-q', '--filter', "label=com.docker.compose.project=$Name")).StdOut -split "`n" | Where-Object { $_.Trim() })
    $leftVolumes = @((Invoke-Docker -Arguments @('volume', 'ls', '-q', '--filter', "label=com.docker.compose.project=$Name")).StdOut -split "`n" | Where-Object { $_.Trim() })
    if ($leftContainers.Count -gt 0) { $errors.Add("containers still present: $($leftContainers -join ', ')") }
    if ($leftVolumes.Count -gt 0) { $errors.Add("volumes still present: $($leftVolumes -join ', ')") }
    # Temporary directory: files first (this script's own names only), then now-empty folders, never recursive.
    $temp = Get-ProjectTempDirectory $Name
    if (Test-Path -LiteralPath $temp) {
        try {
            foreach ($folder in @(Get-ChildItem -LiteralPath $temp -Directory)) {
                foreach ($file in @(Get-ChildItem -LiteralPath $folder.FullName -File -Recurse)) { Remove-Item -LiteralPath $file.FullName -Force }
                foreach ($sub in @(Get-ChildItem -LiteralPath $folder.FullName -Directory -Recurse | Sort-Object { $_.FullName.Length } -Descending)) { Remove-Item -LiteralPath $sub.FullName }
                Remove-Item -LiteralPath $folder.FullName
            }
            foreach ($file in @(Get-ChildItem -LiteralPath $temp -File)) { Remove-Item -LiteralPath $file.FullName -Force }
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
$Project = "inventory-dbsec-$suffix"
Assert-OwnedProjectName $Project
$DbName = "$Project-db-1"
$BackendName = "$Project-backend-1"
$VolumeName = "${Project}_inventory_data"
$TempDirectory = Get-ProjectTempDirectory $Project
$EvidencePath = Join-Path $script:BackupDirectory "test-database-security-$Project.json"
$steps = New-Object Collections.Generic.List[object]
$failures = New-Object Collections.Generic.List[string]
$secrets = New-Object Collections.Generic.List[string]
$evidence = [ordered]@{ project = $Project; startedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); status = 'FAILED'; legacyCommit = $LegacyCommit }
$allOutputs = New-Object Collections.Generic.List[string]
$created = $false

function Add-Step {
    param([string]$Name, [bool]$Passed, [string]$Detail = '')
    $shown = $Detail
    foreach ($secret in $secrets) { if ($secret) { $shown = $shown.Replace($secret, '***') } }
    if ($shown.Length -gt 500) { $shown = $shown.Substring(0, 500) + '...' }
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
    # Runs one of the repository scripts in its own Windows PowerShell process.
    param([string]$Script, [string[]]$Arguments = @(), [string]$ScriptRoot = $PSScriptRoot)
    $result = Invoke-NativeProcess -FilePath $PowerShellExe -Arguments (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $ScriptRoot $Script)) + $Arguments)
    $allOutputs.Add($result.StdOut); $allOutputs.Add($result.StdErr)
    return $result
}

function Invoke-Manage {
    param([string[]]$Arguments)
    Invoke-Script 'Manage-Users.ps1' (@('-ProjectName', $Project) + $Arguments)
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

function Get-GitFileBytes {
    # The exact committed bytes of a file (a UTF-8 BOM included), read from git's standard output.
    param([string]$Commit, [string]$Path)
    if ($Commit -notmatch '\A[0-9a-f]{7,40}\z') { throw "Unexpected commit id '$Commit'." }
    $startInfo = New-Object Diagnostics.ProcessStartInfo
    $startInfo.FileName = 'git'
    $startInfo.Arguments = "-C `"$RepoRoot`" show ${Commit}:$Path"
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($startInfo)
    try {
        $memory = New-Object IO.MemoryStream
        $errorTask = $process.StandardError.ReadToEndAsync()
        $process.StandardOutput.BaseStream.CopyTo($memory)
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) { throw "git show ${Commit}:$Path failed: $($errorTask.Result)" }
        return $memory.ToArray()
    }
    finally { $process.Dispose() }
}

function Test-AllMatch {
    # Returns the patterns that are NOT found in the text.
    param([string]$Text, [string[]]$Patterns)
    return @($Patterns | Where-Object { $Text -notmatch $_ })
}

$LegacyDigestSql = @'
SELECT 'items|' || count(*) || '|' || coalesce(md5(string_agg(concat_ws('~', id, sku, name, quantity, minimum_stock, unit_cost, archived, created_at, cost_currency), E'\n' ORDER BY id)), '-') FROM public.items
UNION ALL SELECT 'stock_movements|' || count(*) || '|' || coalesce(md5(string_agg(concat_ws('~', id, item_id, change, reason, created_at), E'\n' ORDER BY id)), '-') FROM public.stock_movements
ORDER BY 1;
'@

$SeedSql = @'
INSERT INTO public.items (sku, name, quantity, minimum_stock, unit_cost, cost_currency, archived) VALUES
    ('A-1', 'Widget', 10, 3, 2.50, 'USD', false),
    ('B-2', 'Gadget "quoted", comma', 2, 5, 10.00, 'USD', false),
    ('C-3', 'Empty', 0, 0, 0.99, NULL, false),
    ('D-4', 'Retired', 4, 1, 1.00, 'USD', true);
INSERT INTO public.stock_movements (item_id, change, reason, created_at) VALUES
    (1, 13, 'opening stock', '2026-11-01 10:00:00+00'),
    (1, -3, 'sale, "quoted"', '2026-11-02 23:30:00+00'),
    (2, 2, 'opening stock', '2026-11-01 10:00:00+00'),
    (4, 4, 'opening stock', '2026-11-03 08:00:00+00'),
    (4, 5, 'late receipt', '2026-11-03 00:30:00+01'),
    (4, -5, 'return to supplier', '2026-11-03 09:00:00+00');
'@

# ---- main ----------------------------------------------------------------------------------

$liveBefore = $null
$mainError = $null
$cleanupResult = $null
try {
    Write-Host "Database security test run $Project"
    Write-Host '0. Preflight'
    Assert-DockerAvailable
    foreach ($image in @('postgres:17', 'python:3.12-slim')) {
        if ($null -eq (Get-DockerObject -Kind image -Name $image)) { throw "Image $image is not available locally." }
    }
    $legacyDir = Join-Path $TempDirectory 'legacy'
    $legacyScripts = Join-Path $legacyDir 'scripts'
    New-Item -ItemType Directory -Path (Join-Path $legacyScripts 'sql') -Force | Out-Null
    foreach ($path in @('scripts/Backup-Database.ps1', 'scripts/DatabaseRecovery.Common.ps1', 'scripts/sql/database-fingerprint.sql')) {
        $target = Join-Path $legacyDir ($path -replace '/', '\')
        $bytes = Get-GitFileBytes -Commit $LegacyCommit -Path $path
        if ($bytes.Length -lt 100) { throw "Cannot read $path from git commit $LegacyCommit." }
        [IO.File]::WriteAllBytes($target, $bytes)
    }
    Add-Step 'Preflight: Docker, images and the legacy scripts from git are available' $true "legacy commit $LegacyCommit"

    $live = $null
    try { $live = Get-SourceContainer } catch { $live = $null }
    if ($live) {
        $liveBefore = [pscustomobject]@{ Identity = Get-SourceIdentity $live; Fingerprint = Get-DatabaseFingerprint -Container $live.Id }
        Add-Step 'Live stack recorded (read-only: identity and fingerprint)' $true "container $($live.Id.Substring(0, 12))"
    }
    else { Add-Step 'Live stack not running; nothing to protect' $true '' }

    # ---- 1. disposable stack ------------------------------------------------------------
    Write-Host '1. Disposable stack'
    $created = $true
    $postgresPassword = New-HexSecret 16
    $appPassword = New-HexSecret 32
    $secrets.Add($postgresPassword); $secrets.Add($appPassword)
    $null = Invoke-Docker -Arguments @('volume', 'create', '--label', "com.docker.compose.project=$Project", '--label', "$DisposableLabel=true", $VolumeName)
    $null = Invoke-Docker -Arguments @('run', '--detach', '--name', $DbName,
        '--label', "com.docker.compose.project=$Project", '--label', 'com.docker.compose.service=db', '--label', "$DisposableLabel=true",
        '-e', 'POSTGRES_USER=inventory_admin', '-e', 'POSTGRES_DB=inventory', '-e', "POSTGRES_PASSWORD=$postgresPassword",
        '--mount', "type=volume,source=$VolumeName,target=/var/lib/postgresql/data", 'postgres:17')
    Wait-DatabaseReady $DbName
    $stubPath = Join-Path $TempDirectory 'manage_users_stub.py'
    Write-Utf8File -Path $stubPath -Text @'
# TEST STUB of the backend hash helper. Prints an Argon2id-LOOKING line; it is not Argon2.
import sys, hashlib, base64
password = sys.stdin.read()
salt = hashlib.sha256(b"stub-salt").digest()[:16]
digest = hashlib.sha256(salt + password.encode("utf-8")).digest()
enc = lambda b: base64.b64encode(b).decode().rstrip("=")
print("$argon2id$v=19$m=65536,t=3,p=4$" + enc(salt) + "$" + enc(digest))
'@
    $null = Invoke-Docker -Arguments @('create', '--name', $BackendName, '--workdir', '/app',
        '--label', "com.docker.compose.project=$Project", '--label', 'com.docker.compose.service=backend', '--label', "$DisposableLabel=true",
        'python:3.12-slim', 'python', '-c', 'import time; time.sleep(7200)')
    $null = Invoke-Docker -Arguments @('cp', $stubPath, "${BackendName}:/app/manage_users.py")
    $null = Invoke-Docker -Arguments @('start', $BackendName)
    Add-Step 'Disposable database and stand-in backend started (labelled, own volume, no published ports)' $true "$DbName, $BackendName"

    Set-ChildEnvironment 'APP_DB_PASSWORD' $appPassword
    $migrationsDirectory = Join-Path $TempDirectory 'migrations-0001'
    New-Item -ItemType Directory -Path $migrationsDirectory | Out-Null
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'database\migrations\0001_inventory_baseline.sql') -Destination $migrationsDirectory

    # ---- 2. pre-0002 schema and fingerprint identity ---------------------------------------
    Write-Host '2. Pre-0002 schema (migration 0001 only)'
    $dry = Invoke-Script 'Update-Database.ps1' @('-ProjectName', $Project, '-MigrationsPath', $migrationsDirectory)
    Add-Step 'Dry run shows the analytics role would be created NOLOGIN and changes nothing' (($dry.ExitCode -eq 0) -and ($dry.StdOut -match 'ROLE inventory_analytics missing \(would be created NOLOGIN\)') -and ((Get-Scalar "SELECT count(*) FROM pg_roles WHERE rolname = 'inventory_analytics'") -eq '0')) ($dry.StdOut -split "`n" | Select-Object -Last 1)
    $apply1 = Invoke-Script 'Update-Database.ps1' @('-ProjectName', $Project, '-MigrationsPath', $migrationsDirectory, '-Apply')
    $roleRow = Get-Scalar "SELECT rolcanlogin::text || '|' || (rolpassword IS NULL)::text || '|' || rolsuper::text || '|' || rolcreatedb::text || '|' || rolcreaterole::text FROM pg_authid WHERE rolname = 'inventory_analytics'"
    Add-Step 'Apply 0001: inventory_analytics exists NOLOGIN, no password, no special attributes' (($apply1.ExitCode -eq 0) -and ($roleRow -eq 'false|true|false|false|false')) $roleRow
    $null = Invoke-Sql $SeedSql
    $digestBefore = (Invoke-Sql $LegacyDigestSql).StdOut.Trim()

    $oldSql = (Get-Content -LiteralPath (Join-Path $legacyDir 'scripts\sql\database-fingerprint.sql') -Raw) -replace "`r`n", "`n"
    $newSql = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'sql\database-fingerprint.sql') -Raw) -replace "`r`n", "`n"
    $oldOut = (Invoke-Sql $oldSql -Extra @('-q')).StdOut
    $newOut = (Invoke-Sql $newSql -Extra @('-q')).StdOut
    Add-Step 'New fingerprint query prints exactly the same text as the old one on a pre-0002 database' (($oldOut.Length -gt 1000) -and ($oldOut -ceq $newOut)) "$($newOut.Length) characters"
    $fingerprintPre = Get-DatabaseFingerprint -Container $DbName
    $preMovementHash = [string]$fingerprintPre.tables.stock_movements.sha256

    # ---- 3. old-script backup, new strict drill ---------------------------------------------
    Write-Host '3. Backup made by the OLD scripts, drilled by the NEW restore script'
    $oldBackups = Join-Path $TempDirectory 'backups-old'
    $oldRun = Invoke-Script 'Backup-Database.ps1' @('-ProjectName', $Project, '-BackupDirectory', $oldBackups) (Join-Path $legacyDir 'scripts')
    $oldDump = @(Get-ChildItem -LiteralPath $oldBackups -Filter 'inventory-*.dump' -File)
    Add-Step 'Old Backup-Database.ps1 (legacy commit) backs up the pre-0002 database' (($oldRun.ExitCode -eq 0) -and ($oldDump.Count -eq 1)) "exit $($oldRun.ExitCode)"
    if ($oldDump.Count -ne 1) { throw 'No legacy backup to drill.' }
    $oldManifest = Get-Content -LiteralPath ([IO.Path]::ChangeExtension($oldDump[0].FullName, '.manifest.json')) -Raw | ConvertFrom-Json
    $oldKeys = @($oldManifest.dump.PSObject.Properties.Name) -join ','
    $drillOld = Get-DrillSummary (Invoke-Script 'Test-DatabaseRestore.ps1' @('-ProjectName', $Project, '-BackupDirectory', $oldBackups, '-BackupPath', $oldDump[0].FullName))
    $missing = @(Test-AllMatch $drillOld.Text @('\[PASS\] Live source equals the fingerprint recorded at backup time', '\[PASS\] Restored database equals the live source fingerprint', '\[SKIP\] inventory_app reads app_users', '\[SKIP\] inventory_analytics '))
    Add-Step 'New strict restore drill accepts the old-format backup (new checks skipped, nothing unexpected)' ($drillOld.Passed -and $missing.Count -eq 0 -and $drillOld.Fails.Count -eq 0) "$($drillOld.Checks) checks; missing: $($missing -join ' | '); old dump keys: $oldKeys"

    # ---- 4. migrate -------------------------------------------------------------------------
    Write-Host '4. Apply 0002, 0003, 0004, 0005 and 0006'
    $dryAll = Invoke-Script 'Update-Database.ps1' @('-ProjectName', $Project)
    Add-Step 'Dry run lists 0002, 0003, 0004, 0005 and 0006 as pending' (($dryAll.ExitCode -eq 0) -and ($dryAll.StdOut -match '0002_authentication_and_actor pending') -and ($dryAll.StdOut -match '0003_analytics_views pending') -and ($dryAll.StdOut -match '0004_session_password_revision pending') -and ($dryAll.StdOut -match '0005_oidc_identities pending') -and ($dryAll.StdOut -match '0006_account_management_and_mail_tokens pending') -and ($dryAll.StdOut -match 'DRY RUN complete: 5 migration\(s\) pending') -and ($dryAll.StdOut -match 'ROLE inventory_analytics exists \(left unchanged\)')) ($dryAll.StdOut -split "`n" | Select-Object -Last 1)
    $applyAll = Invoke-Script 'Update-Database.ps1' @('-ProjectName', $Project, '-Apply')
    Add-Step 'Apply: 0002 through 0006 applied in this run, schema version 6' (($applyAll.ExitCode -eq 0) -and ($applyAll.StdOut -match 'APPLY complete: 5 migration\(s\) applied in this run\. Schema version: 6\.')) ($applyAll.StdOut -split "`n" | Select-Object -Last 1)
    $again = Invoke-Script 'Update-Database.ps1' @('-ProjectName', $Project, '-Apply')
    Add-Step 'Applying again applies 0' (($again.ExitCode -eq 0) -and ($again.StdOut -match 'APPLY complete: 0 migration\(s\) applied in this run\. Schema version: 6\.')) ''
    $digestAfter = (Invoke-Sql $LegacyDigestSql).StdOut.Trim()
    Add-Step 'Historical items and stock_movements rows are unchanged by the migrations' ($digestBefore -ceq $digestAfter) ($digestAfter -replace "`n", '; ')
    $fingerprintPost = Get-DatabaseFingerprint -Container $DbName
    $originalHash = [string]$fingerprintPost.tables.stock_movements.original_columns_sha256
    Add-Step 'Original-column movement hash after 0002 equals the whole-row hash before 0002' (($originalHash.Length -eq 64) -and ($originalHash -ceq $preMovementHash) -and ([string]$fingerprintPost.tables.stock_movements.sha256 -cne $preMovementHash)) "before $preMovementHash after(original) $originalHash"
    $diff = @(Compare-Fingerprint $fingerprintPre $fingerprintPost | Where-Object { $_ -like 'table:stock_movements:*' -or $_ -like 'table:items:*' })
    Add-Step 'Comparing a pre-0002 fingerprint with a post-0002 one reports no items or movement data drift' ($diff.Count -eq 0) ($diff -join ' | ')
    Add-Step 'No account is seeded and the actor invariants are as expected' (((Get-Scalar 'SELECT count(*) FROM public.app_users') -eq '0') -and ($fingerprintPost.invariants.movements_without_actor -eq 6) -and ($fingerprintPost.invariants.movements_with_actor -eq 0) -and ($fingerprintPost.invariants.movements_actor_username_mismatch -eq 0)) ''

    $probes = @(
        @('app_users: app SELECT', "has_table_privilege('inventory_app','public.app_users','SELECT')", 't'),
        @('app_users: app INSERT (table)', "has_table_privilege('inventory_app','public.app_users','INSERT')", 'f'),
        @('app_users: app INSERT username', "has_column_privilege('inventory_app','public.app_users','username','INSERT')", 't'),
        @('app_users: app INSERT display_name', "has_column_privilege('inventory_app','public.app_users','display_name','INSERT')", 't'),
        @('app_users: app INSERT role', "has_column_privilege('inventory_app','public.app_users','role','INSERT')", 't'),
        @('app_users: app INSERT password_hash', "has_column_privilege('inventory_app','public.app_users','password_hash','INSERT')", 't'),
        @('app_users: app INSERT email', "has_column_privilege('inventory_app','public.app_users','email','INSERT')", 't'),
        @('app_users: app INSERT email_verified_at', "has_column_privilege('inventory_app','public.app_users','email_verified_at','INSERT')", 't'),
        @('app_users: app INSERT invited_by_user_id', "has_column_privilege('inventory_app','public.app_users','invited_by_user_id','INSERT')", 't'),
        @('app_users: app INSERT can_manage_accounts', "has_column_privilege('inventory_app','public.app_users','can_manage_accounts','INSERT')", 'f'),
        @('app_users: app INSERT id', "has_column_privilege('inventory_app','public.app_users','id','INSERT')", 'f'),
        @('app_users: app UPDATE (table)', "has_table_privilege('inventory_app','public.app_users','UPDATE')", 'f'),
        @('app_users: app UPDATE role', "has_column_privilege('inventory_app','public.app_users','role','UPDATE')", 't'),
        @('app_users: app UPDATE password_hash', "has_column_privilege('inventory_app','public.app_users','password_hash','UPDATE')", 't'),
        @('app_users: app UPDATE disabled', "has_column_privilege('inventory_app','public.app_users','disabled','UPDATE')", 't'),
        @('app_users: app UPDATE password_changed_at', "has_column_privilege('inventory_app','public.app_users','password_changed_at','UPDATE')", 't'),
        @('app_users: app UPDATE email', "has_column_privilege('inventory_app','public.app_users','email','UPDATE')", 't'),
        @('app_users: app UPDATE email_verified_at', "has_column_privilege('inventory_app','public.app_users','email_verified_at','UPDATE')", 't'),
        @('app_users: app UPDATE can_manage_accounts', "has_column_privilege('inventory_app','public.app_users','can_manage_accounts','UPDATE')", 'f'),
        @('app_users: app UPDATE username', "has_column_privilege('inventory_app','public.app_users','username','UPDATE')", 'f'),
        @('app_users: app UPDATE invited_by_user_id', "has_column_privilege('inventory_app','public.app_users','invited_by_user_id','UPDATE')", 'f'),
        @('app_users: app DELETE', "has_table_privilege('inventory_app','public.app_users','DELETE')", 'f'),
        @('app_users_id_seq: app USAGE', "has_sequence_privilege('inventory_app','public.app_users_id_seq','USAGE')", 't'),
        @('app_user_oidc_identities: app SELECT', "has_table_privilege('inventory_app','public.app_user_oidc_identities','SELECT')", 't'),
        @('app_user_oidc_identities: app INSERT', "has_table_privilege('inventory_app','public.app_user_oidc_identities','INSERT')", 'f'),
        @('app_user_oidc_identities: app UPDATE', "has_table_privilege('inventory_app','public.app_user_oidc_identities','UPDATE')", 'f'),
        @('app_user_oidc_identities: app DELETE', "has_table_privilege('inventory_app','public.app_user_oidc_identities','DELETE')", 'f'),
        @('auth_sessions: app SELECT', "has_table_privilege('inventory_app','public.auth_sessions','SELECT')", 't'),
        @('auth_sessions: app INSERT', "has_table_privilege('inventory_app','public.auth_sessions','INSERT')", 't'),
        @('auth_sessions: app DELETE', "has_table_privilege('inventory_app','public.auth_sessions','DELETE')", 't'),
        @('auth_sessions: app UPDATE (table)', "has_table_privilege('inventory_app','public.auth_sessions','UPDATE')", 'f'),
        @('auth_sessions: app UPDATE last_seen_at', "has_column_privilege('inventory_app','public.auth_sessions','last_seen_at','UPDATE')", 't'),
        @('auth_sessions: app UPDATE expires_at', "has_column_privilege('inventory_app','public.auth_sessions','expires_at','UPDATE')", 'f'),
        @('auth_sessions: app UPDATE user_id', "has_column_privilege('inventory_app','public.auth_sessions','user_id','UPDATE')", 'f'),
        @('auth_sessions: app SELECT user_password_changed_at', "has_column_privilege('inventory_app','public.auth_sessions','user_password_changed_at','SELECT')", 't'),
        @('auth_sessions: app INSERT user_password_changed_at', "has_column_privilege('inventory_app','public.auth_sessions','user_password_changed_at','INSERT')", 't'),
        @('auth_sessions: app UPDATE user_password_changed_at', "has_column_privilege('inventory_app','public.auth_sessions','user_password_changed_at','UPDATE')", 'f'),
        @('auth_sessions: app REFERENCES user_password_changed_at', "has_column_privilege('inventory_app','public.auth_sessions','user_password_changed_at','REFERENCES')", 'f'),
        @('auth_sessions: analytics SELECT user_password_changed_at', "has_column_privilege('inventory_analytics','public.auth_sessions','user_password_changed_at','SELECT')", 'f'),
        @('auth_sessions: user_password_changed_at is NOT NULL timestamptz without default', "EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = 'public.auth_sessions'::regclass AND a.attname = 'user_password_changed_at' AND NOT a.attisdropped AND a.attnotnull AND NOT a.atthasdef AND format_type(a.atttypid, a.atttypmod) = 'timestamp with time zone')", 't'),
        @('auth_login_throttle: app SELECT', "has_table_privilege('inventory_app','public.auth_login_throttle','SELECT')", 't'),
        @('auth_login_throttle: app INSERT', "has_table_privilege('inventory_app','public.auth_login_throttle','INSERT')", 't'),
        @('auth_login_throttle: app DELETE', "has_table_privilege('inventory_app','public.auth_login_throttle','DELETE')", 't'),
        @('auth_login_throttle: app UPDATE (table)', "has_table_privilege('inventory_app','public.auth_login_throttle','UPDATE')", 'f'),
        @('auth_login_throttle: app UPDATE failure_count', "has_column_privilege('inventory_app','public.auth_login_throttle','failure_count','UPDATE')", 't'),
        @('auth_login_throttle: app UPDATE window_started_at', "has_column_privilege('inventory_app','public.auth_login_throttle','window_started_at','UPDATE')", 't'),
        @('auth_login_throttle: app UPDATE locked_until', "has_column_privilege('inventory_app','public.auth_login_throttle','locked_until','UPDATE')", 't'),
        @('auth_login_throttle: app UPDATE username_key', "has_column_privilege('inventory_app','public.auth_login_throttle','username_key','UPDATE')", 'f'),
        @('auth_oidc_states: app SELECT', "has_table_privilege('inventory_app','public.auth_oidc_states','SELECT')", 't'),
        @('auth_oidc_states: app INSERT', "has_table_privilege('inventory_app','public.auth_oidc_states','INSERT')", 't'),
        @('auth_oidc_states: app DELETE', "has_table_privilege('inventory_app','public.auth_oidc_states','DELETE')", 't'),
        @('auth_oidc_states: app UPDATE', "has_table_privilege('inventory_app','public.auth_oidc_states','UPDATE')", 'f'),
        @('auth_account_invites: app SELECT', "has_table_privilege('inventory_app','public.auth_account_invites','SELECT')", 't'),
        @('auth_account_invites: app INSERT', "has_table_privilege('inventory_app','public.auth_account_invites','INSERT')", 't'),
        @('auth_account_invites: app DELETE', "has_table_privilege('inventory_app','public.auth_account_invites','DELETE')", 't'),
        @('auth_account_invites: app UPDATE (table)', "has_table_privilege('inventory_app','public.auth_account_invites','UPDATE')", 'f'),
        @('auth_account_invites: app UPDATE token_hash', "has_column_privilege('inventory_app','public.auth_account_invites','token_hash','UPDATE')", 't'),
        @('auth_account_invites: app UPDATE expires_at', "has_column_privilege('inventory_app','public.auth_account_invites','expires_at','UPDATE')", 't'),
        @('auth_account_invites: app UPDATE accepted_at', "has_column_privilege('inventory_app','public.auth_account_invites','accepted_at','UPDATE')", 't'),
        @('auth_account_invites: app UPDATE accepted_user_id', "has_column_privilege('inventory_app','public.auth_account_invites','accepted_user_id','UPDATE')", 't'),
        @('auth_account_invites: app UPDATE revoked_at', "has_column_privilege('inventory_app','public.auth_account_invites','revoked_at','UPDATE')", 't'),
        @('auth_account_invites: app UPDATE role', "has_column_privilege('inventory_app','public.auth_account_invites','role','UPDATE')", 'f'),
        @('auth_action_tokens: app SELECT', "has_table_privilege('inventory_app','public.auth_action_tokens','SELECT')", 't'),
        @('auth_action_tokens: app INSERT', "has_table_privilege('inventory_app','public.auth_action_tokens','INSERT')", 't'),
        @('auth_action_tokens: app DELETE', "has_table_privilege('inventory_app','public.auth_action_tokens','DELETE')", 't'),
        @('auth_action_tokens: app UPDATE', "has_table_privilege('inventory_app','public.auth_action_tokens','UPDATE')", 'f'),
        @('auth_action_throttle: app SELECT', "has_table_privilege('inventory_app','public.auth_action_throttle','SELECT')", 't'),
        @('auth_action_throttle: app INSERT', "has_table_privilege('inventory_app','public.auth_action_throttle','INSERT')", 't'),
        @('auth_action_throttle: app DELETE', "has_table_privilege('inventory_app','public.auth_action_throttle','DELETE')", 't'),
        @('auth_action_throttle: app UPDATE (table)', "has_table_privilege('inventory_app','public.auth_action_throttle','UPDATE')", 'f'),
        @('auth_action_throttle: app UPDATE attempt_count', "has_column_privilege('inventory_app','public.auth_action_throttle','attempt_count','UPDATE')", 't'),
        @('auth_action_throttle: app UPDATE window_started_at', "has_column_privilege('inventory_app','public.auth_action_throttle','window_started_at','UPDATE')", 't'),
        @('auth_action_throttle: app UPDATE locked_until', "has_column_privilege('inventory_app','public.auth_action_throttle','locked_until','UPDATE')", 't'),
        @('auth_action_throttle: app UPDATE scope', "has_column_privilege('inventory_app','public.auth_action_throttle','scope','UPDATE')", 'f'),
        @('new ephemeral tables own zero sequences', "NOT EXISTS (SELECT 1 FROM pg_depend d JOIN pg_class seq ON seq.oid = d.objid AND seq.relkind = 'S' JOIN pg_class tbl ON tbl.oid = d.refobjid WHERE tbl.relname IN ('auth_account_invites','auth_action_tokens','auth_action_throttle'))", 't'),
        @('stock_movements: app SELECT', "has_table_privilege('inventory_app','public.stock_movements','SELECT')", 't'),
        @('stock_movements: app INSERT', "has_table_privilege('inventory_app','public.stock_movements','INSERT')", 't'),
        @('stock_movements: app UPDATE actor_user_id', "has_column_privilege('inventory_app','public.stock_movements','actor_user_id','UPDATE')", 'f'),
        @('stock_movements: app UPDATE (table)', "has_table_privilege('inventory_app','public.stock_movements','UPDATE')", 'f'),
        @('stock_movements: app DELETE', "has_table_privilege('inventory_app','public.stock_movements','DELETE')", 'f'),
        @('app: USAGE on analytics', "has_schema_privilege('inventory_app','analytics','USAGE')", 'f'),
        @('analytics: SELECT items', "has_table_privilege('inventory_analytics','public.items','SELECT')", 'f'),
        @('analytics: SELECT stock_movements', "has_table_privilege('inventory_analytics','public.stock_movements','SELECT')", 'f'),
        @('analytics: SELECT app_users', "has_table_privilege('inventory_analytics','public.app_users','SELECT')", 'f'),
        @('analytics: SELECT app_user_oidc_identities', "has_table_privilege('inventory_analytics','public.app_user_oidc_identities','SELECT')", 'f'),
        @('analytics: SELECT auth_sessions', "has_table_privilege('inventory_analytics','public.auth_sessions','SELECT')", 'f'),
        @('analytics: SELECT auth_oidc_states', "has_table_privilege('inventory_analytics','public.auth_oidc_states','SELECT')", 'f'),
        @('analytics: SELECT auth_account_invites', "has_table_privilege('inventory_analytics','public.auth_account_invites','SELECT')", 'f'),
        @('analytics: SELECT auth_action_tokens', "has_table_privilege('inventory_analytics','public.auth_action_tokens','SELECT')", 'f'),
        @('analytics: SELECT auth_action_throttle', "has_table_privilege('inventory_analytics','public.auth_action_throttle','SELECT')", 'f'),
        @('analytics: SELECT schema_migrations', "has_table_privilege('inventory_analytics','public.schema_migrations','SELECT')", 'f'),
        @('analytics: USAGE on schema analytics', "has_schema_privilege('inventory_analytics','analytics','USAGE')", 't'),
        @('analytics: CREATE on schema analytics', "has_schema_privilege('inventory_analytics','analytics','CREATE')", 'f'),
        @('analytics: CREATE on schema public', "has_schema_privilege('inventory_analytics','public','CREATE')", 'f'),
        @('analytics: CREATE on database', "has_database_privilege('inventory_analytics','inventory','CREATE')", 'f'),
        @('analytics: SELECT item_stock', "has_table_privilege('inventory_analytics','analytics.item_stock','SELECT')", 't'),
        @('analytics: SELECT stock_movement_daily', "has_table_privilege('inventory_analytics','analytics.stock_movement_daily','SELECT')", 't'),
        @('analytics: INSERT item_stock', "has_table_privilege('inventory_analytics','analytics.item_stock','INSERT')", 'f'),
        @('analytics: UPDATE item_stock', "has_table_privilege('inventory_analytics','analytics.item_stock','UPDATE')", 'f'),
        @('analytics: PUBLIC cannot use schema analytics', "NOT EXISTS (SELECT 1 FROM pg_namespace n, aclexplode(n.nspacl) e WHERE n.nspname = 'analytics' AND e.grantee = 0)", 't'),
        @('analytics: views owned by the migration owner', "(SELECT count(*) FROM pg_class WHERE relnamespace = 'analytics'::regnamespace AND relkind = 'v' AND relowner = 'inventory_admin'::regrole)::text = '2'", 't'),
        @('analytics: nothing else in the schema', "(SELECT count(*) FROM pg_class WHERE relnamespace = 'analytics'::regnamespace)::text = '2'", 't'),
        @('actor check is NOT VALID', "(SELECT NOT convalidated FROM pg_constraint WHERE conname = 'stock_movements_actor_required')", 't'),
        @('actor both-or-neither check is validated', "(SELECT convalidated FROM pg_constraint WHERE conname = 'stock_movements_actor_both_or_neither')", 't'),
        @('actor foreign keys restrict deletes', "(SELECT count(*) FROM pg_constraint WHERE conrelid = 'public.stock_movements'::regclass AND contype = 'f' AND confdeltype = 'r' AND conname LIKE 'stock_movements_actor%')::text = '2'", 't'),
        @('sessions user foreign key restricts deletes', "(SELECT confdeltype = 'r' FROM pg_constraint WHERE conrelid = 'public.auth_sessions'::regclass AND contype = 'f')", 't'),
        @('oidc identity user foreign key restricts deletes', "(SELECT confdeltype = 'r' FROM pg_constraint WHERE conrelid = 'public.app_user_oidc_identities'::regclass AND contype = 'f')", 't'),
        @('session indexes exist', "(SELECT count(*) FROM pg_indexes WHERE tablename = 'auth_sessions' AND indexname IN ('auth_sessions_user_id', 'auth_sessions_expires_at'))::text = '2'", 't'),
        @('analytics role: still NOLOGIN', "(SELECT NOT rolcanlogin FROM pg_roles WHERE rolname = 'inventory_analytics')", 't')
    )
    $probeSql = (($probes | ForEach-Object { $label = $_[0].Replace("'", "''"); "SELECT '" + $label + "|' || (" + $_[1] + ")::text" }) -join "`nUNION ALL ") + ';'
    $probeRows = @((Invoke-Sql $probeSql).StdOut -split "`n" | Where-Object { $_.Trim() })
    $probeBad = @()
    foreach ($probe in $probes) {
        $line = @($probeRows | Where-Object { $_.StartsWith($probe[0] + '|') }) | Select-Object -First 1
        $actual = if ($line) { $line.Substring($probe[0].Length + 1) } else { '<missing>' }
        $actual = $actual -replace '\Atrue\z', 't' -replace '\Afalse\z', 'f'
        if ($actual -ne $probe[2]) { $probeBad += "$($probe[0]) expected $($probe[2]) got $actual" }
    }
    Add-Step "Privilege and constraint contract ($($probes.Count) catalog probes)" ($probeBad.Count -eq 0) ($probeBad -join '; ')

    $expectError = @(
        @('A movement without an actor is refused even for the admin (23514)', "INSERT INTO public.stock_movements (item_id, change, reason) VALUES (1, 1, 'no actor')", '23514'),
        @('Half an actor is refused (23514)', "INSERT INTO public.stock_movements (item_id, change, reason, actor_user_id) VALUES (1, 1, 'half', 1)", '23514|23503'),
        @('An invalid role is refused (23514)', "INSERT INTO public.app_users (username, display_name, role, password_hash) VALUES ('rolecheck', 'x', 'admin', '`$argon2id`$v=19`$aaaaaaaaaaaaaaaaaaaa')", '23514'),
        @('A non-argon2id hash is refused (23514)', "INSERT INTO public.app_users (username, display_name, role, password_hash) VALUES ('hashcheck', 'x', 'viewer', 'plain-text-password')", '23514'),
        @('An uppercase or short username is refused (23514)', "INSERT INTO public.app_users (username, display_name, role, password_hash) VALUES ('Ab', 'x', 'viewer', '`$argon2id`$v=19`$aaaaaaaaaaaaaaaaaaaa')", '23514'),
        @('An email without email_verified_at is refused (23514)', "INSERT INTO public.app_users (username, display_name, role, password_hash, email) VALUES ('mailpair1', 'x', 'viewer', '`$argon2id`$v=19`$aaaaaaaaaaaaaaaaaaaa', 'a@example.com')", '23514'),
        @('An uppercase email is refused (23514)', "INSERT INTO public.app_users (username, display_name, role, password_hash, email, email_verified_at) VALUES ('mailcase1', 'x', 'viewer', '`$argon2id`$v=19`$aaaaaaaaaaaaaaaaaaaa', 'Upper@example.com', now())", '23514'),
        @('An empty throttle key is refused (23514)', "INSERT INTO public.auth_login_throttle (username_key, failure_count) VALUES ('', 0)", '23514'),
        @('A negative failure count is refused (23514)', "INSERT INTO public.auth_login_throttle (username_key, failure_count) VALUES ('someone', -1)", '23514'),
        @('A session token hash of the wrong length is refused (23514)', "INSERT INTO public.auth_sessions (token_hash, user_id, csrf_token, expires_at, user_password_changed_at) VALUES ('\x00'::bytea, 1, repeat('c', 32), now() + interval '1 hour', now())", '23514'),
        @('A session without a password revision is refused, even for the admin (23502, migration 0004)', "INSERT INTO public.auth_sessions (token_hash, user_id, csrf_token, expires_at) VALUES (decode(repeat('ab', 32), 'hex'), 1, repeat('c', 32), now() + interval '1 hour')", '23502'),
        @('An action token with wrong purpose or mismatched target_email is refused (23514)', "INSERT INTO public.auth_action_tokens (token_hash, purpose, user_id, target_email, user_password_changed_at, expires_at) VALUES (decode(repeat('ab', 32), 'hex'), 'email_verify', 1, NULL, now(), now() + interval '10 minutes')", '23514')
    )
    foreach ($case in $expectError) {
        $run = Invoke-Sql $case[1] -AllowFailure -Extra @('-v', 'VERBOSITY=sqlstate')
        Add-Step $case[0] (($run.ExitCode -ne 0) -and ($run.StdErr -match $case[2])) ''
    }

    $viewColumns = (Get-Scalar "SELECT string_agg(attname, ',' ORDER BY attnum) FROM pg_attribute WHERE attrelid = 'analytics.item_stock'::regclass AND attnum > 0 AND NOT attisdropped")
    $dailyColumns = (Get-Scalar "SELECT string_agg(attname, ',' ORDER BY attnum) FROM pg_attribute WHERE attrelid = 'analytics.stock_movement_daily'::regclass AND attnum > 0 AND NOT attisdropped")
    Add-Step 'Analytics view columns are exactly the contract (no fx_snapshot, reason or actor)' (($viewColumns -ceq 'id,sku,name,quantity,minimum_stock,unit_cost,cost_currency,stock_value,status,archived,created_at') -and ($dailyColumns -ceq 'item_id,sku,day,receipts,issues,net,movement_count')) "$viewColumns | $dailyColumns"
    $statuses = Get-Scalar "SELECT string_agg(sku || ':' || status || ':' || stock_value, ',' ORDER BY sku) FROM analytics.item_stock"
    Add-Step 'item_stock status and stock_value are right (in/low/out/archived)' ($statuses -ceq 'A-1:in:25.00,B-2:low:20.00,C-3:out:0.00,D-4:archived:4.00') $statuses
    $viewDiff = Get-Scalar @'
SELECT count(*) FROM (
  (SELECT item_id, sku, day, receipts, issues, net, movement_count FROM analytics.stock_movement_daily
   EXCEPT
   SELECT m.item_id, i.sku, (m.created_at AT TIME ZONE 'UTC')::date, sum(greatest(m.change, 0)), sum(greatest(-m.change, 0)), sum(m.change), count(*)
   FROM public.stock_movements m JOIN public.items i ON i.id = m.item_id GROUP BY 1, 2, 3)
  UNION ALL
  (SELECT m.item_id, i.sku, (m.created_at AT TIME ZONE 'UTC')::date, sum(greatest(m.change, 0)), sum(greatest(-m.change, 0)), sum(m.change), count(*)
   FROM public.stock_movements m JOIN public.items i ON i.id = m.item_id GROUP BY 1, 2, 3
   EXCEPT
   SELECT item_id, sku, day, receipts, issues, net, movement_count FROM analytics.stock_movement_daily)
) x;
'@
    $dailyRows = Get-Scalar "SELECT string_agg(sku || '@' || day || ':' || receipts || '/' || issues || '/' || net || '/' || movement_count, ',' ORDER BY sku, day) FROM analytics.stock_movement_daily"
    Add-Step 'stock_movement_daily equals an independent calculation; days are UTC; issues are positive' (($viewDiff -eq '0') -and ($dailyRows -ceq 'A-1@2026-11-01:13/0/13/1,A-1@2026-11-02:0/3/-3/1,B-2@2026-11-01:2/0/2/1,D-4@2026-11-02:5/0/5/1,D-4@2026-11-03:4/5/-1/2')) $dailyRows

    # ---- 5. old backup against the migrated source ------------------------------------------------------
    Write-Host '5. Old-format backup versus the migrated source'
    $strictOld = Get-DrillSummary (Invoke-Script 'Test-DatabaseRestore.ps1' @('-ProjectName', $Project, '-BackupDirectory', $oldBackups, '-BackupPath', $oldDump[0].FullName))
    $driftLine = @($strictOld.Fails | Where-Object { $_ -match 'Live source equals the fingerprint recorded at backup time' })
    Add-Step 'Strict drill of the old backup now fails at the live-versus-backup comparison, as designed' ((-not $strictOld.Passed) -and ($driftLine.Count -eq 1) -and ($driftLine[0] -notmatch 'table:stock_movements')) "fails: $($strictOld.Fails.Count)"
    $driftOld = Get-DrillSummary (Invoke-Script 'Test-DatabaseRestore.ps1' @('-ProjectName', $Project, '-BackupDirectory', $oldBackups, '-BackupPath', $oldDump[0].FullName, '-AllowLiveDrift'))
    Add-Step 'The old backup still restores and verifies with -AllowLiveDrift' ($driftOld.Passed -and $driftOld.Fails.Count -eq 0) "$($driftOld.Checks) checks"

    # ---- 6. Manage-Users ---------------------------------------------------------------------------------
    Write-Host '6. Manage-Users'
    $userPassword = 'Correct Horse 9 Battery!'
    $secondPassword = 'Another Long Passphrase 7'
    $secrets.Add($userPassword); $secrets.Add($secondPassword)
    Set-ChildEnvironment 'DBSEC_PASSWORD' $userPassword
    # Non-ASCII on purpose, built from code points so the file stays ASCII: "Alice U-umlaut n i-diaeresis, Example".
    $displayName = 'Alice ' + [char]0x00DC + 'n' + [char]0x00EF + ', Example'
    $add = Invoke-Manage @('-Operation', 'Add', '-Username', 'alice', '-DisplayName', $displayName, '-Role', 'operator', '-PasswordEnvironmentVariable', 'DBSEC_PASSWORD')
    Add-Step 'Add creates an operator' (($add.ExitCode -eq 0) -and ($add.StdOut -match 'added user alice with role operator')) $add.StdOut
    $null = Invoke-Manage @('-Operation', 'Add', '-Username', 'bob.viewer', '-DisplayName', 'Bob', '-Role', 'viewer', '-PasswordEnvironmentVariable', 'DBSEC_PASSWORD')
    $storedName = (Invoke-Docker -Arguments @('exec', '-i', $DbName, 'psql', '-U', 'inventory_admin', '-d', 'inventory', '-X', '-A', '-t', '-c', "SELECT encode(convert_to(display_name, 'UTF8'), 'hex') FROM public.app_users WHERE username = 'alice'")).StdOut.Trim()
    $expectedHex = -join ((New-Object Text.UTF8Encoding($false)).GetBytes($displayName) | ForEach-Object { $_.ToString('x2') })
    Add-Step 'Display name with non-ASCII characters is stored exactly (UTF-8)' ($storedName -ceq $expectedHex) ''
    $hashRow = Get-Scalar "SELECT password_hash FROM public.app_users WHERE username = 'alice'"
    $secrets.Add($hashRow)
    Add-Step 'The stored hash is the helper output (argon2id-shaped), not the password' (($hashRow -match '\A\$argon2id\$') -and (-not $hashRow.Contains($userPassword))) ''
    $dup = Invoke-Manage @('-Operation', 'Add', '-Username', 'alice', '-DisplayName', 'Dup', '-Role', 'viewer', '-PasswordEnvironmentVariable', 'DBSEC_PASSWORD')
    Add-Step 'Adding an existing username is refused' (($dup.ExitCode -eq 1) -and ($dup.StdErr -match 'already exists')) $dup.StdErr

    $refusals = @(
        @('uppercase/underscore username', @('-Operation', 'Add', '-Username', 'Bad_Name', '-DisplayName', 'x', '-Role', 'viewer', '-PasswordEnvironmentVariable', 'DBSEC_PASSWORD'), 'Invalid -Username'),
        @('missing role', @('-Operation', 'Add', '-Username', 'carol', '-DisplayName', 'x', '-PasswordEnvironmentVariable', 'DBSEC_PASSWORD'), '-Role'),
        @('unset password variable', @('-Operation', 'Add', '-Username', 'carol', '-DisplayName', 'x', '-Role', 'viewer', '-PasswordEnvironmentVariable', 'DBSEC_NOT_SET'), 'not set or is empty'),
        @('password variable on a command that takes none', @('-Operation', 'Disable', '-Username', 'alice', '-PasswordEnvironmentVariable', 'DBSEC_PASSWORD'), 'only valid'),
        @('unknown user', @('-Operation', 'Disable', '-Username', 'nobody1'), 'does not exist')
    )
    foreach ($case in $refusals) {
        $run = Invoke-Manage $case[1]
        Add-Step "Refused: $($case[0])" (($run.ExitCode -eq 1) -and ($run.StdErr -match [regex]::Escape($case[2]))) $run.StdErr
    }
    Set-ChildEnvironment 'DBSEC_SHORT' 'short1'
    $short = Invoke-Manage @('-Operation', 'Add', '-Username', 'carol', '-DisplayName', 'x', '-Role', 'viewer', '-PasswordEnvironmentVariable', 'DBSEC_SHORT')
    Add-Step 'Refused: password shorter than 12 characters' (($short.ExitCode -eq 1) -and ($short.StdErr -match 'at least 12') -and ((Get-Scalar "SELECT count(*) FROM public.app_users WHERE username = 'carol'") -eq '0')) $short.StdErr
    Set-ChildEnvironment 'DBSEC_SHORT' $null

    # Since migration 0004 every session carries the account's current password_changed_at (NOT NULL, no default).
    $seedSessions = @"
INSERT INTO public.auth_sessions (token_hash, user_id, csrf_token, expires_at, user_password_changed_at)
SELECT decode(lpad(to_hex(u.id * 10 + g), 64, '0'), 'hex'), u.id, repeat('c', 32), now() + interval '1 hour', u.password_changed_at
FROM public.app_users u, generate_series(1, 2) g;
"@
    function Get-SessionCount { param([string]$Username) return (Get-Scalar "SELECT count(*) FROM public.auth_sessions s JOIN public.app_users u ON u.id = s.user_id WHERE u.username = '$Username'") }
    $null = Invoke-Sql $seedSessions
    $setRole = Invoke-Manage @('-Operation', 'SetRole', '-Username', 'alice', '-Role', 'viewer')
    Add-Step 'SetRole changes the role and revokes only that user''s sessions' (($setRole.ExitCode -eq 0) -and ((Get-Scalar "SELECT role FROM public.app_users WHERE username = 'alice'") -eq 'viewer') -and ((Get-SessionCount 'alice') -eq '0') -and ((Get-SessionCount 'bob.viewer') -eq '2')) $setRole.StdOut
    $same = Invoke-Manage @('-Operation', 'SetRole', '-Username', 'bob.viewer', '-Role', 'viewer')
    Add-Step 'SetRole to the same role changes nothing and keeps sessions' (($same.ExitCode -eq 0) -and ($same.StdOut -match 'already viewer') -and ((Get-SessionCount 'bob.viewer') -eq '2')) $same.StdOut
    $oldHash = Get-Scalar "SELECT password_hash FROM public.app_users WHERE username = 'bob.viewer'"
    $secrets.Add($oldHash)
    Set-ChildEnvironment 'DBSEC_PASSWORD' $secondPassword
    $reset = Invoke-Manage @('-Operation', 'ResetPassword', '-Username', 'bob.viewer', '-PasswordEnvironmentVariable', 'DBSEC_PASSWORD')
    $newHash = Get-Scalar "SELECT password_hash FROM public.app_users WHERE username = 'bob.viewer'"
    $secrets.Add($newHash)
    Add-Step 'ResetPassword stores a new hash, moves password_changed_at and revokes sessions' (($reset.ExitCode -eq 0) -and ($newHash -ne $oldHash) -and ((Get-Scalar "SELECT password_changed_at > created_at FROM public.app_users WHERE username = 'bob.viewer'") -eq 't') -and ((Get-SessionCount 'bob.viewer') -eq '0')) $reset.StdOut
    $null = Invoke-Sql $seedSessions
    $null = Invoke-Sql "INSERT INTO public.auth_action_tokens (token_hash, purpose, user_id, target_email, user_password_changed_at, expires_at) SELECT decode(repeat('91', 32), 'hex'), 'password_reset', u.id, NULL, u.password_changed_at, now() + interval '15 minutes' FROM public.app_users u WHERE u.username = 'alice';"
    $disable = Invoke-Manage @('-Operation', 'Disable', '-Username', 'alice')
    Add-Step 'Disable blocks the account and revokes its sessions and action tokens' (($disable.ExitCode -eq 0) -and ((Get-Scalar "SELECT disabled FROM public.app_users WHERE username = 'alice'") -eq 't') -and ((Get-SessionCount 'alice') -eq '0') -and ((Get-Scalar "SELECT count(*) FROM public.auth_action_tokens") -eq '0') -and ((Get-SessionCount 'bob.viewer') -eq '2')) $disable.StdOut
    $enable = Invoke-Manage @('-Operation', 'Enable', '-Username', 'alice')
    Add-Step 'Enable allows the account again' (($enable.ExitCode -eq 0) -and ((Get-Scalar "SELECT disabled FROM public.app_users WHERE username = 'alice'") -eq 'f')) $enable.StdOut
    $revoke = Invoke-Manage @('-Operation', 'RevokeSessions', '-Username', 'bob.viewer')
    Add-Step 'RevokeSessions signs the user out' (($revoke.ExitCode -eq 0) -and ((Get-SessionCount 'bob.viewer') -eq '0')) $revoke.StdOut

    # Account-admin capability (CLI-only GrantAccountAdmin / RevokeAccountAdmin) and dual-key Unlock.
    $grantAdmin = Invoke-Manage @('-Operation', 'GrantAccountAdmin', '-Username', 'alice')
    $grantAgain = Invoke-Manage @('-Operation', 'GrantAccountAdmin', '-Username', 'alice')
    Add-Step 'GrantAccountAdmin sets can_manage_accounts=true idempotently' (($grantAdmin.ExitCode -eq 0) -and ($grantAgain.ExitCode -eq 0) -and ((Get-Scalar "SELECT can_manage_accounts FROM public.app_users WHERE username = 'alice'") -eq 't')) $grantAdmin.StdOut
    $null = Invoke-Sql $seedSessions
    $revokeAdmin = Invoke-Manage @('-Operation', 'RevokeAccountAdmin', '-Username', 'alice')
    Add-Step 'RevokeAccountAdmin clears can_manage_accounts and revokes sessions' (($revokeAdmin.ExitCode -eq 0) -and ((Get-Scalar "SELECT can_manage_accounts FROM public.app_users WHERE username = 'alice'") -eq 'f') -and ((Get-SessionCount 'alice') -eq '0') -and ((Get-SessionCount 'bob.viewer') -eq '2')) $revokeAdmin.StdOut
    $null = Invoke-Sql 'DELETE FROM public.auth_sessions;'
    $badAdminFlag = Invoke-Manage @('-Operation', 'SetRole', '-Username', 'alice', '-Role', 'operator', '-AccountAdmin')
    Add-Step 'Refused: -AccountAdmin on non-Add operation' (($badAdminFlag.ExitCode -eq 1) -and ($badAdminFlag.StdErr -match 'only valid for Add')) $badAdminFlag.StdErr

    # Dual-key Unlock clears both username and verified-email SHA-256 throttle rows.
    $null = Invoke-Sql "UPDATE public.app_users SET email = 'alice@example.test', email_verified_at = now() WHERE username = 'alice';"
    $null = Invoke-Sql "INSERT INTO public.auth_login_throttle (username_key, failure_count, window_started_at, locked_until) VALUES ('alice', 5, now(), now() + interval '10 minutes'), (encode(sha256(convert_to('alice@example.test', 'UTF8')), 'hex'), 5, now(), now() + interval '10 minutes'), ('bob.viewer', 1, now(), NULL);"
    $listLocked = Invoke-Manage @('-Operation', 'List')
    Add-Step 'List shows both accounts, account_admin/email columns, lock state, and no hash' (($listLocked.ExitCode -eq 0) -and ($listLocked.StdOut -match 'alice') -and ($listLocked.StdOut -match 'alice@example\.test') -and ($listLocked.StdOut -match 'bob\.viewer') -and ($listLocked.StdOut -notmatch 'argon2id\$')) ''
    $unlock = Invoke-Manage @('-Operation', 'Unlock', '-Username', 'alice')
    Add-Step 'Unlock clears both username and verified-email throttle keys for that account only' (($unlock.ExitCode -eq 0) -and ((Get-Scalar 'SELECT string_agg(username_key, chr(44)) FROM public.auth_login_throttle') -eq 'bob.viewer')) $unlock.StdOut

    # Atomicity: a trigger makes the session DELETE fail, so the role/password/disable/revoke-admin change in the same transaction must roll back.
    $null = Invoke-Manage @('-Operation', 'GrantAccountAdmin', '-Username', 'alice')
    $null = Invoke-Sql @'
CREATE FUNCTION public.dbsec_block_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'induced failure'; END $$;
CREATE TRIGGER dbsec_block_delete BEFORE DELETE ON public.auth_sessions FOR EACH ROW EXECUTE FUNCTION public.dbsec_block_delete();
'@
    $null = Invoke-Sql $seedSessions
    $hashBefore = Get-Scalar "SELECT password_hash || '|' || role || '|' || disabled || '|' || can_manage_accounts FROM public.app_users WHERE username = 'alice'"
    $failedRole = Invoke-Manage @('-Operation', 'SetRole', '-Username', 'alice', '-Role', 'operator')
    $failedReset = Invoke-Manage @('-Operation', 'ResetPassword', '-Username', 'alice', '-PasswordEnvironmentVariable', 'DBSEC_PASSWORD')
    $failedDisable = Invoke-Manage @('-Operation', 'Disable', '-Username', 'alice')
    $failedRevokeAdmin = Invoke-Manage @('-Operation', 'RevokeAccountAdmin', '-Username', 'alice')
    $hashAfter = Get-Scalar "SELECT password_hash || '|' || role || '|' || disabled || '|' || can_manage_accounts FROM public.app_users WHERE username = 'alice'"
    Add-Step 'An induced session-delete failure rolls back SetRole, ResetPassword, Disable and RevokeAccountAdmin completely' (($failedRole.ExitCode -eq 1) -and ($failedReset.ExitCode -eq 1) -and ($failedDisable.ExitCode -eq 1) -and ($failedRevokeAdmin.ExitCode -eq 1) -and ($hashBefore -ceq $hashAfter) -and ((Get-SessionCount 'alice') -eq '2')) "role/hash/disabled/admin unchanged; sessions=$(Get-SessionCount 'alice')"
    $null = Invoke-Sql 'DROP TRIGGER dbsec_block_delete ON public.auth_sessions; DROP FUNCTION public.dbsec_block_delete();'
    $null = Invoke-Sql 'DELETE FROM public.auth_sessions;'

    $immutableName = Invoke-Sql "UPDATE public.app_users SET username = 'renamed' WHERE username = 'alice'" -AllowFailure -Extra @('-v', 'VERBOSITY=sqlstate')
    $immutableInvitedBy = Invoke-Sql "UPDATE public.app_users SET invited_by_user_id = (SELECT id FROM public.app_users WHERE username = 'bob.viewer') WHERE username = 'alice'" -AllowFailure -Extra @('-v', 'VERBOSITY=sqlstate')
    $immutableDelete = Invoke-Sql "DELETE FROM public.app_users WHERE username = 'alice'" -AllowFailure -Extra @('-v', 'VERBOSITY=sqlstate')
    Add-Step 'username, invited_by_user_id and row deletion are protected by trigger even for the admin' (($immutableName.ExitCode -ne 0) -and ($immutableName.StdErr -match '23001') -and ($immutableInvitedBy.ExitCode -ne 0) -and ($immutableInvitedBy.StdErr -match '23001') -and ($immutableDelete.ExitCode -ne 0) -and ($immutableDelete.StdErr -match '23001')) ''
    $leak = @($allOutputs | Where-Object { $_ -and ($_.Contains($userPassword) -or $_.Contains($secondPassword) -or $_.Contains($hashRow) -or $_.Contains($newHash) -or $_ -match 'argon2id\$v=') })
    Add-Step 'No password and no hash appeared in any output of any script' ($leak.Count -eq 0) ''

    # Admin-only OIDC identity mapping operations (LinkOidc, ListOidc, UnlinkOidc).
    $oidcIssuer = 'https://idp.example.test/v2.0'
    $oidcSubject = 'sub-alice-001'
    $linkOidc = Invoke-Manage @('-Operation', 'LinkOidc', '-Username', 'alice', '-OidcIssuer', $oidcIssuer, '-OidcSubject', $oidcSubject)
    $linkOidcRepeat = Invoke-Manage @('-Operation', 'LinkOidc', '-Username', 'alice', '-OidcIssuer', $oidcIssuer, '-OidcSubject', $oidcSubject)
    $linkOidcConflict = Invoke-Manage @('-Operation', 'LinkOidc', '-Username', 'bob.viewer', '-OidcIssuer', $oidcIssuer, '-OidcSubject', $oidcSubject)
    $listOidc = Invoke-Manage @('-Operation', 'ListOidc', '-Username', 'alice')
    Add-Step 'LinkOidc links a stable (issuer, subject) idempotently, blocks cross-user hijack, and ListOidc shows it' (($linkOidc.ExitCode -eq 0) -and ($linkOidcRepeat.ExitCode -eq 0) -and ($linkOidcConflict.ExitCode -eq 1) -and ($linkOidcConflict.StdErr -match 'already linked to another user') -and ($listOidc.ExitCode -eq 0) -and ($listOidc.StdOut -match 'sub-alice-001')) $linkOidc.StdOut
    $null = Invoke-Sql $seedSessions
    $unlinkOidc = Invoke-Manage @('-Operation', 'UnlinkOidc', '-Username', 'alice', '-OidcIssuer', $oidcIssuer, '-OidcSubject', $oidcSubject)
    Add-Step 'UnlinkOidc removes the mapping and revokes that account''s active sessions' (($unlinkOidc.ExitCode -eq 0) -and ((Get-Scalar 'SELECT count(*) FROM public.app_user_oidc_identities') -eq '0') -and ((Get-SessionCount 'alice') -eq '0') -and ((Get-SessionCount 'bob.viewer') -eq '2')) $unlinkOidc.StdOut
    $null = Invoke-Sql 'DELETE FROM public.auth_sessions;'
    # Re-link one OIDC identity so backup/restore verifies app_user_oidc_identities persistence.
    $relinkOidc = Invoke-Manage @('-Operation', 'LinkOidc', '-Username', 'alice', '-OidcIssuer', $oidcIssuer, '-OidcSubject', $oidcSubject)
    Add-Step 'Re-linking OIDC identity succeeds for backup/restore drill' (($relinkOidc.ExitCode -eq 0) -and ((Get-Scalar 'SELECT count(*) FROM public.app_user_oidc_identities') -eq '1')) $relinkOidc.StdOut

    # Actor movements and ephemeral rows used by the backup scenario (all 6 ephemeral tables populated).
    $null = Invoke-Sql @'
INSERT INTO public.stock_movements (item_id, change, reason, actor_user_id, actor_username)
SELECT 1, 2, 'receipt by alice', id, username FROM public.app_users WHERE username = 'alice';
UPDATE public.items SET quantity = quantity + 2 WHERE id = 1;
'@
    $null = Invoke-Sql $seedSessions
    $null = Invoke-Sql "INSERT INTO public.auth_login_throttle (username_key, failure_count) VALUES ('alice', 2) ON CONFLICT DO NOTHING;"
    $null = Invoke-Sql "INSERT INTO public.auth_oidc_states (state_hash, binding_hash, nonce, code_verifier, expires_at) VALUES (decode(repeat('ab', 32), 'hex'), decode(repeat('cd', 32), 'hex'), repeat('n', 32), repeat('v', 64), now() + interval '5 minutes');"
    $null = Invoke-Sql "INSERT INTO public.auth_account_invites (id, token_hash, username, display_name, email, role, invited_by_user_id, expires_at) SELECT repeat('b', 32), decode(repeat('ef', 32), 'hex'), 'carol.pending', 'Carol Pending', 'carol.pending@example.test', 'viewer', id, now() + interval '48 hours' FROM public.app_users WHERE username = 'alice';"
    $null = Invoke-Sql "INSERT INTO public.auth_action_tokens (token_hash, purpose, user_id, target_email, user_password_changed_at, expires_at) SELECT decode(repeat('fe', 32), 'hex'), 'password_reset', id, NULL, password_changed_at, now() + interval '30 minutes' FROM public.app_users WHERE username = 'alice';"
    $null = Invoke-Sql "INSERT INTO public.auth_action_throttle (scope, throttle_key, attempt_count) VALUES ('password_reset_req', 'global', 1);"

    # ---- 7. Set-AnalyticsAccess -------------------------------------------------------------------------
    Write-Host '7. Set-AnalyticsAccess'
    Set-ChildEnvironment 'ANALYTICS_DB_PASSWORD' $null
    $noPassword = Invoke-Script 'Set-AnalyticsAccess.ps1' @('-Enable', '-ProjectName', $Project)
    Add-Step 'Enable without a password is refused' (($noPassword.ExitCode -eq 1) -and ($noPassword.StdErr -match 'ANALYTICS_DB_PASSWORD')) $noPassword.StdErr
    Set-ChildEnvironment 'ANALYTICS_DB_PASSWORD' 'not-hex-at-all'
    $badPassword = Invoke-Script 'Set-AnalyticsAccess.ps1' @('-Enable', '-ProjectName', $Project)
    Add-Step 'Enable with a non-hex password is refused' (($badPassword.ExitCode -eq 1) -and ($badPassword.StdErr -match 'hexadecimal')) ''
    $analyticsPassword = New-HexSecret 32
    $secrets.Add($analyticsPassword)
    Set-ChildEnvironment 'ANALYTICS_DB_PASSWORD' $analyticsPassword
    $enableAnalytics = Invoke-Script 'Set-AnalyticsAccess.ps1' @('-Enable', '-ProjectName', $Project)
    $roleState = Get-Scalar "SELECT rolcanlogin::text || '|' || rolconnlimit || '|' || array_to_string(rolconfig, ';') FROM pg_roles WHERE rolname = 'inventory_analytics'"
    Add-Step 'Enable: login allowed, connection limit 3, temp_file_limit 256MB, statement_timeout 10s, read-only default, search_path' (($enableAnalytics.ExitCode -eq 0) -and ($roleState -ceq 'true|3|temp_file_limit=256MB;statement_timeout=10s;default_transaction_read_only=on;search_path=analytics, pg_catalog')) $roleState
    $containerIp = (Invoke-Docker -Arguments @('exec', $DbName, 'hostname', '-i')).StdOut.Trim()
    function Invoke-Analytics {
        param([string[]]$Statements, [string]$Password = $analyticsPassword)
        $arguments = @('exec', '-e', "PGPASSWORD=$Password", $DbName, 'psql', '-h', $containerIp, '-U', 'inventory_analytics', '-d', 'inventory', '-X', '-A', '-t', '-v', 'VERBOSITY=sqlstate')
        foreach ($statement in $Statements) { $arguments += @('-c', $statement) }
        Invoke-NativeProcess -FilePath 'docker' -Arguments $arguments
    }
    $readItems = Invoke-Analytics @('SELECT count(*) FROM item_stock')
    $readDaily = Invoke-Analytics @('SELECT count(*) FROM stock_movement_daily')
    Add-Step 'Analytics login (password, over TCP) reads both views through the default search_path' (($readItems.ExitCode -eq 0) -and ($readItems.StdOut -eq '4') -and ($readDaily.ExitCode -eq 0) -and ($readDaily.StdOut -match '\A\d+\z')) "item_stock=$($readItems.StdOut) daily=$($readDaily.StdOut)"
    $session = Invoke-Analytics @('SHOW default_transaction_read_only', 'SHOW statement_timeout', 'SHOW search_path', 'SHOW temp_file_limit')
    Add-Step 'The session is read-only by default with a 10s timeout, search_path analytics and temp_file_limit 256MB' (($session.StdOut -match 'on') -and ($session.StdOut -match '10s') -and ($session.StdOut -match 'analytics, pg_catalog') -and ($session.StdOut -match '256MB')) ($session.StdOut -replace "`n", ' ')
    $deniedCases = @(
        @('read public.items', @('SELECT count(*) FROM public.items')),
        @('read public.stock_movements', @('SELECT count(*) FROM public.stock_movements')),
        @('read public.app_users', @('SELECT count(*) FROM public.app_users')),
        @('read public.app_user_oidc_identities', @('SELECT count(*) FROM public.app_user_oidc_identities')),
        @('read public.auth_sessions', @('SELECT count(*) FROM public.auth_sessions')),
        @('read public.auth_oidc_states', @('SELECT count(*) FROM public.auth_oidc_states')),
        @('read public.auth_account_invites', @('SELECT count(*) FROM public.auth_account_invites')),
        @('read public.auth_action_tokens', @('SELECT count(*) FROM public.auth_action_tokens')),
        @('read public.auth_action_throttle', @('SELECT count(*) FROM public.auth_action_throttle')),
        @('read public.schema_migrations', @('SELECT count(*) FROM public.schema_migrations')),
        @('write public.items after SET default_transaction_read_only = off', @('SET default_transaction_read_only = off', "INSERT INTO public.items (sku, name, unit_cost) VALUES ('Z', 'Z', 1)")),
        @('update the view after SET default_transaction_read_only = off', @('SET default_transaction_read_only = off', "UPDATE analytics.item_stock SET name = 'x'")),
        @('create a table in public after SET default_transaction_read_only = off', @('SET default_transaction_read_only = off', 'CREATE TABLE public.dbsec_x (i integer)')),
        @('create a table in analytics after SET default_transaction_read_only = off', @('SET default_transaction_read_only = off', 'CREATE TABLE analytics.dbsec_x (i integer)')),
        @('create a view in analytics after SET default_transaction_read_only = off', @('SET default_transaction_read_only = off', 'CREATE VIEW analytics.dbsec_v AS SELECT 1')),
        @('create a schema after SET default_transaction_read_only = off', @('SET default_transaction_read_only = off', 'CREATE SCHEMA dbsec_s')),
        @('create a function in public after SET default_transaction_read_only = off', @('SET default_transaction_read_only = off', "CREATE FUNCTION public.dbsec_f() RETURNS integer LANGUAGE sql AS 'SELECT 1'")),
        @('switch to inventory_app', @('SET ROLE inventory_app'))
    )
    $notDenied = @()
    foreach ($case in $deniedCases) {
        $run = Invoke-Analytics $case[1]
        if (-not (($run.ExitCode -ne 0) -and ($run.StdErr -match '42501'))) { $notDenied += "$($case[0]): exit=$($run.ExitCode) $($run.StdErr)" }
    }
    Add-Step "Analytics login is denied (42501) in $($deniedCases.Count) read/write/create cases" ($notDenied.Count -eq 0) ($notDenied -join ' | ')
    $tempTable = Invoke-Analytics @('SET default_transaction_read_only = off', 'CREATE TEMP TABLE dbsec_t (i integer)')
    Write-Host ("  [INFO] Temporary tables are allowed through PUBLIC's database privilege TEMPORARY (session-local, no data access): exit {0}" -f $tempTable.ExitCode)
    $evidence["analyticsTempTablesAllowed"] = ($tempTable.ExitCode -eq 0)
    $wrong = Invoke-Analytics @('SELECT 1') -Password ('0' * 64)
    Add-Step 'A wrong password is refused' (($wrong.ExitCode -ne 0) -and ($wrong.StdErr -match 'password authentication failed')) ''
    $timeoutRun = Invoke-Analytics @('SELECT pg_sleep(14)')
    Add-Step 'A 14 second statement is cancelled by statement_timeout (57014)' (($timeoutRun.ExitCode -ne 0) -and ($timeoutRun.StdErr -match '57014')) ''
    $sleepers = @()
    foreach ($i in 1..3) {
        $info = New-Object Diagnostics.ProcessStartInfo
        $info.FileName = 'docker'; $info.UseShellExecute = $false; $info.CreateNoWindow = $true
        $info.Arguments = "exec -e PGPASSWORD=$analyticsPassword $DbName psql -h $containerIp -U inventory_analytics -d inventory -X -A -t -c ""SELECT pg_sleep(9)"""
        $sleepers += [Diagnostics.Process]::Start($info)
    }
    Start-Sleep -Seconds 3
    $fourth = Invoke-Analytics @('SELECT 1')
    Add-Step 'The fourth simultaneous login is refused (connection limit 3, 53300)' (($fourth.ExitCode -ne 0) -and ($fourth.StdErr -match 'too many connections for role')) ''
    $disableAnalytics = Invoke-Script 'Set-AnalyticsAccess.ps1' @('-Disable', '-ProjectName', $Project)
    $afterDisable = Invoke-Analytics @('SELECT 1')
    $roleStateOff = Get-Scalar "SELECT rolcanlogin::text || '|' || (rolpassword IS NULL)::text FROM pg_authid WHERE rolname = 'inventory_analytics'"
    Add-Step 'Disable ends the open analytics sessions, removes the password and the login right' (($disableAnalytics.ExitCode -eq 0) -and ($disableAnalytics.StdOut -match 'sessions_ended=3') -and ($roleStateOff -ceq 'false|true') -and ($afterDisable.ExitCode -ne 0) -and ((Get-Scalar "SELECT count(*) FROM pg_stat_activity WHERE usename = 'inventory_analytics'") -eq '0')) $disableAnalytics.StdOut
    foreach ($process in $sleepers) { try { $null = $process.WaitForExit(15000); $process.Dispose() } catch { } }
    $disableAgain = Invoke-Script 'Set-AnalyticsAccess.ps1' @('-Disable', '-ProjectName', $Project)
    Add-Step 'Disable is repeatable' ($disableAgain.ExitCode -eq 0) $disableAgain.StdOut
    Set-ChildEnvironment 'ANALYTICS_DB_PASSWORD' $null

    # ---- 8. new backup and strict drill ---------------------------------------------------------------
    Write-Host '8. Backup and restore of the new schema'
    $newBackups = Join-Path $TempDirectory 'backups-new'
    $newRun = Invoke-Script 'Backup-Database.ps1' @('-ProjectName', $Project, '-BackupDirectory', $newBackups)
    $newDump = @(Get-ChildItem -LiteralPath $newBackups -Filter 'inventory-*.dump' -File)
    Add-Step 'New Backup-Database.ps1 succeeds while all 6 ephemeral auth tables hold rows' (($newRun.ExitCode -eq 0) -and ($newDump.Count -eq 1) -and ($newRun.StdOut -match 'Data excluded from the dump: public\.auth_sessions, public\.auth_login_throttle, public\.auth_oidc_states, public\.auth_account_invites, public\.auth_action_tokens, public\.auth_action_throttle')) "exit $($newRun.ExitCode)"
    if ($newDump.Count -ne 1) { throw 'No new backup to drill.' }
    $manifestFile = [IO.Path]::ChangeExtension($newDump[0].FullName, '.manifest.json')
    $manifestText = Get-Content -LiteralPath $manifestFile -Raw
    $manifest = $manifestText | ConvertFrom-Json
    Add-Step 'Manifest records all 6 excluded ephemeral tables and that password hashes are inside; holds no secret' (((@($manifest.dump.dataExcludedTables) -join ',') -ceq 'public.auth_sessions,public.auth_login_throttle,public.auth_oidc_states,public.auth_account_invites,public.auth_action_tokens,public.auth_action_throttle') -and ($manifest.dump.containsPasswordHashes -eq $true) -and ($manifestText -notmatch 'argon2id\$v=') -and (@($manifest.sourceFingerprint.tables.PSObject.Properties.Name) -notcontains 'auth_sessions') -and (@($manifest.sourceFingerprint.tables.PSObject.Properties.Name) -notcontains 'auth_oidc_states') -and (@($manifest.sourceFingerprint.tables.PSObject.Properties.Name) -notcontains 'auth_account_invites') -and (@($manifest.sourceFingerprint.tables.PSObject.Properties.Name) -notcontains 'auth_action_tokens') -and (@($manifest.sourceFingerprint.tables.PSObject.Properties.Name) -notcontains 'auth_action_throttle') -and (@($manifest.sourceFingerprint.tables.PSObject.Properties.Name) -contains 'app_user_oidc_identities') -and (@($manifest.limitations | Where-Object { $_ -match 'signs every user out' }).Count -eq 1)) ''
    $null = Invoke-Docker -Arguments @('cp', $newDump[0].FullName, "${DbName}:/tmp/dbsec-toc.dump")
    $toc = (Invoke-Docker -Arguments @('exec', $DbName, 'pg_restore', '--list', '/tmp/dbsec-toc.dump')).StdOut
    $null = Invoke-Docker -AllowFailure -Arguments @('exec', $DbName, 'rm', '-f', '--', '/tmp/dbsec-toc.dump')
    Add-Step 'The dump holds app_users/OIDC mapping data and ephemeral table definitions, but not ephemeral data' (($toc -match 'TABLE DATA public app_users') -and ($toc -match 'TABLE DATA public app_user_oidc_identities') -and ($toc -match 'TABLE public auth_sessions') -and ($toc -match 'TABLE public auth_login_throttle') -and ($toc -match 'TABLE public auth_oidc_states') -and ($toc -match 'TABLE public auth_account_invites') -and ($toc -match 'TABLE public auth_action_tokens') -and ($toc -match 'TABLE public auth_action_throttle') -and ($toc -notmatch 'TABLE DATA public auth_sessions') -and ($toc -notmatch 'TABLE DATA public auth_login_throttle') -and ($toc -notmatch 'TABLE DATA public auth_oidc_states') -and ($toc -notmatch 'TABLE DATA public auth_account_invites') -and ($toc -notmatch 'TABLE DATA public auth_action_tokens') -and ($toc -notmatch 'TABLE DATA public auth_action_throttle')) ''
    $drillNew = Get-DrillSummary (Invoke-Script 'Test-DatabaseRestore.ps1' @('-ProjectName', $Project, '-BackupDirectory', $newBackups, '-BackupPath', $newDump[0].FullName))
    $expectedChecks = @(
        'RESTORE DRILL PASSED',
        '\[PASS\] Dependent roles created as NOLOGIN .*inventory_analytics',
        '\[PASS\] Restored database equals the live source fingerprint',
        '\[PASS\] Table app_users: rows and data hash - rows=2',
        '\[PASS\] Table app_user_oidc_identities: rows and data hash - rows=1',
        '\[PASS\] Restored auth_sessions and auth_login_throttle and auth_oidc_states and auth_account_invites and auth_action_tokens and auth_action_throttle hold no rows .* - rows=0',
        '\[PASS\] Schema: analytics_view_definitions',
        '\[PASS\] inventory_app reads app_users - allowed',
        '\[PASS\] inventory_app inserts app_users allowed columns \(no row inserted\) - allowed',
        '\[PASS\] inventory_app has USAGE on app_users_id_seq - allowed',
        '\[PASS\] inventory_app cannot insert app_users\.can_manage_accounts - denied with SQLSTATE 42501',
        '\[PASS\] inventory_app updates app_users allowed lifecycle columns \(no row\) - allowed',
        '\[PASS\] inventory_app cannot update app_users\.can_manage_accounts - denied with SQLSTATE 42501',
        '\[PASS\] inventory_app cannot update app_users\.username - denied with SQLSTATE 42501',
        '\[PASS\] inventory_app cannot update app_users\.invited_by_user_id - denied with SQLSTATE 42501',
        '\[PASS\] inventory_admin cannot change an account invited_by_user_id \(trigger, 23001\) - failed with SQLSTATE 23001',
        '\[PASS\] inventory_app reads app_user_oidc_identities - allowed',
        '\[PASS\] inventory_app cannot insert app_user_oidc_identities - denied with SQLSTATE 42501',
        '\[PASS\] inventory_app cannot update app_user_oidc_identities - denied with SQLSTATE 42501',
        '\[PASS\] inventory_app cannot delete app_user_oidc_identities - denied with SQLSTATE 42501',
        '\[PASS\] inventory_app session lifecycle: insert, touch last_seen_at, delete \(allowed, rolled back\) - allowed',
        '\[PASS\] inventory_app throttle lifecycle: insert, update counters, delete \(allowed, rolled back\) - allowed',
        '\[PASS\] inventory_app oidc state lifecycle: insert and delete \(allowed, rolled back\) - allowed',
        '\[PASS\] inventory_app cannot update auth_oidc_states - denied with SQLSTATE 42501',
        '\[PASS\] inventory_app account invite lifecycle: insert, update allowed columns, delete \(allowed, rolled back\) - allowed',
        '\[PASS\] inventory_app cannot update auth_account_invites\.role - denied with SQLSTATE 42501',
        '\[PASS\] inventory_app action token lifecycle: insert and delete \(allowed, rolled back\) - allowed',
        '\[PASS\] inventory_app cannot update auth_action_tokens - denied with SQLSTATE 42501',
        '\[PASS\] inventory_app action throttle lifecycle: insert, update counters, delete \(allowed, rolled back\) - allowed',
        '\[PASS\] inventory_app cannot update auth_action_throttle\.scope - denied with SQLSTATE 42501',
        '\[PASS\] inventory_app cannot update auth_sessions\.user_password_changed_at - denied with SQLSTATE 42501',
        '\[PASS\] inventory_app cannot create a session without a password revision \(23502\) - failed with SQLSTATE 23502',
        '\[PASS\] inventory_admin cannot change an account username \(trigger, 23001\) - failed with SQLSTATE 23001',
        '\[PASS\] inventory_admin cannot change an account created_at \(trigger, 23001\) - failed with SQLSTATE 23001',
        '\[PASS\] inventory_admin cannot delete an account \(trigger, 23001\) - failed with SQLSTATE 23001',
        '\[PASS\] Schema: routine_definitions - \d+ entries',
        '\[PASS\] inventory_app cannot insert a movement without an actor \(23514\) - failed with SQLSTATE 23514',
        '\[PASS\] inventory_app inserts a movement with a valid actor \(allowed, rolled back\) - allowed',
        '\[PASS\] inventory_app cannot update the actor of a movement - denied with SQLSTATE 42501',
        '\[PASS\] inventory_analytics reads analytics\.item_stock - allowed',
        '\[PASS\] inventory_analytics cannot read public\.app_users - denied with SQLSTATE 42501',
        '\[PASS\] inventory_analytics cannot read public\.app_user_oidc_identities - denied with SQLSTATE 42501',
        '\[PASS\] inventory_analytics cannot read public\.auth_oidc_states - denied with SQLSTATE 42501',
        '\[PASS\] inventory_analytics cannot read public\.auth_account_invites - denied with SQLSTATE 42501',
        '\[PASS\] inventory_analytics cannot read public\.auth_action_tokens - denied with SQLSTATE 42501',
        '\[PASS\] inventory_analytics cannot read public\.auth_action_throttle - denied with SQLSTATE 42501',
        '\[PASS\] inventory_analytics cannot create a table in public, even after SET default_transaction_read_only = off - denied with SQLSTATE 42501',
        '\[PASS\] inventory_app cannot read analytics\.item_stock - denied with SQLSTATE 42501',
        '\[PASS\] Restored database unchanged after the permission checks'
    )
    $missingChecks = @(Test-AllMatch $drillNew.Text $expectedChecks)
    Add-Step 'Strict restore drill of the new backup passes with the new authentication and analytics checks' ($drillNew.Passed -and $drillNew.Fails.Count -eq 0 -and $missingChecks.Count -eq 0) "$($drillNew.Checks) checks; fails: $($drillNew.Fails -join ' || '); missing: $($missingChecks -join ' | ')"
    $evidence["newDrillChecks"] = $drillNew.Checks

    # ---- 9. coverage refuses unknown objects -----------------------------------------------------------------
    Write-Host '9. Coverage'
    $coverage = @(
        @('a new table in public', 'CREATE TABLE public.dbsec_rogue (i integer);', 'DROP TABLE public.dbsec_rogue;', 'dbsec_rogue'),
        @('a new schema', 'CREATE SCHEMA dbsec_rogue;', 'DROP SCHEMA dbsec_rogue;', 'dbsec_rogue'),
        @('a table inside analytics', 'CREATE TABLE analytics.dbsec_rogue (i integer);', 'DROP TABLE analytics.dbsec_rogue;', 'analytics\.dbsec_rogue')
    )
    foreach ($case in $coverage) {
        $null = Invoke-Sql $case[1]
        $refused = $false; $why = ''
        try { $null = Get-DatabaseFingerprint -Container $DbName } catch { $refused = $true; $why = $_.Exception.Message }
        $null = Invoke-Sql $case[2]
        Add-Step "Fingerprint refuses $($case[0])" ($refused -and ($why -match $case[3])) $why
    }
    $cleanFingerprint = Get-DatabaseFingerprint -Container $DbName
    Add-Step 'After removing them the fingerprint works again and equals the earlier one' (@(Compare-Fingerprint $fingerprintPost $cleanFingerprint | Where-Object { $_ -notlike 'table:schema_migrations:*' -and $_ -notlike 'table:app_users:*' -and $_ -notlike 'table:app_user_oidc_identities:*' -and $_ -notlike 'table:stock_movements:*' -and $_ -notlike 'table:items:*' -and $_ -notlike 'invariant:*' -and $_ -notlike 'sequences*' }).Count -eq 0) ''

    # ---- optional: an older real backup of the live project ------------------------------------------------
    if ($LiveBackupPath) {
        Write-Host '9b. Older real backup of the live project (read-only against the live stack)'
        $liveDump = (Resolve-Path -LiteralPath $LiveBackupPath).Path
        $realDrill = Get-DrillSummary (Invoke-Script 'Test-DatabaseRestore.ps1' @('-BackupPath', $liveDump, '-AllowLiveDrift'))
        Add-Step "New restore drill accepts the real older backup $(Split-Path $liveDump -Leaf)" ($realDrill.Passed -and $realDrill.Fails.Count -eq 0) "$($realDrill.Checks) checks"
    }
}
catch {
    $mainError = $_
    $failures.Add("Unhandled: $($_.Exception.Message)")
    Write-Host "  [FAIL] Unhandled: $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    foreach ($name in @('APP_DB_PASSWORD', 'ANALYTICS_DB_PASSWORD', 'DBSEC_PASSWORD', 'DBSEC_SHORT')) { [Environment]::SetEnvironmentVariable($name, $null, 'Process') }
    Write-Host '10. Cleanup'
    if ($created -or (Test-Path -LiteralPath $TempDirectory)) {
        try { $cleanupResult = Remove-OwnedStack $Project }
        catch { $cleanupResult = [pscustomobject]@{ Removed = @(); Errors = @("cleanup raised: $($_.Exception.Message)") } }
    }
    else { $cleanupResult = [pscustomobject]@{ Removed = @(); Errors = @() } }
    foreach ($item in $cleanupResult.Removed) { Write-Host "  removed $item" }
    foreach ($err in $cleanupResult.Errors) { Write-Host "  CLEANUP ERROR: $err" -ForegroundColor Red }
}

Write-Host '11. Live stack after the run'
if ($liveBefore) {
    try {
        $liveContainer = Get-SourceContainer
        $identityDiff = @(Compare-SourceIdentity $liveBefore.Identity (Get-SourceIdentity $liveContainer))
        $fingerprintDiff = @(Compare-Fingerprint $liveBefore.Fingerprint (Get-DatabaseFingerprint -Container $liveContainer.Id))
        Add-Step 'Live container, volume identity and database fingerprint unchanged' (($identityDiff.Count -eq 0) -and ($fingerprintDiff.Count -eq 0)) (($identityDiff + $fingerprintDiff) -join ' | ')
    }
    catch { Add-Step 'Live stack re-check' $false $_.Exception.Message }
}
Add-Step 'Cleanup removed exactly this run''s containers, volume and temporary files' ($cleanupResult.Errors.Count -eq 0) ($cleanupResult.Errors -join ' | ')

$evidence["steps"] = [object[]]$steps.ToArray()
$evidence["cleanup"] = [ordered]@{ removed = [string[]]@($cleanupResult.Removed); errors = [string[]]@($cleanupResult.Errors) }
$evidence["failures"] = [string[]]$failures.ToArray()
$evidence["status"] = if ($failures.Count -eq 0) { 'PASSED' } else { 'FAILED' }
$evidence["finishedUtc"] = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
try {
    New-Item -ItemType Directory -Path $script:BackupDirectory -Force | Out-Null
    $json = $evidence | ConvertTo-Json -Depth 8
    foreach ($secret in $secrets) { if ($secret) { $json = $json.Replace($secret, '***') } }
    Write-Utf8File -Path $EvidencePath -Text $json
}
catch { Write-Host "Could not write the evidence: $($_.Exception.Message)" -ForegroundColor Yellow }

Write-Host ''
if ($failures.Count -eq 0) {
    Write-Host "DATABASE SECURITY TESTS PASSED ($($steps.Count) steps). Evidence: $EvidencePath" -ForegroundColor Green
    exit 0
}
Write-Host 'DATABASE SECURITY TESTS FAILED' -ForegroundColor Red
foreach ($failure in $failures) { Write-Host "  - $failure" -ForegroundColor Red }
Write-Host "Evidence: $EvidencePath"
exit 1
