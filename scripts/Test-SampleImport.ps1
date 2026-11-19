<#
.SYNOPSIS
Proves scripts/Import-SampleData.ps1 on a brand-new, disposable Compose stack (never the live one).

.DESCRIPTION
Builds a stack named inventory-test-<10 hex> from compose.test.yaml (database and backend only), migrates
it to the current schema, and loads a fixture shaped like the live data: 19 original items and 39 original
movements with the same id ranges (items 16..34, movements 3..41), some with an actor and some without.
Then, against that disposable database only:

  1. dry run (the default): exit 0, database fingerprint unchanged, no file written;
  2. refusals with zero change: an existing SMP SKU in lower case, a wrong -ExpectedDatasetSha256,
     and an enabled importer account;
  3. induced failures, each rolled back as one unit: a trigger that rejects one of the last movement
     rows (after all items and most movements were inserted), and a trigger that alters the archived flag
     (caught by the assertions before COMMIT). Row hashes of the original data and every table stay equal;
     the only differences allowed are identity sequence positions (PostgreSQL never rolls those back) and,
     in the first failure, the new importer account;
  4. the real import (Backup-Database.ps1 and the strict Test-DatabaseRestore.ps1 run inside it): exact
     counts, states, categories, running balances, actor, reason text, window, original ids and hashes
     untouched, no schema change, an independent hash of every stored row against the generator, the local
     report free of secrets;
  5. a repeated -Apply and a repeated dry run: refused, with a byte-identical database fingerprint and no
     new backup file;
  6. the live stack was only read: its fingerprint and container identity are unchanged;
  7. cleanup of exactly this run's resources (each re-inspected for project name and the
     com.cloud-inventory.test-disposable=true label before deletion).

Credentials exist only in this process's environment. Evidence (no credentials) is written to
backups/test-sample-import-<project>.json (git-ignored). Exit code 0 and the line 'SAMPLE-IMPORT-TEST-PASS'
only when every step passed. Run scripts/sample-data/Test-SampleCatalogGenerator.ps1 for the generator's own
invariants.

.PARAMETER CleanupProject
Only clean up leftovers of an aborted run (same ownership guards), then exit.

.PARAMETER EvidenceDirectory
Where the evidence JSON is written. Default: backups/ in the repository.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Test-SampleImport.ps1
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
. (Join-Path $PSScriptRoot 'sample-data\SampleCatalog.Generator.ps1')
Set-RecoverySource -ProjectName 'cloud-inventory' -BackupDirectory $requestedEvidenceDirectory

$ComposeFile = Join-Path $RepoRoot 'compose.test.yaml'
$ImportScript = Join-Path $PSScriptRoot 'Import-SampleData.ps1'
$ManageUsersScript = Join-Path $PSScriptRoot 'Manage-Users.ps1'
$DisposableLabel = 'com.cloud-inventory.test-disposable'
$LiveProject = 'cloud-inventory'
$ProjectPattern = '\Ainventory-test-[0-9a-f]{10}\z'
$EnvironmentNames = @('TEST_PROJECT_NAME', 'TEST_POSTGRES_PASSWORD', 'TEST_APP_DB_PASSWORD', 'TEST_DB_MARKER', 'APP_DB_PASSWORD',
    'COMPOSE_FILE', 'COMPOSE_PROFILES', 'COMPOSE_ENV_FILES', 'COMPOSE_PROJECT_NAME', 'SAMPLE_IMPORT_ACCOUNT_SECRET')

# ---- ownership guards and cleanup (same rules as scripts/Test-Application.ps1) ----------------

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

function Get-DockerIdList {
    param([string[]]$Arguments)
    return @((Invoke-Docker -Arguments $Arguments).StdOut -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function Get-OwnedResourceIds {
    param([string]$Name)
    Assert-OwnedProjectName $Name
    $filter = "label=com.docker.compose.project=$Name"
    [pscustomobject]@{
        Containers = @(Get-DockerIdList @('ps', '-a', '-q', '--no-trunc', '--filter', $filter))
        Networks   = @(Get-DockerIdList @('network', 'ls', '-q', '--no-trunc', '--filter', $filter))
        Volumes    = @(Get-DockerIdList @('volume', 'ls', '-q', '--filter', $filter))
    }
}

function Test-OwnedResource {
    # Fresh inspect immediately before each deletion. Returns $null when owned, otherwise the reason.
    param([string]$Name, [ValidateSet('container', 'network', 'volume', 'image')][string]$Kind, [string]$Id, [string]$ExpectedTag)
    Assert-OwnedProjectName $Name
    $result = Invoke-Docker -AllowFailure -Arguments @($Kind, 'inspect', $Id)
    if ($result.ExitCode -ne 0) { return $null }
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
        if ($null -eq (Get-DockerObject -Kind image -Name $tag)) { continue }
        $reason = Test-OwnedResource -Name $Name -Kind image -Id $tag -ExpectedTag $tag
        if ($reason) { $errors.Add("refused to remove image ${tag}: $reason"); continue }
        $r = Invoke-Docker -AllowFailure -Arguments @('rmi', $tag)
        if ($r.ExitCode -eq 0) { $removed.Add("image $tag") } else { $errors.Add("image ${tag}: $($r.StdErr)") }
    }
    $left = Get-OwnedResourceIds $Name
    foreach ($kind in @('Containers', 'Networks', 'Volumes')) {
        if (@($left.$kind).Count -gt 0) { $errors.Add("$kind still present after cleanup: $(@($left.$kind) -join ', ')") }
    }
    $temp = Get-ProjectTempDirectory $Name
    if (Test-Path -LiteralPath $temp) {
        try {
            $path = Join-Path $temp 'compose.env'
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
            $tempBackups = Join-Path $temp 'backups'
            if (Test-Path -LiteralPath $tempBackups -PathType Container) {
                foreach ($file in @(Get-ChildItem -LiteralPath $tempBackups -File -Force)) {
                    # Only files this test's scripts generate; backups are written read-only, so clear that first.
                    if ($file.DirectoryName -eq $tempBackups -and $file.Name -cmatch '\A((inventory-\d{8}T\d{6}Z-[0-9a-f]{8}\.(dump|manifest\.json))|(restore-drill-\d{8}T\d{6}Z-[0-9a-f]{8}\.json)|(sample-import-\d{8}T\d{6}Z-[0-9a-f]{8}\.json))\z') {
                        $file.IsReadOnly = $false
                        Remove-Item -LiteralPath $file.FullName -Force
                    }
                }
                Remove-Item -LiteralPath $tempBackups
            }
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

# ---- run state -----------------------------------------------------------------------------------

$suffix = [guid]::NewGuid().ToString('N').Substring(0, 10)
$Project = "inventory-test-$suffix"
Assert-OwnedProjectName $Project
$Marker = "disposable-test:$Project"
$TempDirectory = Get-ProjectTempDirectory $Project
$TempBackups = Join-Path $TempDirectory 'backups'
$EmptyEnvFile = Join-Path $TempDirectory 'compose.env'
$EvidencePath = Join-Path $script:BackupDirectory "test-sample-import-$Project.json"
$startedAt = Get-Date
$steps = New-Object Collections.Generic.List[object]
$failures = New-Object Collections.Generic.List[string]
$secrets = @()
$savedEnvironment = @{}
$createdResources = $false
$evidence = [ordered]@{ project = $Project; marker = $Marker; startedUtc = $startedAt.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); status = 'FAILED' }
$anchorDate = [datetime]::UtcNow.Date.ToString('yyyy-MM-dd')
$state = @{ DbId = $null }

function Add-Step {
    param([string]$Name, [bool]$Passed, [string]$Detail = '')
    $shown = $Detail
    foreach ($secret in $secrets) { if ($secret) { $shown = $shown.Replace($secret, '***') } }
    $limit = 700; if (-not $Passed) { $limit = 2400 }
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
    return @('compose', '-f', $ComposeFile, '--env-file', $EmptyEnvFile, '-p', $Project, '--project-directory', $RepoRoot)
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
    # Admin SQL over the TEST database container's local socket, via stdin. Refuses to run unless the database
    # carries this run's disposable marker (the marker itself is written with -SkipMarkerCheck).
    param([string]$Sql, [switch]$AllowFailure, [switch]$SkipMarkerCheck)
    $id = Get-ProjectContainerId 'db'
    if (-not $SkipMarkerCheck) { Assert-DisposableDatabase $id }
    $splat = @{ InputText = $Sql; Arguments = @('exec', '-i', $id, 'psql', '-U', $script:DatabaseAdmin, '-d', $script:DatabaseName, '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1') }
    if ($AllowFailure) { $splat.AllowFailure = $true }
    Invoke-Docker @splat
}

function Assert-DisposableDatabase {
    param([string]$ContainerId)
    $result = Invoke-Docker -Arguments @('exec', '-i', $ContainerId, 'psql', '-U', $script:DatabaseAdmin, '-d', $script:DatabaseName, '-X', '-A', '-t', '-c',
        "SELECT coalesce(shobj_description(oid, 'pg_database'), '<none>') FROM pg_database WHERE datname = current_database();")
    if ($result.StdOut.Trim() -cne $Marker) { throw "The database is not marked '$Marker'; refusing to run." }
}

function Invoke-Migration {
    param([string]$MigrationsPath)
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot 'Update-Database.ps1'), '-ProjectName', $Project, '-Apply')
    if ($MigrationsPath) { $arguments += @('-MigrationsPath', $MigrationsPath) }
    Invoke-Native -FilePath (Join-Path $PSHOME 'powershell.exe') -Arguments $arguments -AllowFailure
}

function Invoke-Import {
    # Always against this run's project and temporary backup directory, never the live names.
    param([string[]]$Extra = @())
    Assert-OwnedProjectName $Project
    Assert-DisposableDatabase (Get-ProjectContainerId 'db')
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ImportScript, '-ProjectName', $Project, '-BackupDirectory', $TempBackups, '-AnchorDate', $anchorDate) + $Extra
    Invoke-Native -FilePath (Join-Path $PSHOME 'powershell.exe') -Arguments $arguments -AllowFailure
}

function Invoke-ManageUsers {
    param([string[]]$Arguments)
    Assert-OwnedProjectName $Project
    $all = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ManageUsersScript) + $Arguments + @('-ProjectName', $Project)
    Invoke-Native -FilePath (Join-Path $PSHOME 'powershell.exe') -Arguments $all -AllowFailure
}

function Get-BackupFiles {
    if (-not (Test-Path -LiteralPath $TempBackups)) { return @() }
    return @(Get-ChildItem -LiteralPath $TempBackups -File | ForEach-Object { $_.Name } | Sort-Object)
}

function Get-DiffSummary {
    param($Differences)
    $text = (@($Differences) -join ' | ')
    if ($text.Length -gt 500) { $text = $text.Substring(0, 500) + '...' }
    return $text
}

function Test-OnlyAllowedDifferences {
    # Every fingerprint difference must start with one of the allowed key prefixes.
    param($Differences, [string[]]$AllowedPrefixes)
    $bad = @(@($Differences) | Where-Object { $line = $_; @($AllowedPrefixes | Where-Object { $line.StartsWith($_) }).Count -eq 0 })
    return $bad.Count -eq 0
}

function Get-SnapshotNumber {
    param([string]$Sql)
    return [int64](Invoke-TestSql $Sql).StdOut.Trim()
}

function Get-OriginalHashes {
    # Hashes of the original rows (ids <= 34 / 41) with the fingerprint's own formula and settings.
    $sql = @'
BEGIN;
SET LOCAL TimeZone = 'UTC'; SET LOCAL DateStyle = 'ISO, MDY'; SET LOCAL IntervalStyle = 'postgres'; SET LOCAL extra_float_digits = 1;
SELECT (SELECT count(*) FROM public.items t WHERE t.id <= 34) || '|' ||
       (SELECT encode(sha256(convert_to(coalesce(string_agg(t::text, E'\n' ORDER BY t.id), ''), 'UTF8')), 'hex') FROM public.items t WHERE t.id <= 34) || '|' ||
       (SELECT count(*) FROM public.stock_movements t WHERE t.id <= 41) || '|' ||
       (SELECT encode(sha256(convert_to(coalesce(string_agg(ROW(t.id, t.item_id, t.change, t.reason, t.created_at)::text, E'\n' ORDER BY t.id), ''), 'UTF8')), 'hex') FROM public.stock_movements t WHERE t.id <= 41) || '|' ||
       (SELECT string_agg(t.id::text, ',' ORDER BY t.id) FROM public.items t WHERE t.id <= 34) || '|' ||
       (SELECT string_agg(t.id::text, ',' ORDER BY t.id) FROM public.stock_movements t WHERE t.id <= 41) || '|' ||
       (SELECT count(*) FROM public.stock_movements t WHERE t.id <= 41 AND t.actor_user_id IS NULL);
COMMIT;
'@
    return (@((Invoke-TestSql $sql).StdOut -split "`n" | Where-Object { $_ -match '\|' }) | Select-Object -Last 1).Trim()
}

# ---- fixture and fault injection -----------------------------------------------------------------

# 19 items (ids 16..34) and 39 movements (ids 3..41): the same shape as the live data. Phase 1 runs on the
# schema-version-1 database (no actor columns), so 29 movements keep a NULL actor exactly like the live history;
# phase 2 runs on the full schema and adds 10 movements that name an account.
$FixturePhase1Sql = @'
BEGIN;
SELECT setval(pg_get_serial_sequence('public.items', 'id'), 15);
SELECT setval(pg_get_serial_sequence('public.stock_movements', 'id'), 2);
INSERT INTO public.items (sku, name, quantity, minimum_stock, unit_cost, cost_currency, fx_snapshot, archived, created_at)
SELECT 'ORIG-' || lpad(g::text, 3, '0'), 'Original item ' || g, 0, (g % 4) + 2, g * 1.25,
       CASE WHEN g % 3 = 0 THEN NULL ELSE 'USD' END,
       CASE WHEN g = 5 THEN '{"base": "USD", "rates": {"EUR": 0.92}}'::jsonb ELSE NULL END,
       false, timestamptz '2026-09-01 08:00:00+00' + (g || ' hours')::interval
FROM generate_series(1, 19) g;
INSERT INTO public.stock_movements (item_id, change, reason, created_at)
SELECT i.id, 10 + g, 'Opening stock', i.created_at + interval '5 minutes'
FROM generate_series(1, 19) g JOIN public.items i ON i.sku = 'ORIG-' || lpad(g::text, 3, '0') ORDER BY g;
INSERT INTO public.stock_movements (item_id, change, reason, created_at)
SELECT i.id, CASE WHEN g = 19 THEN -29 ELSE -((g % 5) + 1) END, 'Fixture withdrawal', i.created_at + interval '2 days'
FROM generate_series(1, 19) g JOIN public.items i ON i.sku = 'ORIG-' || lpad(g::text, 3, '0') WHERE g <= 9 OR g = 19 ORDER BY g;
UPDATE public.items i SET quantity = (SELECT sum(m.change) FROM public.stock_movements m WHERE m.item_id = i.id);
UPDATE public.items SET archived = true WHERE sku = 'ORIG-019';
COMMIT;
'@
$FixturePhase2Sql = @'
BEGIN;
INSERT INTO public.app_users (username, display_name, role, password_hash)
VALUES ('fixture-operator', 'Fixture Operator', 'operator', '$argon2id$v=19$m=65536,t=3,p=4$Zml4dHVyZQ$Zml4dHVyZS1oYXNoLW5vdC1hLXJlYWwtb25l');
INSERT INTO public.stock_movements (item_id, change, reason, created_at, actor_user_id, actor_username)
SELECT i.id, 1, 'Fixture receipt', i.created_at + interval '4 days', u.id, u.username
FROM generate_series(1, 10) g
JOIN public.items i ON i.sku = 'ORIG-' || lpad(g::text, 3, '0')
CROSS JOIN (SELECT id, username FROM public.app_users WHERE username = 'fixture-operator') u ORDER BY g;
UPDATE public.items SET quantity = quantity + 1 WHERE sku IN (SELECT 'ORIG-' || lpad(g::text, 3, '0') FROM generate_series(1, 10) g);
COMMIT;
'@

$FailureTriggerMovementSql = @'
CREATE FUNCTION public.test_fail_late_sample_movement() RETURNS trigger LANGUAGE plpgsql AS $f$
BEGIN
    RAISE EXCEPTION 'induced failure A: a late sample movement was rejected';
END
$f$;
CREATE TRIGGER test_fail_late_sample_movement BEFORE INSERT ON public.stock_movements FOR EACH ROW
WHEN (NEW.reason LIKE 'Simulated history; imported by sample-import%' AND NEW.created_at >= timestamptz '{{LATE}}')
EXECUTE FUNCTION public.test_fail_late_sample_movement();
'@
$DropTriggerMovementSql = @'
DROP TRIGGER test_fail_late_sample_movement ON public.stock_movements;
DROP FUNCTION public.test_fail_late_sample_movement();
'@
$FailureTriggerItemSql = @'
CREATE FUNCTION public.test_unarchive_sample_item() RETURNS trigger LANGUAGE plpgsql AS $f$
BEGIN
    NEW.archived := false;
    RETURN NEW;
END
$f$;
CREATE TRIGGER test_unarchive_sample_item BEFORE INSERT ON public.items FOR EACH ROW
WHEN (NEW.sku LIKE 'SMP-%' AND NEW.archived)
EXECUTE FUNCTION public.test_unarchive_sample_item();
'@
$DropTriggerItemSql = @'
DROP TRIGGER test_unarchive_sample_item ON public.items;
DROP FUNCTION public.test_unarchive_sample_item();
'@

# ---- live stack snapshot (read-only) ----------------------------------------------------------------

function Get-LiveSnapshot {
    if ($script:SourceComposeProject -ne $LiveProject) { throw 'Recovery helper source is not the live project.' }
    try { $container = Get-SourceContainer }
    catch { if ($_.Exception.Message -match 'found 0') { return $null }; throw }
    [pscustomobject]@{ Identity = Get-SourceIdentity $container; Fingerprint = Get-DatabaseFingerprint -Container $container.Id }
}

# ---- main ------------------------------------------------------------------------------------------------

$exitCode = 1
try {
    Write-Host "Sample import test run $Project (anchor date $anchorDate)"
    Write-Host '1. Preflight and live baseline (read-only)'
    Assert-DockerAvailable
    foreach ($path in @($ComposeFile, $ImportScript, $ManageUsersScript)) { if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing $path" } }
    if (@(Get-OwnedResourceIds $Project | ForEach-Object { $_.Containers + $_.Networks + $_.Volumes }).Count -ne 0) { throw "Project name $Project already has resources." }
    $liveBefore = Get-LiveSnapshot
    if ($null -eq $liveBefore) { Add-Step 'Live stack absent (nothing to compare)' $true }
    else { Add-Step 'Live stack recorded' $true ("db container {0}, {1}" -f $liveBefore.Identity.containerId.Substring(0, 12), (Format-TableCounts $liveBefore.Fingerprint)) }

    Write-Host '2. Disposable stack (database and backend only)'
    foreach ($name in $EnvironmentNames) { $savedEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
    foreach ($name in @('COMPOSE_FILE', 'COMPOSE_PROFILES', 'COMPOSE_ENV_FILES', 'COMPOSE_PROJECT_NAME', 'SAMPLE_IMPORT_ACCOUNT_SECRET')) { [Environment]::SetEnvironmentVariable($name, $null, 'Process') }
    $postgresPassword = New-HexSecret 16
    $appPassword = New-HexSecret 32
    $secrets = @($postgresPassword, $appPassword)
    $values = @{ TEST_PROJECT_NAME = $Project; TEST_POSTGRES_PASSWORD = $postgresPassword; TEST_APP_DB_PASSWORD = $appPassword; TEST_DB_MARKER = $Marker; APP_DB_PASSWORD = $appPassword }
    foreach ($name in $values.Keys) { [Environment]::SetEnvironmentVariable($name, $values[$name], 'Process') }
    New-Item -ItemType Directory -Path $TempDirectory | Out-Null
    New-Item -ItemType Directory -Path $TempBackups | Out-Null
    Write-Utf8File -Path $EmptyEnvFile -Text "# Intentionally empty: stops Docker Compose from reading the repository .env.`n"
    $createdResources = $true

    $null = Invoke-Compose @('up', '-d', '--wait', '--wait-timeout', '180', 'db')
    $state.DbId = Get-ProjectContainerId 'db'
    $empty = (Invoke-TestSql -SkipMarkerCheck "SELECT coalesce(to_regclass('public.items')::text, '-');").StdOut.Trim()
    Add-Step 'Database container healthy on a fresh volume with no tables' ($empty -eq '-') "container $($state.DbId.Substring(0, 12))"
    $null = Invoke-TestSql -SkipMarkerCheck "COMMENT ON DATABASE inventory IS '$Marker';"
    Add-Step 'Database marked disposable' ($true) $Marker
    # Stage 1: schema version 1 only (a byte-identical copy of migration 0001), so the original history is written
    # before movements had an actor, like the live data. Stage 2 applies the real migrations on top.
    Write-Host '3. Fixture shaped like the live data (history written before movements had an actor)'
    $v1Folder = Join-Path $TempDirectory 'migrations-v1'
    New-Item -ItemType Directory -Path $v1Folder | Out-Null
    $first = @(Get-ChildItem -LiteralPath (Join-Path $RepoRoot 'database\migrations') -File -Filter '0001_*.sql')
    if ($first.Count -ne 1) { throw 'Expected exactly one 0001 migration file.' }
    Copy-Item -LiteralPath $first[0].FullName -Destination (Join-Path $v1Folder $first[0].Name)
    $migrationV1 = Invoke-Migration -MigrationsPath $v1Folder
    Add-Step 'Schema version 1 applied from migration 0001 alone' (($migrationV1.ExitCode -eq 0) -and ($migrationV1.StdOut -match 'Schema version: 1\.')) ($migrationV1.StdOut -split "`n" | Select-Object -Last 1)
    if ($migrationV1.ExitCode -ne 0) { throw "Migration failed: $($migrationV1.StdErr)" }
    $null = Invoke-TestSql $FixturePhase1Sql
    $migration = Invoke-Migration
    Add-Step 'Remaining migrations applied (schema version 4 or later)' (($migration.ExitCode -eq 0) -and ($migration.StdOut -match 'Schema version: [4-9]')) ($migration.StdOut -split "`n" | Select-Object -Last 1)
    if ($migration.ExitCode -ne 0) { throw "Migration failed: $($migration.StdErr)" }
    $null = Invoke-Compose @('up', '-d', '--build', '--wait', '--wait-timeout', '300', 'backend')
    Add-Step 'Backend healthy (needed by Manage-Users.ps1 to hash the importer account secret)' $true
    $null = Invoke-TestSql $FixturePhase2Sql
    $counts = (Invoke-TestSql "SELECT (SELECT count(*) FROM public.items) || '|' || (SELECT count(*) FROM public.stock_movements) || '|' || (SELECT min(id) || '-' || max(id) FROM public.items) || '|' || (SELECT min(id) || '-' || max(id) FROM public.stock_movements) || '|' || (SELECT count(*) FROM public.stock_movements WHERE actor_user_id IS NULL) || '|' || (SELECT count(*) FROM public.items WHERE quantity <> (SELECT sum(change) FROM public.stock_movements m WHERE m.item_id = items.id));").StdOut.Trim()
    Add-Step 'Fixture: 19 items (ids 16-34), 39 movements (ids 3-41), 29 without actor, quantities equal movement sums' ($counts -ceq '19|39|16-34|3-41|29|0') $counts
    $originalHashes = Get-OriginalHashes
    $baseline = Get-DatabaseFingerprint -Container $state.DbId
    Add-Step 'Baseline fingerprint and original row hashes recorded' $true (Format-TableCounts $baseline)
    $evidence.originalHashes = $originalHashes

    $catalog = New-SampleCatalog -Seed 20261119 -AnchorUtc ([datetime]::SpecifyKind([datetime]::ParseExact($anchorDate, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture), [DateTimeKind]::Utc))
    $evidence.datasetSha256 = $catalog.DatasetSha256

    Write-Host '4. Dry run is the default and writes nothing'
    $filesBefore = Get-BackupFiles
    $dry = Invoke-Import
    $afterDry = Get-DatabaseFingerprint -Container $state.DbId
    $dryDiff = @(Compare-Fingerprint $baseline $afterDry)
    Add-Step 'Dry run exits 0, reports the plan and "nothing was changed"' (($dry.ExitCode -eq 0) -and ($dry.StdOut -match 'DRY RUN complete: nothing was changed') -and ($dry.StdOut -match "dataset sha256 $($catalog.DatasetSha256)") -and ($dry.StdOut -match '1800 items') -and ($dry.StdOut -match 'will be created with Manage-Users')) "exit $($dry.ExitCode)"
    Add-Step 'Dry run left the database fingerprint identical and wrote no file' (($dryDiff.Count -eq 0) -and ((Get-BackupFiles) -join ',') -ceq ($filesBefore -join ',')) (Get-DiffSummary $dryDiff)

    Write-Host '5. Refusals change nothing'
    $null = Invoke-TestSql "INSERT INTO public.items (sku, name, quantity, minimum_stock, unit_cost) VALUES ('smp-lower-1', 'External item with the sample prefix', 0, 0, 1.00);"
    $withSmp = Get-DatabaseFingerprint -Container $state.DbId
    foreach ($case in @(@('dry run', @()), @('apply', @('-Apply')))) {
        $r = Invoke-Import $case[1]
        $after = Get-DatabaseFingerprint -Container $state.DbId
        $diff = @(Compare-Fingerprint $withSmp $after)
        Add-Step "Existing SMP SKU in lower case: $($case[0]) is refused (exit 1, REFUSED), database identical, no backup, no account" (($r.ExitCode -eq 1) -and ($r.StdErr -match 'REFUSED: .*SMP') -and ($diff.Count -eq 0) -and (@(Get-BackupFiles).Count -eq 0) -and ((Get-SnapshotNumber "SELECT count(*) FROM public.app_users WHERE username = 'sample-import';") -eq 0)) "exit $($r.ExitCode); $(($r.StdErr -split "`n" | Select-Object -First 1)); diff: $(Get-DiffSummary $diff)"
    }
    $null = Invoke-TestSql "DELETE FROM public.items WHERE sku = 'smp-lower-1';"
    $baseline = Get-DatabaseFingerprint -Container $state.DbId
    Add-Step 'Original data intact after the external SMP item was removed' ((Get-OriginalHashes) -ceq $originalHashes)
    $wrongHash = Invoke-Import @('-Apply', '-ExpectedDatasetSha256', ('0' * 64))
    $afterWrong = Get-DatabaseFingerprint -Container $state.DbId
    $diffWrong = @(Compare-Fingerprint $baseline $afterWrong)
    Add-Step 'A wrong -ExpectedDatasetSha256 is refused before any database access, no backup, no change' (($wrongHash.ExitCode -eq 1) -and ($wrongHash.StdErr -match 'REFUSED: the generated dataset hash') -and ($diffWrong.Count -eq 0) -and (@(Get-BackupFiles).Count -eq 0)) "exit $($wrongHash.ExitCode)"

    Write-Host '6. Induced failure A: a late movement row is rejected after items and most movements were inserted'
    $late = ([datetime]::ParseExact($anchorDate, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)).AddDays(-3).ToString('yyyy-MM-dd') + ' 00:00:00+00'
    $null = Invoke-TestSql ($FailureTriggerMovementSql.Replace('{{LATE}}', $late))
    $baselineA = Get-DatabaseFingerprint -Container $state.DbId
    $lateMovements = @($catalog.Movements | Where-Object { $_.CreatedAtUtc -ge [datetime]::Parse($late.Substring(0, 10) + 'T00:00:00Z').ToUniversalTime() }).Count
    $runA = Invoke-Import @('-Apply')
    $afterA = Get-DatabaseFingerprint -Container $state.DbId
    $diffA = @(Compare-Fingerprint $baselineA $afterA)
    Add-Step "Failure A: apply exits 1 and says the transaction failed and was rolled back ($lateMovements movements would have been rejected)" (($runA.ExitCode -eq 1) -and ($runA.StdErr -match 'rolled back') -and ($runA.StdErr -match 'induced failure A')) "exit $($runA.ExitCode); $(($runA.StdErr -split "`n" | Select-Object -First 2) -join ' | ')"
    Add-Step 'Failure A: no sample item, no sample movement, item and movement tables identical, original hashes unchanged' (((Get-SnapshotNumber "SELECT (SELECT count(*) FROM public.items WHERE upper(sku) LIKE 'SMP%') + (SELECT count(*) FROM public.stock_movements WHERE reason LIKE 'Simulated history%');") -eq 0) -and ((Get-OriginalHashes) -ceq $originalHashes) -and (Test-OnlyAllowedDifferences $diffA @('sequences:', 'table:app_users:rows:', 'table:app_users:sha256:'))) (Get-DiffSummary $diffA)
    $accountA = (Invoke-TestSql "SELECT count(*) || '|' || coalesce(bool_and(disabled)::text, '-') || '|' || coalesce(min(role), '-') FROM public.app_users WHERE username = 'sample-import';").StdOut.Trim()
    Add-Step 'Failure A: the importer account exists, disabled, role viewer (created before the transaction; a restore point predates it)' ($accountA -ceq '1|true|viewer') $accountA
    $reportA = @(Get-ChildItem -LiteralPath $TempBackups -Filter 'sample-import-*.json' -File)
    $reportAStatus = $null; if ($reportA.Count -eq 1) { $reportAStatus = (Get-Content -LiteralPath $reportA[0].FullName -Raw | ConvertFrom-Json).status }
    Add-Step 'Failure A: backup, drilled restore point and a ROLLED-BACK report were kept' ((@(Get-BackupFiles | Where-Object { $_ -like 'inventory-*.dump' }).Count -eq 1) -and (@(Get-BackupFiles | Where-Object { $_ -like 'restore-drill-*.json' }).Count -eq 1) -and ($reportAStatus -ceq 'ROLLED-BACK')) "report status: $reportAStatus"
    $null = Invoke-TestSql $DropTriggerMovementSql

    Write-Host '7. Induced failure B: the assertions before COMMIT catch altered data'
    $null = Invoke-TestSql $FailureTriggerItemSql
    $baselineB = Get-DatabaseFingerprint -Container $state.DbId
    $runB = Invoke-Import @('-Apply')
    $afterB = Get-DatabaseFingerprint -Container $state.DbId
    $diffB = @(Compare-Fingerprint $baselineB $afterB)
    Add-Step 'Failure B: apply exits 1, names the failed assertion (states), rolled back; the existing account was reused' (($runB.ExitCode -eq 1) -and ($runB.StdErr -match 'rolled back: states archived/out/low/in') -and ($runB.StdOut -match "importer account 'sample-import' exists")) "exit $($runB.ExitCode); $(($runB.StdErr -split "`n" | Select-Object -First 2) -join ' | ')"
    Add-Step 'Failure B: nothing persisted; only identity sequences moved; original hashes unchanged' (((Get-SnapshotNumber "SELECT (SELECT count(*) FROM public.items WHERE upper(sku) LIKE 'SMP%') + (SELECT count(*) FROM public.stock_movements WHERE reason LIKE 'Simulated history%');") -eq 0) -and ((Get-OriginalHashes) -ceq $originalHashes) -and (Test-OnlyAllowedDifferences $diffB @('sequences:'))) (Get-DiffSummary $diffB)
    $null = Invoke-TestSql $DropTriggerItemSql

    Write-Host '8. An enabled importer account is refused'
    $enable = Invoke-ManageUsers @('-Operation', 'Enable', '-Username', 'sample-import')
    $baselineC = Get-DatabaseFingerprint -Container $state.DbId
    $filesC = Get-BackupFiles
    foreach ($case in @(@('dry run', @()), @('apply', @('-Apply')))) {
        $r = Invoke-Import $case[1]
        $afterC = Get-DatabaseFingerprint -Container $state.DbId
        $diffC = @(Compare-Fingerprint $baselineC $afterC)
        Add-Step "Enabled importer account: $($case[0]) is refused (REFUSED: not disabled), database identical, no new file" (($enable.ExitCode -eq 0) -and ($r.ExitCode -eq 1) -and ($r.StdErr -match "REFUSED: the account 'sample-import' exists but is not disabled") -and ($diffC.Count -eq 0) -and ((Get-BackupFiles) -join ',') -ceq ($filesC -join ',')) "exit $($r.ExitCode); diff: $(Get-DiffSummary $diffC)"
    }
    $disable = Invoke-ManageUsers @('-Operation', 'Disable', '-Username', 'sample-import')
    Add-Step 'Importer account disabled again' ($disable.ExitCode -eq 0) ($disable.StdOut -split "`n" | Select-Object -Last 1)
    $baselineD = Get-DatabaseFingerprint -Container $state.DbId

    Write-Host '9. The real import'
    $pinned = Invoke-Import @()
    $pinHash = [regex]::Match($pinned.StdOut, 'dataset sha256 ([0-9a-f]{64})')
    Add-Step 'Dry run before applying prints the dataset hash that the test generator also computes' (($pinned.ExitCode -eq 0) -and $pinHash.Success -and ($pinHash.Groups[1].Value -ceq $catalog.DatasetSha256)) $pinHash.Groups[1].Value
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $apply = Invoke-Import @('-Apply', '-ExpectedDatasetSha256', $catalog.DatasetSha256)
    $timer.Stop()
    Add-Step 'Apply exits 0 with IMPORT COMPLETE, a drilled restore point and nine PASS verifications' (($apply.ExitCode -eq 0) -and ($apply.StdOut -match 'IMPORT COMPLETE') -and ($apply.StdOut -match 'RESTORE DRILL PASSED') -and (@($apply.StdOut -split "`n" | Where-Object { $_ -match '\[PASS\]' }).Count -ge 9) -and ($apply.StdOut -notmatch '\[FAIL\]')) ("exit $($apply.ExitCode); {0:N0}s; {1}" -f $timer.Elapsed.TotalSeconds, (($apply.StdErr -split "`n" | Select-Object -First 2) -join ' | '))
    $evidence.importOutput = @($apply.StdOut -split "`n" | Where-Object { $_.Trim() } | Select-Object -Last 22)

    $expected = $catalog.ItemCount
    $summary = (Invoke-TestSql @"
SELECT (SELECT count(*) FROM public.items) || '|' || (SELECT count(*) FROM public.stock_movements) || '|' ||
       (SELECT count(*) FROM public.items WHERE upper(sku) LIKE 'SMP%') || '|' ||
       (SELECT count(*) FROM public.stock_movements m JOIN public.items i ON i.id = m.item_id WHERE upper(i.sku) LIKE 'SMP%');
"@).StdOut.Trim()
    Add-Step 'Exact counts: 1819 items (19 + 1800) and the original 39 movements plus the generated ones' ($summary -ceq ("{0}|{1}|{2}|{3}" -f (19 + $expected), (39 + $catalog.MovementCount), $expected, $catalog.MovementCount)) $summary
    $states = (Invoke-TestSql "SELECT string_agg(s || '=' || n, ' ' ORDER BY s) FROM (SELECT CASE WHEN archived THEN 'archived' WHEN quantity = 0 THEN 'out' WHEN quantity <= minimum_stock THEN 'low' ELSE 'in' END AS s, count(*) AS n FROM public.items WHERE sku LIKE 'SMP-%' GROUP BY 1) q;").StdOut.Trim()
    Add-Step 'States: 120 archived, 1260 in, 270 low, 150 out (same rule as analytics.item_stock)' ($states -ceq 'archived=120 in=1260 low=270 out=150') $states
    $categories = (Invoke-TestSql "SELECT count(*) || '|' || min(n) || '|' || max(n) FROM (SELECT substr(sku, 5, 3) AS c, count(*) AS n FROM public.items WHERE sku LIKE 'SMP-%' GROUP BY 1) q;").StdOut.Trim()
    Add-Step '12 categories of exactly 150 items' ($categories -ceq '12|150|150') $categories
    $balances = (Invoke-TestSql @'
WITH run AS (
  SELECT m.*, sum(m.change) OVER (PARTITION BY m.item_id ORDER BY m.created_at, m.id) AS bal, row_number() OVER (PARTITION BY m.item_id ORDER BY m.created_at, m.id) AS rn
  FROM public.stock_movements m JOIN public.items i ON i.id = m.item_id WHERE i.sku LIKE 'SMP-%')
SELECT count(*) FILTER (WHERE bal < 0) || '|' || count(*) FILTER (WHERE rn = 1 AND change <= 0) || '|' ||
  (SELECT count(*) FROM public.items i WHERE i.sku LIKE 'SMP-%' AND i.quantity <> (SELECT sum(change) FROM public.stock_movements m WHERE m.item_id = i.id)) || '|' ||
  (SELECT count(*) FROM public.items i WHERE i.sku LIKE 'SMP-%' AND (SELECT count(*) FROM public.stock_movements m WHERE m.item_id = i.id) NOT BETWEEN 6 AND 14) || '|' ||
  (SELECT count(*) FROM public.items i WHERE i.sku LIKE 'SMP-%' AND i.created_at > (SELECT min(created_at) FROM public.stock_movements m WHERE m.item_id = i.id)) || '|' ||
  (SELECT count(*) FROM public.items WHERE sku LIKE 'SMP-%' AND archived AND quantity <> 0) || '|' ||
  (SELECT sum(quantity) FROM public.items WHERE sku LIKE 'SMP-%') || '|' || sum(change)
FROM run;
'@).StdOut.Trim()
    Add-Step 'Running balance never negative, every item starts with a receipt, quantity = sum of movements, 6-14 movements, created_at before the first movement, archived at zero, total balance equal' ($balances -ceq "0|0|0|0|0|0|$($catalog.TotalQuantity)|$($catalog.TotalQuantity)") $balances
    $actor = (Invoke-TestSql @'
SELECT count(*) || '|' || count(DISTINCT m.actor_user_id) || '|' || count(*) FILTER (WHERE m.actor_user_id IS NULL OR m.actor_username IS NULL) || '|' ||
       count(*) FILTER (WHERE m.actor_user_id <> (SELECT id FROM public.app_users WHERE username = 'sample-import') OR m.actor_username <> 'sample-import') || '|' ||
       (SELECT count(*) FROM public.app_users WHERE username = 'sample-import' AND disabled AND role = 'viewer' AND display_name = 'Sample Import (simulated history)' AND created_at >= now() - interval '2 hours' AND password_changed_at = created_at) || '|' ||
       (SELECT count(*) FROM public.app_users) || '|' ||
       (SELECT count(*) FROM public.stock_movements WHERE actor_username = 'fixture-operator')
FROM public.stock_movements m JOIN public.items i ON i.id = m.item_id WHERE i.sku LIKE 'SMP-%';
'@).StdOut.Trim()
    Add-Step 'Every new movement names the importer account (id and username, never NULL); the account is real, disabled, role viewer, created now (not backdated); no other account was credited' ($actor -ceq "$($catalog.MovementCount)|1|0|0|1|2|10") $actor
    $reasons = (Invoke-TestSql "SELECT count(*) || '|' || count(*) FILTER (WHERE reason LIKE '$($catalog.ReasonPrefix): %') || '|' || count(*) FILTER (WHERE m.created_at >= timestamptz '$anchorDate 00:00:00+00' OR m.created_at < timestamptz '$anchorDate 00:00:00+00' - interval '180 days' OR m.created_at > now()) FROM public.stock_movements m JOIN public.items i ON i.id = m.item_id WHERE i.sku LIKE 'SMP-%';").StdOut.Trim()
    Add-Step 'Every new reason carries "Simulated history; imported by sample-import [batch ...]"; all inside the 180 day window before the anchor' ($reasons -ceq "$($catalog.MovementCount)|$($catalog.MovementCount)|0") $reasons
    Add-Step 'Original item and movement rows: same ids, same hashes, same NULL actors' ((Get-OriginalHashes) -ceq $originalHashes) ''
    $ids = (Invoke-TestSql "SELECT min(id) || '|' || max(id) || '|' || (SELECT min(id) || '|' || max(id) FROM public.stock_movements m WHERE m.item_id IN (SELECT id FROM public.items WHERE sku LIKE 'SMP-%')) FROM public.items WHERE sku LIKE 'SMP-%';").StdOut.Trim().Split('|')
    Add-Step 'New ids follow the originals (items from 16.. only above 34 are new; nothing renumbered)' (([int]$ids[0] -gt 34) -and ([int]$ids[2] -gt 41)) ($ids -join '|')
    $fx = (Invoke-TestSql "SELECT count(*) || '|' || count(*) FILTER (WHERE cost_currency = 'USD' AND fx_snapshot IS NULL) || '|' || min(unit_cost) || '|' || max(unit_cost) FROM public.items WHERE sku LIKE 'SMP-%';").StdOut.Trim()
    Add-Step 'Costs are USD with fx_snapshot NULL' ($fx -match '^1800\|1800\|') $fx
    # Independent comparison with the generator: hash every stored row against the same text built here.
    $dbItems = (Invoke-TestSql "SELECT encode(sha256(convert_to(string_agg(sku || '|' || name || '|' || quantity || '|' || minimum_stock || '|' || unit_cost || '|' || archived || '|' || to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'), E'\n' ORDER BY sku COLLATE ""C"") || E'\n', 'UTF8')), 'hex') FROM public.items WHERE sku LIKE 'SMP-%';").StdOut.Trim()
    $psItems = (@($catalog.Items | Sort-Object { $_.Sku } | ForEach-Object { "$($_.Sku)|$($_.Name)|$($_.Quantity)|$($_.MinimumStock)|$($_.UnitCost)|$($(if ($_.Archived) { 'true' } else { 'false' }))|$($_.CreatedAtUtc.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))" }) -join "`n") + "`n"
    $dbMoves = (Invoke-TestSql "SELECT encode(sha256(convert_to(string_agg(i.sku || '|' || m.change || '|' || m.reason || '|' || to_char(m.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'), E'\n' ORDER BY i.sku COLLATE ""C"", m.created_at) || E'\n', 'UTF8')), 'hex') FROM public.stock_movements m JOIN public.items i ON i.id = m.item_id WHERE i.sku LIKE 'SMP-%';").StdOut.Trim()
    $psMoves = (@($catalog.Movements | Sort-Object { $_.Sku }, { $_.CreatedAtUtc } | ForEach-Object { "$($_.Sku)|$($_.Change)|$($_.Reason)|$($_.CreatedAtUtc.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))" }) -join "`n") + "`n"
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $psItemsHash = ([BitConverter]::ToString($sha.ComputeHash((New-Object Text.UTF8Encoding($false)).GetBytes($psItems)))).Replace('-', '').ToLowerInvariant()
        $psMovesHash = ([BitConverter]::ToString($sha.ComputeHash((New-Object Text.UTF8Encoding($false)).GetBytes($psMoves)))).Replace('-', '').ToLowerInvariant()
    }
    finally { $sha.Dispose() }
    Add-Step 'Independent check: the hash of every stored item row and movement row equals the generator output (sku, name, quantity, minimum, cost, archived, times, change, reason)' (($dbItems -ceq $psItemsHash) -and ($dbMoves -ceq $psMovesHash)) "items $dbItems vs $psItemsHash; movements $dbMoves vs $psMovesHash"
    $viewCounts = (Invoke-TestSql "SELECT string_agg(status || '=' || n, ' ' ORDER BY status) FROM (SELECT status, count(*) AS n FROM analytics.item_stock GROUP BY 1) q;").StdOut.Trim()
    Add-Step 'The application views read the new data (analytics.item_stock: 120 archived, 1260+... in, low, out)' ($viewCounts -match '^archived=121 in=\d+ low=\d+ out=\d+$') $viewCounts
    $afterApply = Get-DatabaseFingerprint -Container $state.DbId
    $applyDiff = @(Compare-Fingerprint $baselineD $afterApply)
    Add-Step 'No schema change: columns, constraints, indexes, owners, privileges, objects, routines and analytics views are identical to before' (@($applyDiff | Where-Object { $_ -match '^schema:' }).Count -eq 0) (Get-DiffSummary @($applyDiff | Where-Object { $_ -match '^schema:' }))
    Add-Step 'Only items, stock_movements, sequences and invariants differ in the fingerprint' (Test-OnlyAllowedDifferences $applyDiff @('table:items:', 'table:stock_movements:', 'sequences:', 'invariant:')) (Get-DiffSummary $applyDiff)
    $invariant = [int]$afterApply.invariants.items_where_quantity_differs_from_movement_sum
    Add-Step 'Database invariant: items whose quantity differs from the sum of their movements = 0' ($invariant -eq 0) "$invariant; actors: with $($afterApply.invariants.movements_with_actor), without $($afterApply.invariants.movements_without_actor)"

    $files = Get-BackupFiles
    $dump = @($files | Where-Object { $_ -like 'inventory-*.dump' })
    $manifests = @($files | Where-Object { $_ -like 'inventory-*.manifest.json' })
    $drills = @($files | Where-Object { $_ -like 'restore-drill-*.json' })
    $importReports = @(Get-ChildItem -LiteralPath $TempBackups -Filter 'sample-import-*.json' -File | Sort-Object Name)
    Add-Step 'Each earlier failed run and the real run left a backup, a manifest and a passed restore drill report; every import report exists' (($dump.Count -eq 3) -and ($manifests.Count -eq 3) -and ($drills.Count -eq 3) -and ($importReports.Count -eq 3)) "dumps $($dump.Count), manifests $($manifests.Count), drills $($drills.Count), reports $($importReports.Count)"
    $final = Get-Content -LiteralPath $importReports[-1].FullName -Raw
    $finalReport = $final | ConvertFrom-Json
    $backupManifest = Get-Content -LiteralPath $finalReport.backup.manifest -Raw | ConvertFrom-Json
    $drillReport = Get-Content -LiteralPath $finalReport.backup.restoreDrillReport -Raw | ConvertFrom-Json
    Add-Step 'Report: status COMMITTED with seed, generator and script hashes, counts, batch tag, backup name, drill status, account' (($finalReport.status -ceq 'COMMITTED') -and ($finalReport.generator.seed -eq 20261119) -and ($finalReport.generator.batchTag -ceq $catalog.BatchTag) -and ($finalReport.generator.datasetSha256 -ceq $catalog.DatasetSha256) -and ($finalReport.generator.generatorSha256 -match '^[0-9a-f]{64}$') -and ($finalReport.generator.importScriptSha256 -match '^[0-9a-f]{64}$') -and ($finalReport.generator.items -eq 1800) -and ($finalReport.backup.restoreDrill -ceq 'PASSED') -and ($finalReport.account.username -ceq 'sample-import') -and ($drillReport.status -ceq 'PASSED')) "batch $($finalReport.generator.batchTag); backup $(Split-Path $finalReport.backup.dump -Leaf)"
    Add-Step 'Report holds no secret, hash or password' ($final -notmatch '(?i)argon2|password|secret|SAMPLE_IMPORT_ACCOUNT') ''
    Add-Step 'The restore point in the report equals the database before the import (backup fingerprint = baseline)' (@(Compare-Fingerprint $backupManifest.sourceFingerprint $baselineD).Count -eq 0) (Get-DiffSummary @(Compare-Fingerprint $backupManifest.sourceFingerprint $baselineD))

    Write-Host '10. Repeating the import is refused and changes nothing'
    $filesBeforeRepeat = Get-BackupFiles
    foreach ($case in @(@('dry run', @()), @('apply', @('-Apply')))) {
        $r = Invoke-Import $case[1]
        $afterRepeat = Get-DatabaseFingerprint -Container $state.DbId
        $diffRepeat = @(Compare-Fingerprint $afterApply $afterRepeat)
        Add-Step "Repeat $($case[0]): exit 1, REFUSED (SMP items exist), fingerprint byte-identical, no new file" (($r.ExitCode -eq 1) -and ($r.StdErr -match 'REFUSED: 1800 item\(s\) with an SMP SKU prefix already exist') -and ($diffRepeat.Count -eq 0) -and (((Get-BackupFiles) -join ',') -ceq ($filesBeforeRepeat -join ','))) "exit $($r.ExitCode); diff: $(Get-DiffSummary $diffRepeat)"
    }
    Add-Step 'Original data still untouched after the repeats' ((Get-OriginalHashes) -ceq $originalHashes)

    Write-Host '11. Live stack was only read'
    $liveAfter = Get-LiveSnapshot
    if ($null -eq $liveBefore) { Add-Step 'Live stack still absent' ($null -eq $liveAfter) }
    else {
        $identityDiff = @(Compare-SourceIdentity $liveBefore.Identity $liveAfter.Identity)
        $liveDiff = @(Compare-Fingerprint $liveBefore.Fingerprint $liveAfter.Fingerprint)
        Add-Step 'Live container and volume identity unchanged' ($identityDiff.Count -eq 0) ($identityDiff -join '; ')
        Add-Step 'Live database fingerprint unchanged (no SMP item, no sample-import account)' ($liveDiff.Count -eq 0) (Get-DiffSummary $liveDiff)
    }
}
catch {
    $message = $_.Exception.Message
    foreach ($secret in $secrets) { if ($secret) { $message = $message.Replace($secret, '***') } }
    Add-Step 'Run aborted' $false $message
}
finally {
    foreach ($name in $savedEnvironment.Keys) { [Environment]::SetEnvironmentVariable($name, $savedEnvironment[$name], 'Process') }
    Write-Host '12. Cleanup of this run''s resources'
    if ($createdResources) {
        try {
            $cleanup = Remove-OwnedProject $Project
            foreach ($item in $cleanup.Removed) { Write-Host "  removed $item" }
            foreach ($err in $cleanup.Errors) { Add-Step 'Cleanup' $false $err }
            if ($cleanup.Errors.Count -eq 0) { Add-Step 'Only this run''s containers, network, volume, images and temporary files were removed' $true "$($cleanup.Removed.Count) item(s)" }
        }
        catch { Add-Step 'Cleanup' $false $_.Exception.Message }
    }
    $evidence.status = $(if ($failures.Count -eq 0) { 'PASSED' } else { 'FAILED' })
    $evidence.finishedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
    $evidence['steps'] = $steps.ToArray()
    try {
        New-Item -ItemType Directory -Path (Split-Path $EvidencePath -Parent) -Force | Out-Null
        $text = $evidence | ConvertTo-Json -Depth 8
        foreach ($secret in $secrets) { if ($secret) { $text = $text.Replace($secret, '***') } }
        Write-Utf8File -Path $EvidencePath -Text $text
    }
    catch { Write-Host "Could not write the evidence file: $($_.Exception.Message)" -ForegroundColor Yellow }
}

Write-Host ''
if ($failures.Count -eq 0) {
    Write-Host "SAMPLE-IMPORT-TEST-PASS ($($steps.Count) steps; project $Project; evidence $EvidencePath)" -ForegroundColor Green
    $exitCode = 0
}
else {
    Write-Host "SAMPLE-IMPORT-TEST-FAIL ($($failures.Count) of $($steps.Count) steps failed; evidence $EvidencePath)" -ForegroundColor Red
    foreach ($failure in $failures) { Write-Host "  - $failure" -ForegroundColor Red }
}
exit $exitCode
