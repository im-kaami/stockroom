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
     scripts/Update-Database.ps1 (dry run, then -Apply), then starts backend and frontend.
  5. Guard phase: with the marker removed, then wrong, every verifier and the DOM test must refuse
     to run (and the database must be byte-for-byte unchanged); live-looking URLs, the live project
     name and a foreign origin are refused too.
  6. Runs verify_readiness, verify_inventory, verify_movements, verify_item_lifecycle,
     verify_currency (in a verifier container on the test network) and the DOM test
     (frontend/tests/interface.test.cjs, host Node, against the published loopback port).
     Each must exit 0 AND print its pass marker; the DOM run must report 0 skipped.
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
$Verifiers = @('verify_inventory.py', 'verify_movements.py', 'verify_item_lifecycle.py', 'verify_currency.py')
$EnvironmentNames = @('TEST_PROJECT_NAME', 'TEST_POSTGRES_PASSWORD', 'TEST_APP_DB_PASSWORD', 'TEST_DB_MARKER',
    'TEST_EXPECTED_SCHEMA_VERSION', 'TEST_ORIGIN', 'APP_DB_PASSWORD',
    'COMPOSE_FILE', 'COMPOSE_PROFILES', 'COMPOSE_ENV_FILES', 'COMPOSE_PROJECT_NAME')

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
    param([switch]$Apply)
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot 'Update-Database.ps1'), '-ProjectName', $Project)
    if ($Apply) { $arguments += '-Apply' }
    Invoke-Native -FilePath (Join-Path $PSHOME 'powershell.exe') -Arguments $arguments -AllowFailure
}

function Get-MigrationFileCount {
    return @(Get-ChildItem -LiteralPath (Join-Path $RepoRoot 'database\migrations') -File -Filter '*.sql' | Where-Object { $_.Name -cmatch '\A\d{4}_[a-z0-9_]+\.sql\z' }).Count
}

function Invoke-Verifier {
    param([string]$Script, [hashtable]$ExtraEnvironment = @{})
    $arguments = @('run', '--rm', '-T', '--no-deps')
    foreach ($name in $ExtraEnvironment.Keys) { $arguments += @('-e', "$name=$($ExtraEnvironment[$name])") }
    $arguments += @('verifier', 'python', $Script)
    Invoke-Compose -AllowFailure -Arguments $arguments
}

function Test-VerifierPassed {
    param($Result, [string]$Script)
    $name = [IO.Path]::GetFileNameWithoutExtension($Script)
    return ($Result.ExitCode -eq 0) -and (@($Result.StdOut -split "`n" | Where-Object { $_.Trim() -eq "VERIFIER-PASS $name" }).Count -eq 1)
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
    [pscustomobject]@{ Files = $lines.Count; Sha256 = $hash }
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

        $apply = Invoke-Migration -Apply
        Add-Step 'Legacy database: migration applies' (($apply.ExitCode -eq 0) -and ($apply.StdOut -match "APPLY complete: $($state.Version) migration\(s\) applied in this run\. Schema version: $($state.Version)\.")) ($apply.StdOut -split "`n" | Select-Object -Last 1)
        $after = @((Invoke-TestSql $LegacyDigestSql).StdOut -split "`n" | Where-Object { $_.Trim() })
        Add-Step 'Legacy rows preserved by the migration (items, stock_movements, learning_notes row counts and hashes)' (($before -join "`n") -ceq ($after -join "`n")) ($after -join '; ')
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
    if ($state.Version -lt 1) { throw 'No migrations found.' }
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

    $null = Invoke-Compose @('build', 'verifier')
    $null = Invoke-Compose @('up', '-d', '--build', '--wait', '--wait-timeout', '300', 'backend', 'frontend')
    $portLine = (Invoke-Compose @('port', 'frontend', '80')).StdOut.Trim()
    $portMatch = [regex]::Match($portLine, '\A127\.0\.0\.1:(\d+)\z')
    if (-not $portMatch.Success) { throw "Frontend is not published on loopback only: '$portLine'" }
    $port = [int]$portMatch.Groups[1].Value
    if ($LivePorts -contains $port) { throw "Frontend port $port is a live port." }
    $state.Origin = "http://127.0.0.1:$port"
    $published = @((Invoke-Docker -Arguments @('ps', '--filter', "label=com.docker.compose.project=$Project", '--format', '{{.Names}}|{{.Ports}}')).StdOut -split "`n" | Where-Object { $_.Trim() })
    $dbBackendPublished = @($published | Where-Object { $_ -match '-(db|backend)-\d+\|.*->' })
    Add-Step 'Only the frontend is published, on loopback, ephemeral port' (($dbBackendPublished.Count -eq 0) -and (@($published | Where-Object { $_ -match '-frontend-\d+\|.*127\.0\.0\.1:\d+->80' }).Count -eq 1) -and (-not (($published -join ' ') -match '0\.0\.0\.0|\[::\]'))) ($published -join '; ')
    $internal = Invoke-Docker -Arguments @('network', 'inspect', '--format', '{{.Name}} internal={{.Internal}}', "${Project}_internal")
    Add-Step 'Database and backend live on an internal (no outbound) network' ($internal.StdOut.Trim() -eq "${Project}_internal internal=true") $internal.StdOut.Trim()

    Write-Host '5. Guard phase: verifiers and DOM test must refuse'
    $fingerprintGuardBefore = Get-DatabaseFingerprint -Container $state.DbId
    Add-Step 'Database is empty before the guard phase' (([int]$fingerprintGuardBefore.tables.items.rows -eq 0) -and ([int]$fingerprintGuardBefore.tables.stock_movements.rows -eq 0)) (Format-TableCounts $fingerprintGuardBefore)
    $allVerifiers = @('verify_readiness.py') + $Verifiers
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
    $result = Invoke-Verifier 'verify_readiness.py' @{ TEST_EXPECT_FRESH_DATABASE = '1' }
    Add-Step 'verify_readiness.py (fresh database)' (Test-VerifierPassed $result 'verify_readiness.py') $(if (Test-VerifierPassed $result 'verify_readiness.py') { 'exit 0 and pass marker printed' } else { "exit $($result.ExitCode): $($result.StdOut) $($result.StdErr)" })
    $verifierOutput = [ordered]@{}
    foreach ($script in $Verifiers) {
        $result = Invoke-Verifier $script
        $verifierOutput[$script] = ($result.StdOut + "`n" + $result.StdErr).Trim()
        Add-Step $script (Test-VerifierPassed $result $script) $(if (Test-VerifierPassed $result $script) { 'exit 0 and pass marker printed' } else { "exit $($result.ExitCode): $($result.StdOut) $($result.StdErr)" })
    }
    $dom = Invoke-DomTest
    $tests = Get-TapCount $dom.StdOut 'tests'; $passed = Get-TapCount $dom.StdOut 'pass'; $failed = Get-TapCount $dom.StdOut 'fail'
    $skipped = Get-TapCount $dom.StdOut 'skipped'; $todo = Get-TapCount $dom.StdOut 'todo'
    $domOk = ($dom.ExitCode -eq 0) -and ($tests -ge 1) -and ($passed -eq $tests) -and ($failed -eq 0) -and ($skipped -eq 0) -and ($todo -eq 0)
    Add-Step 'interface.test.cjs (DOM + API)' $domOk $(if ($domOk) { "tests=$tests pass=$passed skipped=$skipped" } else { "exit $($dom.ExitCode) tests=$tests pass=$passed fail=$failed skipped=$skipped todo=$todo $($dom.StdOut) $($dom.StdErr)" })

    $afterSuite = Get-DatabaseFingerprint -Container $state.DbId
    Add-Step 'The suite really wrote data (not skipped) and balances' (([int]$afterSuite.tables.items.rows -ge 5) -and ([int]$afterSuite.tables.stock_movements.rows -ge 5) -and ([int]$afterSuite.invariants.items_where_quantity_differs_from_movement_sum -eq 0)) (Format-TableCounts $afterSuite)
    $evidence.testDatabaseAfterSuite = $afterSuite.tables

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
    Add-Step 'verify_readiness.py after the rerun' (Test-VerifierPassed $result 'verify_readiness.py') $(if (Test-VerifierPassed $result 'verify_readiness.py') { 'exit 0 and pass marker printed' } else { "exit $($result.ExitCode): $($result.StdOut) $($result.StdErr)" })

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
    Add-Step 'Source tree unchanged (no source writes)' (($digestBefore.Sha256 -eq $digestAfter.Sha256) -and ($digestBefore.Files -eq $digestAfter.Files)) "$($digestAfter.Files) files, sha256 $($digestAfter.Sha256)"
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
