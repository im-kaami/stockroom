<#
.SYNOPSIS
Proves a logical backup restores, in a throwaway isolated PostgreSQL container.

.DESCRIPTION
Restores a backup made by Backup-Database.ps1 into a new container that has no
network (--network none), no published ports, a new uniquely named and labelled
volume, and the exact image ID of the live database container. Local trust
authentication is used inside that isolated container only.

Steps: verify the backup against its manifest (and prove that a corrupted or
truncated copy is rejected); fingerprint the live source; start the target and
wait for real init completion; create NOLOGIN stand-ins for the source roles;
`pg_restore --exit-on-error --single-transaction`; compare the restored database
with the manifest fingerprint and the live source; run role permission checks as
inventory_app and inventory_learning (rolled back); confirm the target is
unchanged by those checks; remove only this run's container and volume; confirm
the live source identity and fingerprint are unchanged.

The live Compose database is only read (read-only SQL, plus `docker inspect`).
Nothing is restored into it. Existing backups are never modified.
Exit code 0 means every check passed; anything else is a failure.

.PARAMETER BackupPath
Dump file to restore (its .manifest.json must sit beside it). Default: the newest
inventory-*.dump that has a manifest in backups/.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Test-DatabaseRestore.ps1
#>
[CmdletBinding()]
param([string]$BackupPath)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'DatabaseRecovery.Common.ps1')

$PurposeLabel = 'com.cloud-inventory.purpose'
$PurposeValue = 'restore-drill'
$RunLabel = 'com.cloud-inventory.drill-run'
$InitCompleteMarker = 'PostgreSQL init process complete; ready for start up.'
$ReadyMarker = 'database system is ready to accept connections'
$InitTimeoutSeconds = 120

$totalTimer = [Diagnostics.Stopwatch]::StartNew()
$suffix = New-RunSuffix
$targetName = "inventory-restore-drill-$suffix"
$volumeName = "inventory-restore-drill-$suffix-data"
$tempDirectory = Join-Path ([IO.Path]::GetTempPath()) "inventory-restore-drill-$suffix"
$reportPath = Join-Path $script:BackupDirectory "restore-drill-$suffix.json"

$report = [ordered]@{ runId = $suffix; startedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); status = 'FAILED' }
$failures = New-Object System.Collections.Generic.List[string]
$primaryError = $null
$resourcesTouched = $false
$sourceBeforeIdentity = $null
$sourceBeforeFingerprint = $null
$sourceContainerId = $null

function Add-Check {
    param([string]$Name, [bool]$Passed, [string]$Detail = '')
    $mark = if ($Passed) { 'PASS' } else { 'FAIL' }
    Write-Host ("  [{0}] {1}{2}" -f $mark, $Name, $(if ($Detail) { " - $Detail" } else { '' }))
    if (-not $Passed) { $failures.Add("$Name $Detail".Trim()) }
}

function Invoke-TargetSql {
    # Runs SQL as the target's bootstrap superuser over the local socket, via stdin.
    param([Parameter(Mandatory)][string]$Sql, [switch]$AllowFailure, [string[]]$ExtraPsqlArguments = @())
    $splat = @{
        InputText = $Sql
        Arguments = @('exec', '-i', $targetName, 'psql', '-U', $script:DatabaseAdmin, '-d', $script:DatabaseName, '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1') + $ExtraPsqlArguments
    }
    if ($AllowFailure) { $splat.AllowFailure = $true }
    Invoke-Docker @splat
}

function Remove-DrillResources {
    # Removes only the container and volume this run created, after re-checking name and labels.
    $errors = New-Object System.Collections.Generic.List[string]
    $removed = New-Object System.Collections.Generic.List[string]

    $container = Get-DockerObject -Kind container -Name $targetName
    if ($null -ne $container) {
        $labelRun = Get-LabelValue $container.Config.Labels $RunLabel
        $labelPurpose = Get-LabelValue $container.Config.Labels $PurposeLabel
        if (([string]$container.Name).TrimStart('/') -eq $targetName -and $labelRun -eq $suffix -and $labelPurpose -eq $PurposeValue) {
            $result = Invoke-Docker -AllowFailure -Arguments @('rm', '--force', '--volumes', $container.Id)
            if ($result.ExitCode -eq 0) { $removed.Add("container $targetName") } else { $errors.Add("could not remove container ${targetName}: $($result.StdErr)") }
        }
        else { $errors.Add("refusing to remove container ${targetName}: name or labels do not match this run") }
    }

    $volume = Get-DockerObject -Kind volume -Name $volumeName
    if ($null -ne $volume) {
        $labelRun = Get-LabelValue $volume.Labels $RunLabel
        $labelPurpose = Get-LabelValue $volume.Labels $PurposeLabel
        if ($volume.Name -eq $volumeName -and $labelRun -eq $suffix -and $labelPurpose -eq $PurposeValue) {
            $result = Invoke-Docker -AllowFailure -Arguments @('volume', 'rm', $volumeName)
            if ($result.ExitCode -eq 0) { $removed.Add("volume $volumeName") } else { $errors.Add("could not remove volume ${volumeName}: $($result.StdErr)") }
        }
        else { $errors.Add("refusing to remove volume ${volumeName}: name or labels do not match this run") }
    }

    $leftContainers = @((Invoke-Docker -AllowFailure -Arguments @('ps', '-a', '-q', '--filter', "label=$RunLabel=$suffix")).StdOut -split "`n" | Where-Object { $_.Trim() })
    $leftVolumes = @((Invoke-Docker -AllowFailure -Arguments @('volume', 'ls', '-q', '--filter', "label=$RunLabel=$suffix")).StdOut -split "`n" | Where-Object { $_.Trim() })
    if ($leftContainers.Count -gt 0) { $errors.Add("containers still labelled for this run: $($leftContainers -join ', ')") }
    if ($leftVolumes.Count -gt 0) { $errors.Add("volumes still labelled for this run: $($leftVolumes -join ', ')") }

    if (Test-Path -LiteralPath $tempDirectory) {
        if ((Split-Path $tempDirectory -Leaf) -eq "inventory-restore-drill-$suffix") {
            try {
                # Only the two files this run wrote, then the (now empty) directory: no recursive delete.
                foreach ($name in @('corrupt.dump', 'truncated.dump')) {
                    $file = Join-Path $tempDirectory $name
                    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
                }
                Remove-Item -LiteralPath $tempDirectory
                $removed.Add('temporary directory')
            }
            catch { $errors.Add("could not remove temporary directory ${tempDirectory}: $($_.Exception.Message)") }
        }
    }
    [pscustomobject]@{ Removed = @($removed); Errors = @($errors) }
}

try {
    Write-Host "Restore drill $suffix"
    Assert-DockerAvailable
    New-Item -ItemType Directory -Path $script:BackupDirectory -Force | Out-Null

    # ---- 1. Choose and verify the backup --------------------------------
    if ($BackupPath) {
        $dumpPath = (Resolve-Path -LiteralPath $BackupPath).Path
        $manifestFile = [IO.Path]::ChangeExtension($dumpPath, '.manifest.json')
        if (-not (Test-Path -LiteralPath $manifestFile)) { throw "Manifest not found beside the dump: $manifestFile" }
    }
    else {
        $candidates = @(Get-ChildItem -LiteralPath $script:BackupDirectory -Filter 'inventory-*.manifest.json' -File |
            Where-Object { Test-Path -LiteralPath (Join-Path $script:BackupDirectory ($_.Name -replace '\.manifest\.json$', '.dump')) } |
            Sort-Object Name -Descending)
        if ($candidates.Count -eq 0) { throw 'No backup with a manifest found in backups/. Run scripts/Backup-Database.ps1 first.' }
        $manifestFile = $candidates[0].FullName
        $dumpPath = Join-Path $script:BackupDirectory ($candidates[0].Name -replace '\.manifest\.json$', '.dump')
    }
    $manifest = Get-Content -LiteralPath $manifestFile -Raw | ConvertFrom-Json
    if ($manifest.manifestVersion -ne 1) { throw "Unsupported manifest version $($manifest.manifestVersion)." }
    if ((Split-Path $dumpPath -Leaf) -ne [string]$manifest.dump.fileName) { throw 'The manifest names a different dump file.' }
    Write-Host "Backup: $dumpPath"
    Write-Host '1. Backup integrity'
    Test-BackupIntegrity -DumpPath $dumpPath -Manifest $manifest
    Add-Check 'Dump size and SHA-256 match the manifest' $true "$($manifest.dump.sizeBytes) bytes, sha256 $($manifest.dump.sha256)"

    New-Item -ItemType Directory -Path $tempDirectory | Out-Null
    $bytes = [IO.File]::ReadAllBytes($dumpPath)
    $corrupt = New-Object byte[] $bytes.Length
    [Array]::Copy($bytes, $corrupt, $bytes.Length)
    $corrupt[[int]($bytes.Length / 2)] = $corrupt[[int]($bytes.Length / 2)] -bxor 0xFF
    $corruptPath = Join-Path $tempDirectory 'corrupt.dump'
    [IO.File]::WriteAllBytes($corruptPath, $corrupt)
    $truncatedPath = Join-Path $tempDirectory 'truncated.dump'
    [IO.File]::WriteAllBytes($truncatedPath, $bytes[0..($bytes.Length - 2)])
    foreach ($case in @(@('one flipped byte', $corruptPath), @('one byte missing', $truncatedPath))) {
        $rejected = $false; $why = ''
        try { Test-BackupIntegrity -DumpPath $case[1] -Manifest $manifest } catch { $rejected = $true; $why = $_.Exception.Message }
        Add-Check "Corrupted copy rejected ($($case[0]))" $rejected $why
    }
    $report.backup = [ordered]@{ file = $dumpPath; manifest = $manifestFile; sha256 = $manifest.dump.sha256; sizeBytes = $manifest.dump.sizeBytes; createdUtc = $manifest.createdUtc }

    # ---- 2. Source identity and fingerprint before ----------------------
    Write-Host '2. Live source before the drill (read-only)'
    $source = Get-SourceContainer
    $sourceContainerId = $source.Id
    $sourceBeforeIdentity = Get-SourceIdentity $source
    $sourceBeforeFingerprint = Get-DatabaseFingerprint -Container $source.Id
    $report.source = [ordered]@{ before = $sourceBeforeIdentity }
    $imageId = [string]$source.Image
    if ($null -eq (Get-DockerObject -Kind image -Name $imageId)) { throw "Image $imageId is not available locally." }
    $liveVersion = [string]$sourceBeforeFingerprint.info.server_version
    Write-Host "  Source container $($source.Id.Substring(0, 12)), image $imageId"
    Write-Host "  $liveVersion"
    $driftFromBackup = @(Compare-Fingerprint $manifest.sourceFingerprint $sourceBeforeFingerprint)
    Add-Check 'Live source equals the fingerprint recorded at backup time' ($driftFromBackup.Count -eq 0) ($driftFromBackup -join ' | ')
    $report.source.imageId = $imageId
    $report.source.serverVersion = $liveVersion
    $report.source.imageMatchesManifest = ($imageId -eq [string]$manifest.source.imageId)

    $staleContainers = @((Invoke-Docker -Arguments @('ps', '-a', '-q', '--filter', "label=$PurposeLabel=$PurposeValue")).StdOut -split "`n" | Where-Object { $_.Trim() })
    $staleVolumes = @((Invoke-Docker -Arguments @('volume', 'ls', '-q', '--filter', "label=$PurposeLabel=$PurposeValue")).StdOut -split "`n" | Where-Object { $_.Trim() })
    if ($staleContainers.Count + $staleVolumes.Count -gt 0) {
        Write-Host "  WARNING: leftover drill resources from earlier runs were left untouched. Containers: $($staleContainers -join ', '); volumes: $($staleVolumes -join ', ')" -ForegroundColor Yellow
    }

    # ---- 3. Isolated target ---------------------------------------------
    Write-Host '3. Isolated target'
    $resourcesTouched = $true
    $null = Invoke-Docker -Arguments @('volume', 'create', '--label', "$PurposeLabel=$PurposeValue", '--label', "$RunLabel=$suffix", $volumeName)
    $initTimer = [Diagnostics.Stopwatch]::StartNew()
    $null = Invoke-Docker -Arguments @('run', '--detach', '--name', $targetName,
        '--label', "$PurposeLabel=$PurposeValue", '--label', "$RunLabel=$suffix",
        '--network', 'none',
        '--mount', "type=volume,source=$volumeName,target=$script:SourceDataMount",
        '-e', "POSTGRES_USER=$script:DatabaseAdmin", '-e', "POSTGRES_DB=$script:DatabaseName",
        '-e', 'POSTGRES_HOST_AUTH_METHOD=trust', $imageId)

    $target = Get-DockerObject -Kind container -Name $targetName
    $portBindings = @($target.HostConfig.PortBindings.PSObject.Properties).Count
    $publishedPorts = @($target.NetworkSettings.Ports.PSObject.Properties | Where-Object { $null -ne $_.Value }).Count
    Add-Check 'Target uses the same image ID as the live database' ([string]$target.Image -eq $imageId) $imageId
    Add-Check 'Target network mode is none' ([string]$target.HostConfig.NetworkMode -eq 'none') ([string]$target.HostConfig.NetworkMode)
    Add-Check 'Target publishes no ports' (($portBindings -eq 0) -and ($publishedPorts -eq 0)) "bindings=$portBindings published=$publishedPorts"
    Add-Check 'Target uses a new labelled volume, not the live volume' ($volumeName -ne $sourceBeforeIdentity.volumeName) $volumeName

    $deadline = (Get-Date).AddSeconds($InitTimeoutSeconds)
    $initialised = $false
    $lastState = ''
    while ((Get-Date) -lt $deadline) {
        $state = Get-DockerObject -Kind container -Name $targetName
        if ($null -eq $state -or -not $state.State.Running) { throw "Target container stopped during init. Last log: $((Invoke-Docker -AllowFailure -Arguments @('logs', '--tail', '20', $targetName)).StdErr)" }
        $logs = Invoke-Docker -AllowFailure -Arguments @('logs', $targetName)
        $logText = $logs.StdOut + "`n" + $logs.StdErr
        $readyCount = ([regex]::Matches($logText, [regex]::Escape($ReadyMarker))).Count
        $lastState = "init marker: $($logText.Contains($InitCompleteMarker)), ready messages: $readyCount"
        if ($logText.Contains($InitCompleteMarker) -and $readyCount -ge 2) {
            # The init-time server listens on the socket only; the final server listens on all addresses.
            $listen = Invoke-TargetSql -AllowFailure -Sql 'SHOW listen_addresses;'
            if ($listen.ExitCode -eq 0 -and $listen.StdOut.Trim() -eq '*') { $initialised = $true; break }
        }
        Start-Sleep -Milliseconds 500
    }
    if (-not $initialised) { throw "Target did not finish initialising within $InitTimeoutSeconds seconds ($lastState)." }
    $initTimer.Stop()
    $ready = Invoke-Docker -AllowFailure -Arguments @('exec', $targetName, 'pg_isready', '-U', $script:DatabaseAdmin, '-d', $script:DatabaseName)
    Add-Check 'Target finished init (marker, final server restart, listening) and accepts connections' ($ready.ExitCode -eq 0) ("{0:N1}s" -f $initTimer.Elapsed.TotalSeconds)
    $targetVersion = (Invoke-TargetSql -Sql 'SHOW server_version;').StdOut.Trim()
    Add-Check 'Target server version equals the live source' ($liveVersion.StartsWith("PostgreSQL $targetVersion ")) $targetVersion

    # ---- 4. Roles, copy, restore ----------------------------------------
    Write-Host '4. Restore'
    $roleSql = New-Object System.Text.StringBuilder
    $roleNames = @()
    foreach ($role in @($manifest.roles)) {
        $name = [string]$role.name
        if ($name -notmatch '^[a-z_][a-z0-9_]{0,62}$') { throw "Unexpected role name in manifest: $name" }
        if ($name -eq $script:DatabaseAdmin) { continue }
        if ($role.superuser) { throw "Role $name is a superuser; only $script:DatabaseAdmin is supported." }
        [void]$roleSql.AppendLine("CREATE ROLE `"$name`" NOLOGIN;")
        $roleNames += $name
    }
    if ($roleSql.Length -gt 0) { $null = Invoke-TargetSql -Sql $roleSql.ToString() }
    Add-Check 'Dependent roles created as NOLOGIN (no passwords exist in the dump or target)' $true ($roleNames -join ', ')

    $targetDump = "/tmp/restore-$suffix.dump"
    $null = Invoke-Docker -Arguments @('cp', $dumpPath, "${targetName}:$targetDump")
    $copyHash = ((Invoke-Docker -Arguments @('exec', $targetName, 'sha256sum', $targetDump)).StdOut.Trim() -split '\s+')[0].ToLowerInvariant()
    Add-Check 'Dump copied into target with the manifest checksum' ($copyHash -eq ([string]$manifest.dump.sha256).ToLowerInvariant()) $copyHash

    $restoreTimer = [Diagnostics.Stopwatch]::StartNew()
    $restore = Invoke-Docker -AllowFailure -Arguments @('exec', $targetName, 'pg_restore', '-U', $script:DatabaseAdmin, '-d', $script:DatabaseName,
        '-w', '--exit-on-error', '--single-transaction', $targetDump)
    $restoreTimer.Stop()
    Add-Check 'pg_restore --exit-on-error --single-transaction exited 0' ($restore.ExitCode -eq 0) ("{0:N2}s; {1}" -f $restoreTimer.Elapsed.TotalSeconds, $restore.StdErr)
    if ($restore.ExitCode -ne 0) { throw 'pg_restore failed; see the check above.' }

    # ---- 5. Compare restored database with the backup and the live source
    Write-Host '5. Restored data versus source'
    $targetFingerprint = Get-DatabaseFingerprint -Container $targetName
    $diffManifest = @(Compare-Fingerprint $manifest.sourceFingerprint $targetFingerprint)
    Add-Check 'Restored database equals the backup-time source fingerprint' ($diffManifest.Count -eq 0) ($diffManifest -join ' | ')
    $diffLive = @(Compare-Fingerprint $sourceBeforeFingerprint $targetFingerprint)
    Add-Check 'Restored database equals the live source fingerprint' ($diffLive.Count -eq 0) ($diffLive -join ' | ')
    foreach ($table in $targetFingerprint.tables.PSObject.Properties) {
        $expected = $sourceBeforeFingerprint.tables.($table.Name)
        $same = ($table.Value.rows -eq $expected.rows) -and ($table.Value.sha256 -eq $expected.sha256)
        Add-Check "Table $($table.Name): rows and data hash" $same "rows=$($table.Value.rows) sha256=$($table.Value.sha256)"
    }
    $mismatch = [int]$targetFingerprint.invariants.items_where_quantity_differs_from_movement_sum
    Add-Check 'Every item quantity equals the sum of its movements' ($mismatch -eq 0) "mismatches=$mismatch; total quantity=$($targetFingerprint.invariants.items_total_quantity), total movements=$($targetFingerprint.invariants.movements_total_change)"
    $targetSequences = @($targetFingerprint.sequences) -join '; '
    $sourceSequences = @($sourceBeforeFingerprint.sequences) -join '; '
    Add-Check 'Identity sequence state' ($targetSequences -ceq $sourceSequences) $targetSequences
    foreach ($section in $targetFingerprint.schema.PSObject.Properties) {
        $same = ((@($section.Value) -join "`n") -ceq (@($sourceBeforeFingerprint.schema.($section.Name)) -join "`n"))
        Add-Check "Schema: $($section.Name)" $same "$(@($section.Value).Count) entries"
    }

    # ---- 6. Role permission checks inside the restored database ----------
    Write-Host '6. Role permissions in the restored database (each check rolled back)'
    $itemRows = $targetFingerprint.tables.items.rows
    $movementRows = $targetFingerprint.tables.stock_movements.rows
    $noteRows = $targetFingerprint.tables.learning_notes.rows
    $checks = @(
        @{ Role = 'inventory_app'; Name = 'reads items'; Sql = 'SELECT count(*) FROM public.items'; Expect = 'line'; Line = "^$itemRows$" },
        @{ Role = 'inventory_app'; Name = 'reads stock_movements'; Sql = 'SELECT count(*) FROM public.stock_movements'; Expect = 'line'; Line = "^$movementRows$" },
        @{ Role = 'inventory_app'; Name = 'reads learning_notes'; Sql = 'SELECT count(*) FROM public.learning_notes'; Expect = 'line'; Line = "^$noteRows$" },
        @{ Role = 'inventory_app'; Name = 'updates quantity (allowed, rolled back)'; Sql = 'UPDATE public.items SET quantity = quantity + 1 WHERE id = (SELECT min(id) FROM public.items)'; Expect = 'line'; Line = '^UPDATE 1$' },
        @{ Role = 'inventory_app'; Name = 'inserts items (allowed; no row inserted)'; Sql = "INSERT INTO public.items (sku, name, unit_cost) SELECT 'DRILL', 'Drill', 0 WHERE false"; Expect = 'line'; Line = '^INSERT 0 0$' },
        @{ Role = 'inventory_app'; Name = 'has USAGE on items_id_seq'; Sql = "SELECT has_sequence_privilege('inventory_app', 'public.items_id_seq', 'USAGE')"; Expect = 'line'; Line = '^t$' },
        @{ Role = 'inventory_app'; Name = 'cannot update sku'; Sql = "UPDATE public.items SET sku = 'X' WHERE false"; Expect = 'denied' },
        @{ Role = 'inventory_app'; Name = 'cannot delete items'; Sql = 'DELETE FROM public.items WHERE false'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Name = 'cannot delete stock_movements'; Sql = 'DELETE FROM public.stock_movements WHERE false'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Name = 'cannot update stock_movements'; Sql = 'UPDATE public.stock_movements SET change = 1 WHERE false'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Name = 'cannot write learning_notes'; Sql = "INSERT INTO public.learning_notes SELECT 999, 'x' WHERE false"; Expect = 'denied' },
        @{ Role = 'inventory_app'; Name = 'cannot create tables'; Sql = 'CREATE TABLE public.drill_must_fail (i integer)'; Expect = 'denied' },
        @{ Role = 'inventory_learning'; Name = 'reads learning_notes'; Sql = 'SELECT count(*) FROM public.learning_notes'; Expect = 'line'; Line = "^$noteRows$" },
        @{ Role = 'inventory_learning'; Name = 'cannot read items'; Sql = 'SELECT count(*) FROM public.items'; Expect = 'denied' },
        @{ Role = 'inventory_learning'; Name = 'cannot read stock_movements'; Sql = 'SELECT count(*) FROM public.stock_movements'; Expect = 'denied' },
        @{ Role = 'inventory_learning'; Name = 'cannot write learning_notes'; Sql = "INSERT INTO public.learning_notes SELECT 999, 'x' WHERE false"; Expect = 'denied' }
    )
    $roleResults = @()
    foreach ($check in $checks) {
        $script = "BEGIN;`nSET LOCAL ROLE $($check.Role);`n$($check.Sql);`nROLLBACK;`n"
        $run = Invoke-TargetSql -AllowFailure -Sql $script -ExtraPsqlArguments @('-v', 'VERBOSITY=sqlstate')
        if ($check.Expect -eq 'denied') {
            $passed = ($run.ExitCode -ne 0) -and ($run.StdErr -match '42501')
            $detail = if ($passed) { 'denied with SQLSTATE 42501' } else { "exit=$($run.ExitCode) $($run.StdErr)" }
        }
        else {
            $passed = ($run.ExitCode -eq 0) -and (@($run.StdOut -split "`n" | Where-Object { $_.Trim() -match $check.Line }).Count -gt 0)
            $detail = if ($passed) { 'allowed' } else { "exit=$($run.ExitCode) out=$($run.StdOut) err=$($run.StdErr)" }
        }
        Add-Check "$($check.Role) $($check.Name)" $passed $detail
        $roleResults += [ordered]@{ role = $check.Role; check = $check.Name; expected = $check.Expect; passed = $passed }
    }
    $afterChecks = Get-DatabaseFingerprint -Container $targetName
    $diffAfter = @(Compare-Fingerprint $targetFingerprint $afterChecks)
    Add-Check 'Restored database unchanged after the permission checks (all rolled back)' ($diffAfter.Count -eq 0) ($diffAfter -join ' | ')

    $report.target = [ordered]@{
        container = $targetName; volume = $volumeName; networkMode = [string]$target.HostConfig.NetworkMode
        imageId = [string]$target.Image; serverVersion = $targetVersion; rolesCreatedNoLogin = $roleNames
        tables = $targetFingerprint.tables; invariants = $targetFingerprint.invariants; sequences = $targetFingerprint.sequences
    }
    $report.roleChecks = $roleResults
    $report.durations = [ordered]@{ targetInitSeconds = [math]::Round($initTimer.Elapsed.TotalSeconds, 2); restoreSeconds = [math]::Round($restoreTimer.Elapsed.TotalSeconds, 2) }
}
catch {
    $primaryError = $_
    $failures.Add("Unhandled: $($_.Exception.Message)")
}
finally {
    Write-Host '7. Cleanup'
    $cleanup = $null
    if ($resourcesTouched -or (Test-Path -LiteralPath $tempDirectory)) {
        try { $cleanup = Remove-DrillResources }
        catch { $cleanup = [pscustomobject]@{ Removed = @(); Errors = @("cleanup raised: $($_.Exception.Message)") } }
    }
    else { $cleanup = [pscustomobject]@{ Removed = @(); Errors = @() } }
    foreach ($item in $cleanup.Removed) { Write-Host "  removed $item" }
    foreach ($err in $cleanup.Errors) { Write-Host "  CLEANUP ERROR: $err" -ForegroundColor Red }
}

# ---- 8. Source unchanged? (after cleanup, so cleanup is covered too) -----
if ($sourceBeforeIdentity) {
    Write-Host '8. Live source after the drill'
    try {
        $sourceAfter = Get-SourceContainer
        $identityAfter = Get-SourceIdentity $sourceAfter
        $fingerprintAfter = Get-DatabaseFingerprint -Container $sourceAfter.Id
        $identityDiff = @(Compare-SourceIdentity $sourceBeforeIdentity $identityAfter)
        $dataDiff = @(Compare-Fingerprint $sourceBeforeFingerprint $fingerprintAfter)
        Add-Check 'Source container ID, start time, restart count, image, and volume identity unchanged' ($identityDiff.Count -eq 0) ($identityDiff -join ' | ')
        Add-Check 'Source fingerprint unchanged (counts, hashes, schema, ACLs, sequences)' ($dataDiff.Count -eq 0) ($dataDiff -join ' | ')
        $report.source.after = $identityAfter
        $report.source.unchanged = (($identityDiff.Count -eq 0) -and ($dataDiff.Count -eq 0))
    }
    catch { $failures.Add("Source re-check failed: $($_.Exception.Message)") }
}
foreach ($err in $cleanup.Errors) { $failures.Add("Cleanup: $err") }
$report.cleanup = [ordered]@{ removed = @($cleanup.Removed); errors = @($cleanup.Errors); verifiedClean = ($cleanup.Errors.Count -eq 0) }
$totalTimer.Stop()
if ($report.Contains('durations')) { $report.durations.totalDrillSeconds = [math]::Round($totalTimer.Elapsed.TotalSeconds, 2) }
else { $report.durations = [ordered]@{ totalDrillSeconds = [math]::Round($totalTimer.Elapsed.TotalSeconds, 2) } }
$report.failures = @($failures)
$report.status = if ($failures.Count -eq 0) { 'PASSED' } else { 'FAILED' }
$report.finishedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
try { Write-Utf8File -Path $reportPath -Text ($report | ConvertTo-Json -Depth 12) } catch { Write-Host "Could not write the report: $($_.Exception.Message)" -ForegroundColor Yellow }

Write-Host ''
if ($failures.Count -eq 0) {
    Write-Host 'RESTORE DRILL PASSED' -ForegroundColor Green
    Write-Host ("  pg_restore {0:N2}s | target init {1:N2}s | total drill {2:N2}s" -f $report.durations.restoreSeconds, $report.durations.targetInitSeconds, $report.durations.totalDrillSeconds)
    Write-Host "  Report: $reportPath"
    exit 0
}
Write-Host 'RESTORE DRILL FAILED' -ForegroundColor Red
foreach ($failure in $failures) { Write-Host "  - $failure" -ForegroundColor Red }
Write-Host "  Report: $reportPath"
exit 1
