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

The role checks depend on what the backup actually contains: a check runs only
when its role is listed in the manifest and the table it uses is in the manifest
fingerprint; skipped checks are printed and recorded in the report. The restored
database is always compared strictly with the manifest fingerprint.

Authentication and analytics (backups taken after migrations 0002 and 0003): inventory_app
may read app_users but not write, change a role or a password hash; session and throttle
operations are allowed (rolled back); a movement without an actor fails with SQLSTATE
23514 and an actor cannot be updated; restored auth_sessions and auth_login_throttle must
hold zero rows; inventory_analytics reads only the two analytics views and cannot read
other data, write or create anything, even after SET default_transaction_read_only = off.
Backups taken after migration 0004 (auth_sessions.user_password_changed_at): inventory_app cannot update that
column and cannot insert a session without it (23502). Three checks run as the admin identity (rolled back):
changing an account's username or created_at and deleting an account must fail with SQLSTATE 23001, which proves
the restored app_users trigger exists, is enabled and still has its body, whatever the manifest recorded.
A manifest written before the fingerprint entry schema.routine_definitions existed (schema version 3) cannot
hold it; the drill then prints 'NOT COMPARED' for that entry (see Get-FingerprintLegacyGaps) and compares
everything else strictly. A schema-4 manifest gets no such allowance.
Every non-admin role in the manifest is recreated NOLOGIN without password or role
settings: the analytics login, password and limits are applied again with
Set-AnalyticsAccess.ps1 -Enable and are not exercised by the drill.

.PARAMETER BackupPath
Dump file to restore (its .manifest.json must sit beside it). Default: the newest
inventory-*.dump that has a manifest in backups/.

.PARAMETER ProjectName
Compose project whose `db` container is the live source. Default: cloud-inventory.
The manifest must have been taken from the same project.

.PARAMETER BackupDirectory
Where backups are looked up (when -BackupPath is omitted) and the drill report is
written. Default: backups/ in the repository.

.PARAMETER AllowLiveDrift
Default (off): the live source must equal the backup-time fingerprint, and the
restored database must equal the live source. With this switch, a live source that
has moved on since the backup (for example after a schema migration) only produces
a warning, so an older backup can still be drilled. The restored database is still
compared strictly with the backup manifest, the live source must still be unchanged
by the drill itself, and the drill never claims the restored data matches the live
source.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Test-DatabaseRestore.ps1

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Test-DatabaseRestore.ps1 -BackupPath backups\inventory-<timestamp>.dump -AllowLiveDrift
#>
[CmdletBinding()]
param(
    [string]$BackupPath,
    [string]$ProjectName = 'cloud-inventory',
    [string]$BackupDirectory,
    [switch]$AllowLiveDrift
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
# Capture before dot-sourcing: the shared file has its own script-scope $BackupDirectory default.
$requestedBackupDirectory = $BackupDirectory
. (Join-Path $PSScriptRoot 'DatabaseRecovery.Common.ps1')
Set-RecoverySource -ProjectName $ProjectName -BackupDirectory $requestedBackupDirectory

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
    if ($AllowLiveDrift) { Write-Host '-AllowLiveDrift: live-source drift since the backup is tolerated; restored data is compared with the backup manifest only.' -ForegroundColor Yellow }
    Write-Host '1. Backup integrity'
    $manifestProject = [string]$manifest.source.composeProject
    if ($manifestProject -ne $script:SourceComposeProject) { throw "The backup was taken from Compose project '$manifestProject' but this drill's source is '$script:SourceComposeProject'. Pass -ProjectName." }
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
    if ($AllowLiveDrift) {
        # Warning only; nothing later compares the restored data with the live source.
        if ($driftFromBackup.Count -gt 0) {
            $shown = ($driftFromBackup -join ' | ')
            if ($shown.Length -gt 1500) { $shown = $shown.Substring(0, 1500) + '...' }
            Write-Host "  WARNING (allowed by -AllowLiveDrift): the live source differs from the backup in $($driftFromBackup.Count) fingerprint entries: $shown" -ForegroundColor Yellow
        }
        else { Write-Host '  -AllowLiveDrift is set; no live-versus-backup drift was found, but the live source is not used to judge the restore.' -ForegroundColor Yellow }
    }
    else {
        Add-Check 'Live source equals the fingerprint recorded at backup time' ($driftFromBackup.Count -eq 0) ($driftFromBackup -join ' | ')
    }
    $report.allowLiveDrift = [bool]$AllowLiveDrift
    $report.liveDriftEntries = $driftFromBackup.Count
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
    if ($AllowLiveDrift) {
        Write-Host '  Restored data was not compared with the live source (-AllowLiveDrift); only with the backup manifest.' -ForegroundColor Yellow
        $report.restoredMatchesLiveSource = 'not evaluated (-AllowLiveDrift)'
    }
    else {
        $diffLive = @(Compare-Fingerprint $sourceBeforeFingerprint $targetFingerprint)
        Add-Check 'Restored database equals the live source fingerprint' ($diffLive.Count -eq 0) ($diffLive -join ' | ')
        $report.restoredMatchesLiveSource = ($diffLive.Count -eq 0)
    }
    # Per-table, sequence and schema detail is judged against the backup manifest (equal to
    # the live source in strict mode, where that is checked above).
    $reference = $manifest.sourceFingerprint
    $tableNames = @(@($targetFingerprint.tables.PSObject.Properties.Name) + @($reference.tables.PSObject.Properties.Name) | Select-Object -Unique)
    foreach ($tableName in $tableNames) {
        $actual = $targetFingerprint.tables.PSObject.Properties[$tableName]
        $expected = $reference.tables.PSObject.Properties[$tableName]
        if ($null -eq $actual -or $null -eq $expected) {
            Add-Check "Table ${tableName}: rows and data hash" $false 'present on only one side'
            continue
        }
        $same = ($actual.Value.rows -eq $expected.Value.rows) -and ($actual.Value.sha256 -eq $expected.Value.sha256)
        # Present only after migration 0002 (stock_movements): the hash of the five original columns.
        $actualOriginal = $actual.Value.PSObject.Properties['original_columns_sha256']
        $expectedOriginal = $expected.Value.PSObject.Properties['original_columns_sha256']
        if (($null -ne $actualOriginal) -or ($null -ne $expectedOriginal)) {
            $same = $same -and ($null -ne $actualOriginal) -and ($null -ne $expectedOriginal) -and ($actualOriginal.Value -eq $expectedOriginal.Value)
        }
        Add-Check "Table ${tableName}: rows and data hash" $same "rows=$($actual.Value.rows) sha256=$($actual.Value.sha256)"
    }
    # Sessions and the sign-in throttle are left out of every backup, so a restored database has none.
    $ephemeralTables = @(Get-EphemeralAuthTables $reference)
    if ($ephemeralTables.Count -gt 0) {
        $ephemeralCount = (Invoke-TargetSql -Sql ('SELECT ' + ((@($ephemeralTables | ForEach-Object { "(SELECT count(*) FROM public.$_)" })) -join ' + ') + ';')).StdOut.Trim()
        Add-Check "Restored $($ephemeralTables -join ' and ') hold no rows (excluded from backups; every user is signed out)" ($ephemeralCount -eq '0') "rows=$ephemeralCount"
    }
    $mismatch = [int]$targetFingerprint.invariants.items_where_quantity_differs_from_movement_sum
    Add-Check 'Every item quantity equals the sum of its movements' ($mismatch -eq 0) "mismatches=$mismatch; total quantity=$($targetFingerprint.invariants.items_total_quantity), total movements=$($targetFingerprint.invariants.movements_total_change)"
    $targetSequences = @($targetFingerprint.sequences) -join '; '
    $referenceSequences = @($reference.sequences) -join '; '
    Add-Check 'Identity sequence state' ($targetSequences -ceq $referenceSequences) $targetSequences
    # Entries that only newer fingerprints contain (see Get-FingerprintLegacyGaps): an older manifest cannot
    # hold them, so they are reported but not compared. A manifest that has them is compared strictly.
    $legacyGaps = @(Get-FingerprintLegacyGaps -Expected $reference -Actual $targetFingerprint)
    $report.legacyManifestEntriesNotCompared = $legacyGaps
    foreach ($section in $targetFingerprint.schema.PSObject.Properties) {
        $expectedSection = $reference.schema.PSObject.Properties[$section.Name]
        if ($null -eq $expectedSection -and ($legacyGaps -contains $section.Name)) {
            Add-Check "Schema: $($section.Name)" $true "NOT COMPARED: this older manifest (before schema version 4) does not record it; the restored database reports $(@($section.Value).Count) entries. Trigger state is still proven by the admin identity checks in step 6"
            continue
        }
        $expectedText = if ($null -eq $expectedSection) { '<missing>' } else { (@($expectedSection.Value) -join "`n") }
        $same = ((@($section.Value) -join "`n") -ceq $expectedText)
        Add-Check "Schema: $($section.Name)" $same "$(@($section.Value).Count) entries"
    }

    # ---- 6. Role permission checks inside the restored database ----------
    Write-Host '6. Role permissions in the restored database (each check rolled back)'
    # Each check names the roles it needs and the tables it touches. It runs only if every
    # named role is in the manifest roles and every named table is in the manifest fingerprint.
    $manifestRoles = @($manifest.roles | ForEach-Object { [string]$_.name })
    # 'Tables' of a check may name any relation in the backup: hashed tables, tables whose rows are not
    # hashed (auth_sessions, auth_login_throttle) and analytics views ('analytics.<name>'). Columns are
    # 'relation.column'. For an older backup these lists hold exactly what they held before.
    $manifestTables = @($manifest.sourceFingerprint.tables.PSObject.Properties.Name)
    $manifestColumns = @()
    foreach ($line in @($manifest.sourceFingerprint.schema.columns)) {
        $qualified = ([string]$line).Split('|')[0]
        $manifestColumns += $qualified
        $relation = $qualified.Split('.')[0]
        if ($manifestTables -notcontains $relation) { $manifestTables += $relation }
    }
    $analyticsColumns = $manifest.sourceFingerprint.schema.PSObject.Properties['analytics_columns']
    if ($null -ne $analyticsColumns) {
        foreach ($line in @($analyticsColumns.Value)) {
            $relation = 'analytics.' + ([string]$line).Split('|')[0].Split('.')[0]
            if ($manifestTables -notcontains $relation) { $manifestTables += $relation }
        }
    }
    $rows = @{}
    foreach ($tableName in @($manifest.sourceFingerprint.tables.PSObject.Properties.Name)) { $rows[$tableName] = $manifest.sourceFingerprint.tables.PSObject.Properties[$tableName].Value.rows }
    # Since migration 0004 every session row carries the password revision it was created from
    # (auth_sessions.user_password_changed_at, NOT NULL, no default). A backup from schema version 3 has no
    # such column, so the session statements below name it only when the backup has it.
    $hasRevision = $manifestColumns -contains 'auth_sessions.user_password_changed_at'
    $hasAccountAdmin = $manifestColumns -contains 'app_users.can_manage_accounts'
    $revisionName = if ($hasRevision) { ', user_password_changed_at' } else { '' }
    $revisionFromUser = if ($hasRevision) { ', u.password_changed_at' } else { '' }
    $revisionNow = if ($hasRevision) { ', now()' } else { '' }
    $checks = @(
        @{ Role = 'inventory_app'; Tables = @('items'); Name = 'reads items'; Sql = 'SELECT count(*) FROM public.items'; Expect = 'line'; Rows = 'items' },
        @{ Role = 'inventory_app'; Tables = @('stock_movements'); Name = 'reads stock_movements'; Sql = 'SELECT count(*) FROM public.stock_movements'; Expect = 'line'; Rows = 'stock_movements' },
        # Legacy backups (taken before migration 0001) grant inventory_app SELECT on learning_notes; migrated
        # databases revoke it on purpose. The expectation follows the grant recorded in the manifest ACL
        # fingerprint, so a legacy backup must still allow the read and a migrated one must deny it.
        @{ Role = 'inventory_app'; Tables = @('learning_notes'); Name = 'reads learning_notes'; Sql = 'SELECT count(*) FROM public.learning_notes'; Expect = 'line'; Rows = 'learning_notes'; GrantTable = 'learning_notes' },
        @{ Role = 'inventory_app'; Tables = @('schema_migrations'); Name = 'reads schema_migrations'; Sql = 'SELECT count(*) FROM public.schema_migrations'; Expect = 'line'; Rows = 'schema_migrations' },
        @{ Role = 'inventory_app'; Tables = @('items'); Name = 'updates quantity (allowed, rolled back)'; Sql = 'UPDATE public.items SET quantity = quantity + 1 WHERE id = (SELECT min(id) FROM public.items)'; Expect = 'line'; Line = '^UPDATE 1$'; RequireRows = 'items' },
        @{ Role = 'inventory_app'; Tables = @('items'); Name = 'inserts items (allowed; no row inserted)'; Sql = "INSERT INTO public.items (sku, name, unit_cost) SELECT 'DRILL', 'Drill', 0 WHERE false"; Expect = 'line'; Line = '^INSERT 0 0$' },
        @{ Role = 'inventory_app'; Tables = @('items'); Name = 'has USAGE on items_id_seq'; Sql = "SELECT has_sequence_privilege('inventory_app', 'public.items_id_seq', 'USAGE')"; Expect = 'line'; Line = '^t$' },
        @{ Role = 'inventory_app'; Tables = @('items'); Name = 'cannot update sku'; Sql = "UPDATE public.items SET sku = 'X' WHERE false"; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('items'); Name = 'cannot delete items'; Sql = 'DELETE FROM public.items WHERE false'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('stock_movements'); Name = 'cannot delete stock_movements'; Sql = 'DELETE FROM public.stock_movements WHERE false'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('stock_movements'); Name = 'cannot update stock_movements'; Sql = 'UPDATE public.stock_movements SET change = 1 WHERE false'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('learning_notes'); Name = 'cannot write learning_notes'; Sql = "INSERT INTO public.learning_notes SELECT 999, 'x' WHERE false"; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('schema_migrations'); Name = 'cannot insert into schema_migrations'; Sql = 'INSERT INTO public.schema_migrations SELECT * FROM public.schema_migrations WHERE false'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('schema_migrations'); Name = 'cannot update schema_migrations'; Sql = 'UPDATE public.schema_migrations SET version = version WHERE false'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('schema_migrations'); Name = 'cannot delete from schema_migrations'; Sql = 'DELETE FROM public.schema_migrations WHERE false'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @(); Name = 'cannot create tables'; Sql = 'CREATE TABLE public.drill_must_fail (i integer)'; Expect = 'denied' },
        @{ Role = 'inventory_learning'; Tables = @('learning_notes'); Name = 'reads learning_notes'; Sql = 'SELECT count(*) FROM public.learning_notes'; Expect = 'line'; Rows = 'learning_notes' },
        @{ Role = 'inventory_learning'; Tables = @('items'); Name = 'cannot read items'; Sql = 'SELECT count(*) FROM public.items'; Expect = 'denied' },
        @{ Role = 'inventory_learning'; Tables = @('stock_movements'); Name = 'cannot read stock_movements'; Sql = 'SELECT count(*) FROM public.stock_movements'; Expect = 'denied' },
        @{ Role = 'inventory_learning'; Tables = @('learning_notes'); Name = 'cannot write learning_notes'; Sql = "INSERT INTO public.learning_notes SELECT 999, 'x' WHERE false"; Expect = 'denied' },

        # ---- accounts, sessions, throttle (migration 0002; extended in migration 0006) ----
        @{ Role = 'inventory_app'; Tables = @('app_users'); Name = 'reads app_users'; Sql = 'SELECT count(*) FROM public.app_users'; Expect = 'line'; Rows = 'app_users' }
    )
    if ($hasAccountAdmin) {
        $checks += @(
            @{ Role = 'inventory_app'; Tables = @('app_users'); Name = 'inserts app_users allowed columns (no row inserted)'; Sql = "INSERT INTO public.app_users (username, display_name, role, password_hash, email, email_verified_at, invited_by_user_id) SELECT 'drill', 'Drill', 'viewer', 'x', 'drill@example.com', now(), 1 WHERE false"; Expect = 'line'; Line = '^INSERT 0 0$' },
            @{ Role = 'inventory_app'; Tables = @('app_users'); Name = 'has USAGE on app_users_id_seq'; Sql = "SELECT has_sequence_privilege('inventory_app', 'public.app_users_id_seq', 'USAGE')"; Expect = 'line'; Line = '^t$' },
            @{ Role = 'inventory_app'; Tables = @('app_users'); Name = 'cannot insert app_users.can_manage_accounts'; Sql = "INSERT INTO public.app_users (username, display_name, role, password_hash, can_manage_accounts) SELECT 'drill', 'Drill', 'viewer', 'x', true WHERE false"; Expect = 'denied' },
            @{ Role = 'inventory_app'; Tables = @('app_users'); Name = 'updates app_users allowed lifecycle columns (no row)'; Sql = "UPDATE public.app_users SET role = 'operator', password_hash = 'x', disabled = false, password_changed_at = now(), email = NULL, email_verified_at = NULL WHERE false"; Expect = 'line'; Line = '^UPDATE 0$' },
            @{ Role = 'inventory_app'; Tables = @('app_users'); Name = 'cannot update app_users.can_manage_accounts'; Sql = 'UPDATE public.app_users SET can_manage_accounts = true WHERE false'; Expect = 'denied' },
            @{ Role = 'inventory_app'; Tables = @('app_users'); Name = 'cannot update app_users.username'; Sql = "UPDATE public.app_users SET username = 'x' WHERE false"; Expect = 'denied' },
            @{ Role = 'inventory_app'; Tables = @('app_users'); Name = 'cannot update app_users.display_name'; Sql = "UPDATE public.app_users SET display_name = 'x' WHERE false"; Expect = 'denied' },
            @{ Role = 'inventory_app'; Tables = @('app_users'); Name = 'cannot update app_users.created_at'; Sql = 'UPDATE public.app_users SET created_at = now() WHERE false'; Expect = 'denied' },
            @{ Role = 'inventory_app'; Tables = @('app_users'); Name = 'cannot update app_users.invited_by_user_id'; Sql = 'UPDATE public.app_users SET invited_by_user_id = NULL WHERE false'; Expect = 'denied' },
            @{ Role = 'inventory_admin'; Tables = @('app_users'); RequireRows = @('app_users'); Name = 'cannot change an account invited_by_user_id (trigger, 23001)'
               Sql = 'UPDATE public.app_users SET invited_by_user_id = CASE WHEN invited_by_user_id IS NULL THEN (SELECT min(id) FROM public.app_users) ELSE NULL END WHERE id = (SELECT min(id) FROM public.app_users)'; Expect = 'state'; State = '23001' }
        )
    }
    else {
        $checks += @(
            @{ Role = 'inventory_app'; Tables = @('app_users'); Name = 'cannot insert app_users'; Sql = "INSERT INTO public.app_users (username, display_name, role, password_hash) SELECT 'drill', 'Drill', 'viewer', 'x' WHERE false"; Expect = 'denied' },
            @{ Role = 'inventory_app'; Tables = @('app_users'); Name = 'cannot update app_users.role'; Sql = "UPDATE public.app_users SET role = 'operator' WHERE false"; Expect = 'denied' },
            @{ Role = 'inventory_app'; Tables = @('app_users'); Name = 'cannot update app_users.password_hash'; Sql = "UPDATE public.app_users SET password_hash = 'x' WHERE false"; Expect = 'denied' },
            @{ Role = 'inventory_app'; Tables = @('app_users'); Name = 'cannot update app_users.disabled'; Sql = 'UPDATE public.app_users SET disabled = false WHERE false'; Expect = 'denied' }
        )
    }
    $checks += @(
        @{ Role = 'inventory_app'; Tables = @('app_users'); Name = 'cannot delete app_users'; Sql = 'DELETE FROM public.app_users WHERE false'; Expect = 'denied' },
        # Even the admin identity (rolled back) cannot rewrite or delete an account: the trigger from migration 0002
        # raises restrict_violation (23001). If the restored trigger were disabled or its body changed, these succeed
        # and the checks fail, so they prove the trigger is present, enabled and effective in the restored database.
        @{ Role = 'inventory_admin'; Tables = @('app_users'); RequireRows = @('app_users'); Name = 'cannot change an account username (trigger, 23001)'
           Sql = "UPDATE public.app_users SET username = CASE WHEN username LIKE 'a%' THEN 'b' || substr(username, 2) ELSE 'a' || substr(username, 2) END WHERE id = (SELECT min(id) FROM public.app_users)"; Expect = 'state'; State = '23001' },
        @{ Role = 'inventory_admin'; Tables = @('app_users'); RequireRows = @('app_users'); Name = 'cannot change an account created_at (trigger, 23001)'
           Sql = "UPDATE public.app_users SET created_at = created_at + interval '1 second' WHERE id = (SELECT min(id) FROM public.app_users)"; Expect = 'state'; State = '23001' },
        @{ Role = 'inventory_admin'; Tables = @('app_users'); RequireRows = @('app_users'); Name = 'cannot delete an account (trigger, 23001)'
           Sql = 'DELETE FROM public.app_users WHERE id = (SELECT min(id) FROM public.app_users)'; Expect = 'state'; State = '23001' },
        @{ Role = 'inventory_app'; Tables = @('auth_sessions', 'app_users'); RequireRows = @('app_users'); Name = 'session lifecycle: insert, touch last_seen_at, delete (allowed, rolled back)'
           Sql = "INSERT INTO public.auth_sessions (token_hash, user_id, csrf_token, expires_at$revisionName) SELECT decode(repeat('ab', 32), 'hex'), u.id, repeat('c', 32), now() + interval '1 hour'$revisionFromUser FROM (SELECT id, password_changed_at FROM public.app_users ORDER BY id LIMIT 1) u;`nUPDATE public.auth_sessions SET last_seen_at = now() WHERE token_hash = decode(repeat('ab', 32), 'hex');`nDELETE FROM public.auth_sessions WHERE token_hash = decode(repeat('ab', 32), 'hex')"; Expect = 'line'; Line = '^DELETE 1$' },
        @{ Role = 'inventory_app'; Tables = @('auth_sessions'); Name = 'inserts auth_sessions (allowed; no row inserted)'; Sql = "INSERT INTO public.auth_sessions (token_hash, user_id, csrf_token, expires_at$revisionName) SELECT decode(repeat('ab', 32), 'hex'), 1, repeat('c', 32), now()$revisionNow WHERE false"; Expect = 'line'; Line = '^INSERT 0 0$' },
        # Migration 0004: the session's password revision is written at INSERT only, and is mandatory.
        @{ Role = 'inventory_app'; Tables = @('auth_sessions'); Columns = @('auth_sessions.user_password_changed_at'); Name = 'cannot update auth_sessions.user_password_changed_at'; Sql = 'UPDATE public.auth_sessions SET user_password_changed_at = now() WHERE false'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('auth_sessions', 'app_users'); Columns = @('auth_sessions.user_password_changed_at'); RequireRows = @('app_users'); Name = 'cannot create a session without a password revision (23502)'
           Sql = "INSERT INTO public.auth_sessions (token_hash, user_id, csrf_token, expires_at) SELECT decode(repeat('ab', 32), 'hex'), u.id, repeat('c', 32), now() + interval '1 hour' FROM (SELECT id FROM public.app_users ORDER BY id LIMIT 1) u"; Expect = 'state'; State = '23502' },
        @{ Role = 'inventory_app'; Tables = @('auth_sessions'); Name = 'updates auth_sessions.last_seen_at (allowed; no row)'; Sql = 'UPDATE public.auth_sessions SET last_seen_at = now() WHERE false'; Expect = 'line'; Line = '^UPDATE 0$' },
        @{ Role = 'inventory_app'; Tables = @('auth_sessions'); Name = 'deletes auth_sessions (allowed; no row)'; Sql = 'DELETE FROM public.auth_sessions WHERE false'; Expect = 'line'; Line = '^DELETE 0$' },
        @{ Role = 'inventory_app'; Tables = @('auth_sessions'); Name = 'cannot update auth_sessions.expires_at'; Sql = 'UPDATE public.auth_sessions SET expires_at = now() WHERE false'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('auth_sessions'); Name = 'cannot update auth_sessions.user_id'; Sql = 'UPDATE public.auth_sessions SET user_id = user_id WHERE false'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('auth_sessions'); Name = 'cannot update auth_sessions.csrf_token'; Sql = "UPDATE public.auth_sessions SET csrf_token = 'x' WHERE false"; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('auth_login_throttle'); Name = 'throttle lifecycle: insert, update counters, delete (allowed, rolled back)'
           Sql = "INSERT INTO public.auth_login_throttle (username_key, failure_count, window_started_at) VALUES ('drill-user', 1, now());`nUPDATE public.auth_login_throttle SET failure_count = 2, window_started_at = now(), locked_until = now() + interval '1 minute' WHERE username_key = 'drill-user';`nDELETE FROM public.auth_login_throttle WHERE username_key = 'drill-user'"; Expect = 'line'; Line = '^DELETE 1$' },
        @{ Role = 'inventory_app'; Tables = @('auth_login_throttle'); Name = 'cannot update auth_login_throttle.username_key'; Sql = "UPDATE public.auth_login_throttle SET username_key = 'x' WHERE false"; Expect = 'denied' },

        # ---- OIDC identity mappings and ephemeral state (migration 0005) ----
        @{ Role = 'inventory_app'; Tables = @('app_user_oidc_identities'); Name = 'reads app_user_oidc_identities'; Sql = 'SELECT count(*) FROM public.app_user_oidc_identities'; Expect = 'line'; Rows = 'app_user_oidc_identities' },
        @{ Role = 'inventory_app'; Tables = @('app_user_oidc_identities'); Name = 'cannot insert app_user_oidc_identities'; Sql = "INSERT INTO public.app_user_oidc_identities (issuer, subject, user_id) SELECT 'https://idp.example', 'sub', 1 WHERE false"; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('app_user_oidc_identities'); Name = 'cannot update app_user_oidc_identities'; Sql = 'UPDATE public.app_user_oidc_identities SET user_id = user_id WHERE false'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('app_user_oidc_identities'); Name = 'cannot delete app_user_oidc_identities'; Sql = 'DELETE FROM public.app_user_oidc_identities WHERE false'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('auth_oidc_states'); Name = 'oidc state lifecycle: insert and delete (allowed, rolled back)'
           Sql = "INSERT INTO public.auth_oidc_states (state_hash, binding_hash, nonce, code_verifier, expires_at) VALUES (decode(repeat('12', 32), 'hex'), decode(repeat('34', 32), 'hex'), repeat('n', 32), repeat('v', 64), now() + interval '5 minutes');`nDELETE FROM public.auth_oidc_states WHERE state_hash = decode(repeat('12', 32), 'hex')"; Expect = 'line'; Line = '^DELETE 1$' },
        @{ Role = 'inventory_app'; Tables = @('auth_oidc_states'); Name = 'cannot update auth_oidc_states'; Sql = 'UPDATE public.auth_oidc_states SET expires_at = now() WHERE false'; Expect = 'denied' },

        # ---- account invites, action tokens, and action throttle (migration 0006) ----
        @{ Role = 'inventory_app'; Tables = @('auth_account_invites', 'app_users'); RequireRows = @('app_users'); Name = 'account invite lifecycle: insert, update allowed columns, delete (allowed, rolled back)'
           Sql = "INSERT INTO public.auth_account_invites (id, token_hash, username, display_name, email, role, invited_by_user_id, expires_at) SELECT repeat('a', 32), decode(repeat('56', 32), 'hex'), 'drill.invite', 'Drill Invite', 'drill.invite@example.com', 'viewer', u.id, now() + interval '1 hour' FROM (SELECT id FROM public.app_users ORDER BY id LIMIT 1) u;`nUPDATE public.auth_account_invites SET revoked_at = now() WHERE id = repeat('a', 32);`nDELETE FROM public.auth_account_invites WHERE id = repeat('a', 32)"; Expect = 'line'; Line = '^DELETE 1$' },
        @{ Role = 'inventory_app'; Tables = @('auth_account_invites'); Name = 'cannot update auth_account_invites.role'; Sql = "UPDATE public.auth_account_invites SET role = 'operator' WHERE false"; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('auth_account_invites'); Name = 'cannot update auth_account_invites.email'; Sql = "UPDATE public.auth_account_invites SET email = 'x@example.com' WHERE false"; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('auth_action_tokens', 'app_users'); RequireRows = @('app_users'); Name = 'action token lifecycle: insert and delete (allowed, rolled back)'
           Sql = "INSERT INTO public.auth_action_tokens (token_hash, purpose, user_id, target_email, user_password_changed_at, expires_at) SELECT decode(repeat('78', 32), 'hex'), 'password_reset', u.id, NULL, u.password_changed_at, now() + interval '15 minutes' FROM (SELECT id, password_changed_at FROM public.app_users ORDER BY id LIMIT 1) u;`nDELETE FROM public.auth_action_tokens WHERE token_hash = decode(repeat('78', 32), 'hex')"; Expect = 'line'; Line = '^DELETE 1$' },
        @{ Role = 'inventory_app'; Tables = @('auth_action_tokens'); Name = 'cannot update auth_action_tokens'; Sql = 'UPDATE public.auth_action_tokens SET expires_at = now() WHERE false'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('auth_action_throttle'); Name = 'action throttle lifecycle: insert, update counters, delete (allowed, rolled back)'
           Sql = "INSERT INTO public.auth_action_throttle (scope, throttle_key, attempt_count, window_started_at) VALUES ('password_change', 'u:1', 1, now());`nUPDATE public.auth_action_throttle SET attempt_count = 2, window_started_at = now(), locked_until = now() + interval '1 minute' WHERE scope = 'password_change' AND throttle_key = 'u:1';`nDELETE FROM public.auth_action_throttle WHERE scope = 'password_change' AND throttle_key = 'u:1'"; Expect = 'line'; Line = '^DELETE 1$' },
        @{ Role = 'inventory_app'; Tables = @('auth_action_throttle'); Name = 'cannot update auth_action_throttle.scope'; Sql = "UPDATE public.auth_action_throttle SET scope = 'invite_accept' WHERE false"; Expect = 'denied' },

        # ---- movement actor (migration 0002). Explicit ids keep the identity sequence untouched. ----
        @{ Role = 'inventory_app'; Tables = @('stock_movements'); Columns = @('stock_movements.actor_user_id'); Name = 'cannot insert a movement without an actor (23514)'
           Sql = "INSERT INTO public.stock_movements (id, item_id, change, reason) OVERRIDING SYSTEM VALUE VALUES (-1, -1, 1, 'drill actorless')"; Expect = 'state'; State = '23514' },
        @{ Role = 'inventory_app'; Tables = @('stock_movements'); Columns = @('stock_movements.actor_user_id'); Name = 'cannot insert actor_user_id without actor_username (23514)'
           Sql = "INSERT INTO public.stock_movements (id, item_id, change, reason, actor_user_id) OVERRIDING SYSTEM VALUE VALUES (-1, -1, 1, 'drill half actor', 1)"; Expect = 'state'; State = '23514' },
        @{ Role = 'inventory_app'; Tables = @('stock_movements', 'items', 'app_users'); Columns = @('stock_movements.actor_user_id'); RequireRows = @('items', 'app_users'); Name = 'inserts a movement with a valid actor (allowed, rolled back)'
           Sql = "INSERT INTO public.stock_movements (id, item_id, change, reason, actor_user_id, actor_username) OVERRIDING SYSTEM VALUE SELECT -1, (SELECT min(id) FROM public.items), 1, 'drill actor', u.id, u.username FROM public.app_users u ORDER BY u.id LIMIT 1"; Expect = 'line'; Line = '^INSERT 0 1$' },
        @{ Role = 'inventory_app'; Tables = @('stock_movements', 'items', 'app_users'); Columns = @('stock_movements.actor_user_id'); RequireRows = @('items', 'app_users'); Name = 'cannot forge actor_username for an actor (23503)'
           Sql = "INSERT INTO public.stock_movements (id, item_id, change, reason, actor_user_id, actor_username) OVERRIDING SYSTEM VALUE SELECT -1, (SELECT min(id) FROM public.items), 1, 'drill forged', u.id, 'someone-else' FROM public.app_users u ORDER BY u.id LIMIT 1"; Expect = 'state'; State = '23503' },
        @{ Role = 'inventory_app'; Tables = @('stock_movements'); Columns = @('stock_movements.actor_user_id'); Name = 'cannot update the actor of a movement'; Sql = 'UPDATE public.stock_movements SET actor_user_id = NULL WHERE false'; Expect = 'denied' },

        # ---- analytics role and views (migration 0003) ----
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock'); Name = 'reads analytics.item_stock'; Sql = 'SELECT count(*) FROM analytics.item_stock'; Expect = 'line'; Rows = 'items' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.stock_movement_daily'); Name = 'reads analytics.stock_movement_daily'; Sql = 'SELECT count(*) FROM analytics.stock_movement_daily'; Expect = 'line'; Line = '^\d+$' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock', 'items'); Name = 'cannot read public.items'; Sql = 'SELECT count(*) FROM public.items'; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock', 'stock_movements'); Name = 'cannot read public.stock_movements'; Sql = 'SELECT count(*) FROM public.stock_movements'; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock', 'app_users'); Name = 'cannot read public.app_users'; Sql = 'SELECT count(*) FROM public.app_users'; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock', 'app_user_oidc_identities'); Name = 'cannot read public.app_user_oidc_identities'; Sql = 'SELECT count(*) FROM public.app_user_oidc_identities'; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock', 'auth_sessions'); Name = 'cannot read public.auth_sessions'; Sql = 'SELECT count(*) FROM public.auth_sessions'; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock', 'auth_login_throttle'); Name = 'cannot read public.auth_login_throttle'; Sql = 'SELECT count(*) FROM public.auth_login_throttle'; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock', 'auth_oidc_states'); Name = 'cannot read public.auth_oidc_states'; Sql = 'SELECT count(*) FROM public.auth_oidc_states'; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock', 'auth_account_invites'); Name = 'cannot read public.auth_account_invites'; Sql = 'SELECT count(*) FROM public.auth_account_invites'; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock', 'auth_action_tokens'); Name = 'cannot read public.auth_action_tokens'; Sql = 'SELECT count(*) FROM public.auth_action_tokens'; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock', 'auth_action_throttle'); Name = 'cannot read public.auth_action_throttle'; Sql = 'SELECT count(*) FROM public.auth_action_throttle'; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock', 'schema_migrations'); Name = 'cannot read public.schema_migrations'; Sql = 'SELECT count(*) FROM public.schema_migrations'; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock', 'learning_notes'); Name = 'cannot read public.learning_notes'; Sql = 'SELECT count(*) FROM public.learning_notes'; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock', 'items'); Name = 'cannot insert into public.items'; Sql = "INSERT INTO public.items (sku, name, unit_cost) SELECT 'DRILL', 'Drill', 0 WHERE false"; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock'); Name = 'cannot update through analytics.item_stock'; Sql = "UPDATE analytics.item_stock SET name = 'x' WHERE false"; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock'); Name = 'cannot create a table in public, even after SET default_transaction_read_only = off'; Sql = 'SET default_transaction_read_only = off;' + "`n" + 'CREATE TABLE public.drill_must_fail (i integer)'; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock'); Name = 'cannot create a table in analytics, even after SET default_transaction_read_only = off'; Sql = 'SET default_transaction_read_only = off;' + "`n" + 'CREATE TABLE analytics.drill_must_fail (i integer)'; Expect = 'denied' },
        @{ Role = 'inventory_analytics'; Tables = @('analytics.item_stock'); Name = 'cannot create a schema'; Sql = 'CREATE SCHEMA drill_must_fail'; Expect = 'denied' },
        @{ Role = 'inventory_app'; Tables = @('analytics.item_stock'); Name = 'cannot read analytics.item_stock'; Sql = 'SELECT count(*) FROM analytics.item_stock'; Expect = 'denied' }
    )
    $roleResults = @()
    $skippedChecks = @()
    foreach ($check in $checks) {
        $missing = @()
        if ($manifestRoles -notcontains $check.Role) { $missing += "role $($check.Role)" }
        foreach ($need in $check.Tables) { if ($manifestTables -notcontains $need) { $missing += "table $need" } }
        if ($check.ContainsKey('Columns')) {
            foreach ($need in $check.Columns) { if ($manifestColumns -notcontains $need) { $missing += "column $need" } }
        }
        if ($missing.Count -gt 0) {
            Write-Host ("  [SKIP] {0} {1} - not in the backup: {2}" -f $check.Role, $check.Name, ($missing -join ', '))
            $skippedChecks += [ordered]@{ role = $check.Role; check = $check.Name; reason = "not in the backup: $($missing -join ', ')" }
            continue
        }
        if ($check.ContainsKey('RequireRows')) {
            $empty = @($check.RequireRows | Where-Object { [int]$rows[$_] -lt 1 })
            if ($empty.Count -gt 0) {
                Write-Host ("  [SKIP] {0} {1} - {2} has no rows to use" -f $check.Role, $check.Name, ($empty -join ', '))
                $skippedChecks += [ordered]@{ role = $check.Role; check = $check.Name; reason = "$($empty -join ', ') has no rows" }
                continue
            }
        }
        if ($check.ContainsKey('GrantTable')) {
            $grantPattern = '^' + [regex]::Escape($check.GrantTable) + '\|grantor=[^|]*\|grantee=' + [regex]::Escape($check.Role) + '\|SELECT\|'
            $granted = @($manifest.sourceFingerprint.schema.relation_privileges | Where-Object { ([string]$_) -match $grantPattern }).Count -gt 0
            if ($granted) { $check.Name = "$($check.Name) (legacy backup: SELECT granted in manifest)" }
            else { $check.Expect = 'denied'; $check.Name = "cannot read $($check.GrantTable) (migrated backup: SELECT not granted in manifest)" }
        }
        $expectedLine = if ($check.ContainsKey('Rows')) { "^$($rows[$check.Rows])$" } elseif ($check.ContainsKey('Line')) { $check.Line } else { $null }
        $script = "BEGIN;`nSET LOCAL ROLE $($check.Role);`n$($check.Sql);`nROLLBACK;`n"
        $run = Invoke-TargetSql -AllowFailure -Sql $script -ExtraPsqlArguments @('-v', 'VERBOSITY=sqlstate')
        if ($check.Expect -eq 'denied' -or $check.Expect -eq 'state') {
            # 'denied' is a permission failure (42501); 'state' names another expected SQLSTATE.
            $expectedState = if ($check.Expect -eq 'state') { $check.State } else { '42501' }
            $passed = ($run.ExitCode -ne 0) -and ($run.StdErr -match $expectedState)
            $verb = if ($check.Expect -eq 'denied') { 'denied' } else { 'failed' }
            $detail = if ($passed) { "$verb with SQLSTATE $expectedState" } else { "exit=$($run.ExitCode) $($run.StdErr)" }
        }
        else {
            $passed = ($run.ExitCode -eq 0) -and (@($run.StdOut -split "`n" | Where-Object { $_.Trim() -match $expectedLine }).Count -gt 0)
            $detail = if ($passed) { 'allowed' } else { "exit=$($run.ExitCode) out=$($run.StdOut) err=$($run.StdErr)" }
        }
        Add-Check "$($check.Role) $($check.Name)" $passed $detail
        $roleResults += [ordered]@{ role = $check.Role; check = $check.Name; expected = $check.Expect; passed = $passed }
    }
    if ($roleResults.Count -eq 0) { Add-Check 'At least one role permission check ran' $false 'every check was skipped' }
    $afterChecks = Get-DatabaseFingerprint -Container $targetName
    $diffAfter = @(Compare-Fingerprint $targetFingerprint $afterChecks)
    Add-Check 'Restored database unchanged after the permission checks (all rolled back)' ($diffAfter.Count -eq 0) ($diffAfter -join ' | ')

    $report.target = [ordered]@{
        container = $targetName; volume = $volumeName; networkMode = [string]$target.HostConfig.NetworkMode
        imageId = [string]$target.Image; serverVersion = $targetVersion; rolesCreatedNoLogin = $roleNames
        tables = $targetFingerprint.tables; invariants = $targetFingerprint.invariants; sequences = $targetFingerprint.sequences
    }
    $report.roleChecks = $roleResults
    $report.roleChecksSkipped = $skippedChecks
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
