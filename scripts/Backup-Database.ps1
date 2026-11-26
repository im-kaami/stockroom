<#
.SYNOPSIS
Takes a logical backup (pg_dump custom format) of the running Compose database.

.DESCRIPTION
Nothing in the live database is changed and the application keeps running.
pg_dump writes inside the live container to a uniquely named file under /tmp, then
`docker cp` copies it to backups/ (the binary never passes through a PowerShell
pipe). The script then checks the copy against an in-container checksum, lists the
archive's table of contents, and writes a manifest next to it.

A source fingerprint (row counts, data hashes, schema, owners, privileges,
sequence state) and the container/volume identity are captured before and after.
If either differs, the backup is rejected and this run's files are removed.
That is empirical evidence of no change during the run, not a concurrency
guarantee: do not write to the database while a backup runs.

Existing files in backups/ are never overwritten or deleted.
No credentials are read or written.

Authentication tables: when the database has them, rows of auth_sessions and
auth_login_throttle are left out of the dump (their definitions stay), so restoring a
backup signs every user out. The rows of app_users ARE in the dump, including password
hashes: treat the dump as secret. The manifest holds only a row count and a SHA-256 of
that table. Role settings of inventory_analytics (login, password, limits) are not in a
dump and are re-applied with Set-AnalyticsAccess.ps1 -Enable.

.PARAMETER ProjectName
Compose project whose `db` container is backed up. Default: cloud-inventory.
Lets an isolated test stack be backed up without touching the real one.

.PARAMETER BackupDirectory
Where the dump and manifest are written. Default: backups/ in the repository.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Backup-Database.ps1
#>
[CmdletBinding()]
param(
    [string]$ProjectName = 'cloud-inventory',
    [string]$BackupDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
# Capture before dot-sourcing: the shared file has its own script-scope $BackupDirectory default.
$requestedBackupDirectory = $BackupDirectory
. (Join-Path $PSScriptRoot 'DatabaseRecovery.Common.ps1')
Set-RecoverySource -ProjectName $ProjectName -BackupDirectory $requestedBackupDirectory

$totalTimer = [Diagnostics.Stopwatch]::StartNew()
$suffix = New-RunSuffix
$baseName = "inventory-$suffix"
$containerTemp = "/tmp/$baseName.dump"
$finalDump = Join-Path $script:BackupDirectory "$baseName.dump"
$partialDump = "$finalDump.partial"
$manifestPath = Join-Path $script:BackupDirectory "$baseName.manifest.json"

$sourceId = $null
$completed = $false
$dumpPublished = $false
$ownsOutputNames = $false
try {
    Assert-DockerAvailable
    $source = Get-SourceContainer
    $sourceName = ([string]$source.Name).TrimStart('/')
    if (-not $source.State.Running) { throw "Source container $sourceName is not running." }
    $image = Get-DockerObject -Kind image -Name ([string]$source.Image)
    if ($null -eq $image) { throw "Cannot inspect source image $($source.Image)." }

    New-Item -ItemType Directory -Path $script:BackupDirectory -Force | Out-Null
    foreach ($path in @($finalDump, $partialDump, $manifestPath)) {
        if (Test-Path -LiteralPath $path) { throw "Refusing to overwrite existing file: $path" }
    }
    $ownsOutputNames = $true

    $identityBefore = Get-SourceIdentity $source
    $fingerprintBefore = Get-DatabaseFingerprint -Container $source.Id
    if (@($fingerprintBefore.info.role_memberships).Count -gt 0) {
        throw 'Role memberships exist. Test-DatabaseRestore.ps1 does not recreate them; extend it first.'
    }
    $sourceId = $source.Id

    Write-Host "Source: $sourceName ($($source.Id.Substring(0, 12))), image $($source.Image)"
    Write-Host ("Rows before: {0}" -f (Format-TableCounts $fingerprintBefore))

    # Sessions and sign-in throttle rows are ephemeral and security-sensitive: keep their
    # definitions, leave their rows out, so a recovery signs everybody out.
    $excludedTables = @(Get-EphemeralAuthTables $fingerprintBefore | ForEach-Object { "public.$_" })
    $hasUserTable = $null -ne $fingerprintBefore.tables.PSObject.Properties['app_users']
    $dumpArguments = @('exec', $source.Id, 'pg_dump', '-U', $script:DatabaseAdmin, '-d', $script:DatabaseName,
        '-w', '--format=custom', '--file', $containerTemp)
    foreach ($table in $excludedTables) { $dumpArguments += "--exclude-table-data=$table" }
    if ($excludedTables.Count -gt 0) { Write-Host "Data excluded from the dump: $($excludedTables -join ', ')" }
    if ($hasUserTable) { Write-Host 'WARNING: this dump contains password hashes (app_users). Keep it private and off Git.' -ForegroundColor Yellow }

    $dumpTimer = [Diagnostics.Stopwatch]::StartNew()
    $null = Invoke-Docker -Arguments $dumpArguments
    $dumpTimer.Stop()

    $pgDumpVersion = (Invoke-Docker -Arguments @('exec', $source.Id, 'pg_dump', '--version')).StdOut.Trim()
    $toc = Invoke-Docker -Arguments @('exec', $source.Id, 'pg_restore', '--list', $containerTemp)
    $tocEntries = @($toc.StdOut -split "`n" | Where-Object { $_.Trim() -and -not $_.StartsWith(';') }).Count
    if ($tocEntries -lt 1) { throw 'pg_restore --list found no entries in the new dump.' }
    $containerHash = ((Invoke-Docker -Arguments @('exec', $source.Id, 'sha256sum', $containerTemp)).StdOut.Trim() -split '\s+')[0].ToLowerInvariant()

    $null = Invoke-Docker -Arguments @('cp', "$($source.Id):$containerTemp", $partialDump)
    $hostHash = Get-FileSha256 $partialDump
    if ($hostHash -ne $containerHash) { throw "Copied file checksum $hostHash differs from the in-container checksum $containerHash." }
    $size = (Get-Item -LiteralPath $partialDump).Length
    if ($size -lt 1) { throw 'The copied dump is empty.' }
    Move-Item -LiteralPath $partialDump -Destination $finalDump
    $dumpPublished = $true

    $identityAfter = Get-SourceIdentity (Get-SourceContainer)
    $fingerprintAfter = Get-DatabaseFingerprint -Container $sourceId
    $problems = @(Compare-SourceIdentity $identityBefore $identityAfter) + @(Compare-Fingerprint $fingerprintBefore $fingerprintAfter)
    if ($problems.Count -gt 0) {
        throw ("The source changed while the backup ran, so this backup is rejected and removed. Stop writes and retry. Differences: " + ($problems -join ' | '))
    }

    $roles = @($fingerprintBefore.info.roles)
    $limitations = @(
        'Roles, passwords, pg_hba.conf, server settings, and the database-level ACL are not in the dump; the manifest records role names and attributes only.',
        'Restoring recreates data, schema, owners, and table/column/sequence/schema privileges, but not login credentials.'
    )
    if ($excludedTables.Count -gt 0) {
        $limitations += "Rows of $($excludedTables -join ', ') are not in the dump: a restore signs every user out, clears sign-in lockouts, and clears in-flight OIDC flows."
    }
    if (@($roles | Where-Object { $_.name -eq 'inventory_analytics' }).Count -gt 0) {
        $limitations += 'Role settings (login right, password, connection limit, statement_timeout, read-only default, search_path) are not in the dump: re-run scripts/Set-AnalyticsAccess.ps1 -Enable after a recovery.'
    }
    $manifest = [ordered]@{
        manifestVersion = 1
        createdUtc      = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        scriptRevision  = Get-ScriptRevision
        dump            = [ordered]@{
            fileName   = "$baseName.dump"
            format     = 'pg_dump custom (-Fc), no role passwords'
            sizeBytes  = $size
            sha256     = $hostHash
            tocEntries = $tocEntries
        }
        source          = [ordered]@{
            composeProject = $script:SourceComposeProject
            service        = $script:SourceComposeService
            containerId    = $identityBefore.containerId
            containerName  = $identityBefore.containerName
            startedAt      = $identityBefore.startedAt
            imageTag       = [string]$source.Config.Image
            imageId        = $identityBefore.imageId
            imageRepoDigests = @($image.RepoDigests)
            serverVersion  = [string]$fingerprintBefore.info.server_version
            pgDumpVersion  = $pgDumpVersion
            database       = $script:DatabaseName
            volumeName     = $identityBefore.volumeName
            volumeCreatedAt = $identityBefore.volumeCreatedAt
            sessionTimezone = [string]$fingerprintBefore.info.session_timezone
            databaseAcl    = [string]$fingerprintBefore.info.database_acl
        }
        roles           = $roles
        consistency     = [ordered]@{
            method                    = 'pg_dump single snapshot; source identity and fingerprint compared before and after, backup rejected on any difference'
            sourceUnchangedDuringRun  = $true
            note                      = 'Matching fingerprints are empirical evidence, not a concurrency guarantee. Do not write to the database during a backup.'
        }
        sourceFingerprint = $fingerprintBefore
        durations         = [ordered]@{ pgDumpSeconds = [math]::Round($dumpTimer.Elapsed.TotalSeconds, 2) }
        limitations       = $limitations
    }
    # New keys only when the matching tables exist, so a backup of an older schema keeps its old manifest shape.
    if ($excludedTables.Count -gt 0) { $manifest.dump.dataExcludedTables = $excludedTables }
    if ($hasUserTable) { $manifest.dump.containsPasswordHashes = $true }
    $manifest.durations.totalSeconds = [math]::Round($totalTimer.Elapsed.TotalSeconds, 2)
    Write-Utf8File -Path $manifestPath -Text ($manifest | ConvertTo-Json -Depth 12)
    $completed = $true

    foreach ($path in @($finalDump, $manifestPath)) { (Get-Item -LiteralPath $path).IsReadOnly = $true }
    Write-Host ''
    Write-Host 'Backup complete.'
    Write-Host "  Dump:     $finalDump"
    Write-Host "  Manifest: $manifestPath"
    Write-Host "  Size:     $size bytes; SHA-256 $hostHash"
    Write-Host "  TOC:      $tocEntries entries; $pgDumpVersion"
    Write-Host ("  Duration: pg_dump {0:N2}s, total {1:N2}s" -f $dumpTimer.Elapsed.TotalSeconds, $totalTimer.Elapsed.TotalSeconds)
    Write-Host '  Source unchanged during run (identity and fingerprint equal before/after).'
    $nextHint = 'scripts/Test-DatabaseRestore.ps1'
    if ($script:SourceComposeProject -ne 'cloud-inventory') { $nextHint += " -ProjectName $script:SourceComposeProject" }
    Write-Host "  Next: run $nextHint -BackupPath `"$finalDump`" to prove this backup restores."
}
catch {
    Write-Host "BACKUP FAILED: $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    # Remove only files created by this run (unique names); never touch earlier backups.
    if ($sourceId) {
        $cleanup = Invoke-Docker -AllowFailure -Arguments @('exec', $sourceId, 'rm', '-f', '--', $containerTemp)
        if ($cleanup.ExitCode -ne 0) { Write-Host "WARNING: could not remove $containerTemp in the source container: $($cleanup.StdErr)" -ForegroundColor Yellow }
    }
    if ($ownsOutputNames -and -not $completed) {
        foreach ($path in @($partialDump, $finalDump, $manifestPath)) {
            if ((Split-Path $path -Leaf).StartsWith($baseName) -and (Test-Path -LiteralPath $path)) {
                Remove-Item -LiteralPath $path -Force
            }
        }
    }
}
if (-not $completed) { exit 1 }
exit 0
