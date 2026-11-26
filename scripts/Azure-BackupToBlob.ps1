<#
.SYNOPSIS
Creates a verified logical PostgreSQL 17 backup of Stockroom on Azure Database for
PostgreSQL Flexible Server and uploads the dump + manifest pair to private Azure Blob Storage.

.DESCRIPTION
Read-only against the PostgreSQL database; nothing in the database is modified.

Workflow:
  1. Connect to Azure PostgreSQL Flexible Server with strict TLS (verify-full default)
     and verify TLS status via pg_stat_ssl.
  2. Capture a BEFORE fingerprint using scripts/sql/database-fingerprint.sql.
  3. Run `pg_dump -Fc` to a local temporary file, excluding DATA ONLY for
     public.auth_sessions and public.auth_login_throttle (definitions stay).
  4. Capture an AFTER fingerprint and compare before vs after. If any table, invariant,
     sequence, or schema entry changed during the backup window, reject the dump (and
     retry up to -MaxAttempts if requested).
  5. Validate the archive table of contents with `pg_restore --list`.
  6. Generate `stockroom-<utc-timestamp>-<short-id>.dump` and
     `stockroom-<utc-timestamp>-<short-id>.manifest.json` (run ID, UTC timestamp, host,
     database, byte length, SHA-256, schema version, migration checksums, counts/totals,
     TLS metadata, and full fingerprint JSON).
  7. Upload the DUMP blob FIRST and the MANIFEST blob LAST using Azure CLI
     (`az storage blob upload --auth-mode login` by default; optional -SasToken fallback).
     A backup is considered complete ONLY after manifest upload succeeds.
  8. Remove temporary local files unless -KeepLocalCopy is specified.

Security note: public.app_users rows (including Argon2id password hashes) ARE inside
the dump file. Keep the target Blob container private with RBAC access only. The
manifest never contains password hashes or credentials.

Exit code: 0 success, 1 any failure (stderr).

.PARAMETER DbHost
Azure Database for PostgreSQL Flexible Server FQDN.

.PARAMETER DbName
Source database name. Default: inventory.

.PARAMETER Port
PostgreSQL TCP port. Default: 5432.

.PARAMETER AdminUser
Flexible Server administrator username.

.PARAMETER AdminPassword
Administrator password as SecureString. Falls back to AZURE_PG_ADMIN_PASSWORD or hidden prompt.

.PARAMETER SslMode
libpq SSL mode. Default: verify-full.

.PARAMETER SslRootCert
Optional path to a root CA bundle (or 'system').

.PARAMETER StorageAccountName
Target Azure Storage account name (3-24 lowercase letters/digits).

.PARAMETER ContainerName
Target private Azure Blob Storage container name.

.PARAMETER BlobPrefix
Optional virtual directory prefix inside the container (e.g. 'prod' or 'daily').

.PARAMETER SasToken
Optional SAS token (SecureString) fallback when Entra ID / RBAC (--auth-mode login) is not used.
Passed via AZURE_STORAGE_SAS_TOKEN environment variable, never on the command line.

.PARAMETER MaxAttempts
Maximum attempts if the source database changes during the quiet backup window. Default: 1.

.PARAMETER KeepLocalCopy
Keep the verified dump and manifest locally under -LocalBackupDirectory after upload.

.PARAMETER LocalBackupDirectory
Destination folder when -KeepLocalCopy is set. Default: backups/azure in the repository.

.PARAMETER ClientMode
PostgreSQL client resolution mode: Auto, Native, or Docker.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Azure-BackupToBlob.ps1 -DbHost stockroom-pg.postgres.database.azure.com -AdminUser stockroomadmin -StorageAccountName ststockroombackups -ContainerName postgres-backups
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$DbHost,
    [string]$DbName = 'inventory',
    [int]$Port = 5432,
    [Parameter(Mandatory)][string]$AdminUser,
    [securestring]$AdminPassword,
    [ValidateSet('disable', 'allow', 'prefer', 'require', 'verify-ca', 'verify-full')][string]$SslMode = 'verify-full',
    [string]$SslRootCert = '',
    [Parameter(Mandatory)][string]$StorageAccountName,
    [Parameter(Mandatory)][string]$ContainerName,
    [string]$BlobPrefix = '',
    [securestring]$SasToken,
    [ValidateRange(1, 5)][int]$MaxAttempts = 1,
    [switch]$KeepLocalCopy,
    [string]$LocalBackupDirectory,
    [ValidateSet('Auto', 'Native', 'Docker')][string]$ClientMode = 'Auto'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'Azure-Postgres.Common.ps1')

function Get-AppliedMigrationLedger {
    param([Parameter(Mandatory)]$Connection, [Parameter(Mandatory)]$Fingerprint)
    if ($null -eq $Fingerprint.tables.PSObject.Properties['schema_migrations']) {
        return [pscustomobject]@{ SchemaVersion = 0; Migrations = @() }
    }
    $sql = @"
SELECT coalesce(
    jsonb_agg(jsonb_build_object('version', version, 'name', name, 'checksum', checksum) ORDER BY version),
    '[]'::jsonb
)::text
FROM public.schema_migrations;
"@
    $res = Invoke-AzurePsql -Connection $Connection -Sql $sql -ReadOnly
    $jsonLine = @($res.StdOut -split "`n" | Where-Object { $_.TrimStart().StartsWith('[') }) | Select-Object -Last 1
    if (-not $jsonLine) { return [pscustomobject]@{ SchemaVersion = 0; Migrations = @() } }
    $items = @($jsonLine | ConvertFrom-Json)
    $maxVer = 0
    foreach ($m in $items) {
        if ([int]$m.version -gt $maxVer) { $maxVer = [int]$m.version }
    }
    return [pscustomobject]@{ SchemaVersion = $maxVer; Migrations = $items }
}

function Get-OptionalTableRowCount {
    param([Parameter(Mandatory)]$Fingerprint, [Parameter(Mandatory)][string]$TableName)
    $prop = $Fingerprint.tables.PSObject.Properties[$TableName]
    if ($null -eq $prop) { return $null }
    return [int64]$prop.Value.rows
}

$totalTimer = [Diagnostics.Stopwatch]::StartNew()
$adminPlain = $null
$blobAuth = $null
$workDir = $null
$completed = $false
$dumpUploaded = $false
$manifestUploaded = $false
$finalDumpPath = $null
$finalManifestPath = $null
$dumpBlobName = $null
$manifestBlobName = $null

try {
    Assert-AzurePgHost -DbHost $DbHost
    Assert-AzurePgPort -Port $Port
    Assert-AzurePgIdentifier -Value $DbName -ParameterName 'DbName' -AllowUpperAndHyphen
    Assert-AzurePgIdentifier -Value $AdminUser -ParameterName 'AdminUser' -AllowUpperAndHyphen
    Assert-AzureSslMode -SslMode $SslMode
    Assert-AzureStorageAccountName -StorageAccountName $StorageAccountName
    Assert-AzureContainerName -ContainerName $ContainerName
    $normalizedPrefix = Format-AzureBlobPrefix -Prefix $BlobPrefix

    # Verify Azure CLI and auth context before doing database work.
    $null = Resolve-AzCli
    $blobAuth = Get-AzureBlobAuthContext -SasToken $SasToken

    $adminPlain = Resolve-AzureSecret -SecureValue $AdminPassword -EnvVarName 'AZURE_PG_ADMIN_PASSWORD' -PromptLabel "PostgreSQL admin password for $AdminUser@$DbHost"
    $conn = New-AzurePgConnection `
        -DbHost $DbHost `
        -Port $Port `
        -DbName $DbName `
        -User $AdminUser `
        -Password $adminPlain `
        -SslMode $SslMode `
        -SslRootCert $SslRootCert `
        -ClientMode $ClientMode `
        -ApplicationName 'stockroom-azure-backup'

    $pgDumpVersion = Get-AzurePgClientVersion -Tool 'pg_dump' -ClientMode $ClientMode
    $tls = Get-AzureTlsStatus -Connection $conn
    if ($SslMode -in @('require', 'verify-ca', 'verify-full') -and -not $tls.Ssl) {
        throw "Expected TLS connection for -SslMode $SslMode, but pg_stat_ssl reported ssl=false."
    }
    Write-Host "Source:  ${DbHost}:${Port}/${DbName} (admin=$AdminUser, tls=$($tls.Ssl) $($tls.Version) $($tls.Cipher))"
    Write-Host "Client:  $pgDumpVersion"
    Write-Host "Storage: https://${StorageAccountName}.blob.core.windows.net/${ContainerName}/${normalizedPrefix} (auth=$($blobAuth.Mode))"

    $workDir = Join-Path ([IO.Path]::GetTempPath()) ("stockroom-azure-backup-" + (New-AzureRunSuffix))
    New-Item -ItemType Directory -Path $workDir -Force | Out-Null

    $attemptSucceeded = $false
    $suffix = $null
    $baseName = $null
    $tempDumpPath = $null
    $tempManifestPath = $null
    $fingerprintBefore = $null
    $excludedTables = @()
    $sizeBytes = 0
    $dumpSha256 = ''
    $tocEntries = 0
    $dumpSeconds = 0.0
    $ledger = $null

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        $suffix = New-AzureRunSuffix
        $baseName = "stockroom-$suffix"
        $tempDumpPath = Join-Path $workDir "$baseName.dump"
        $tempManifestPath = Join-Path $workDir "$baseName.manifest.json"
        if ($MaxAttempts -gt 1) { Write-Host "Attempt $attempt of $MaxAttempts ($baseName)..." }

        $fingerprintBefore = Get-AzureDatabaseFingerprint -Connection $conn
        Write-Host ("Rows before: {0}" -f (Format-AzureTableCounts -Fingerprint $fingerprintBefore))

        $excludedTables = @(Get-AzureEphemeralAuthTables -Fingerprint $fingerprintBefore | ForEach-Object { "public.$_" })
        $hasUserTable = $null -ne $fingerprintBefore.tables.PSObject.Properties['app_users']
        if ($excludedTables.Count -gt 0) {
            Write-Host "Data excluded from dump (definitions kept): $($excludedTables -join ', ')"
        }
        if ($hasUserTable) {
            Write-Host 'NOTE: dump contains public.app_users password hashes. Target Blob container must remain private.' -ForegroundColor Yellow
        }

        $dumpTimer = [Diagnostics.Stopwatch]::StartNew()
        $null = Invoke-AzurePgDump -Connection $conn -OutputFile $tempDumpPath -ExcludeTableData $excludedTables
        $dumpTimer.Stop()
        $dumpSeconds = [math]::Round($dumpTimer.Elapsed.TotalSeconds, 2)

        $fingerprintAfter = Get-AzureDatabaseFingerprint -Connection $conn
        $differences = @(Compare-AzureFingerprint -Expected $fingerprintBefore -Actual $fingerprintAfter)
        if ($differences.Count -gt 0) {
            if (Test-Path -LiteralPath $tempDumpPath) { Remove-Item -LiteralPath $tempDumpPath -Force }
            $diffText = $differences -join ' | '
            if ($attempt -lt $MaxAttempts) {
                Write-Host "WARNING: database changed during attempt $attempt ($diffText). Retrying..." -ForegroundColor Yellow
                Start-Sleep -Seconds 2
                continue
            }
            throw "Source database changed during the quiet backup window; backup rejected. Stop writes and retry. Differences: $diffText"
        }

        $toc = Invoke-AzurePgRestore -ListOnly -DumpFile $tempDumpPath -ClientMode $ClientMode
        $tocEntries = @($toc.StdOut -split "`n" | Where-Object { $_.Trim() -and -not $_.StartsWith(';') }).Count
        if ($tocEntries -lt 1) {
            throw 'pg_restore --list found no entries in the generated dump.'
        }

        $sizeBytes = (Get-Item -LiteralPath $tempDumpPath).Length
        if ($sizeBytes -lt 1) { throw 'Generated dump file is empty.' }
        $dumpSha256 = Get-AzureFileSha256 -Path $tempDumpPath
        $ledger = Get-AppliedMigrationLedger -Connection $conn -Fingerprint $fingerprintBefore
        $attemptSucceeded = $true
        break
    }

    if (-not $attemptSucceeded) {
        throw 'Backup did not complete within the configured retry attempts.'
    }

    $dumpBlobName = "${normalizedPrefix}${baseName}.dump"
    $manifestBlobName = "${normalizedPrefix}${baseName}.manifest.json"

    $summary = [ordered]@{
        itemsCount           = Get-OptionalTableRowCount -Fingerprint $fingerprintBefore -TableName 'items'
        stockMovementsCount  = Get-OptionalTableRowCount -Fingerprint $fingerprintBefore -TableName 'stock_movements'
        appUsersCount        = Get-OptionalTableRowCount -Fingerprint $fingerprintBefore -TableName 'app_users'
        itemsTotalQuantity   = [int64]$fingerprintBefore.invariants.items_total_quantity
        movementsTotalChange = [int64]$fingerprintBefore.invariants.movements_total_change
        reconciliationErrors = [int64]$fingerprintBefore.invariants.items_where_quantity_differs_from_movement_sum
    }

    $limitations = @(
        'Roles, passwords, server parameters, and database-level ACLs are not included in a pg_dump custom archive.',
        'Restore drills recreate an isolated database and reuse server-level roles (inventory_app, inventory_analytics).'
    )
    if ($excludedTables.Count -gt 0) {
        $limitations += "Rows of $($excludedTables -join ', ') are excluded from the dump: recovery signs all users out, clears login lockouts, and clears in-flight OIDC flows."
    }

    $manifest = [ordered]@{
        manifestVersion   = 1
        runId             = $suffix
        backupName        = $baseName
        createdUtc        = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        scriptRevision    = Get-AzureScriptRevision
        schemaVersion     = $ledger.SchemaVersion
        migrations        = @($ledger.Migrations)
        summary           = $summary
        dump              = [ordered]@{
            fileName               = "$baseName.dump"
            blobName               = $dumpBlobName
            format                 = 'pg_dump custom (-Fc), no role passwords'
            sizeBytes              = $sizeBytes
            sha256                 = $dumpSha256
            tocEntries             = $tocEntries
            dataExcludedTables     = @($excludedTables)
            containsPasswordHashes = ($null -ne $fingerprintBefore.tables.PSObject.Properties['app_users'])
        }
        source            = [ordered]@{
            host            = $DbHost
            port            = $Port
            database        = $DbName
            adminUser       = $AdminUser
            serverVersion   = [string]$fingerprintBefore.info.server_version
            pgDumpVersion   = $pgDumpVersion
            sessionTimezone = [string]$fingerprintBefore.info.session_timezone
            databaseAcl     = [string]$fingerprintBefore.info.database_acl
            tls             = [ordered]@{
                ssl     = $tls.Ssl
                sslMode = $tls.SslMode
                version = $tls.Version
                cipher  = $tls.Cipher
                bits    = $tls.Bits
            }
        }
        storage           = [ordered]@{
            accountName      = $StorageAccountName
            containerName    = $ContainerName
            dumpBlobName     = $dumpBlobName
            manifestBlobName = $manifestBlobName
            authMode         = $blobAuth.Mode
        }
        roles             = @($fingerprintBefore.info.roles)
        consistency       = [ordered]@{
            method                   = 'pg_dump single snapshot; database-fingerprint.sql compared before and after, rejected on any difference'
            sourceUnchangedDuringRun = $true
        }
        sourceFingerprint = $fingerprintBefore
        durations         = [ordered]@{
            pgDumpSeconds = $dumpSeconds
        }
        limitations       = $limitations
    }

    Write-AzureUtf8File -Path $tempManifestPath -Text ($manifest | ConvertTo-Json -Depth 14)

    # Upload DUMP blob FIRST, then MANIFEST blob LAST so any consumer listing *.manifest.json
    # sees only complete, verified backup pairs.
    $uploadTimer = [Diagnostics.Stopwatch]::StartNew()
    Write-Host "Uploading dump blob FIRST: $dumpBlobName ($sizeBytes bytes)..."
    $dumpUploadArgs = @(
        'storage', 'blob', 'upload',
        '--account-name', $StorageAccountName,
        '--container-name', $ContainerName,
        '--name', $dumpBlobName,
        '--file', $tempDumpPath,
        '--overwrite', 'false',
        '--no-progress',
        '--output', 'json'
    ) + $blobAuth.AuthArgs
    $null = Invoke-AzCli -Arguments $dumpUploadArgs -Environment $blobAuth.Environment -Redact $blobAuth.Redact
    $dumpUploaded = $true

    $uploadTimer.Stop()
    $manifest.durations.dumpUploadSeconds = [math]::Round($uploadTimer.Elapsed.TotalSeconds, 2)
    $manifest.durations.totalSeconds = [math]::Round($totalTimer.Elapsed.TotalSeconds, 2)
    Write-AzureUtf8File -Path $tempManifestPath -Text ($manifest | ConvertTo-Json -Depth 14)

    Write-Host "Uploading manifest blob LAST: $manifestBlobName..."
    $manifestUploadArgs = @(
        'storage', 'blob', 'upload',
        '--account-name', $StorageAccountName,
        '--container-name', $ContainerName,
        '--name', $manifestBlobName,
        '--file', $tempManifestPath,
        '--content-type', 'application/json',
        '--overwrite', 'false',
        '--no-progress',
        '--output', 'json'
    ) + $blobAuth.AuthArgs
    $null = Invoke-AzCli -Arguments $manifestUploadArgs -Environment $blobAuth.Environment -Redact $blobAuth.Redact
    $manifestUploaded = $true

    if ($KeepLocalCopy) {
        if (-not $LocalBackupDirectory) {
            $LocalBackupDirectory = Join-Path (Join-Path $script:AzureRepoRoot 'backups') 'azure'
        }
        New-Item -ItemType Directory -Path $LocalBackupDirectory -Force | Out-Null
        $finalDumpPath = Join-Path $LocalBackupDirectory "$baseName.dump"
        $finalManifestPath = Join-Path $LocalBackupDirectory "$baseName.manifest.json"
        Move-Item -LiteralPath $tempDumpPath -Destination $finalDumpPath
        Move-Item -LiteralPath $tempManifestPath -Destination $finalManifestPath
        foreach ($kept in @($finalDumpPath, $finalManifestPath)) { (Get-Item -LiteralPath $kept).IsReadOnly = $true }
    }

    $completed = $true
    $totalTimer.Stop()

    Write-Host ''
    Write-Host 'AZURE BACKUP COMPLETE' -ForegroundColor Green
    Write-Host "  BackupName:    $baseName"
    Write-Host "  DumpBlob:      $dumpBlobName ($sizeBytes bytes)"
    Write-Host "  ManifestBlob:  $manifestBlobName"
    Write-Host "  SHA-256:       $dumpSha256"
    Write-Host "  SchemaVersion: $($ledger.SchemaVersion) | TOC entries: $tocEntries"
    Write-Host ("  Counts:        items={0}, stock_movements={1}, app_users={2}, total_qty={3}, movement_sum={4}" -f `
        $summary.itemsCount, $summary.stockMovementsCount, $summary.appUsersCount, $summary.itemsTotalQuantity, $summary.movementsTotalChange)
    Write-Host ("  Duration:      pg_dump {0:N2}s, total {1:N2}s" -f $dumpSeconds, $totalTimer.Elapsed.TotalSeconds)
    if ($KeepLocalCopy) {
        Write-Host "  LocalCopy:     $finalDumpPath"
    }
}
catch {
    $msg = $_.Exception.Message
    if (-not [string]::IsNullOrEmpty($adminPlain)) { $msg = $msg.Replace($adminPlain, '***') }
    if ($null -ne $blobAuth) {
        foreach ($s in $blobAuth.Redact) { if (-not [string]::IsNullOrEmpty($s)) { $msg = $msg.Replace($s, '***') } }
    }
    [Console]::Error.WriteLine("BACKUP FAILED: $msg")
    if ($dumpUploaded -and -not $manifestUploaded) {
        [Console]::Error.WriteLine("NOTE: dump blob '$dumpBlobName' uploaded, but manifest '$manifestBlobName' did not. Restore drills ignore incomplete pairs without a manifest.")
    }
}
finally {
    if ($workDir -and (Test-Path -LiteralPath $workDir)) {
        try { Remove-Item -LiteralPath $workDir -Recurse -Force }
        catch { Write-Host "WARNING: could not remove temporary directory ${workDir}: $($_.Exception.Message)" -ForegroundColor Yellow }
    }
}

if (-not $completed) { exit 1 }
exit 0
