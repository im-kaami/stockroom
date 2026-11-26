<#
.SYNOPSIS
Runs an automated, isolated restore drill against Azure Database for PostgreSQL 17
Flexible Server using a verified backup pair downloaded from private Azure Blob Storage.

.DESCRIPTION
Never restores into or modifies the production database (`inventory`).

Steps:
  1. Download the requested backup pair (-BackupName) or the latest completed
     `*.manifest.json` pair from private Azure Blob Storage into a fresh temporary
     directory (`az storage blob download --auth-mode login` by default).
  2. Verify downloaded dump byte length and SHA-256 against the manifest BEFORE
     connecting to PostgreSQL. Reject immediately on any mismatch.
  3. Connect to PostgreSQL over strict TLS (`verify-full` default), verify `pg_stat_ssl`,
     and create an isolated drill database `inventory_drill_<random>` (UTF8, owned by
     -AdminUser).
  4. Verify connected host and exact drill database name before restoring (refusing to
     ever target `inventory`, -DbName, or `postgres`).
  5. Run `pg_restore --exit-on-error --single-transaction -d <drill-db>` preserving
     ownership and grants while reusing existing server roles (`inventory_app`,
     `inventory_analytics`), then explicitly apply and verify database-level CONNECT
     and schema grants matching production.
  6. Fingerprint the restored database with `scripts/sql/database-fingerprint.sql` and
     compare against the manifest:
       - matching item, stock_movement, and app_user row counts and SHA-256 hashes
       - matching total quantity and movement sum
       - zero per-item quantity/movement reconciliation failures
       - matching schema_migrations ledger and migration checksums
       - empty public.auth_sessions and public.auth_login_throttle tables (0 rows)
  7. Run both permitted and denied permission probes for `inventory_app`,
     `inventory_analytics`, and the admin `app_users` immutability trigger (SQLSTATE
     23001), all inside rolled-back transactions, using real role credentials when
     provided or authorized `SET LOCAL ROLE` (with automatic temporary PG 17 SET option
     grant/revoke when needed), then verify the drill database is unchanged afterwards.
  8. Write a sanitized JSON drill report (RTO seconds, counts, totals, probes, TLS
     status; NEVER password hashes or secrets) and ALWAYS drop ONLY this run's
     `inventory_drill_<random>` database in a `finally` block.

Exit code: 0 all checks passed, 1 any check failed.

.PARAMETER DbHost
Azure Database for PostgreSQL Flexible Server FQDN.

.PARAMETER DbName
Production database name (used only as a refusal safety guard; NEVER modified). Default: inventory.

.PARAMETER Port
PostgreSQL TCP port. Default: 5432.

.PARAMETER AdminUser
Flexible Server administrator username.

.PARAMETER AdminPassword
Administrator password as SecureString. Falls back to AZURE_PG_ADMIN_PASSWORD or hidden prompt.

.PARAMETER AppUser
Application role name to verify. Default: inventory_app.

.PARAMETER AppPassword
Optional application role password (SecureString or env AZURE_PG_APP_PASSWORD). When provided,
inventory_app probes connect with real role credentials; otherwise they run via SET LOCAL ROLE.

.PARAMETER AnalyticsRole
Analytics role name to verify. Default: inventory_analytics.

.PARAMETER AnalyticsPassword
Optional analytics role password (SecureString). When provided and the role has LOGIN,
inventory_analytics probes connect with real credentials; otherwise via SET LOCAL ROLE.

.PARAMETER SslMode
libpq SSL mode. Default: verify-full.

.PARAMETER SslRootCert
Optional path to a root CA bundle (or 'system').

.PARAMETER StorageAccountName
Azure Storage account name hosting the private backup container.

.PARAMETER ContainerName
Private Azure Blob Storage container name.

.PARAMETER BlobPrefix
Optional virtual directory prefix inside the container.

.PARAMETER BackupName
Optional specific backup name (e.g. `stockroom-20261121T080000Z-a1b2c3d4`, or `.manifest.json` / `.dump`).
When omitted, selects the latest completed `*.manifest.json` pair in the container.

.PARAMETER SasToken
Optional SAS token (SecureString) fallback when Entra ID / RBAC (--auth-mode login) is not used.

.PARAMETER ReportDirectory
Directory where the sanitized JSON drill report is saved. Default: backups/azure-drills in repo root.

.PARAMETER ClientMode
PostgreSQL client resolution mode: Auto, Native, or Docker.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Azure-RestoreDrill.ps1 -DbHost stockroom-pg.postgres.database.azure.com -AdminUser stockroomadmin -StorageAccountName ststockroombackups -ContainerName postgres-backups
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$DbHost,
    [string]$DbName = 'inventory',
    [int]$Port = 5432,
    [Parameter(Mandatory)][string]$AdminUser,
    [securestring]$AdminPassword,
    [string]$AppUser = 'inventory_app',
    [securestring]$AppPassword,
    [string]$AnalyticsRole = 'inventory_analytics',
    [securestring]$AnalyticsPassword,
    [ValidateSet('disable', 'allow', 'prefer', 'require', 'verify-ca', 'verify-full')][string]$SslMode = 'verify-full',
    [string]$SslRootCert = '',
    [Parameter(Mandatory)][string]$StorageAccountName,
    [Parameter(Mandatory)][string]$ContainerName,
    [string]$BlobPrefix = '',
    [string]$BackupName = '',
    [securestring]$SasToken,
    [string]$ReportDirectory,
    [ValidateSet('Auto', 'Native', 'Docker')][string]$ClientMode = 'Auto'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'Azure-Postgres.Common.ps1')

$totalTimer = [Diagnostics.Stopwatch]::StartNew()
$suffix = New-AzureRunSuffix
$shortRandom = [guid]::NewGuid().ToString('N').Substring(0, 10).ToLowerInvariant()
$drillDbName = "inventory_drill_$shortRandom"

if (-not $ReportDirectory) {
    $ReportDirectory = Join-Path (Join-Path $script:AzureRepoRoot 'backups') 'azure-drills'
}
$reportPath = Join-Path $ReportDirectory "azure-restore-drill-$suffix.json"
$tempDirectory = Join-Path ([IO.Path]::GetTempPath()) "stockroom-azure-drill-$suffix"

$report = [ordered]@{
    runId      = $suffix
    startedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
    status     = 'FAILED'
}
$failures = New-Object System.Collections.Generic.List[string]
$adminPlain = $null
$appPlain = $null
$analyticsPlain = $null
$blobAuth = $null
$maintConn = $null
$drillConn = $null
$drillDbCreated = $false
$drillDbDropped = $false
$tempSetGrants = New-Object Collections.Generic.List[object]

function Add-DrillCheck {
    param([string]$Name, [bool]$Passed, [string]$Detail = '')
    $mark = if ($Passed) { 'PASS' } else { 'FAIL' }
    Write-Host ("  [{0}] {1}{2}" -f $mark, $Name, $(if ($Detail) { " - $Detail" } else { '' }))
    if (-not $Passed) { $failures.Add("$Name $Detail".Trim()) }
}

function Assert-SafeDrillDatabaseName {
    param([Parameter(Mandatory)][string]$Candidate, [Parameter(Mandatory)][string]$ProtectedProdDb)
    if ($Candidate -cnotmatch '\Ainventory_drill_[a-f0-9]{8,12}\z') {
        throw "Safety guard refused database name '$Candidate': does not match isolated drill pattern inventory_drill_<hex>."
    }
    if ($Candidate -ieq 'inventory' -or $Candidate -ieq $ProtectedProdDb -or $Candidate -ieq 'postgres' -or $Candidate -ieq 'template0' -or $Candidate -ieq 'template1') {
        throw "Safety guard refused protected database '$Candidate'."
    }
}

function Resolve-BackupBlobs {
    param(
        [string]$RequestedName,
        [string]$NormalizedPrefix,
        $AuthContext
    )
    if (-not [string]::IsNullOrWhiteSpace($RequestedName)) {
        $clean = $RequestedName.Trim().Replace('\', '/').TrimStart('/')
        $cleanBase = $clean -replace '\.manifest\.json$', '' -replace '\.dump$', ''
        if ($NormalizedPrefix -and -not $cleanBase.StartsWith($NormalizedPrefix)) {
            $cleanBase = "$NormalizedPrefix$cleanBase"
        }
        return [pscustomobject]@{
            ManifestBlob = "$cleanBase.manifest.json"
            DumpBlob     = "$cleanBase.dump"
            BackupName   = ($cleanBase -split '/')[-1]
        }
    }

    $listArgs = @(
        'storage', 'blob', 'list',
        '--account-name', $StorageAccountName,
        '--container-name', $ContainerName,
        '--output', 'json'
    ) + $AuthContext.AuthArgs
    if ($NormalizedPrefix) { $listArgs += @('--prefix', $NormalizedPrefix) }
    $listRes = Invoke-AzCli -Arguments $listArgs -Environment $AuthContext.Environment -Redact $AuthContext.Redact
    $blobs = @($listRes.StdOut | ConvertFrom-Json)
    $manifests = @($blobs | Where-Object { ([string]$_.name) -match '\.manifest\.json$' } | Sort-Object -Property name -Descending)
    if ($manifests.Count -eq 0) {
        throw "No completed *.manifest.json backups found in container '$ContainerName' (prefix '$NormalizedPrefix'). Run scripts/Azure-BackupToBlob.ps1 first."
    }
    $latestManifest = [string]$manifests[0].name
    $baseBlob = $latestManifest -replace '\.manifest\.json$', ''
    return [pscustomobject]@{
        ManifestBlob = $latestManifest
        DumpBlob     = "$baseBlob.dump"
        BackupName   = ($baseBlob -split '/')[-1]
    }
}

function Ensure-RoleSetOptionForProbe {
    param([Parameter(Mandatory)]$Connection, [Parameter(Mandatory)][string]$TargetRole, [Parameter(Mandatory)][string]$AdminRoleName)
    $checkSql = @"
SELECT json_build_object(
    'has_set', pg_has_role(current_user, '$TargetRole', 'SET'),
    'had_membership', EXISTS (
        SELECT 1
        FROM pg_auth_members am
        JOIN pg_roles g ON g.oid = am.roleid
        JOIN pg_roles m ON m.oid = am.member
        WHERE g.rolname = '$TargetRole' AND m.rolname = current_user
    )
)::text;
"@
    $res = Invoke-AzurePsql -Connection $Connection -Sql $checkSql -ReadOnly
    $line = @($res.StdOut -split "`n" | Where-Object { $_.TrimStart().StartsWith('{') }) | Select-Object -Last 1
    $info = $line | ConvertFrom-Json
    if ([bool]$info.has_set) { return $true }

    # On PostgreSQL 16/17 non-superuser servers (Azure Flexible Server), CREATEROLE grants ADMIN OPTION
    # without SET OPTION by default. Temporarily grant SET TRUE (INHERIT FALSE) and revert in finally.
    $grantSql = "GRANT `"$TargetRole`" TO `"$AdminRoleName`" WITH INHERIT FALSE, SET TRUE;"
    $grantRes = Invoke-AzurePsql -Connection $Connection -Sql $grantSql -AllowFailure
    if ($grantRes.ExitCode -ne 0) { return $false }
    $tempSetGrants.Add([pscustomobject]@{
        Role          = $TargetRole
        HadMembership = [bool]$info.had_membership
    })
    return $true
}

function Revert-TemporarySetGrants {
    if ($null -eq $maintConn -or $tempSetGrants.Count -eq 0) { return @() }
    $errs = New-Object Collections.Generic.List[string]
    foreach ($entry in $tempSetGrants) {
        $sql = if ($entry.HadMembership) {
            "REVOKE SET OPTION FOR `"$($entry.Role)`" FROM `"$AdminUser`";"
        }
        else {
            "REVOKE `"$($entry.Role)`" FROM `"$AdminUser`";"
        }
        $res = Invoke-AzurePsql -Connection $maintConn -Sql $sql -AllowFailure
        if ($res.ExitCode -ne 0) {
            $errs.Add("could not revert temporary SET grant on $($entry.Role): $($res.StdErr)")
        }
    }
    return @($errs)
}

try {
    Write-Host "Azure Restore Drill $suffix"
    Assert-AzurePgHost -DbHost $DbHost
    Assert-AzurePgPort -Port $Port
    Assert-AzurePgIdentifier -Value $DbName -ParameterName 'DbName' -AllowUpperAndHyphen
    Assert-AzurePgIdentifier -Value $AdminUser -ParameterName 'AdminUser' -AllowUpperAndHyphen
    Assert-AzurePgIdentifier -Value $AppUser -ParameterName 'AppUser'
    Assert-AzurePgIdentifier -Value $AnalyticsRole -ParameterName 'AnalyticsRole'
    Assert-AzureSslMode -SslMode $SslMode
    Assert-AzureStorageAccountName -StorageAccountName $StorageAccountName
    Assert-AzureContainerName -ContainerName $ContainerName
    Assert-SafeDrillDatabaseName -Candidate $drillDbName -ProtectedProdDb $DbName
    $normalizedPrefix = Format-AzureBlobPrefix -Prefix $BlobPrefix

    $null = Resolve-AzCli
    $blobAuth = Get-AzureBlobAuthContext -SasToken $SasToken
    New-Item -ItemType Directory -Path $ReportDirectory -Force | Out-Null
    New-Item -ItemType Directory -Path $tempDirectory -Force | Out-Null

    # ---- 1. Download backup pair from Azure Blob Storage (BEFORE connecting to PostgreSQL) ----
    Write-Host '1. Download backup from Azure Blob Storage and verify integrity (pre-DB)'
    $downloadTimer = [Diagnostics.Stopwatch]::StartNew()
    $targetBlobs = Resolve-BackupBlobs -RequestedName $BackupName -NormalizedPrefix $normalizedPrefix -AuthContext $blobAuth
    $localManifestPath = Join-Path $tempDirectory ($targetBlobs.BackupName + '.manifest.json')
    $localDumpPath = Join-Path $tempDirectory ($targetBlobs.BackupName + '.dump')

    Write-Host "  Manifest blob: $($targetBlobs.ManifestBlob)"
    Write-Host "  Dump blob:     $($targetBlobs.DumpBlob)"

    $dlManifestArgs = @(
        'storage', 'blob', 'download',
        '--account-name', $StorageAccountName,
        '--container-name', $ContainerName,
        '--name', $targetBlobs.ManifestBlob,
        '--file', $localManifestPath,
        '--no-progress',
        '--output', 'json'
    ) + $blobAuth.AuthArgs
    $null = Invoke-AzCli -Arguments $dlManifestArgs -Environment $blobAuth.Environment -Redact $blobAuth.Redact

    $manifest = Get-Content -LiteralPath $localManifestPath -Raw | ConvertFrom-Json
    if ($manifest.manifestVersion -ne 1) {
        throw "Unsupported manifestVersion '$($manifest.manifestVersion)'."
    }
    $manifestDumpBlob = if ($null -ne $manifest.dump.PSObject.Properties['blobName'] -and $manifest.dump.blobName) {
        [string]$manifest.dump.blobName
    }
    else {
        $targetBlobs.DumpBlob
    }
    if ($manifestDumpBlob -ne $targetBlobs.DumpBlob) {
        $targetBlobs.DumpBlob = $manifestDumpBlob
    }

    $dlDumpArgs = @(
        'storage', 'blob', 'download',
        '--account-name', $StorageAccountName,
        '--container-name', $ContainerName,
        '--name', $targetBlobs.DumpBlob,
        '--file', $localDumpPath,
        '--no-progress',
        '--output', 'json'
    ) + $blobAuth.AuthArgs
    $null = Invoke-AzCli -Arguments $dlDumpArgs -Environment $blobAuth.Environment -Redact $blobAuth.Redact
    $downloadTimer.Stop()

    # Pre-connection checksum & byte-length gate: abort before touching PostgreSQL on mismatch.
    Test-AzureBackupIntegrity -DumpPath $localDumpPath -Manifest $manifest
    Add-DrillCheck 'Downloaded dump byte length and SHA-256 match manifest (pre-connection gate)' $true "$($manifest.dump.sizeBytes) bytes, sha256 $($manifest.dump.sha256)"

    $toc = Invoke-AzurePgRestore -ListOnly -DumpFile $localDumpPath -ClientMode $ClientMode
    $tocEntries = @($toc.StdOut -split "`n" | Where-Object { $_.Trim() -and -not $_.StartsWith(';') }).Count
    Add-DrillCheck 'pg_restore --list validates downloaded archive' ($tocEntries -gt 0) "$tocEntries entries"

    $report.backup = [ordered]@{
        name         = $targetBlobs.BackupName
        dumpBlob     = $targetBlobs.DumpBlob
        manifestBlob = $targetBlobs.ManifestBlob
        sizeBytes    = [int64]$manifest.dump.sizeBytes
        sha256       = [string]$manifest.dump.sha256
        createdUtc   = [string]$manifest.createdUtc
        storage      = [ordered]@{
            accountName   = $StorageAccountName
            containerName = $ContainerName
            authMode      = $blobAuth.Mode
        }
    }

    # ---- 2. Connect to PostgreSQL Flexible Server and create isolated drill database ----------
    Write-Host '2. Create isolated drill database on Azure PostgreSQL Flexible Server'
    $adminPlain = Resolve-AzureSecret -SecureValue $AdminPassword -EnvVarName 'AZURE_PG_ADMIN_PASSWORD' -PromptLabel "PostgreSQL admin password for $AdminUser@$DbHost"
    $appPlain = Resolve-AzureSecret -SecureValue $AppPassword -EnvVarName 'AZURE_PG_APP_PASSWORD' -AllowEmpty
    $analyticsPlain = Resolve-AzureSecret -SecureValue $AnalyticsPassword -EnvVarName 'AZURE_PG_ANALYTICS_PASSWORD' -AllowEmpty

    $maintConn = New-AzurePgConnection `
        -DbHost $DbHost `
        -Port $Port `
        -DbName 'postgres' `
        -User $AdminUser `
        -Password $adminPlain `
        -SslMode $SslMode `
        -SslRootCert $SslRootCert `
        -ClientMode $ClientMode `
        -ApplicationName 'stockroom-azure-drill'

    $tls = Get-AzureTlsStatus -Connection $maintConn
    $tlsOk = ($SslMode -notin @('require', 'verify-ca', 'verify-full')) -or $tls.Ssl
    Add-DrillCheck 'PostgreSQL TLS status verified via pg_stat_ssl' $tlsOk "ssl=$($tls.Ssl) mode=$($tls.SslMode) version=$($tls.Version) cipher=$($tls.Cipher) bits=$($tls.Bits)"
    if (-not $tlsOk) { throw "TLS verification failed for -SslMode $SslMode." }

    $serverVersion = (Invoke-AzurePsql -Connection $maintConn -Sql 'SELECT version();' -ReadOnly).StdOut.Trim()
    $roleCheckSql = @"
SELECT json_build_object(
    'app_exists', EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$AppUser'),
    'analytics_exists', EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$AnalyticsRole'),
    'analytics_can_login', coalesce((SELECT rolcanlogin FROM pg_roles WHERE rolname = '$AnalyticsRole'), false)
)::text;
"@
    $roleInfoLine = @((Invoke-AzurePsql -Connection $maintConn -Sql $roleCheckSql -ReadOnly).StdOut -split "`n" | Where-Object { $_.TrimStart().StartsWith('{') }) | Select-Object -Last 1
    $serverRoleInfo = $roleInfoLine | ConvertFrom-Json
    Add-DrillCheck "Server role '$AppUser' exists" ([bool]$serverRoleInfo.app_exists) ''
    $manifestHasAnalytics = ($null -ne $manifest.sourceFingerprint.schema.PSObject.Properties['analytics_objects'])
    if ($manifestHasAnalytics) {
        Add-DrillCheck "Server role '$AnalyticsRole' exists" ([bool]$serverRoleInfo.analytics_exists) ''
    }
    if (-not [bool]$serverRoleInfo.app_exists) {
        throw "Required server role '$AppUser' does not exist on $DbHost."
    }

    $encoding = if ($null -ne $manifest.sourceFingerprint.database.PSObject.Properties['encoding'] -and $manifest.sourceFingerprint.database.encoding) {
        [string]$manifest.sourceFingerprint.database.encoding
    }
    else { 'UTF8' }
    if ($encoding -cnotmatch '\A[A-Za-z0-9_-]{1,32}\z') { throw "Unexpected database encoding in manifest: $encoding" }

    Assert-SafeDrillDatabaseName -Candidate $drillDbName -ProtectedProdDb $DbName
    $null = Invoke-AzurePsql -Connection $maintConn -Sql "CREATE DATABASE `"$drillDbName`" WITH ENCODING '$encoding';"
    $drillDbCreated = $true
    Add-DrillCheck "Created isolated drill database '$drillDbName'" $true "encoding=$encoding owner=$AdminUser"

    $drillConn = Copy-AzurePgConnection -Connection $maintConn -DbName $drillDbName

    # Pre-restore guard: verify exact host and drill DB name; refuse to ever touch production.
    $identityRes = Invoke-AzurePsql -Connection $drillConn -Sql "SELECT current_database() || '|' || current_user || '|' || coalesce(inet_server_addr()::text, 'local');" -ReadOnly
    $idParts = $identityRes.StdOut.Trim().Split('|')
    $connectedDb = $idParts[0]
    $connectedUser = if ($idParts.Count -ge 2) { $idParts[1] } else { '' }
    $connectedAddr = if ($idParts.Count -ge 3) { $idParts[2] } else { '' }
    if ($connectedDb -cne $drillDbName -or $connectedDb -ieq 'inventory' -or $connectedDb -ieq $DbName) {
        throw "Pre-restore safety guard FAILED: connected to '$connectedDb' instead of '$drillDbName'."
    }
    Add-DrillCheck 'Pre-restore target guard verified exact drill database (never production)' $true "host=$DbHost ($connectedAddr) db=$connectedDb user=$connectedUser"

    # ---- 3. Restore archive and apply/verify database-level CONNECT / schema grants -----------
    Write-Host '3. Restore backup into isolated drill database'
    $restoreTimer = [Diagnostics.Stopwatch]::StartNew()
    $restoreRes = Invoke-AzurePgRestore -Connection $drillConn -DumpFile $localDumpPath -ExitOnError -SingleTransaction -AllowFailure
    if ($restoreRes.ExitCode -ne 0) {
        $restoreTimer.Stop()
        Add-DrillCheck 'pg_restore --exit-on-error --single-transaction exited 0' $false ("{0:N2}s; {1}" -f $restoreTimer.Elapsed.TotalSeconds, $restoreRes.StdErr)
        throw 'pg_restore failed; see check above.'
    }

    # Database-level CONNECT grants are not stored in pg_dump -Fc; apply and verify to match production.
    $grantSql = New-Object Text.StringBuilder
    [void]$grantSql.AppendLine("GRANT CONNECT ON DATABASE `"$drillDbName`" TO `"$AppUser`";")
    [void]$grantSql.AppendLine("GRANT USAGE ON SCHEMA public TO `"$AppUser`";")
    if ([bool]$serverRoleInfo.analytics_exists) {
        [void]$grantSql.AppendLine("GRANT CONNECT ON DATABASE `"$drillDbName`" TO `"$AnalyticsRole`";")
    }
    [void]$grantSql.AppendLine(@'
DO $pub$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_namespace n
        CROSS JOIN LATERAL aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) e
        WHERE n.nspname = 'public' AND e.grantee = 0 AND e.privilege_type = 'CREATE'
    ) THEN
        REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    END IF;
END
$pub$;
'@)
    $null = Invoke-AzurePsql -Connection $drillConn -Sql $grantSql.ToString()
    $restoreTimer.Stop()
    $rtoSeconds = [math]::Round($restoreTimer.Elapsed.TotalSeconds, 2)
    Add-DrillCheck 'pg_restore --exit-on-error --single-transaction exited 0' $true ("RTO {0:N2}s" -f $rtoSeconds)

    $grantVerifySql = @"
SELECT json_build_object(
    'app_connect', has_database_privilege('$AppUser', current_database(), 'CONNECT'),
    'app_public_usage', has_schema_privilege('$AppUser', 'public', 'USAGE'),
    'analytics_connect', CASE WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$AnalyticsRole') THEN has_database_privilege('$AnalyticsRole', current_database(), 'CONNECT') ELSE true END,
    'analytics_schema_usage', CASE WHEN EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'analytics') THEN has_schema_privilege('$AnalyticsRole', 'analytics', 'USAGE') ELSE true END
)::text;
"@
    $gvLine = @((Invoke-AzurePsql -Connection $drillConn -Sql $grantVerifySql -ReadOnly).StdOut -split "`n" | Where-Object { $_.TrimStart().StartsWith('{') }) | Select-Object -Last 1
    $gv = $gvLine | ConvertFrom-Json
    $grantsOk = ([bool]$gv.app_connect -and [bool]$gv.app_public_usage -and [bool]$gv.analytics_connect -and [bool]$gv.analytics_schema_usage)
    Add-DrillCheck 'Database CONNECT and schema USAGE grants verified for app and analytics roles' $grantsOk "app_connect=$($gv.app_connect) app_public_usage=$($gv.app_public_usage) analytics_connect=$($gv.analytics_connect) analytics_schema_usage=$($gv.analytics_schema_usage)"

    # ---- 4. Fingerprint & data reconciliation checks ------------------------------------------
    Write-Host '4. Verify restored fingerprint, counts, totals, checksums, and empty auth tables'
    $restoredFingerprint = Get-AzureDatabaseFingerprint -Connection $drillConn
    $reference = $manifest.sourceFingerprint

    $diffManifest = @(Compare-AzureFingerprint -Expected $reference -Actual $restoredFingerprint)
    Add-DrillCheck 'Restored database fingerprint equals backup manifest' ($diffManifest.Count -eq 0) ($diffManifest -join ' | ')

    $tableNames = @(@($restoredFingerprint.tables.PSObject.Properties.Name) + @($reference.tables.PSObject.Properties.Name) | Select-Object -Unique)
    foreach ($tableName in $tableNames) {
        $actual = $restoredFingerprint.tables.PSObject.Properties[$tableName]
        $expected = $reference.tables.PSObject.Properties[$tableName]
        if ($null -eq $actual -or $null -eq $expected) {
            Add-DrillCheck "Table ${tableName}: row count and SHA-256" $false 'present on only one side'
            continue
        }
        $same = ($actual.Value.rows -eq $expected.Value.rows) -and ($actual.Value.sha256 -ceq $expected.Value.sha256)
        $actualOrig = $actual.Value.PSObject.Properties['original_columns_sha256']
        $expectedOrig = $expected.Value.PSObject.Properties['original_columns_sha256']
        if (($null -ne $actualOrig) -or ($null -ne $expectedOrig)) {
            $same = $same -and ($null -ne $actualOrig) -and ($null -ne $expectedOrig) -and ($actualOrig.Value -ceq $expectedOrig.Value)
        }
        Add-DrillCheck "Table ${tableName}: row count and SHA-256" $same "rows=$($actual.Value.rows) sha256=$($actual.Value.sha256)"
    }

    $itemsTotalRestored = [int64]$restoredFingerprint.invariants.items_total_quantity
    $itemsTotalExpected = [int64]$reference.invariants.items_total_quantity
    $movTotalRestored = [int64]$restoredFingerprint.invariants.movements_total_change
    $movTotalExpected = [int64]$reference.invariants.movements_total_change
    $reconcileMismatches = [int64]$restoredFingerprint.invariants.items_where_quantity_differs_from_movement_sum
    Add-DrillCheck 'Total item quantity and movement sum match manifest' (($itemsTotalRestored -eq $itemsTotalExpected) -and ($movTotalRestored -eq $movTotalExpected)) "total_quantity=$itemsTotalRestored movement_sum=$movTotalRestored"
    Add-DrillCheck 'Zero per-item quantity/movement reconciliation failures' ($reconcileMismatches -eq 0) "mismatches=$reconcileMismatches"

    # Explicit migration checksum comparison when manifest includes migrations array.
    $migrationsMatch = $true
    if ($null -ne $manifest.PSObject.Properties['migrations'] -and @($manifest.migrations).Count -gt 0) {
        $migSql = "SELECT coalesce(jsonb_agg(jsonb_build_object('version', version, 'name', name, 'checksum', checksum) ORDER BY version), '[]'::jsonb)::text FROM public.schema_migrations;"
        $migLine = @((Invoke-AzurePsql -Connection $drillConn -Sql $migSql -ReadOnly).StdOut -split "`n" | Where-Object { $_.TrimStart().StartsWith('[') }) | Select-Object -Last 1
        $restoredMigs = @($migLine | ConvertFrom-Json)
        $expectedMigs = @($manifest.migrations)
        $migDiffs = @()
        if ($restoredMigs.Count -ne $expectedMigs.Count) {
            $migDiffs += "count expected $($expectedMigs.Count) got $($restoredMigs.Count)"
        }
        else {
            for ($i = 0; $i -lt $expectedMigs.Count; $i++) {
                if ([int]$restoredMigs[$i].version -ne [int]$expectedMigs[$i].version -or
                    [string]$restoredMigs[$i].name -cne [string]$expectedMigs[$i].name -or
                    [string]$restoredMigs[$i].checksum -cne [string]$expectedMigs[$i].checksum) {
                    $migDiffs += "version $($expectedMigs[$i].version) mismatch"
                }
            }
        }
        $migrationsMatch = ($migDiffs.Count -eq 0)
        Add-DrillCheck 'Migration ledger checksums match manifest' $migrationsMatch ("$($restoredMigs.Count) migration(s)" + $(if ($migDiffs.Count -gt 0) { ': ' + ($migDiffs -join '; ') } else { '' }))
    }

    $ephemeralTables = @(Get-AzureEphemeralAuthTables -Fingerprint $reference)
    $ephemeralTotalRows = 0
    if ($ephemeralTables.Count -gt 0) {
        $ephemeralSql = 'SELECT ' + ((@($ephemeralTables | ForEach-Object { "(SELECT count(*) FROM public.$_)" })) -join ' + ') + ';'
        $ephemeralTotalRows = [int64]((Invoke-AzurePsql -Connection $drillConn -Sql $ephemeralSql -ReadOnly).StdOut.Trim())
        Add-DrillCheck "Restored $($ephemeralTables -join ' and ') hold zero rows (excluded from dump)" ($ephemeralTotalRows -eq 0) "rows=$ephemeralTotalRows"
    }

    # ---- 5. Role permission probes (permitted AND denied, rolled back) ------------------------
    Write-Host '5. Role permission probes (each probe rolled back)'

    $manifestTables = @($reference.tables.PSObject.Properties.Name)
    $manifestColumns = @()
    foreach ($line in @($reference.schema.columns)) {
        $qualified = ([string]$line).Split('|')[0]
        $manifestColumns += $qualified
        $relation = $qualified.Split('.')[0]
        if ($manifestTables -notcontains $relation) { $manifestTables += $relation }
    }
    $analyticsColumns = $reference.schema.PSObject.Properties['analytics_columns']
    if ($null -ne $analyticsColumns) {
        foreach ($line in @($analyticsColumns.Value)) {
            $relation = 'analytics.' + ([string]$line).Split('|')[0].Split('.')[0]
            if ($manifestTables -notcontains $relation) { $manifestTables += $relation }
        }
    }
    $rows = @{}
    foreach ($t in @($reference.tables.PSObject.Properties.Name)) { $rows[$t] = $reference.tables.PSObject.Properties[$t].Value.rows }

    $hasRevision = $manifestColumns -contains 'auth_sessions.user_password_changed_at'
    $hasAccountAdmin = $manifestColumns -contains 'app_users.can_manage_accounts'
    $revisionName = if ($hasRevision) { ', user_password_changed_at' } else { '' }
    $revisionFromUser = if ($hasRevision) { ', u.password_changed_at' } else { '' }
    $revisionNow = if ($hasRevision) { ', now()' } else { '' }

    # Decide execution mode per role: real credentials when provided, else authorized SET LOCAL ROLE.
    $appProbeConn = $null
    $appProbeMode = 'set-role'
    if (-not [string]::IsNullOrEmpty($appPlain)) {
        $appProbeConn = Copy-AzurePgConnection -Connection $drillConn -User $AppUser -Password $appPlain
        $appProbeMode = 'direct-login'
    }
    else {
        $canSetApp = Ensure-RoleSetOptionForProbe -Connection $maintConn -TargetRole $AppUser -AdminRoleName $AdminUser
        if (-not $canSetApp) { throw "Cannot SET LOCAL ROLE $AppUser and no -AppPassword / AZURE_PG_APP_PASSWORD was provided." }
    }

    $analyticsProbeConn = $null
    $analyticsProbeMode = 'set-role'
    if ($manifestHasAnalytics -and [bool]$serverRoleInfo.analytics_exists) {
        if (-not [string]::IsNullOrEmpty($analyticsPlain) -and [bool]$serverRoleInfo.analytics_can_login) {
            $analyticsProbeConn = Copy-AzurePgConnection -Connection $drillConn -User $AnalyticsRole -Password $analyticsPlain
            $analyticsProbeMode = 'direct-login'
        }
        else {
            $canSetAnalytics = Ensure-RoleSetOptionForProbe -Connection $maintConn -TargetRole $AnalyticsRole -AdminRoleName $AdminUser
            if (-not $canSetAnalytics) { throw "Cannot SET LOCAL ROLE $AnalyticsRole and no login credentials were available." }
        }
    }
    Write-Host "  Probe auth modes: $AppUser=$appProbeMode, $AnalyticsRole=$analyticsProbeMode, admin=$AdminUser"

    $checks = @(
        # ---- core inventory & migrations (0001) ----
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('items'); Name = 'reads items'; Sql = 'SELECT count(*) FROM public.items'; Expect = 'line'; Rows = 'items' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('stock_movements'); Name = 'reads stock_movements'; Sql = 'SELECT count(*) FROM public.stock_movements'; Expect = 'line'; Rows = 'stock_movements' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('schema_migrations'); Name = 'reads schema_migrations'; Sql = 'SELECT count(*) FROM public.schema_migrations'; Expect = 'line'; Rows = 'schema_migrations' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('items'); RequireRows = @('items'); Name = 'updates items.quantity (allowed, rolled back)'; Sql = 'UPDATE public.items SET quantity = quantity + 1 WHERE id = (SELECT min(id) FROM public.items)'; Expect = 'line'; Line = '^UPDATE 1$' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('items'); Name = 'inserts items (allowed; no row)'; Sql = "INSERT INTO public.items (sku, name, unit_cost) SELECT 'DRILL', 'Drill', 0 WHERE false"; Expect = 'line'; Line = '^INSERT 0 0$' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('items'); Name = 'has USAGE on items_id_seq'; Sql = "SELECT has_sequence_privilege('$AppUser', 'public.items_id_seq', 'USAGE')"; Expect = 'line'; Line = '^t$' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('items'); Name = 'cannot update items.sku'; Sql = "UPDATE public.items SET sku = 'X' WHERE false"; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('items'); Name = 'cannot delete items'; Sql = 'DELETE FROM public.items WHERE false'; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('stock_movements'); Name = 'cannot delete stock_movements'; Sql = 'DELETE FROM public.stock_movements WHERE false'; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('stock_movements'); Name = 'cannot update stock_movements'; Sql = 'UPDATE public.stock_movements SET change = 1 WHERE false'; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('schema_migrations'); Name = 'cannot insert into schema_migrations'; Sql = 'INSERT INTO public.schema_migrations SELECT * FROM public.schema_migrations WHERE false'; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('schema_migrations'); Name = 'cannot update schema_migrations'; Sql = 'UPDATE public.schema_migrations SET version = version WHERE false'; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('schema_migrations'); Name = 'cannot delete from schema_migrations'; Sql = 'DELETE FROM public.schema_migrations WHERE false'; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @(); Name = 'cannot create tables in public'; Sql = 'CREATE TABLE public.drill_must_fail (i integer)'; Expect = 'denied' },

        # ---- accounts, sessions, throttle, actor audit (0002, 0004, 0006) ----
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_users'); Name = 'reads app_users'; Sql = 'SELECT count(*) FROM public.app_users'; Expect = 'line'; Rows = 'app_users' }
    )
    if ($hasAccountAdmin) {
        $checks += @(
            @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_users'); Name = 'inserts app_users allowed columns (no row)'; Sql = "INSERT INTO public.app_users (username, display_name, role, password_hash, email, email_verified_at, invited_by_user_id) SELECT 'drill', 'Drill', 'viewer', 'x', 'drill@example.com', now(), 1 WHERE false"; Expect = 'line'; Line = '^INSERT 0 0$' },
            @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_users'); Name = 'has USAGE on app_users_id_seq'; Sql = "SELECT has_sequence_privilege('$AppUser', 'public.app_users_id_seq', 'USAGE')"; Expect = 'line'; Line = '^t$' },
            @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_users'); Name = 'cannot insert app_users.can_manage_accounts'; Sql = "INSERT INTO public.app_users (username, display_name, role, password_hash, can_manage_accounts) SELECT 'drill', 'Drill', 'viewer', 'x', true WHERE false"; Expect = 'denied' },
            @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_users'); Name = 'updates app_users allowed lifecycle columns (no row)'; Sql = "UPDATE public.app_users SET role = 'operator', password_hash = 'x', disabled = false, password_changed_at = now(), email = NULL, email_verified_at = NULL WHERE false"; Expect = 'line'; Line = '^UPDATE 0$' },
            @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_users'); Name = 'cannot update app_users.can_manage_accounts'; Sql = 'UPDATE public.app_users SET can_manage_accounts = true WHERE false'; Expect = 'denied' },
            @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_users'); Name = 'cannot update app_users.username'; Sql = "UPDATE public.app_users SET username = 'x' WHERE false"; Expect = 'denied' },
            @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_users'); Name = 'cannot update app_users.display_name'; Sql = "UPDATE public.app_users SET display_name = 'x' WHERE false"; Expect = 'denied' },
            @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_users'); Name = 'cannot update app_users.created_at'; Sql = 'UPDATE public.app_users SET created_at = now() WHERE false'; Expect = 'denied' },
            @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_users'); Name = 'cannot update app_users.invited_by_user_id'; Sql = 'UPDATE public.app_users SET invited_by_user_id = NULL WHERE false'; Expect = 'denied' },
            @{ RoleKey = 'admin'; Role = $AdminUser; Tables = @('app_users'); RequireRows = @('app_users'); Name = 'cannot change app_users.invited_by_user_id (trigger, 23001)'
               Sql = 'UPDATE public.app_users SET invited_by_user_id = CASE WHEN invited_by_user_id IS NULL THEN (SELECT min(id) FROM public.app_users) ELSE NULL END WHERE id = (SELECT min(id) FROM public.app_users)'; Expect = 'state'; State = '23001' }
        )
    }
    else {
        $checks += @(
            @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_users'); Name = 'cannot insert app_users'; Sql = "INSERT INTO public.app_users (username, display_name, role, password_hash) SELECT 'drill', 'Drill', 'viewer', 'x' WHERE false"; Expect = 'denied' },
            @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_users'); Name = 'cannot update app_users.role'; Sql = "UPDATE public.app_users SET role = 'operator' WHERE false"; Expect = 'denied' },
            @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_users'); Name = 'cannot update app_users.password_hash'; Sql = "UPDATE public.app_users SET password_hash = 'x' WHERE false"; Expect = 'denied' },
            @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_users'); Name = 'cannot update app_users.disabled'; Sql = 'UPDATE public.app_users SET disabled = false WHERE false'; Expect = 'denied' }
        )
    }
    $checks += @(
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_users'); Name = 'cannot delete app_users'; Sql = 'DELETE FROM public.app_users WHERE false'; Expect = 'denied' },
        @{ RoleKey = 'admin'; Role = $AdminUser; Tables = @('app_users'); RequireRows = @('app_users'); Name = 'cannot change app_users.username (trigger, 23001)'
           Sql = "UPDATE public.app_users SET username = CASE WHEN username LIKE 'a%' THEN 'b' || substr(username, 2) ELSE 'a' || substr(username, 2) END WHERE id = (SELECT min(id) FROM public.app_users)"; Expect = 'state'; State = '23001' },
        @{ RoleKey = 'admin'; Role = $AdminUser; Tables = @('app_users'); RequireRows = @('app_users'); Name = 'cannot change app_users.created_at (trigger, 23001)'
           Sql = "UPDATE public.app_users SET created_at = created_at + interval '1 second' WHERE id = (SELECT min(id) FROM public.app_users)"; Expect = 'state'; State = '23001' },
        @{ RoleKey = 'admin'; Role = $AdminUser; Tables = @('app_users'); RequireRows = @('app_users'); Name = 'cannot delete app_users row (trigger, 23001)'
           Sql = 'DELETE FROM public.app_users WHERE id = (SELECT min(id) FROM public.app_users)'; Expect = 'state'; State = '23001' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_sessions', 'app_users'); RequireRows = @('app_users'); Name = 'session lifecycle: insert, touch last_seen_at, delete (allowed, rolled back)'
           Sql = "INSERT INTO public.auth_sessions (token_hash, user_id, csrf_token, expires_at$revisionName) SELECT decode(repeat('ab', 32), 'hex'), u.id, repeat('c', 32), now() + interval '1 hour'$revisionFromUser FROM (SELECT id, password_changed_at FROM public.app_users ORDER BY id LIMIT 1) u;`nUPDATE public.auth_sessions SET last_seen_at = now() WHERE token_hash = decode(repeat('ab', 32), 'hex');`nDELETE FROM public.auth_sessions WHERE token_hash = decode(repeat('ab', 32), 'hex')"; Expect = 'line'; Line = '^DELETE 1$' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_sessions'); Name = 'inserts auth_sessions (allowed; no row)'; Sql = "INSERT INTO public.auth_sessions (token_hash, user_id, csrf_token, expires_at$revisionName) SELECT decode(repeat('ab', 32), 'hex'), 1, repeat('c', 32), now()$revisionNow WHERE false"; Expect = 'line'; Line = '^INSERT 0 0$' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_sessions'); Columns = @('auth_sessions.user_password_changed_at'); Name = 'cannot update auth_sessions.user_password_changed_at'; Sql = 'UPDATE public.auth_sessions SET user_password_changed_at = now() WHERE false'; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_sessions', 'app_users'); Columns = @('auth_sessions.user_password_changed_at'); RequireRows = @('app_users'); Name = 'cannot create a session without user_password_changed_at (23502)'
           Sql = "INSERT INTO public.auth_sessions (token_hash, user_id, csrf_token, expires_at) SELECT decode(repeat('ab', 32), 'hex'), u.id, repeat('c', 32), now() + interval '1 hour' FROM (SELECT id FROM public.app_users ORDER BY id LIMIT 1) u"; Expect = 'state'; State = '23502' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_sessions'); Name = 'updates auth_sessions.last_seen_at (allowed; no row)'; Sql = 'UPDATE public.auth_sessions SET last_seen_at = now() WHERE false'; Expect = 'line'; Line = '^UPDATE 0$' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_sessions'); Name = 'deletes auth_sessions (allowed; no row)'; Sql = 'DELETE FROM public.auth_sessions WHERE false'; Expect = 'line'; Line = '^DELETE 0$' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_sessions'); Name = 'cannot update auth_sessions.expires_at'; Sql = 'UPDATE public.auth_sessions SET expires_at = now() WHERE false'; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_sessions'); Name = 'cannot update auth_sessions.user_id'; Sql = 'UPDATE public.auth_sessions SET user_id = user_id WHERE false'; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_sessions'); Name = 'cannot update auth_sessions.csrf_token'; Sql = "UPDATE public.auth_sessions SET csrf_token = 'x' WHERE false"; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_login_throttle'); Name = 'throttle lifecycle: insert, update counters, delete (allowed, rolled back)'
           Sql = "INSERT INTO public.auth_login_throttle (username_key, failure_count, window_started_at) VALUES ('drill-user', 1, now());`nUPDATE public.auth_login_throttle SET failure_count = 2, window_started_at = now(), locked_until = now() + interval '1 minute' WHERE username_key = 'drill-user';`nDELETE FROM public.auth_login_throttle WHERE username_key = 'drill-user'"; Expect = 'line'; Line = '^DELETE 1$' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_login_throttle'); Name = 'cannot update auth_login_throttle.username_key'; Sql = "UPDATE public.auth_login_throttle SET username_key = 'x' WHERE false"; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_user_oidc_identities'); Name = 'reads app_user_oidc_identities'; Sql = 'SELECT count(*) FROM public.app_user_oidc_identities'; Expect = 'line'; Rows = 'app_user_oidc_identities' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_user_oidc_identities'); Name = 'cannot insert app_user_oidc_identities'; Sql = "INSERT INTO public.app_user_oidc_identities (issuer, subject, user_id) SELECT 'https://idp.example', 'sub', 1 WHERE false"; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_user_oidc_identities'); Name = 'cannot update app_user_oidc_identities'; Sql = 'UPDATE public.app_user_oidc_identities SET user_id = user_id WHERE false'; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('app_user_oidc_identities'); Name = 'cannot delete app_user_oidc_identities'; Sql = 'DELETE FROM public.app_user_oidc_identities WHERE false'; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_oidc_states'); Name = 'oidc state lifecycle: insert and delete (allowed, rolled back)'
           Sql = "INSERT INTO public.auth_oidc_states (state_hash, binding_hash, nonce, code_verifier, expires_at) VALUES (decode(repeat('12', 32), 'hex'), decode(repeat('34', 32), 'hex'), repeat('n', 32), repeat('v', 64), now() + interval '5 minutes');`nDELETE FROM public.auth_oidc_states WHERE state_hash = decode(repeat('12', 32), 'hex')"; Expect = 'line'; Line = '^DELETE 1$' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_oidc_states'); Name = 'cannot update auth_oidc_states'; Sql = 'UPDATE public.auth_oidc_states SET expires_at = now() WHERE false'; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_account_invites', 'app_users'); RequireRows = @('app_users'); Name = 'account invite lifecycle: insert, update allowed columns, delete (allowed, rolled back)'
           Sql = "INSERT INTO public.auth_account_invites (id, token_hash, username, display_name, email, role, invited_by_user_id, expires_at) SELECT repeat('a', 32), decode(repeat('56', 32), 'hex'), 'drill.invite', 'Drill Invite', 'drill.invite@example.com', 'viewer', u.id, now() + interval '1 hour' FROM (SELECT id FROM public.app_users ORDER BY id LIMIT 1) u;`nUPDATE public.auth_account_invites SET revoked_at = now() WHERE id = repeat('a', 32);`nDELETE FROM public.auth_account_invites WHERE id = repeat('a', 32)"; Expect = 'line'; Line = '^DELETE 1$' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_account_invites'); Name = 'cannot update auth_account_invites.role'; Sql = "UPDATE public.auth_account_invites SET role = 'operator' WHERE false"; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_account_invites'); Name = 'cannot update auth_account_invites.email'; Sql = "UPDATE public.auth_account_invites SET email = 'x@example.com' WHERE false"; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_action_tokens', 'app_users'); RequireRows = @('app_users'); Name = 'action token lifecycle: insert and delete (allowed, rolled back)'
           Sql = "INSERT INTO public.auth_action_tokens (token_hash, purpose, user_id, target_email, user_password_changed_at, expires_at) SELECT decode(repeat('78', 32), 'hex'), 'password_reset', u.id, NULL, u.password_changed_at, now() + interval '15 minutes' FROM (SELECT id, password_changed_at FROM public.app_users ORDER BY id LIMIT 1) u;`nDELETE FROM public.auth_action_tokens WHERE token_hash = decode(repeat('78', 32), 'hex')"; Expect = 'line'; Line = '^DELETE 1$' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_action_tokens'); Name = 'cannot update auth_action_tokens'; Sql = 'UPDATE public.auth_action_tokens SET expires_at = now() WHERE false'; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_action_throttle'); Name = 'action throttle lifecycle: insert, update counters, delete (allowed, rolled back)'
           Sql = "INSERT INTO public.auth_action_throttle (scope, throttle_key, attempt_count, window_started_at) VALUES ('password_change', 'u:1', 1, now());`nUPDATE public.auth_action_throttle SET attempt_count = 2, window_started_at = now(), locked_until = now() + interval '1 minute' WHERE scope = 'password_change' AND throttle_key = 'u:1';`nDELETE FROM public.auth_action_throttle WHERE scope = 'password_change' AND throttle_key = 'u:1'"; Expect = 'line'; Line = '^DELETE 1$' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('auth_action_throttle'); Name = 'cannot update auth_action_throttle.scope'; Sql = "UPDATE public.auth_action_throttle SET scope = 'invite_accept' WHERE false"; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('stock_movements'); Columns = @('stock_movements.actor_user_id'); Name = 'cannot insert movement without actor (23514)'
           Sql = "INSERT INTO public.stock_movements (id, item_id, change, reason) OVERRIDING SYSTEM VALUE VALUES (-1, -1, 1, 'drill actorless')"; Expect = 'state'; State = '23514' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('stock_movements'); Columns = @('stock_movements.actor_user_id'); Name = 'cannot insert actor_user_id without actor_username (23514)'
           Sql = "INSERT INTO public.stock_movements (id, item_id, change, reason, actor_user_id) OVERRIDING SYSTEM VALUE VALUES (-1, -1, 1, 'drill half actor', 1)"; Expect = 'state'; State = '23514' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('stock_movements', 'items', 'app_users'); Columns = @('stock_movements.actor_user_id'); RequireRows = @('items', 'app_users'); Name = 'inserts movement with valid actor (allowed, rolled back)'
           Sql = "INSERT INTO public.stock_movements (id, item_id, change, reason, actor_user_id, actor_username) OVERRIDING SYSTEM VALUE SELECT -1, (SELECT min(id) FROM public.items), 1, 'drill actor', u.id, u.username FROM public.app_users u ORDER BY u.id LIMIT 1"; Expect = 'line'; Line = '^INSERT 0 1$' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('stock_movements', 'items', 'app_users'); Columns = @('stock_movements.actor_user_id'); RequireRows = @('items', 'app_users'); Name = 'cannot forge actor_username (23503)'
           Sql = "INSERT INTO public.stock_movements (id, item_id, change, reason, actor_user_id, actor_username) OVERRIDING SYSTEM VALUE SELECT -1, (SELECT min(id) FROM public.items), 1, 'drill forged', u.id, 'someone-else' FROM public.app_users u ORDER BY u.id LIMIT 1"; Expect = 'state'; State = '23503' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('stock_movements'); Columns = @('stock_movements.actor_user_id'); Name = 'cannot update movement actor'; Sql = 'UPDATE public.stock_movements SET actor_user_id = NULL WHERE false'; Expect = 'denied' },

        # ---- analytics role and views (0003) ----
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock'); Name = 'reads analytics.item_stock'; Sql = 'SELECT count(*) FROM analytics.item_stock'; Expect = 'line'; Rows = 'items' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.stock_movement_daily'); Name = 'reads analytics.stock_movement_daily'; Sql = 'SELECT count(*) FROM analytics.stock_movement_daily'; Expect = 'line'; Line = '^\d+$' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock', 'items'); Name = 'cannot read public.items'; Sql = 'SELECT count(*) FROM public.items'; Expect = 'denied' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock', 'stock_movements'); Name = 'cannot read public.stock_movements'; Sql = 'SELECT count(*) FROM public.stock_movements'; Expect = 'denied' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock', 'app_users'); Name = 'cannot read public.app_users'; Sql = 'SELECT count(*) FROM public.app_users'; Expect = 'denied' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock', 'app_user_oidc_identities'); Name = 'cannot read public.app_user_oidc_identities'; Sql = 'SELECT count(*) FROM public.app_user_oidc_identities'; Expect = 'denied' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock', 'auth_sessions'); Name = 'cannot read public.auth_sessions'; Sql = 'SELECT count(*) FROM public.auth_sessions'; Expect = 'denied' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock', 'auth_login_throttle'); Name = 'cannot read public.auth_login_throttle'; Sql = 'SELECT count(*) FROM public.auth_login_throttle'; Expect = 'denied' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock', 'auth_oidc_states'); Name = 'cannot read public.auth_oidc_states'; Sql = 'SELECT count(*) FROM public.auth_oidc_states'; Expect = 'denied' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock', 'auth_account_invites'); Name = 'cannot read public.auth_account_invites'; Sql = 'SELECT count(*) FROM public.auth_account_invites'; Expect = 'denied' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock', 'auth_action_tokens'); Name = 'cannot read public.auth_action_tokens'; Sql = 'SELECT count(*) FROM public.auth_action_tokens'; Expect = 'denied' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock', 'auth_action_throttle'); Name = 'cannot read public.auth_action_throttle'; Sql = 'SELECT count(*) FROM public.auth_action_throttle'; Expect = 'denied' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock', 'schema_migrations'); Name = 'cannot read public.schema_migrations'; Sql = 'SELECT count(*) FROM public.schema_migrations'; Expect = 'denied' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock', 'items'); Name = 'cannot insert into public.items'; Sql = "INSERT INTO public.items (sku, name, unit_cost) SELECT 'DRILL', 'Drill', 0 WHERE false"; Expect = 'denied' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock'); Name = 'cannot update through analytics.item_stock'; Sql = "UPDATE analytics.item_stock SET name = 'x' WHERE false"; Expect = 'denied' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock'); Name = 'cannot create table in public even with default_transaction_read_only = off'; Sql = "SET default_transaction_read_only = off;`nCREATE TABLE public.drill_must_fail (i integer)"; Expect = 'denied' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock'); Name = 'cannot create table in analytics even with default_transaction_read_only = off'; Sql = "SET default_transaction_read_only = off;`nCREATE TABLE analytics.drill_must_fail (i integer)"; Expect = 'denied' },
        @{ RoleKey = 'analytics'; Role = $AnalyticsRole; Tables = @('analytics.item_stock'); Name = 'cannot create a schema'; Sql = 'CREATE SCHEMA drill_must_fail'; Expect = 'denied' },
        @{ RoleKey = 'app'; Role = $AppUser; Tables = @('analytics.item_stock'); Name = 'cannot read analytics.item_stock'; Sql = 'SELECT count(*) FROM analytics.item_stock'; Expect = 'denied' }
    )

    $roleResults = @()
    $skippedChecks = @()
    foreach ($check in $checks) {
        $missing = @()
        if ($check.RoleKey -eq 'analytics' -and -not [bool]$serverRoleInfo.analytics_exists) {
            $missing += "role $($check.Role)"
        }
        foreach ($need in $check.Tables) {
            if ($manifestTables -notcontains $need) { $missing += "table $need" }
        }
        if ($check.ContainsKey('Columns')) {
            foreach ($need in $check.Columns) {
                if ($manifestColumns -notcontains $need) { $missing += "column $need" }
            }
        }
        if ($missing.Count -gt 0) {
            Write-Host ("  [SKIP] {0} {1} - not present: {2}" -f $check.Role, $check.Name, ($missing -join ', '))
            $skippedChecks += [ordered]@{ role = $check.Role; check = $check.Name; reason = "not present: $($missing -join ', ')" }
            continue
        }
        if ($check.ContainsKey('RequireRows')) {
            $empty = @(@($check.RequireRows) | Where-Object { [int64]$rows[$_] -lt 1 })
            if ($empty.Count -gt 0) {
                Write-Host ("  [SKIP] {0} {1} - {2} has no rows" -f $check.Role, $check.Name, ($empty -join ', '))
                $skippedChecks += [ordered]@{ role = $check.Role; check = $check.Name; reason = "$($empty -join ', ') has no rows" }
                continue
            }
        }

        $expectedLine = if ($check.ContainsKey('Rows')) { "^$($rows[$check.Rows])$" } elseif ($check.ContainsKey('Line')) { $check.Line } else { $null }

        $probeConn = $drillConn
        $useSetRole = $true
        if ($check.RoleKey -eq 'admin') {
            $useSetRole = $false
        }
        elseif ($check.RoleKey -eq 'app' -and $null -ne $appProbeConn) {
            $probeConn = $appProbeConn
            $useSetRole = $false
        }
        elseif ($check.RoleKey -eq 'analytics' -and $null -ne $analyticsProbeConn) {
            $probeConn = $analyticsProbeConn
            $useSetRole = $false
        }

        $probeSql = if ($useSetRole) {
            "BEGIN;`nSET LOCAL ROLE `"$($check.Role)`";`n$($check.Sql);`nROLLBACK;`n"
        }
        else {
            "BEGIN;`n$($check.Sql);`nROLLBACK;`n"
        }

        $run = Invoke-AzurePsql -Connection $probeConn -Sql $probeSql -IncludeCommandTags -ExtraArguments @('-v', 'VERBOSITY=sqlstate') -AllowFailure
        if ($check.Expect -eq 'denied' -or $check.Expect -eq 'state') {
            $expectedState = if ($check.Expect -eq 'state') { $check.State } else { '42501' }
            $passed = ($run.ExitCode -ne 0) -and ($run.StdErr -match $expectedState)
            $verb = if ($check.Expect -eq 'denied') { 'denied' } else { 'failed' }
            $detail = if ($passed) { "$verb with SQLSTATE $expectedState" } else { "exit=$($run.ExitCode) $($run.StdErr)" }
        }
        else {
            $passed = ($run.ExitCode -eq 0) -and (@($run.StdOut -split "`n" | Where-Object { $_.Trim() -match $expectedLine }).Count -gt 0)
            $detail = if ($passed) { 'allowed' } else { "exit=$($run.ExitCode) out=$($run.StdOut) err=$($run.StdErr)" }
        }
        Add-DrillCheck "$($check.Role) $($check.Name)" $passed $detail
        $roleResults += [ordered]@{
            role     = $check.Role
            check    = $check.Name
            expected = $check.Expect
            passed   = $passed
        }
    }

    if ($roleResults.Count -eq 0) {
        Add-DrillCheck 'At least one role permission probe executed' $false 'all probes were skipped'
    }

    $afterChecksFingerprint = Get-AzureDatabaseFingerprint -Connection $drillConn
    $diffAfterChecks = @(Compare-AzureFingerprint -Expected $restoredFingerprint -Actual $afterChecksFingerprint)
    Add-DrillCheck 'Restored drill database unchanged after permission probes (all rolled back)' ($diffAfterChecks.Count -eq 0) ($diffAfterChecks -join ' | ')

    $report.target = [ordered]@{
        host          = $DbHost
        port          = $Port
        drillDatabase = $drillDbName
        serverVersion = $serverVersion
        tls           = [ordered]@{
            ssl     = $tls.Ssl
            sslMode = $tls.SslMode
            version = $tls.Version
            cipher  = $tls.Cipher
            bits    = $tls.Bits
        }
        probeAuthModes = [ordered]@{
            app       = $appProbeMode
            analytics = $analyticsProbeMode
        }
    }
    $report.verification = [ordered]@{
        fingerprintMatch         = ($diffManifest.Count -eq 0)
        migrationsMatch          = $migrationsMatch
        counts                   = [ordered]@{
            items           = $(if ($restoredFingerprint.tables.PSObject.Properties['items']) { [int64]$restoredFingerprint.tables.items.rows } else { $null })
            stock_movements = $(if ($restoredFingerprint.tables.PSObject.Properties['stock_movements']) { [int64]$restoredFingerprint.tables.stock_movements.rows } else { $null })
            app_users       = $(if ($restoredFingerprint.tables.PSObject.Properties['app_users']) { [int64]$restoredFingerprint.tables.app_users.rows } else { $null })
        }
        totals                   = [ordered]@{
            itemsTotalQuantity   = $itemsTotalRestored
            movementsTotalChange = $movTotalRestored
        }
        reconciliationMismatches = $reconcileMismatches
        ephemeralAuthRows        = $ephemeralTotalRows
        sequences                = @($restoredFingerprint.sequences)
    }
    $report.roleChecks = $roleResults
    $report.roleChecksSkipped = $skippedChecks
    $report.durations = [ordered]@{
        downloadSeconds = [math]::Round($downloadTimer.Elapsed.TotalSeconds, 2)
        restoreSeconds  = $rtoSeconds
        rtoSeconds      = $rtoSeconds
    }
}
catch {
    $msg = $_.Exception.Message
    foreach ($s in @($adminPlain, $appPlain, $analyticsPlain)) {
        if (-not [string]::IsNullOrEmpty($s)) { $msg = $msg.Replace($s, '***') }
    }
    if ($null -ne $blobAuth) {
        foreach ($s in $blobAuth.Redact) { if (-not [string]::IsNullOrEmpty($s)) { $msg = $msg.Replace($s, '***') } }
    }
    $failures.Add("Unhandled: $msg")
}
finally {
    Write-Host '6. Cleanup (always drop ONLY this run''s isolated drill database)'
    $cleanupRemoved = New-Object Collections.Generic.List[string]
    $cleanupErrors = New-Object Collections.Generic.List[string]

    # Revert any temporary SET role grants first.
    foreach ($err in @(Revert-TemporarySetGrants)) {
        $cleanupErrors.Add($err)
    }

    # Drop ONLY the isolated drill database created by this run.
    if ($drillDbCreated -and $null -ne $maintConn) {
        try {
            Assert-SafeDrillDatabaseName -Candidate $drillDbName -ProtectedProdDb $DbName
            $terminateSql = "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$drillDbName' AND pid <> pg_backend_pid();"
            $null = Invoke-AzurePsql -Connection $maintConn -Sql $terminateSql -AllowFailure
            $dropRes = Invoke-AzurePsql -Connection $maintConn -Sql "DROP DATABASE IF EXISTS `"$drillDbName`";" -AllowFailure
            if ($dropRes.ExitCode -ne 0) {
                $cleanupErrors.Add("could not drop drill database ${drillDbName}: $($dropRes.StdErr)")
            }
            else {
                $verifyGone = (Invoke-AzurePsql -Connection $maintConn -Sql "SELECT count(*) FROM pg_database WHERE datname = '$drillDbName';" -ReadOnly -AllowFailure).StdOut.Trim()
                if ($verifyGone -eq '0') {
                    $drillDbDropped = $true
                    $cleanupRemoved.Add("database $drillDbName")
                }
                else {
                    $cleanupErrors.Add("drill database $drillDbName still appears in pg_database after DROP")
                }
            }
        }
        catch {
            $cleanupErrors.Add("cleanup exception for ${drillDbName}: $($_.Exception.Message)")
        }
    }

    if (Test-Path -LiteralPath $tempDirectory) {
        try {
            Remove-Item -LiteralPath $tempDirectory -Recurse -Force
            $cleanupRemoved.Add('temporary download directory')
        }
        catch {
            $cleanupErrors.Add("could not remove temporary directory ${tempDirectory}: $($_.Exception.Message)")
        }
    }

    foreach ($item in $cleanupRemoved) { Write-Host "  removed $item" }
    foreach ($err in $cleanupErrors) {
        Write-Host "  CLEANUP ERROR: $err" -ForegroundColor Red
        $failures.Add("Cleanup: $err")
    }

    if ($report.Contains('target')) {
        $report.target.dropped = $drillDbDropped
    }
    $report.cleanup = [ordered]@{
        removed       = @($cleanupRemoved)
        errors        = @($cleanupErrors)
        verifiedClean = ($cleanupErrors.Count -eq 0)
    }
}

$totalTimer.Stop()
if ($report.Contains('durations')) {
    $report.durations.totalDrillSeconds = [math]::Round($totalTimer.Elapsed.TotalSeconds, 2)
}
else {
    $report.durations = [ordered]@{ totalDrillSeconds = [math]::Round($totalTimer.Elapsed.TotalSeconds, 2) }
}
$report.failures = @($failures)
$report.status = if ($failures.Count -eq 0) { 'PASSED' } else { 'FAILED' }
$report.finishedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")

try {
    New-Item -ItemType Directory -Path $ReportDirectory -Force | Out-Null
    Write-AzureUtf8File -Path $reportPath -Text ($report | ConvertTo-Json -Depth 14)
}
catch {
    Write-Host "WARNING: could not write sanitized drill report to ${reportPath}: $($_.Exception.Message)" -ForegroundColor Yellow
}

Write-Host ''
if ($failures.Count -eq 0) {
    Write-Host 'AZURE RESTORE DRILL PASSED' -ForegroundColor Green
    Write-Host ("  RTO (pg_restore + grants): {0:N2}s | download: {1:N2}s | total drill: {2:N2}s" -f `
        $report.durations.rtoSeconds, $report.durations.downloadSeconds, $report.durations.totalDrillSeconds)
    Write-Host "  Report: $reportPath"
    exit 0
}

Write-Host 'AZURE RESTORE DRILL FAILED' -ForegroundColor Red
foreach ($failure in $failures) { Write-Host "  - $failure" -ForegroundColor Red }
Write-Host "  Report: $reportPath"
exit 1
