[CmdletBinding()]
param(
    [string]$LocalArchivePath = '',
    [string]$ExpectedSha256 = '',
    [string]$LocalBundleDir = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-RequiredEnv {
    param([Parameter(Mandatory)][string]$Name)
    $value = [Environment]::GetEnvironmentVariable($Name, 'Process')
    if ([string]::IsNullOrWhiteSpace($value)) {
        throw "Required environment variable $Name is not set."
    }
    return $value
}

function Get-OptionalEnv {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][AllowEmptyString()][string]$DefaultValue
    )
    $value = [Environment]::GetEnvironmentVariable($Name, 'Process')
    if ([string]::IsNullOrWhiteSpace($value)) { return $DefaultValue }
    return $value
}

function Get-LowerSha256 {
    param([Parameter(Mandatory)][string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-Sha256Hex {
    param(
        [Parameter(Mandatory)][string]$Value,
        [Parameter(Mandatory)][string]$Label
    )
    $norm = $Value.Trim().ToLowerInvariant()
    if ($norm -notmatch '^[0-9a-f]{64}$') {
        throw "$Label must be a 64-character hexadecimal SHA-256 digest."
    }
    return $norm
}

function Expand-VerifiedTarGz {
    param(
        [Parameter(Mandatory)][string]$ArchivePath,
        [Parameter(Mandatory)][string]$ExpectedHash,
        [Parameter(Mandatory)][string]$DestinationDir
    )
    if (-not (Test-Path -LiteralPath $ArchivePath -PathType Leaf)) {
        throw "Transfer archive not found: $ArchivePath"
    }
    $actualHash = Get-LowerSha256 -Path $ArchivePath
    if ($actualHash -ne $ExpectedHash) {
        throw "Archive SHA-256 mismatch: expected $ExpectedHash, got $actualHash."
    }
    [Console]::Out.WriteLine("Verified archive SHA-256: $actualHash")

    $entries = @(& tar -tzf $ArchivePath 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw 'Failed to list transfer archive contents with tar.'
    }
    foreach ($entry in $entries) {
        $text = ([string]$entry).Trim()
        if ([string]::IsNullOrWhiteSpace($text)) { continue }
        if ($text.StartsWith('/') -or $text.StartsWith('\') -or $text -match '(^|[\\/])\.\.([\\/]|$)') {
            throw "Refusing unsafe tar entry path: $text"
        }
    }

    New-Item -ItemType Directory -Path $DestinationDir -Force | Out-Null
    $null = & tar -xzf $ArchivePath -C $DestinationDir --no-same-owner --no-same-permissions 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw 'Failed to extract transfer archive with tar.'
    }
}

function New-RandomArgon2idHash {
    $pythonExe = if (Test-Path -LiteralPath '/opt/ops-venv/bin/python' -PathType Leaf) {
        '/opt/ops-venv/bin/python'
    }
    else {
        'python'
    }

    $backendDir = if (Test-Path -LiteralPath '/app/backend/auth.py' -PathType Leaf) {
        '/app/backend'
    }
    else {
        $candidate = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'backend'
        if (Test-Path -LiteralPath (Join-Path $candidate 'auth.py') -PathType Leaf) {
            $candidate
        }
        else {
            throw 'Could not locate backend/auth.py for Argon2id hashing.'
        }
    }

    $pyCode = @'
import secrets, sys
sys.path.insert(0, sys.argv[1])
import auth
secret = secrets.token_urlsafe(32)
digest = auth.hash_password(secret)
del secret
sys.stdout.write(digest)
'@

    $hashOut = & $pythonExe -c $pyCode $backendDir
    if ($LASTEXITCODE -ne 0) {
        throw 'Python Argon2id hash generation failed.'
    }
    $hash = ([string]$hashOut).Trim()
    if ($hash -notmatch '^\$argon2id\$' -or $hash.Length -gt 512) {
        throw 'Generated password hash did not match expected Argon2id format.'
    }
    return $hash
}

function Invoke-PsqlCapture {
    param(
        [Parameter(Mandatory)][string]$DbHost,
        [Parameter(Mandatory)][int]$DbPort,
        [Parameter(Mandatory)][string]$DbName,
        [Parameter(Mandatory)][string]$User,
        [Parameter(Mandatory)][string]$Password,
        [Parameter(Mandatory)][string]$SslMode,
        [AllowEmptyString()][string]$SslRootCert,
        [Parameter(Mandatory)][string[]]$Arguments
    )

    $prevPw = [Environment]::GetEnvironmentVariable('PGPASSWORD', 'Process')
    $prevSsl = [Environment]::GetEnvironmentVariable('PGSSLMODE', 'Process')
    $prevCert = [Environment]::GetEnvironmentVariable('PGSSLROOTCERT', 'Process')
    $prevApp = [Environment]::GetEnvironmentVariable('PGAPPNAME', 'Process')
    $prevLcAll = [Environment]::GetEnvironmentVariable('LC_ALL', 'Process')
    $prevLang = [Environment]::GetEnvironmentVariable('LANG', 'Process')
    try {
        [Environment]::SetEnvironmentVariable('PGPASSWORD', $Password, 'Process')
        [Environment]::SetEnvironmentVariable('PGSSLMODE', $SslMode, 'Process')
        if (-not [string]::IsNullOrWhiteSpace($SslRootCert)) {
            [Environment]::SetEnvironmentVariable('PGSSLROOTCERT', $SslRootCert, 'Process')
        }
        else {
            [Environment]::SetEnvironmentVariable('PGSSLROOTCERT', $null, 'Process')
        }
        [Environment]::SetEnvironmentVariable('PGAPPNAME', 'stockroom-one-time-transfer', 'Process')
        [Environment]::SetEnvironmentVariable('LC_ALL', 'C.UTF-8', 'Process')
        [Environment]::SetEnvironmentVariable('LANG', 'C.UTF-8', 'Process')

        $fullArgs = @(
            '-h', $DbHost,
            '-p', [string]$DbPort,
            '-U', $User,
            '-d', $DbName
        ) + $Arguments

        $stdoutLines = New-Object System.Collections.Generic.List[string]
        $stderrLines = New-Object System.Collections.Generic.List[string]
        $rawOutput = @(& psql @fullArgs 2>&1)
        $exitCode = $LASTEXITCODE
        foreach ($item in $rawOutput) {
            if ($item -is [System.Management.Automation.ErrorRecord]) {
                $stderrLines.Add([string]$item)
            }
            else {
                $stdoutLines.Add([string]$item)
            }
        }
        return [pscustomobject]@{
            ExitCode = $exitCode
            StdOut   = ($stdoutLines -join "`n")
            StdErr   = ($stderrLines -join "`n")
        }
    }
    finally {
        [Environment]::SetEnvironmentVariable('PGPASSWORD', $prevPw, 'Process')
        [Environment]::SetEnvironmentVariable('PGSSLMODE', $prevSsl, 'Process')
        [Environment]::SetEnvironmentVariable('PGSSLROOTCERT', $prevCert, 'Process')
        [Environment]::SetEnvironmentVariable('PGAPPNAME', $prevApp, 'Process')
        [Environment]::SetEnvironmentVariable('LC_ALL', $prevLcAll, 'Process')
        [Environment]::SetEnvironmentVariable('LANG', $prevLang, 'Process')
    }
}

$exitCode = 0
$workDir = $null
$adminPassword = $null
$appPassword = $null
$sampleImportHash = $null

try {
    if (-not [string]::IsNullOrWhiteSpace($LocalArchivePath) -and -not [string]::IsNullOrWhiteSpace($LocalBundleDir)) {
        throw 'Specify at most one of -LocalArchivePath or -LocalBundleDir.'
    }

    $dbHost = Get-RequiredEnv -Name 'DB_HOST'
    $dbName = Get-OptionalEnv -Name 'DB_NAME' -DefaultValue 'inventory'
    $dbPortText = Get-OptionalEnv -Name 'DB_PORT' -DefaultValue '5432'
    [int]$dbPort = 0
    if (-not [int]::TryParse($dbPortText, [ref]$dbPort) -or $dbPort -lt 1 -or $dbPort -gt 65535) {
        throw 'DB_PORT must be an integer between 1 and 65535.'
    }
    $sslMode = Get-OptionalEnv -Name 'DB_SSLMODE' -DefaultValue 'verify-full'
    $sslRootCert = Get-OptionalEnv -Name 'DB_SSLROOTCERT' -DefaultValue ''
    $adminUser = Get-RequiredEnv -Name 'AZURE_PG_ADMIN_USER'
    $adminPassword = Get-RequiredEnv -Name 'AZURE_PG_ADMIN_PASSWORD'
    $appUser = Get-OptionalEnv -Name 'AZURE_PG_APP_USER' -DefaultValue 'inventory_app'
    $appPassword = Get-RequiredEnv -Name 'AZURE_PG_APP_PASSWORD'

    $bundleDir = $null
    if (-not [string]::IsNullOrWhiteSpace($LocalBundleDir)) {
        if (-not (Test-Path -LiteralPath $LocalBundleDir -PathType Container)) {
            throw "Local bundle directory not found: $LocalBundleDir"
        }
        $bundleDir = (Resolve-Path -LiteralPath $LocalBundleDir).Path
        [Console]::Out.WriteLine("Mode: local-bundle-dir ($bundleDir)")
    }
    elseif (-not [string]::IsNullOrWhiteSpace($LocalArchivePath)) {
        $shaInput = if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) { $ExpectedSha256 } else { Get-RequiredEnv -Name 'TRANSFER_BLOB_SHA256' }
        $expectedArchiveSha = Assert-Sha256Hex -Value $shaInput -Label 'ExpectedSha256 / TRANSFER_BLOB_SHA256'
        $workDir = Join-Path ([IO.Path]::GetTempPath()) ("stockroom-transfer-" + [guid]::NewGuid().ToString('N'))
        $bundleDir = Join-Path $workDir 'bundle'
        [Console]::Out.WriteLine("Mode: local-archive ($LocalArchivePath)")
        Expand-VerifiedTarGz -ArchivePath $LocalArchivePath -ExpectedHash $expectedArchiveSha -DestinationDir $bundleDir
    }
    else {
        $blobName = Get-RequiredEnv -Name 'TRANSFER_BLOB_NAME'
        $expectedArchiveSha = Assert-Sha256Hex -Value (Get-RequiredEnv -Name 'TRANSFER_BLOB_SHA256') -Label 'TRANSFER_BLOB_SHA256'
        $storageAccount = Get-RequiredEnv -Name 'AZURE_STORAGE_ACCOUNT'
        $blobContainer = Get-RequiredEnv -Name 'AZURE_BLOB_CONTAINER'
        $clientId = Get-OptionalEnv -Name 'AZURE_CLIENT_ID' -DefaultValue ''

        [Console]::Out.WriteLine("Mode: azure-blob ($storageAccount/$blobContainer/$blobName)")
        if (-not [string]::IsNullOrWhiteSpace($clientId)) {
            $null = & az login --identity --client-id $clientId --allow-no-subscriptions --output none 2>$null
            if ($LASTEXITCODE -ne 0) {
                throw 'Azure CLI managed identity login failed.'
            }
        }

        $workDir = Join-Path ([IO.Path]::GetTempPath()) ("stockroom-transfer-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null
        $downloadedArchive = Join-Path $workDir 'bundle.tar.gz'
        $bundleDir = Join-Path $workDir 'bundle'

        $null = & az storage blob download `
            --account-name $storageAccount `
            --container-name $blobContainer `
            --name $blobName `
            --file $downloadedArchive `
            --auth-mode login `
            --no-progress `
            --output none
        if ($LASTEXITCODE -ne 0) {
            throw 'Azure Storage blob download failed.'
        }

        Expand-VerifiedTarGz -ArchivePath $downloadedArchive -ExpectedHash $expectedArchiveSha -DestinationDir $bundleDir
    }

    # Verify manifest and every listed inner file SHA-256.
    $manifestPath = Join-Path $bundleDir 'manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw 'manifest.json not found in transfer bundle.'
    }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json

    $requiredFiles = @('items.csv', 'stock_movements.csv', 'import-inventory.sql')
    foreach ($reqFile in $requiredFiles) {
        if ($null -eq $manifest.files.PSObject.Properties[$reqFile]) {
            throw "manifest.json is missing required file checksum entry: $reqFile"
        }
    }
    foreach ($prop in $manifest.files.PSObject.Properties) {
        $fileName = [string]$prop.Name
        if ($fileName.Contains('/') -or $fileName.Contains('\') -or $fileName.Contains('..')) {
            throw "Unsafe filename in manifest.json: $fileName"
        }
        $expectedFileSha = Assert-Sha256Hex -Value ([string]$prop.Value) -Label "manifest.files.$fileName"
        $filePath = Join-Path $bundleDir $fileName
        if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
            throw "File listed in manifest.json is missing from bundle: $fileName"
        }
        $actualFileSha = Get-LowerSha256 -Path $filePath
        if ($actualFileSha -ne $expectedFileSha) {
            throw "Inner file SHA-256 mismatch for ${fileName}: expected $expectedFileSha, got $actualFileSha."
        }
    }
    [Console]::Out.WriteLine('Verified all inner bundle file SHA-256 checksums against manifest.json.')

    $metrics = $manifest.metrics
    $expectedItemCount = [int64]$metrics.item_count
    $expectedSumQuantity = [int64]$metrics.sum_quantity
    $expectedMaxItemId = [int64]$metrics.max_item_id
    $expectedMovementCount = [int64]$metrics.movement_count
    $expectedSumChange = [int64]$metrics.sum_change
    $expectedMaxMovementId = [int64]$metrics.max_movement_id
    $expectedNullActorCount = [int64]$metrics.null_actor_count
    $expectedSampleImportCount = [int64]$metrics.sample_import_count

    if ($expectedItemCount -le 0 -or $expectedMovementCount -le 0) {
        throw 'Manifest reports zero items or movements; refusing to import.'
    }

    # Generate fresh random Argon2id hash for disabled 'sample-import' viewer account.
    $sampleImportHash = New-RandomArgon2idHash
    [Console]::Out.WriteLine('Generated fresh Argon2id hash for disabled sample-import user.')

    $itemsCsvPath = (Join-Path $bundleDir 'items.csv').Replace('\', '/')
    $movementsCsvPath = (Join-Path $bundleDir 'stock_movements.csv').Replace('\', '/')
    $importSqlPath = Join-Path $bundleDir 'import-inventory.sql'

    [Console]::Out.WriteLine("Running transactional import against ${dbHost}:${dbPort}/${dbName} as ${adminUser} (sslmode=${sslMode})...")
    $importResult = Invoke-PsqlCapture `
        -DbHost $dbHost -DbPort $dbPort -DbName $dbName `
        -User $adminUser -Password $adminPassword `
        -SslMode $sslMode -SslRootCert $sslRootCert `
        -Arguments @(
            '--single-transaction',
            '-X',
            '-v', 'ON_ERROR_STOP=1',
            '-v', "expected_item_count=$expectedItemCount",
            '-v', "expected_sum_quantity=$expectedSumQuantity",
            '-v', "expected_max_item_id=$expectedMaxItemId",
            '-v', "expected_movement_count=$expectedMovementCount",
            '-v', "expected_sum_change=$expectedSumChange",
            '-v', "expected_max_movement_id=$expectedMaxMovementId",
            '-v', "expected_null_actor_count=$expectedNullActorCount",
            '-v', "expected_sample_import_count=$expectedSampleImportCount",
            '-v', "items_csv_path=$itemsCsvPath",
            '-v', "movements_csv_path=$movementsCsvPath",
            '-v', "sample_import_hash=$sampleImportHash",
            '-f', $importSqlPath
        )

    if (-not [string]::IsNullOrWhiteSpace($importResult.StdOut)) {
        [Console]::Out.WriteLine($importResult.StdOut)
    }
    if ($importResult.ExitCode -ne 0) {
        throw "Transactional import failed (exit=$($importResult.ExitCode)): $($importResult.StdErr)"
    }
    [Console]::Out.WriteLine('Transactional import committed successfully.')

    # Post-commit check 1: as inventory_app, NULL-actor insert must fail with SQLSTATE 23514.
    $nullActorCheck = Invoke-PsqlCapture `
        -DbHost $dbHost -DbPort $dbPort -DbName $dbName `
        -User $appUser -Password $appPassword `
        -SslMode $sslMode -SslRootCert $sslRootCert `
        -Arguments @(
            '-X', '-v', 'ON_ERROR_STOP=1', '-v', 'VERBOSITY=sqlstate',
            '-c', 'BEGIN;',
            '-c', "INSERT INTO public.stock_movements (id, item_id, change, reason) OVERRIDING SYSTEM VALUE VALUES (-1, (SELECT min(id) FROM public.items), 1, 'post-import actorless guard check');",
            '-c', 'ROLLBACK;'
        )

    if ($nullActorCheck.ExitCode -eq 0 -or $nullActorCheck.StdErr -notmatch '23514') {
        throw "Post-commit check failed: expected SQLSTATE 23514 on NULL-actor insert as $appUser, got exit=$($nullActorCheck.ExitCode) stderr=$($nullActorCheck.StdErr)"
    }
    [Console]::Out.WriteLine("Post-commit check PASS: $appUser NULL-actor insert rejected with SQLSTATE 23514.")

    # Post-commit check 2: as inventory_app, confirm live counts are readable.
    $appCountCheck = Invoke-PsqlCapture `
        -DbHost $dbHost -DbPort $dbPort -DbName $dbName `
        -User $appUser -Password $appPassword `
        -SslMode $sslMode -SslRootCert $sslRootCert `
        -Arguments @('-X', '-q', '-At', '-v', 'ON_ERROR_STOP=1', '-c', 'SELECT (SELECT count(*) FROM public.items), (SELECT count(*) FROM public.stock_movements);')

    if ($appCountCheck.ExitCode -ne 0) {
        throw "Post-commit check failed: $appUser read check failed: $($appCountCheck.StdErr)"
    }
    $appCountLine = $appCountCheck.StdOut.Trim()
    $expectedAppCounts = "${expectedItemCount}|${expectedMovementCount}"
    if ($appCountLine -ne $expectedAppCounts) {
        throw "Post-commit check failed: $appUser saw counts '$appCountLine', expected '$expectedAppCounts'."
    }
    [Console]::Out.WriteLine("Post-commit check PASS: $appUser reads items=$expectedItemCount, stock_movements=$expectedMovementCount.")

    # Post-commit check 3: reporting views from migration 0003 match imported totals & grants intact.
    $analyticsQuery = @'
SELECT
    (SELECT count(*) FROM analytics.item_stock),
    (SELECT coalesce(sum(quantity), 0) FROM analytics.item_stock),
    (SELECT count(*) FROM analytics.stock_movement_daily),
    (SELECT coalesce(sum(net), 0) FROM analytics.stock_movement_daily),
    (SELECT coalesce(sum(movement_count), 0) FROM analytics.stock_movement_daily),
    has_table_privilege('inventory_analytics', 'analytics.item_stock', 'SELECT'),
    has_table_privilege('inventory_analytics', 'analytics.stock_movement_daily', 'SELECT');
'@
    $analyticsCheck = Invoke-PsqlCapture `
        -DbHost $dbHost -DbPort $dbPort -DbName $dbName `
        -User $adminUser -Password $adminPassword `
        -SslMode $sslMode -SslRootCert $sslRootCert `
        -Arguments @(
            '-X', '-q', '-At', '-v', 'ON_ERROR_STOP=1',
            '-c', 'BEGIN TRANSACTION READ ONLY;',
            '-c', $analyticsQuery,
            '-c', 'ROLLBACK;'
        )

    if ($analyticsCheck.ExitCode -ne 0) {
        throw "Post-commit check failed: analytics view verification query failed: $($analyticsCheck.StdErr)"
    }
    $analyticsLine = @($analyticsCheck.StdOut -split "`n" | Where-Object { $_ -match '\|' } | Select-Object -First 1)
    if ($analyticsLine.Count -ne 1) {
        throw "Post-commit check failed: unexpected analytics verification output: $($analyticsCheck.StdOut)"
    }
    $parts = ([string]$analyticsLine[0]).Trim().Split('|')
    if ($parts.Count -ne 7) {
        throw "Post-commit check failed: unexpected analytics column count ($($parts.Count))."
    }
    $viewItems = [int64]$parts[0]
    $viewQty = [int64]$parts[1]
    $viewDailyRows = [int64]$parts[2]
    $viewDailyNet = [int64]$parts[3]
    $viewDailyMoves = [int64]$parts[4]
    $grantItemStock = $parts[5]
    $grantDaily = $parts[6]

    if ($viewItems -ne $expectedItemCount `
        -or $viewQty -ne $expectedSumQuantity `
        -or $viewDailyRows -le 0 `
        -or $viewDailyNet -ne $expectedSumChange `
        -or $viewDailyMoves -ne $expectedMovementCount `
        -or $grantItemStock -ne 't' `
        -or $grantDaily -ne 't') {
        throw "Post-commit check failed: analytics view mismatch (item_stock=$viewItems/$viewQty, daily=$viewDailyRows/$viewDailyNet/$viewDailyMoves, grants=$grantItemStock/$grantDaily)."
    }
    [Console]::Out.WriteLine("Post-commit check PASS: analytics.item_stock ($viewItems rows, sum_qty=$viewQty) and analytics.stock_movement_daily ($viewDailyRows rows, net=$viewDailyNet, moves=$viewDailyMoves) verified.")
    [Console]::Out.WriteLine('ONE-TIME INVENTORY TRANSFER COMPLETED AND VERIFIED.')
}
catch {
    $message = $_.Exception.Message
    foreach ($secret in @($adminPassword, $appPassword, $sampleImportHash)) {
        if (-not [string]::IsNullOrEmpty($secret)) {
            $message = $message.Replace($secret, '***')
        }
    }
    [Console]::Error.WriteLine("TRANSFER FAILED: $message")
    $exitCode = 1
}
finally {
    [Environment]::SetEnvironmentVariable('PGPASSWORD', $null, 'Process')
    if ($workDir -and (Test-Path -LiteralPath $workDir)) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

exit $exitCode
