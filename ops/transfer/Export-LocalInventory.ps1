[CmdletBinding()]
param(
    [string]$ContainerName = 'cloud-inventory-db-1',
    [string]$DbUser = 'inventory_admin',
    [string]$DbName = 'inventory',
    [string]$OutputRoot = (Join-Path $PSScriptRoot 'out'),
    [string]$BundleName = '',
    [switch]$KeepStaging
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Write-Utf8LfFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Content
    )
    $normalized = $Content.TrimStart([char]0xFEFF).Replace("`r`n", "`n")
    if ($normalized.Contains("`r")) {
        throw "Refusing to write bare CR into $Path."
    }
    [IO.File]::WriteAllText($Path, $normalized, $utf8NoBom)
}

function Copy-NormalizedTextFile {
    param(
        [Parameter(Mandatory)][string]$SourcePath,
        [Parameter(Mandatory)][string]$DestinationPath
    )
    if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) {
        throw "Required source file not found: $SourcePath"
    }
    $text = [IO.File]::ReadAllText($SourcePath, $utf8NoBom)
    Write-Utf8LfFile -Path $DestinationPath -Content $text
}

function Get-LowerSha256 {
    param([Parameter(Mandatory)][string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Invoke-DockerPsqlToFile {
    param(
        [Parameter(Mandatory)][string]$Container,
        [Parameter(Mandatory)][string]$User,
        [Parameter(Mandatory)][string]$Database,
        [Parameter(Mandatory)][string]$Sql,
        [Parameter(Mandatory)][string]$OutputFile
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'docker'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $true
    $psi.CreateNoWindow = $true
    $psi.Arguments = "exec -i $Container psql -U $User -d $Database -X -v ON_ERROR_STOP=1"

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $fs = $null
    try {
        $null = $proc.Start()
        $stdinBytes = $utf8NoBom.GetBytes($Sql + "`n")
        $proc.StandardInput.BaseStream.Write($stdinBytes, 0, $stdinBytes.Length)
        $proc.StandardInput.Close()

        $errTask = $proc.StandardError.ReadToEndAsync()
        $fs = [IO.File]::Open($OutputFile, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $proc.StandardOutput.BaseStream.CopyTo($fs)
        $fs.Flush()
        $fs.Close()
        $fs = $null

        $proc.WaitForExit()
        $stderr = $errTask.GetAwaiter().GetResult()
        if ($proc.ExitCode -ne 0) {
            throw "docker exec psql failed (exit=$($proc.ExitCode)): $stderr"
        }
    }
    finally {
        if ($null -ne $fs) { $fs.Dispose() }
        $proc.Dispose()
    }
}

function Get-SourceMetrics {
    param(
        [Parameter(Mandatory)][string]$Container,
        [Parameter(Mandatory)][string]$User,
        [Parameter(Mandatory)][string]$Database
    )

    $metricsSql = @'
BEGIN TRANSACTION READ ONLY;
SELECT
    (SELECT count(*) FROM public.items),
    (SELECT coalesce(sum(quantity), 0) FROM public.items),
    (SELECT coalesce(max(id), 0) FROM public.items),
    (SELECT count(*) FROM public.stock_movements),
    (SELECT coalesce(sum(change), 0) FROM public.stock_movements),
    (SELECT coalesce(max(id), 0) FROM public.stock_movements),
    (SELECT count(*) FROM public.stock_movements WHERE actor_username IS NULL),
    (SELECT count(*) FROM public.stock_movements WHERE actor_username = 'sample-import'),
    (SELECT count(*) FROM public.stock_movements WHERE actor_username IS NOT NULL AND actor_username <> 'sample-import'),
    (
        SELECT count(*)
        FROM public.items i
        LEFT JOIN (
            SELECT item_id, sum(change) AS total_change
            FROM public.stock_movements
            GROUP BY item_id
        ) m ON m.item_id = i.id
        WHERE i.quantity <> coalesce(m.total_change, 0)
    );
ROLLBACK;
'@

    $raw = $metricsSql | & docker exec -i $Container psql -U $User -d $Database -X -q -At -v ON_ERROR_STOP=1
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to query metrics from container '$Container'."
    }
    $line = @($raw | Where-Object { $_ -match '\|' } | Select-Object -First 1)
    if ($line.Count -ne 1) {
        throw "Unexpected metrics output from container '$Container'."
    }
    $p = ([string]$line[0]).Trim().Split('|')
    if ($p.Count -ne 10) {
        throw "Expected 10 metric columns, got $($p.Count)."
    }

    return [ordered]@{
        item_count              = [int64]$p[0]
        sum_quantity            = [int64]$p[1]
        max_item_id             = [int64]$p[2]
        movement_count          = [int64]$p[3]
        sum_change              = [int64]$p[4]
        max_movement_id         = [int64]$p[5]
        null_actor_count        = [int64]$p[6]
        sample_import_count     = [int64]$p[7]
        other_actor_count       = [int64]$p[8]
        quantity_mismatch_count = [int64]$p[9]
    }
}

$stageDir = $null
try {
    if ([string]::IsNullOrWhiteSpace($BundleName)) {
        $stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
        $BundleName = "stockroom-inventory-transfer-$stamp"
    }

    New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null
    $resolvedOutputRoot = (Resolve-Path -LiteralPath $OutputRoot).Path
    $stageDir = Join-Path $resolvedOutputRoot ("stage-" + $BundleName + "-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

    Write-Host "Inspecting source database metrics ($ContainerName/$DbName)..."
    $metricsBefore = Get-SourceMetrics -Container $ContainerName -User $DbUser -Database $DbName

    if ($metricsBefore.item_count -le 0 -or $metricsBefore.movement_count -le 0) {
        throw 'Source database has zero items or stock_movements; refusing to export.'
    }
    if ($metricsBefore.other_actor_count -ne 0) {
        throw "Source database contains $($metricsBefore.other_actor_count) movement(s) with unexpected actor_username (only NULL or 'sample-import' allowed)."
    }
    if ($metricsBefore.quantity_mismatch_count -ne 0) {
        throw "Source database has $($metricsBefore.quantity_mismatch_count) per-item quantity <> sum(change) mismatch(es)."
    }

    $itemsCsvPath = Join-Path $stageDir 'items.csv'
    $movementsCsvPath = Join-Path $stageDir 'stock_movements.csv'

    $itemsCopySql = "COPY (SELECT id, sku, name, quantity, minimum_stock, unit_cost, archived, created_at, cost_currency, fx_snapshot FROM public.items ORDER BY id) TO STDOUT WITH (FORMAT csv, HEADER true, NULL '\N', ENCODING 'UTF8');"
    $movementsCopySql = "COPY (SELECT id, item_id, change, reason, created_at, actor_username FROM public.stock_movements ORDER BY id) TO STDOUT WITH (FORMAT csv, HEADER true, NULL '\N', ENCODING 'UTF8');"

    Write-Host 'Exporting public.items to items.csv...'
    Invoke-DockerPsqlToFile -Container $ContainerName -User $DbUser -Database $DbName -Sql $itemsCopySql -OutputFile $itemsCsvPath

    Write-Host 'Exporting public.stock_movements (excluding actor_user_id) to stock_movements.csv...'
    Invoke-DockerPsqlToFile -Container $ContainerName -User $DbUser -Database $DbName -Sql $movementsCopySql -OutputFile $movementsCsvPath

    $metricsAfter = Get-SourceMetrics -Container $ContainerName -User $DbUser -Database $DbName
    foreach ($key in $metricsBefore.Keys) {
        if ($metricsBefore[$key] -ne $metricsAfter[$key]) {
            throw "Source database changed during export ($key changed from $($metricsBefore[$key]) to $($metricsAfter[$key])); aborting."
        }
    }

    # Copy transfer scripts into bundle with LF line endings and UTF-8 (no BOM).
    $stagedImportSql = Join-Path $stageDir 'import-inventory.sql'
    $stagedRunImport = Join-Path $stageDir 'run-azure-import.ps1'
    Copy-NormalizedTextFile -SourcePath (Join-Path $PSScriptRoot 'import-inventory.sql') -DestinationPath $stagedImportSql
    Copy-NormalizedTextFile -SourcePath (Join-Path $PSScriptRoot 'run-azure-import.ps1') -DestinationPath $stagedRunImport

    $filesMap = [ordered]@{
        'items.csv'            = Get-LowerSha256 -Path $itemsCsvPath
        'stock_movements.csv'  = Get-LowerSha256 -Path $movementsCsvPath
        'import-inventory.sql' = Get-LowerSha256 -Path $stagedImportSql
        'run-azure-import.ps1' = Get-LowerSha256 -Path $stagedRunImport
    }

    $manifestObj = [ordered]@{
        schema_version = 1
        created_utc    = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        source         = "$ContainerName/$DbName"
        metrics        = $metricsBefore
        files          = $filesMap
    }

    $manifestJson = ($manifestObj | ConvertTo-Json -Depth 5) + "`n"
    $manifestPath = Join-Path $stageDir 'manifest.json'
    Write-Utf8LfFile -Path $manifestPath -Content $manifestJson

    $archiveFileName = "$BundleName.tar.gz"
    $archivePath = Join-Path $resolvedOutputRoot $archiveFileName
    $shaFilePath = "$archivePath.sha256"

    if (Test-Path -LiteralPath $archivePath) { Remove-Item -LiteralPath $archivePath -Force }
    if (Test-Path -LiteralPath $shaFilePath) { Remove-Item -LiteralPath $shaFilePath -Force }

    $null = & tar.exe -czf $archivePath -C $stageDir items.csv stock_movements.csv manifest.json import-inventory.sql run-azure-import.ps1
    if ($LASTEXITCODE -ne 0) {
        throw "tar.exe failed to create $archivePath (exit=$LASTEXITCODE)."
    }

    $archiveSha256 = Get-LowerSha256 -Path $archivePath
    Write-Utf8LfFile -Path $shaFilePath -Content ("$archiveSha256  $archiveFileName`n")

    $archiveSize = (Get-Item -LiteralPath $archivePath).Length

    Write-Host ''
    Write-Host 'Export complete:'
    Write-Host "  Archive:      $archivePath ($archiveSize bytes)"
    Write-Host "  SHA-256:      $archiveSha256"
    Write-Host "  SHA-256 file: $shaFilePath"
    Write-Host ("  Metrics:      items={0} (sum_qty={1}, max_id={2}), movements={3} (sum_change={4}, max_id={5}), null_actors={6}, sample_import_actors={7}, mismatches={8}" -f `
        $metricsBefore.item_count, $metricsBefore.sum_quantity, $metricsBefore.max_item_id, `
        $metricsBefore.movement_count, $metricsBefore.sum_change, $metricsBefore.max_movement_id, `
        $metricsBefore.null_actor_count, $metricsBefore.sample_import_count, $metricsBefore.quantity_mismatch_count)

    return [pscustomobject]@{
        ArchivePath   = $archivePath
        ArchiveName   = $archiveFileName
        ArchiveSha256 = $archiveSha256
        Sha256File    = $shaFilePath
        SizeBytes     = $archiveSize
        Metrics       = $metricsBefore
    }
}
finally {
    if (-not $KeepStaging -and $stageDir -and (Test-Path -LiteralPath $stageDir)) {
        Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
