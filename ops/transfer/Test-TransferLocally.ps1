[CmdletBinding()]
param(
    [string]$OpsImage = 'acrstockroom8592e6.azurecr.io/stockroom-ops:v2',
    [string]$PostgresImage = 'postgres:17',
    [string]$SourceContainer = 'cloud-inventory-db-1'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function New-RandomPassword {
    $bytes = New-Object byte[] 24
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return 'T!' + [Convert]::ToBase64String($bytes).Replace('+', 'A').Replace('/', 'B').Replace('=', '9')
}

function Write-EnvFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][hashtable]$Values
    )
    $lines = foreach ($k in $Values.Keys) { "$k=$($Values[$k])" }
    [IO.File]::WriteAllText($Path, ($lines -join "`n") + "`n", $utf8NoBom)
}

function Invoke-DockerCapture {
    param([Parameter(Mandatory)][string[]]$Arguments)
    $stdout = New-Object System.Collections.Generic.List[string]
    $stderr = New-Object System.Collections.Generic.List[string]
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $raw = @(& docker @Arguments 2>&1)
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    foreach ($item in $raw) {
        if ($item -is [System.Management.Automation.ErrorRecord]) {
            $stderr.Add([string]$item)
        }
        else {
            $stdout.Add([string]$item)
        }
    }
    return [pscustomobject]@{
        ExitCode = $code
        StdOut   = ($stdout -join "`n")
        StdErr   = ($stderr -join "`n")
    }
}

function Assert-True {
    param(
        [Parameter(Mandatory)][bool]$Condition,
        [Parameter(Mandatory)][string]$Message
    )
    if (-not $Condition) {
        throw "ASSERTION FAILED: $Message"
    }
    Write-Host "  [PASS] $Message"
}

$suffix = [guid]::NewGuid().ToString('N').Substring(0, 8)
$netName = "stockroom-transfer-net-$suffix"
$pgContainer = "stockroom-transfer-pg-$suffix"
$tempDir = Join-Path ([IO.Path]::GetTempPath()) "stockroom-transfer-test-$suffix"

$adminUser = 'stockroomadmin'
$adminPassword = New-RandomPassword
$appUser = 'inventory_app'
$appPassword = New-RandomPassword
$ikramPassword = New-RandomPassword

try {
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

    Write-Host '=== Step 1: Export live local inventory from cloud-inventory-db-1 ==='
    $exportScript = Join-Path $PSScriptRoot 'Export-LocalInventory.ps1'
    $exportInfo = & $exportScript -ContainerName $SourceContainer
    Assert-True ($null -ne $exportInfo -and (Test-Path -LiteralPath $exportInfo.ArchivePath -PathType Leaf)) "Exported archive exists: $($exportInfo.ArchiveName)"
    Assert-True ($exportInfo.Metrics.item_count -eq 1819) 'Source items count is 1,819'
    Assert-True ($exportInfo.Metrics.movement_count -eq 18068) 'Source stock_movements count is 18,068'
    Assert-True ($exportInfo.Metrics.sum_quantity -eq 110584) 'Source sum(quantity) is 110,584'
    Assert-True ($exportInfo.Metrics.sum_change -eq 110584) 'Source sum(change) is 110,584'

    Write-Host ''
    Write-Host "=== Step 2: Start disposable $PostgresImage on isolated network $netName ==="
    $netRes = Invoke-DockerCapture -Arguments @('network', 'create', $netName)
    Assert-True ($netRes.ExitCode -eq 0) "Created isolated Docker network $netName"

    $pgEnvFile = Join-Path $tempDir 'pg.env'
    Write-EnvFile -Path $pgEnvFile -Values @{
        POSTGRES_USER     = $adminUser
        POSTGRES_PASSWORD = $adminPassword
        POSTGRES_DB       = 'inventory'
    }

    $pgStart = Invoke-DockerCapture -Arguments @(
        'run', '-d',
        '--name', $pgContainer,
        '--network', $netName,
        '--env-file', $pgEnvFile,
        $PostgresImage
    )
    Assert-True ($pgStart.ExitCode -eq 0) "Started disposable Postgres 17 container $pgContainer"

    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        $probe = Invoke-DockerCapture -Arguments @('exec', $pgContainer, 'pg_isready', '-U', $adminUser, '-d', 'inventory')
        if ($probe.ExitCode -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 1
    }
    Assert-True $ready 'Disposable Postgres 17 is ready'

    Write-Host ''
    Write-Host "=== Step 3: Apply migrations 0001..0004 and seed ikram using $OpsImage ==="
    $migrateEnvFile = Join-Path $tempDir 'migrate.env'
    Write-EnvFile -Path $migrateEnvFile -Values @{
        OPS_MODE                = 'migrate-apply'
        DB_HOST                 = $pgContainer
        DB_NAME                 = 'inventory'
        DB_PORT                 = '5432'
        DB_SSLMODE              = 'disable'
        AZURE_PG_ADMIN_USER     = $adminUser
        AZURE_PG_ADMIN_PASSWORD = $adminPassword
        AZURE_PG_APP_USER       = $appUser
        AZURE_PG_APP_PASSWORD   = $appPassword
    }
    $migRun = Invoke-DockerCapture -Arguments @(
        'run', '--rm',
        '--network', $netName,
        '--env-file', $migrateEnvFile,
        $OpsImage
    )
    Assert-True ($migRun.ExitCode -eq 0) "Applied migrations 0001..0004 via $OpsImage"

    $seedEnvFile = Join-Path $tempDir 'seed.env'
    Write-EnvFile -Path $seedEnvFile -Values @{
        OPS_MODE                = 'seed-user'
        DB_HOST                 = $pgContainer
        DB_NAME                 = 'inventory'
        DB_PORT                 = '5432'
        DB_SSLMODE              = 'disable'
        AZURE_PG_ADMIN_USER     = $adminUser
        AZURE_PG_ADMIN_PASSWORD = $adminPassword
        AZURE_PG_APP_USER       = $appUser
        AZURE_PG_APP_PASSWORD   = $appPassword
        STOCKROOM_USER          = 'ikram'
        STOCKROOM_USER_ROLE     = 'operator'
        STOCKROOM_USER_PASSWORD = $ikramPassword
    }
    $seedRun = Invoke-DockerCapture -Arguments @(
        'run', '--rm',
        '--network', $netName,
        '--env-file', $seedEnvFile,
        $OpsImage
    )
    Assert-True ($seedRun.ExitCode -eq 0) "Seeded operator 'ikram' via $OpsImage"

    # Record pre-import cryptographic digest of ikram's full row (without exposing hash).
    $preIkramQuery = "SELECT id, username, role, disabled, encode(sha256(convert_to(id::text || '|' || username || '|' || display_name || '|' || role || '|' || password_hash || '|' || disabled::text || '|' || created_at::text || '|' || password_changed_at::text, 'UTF8')), 'hex') FROM public.app_users WHERE username = 'ikram';"
    $preIkram = Invoke-DockerCapture -Arguments @('exec', $pgContainer, 'psql', '-U', $adminUser, '-d', 'inventory', '-X', '-q', '-At', '-c', $preIkramQuery)
    Assert-True ($preIkram.ExitCode -eq 0 -and $preIkram.StdOut.Trim() -match '^1\|ikram\|operator\|f\|[0-9a-f]{64}$') 'Pre-import state matches Azure (ikram is id=1 operator, disabled=false)'
    $preIkramDigest = $preIkram.StdOut.Trim().Split('|')[4]

    Write-Host ''
    Write-Host "=== Step 4: Test A - First transfer run inside $OpsImage using .tar.gz bundle ==="
    $transferEnvFile = Join-Path $tempDir 'transfer.env'
    Write-EnvFile -Path $transferEnvFile -Values @{
        DB_HOST                 = $pgContainer
        DB_NAME                 = 'inventory'
        DB_PORT                 = '5432'
        DB_SSLMODE              = 'disable'
        AZURE_PG_ADMIN_USER     = $adminUser
        AZURE_PG_ADMIN_PASSWORD = $adminPassword
        AZURE_PG_APP_USER       = $appUser
        AZURE_PG_APP_PASSWORD   = $appPassword
        TRANSFER_BLOB_SHA256    = $exportInfo.ArchiveSha256
    }

    # Same bootstrap command pattern used in Azure one-time job YAML, pointed at mounted archive.
    $localBootstrap = @'
$ErrorActionPreference = 'Stop'
$a = '/transfer-in/bundle.tar.gz'
$s = $env:TRANSFER_BLOB_SHA256.Trim().ToLowerInvariant()
$d = "/tmp/stockroom-bootstrap-$([guid]::NewGuid().ToString('N'))"
try {
  New-Item -ItemType Directory -Path $d -Force | Out-Null
  $h = (Get-FileHash -LiteralPath $a -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($h -ne $s) { throw "Archive SHA-256 mismatch: expected $s got $h" }
  $null = & tar -xzf $a -C $d --no-same-owner --no-same-permissions run-azure-import.ps1
  if ($LASTEXITCODE -ne 0) { throw 'Failed to extract run-azure-import.ps1.' }
  & pwsh -NoLogo -NoProfile -NonInteractive -File "$d/run-azure-import.ps1" -LocalArchivePath $a -ExpectedSha256 $s
  exit $LASTEXITCODE
} finally {
  if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
}
'@

    $encodedBootstrap = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($localBootstrap))
    $mountSpec = "$($exportInfo.ArchivePath):/transfer-in/bundle.tar.gz:ro"
    $run1 = Invoke-DockerCapture -Arguments @(
        'run', '--rm',
        '--network', $netName,
        '--env-file', $transferEnvFile,
        '-v', $mountSpec,
        '--entrypoint', 'pwsh',
        $OpsImage,
        '-NoProfile', '-NonInteractive', '-EncodedCommand', $encodedBootstrap
    )
    if ($run1.ExitCode -ne 0) {
        Write-Host $run1.StdOut
        Write-Host $run1.StdErr
    }
    Assert-True ($run1.ExitCode -eq 0) 'First transfer run succeeded cleanly (exit 0)'
    Write-Host ($run1.StdOut -split "`n" | ForEach-Object { "    $_" } | Out-String).TrimEnd()

    # Independently verify all database invariants after Run 1.
    $verifySql = @'
SELECT
    (SELECT count(*) FROM public.items),
    (SELECT coalesce(sum(quantity), 0) FROM public.items),
    (SELECT coalesce(max(id), 0) FROM public.items),
    (SELECT count(*) FROM public.stock_movements),
    (SELECT coalesce(sum(change), 0) FROM public.stock_movements),
    (SELECT coalesce(max(id), 0) FROM public.stock_movements),
    (SELECT count(*) FROM public.stock_movements WHERE actor_user_id IS NULL AND actor_username IS NULL),
    (SELECT count(*) FROM public.stock_movements WHERE actor_username = 'sample-import' AND actor_user_id = (SELECT id FROM public.app_users WHERE username = 'sample-import')),
    (SELECT count(*) FROM public.stock_movements WHERE actor_username IS NOT NULL AND actor_username <> 'sample-import'),
    (SELECT count(*) FROM public.items i LEFT JOIN (SELECT item_id, sum(change) s FROM public.stock_movements GROUP BY item_id) m ON m.item_id = i.id WHERE i.quantity <> coalesce(m.s, 0)),
    (SELECT count(*) FROM public.app_users),
    (SELECT id::text || ':' || role || ':' || disabled::text || ':' || (password_hash ~ '^\$argon2id\$')::text FROM public.app_users WHERE username = 'sample-import'),
    (SELECT convalidated::text || ':' || pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'public.stock_movements'::regclass AND conname = 'stock_movements_actor_required'),
    (SELECT last_value::text || ':' || is_called::text FROM public.items_id_seq),
    (SELECT last_value::text || ':' || is_called::text FROM public.stock_movements_id_seq);
'@
    $vRes = Invoke-DockerCapture -Arguments @('exec', $pgContainer, 'psql', '-U', $adminUser, '-d', 'inventory', '-X', '-q', '-At', '-c', $verifySql)
    Assert-True ($vRes.ExitCode -eq 0) 'Post-import invariant query succeeded'
    $v = $vRes.StdOut.Trim().Split('|')
    Assert-True ($v[0] -eq '1819') "items count = $($v[0]) (expected 1819)"
    Assert-True ($v[1] -eq '110584') "items sum(quantity) = $($v[1]) (expected 110584)"
    Assert-True ($v[2] -eq '1834') "items max(id) = $($v[2]) (expected 1834)"
    Assert-True ($v[3] -eq '18068') "stock_movements count = $($v[3]) (expected 18068)"
    Assert-True ($v[4] -eq '110584') "stock_movements sum(change) = $($v[4]) (expected 110584)"
    Assert-True ($v[5] -eq '18070') "stock_movements max(id) = $($v[5]) (expected 18070)"
    Assert-True ($v[6] -eq '39') "NULL actor movements = $($v[6]) (expected 39)"
    Assert-True ($v[7] -eq '18029') "sample-import actor movements = $($v[7]) (expected 18029)"
    Assert-True ($v[8] -eq '0') "other actor movements = $($v[8]) (expected 0)"
    Assert-True ($v[9] -eq '0') "per-item quantity mismatches = $($v[9]) (expected 0)"
    Assert-True ($v[10] -eq '2') "app_users count = $($v[10]) (expected 2)"
    Assert-True ($v[11] -eq '2:viewer:true:true') "sample-import user = $($v[11]) (expected 2:viewer:true:true)"
    Assert-True ($v[12] -eq 'false:CHECK ((actor_user_id IS NOT NULL)) NOT VALID') "stock_movements_actor_required = $($v[12])"
    Assert-True ($v[13] -eq '1834:true') "items_id_seq = $($v[13]) (expected 1834:true)"
    Assert-True ($v[14] -eq '18070:true') "stock_movements_id_seq = $($v[14]) (expected 18070:true)"

    $postIkram = Invoke-DockerCapture -Arguments @('exec', $pgContainer, 'psql', '-U', $adminUser, '-d', 'inventory', '-X', '-q', '-At', '-c', $preIkramQuery)
    $postIkramDigest = $postIkram.StdOut.Trim().Split('|')[4]
    Assert-True ($postIkramDigest -eq $preIkramDigest) 'Operator ikram row is byte-for-byte identical before and after import'

    Write-Host ''
    Write-Host '=== Step 5: Test B - Second run fails cleanly on empty-target guard ==='
    $run2 = Invoke-DockerCapture -Arguments @(
        'run', '--rm',
        '--network', $netName,
        '--env-file', $transferEnvFile,
        '-v', $mountSpec,
        '--entrypoint', 'pwsh',
        $OpsImage,
        '-NoProfile', '-NonInteractive', '-EncodedCommand', $encodedBootstrap
    )
    Assert-True ($run2.ExitCode -ne 0 -and ($run2.StdErr -match 'Empty-target guard')) 'Second run failed cleanly with Empty-target guard'

    $afterRun2 = Invoke-DockerCapture -Arguments @('exec', $pgContainer, 'psql', '-U', $adminUser, '-d', 'inventory', '-X', '-q', '-At', '-c', 'SELECT (SELECT count(*) FROM public.items), (SELECT count(*) FROM public.stock_movements), (SELECT count(*) FROM public.app_users);')
    Assert-True ($afterRun2.StdOut.Trim() -eq '1819|18068|2') "Counts unchanged after blocked second run ($($afterRun2.StdOut.Trim()))"

    Write-Host ''
    Write-Host '=== Step 6: Test C - NULL-actor insert as inventory_app fails with SQLSTATE 23514 ==='
    $appEnvFile = Join-Path $tempDir 'app.env'
    Write-EnvFile -Path $appEnvFile -Values @{
        PGPASSWORD = $appPassword
        PGSSLMODE  = 'disable'
    }
    $nullActorRes = Invoke-DockerCapture -Arguments @(
        'run', '--rm',
        '--network', $netName,
        '--env-file', $appEnvFile,
        '--entrypoint', 'psql',
        $OpsImage,
        '-h', $pgContainer, '-p', '5432', '-U', $appUser, '-d', 'inventory',
        '-X', '-v', 'ON_ERROR_STOP=1', '-v', 'VERBOSITY=sqlstate',
        '-c', 'BEGIN;',
        '-c', "INSERT INTO public.stock_movements (id, item_id, change, reason) OVERRIDING SYSTEM VALUE VALUES (-1, (SELECT min(id) FROM public.items), 1, 'test null actor');",
        '-c', 'ROLLBACK;'
    )
    Assert-True ($nullActorRes.ExitCode -ne 0 -and ($nullActorRes.StdErr -match '23514')) 'NULL-actor insert as inventory_app rejected with SQLSTATE 23514'

    Write-Host ''
    Write-Host '=== Step 7: Test D - New item + movement as inventory_app with actor ikram gets IDs 1835 & 18071 ==='
    $nextIdSql = @'
WITH new_item AS (
    INSERT INTO public.items (sku, name, quantity, minimum_stock, unit_cost, cost_currency)
    VALUES ('SKU-TRANSFER-TEST-1835', 'Transfer Sequence Verification Item', 5, 1, 12.50, 'USD')
    RETURNING id
),
new_move AS (
    INSERT INTO public.stock_movements (item_id, change, reason, actor_user_id, actor_username)
    SELECT new_item.id, 5, 'Sequence verification receipt', u.id, u.username
    FROM new_item
    JOIN public.app_users u ON u.username = 'ikram'
    RETURNING id
)
SELECT (SELECT id FROM new_item), (SELECT id FROM new_move);
'@
    $nextIdRes = Invoke-DockerCapture -Arguments @(
        'run', '--rm',
        '--network', $netName,
        '--env-file', $appEnvFile,
        '--entrypoint', 'psql',
        $OpsImage,
        '-h', $pgContainer, '-p', '5432', '-U', $appUser, '-d', 'inventory',
        '-X', '-q', '-At', '-v', 'ON_ERROR_STOP=1',
        '-c', 'BEGIN;',
        '-c', $nextIdSql,
        '-c', 'ROLLBACK;'
    )
    Assert-True ($nextIdRes.ExitCode -eq 0 -and $nextIdRes.StdOut.Trim() -eq '1835|18071') "Next inserted IDs as inventory_app = $($nextIdRes.StdOut.Trim()) (expected 1835|18071)"

    Write-Host ''
    Write-Host '=== Step 8: Test E - Reporting views (migration 0003) and privilege boundaries ==='
    $viewsRes = Invoke-DockerCapture -Arguments @(
        'exec', $pgContainer, 'psql', '-U', $adminUser, '-d', 'inventory', '-X', '-q', '-At',
        '-c', 'SELECT (SELECT count(*) FROM analytics.item_stock), (SELECT coalesce(sum(quantity), 0) FROM analytics.item_stock), (SELECT count(*) FROM analytics.stock_movement_daily), (SELECT coalesce(sum(net), 0) FROM analytics.stock_movement_daily), (SELECT coalesce(sum(movement_count), 0) FROM analytics.stock_movement_daily);'
    )
    Assert-True ($viewsRes.ExitCode -eq 0) 'Analytics views queried cleanly'
    $vp = $viewsRes.StdOut.Trim().Split('|')
    Assert-True ($vp[0] -eq '1819' -and $vp[1] -eq '110584') "analytics.item_stock = $($vp[0]) rows, sum_qty=$($vp[1])"
    Assert-True ([int64]$vp[2] -gt 0 -and $vp[3] -eq '110584' -and $vp[4] -eq '18068') "analytics.stock_movement_daily = $($vp[2]) rows, net=$($vp[3]), moves=$($vp[4])"

    $appDeniedViews = Invoke-DockerCapture -Arguments @(
        'run', '--rm',
        '--network', $netName,
        '--env-file', $appEnvFile,
        '--entrypoint', 'psql',
        $OpsImage,
        '-h', $pgContainer, '-p', '5432', '-U', $appUser, '-d', 'inventory',
        '-X', '-v', 'ON_ERROR_STOP=1', '-v', 'VERBOSITY=sqlstate',
        '-c', 'SELECT count(*) FROM analytics.item_stock;'
    )
    Assert-True ($appDeniedViews.ExitCode -ne 0 -and ($appDeniedViews.StdErr -match '42501')) 'inventory_app remains denied (42501) on analytics.item_stock'

    Write-Host ''
    Write-Host '=== Step 9: Test F - Offline Azure JobExecutionTemplate YAML schema validation ==='
    $mockJobJson = Join-Path $tempDir 'mock-job-show.json'
    $mockYaml = Join-Path $tempDir 'transfer-exec.yaml'
    $mockJobObj = @{
        properties = @{
            template = @{
                containers = @(
                    @{
                        name      = 'stockroom-db-setup'
                        image     = 'acrstockroom8592e6.azurecr.io/stockroom-ops:v2'
                        resources = @{ cpu = 0.5; memory = '1Gi'; ephemeralStorage = '2Gi' }
                        env       = @(
                            @{ name = 'OPS_MODE'; value = 'migrate-dry-run' },
                            @{ name = 'AZURE_CLIENT_ID'; value = '00000000-0000-0000-0000-000000000000' },
                            @{ name = 'AZURE_STORAGE_ACCOUNT'; value = 'ststockroom8592e6' },
                            @{ name = 'AZURE_BLOB_CONTAINER'; value = 'pg-backups' },
                            @{ name = 'DB_HOST'; value = 'pg-stockroom-8592e6.postgres.database.azure.com' },
                            @{ name = 'DB_NAME'; value = 'inventory' },
                            @{ name = 'AZURE_PG_ADMIN_USER'; value = 'stockroomadmin' },
                            @{ name = 'AZURE_PG_ADMIN_PASSWORD'; secretRef = 'azure-pg-admin-password' },
                            @{ name = 'AZURE_PG_APP_USER'; value = 'inventory_app' },
                            @{ name = 'AZURE_PG_APP_PASSWORD'; secretRef = 'azure-pg-app-password' },
                            @{ name = 'DB_SSLROOTCERT'; value = '/etc/ssl/certs/ca-certificates.crt' }
                        )
                    }
                )
            }
        }
    }
    [IO.File]::WriteAllText($mockJobJson, ($mockJobObj | ConvertTo-Json -Depth 10), $utf8NoBom)

    $yamlScript = Join-Path $PSScriptRoot 'New-AzureTransferJobYaml.ps1'
    & $yamlScript `
        -JobShowJsonPath $mockJobJson `
        -BlobName ("one-time-transfer/" + $exportInfo.ArchiveName) `
        -BlobSha256 $exportInfo.ArchiveSha256 `
        -OutputYamlPath $mockYaml

    $yamlValidatePy = @'
import sys, yaml
from azure.cli.command_modules.containerapp import custom
with open('/transfer-yaml/transfer-exec.yaml', 'r', encoding='utf-8') as f:
    raw = yaml.safe_load(f)
deserializer = custom.create_deserializer()
obj = deserializer('JobExecutionTemplate', raw)
d = custom._convert_object_from_snake_to_camel_case(custom._object_to_dict(obj))
custom._remove_additional_attributes(d)
d = custom.clean_null_values(d)
c = d['containers'][0]
env_map = {e['name']: e for e in c['env']}
assert c['name'] == 'stockroom-db-setup', c['name']
assert c['image'] == 'acrstockroom8592e6.azurecr.io/stockroom-ops:v2', c['image']
assert c['command'][0] == 'pwsh' and len(c['command']) == 5, c['command']
assert env_map['AZURE_PG_ADMIN_PASSWORD'].get('secretRef') == 'azure-pg-admin-password'
assert env_map['AZURE_PG_APP_PASSWORD'].get('secretRef') == 'azure-pg-app-password'
assert env_map['TRANSFER_BLOB_NAME']['value'].startswith('one-time-transfer/')
assert len(env_map['TRANSFER_BLOB_SHA256']['value']) == 64
assert 'ephemeralStorage' not in c.get('resources', {})
print(f"VALID_YAML containers={len(d['containers'])} env={len(c['env'])} secretRefs=2")
'@
    $yamlValidatePath = Join-Path $tempDir 'validate.py'
    [IO.File]::WriteAllText($yamlValidatePath, $yamlValidatePy.Replace("`r`n", "`n") + "`n", $utf8NoBom)
    $yamlCheck = Invoke-DockerCapture -Arguments @(
        'run', '--rm',
        '-v', "${tempDir}:/transfer-yaml:ro",
        '--entrypoint', '/opt/az/bin/python3',
        $OpsImage,
        '/transfer-yaml/validate.py'
    )
    Assert-True ($yamlCheck.ExitCode -eq 0 -and ($yamlCheck.StdOut -match 'VALID_YAML')) "Generated YAML passes az CLI JobExecutionTemplate deserializer ($($yamlCheck.StdOut.Trim()))"

    Write-Host ''
    Write-Host '================================================================'
    Write-Host 'ALL LOCAL TRANSFER VERIFICATION TESTS PASSED!'
    Write-Host "Verified Archive: $($exportInfo.ArchivePath)"
    Write-Host "Verified SHA-256: $($exportInfo.ArchiveSha256)"
    Write-Host '================================================================'
}
finally {
    Write-Host ''
    Write-Host 'Cleaning up disposable test resources...'
    $null = Invoke-DockerCapture -Arguments @('rm', '-f', $pgContainer)
    $null = Invoke-DockerCapture -Arguments @('network', 'rm', $netName)
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Host "Cleanup complete (removed $pgContainer, $netName, and temp files)."
}
