<#
.SYNOPSIS
Provisions/updates the scheduled stockroom-analytics-sync Azure Container App Job
and optionally triggers a manual execution (-RunNow).

.DESCRIPTION
Host-side Azure CLI wrapper that manages the read-only InsightForge analytics sync job
(`stockroom-analytics-sync`) inside `cae-stockroom` (`rg-stockroom-prod`).

Job specification:
  - Schedule: `*/15 * * * *` (UTC), parallelism 1, replicaCompletionCount 1,
    replicaTimeout 240, replicaRetryLimit 0.
  - Role isolation: runs `OPS_MODE=analytics-sync` as `inventory_analytics` only
    (no admin DB credentials, no Azure Storage credentials).
  - Secrets: job-scoped `pg-analytics` (inventory_analytics password) and
    `insightforge-sync-secret` (ORG_DATASET_SYNC_SECRET), supplied via
    -AnalyticsPasswordFile / -SyncSecretFile, SecureString, or interactive hidden
    prompt. Secrets are written only to an ephemeral YAML file (deleted in finally)
    and NEVER passed on any command line or logged.
  - Manual run: pass `-RunNow` (either standalone against an existing job or after
    provisioning/updating) to start an immediate execution and wait for completion.

Exit code: 0 success, 1 any failure (stderr).

.PARAMETER ResourceGroupName
Azure resource group containing cae-stockroom. Default: rg-stockroom-prod.

.PARAMETER EnvironmentName
Azure Container Apps managed environment name. Default: cae-stockroom.

.PARAMETER JobName
Azure Container App Job name. Default: stockroom-analytics-sync.

.PARAMETER Image
Pinned ops container image reference (with :tag or @sha256:... digest).

.PARAMETER DbHost
Azure PostgreSQL Flexible Server FQDN.
Default: pg-stockroom-8592e6-dk.postgres.database.azure.com.

.PARAMETER Port
PostgreSQL TCP port. Default: 5432.

.PARAMETER DbName
Target PostgreSQL database name. Default: inventory.

.PARAMETER SyncUrl
InsightForge base HTTPS origin (e.g. https://insightforge.example.com). No path/query/fragment.

.PARAMETER DatasetIds
Comma-separated InsightForge dataset IDs (each 8-128 chars of A-Za-z0-9_-).

.PARAMETER AnalyticsPassword
Password for inventory_analytics as SecureString.

.PARAMETER AnalyticsPasswordFile
Path to a UTF-8 file containing the inventory_analytics password.

.PARAMETER SyncSecret
ORG_DATASET_SYNC_SECRET (>= 32 chars) as SecureString.

.PARAMETER SyncSecretFile
Path to a UTF-8 file containing ORG_DATASET_SYNC_SECRET (>= 32 chars).

.PARAMETER RegistryServer
Optional ACR server (e.g. stockroomacr.azurecr.io) when creating the job.

.PARAMETER RegistryIdentity
Optional managed identity resource ID (or 'system') for pulling from -RegistryServer.

.PARAMETER Cpu
Container vCPU allocation. Default: 0.25.

.PARAMETER Memory
Container memory allocation. Default: 0.5Gi.

.PARAMETER RunNow
Trigger an immediate manual execution of the Container App Job and wait for status.

.PARAMETER WaitTimeoutSeconds
Maximum seconds to wait for -RunNow execution completion. Default: 300.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Azure-SyncInsightForge.ps1 -Image "acrstockroom.azurecr.io/stockroom-ops@sha256:..." -SyncUrl "https://insightforge.example.com" -DatasetIds "ds_stockroom_prod_01" -AnalyticsPasswordFile C:\secrets\pg_analytics.txt -SyncSecretFile C:\secrets\sync_secret.txt -RunNow

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Azure-SyncInsightForge.ps1 -RunNow
#>
[CmdletBinding()]
param(
    [string]$ResourceGroupName = 'rg-stockroom-prod',
    [string]$EnvironmentName = 'cae-stockroom',
    [string]$JobName = 'stockroom-analytics-sync',
    [string]$Image = '',
    [string]$DbHost = 'pg-stockroom-8592e6-dk.postgres.database.azure.com',
    [int]$Port = 5432,
    [string]$DbName = 'inventory',
    [string]$SyncUrl = '',
    [string]$DatasetIds = '',
    [securestring]$AnalyticsPassword,
    [string]$AnalyticsPasswordFile = '',
    [securestring]$SyncSecret,
    [string]$SyncSecretFile = '',
    [string]$RegistryServer = '',
    [string]$RegistryIdentity = '',
    [double]$Cpu = 0.25,
    [string]$Memory = '0.5Gi',
    [switch]$RunNow,
    [ValidateRange(30, 1800)][int]$WaitTimeoutSeconds = 300
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'Azure-Postgres.Common.ps1')

function Format-YamlSingleQuoted {
    param([AllowEmptyString()][string]$Value)
    if ($null -eq $Value) { return "''" }
    return "'" + $Value.Replace("'", "''") + "'"
}

function Assert-AzureName {
    param(
        [Parameter(Mandatory)][string]$Value,
        [Parameter(Mandatory)][string]$ParameterName
    )
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]{0,89}\z') {
        throw "Invalid -$ParameterName '$Value'."
    }
}

function Assert-PinnedImage {
    param([Parameter(Mandatory)][string]$Value)
    $trimmed = $Value.Trim()
    if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed -match '\s') {
        throw '-Image must be a non-empty container image reference without whitespace.'
    }
    $hasDigest = $trimmed -match '@sha256:[0-9a-f]{64}\z'
    $lastSlash = $trimmed.LastIndexOf('/')
    $tail = if ($lastSlash -ge 0) { $trimmed.Substring($lastSlash + 1) } else { $trimmed }
    $hasTag = $tail -match '^[^:@]+:[^:@]+$'
    if (-not ($hasDigest -or $hasTag)) {
        throw '-Image must be pinned by digest (@sha256:...) or explicit tag (:tag).'
    }
    return $trimmed
}

function Assert-SyncUrl {
    param([Parameter(Mandatory)][string]$Value)
    $raw = $Value.Trim()
    if ([string]::IsNullOrWhiteSpace($raw)) {
        throw '-SyncUrl is required.'
    }
    if ($raw -match '[\x00-\x1F\x7F\s]' -or $raw.Contains('?') -or $raw.Contains('#')) {
        throw '-SyncUrl must not contain whitespace, control characters, query strings, or fragments.'
    }
    [uri]$uri = $null
    if (-not [uri]::TryCreate($raw, [UriKind]::Absolute, [ref]$uri)) {
        throw "-SyncUrl is not a valid URL: $raw"
    }
    if ($uri.Scheme -cne 'https') {
        throw '-SyncUrl must use https://.'
    }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) {
        throw '-SyncUrl must not contain embedded credentials.'
    }
    if ($uri.AbsolutePath -cne '/') {
        throw '-SyncUrl must be an origin only (no path).'
    }
    return $raw.TrimEnd('/')
}

function Assert-DatasetIds {
    param([Parameter(Mandatory)][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value -match '[\x00-\x1F\x7F]') {
        throw '-DatasetIds must be a comma-separated list of dataset IDs without control characters.'
    }
    $items = New-Object Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($part in ($Value -split ',')) {
        $id = $part.Trim()
        if ($id -cnotmatch '\A[A-Za-z0-9_-]{8,128}\z') {
            throw "Invalid dataset ID '$id' in -DatasetIds. Expected 8-128 chars of A-Za-z0-9_-."
        }
        if (-not $seen.Add($id)) {
            throw "Duplicate dataset ID '$id' in -DatasetIds."
        }
        $items.Add($id)
    }
    if ($items.Count -eq 0) {
        throw '-DatasetIds must include at least one dataset ID.'
    }
    return ($items -join ',')
}

function Read-SecretFromFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Label
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Label file not found: $Path"
    }
    $utf8 = New-Object Text.UTF8Encoding($false, $true)
    try {
        $text = $utf8.GetString([IO.File]::ReadAllBytes($Path))
    }
    catch {
        throw "$Label file must be valid UTF-8 text."
    }
    $text = $text.TrimStart([char]0xFEFF)
    if ($text.EndsWith("`r`n")) { $text = $text.Substring(0, $text.Length - 2) }
    elseif ($text.EndsWith("`n")) { $text = $text.Substring(0, $text.Length - 1) }
    if ([string]::IsNullOrEmpty($text)) {
        throw "$Label file cannot be empty."
    }
    return $text
}

function Resolve-JobSecret {
    param(
        [securestring]$SecureValue,
        [string]$FilePath,
        [string]$PromptLabel,
        [switch]$RequireConfirm
    )
    if ($null -ne $SecureValue -and $SecureValue.Length -gt 0) {
        return (ConvertFrom-AzureSecureString -Value $SecureValue)
    }
    if (-not [string]::IsNullOrWhiteSpace($FilePath)) {
        return (Read-SecretFromFile -Path $FilePath -Label $PromptLabel)
    }
    return (Resolve-AzureSecret -PromptLabel $PromptLabel -RequireConfirm:$RequireConfirm)
}

$exitCode = 0
$analyticsPlain = $null
$syncSecretPlain = $null
$tempYamlPath = $null

try {
    Assert-AzureName -Value $ResourceGroupName -ParameterName 'ResourceGroupName'
    Assert-AzureName -Value $EnvironmentName -ParameterName 'EnvironmentName'
    Assert-AzureName -Value $JobName -ParameterName 'JobName'
    $null = Resolve-AzCli

    $existingCheck = Invoke-AzCli -Arguments @(
        'containerapp', 'job', 'show',
        '--name', $JobName,
        '--resource-group', $ResourceGroupName,
        '--output', 'json'
    ) -AllowFailure
    $existingJob = $null
    if ($existingCheck.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($existingCheck.StdOut)) {
        $existingJob = $existingCheck.StdOut | ConvertFrom-Json
    }

    $hasProvisionInputs = (
        -not [string]::IsNullOrWhiteSpace($Image) -or
        -not [string]::IsNullOrWhiteSpace($SyncUrl) -or
        -not [string]::IsNullOrWhiteSpace($DatasetIds) -or
        ($null -ne $AnalyticsPassword -and $AnalyticsPassword.Length -gt 0) -or
        -not [string]::IsNullOrWhiteSpace($AnalyticsPasswordFile) -or
        ($null -ne $SyncSecret -and $SyncSecret.Length -gt 0) -or
        -not [string]::IsNullOrWhiteSpace($SyncSecretFile)
    )

    if ($RunNow -and -not $hasProvisionInputs) {
        if ($null -eq $existingJob) {
            throw "Container App Job '$JobName' does not exist in '$ResourceGroupName'. Supply provisioning parameters (-Image, -SyncUrl, -DatasetIds) first."
        }
        Write-Host "Using existing Container App Job '$JobName' in '$ResourceGroupName' (-RunNow)."
    }
    else {
        Assert-AzurePgHost -DbHost $DbHost
        Assert-AzurePgPort -Port $Port
        Assert-AzurePgIdentifier -Value $DbName -ParameterName 'DbName' -AllowUpperAndHyphen
        $pinnedImage = Assert-PinnedImage -Value $Image
        $validatedSyncUrl = Assert-SyncUrl -Value $SyncUrl
        $validatedDatasetIds = Assert-DatasetIds -Value $DatasetIds

        $analyticsPlain = Resolve-JobSecret -SecureValue $AnalyticsPassword -FilePath $AnalyticsPasswordFile -PromptLabel 'PostgreSQL inventory_analytics password'
        if ($analyticsPlain -match '[\x00-\x1F\x7F]') {
            throw 'Analytics password must not contain control characters.'
        }

        $syncSecretPlain = Resolve-JobSecret -SecureValue $SyncSecret -FilePath $SyncSecretFile -PromptLabel 'InsightForge ORG_DATASET_SYNC_SECRET (>= 32 chars)'
        if ($syncSecretPlain.Length -lt 32 -or $syncSecretPlain.Length -gt 512) {
            throw 'ORG_DATASET_SYNC_SECRET must be between 32 and 512 characters.'
        }
        if ($syncSecretPlain -cne $syncSecretPlain.Trim() -or $syncSecretPlain -match '[\x00-\x1F\x7F]') {
            throw 'ORG_DATASET_SYNC_SECRET must not contain control characters or leading/trailing whitespace.'
        }

        $envRes = Invoke-AzCli -Arguments @(
            'containerapp', 'env', 'show',
            '--name', $EnvironmentName,
            '--resource-group', $ResourceGroupName,
            '--output', 'json'
        )
        $envObj = $envRes.StdOut | ConvertFrom-Json
        $environmentId = [string]$envObj.id
        $location = [string]$envObj.location
        if ([string]::IsNullOrWhiteSpace($environmentId) -or [string]::IsNullOrWhiteSpace($location)) {
            throw "Could not resolve environmentId/location for Container Apps environment '$EnvironmentName'."
        }

        $yaml = New-Object Collections.Generic.List[string]
        $yaml.Add('location: ' + (Format-YamlSingleQuoted $location))

        # Preserve or apply managed identity configuration if present.
        if (-not [string]::IsNullOrWhiteSpace($RegistryIdentity) -and $RegistryIdentity -cne 'system') {
            $yaml.Add('identity:')
            $yaml.Add("  type: 'UserAssigned'")
            $yaml.Add('  userAssignedIdentities:')
            $yaml.Add('    ' + (Format-YamlSingleQuoted $RegistryIdentity) + ': {}')
        }
        elseif (-not [string]::IsNullOrWhiteSpace($RegistryIdentity) -and $RegistryIdentity -ceq 'system') {
            $yaml.Add('identity:')
            $yaml.Add("  type: 'SystemAssigned'")
        }
        elseif ($null -ne $existingJob -and $null -ne $existingJob.PSObject.Properties['identity'] -and $null -ne $existingJob.identity) {
            $idType = [string]$existingJob.identity.type
            if (-not [string]::IsNullOrWhiteSpace($idType) -and $idType -cne 'None') {
                $yaml.Add('identity:')
                $yaml.Add('  type: ' + (Format-YamlSingleQuoted $idType))
                $uaiProp = $existingJob.identity.PSObject.Properties['userAssignedIdentities']
                if ($null -ne $uaiProp -and $null -ne $uaiProp.Value) {
                    $uaiKeys = @($uaiProp.Value.PSObject.Properties | ForEach-Object { $_.Name })
                    if ($uaiKeys.Count -gt 0) {
                        $yaml.Add('  userAssignedIdentities:')
                        foreach ($k in $uaiKeys) {
                            $yaml.Add('    ' + (Format-YamlSingleQuoted $k) + ': {}')
                        }
                    }
                }
            }
        }

        $yaml.Add('properties:')
        $yaml.Add('  environmentId: ' + (Format-YamlSingleQuoted $environmentId))
        $yaml.Add('  configuration:')
        $yaml.Add("    triggerType: 'Schedule'")
        $yaml.Add('    replicaTimeout: 240')
        $yaml.Add('    replicaRetryLimit: 0')
        $yaml.Add('    scheduleTriggerConfig:')
        $yaml.Add("      cronExpression: '*/15 * * * *'")
        $yaml.Add('      parallelism: 1')
        $yaml.Add('      replicaCompletionCount: 1')
        $yaml.Add('    secrets:')
        $yaml.Add("      - name: 'pg-analytics'")
        $yaml.Add('        value: ' + (Format-YamlSingleQuoted $analyticsPlain))
        $yaml.Add("      - name: 'insightforge-sync-secret'")
        $yaml.Add('        value: ' + (Format-YamlSingleQuoted $syncSecretPlain))

        if (-not [string]::IsNullOrWhiteSpace($RegistryServer)) {
            $yaml.Add('    registries:')
            $yaml.Add('      - server: ' + (Format-YamlSingleQuoted $RegistryServer.Trim()))
            if (-not [string]::IsNullOrWhiteSpace($RegistryIdentity)) {
                $yaml.Add('        identity: ' + (Format-YamlSingleQuoted $RegistryIdentity.Trim()))
            }
        }
        elseif ($null -ne $existingJob -and $null -ne $existingJob.properties.configuration.PSObject.Properties['registries']) {
            $existingRegs = @($existingJob.properties.configuration.registries)
            if ($existingRegs.Count -gt 0) {
                $yaml.Add('    registries:')
                foreach ($reg in $existingRegs) {
                    if ($null -eq $reg) { continue }
                    $yaml.Add('      - server: ' + (Format-YamlSingleQuoted ([string]$reg.server)))
                    $regIdProp = $reg.PSObject.Properties['identity']
                    if ($null -ne $regIdProp -and -not [string]::IsNullOrWhiteSpace([string]$regIdProp.Value)) {
                        $yaml.Add('        identity: ' + (Format-YamlSingleQuoted ([string]$regIdProp.Value)))
                    }
                }
            }
        }

        $yaml.Add('  template:')
        $yaml.Add('    containers:')
        $yaml.Add('      - name: ' + (Format-YamlSingleQuoted $JobName))
        $yaml.Add('        image: ' + (Format-YamlSingleQuoted $pinnedImage))
        $yaml.Add('        resources:')
        $yaml.Add("          cpu: $([string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0}', $Cpu))")
        $yaml.Add('          memory: ' + (Format-YamlSingleQuoted $Memory))
        $yaml.Add('        env:')
        $envRows = @(
            @{ Name = 'OPS_MODE'; Value = 'analytics-sync'; SecretRef = $null },
            @{ Name = 'PGHOST'; Value = $DbHost; SecretRef = $null },
            @{ Name = 'PGPORT'; Value = [string]$Port; SecretRef = $null },
            @{ Name = 'PGDATABASE'; Value = $DbName; SecretRef = $null },
            @{ Name = 'PGUSER'; Value = 'inventory_analytics'; SecretRef = $null },
            @{ Name = 'DB_SSLROOTCERT'; Value = '/etc/ssl/certs/ca-certificates.crt'; SecretRef = $null },
            @{ Name = 'INSIGHTFORGE_SYNC_URL'; Value = $validatedSyncUrl; SecretRef = $null },
            @{ Name = 'INSIGHTFORGE_SYNC_DATASET_IDS'; Value = $validatedDatasetIds; SecretRef = $null },
            @{ Name = 'PGPASSWORD'; Value = $null; SecretRef = 'pg-analytics' },
            @{ Name = 'ORG_DATASET_SYNC_SECRET'; Value = $null; SecretRef = 'insightforge-sync-secret' }
        )
        foreach ($row in $envRows) {
            $yaml.Add('          - name: ' + (Format-YamlSingleQuoted $row.Name))
            if ($null -ne $row.SecretRef) {
                $yaml.Add('            secretRef: ' + (Format-YamlSingleQuoted $row.SecretRef))
            }
            else {
                $yaml.Add('            value: ' + (Format-YamlSingleQuoted $row.Value))
            }
        }

        $tempYamlPath = Join-Path ([IO.Path]::GetTempPath()) ("stockroom-analytics-sync-" + [guid]::NewGuid().ToString('N') + '.yaml')
        Write-AzureUtf8File -Path $tempYamlPath -Text (($yaml -join "`n") + "`n")

        $redact = @($analyticsPlain, $syncSecretPlain)
        if ($null -eq $existingJob) {
            Write-Host "Creating Azure Container App Job '$JobName' in '$ResourceGroupName' (env=$EnvironmentName, schedule='*/15 * * * *' UTC)..."
            $null = Invoke-AzCli -Arguments @(
                'containerapp', 'job', 'create',
                '--name', $JobName,
                '--resource-group', $ResourceGroupName,
                '--yaml', $tempYamlPath,
                '--output', 'none'
            ) -Redact $redact
            Write-Host "OK: Created Container App Job '$JobName'."
        }
        else {
            Write-Host "Updating Azure Container App Job '$JobName' in '$ResourceGroupName' (env=$EnvironmentName, schedule='*/15 * * * *' UTC)..."
            $null = Invoke-AzCli -Arguments @(
                'containerapp', 'job', 'update',
                '--name', $JobName,
                '--resource-group', $ResourceGroupName,
                '--yaml', $tempYamlPath,
                '--output', 'none'
            ) -Redact $redact
            Write-Host "OK: Updated Container App Job '$JobName'."
        }
    }

    if ($RunNow) {
        Write-Host "Starting manual execution of '$JobName'..."
        $startRes = Invoke-AzCli -Arguments @(
            'containerapp', 'job', 'start',
            '--name', $JobName,
            '--resource-group', $ResourceGroupName,
            '--output', 'json'
        )
        $startObj = $startRes.StdOut | ConvertFrom-Json
        $execName = [string]$startObj.name
        if ([string]::IsNullOrWhiteSpace($execName)) {
            throw 'az containerapp job start did not return an execution name.'
        }
        Write-Host "Started execution: $execName"

        $deadline = [DateTime]::UtcNow.AddSeconds($WaitTimeoutSeconds)
        $finalStatus = 'Unknown'
        $startTime = ''
        $endTime = ''
        while ([DateTime]::UtcNow -lt $deadline) {
            Start-Sleep -Seconds 5
            $showRes = Invoke-AzCli -Arguments @(
                'containerapp', 'job', 'execution', 'show',
                '--name', $JobName,
                '--resource-group', $ResourceGroupName,
                '--job-execution-name', $execName,
                '--output', 'json'
            )
            $execObj = $showRes.StdOut | ConvertFrom-Json
            $finalStatus = [string]$execObj.properties.status
            if ($null -ne $execObj.properties.PSObject.Properties['startTime']) {
                $startTime = [string]$execObj.properties.startTime
            }
            if ($null -ne $execObj.properties.PSObject.Properties['endTime']) {
                $endTime = [string]$execObj.properties.endTime
            }
            if ($finalStatus -in @('Succeeded', 'Failed')) {
                break
            }
        }

        Write-Host "Execution $execName status=$finalStatus start=$startTime end=$endTime"
        if ($finalStatus -cne 'Succeeded') {
            throw "Container App Job execution '$execName' ended with status '$finalStatus'."
        }
    }
}
catch {
    $message = $_.Exception.Message
    foreach ($secret in @($analyticsPlain, $syncSecretPlain)) {
        if (-not [string]::IsNullOrEmpty($secret)) { $message = $message.Replace($secret, '***') }
    }
    [Console]::Error.WriteLine("ERROR: $message")
    $exitCode = 1
}
finally {
    if ($tempYamlPath -and (Test-Path -LiteralPath $tempYamlPath)) {
        try { Remove-Item -LiteralPath $tempYamlPath -Force }
        catch { [Console]::Error.WriteLine("WARNING: Failed to delete temporary YAML file: $tempYamlPath") }
    }
}

exit $exitCode
