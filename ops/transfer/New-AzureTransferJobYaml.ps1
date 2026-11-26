[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$JobShowJsonPath,
    [Parameter(Mandatory)][string]$BlobName,
    [Parameter(Mandatory)][string]$BlobSha256,
    [Parameter(Mandatory)][string]$OutputYamlPath
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Format-YamlSingleQuoted {
    param([AllowEmptyString()][string]$Value)
    return "'" + $Value.Replace("'", "''") + "'"
}

$sha = $BlobSha256.Trim().ToLowerInvariant()
if ($sha -notmatch '^[0-9a-f]{64}$') {
    throw 'BlobSha256 must be a 64-character hexadecimal SHA-256 digest.'
}
if ([string]::IsNullOrWhiteSpace($BlobName)) {
    throw 'BlobName must not be empty.'
}
if (-not (Test-Path -LiteralPath $JobShowJsonPath -PathType Leaf)) {
    throw "Job show JSON file not found: $JobShowJsonPath"
}

$job = Get-Content -LiteralPath $JobShowJsonPath -Raw | ConvertFrom-Json
$containers = @($job.properties.template.containers)
if ($containers.Count -lt 1) {
    throw 'No containers found at properties.template.containers in job JSON.'
}
$c = $containers[0]

$containerName = [string]$c.name
$image = [string]$c.image
if ([string]::IsNullOrWhiteSpace($containerName) -or [string]::IsNullOrWhiteSpace($image)) {
    throw 'Container name or image missing in job JSON.'
}

$envEntries = New-Object System.Collections.Generic.List[object]
foreach ($e in @($c.env)) {
    if ($null -eq $e) { continue }
    $eName = [string]$e.name
    if ($eName -in @('TRANSFER_BLOB_NAME', 'TRANSFER_BLOB_SHA256')) { continue }
    $secRefProp = $e.PSObject.Properties['secretRef']
    $valProp = $e.PSObject.Properties['value']
    if ($null -ne $secRefProp -and -not [string]::IsNullOrWhiteSpace([string]$secRefProp.Value)) {
        $envEntries.Add([pscustomobject]@{ Name = $eName; SecretRef = [string]$secRefProp.Value; Value = $null })
    }
    else {
        $valText = if ($null -ne $valProp -and $null -ne $valProp.Value) { [string]$valProp.Value } else { '' }
        $envEntries.Add([pscustomobject]@{ Name = $eName; SecretRef = $null; Value = $valText })
    }
}
$envEntries.Add([pscustomobject]@{ Name = 'TRANSFER_BLOB_NAME'; SecretRef = $null; Value = $BlobName })
$envEntries.Add([pscustomobject]@{ Name = 'TRANSFER_BLOB_SHA256'; SecretRef = $null; Value = $sha })

$bootstrapLines = @(
    '$ErrorActionPreference = ''Stop''',
    '$b = $env:TRANSFER_BLOB_NAME',
    '$s = $env:TRANSFER_BLOB_SHA256.Trim().ToLowerInvariant()',
    'if (-not $b -or -not $s) { throw ''TRANSFER_BLOB_NAME and TRANSFER_BLOB_SHA256 are required.'' }',
    '$d = "/tmp/stockroom-bootstrap-$([guid]::NewGuid().ToString(''N''))"',
    '$a = "$d/bundle.tar.gz"',
    '$x = "$d/extract"',
    'try {',
    '  New-Item -ItemType Directory -Path $x -Force | Out-Null',
    '  if ($env:AZURE_CLIENT_ID) {',
    '    $null = & az login --identity --client-id $env:AZURE_CLIENT_ID --allow-no-subscriptions --output none 2>$null',
    '    if ($LASTEXITCODE -ne 0) { throw ''Managed identity login failed.'' }',
    '  }',
    '  $null = & az storage blob download --account-name $env:AZURE_STORAGE_ACCOUNT --container-name $env:AZURE_BLOB_CONTAINER --name $b --file $a --auth-mode login --no-progress --output none',
    '  if ($LASTEXITCODE -ne 0) { throw ''Blob download failed.'' }',
    '  $h = (Get-FileHash -LiteralPath $a -Algorithm SHA256).Hash.ToLowerInvariant()',
    '  if ($h -ne $s) { throw "Archive SHA-256 mismatch: expected $s got $h" }',
    '  $null = & tar -xzf $a -C $x --no-same-owner --no-same-permissions run-azure-import.ps1',
    '  if ($LASTEXITCODE -ne 0) { throw ''Failed to extract run-azure-import.ps1.'' }',
    '  & pwsh -NoLogo -NoProfile -NonInteractive -File "$x/run-azure-import.ps1" -LocalArchivePath $a -ExpectedSha256 $s',
    '  exit $LASTEXITCODE',
    '} finally {',
    '  if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }',
    '}'
)

$yaml = New-Object System.Collections.Generic.List[string]
$yaml.Add('containers:')
$yaml.Add('  - name: ' + (Format-YamlSingleQuoted $containerName))
$yaml.Add('    image: ' + (Format-YamlSingleQuoted $image))
$yaml.Add('    command:')
$yaml.Add("      - 'pwsh'")
$yaml.Add("      - '-NoProfile'")
$yaml.Add("      - '-NonInteractive'")
$yaml.Add("      - '-Command'")
$yaml.Add('      - |-')
foreach ($line in $bootstrapLines) {
    $yaml.Add('        ' + $line)
}

if ($null -ne $c.PSObject.Properties['resources'] -and $null -ne $c.resources) {
    $cpuProp = $c.resources.PSObject.Properties['cpu']
    $memProp = $c.resources.PSObject.Properties['memory']
    if ($null -ne $cpuProp -and $null -ne $memProp) {
        $yaml.Add('    resources:')
        $yaml.Add('      cpu: ' + ([string]$cpuProp.Value))
        $yaml.Add('      memory: ' + (Format-YamlSingleQuoted ([string]$memProp.Value)))
    }
}

$yaml.Add('    env:')
foreach ($entry in $envEntries) {
    $yaml.Add('      - name: ' + (Format-YamlSingleQuoted $entry.Name))
    if ($null -ne $entry.SecretRef) {
        $yaml.Add('        secretRef: ' + (Format-YamlSingleQuoted $entry.SecretRef))
    }
    else {
        $yaml.Add('        value: ' + (Format-YamlSingleQuoted $entry.Value))
    }
}

$outParent = Split-Path -Parent $OutputYamlPath
if ($outParent -and -not (Test-Path -LiteralPath $outParent)) {
    New-Item -ItemType Directory -Path $outParent -Force | Out-Null
}
[IO.File]::WriteAllText($OutputYamlPath, ($yaml -join "`n") + "`n", $utf8NoBom)
Write-Host "Wrote JobExecutionTemplate YAML to $OutputYamlPath (container=$containerName, image=$image, envCount=$($envEntries.Count))."
