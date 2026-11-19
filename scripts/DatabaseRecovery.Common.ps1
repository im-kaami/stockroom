# Shared helpers for Backup-Database.ps1 and Test-DatabaseRestore.ps1.
# Dot-source this file; it is written for Windows PowerShell 5.1. It reads no
# secrets: all database access uses the live container's local socket.

Set-StrictMode -Version 2.0

$script:RecoveryScriptRoot = $PSScriptRoot
$script:RecoveryRepoRoot = Split-Path $PSScriptRoot -Parent
$script:SourceComposeProject = 'cloud-inventory'
$script:SourceComposeService = 'db'
$script:SourceDataMount = '/var/lib/postgresql/data'
$script:DatabaseName = 'inventory'
$script:DatabaseAdmin = 'inventory_admin'
$script:BackupDirectory = Join-Path $script:RecoveryRepoRoot 'backups'

function Set-RecoverySource {
    # Selects which Compose project's `db` container is the source, and optionally where
    # backup artifacts are written. Defaults are the production names set above.
    param([string]$ProjectName, [string]$BackupDirectory)
    if ($ProjectName) {
        if ($ProjectName -notmatch '^[a-z0-9][a-z0-9_-]{0,62}$') { throw "Invalid Compose project name: $ProjectName" }
        $script:SourceComposeProject = $ProjectName
    }
    if ($BackupDirectory) {
        if (-not [IO.Path]::IsPathRooted($BackupDirectory)) { $BackupDirectory = Join-Path (Get-Location).Path $BackupDirectory }
        $script:BackupDirectory = [IO.Path]::GetFullPath($BackupDirectory)
    }
}

function Format-TableCounts {
    # 'items=19 stock_movements=39 ...' for whatever tables the fingerprint actually contains.
    param([Parameter(Mandatory)]$Fingerprint)
    return (@($Fingerprint.tables.PSObject.Properties | ForEach-Object { '{0}={1}' -f $_.Name, $_.Value.rows }) -join ' ')
}

function Invoke-Native {
    <# Runs a native command. Throws on a non-zero exit code unless -AllowFailure.
       stdout and stderr are captured separately, so stderr output never becomes a
       PowerShell error record. #>
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$InputText,
        [switch]$AllowFailure
    )
    $errorFile = [IO.Path]::GetTempFileName()
    $savedPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        if ($PSBoundParameters.ContainsKey('InputText')) {
            $output = $InputText | & $FilePath @Arguments 2>$errorFile
        }
        else {
            $output = & $FilePath @Arguments 2>$errorFile
        }
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $savedPreference
    }
    $standardError = ''
    try {
        $raw = Get-Content -LiteralPath $errorFile -Raw
        if ($null -ne $raw) { $standardError = $raw.Trim() }
    }
    finally {
        Remove-Item -LiteralPath $errorFile -Force -ErrorAction SilentlyContinue
    }
    $standardOutput = (@($output) | ForEach-Object { "$_" }) -join "`n"
    if ($exitCode -ne 0 -and -not $AllowFailure) {
        $shown = $standardError
        if ($shown.Length -gt 2000) { $shown = $shown.Substring(0, 2000) + '...' }
        $verb = ($Arguments | Select-Object -First 2) -join ' '
        throw "$FilePath $verb failed with exit code $exitCode. $shown"
    }
    [pscustomobject]@{ ExitCode = $exitCode; StdOut = $standardOutput; StdErr = $standardError }
}

function Invoke-Docker {
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [string]$InputText,
        [switch]$AllowFailure
    )
    $splat = @{ FilePath = 'docker'; Arguments = $Arguments }
    if ($PSBoundParameters.ContainsKey('InputText')) { $splat.InputText = $InputText }
    if ($AllowFailure) { $splat.AllowFailure = $true }
    Invoke-Native @splat
}

function Get-DockerObject {
    # Returns the first object from `docker <kind> inspect <name>`, or $null when absent.
    param([Parameter(Mandatory)][ValidateSet('container', 'volume', 'image')][string]$Kind, [Parameter(Mandatory)][string]$Name)
    $result = Invoke-Docker -AllowFailure -Arguments @($Kind, 'inspect', $Name)
    if ($result.ExitCode -ne 0) { return $null }
    $parsed = @($result.StdOut | ConvertFrom-Json)
    if ($parsed.Count -eq 0) { return $null }
    return $parsed[0]
}

function Get-LabelValue {
    param($Labels, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Labels) { return $null }
    $property = $Labels.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return [string]$property.Value
}

function Assert-DockerAvailable {
    $null = Invoke-Docker -Arguments @('version', '--format', '{{.Server.Version}}')
}

function Get-SourceContainer {
    # Finds the single running Compose database container by Compose labels.
    $result = Invoke-Docker -Arguments @(
        'ps', '--no-trunc', '--quiet',
        '--filter', "label=com.docker.compose.project=$script:SourceComposeProject",
        '--filter', "label=com.docker.compose.service=$script:SourceComposeService")
    $ids = @($result.StdOut -split "`n" | Where-Object { $_.Trim() })
    if ($ids.Count -ne 1) {
        throw "Expected exactly one running '$script:SourceComposeProject' '$script:SourceComposeService' container, found $($ids.Count). Start it with: docker compose up -d --wait db"
    }
    $container = Get-DockerObject -Kind container -Name $ids[0].Trim()
    if ($null -eq $container) { throw 'The source database container disappeared while it was being inspected.' }
    return $container
}

function Get-SourceIdentity {
    # Identity of the source container and its data volume, compared before/after to show nothing was replaced.
    param([Parameter(Mandatory)]$Container)
    $mount = @($Container.Mounts | Where-Object { $_.Destination -eq $script:SourceDataMount }) | Select-Object -First 1
    if ($null -eq $mount -or $mount.Type -ne 'volume') { throw "The source container does not keep $script:SourceDataMount on a named volume." }
    $volume = Get-DockerObject -Kind volume -Name $mount.Name
    if ($null -eq $volume) { throw "Cannot inspect source volume '$($mount.Name)'." }
    [ordered]@{
        containerId     = [string]$Container.Id
        containerName   = ([string]$Container.Name).TrimStart('/')
        startedAt       = [string]$Container.State.StartedAt
        restartCount    = [int]$Container.RestartCount
        running         = [bool]$Container.State.Running
        imageId         = [string]$Container.Image
        volumeName      = [string]$volume.Name
        volumeCreatedAt = [string]$volume.CreatedAt
        volumeMountpoint = [string]$volume.Mountpoint
        volumeDriver    = [string]$volume.Driver
    }
}

function Compare-SourceIdentity {
    # Returns a list of differences; empty means identical.
    param([Parameter(Mandatory)]$Before, [Parameter(Mandatory)]$After)
    $differences = @()
    foreach ($key in $Before.Keys) {
        if ([string]$Before[$key] -ne [string]$After[$key]) {
            $differences += "$key changed: '$($Before[$key])' -> '$($After[$key])'"
        }
    }
    return $differences
}

function Get-DatabaseFingerprint {
    param([Parameter(Mandatory)][string]$Container)
    # LF only: the script uses psql meta-commands (\if, \gset) that must not see a trailing CR.
    $sql = (Get-Content -LiteralPath (Join-Path $script:RecoveryScriptRoot 'sql\database-fingerprint.sql') -Raw) -replace "`r`n", "`n"
    $result = Invoke-Docker -InputText $sql -Arguments @(
        'exec', '-i', $Container, 'psql', '-U', $script:DatabaseAdmin, '-d', $script:DatabaseName,
        '-X', '-q', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-f', '-')
    $jsonLine = @($result.StdOut -split "`n" | Where-Object { $_.TrimStart().StartsWith('{') }) | Select-Object -Last 1
    if (-not $jsonLine) { throw 'The fingerprint query returned no JSON.' }
    $fingerprint = $jsonLine | ConvertFrom-Json
    $uncovered = @($fingerprint.coverage.tables_not_hashed) + @($fingerprint.coverage.schemas_not_covered)
    if ($uncovered.Count -gt 0) {
        throw "The fingerprint does not cover: $($uncovered -join ', '). Extend scripts/sql/database-fingerprint.sql before relying on backups."
    }
    return $fingerprint
}

function ConvertTo-FingerprintMap {
    # Flattens the comparable parts of a fingerprint (not 'info' or 'coverage') into key -> string.
    param([Parameter(Mandatory)]$Fingerprint)
    $map = [ordered]@{}
    foreach ($table in $Fingerprint.tables.PSObject.Properties) {
        $map["table:$($table.Name):rows"] = [string]$table.Value.rows
        $map["table:$($table.Name):sha256"] = [string]$table.Value.sha256
    }
    foreach ($item in $Fingerprint.invariants.PSObject.Properties) { $map["invariant:$($item.Name)"] = [string]$item.Value }
    foreach ($item in $Fingerprint.database.PSObject.Properties) { $map["database:$($item.Name)"] = [string]$item.Value }
    $map['sequences'] = (@($Fingerprint.sequences) -join "`n")
    foreach ($item in $Fingerprint.schema.PSObject.Properties) { $map["schema:$($item.Name)"] = (@($item.Value) -join "`n") }
    return $map
}

function Compare-Fingerprint {
    # Returns a list of human-readable differences; empty means identical.
    param([Parameter(Mandatory)]$Expected, [Parameter(Mandatory)]$Actual)
    $left = ConvertTo-FingerprintMap $Expected
    $right = ConvertTo-FingerprintMap $Actual
    $differences = @()
    foreach ($key in (@($left.Keys) + @($right.Keys) | Select-Object -Unique)) {
        $a = if ($left.Contains($key)) { $left[$key] } else { '<missing>' }
        $b = if ($right.Contains($key)) { $right[$key] } else { '<missing>' }
        if ($a -ceq $b) { continue }
        if ($a.Contains("`n") -or $b.Contains("`n")) {
            $delta = Compare-Object -ReferenceObject @($a -split "`n") -DifferenceObject @($b -split "`n") |
                ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }
            $differences += "${key}: " + ($delta -join ' ;; ')
        }
        else {
            $differences += "${key}: expected '$a' but found '$b'"
        }
    }
    return $differences
}

function Get-FileSha256 {
    param([Parameter(Mandatory)][string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Test-BackupIntegrity {
    # Rejects a dump whose size or SHA-256 differs from its manifest. Throws on mismatch.
    param([Parameter(Mandatory)][string]$DumpPath, [Parameter(Mandatory)]$Manifest)
    if (-not (Test-Path -LiteralPath $DumpPath -PathType Leaf)) { throw "Backup file not found: $DumpPath" }
    $actualSize = (Get-Item -LiteralPath $DumpPath).Length
    if ($actualSize -ne [int64]$Manifest.dump.sizeBytes) {
        throw "Checksum gate: size is $actualSize bytes but the manifest records $($Manifest.dump.sizeBytes)."
    }
    $actualHash = Get-FileSha256 $DumpPath
    if ($actualHash -ne ([string]$Manifest.dump.sha256).ToLowerInvariant()) {
        throw "Checksum gate: SHA-256 is $actualHash but the manifest records $($Manifest.dump.sha256)."
    }
}

function New-RunSuffix {
    # 'yyyyMMddTHHmmssZ-xxxxxxxx': sortable UTC time plus a random part, safe in docker names.
    return ((Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmss') + 'Z-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
}

function Write-Utf8File {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Text)
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false)))
}

function Get-ScriptRevision {
    $result = Invoke-Native -FilePath 'git' -Arguments @('-C', $script:RecoveryRepoRoot, 'rev-parse', '--short', 'HEAD') -AllowFailure
    if ($result.ExitCode -eq 0) { return $result.StdOut.Trim() }
    return 'unknown'
}
