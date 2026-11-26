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

function Get-OriginalMovementHash {
    # Present only once stock_movements has the actor columns (migration 0002): the hash of the
    # five original columns, equal to the older whole-row 'sha256' while the history is unchanged.
    param([Parameter(Mandatory)]$Fingerprint)
    $entry = $Fingerprint.tables.PSObject.Properties['stock_movements']
    if ($null -eq $entry) { return $null }
    $property = $entry.Value.PSObject.Properties['original_columns_sha256']
    if ($null -eq $property) { return $null }
    return [string]$property.Value
}

function Get-EphemeralAuthTables {
    # Names of ephemeral auth tables when this fingerprint's schema contains them.
    # Their rows are excluded from backups and from fingerprints; a recovery signs everybody out
    # and invalidates pending invite/verification/reset tokens.
    param([Parameter(Mandatory)]$Fingerprint)
    $present = @()
    foreach ($name in @('auth_sessions', 'auth_login_throttle', 'auth_oidc_states', 'auth_account_invites', 'auth_action_tokens', 'auth_action_throttle')) {
        if (@($Fingerprint.schema.columns | Where-Object { ([string]$_).StartsWith("$name.") }).Count -gt 0) { $present += $name }
    }
    return $present
}

# Entries of fingerprint.schema that exist only in fingerprints written after they were introduced
# (database-fingerprint.sql reports routine_definitions only once public.app_users exists). A manifest
# from before that (schema version 3 backups) cannot contain them.
$script:LegacyOptionalSchemaKeys = @('routine_definitions')

function Get-FingerprintLegacyGaps {
    # Names of optional schema entries that the EXPECTED side (normally a backup manifest) cannot have
    # because it predates them, while the ACTUAL side reports them. Those are the only entries that a
    # comparison skips, and callers are expected to say so. Nothing is skipped when the expected
    # fingerprint already carries auth_sessions.user_password_changed_at (migration 0004): every
    # fingerprint written from then on includes the entries, so a missing one there is a difference.
    param([Parameter(Mandatory)]$Expected, [Parameter(Mandatory)]$Actual)
    $revisionColumn = @($Expected.schema.columns | Where-Object { ([string]$_).StartsWith('auth_sessions.user_password_changed_at|') }).Count -gt 0
    if ($revisionColumn) { return @() }
    $gaps = @()
    foreach ($name in $script:LegacyOptionalSchemaKeys) {
        if (($null -eq $Expected.schema.PSObject.Properties[$name]) -and ($null -ne $Actual.schema.PSObject.Properties[$name])) { $gaps += $name }
    }
    return $gaps
}

function ConvertTo-FingerprintMap {
    # Flattens the comparable parts of a fingerprint (not 'info' or 'coverage') into key -> string.
    # -OriginalMovementColumns compares stock_movements through the original-column hash only
    # (used when exactly one side predates the actor columns). -SkipSchemaKeys leaves out the named
    # entries of 'schema' (see Get-FingerprintLegacyGaps).
    param([Parameter(Mandatory)]$Fingerprint, [switch]$OriginalMovementColumns, [string[]]$SkipSchemaKeys = @())
    $map = [ordered]@{}
    foreach ($table in $Fingerprint.tables.PSObject.Properties) {
        $map["table:$($table.Name):rows"] = [string]$table.Value.rows
        if ($OriginalMovementColumns -and $table.Name -eq 'stock_movements') {
            $original = Get-OriginalMovementHash $Fingerprint
            $map["table:$($table.Name):original_columns_sha256"] = $(if ($null -ne $original) { $original } else { [string]$table.Value.sha256 })
            continue
        }
        $map["table:$($table.Name):sha256"] = [string]$table.Value.sha256
        $originalHash = $table.Value.PSObject.Properties['original_columns_sha256']
        if ($null -ne $originalHash) { $map["table:$($table.Name):original_columns_sha256"] = [string]$originalHash.Value }
    }
    foreach ($item in $Fingerprint.invariants.PSObject.Properties) { $map["invariant:$($item.Name)"] = [string]$item.Value }
    foreach ($item in $Fingerprint.database.PSObject.Properties) { $map["database:$($item.Name)"] = [string]$item.Value }
    $map['sequences'] = (@($Fingerprint.sequences) -join "`n")
    foreach ($item in $Fingerprint.schema.PSObject.Properties) {
        if ($SkipSchemaKeys -contains $item.Name) { continue }
        $map["schema:$($item.Name)"] = (@($item.Value) -join "`n")
    }
    return $map
}

function Compare-Fingerprint {
    # Returns a list of human-readable differences; empty means identical.
    param([Parameter(Mandatory)]$Expected, [Parameter(Mandatory)]$Actual)
    # One side from before migration 0002 and one after: adding NULL columns changed the
    # whole-row text of every stock_movements row, so compare the original five columns only.
    $mixed = ($null -eq (Get-OriginalMovementHash $Expected)) -ne ($null -eq (Get-OriginalMovementHash $Actual))
    # An expected side that predates an optional schema entry (an old manifest) is not compared for it;
    # the other direction, and any manifest that has the entry, stay strict.
    $legacyGaps = @(Get-FingerprintLegacyGaps -Expected $Expected -Actual $Actual)
    $left = ConvertTo-FingerprintMap $Expected -OriginalMovementColumns:$mixed -SkipSchemaKeys $legacyGaps
    $right = ConvertTo-FingerprintMap $Actual -OriginalMovementColumns:$mixed -SkipSchemaKeys $legacyGaps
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
