# Shared helpers for Azure Database for PostgreSQL Flexible Server (PostgreSQL 17)
# and Azure Blob Storage operational scripts.
# Written for Windows PowerShell 5.1+ (Set-StrictMode -Version 2.0).
#
# Security guarantees:
# - Strict TLS (PGSSLMODE=verify-full) by default; configurable -SslMode for local testing.
# - Secrets (DB passwords, app passwords, password hashes, SAS tokens) NEVER appear on any
#   command line or in logs: they travel only via child process environment variables
#   (forwarded by `docker run -e VAR` without `=value`) or UTF-8 standard input.
# - Automatic client resolution: prefers native PostgreSQL 17 tools on PATH and falls back
#   cleanly to `docker run --rm postgres:17`.

Set-StrictMode -Version 2.0

$script:AzureScriptRoot = $PSScriptRoot
$script:AzureRepoRoot = Split-Path $PSScriptRoot -Parent
$script:AzurePostgresImage = 'postgres:17'
$script:AzureDefaultSslMode = 'verify-full'
$script:AzureValidSslModes = @('disable', 'allow', 'prefer', 'require', 'verify-ca', 'verify-full')
$script:AzureLegacyOptionalSchemaKeys = @('routine_definitions')

function ConvertFrom-AzureSecureString {
    param([Parameter(Mandatory)][securestring]$Value)
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
}

function Resolve-AzureSecret {
    <# Resolves a secret from SecureString parameter, process environment variable, or hidden prompt.
       Returns $null only when -AllowEmpty is specified and no value is supplied. #>
    param(
        [securestring]$SecureValue,
        [string]$EnvVarName,
        [string]$PromptLabel = 'Secret',
        [switch]$AllowEmpty,
        [switch]$RequireConfirm
    )
    if ($null -ne $SecureValue -and $SecureValue.Length -gt 0) {
        return (ConvertFrom-AzureSecureString -Value $SecureValue)
    }
    if ($EnvVarName) {
        $fromEnv = [Environment]::GetEnvironmentVariable($EnvVarName, 'Process')
        if (-not [string]::IsNullOrEmpty($fromEnv)) { return $fromEnv }
    }
    if ($AllowEmpty) { return $null }

    $first = Read-Host -Prompt $PromptLabel -AsSecureString
    $plain = ConvertFrom-AzureSecureString -Value $first
    if ([string]::IsNullOrEmpty($plain)) {
        throw "$PromptLabel cannot be empty."
    }
    if ($RequireConfirm) {
        $second = Read-Host -Prompt "Confirm $PromptLabel" -AsSecureString
        $repeat = ConvertFrom-AzureSecureString -Value $second
        if ($plain -cne $repeat) { throw "The two entries for $PromptLabel do not match." }
    }
    return $plain
}

function Assert-AzurePgHost {
    param([Parameter(Mandatory)][string]$DbHost)
    if ([string]::IsNullOrWhiteSpace($DbHost)) {
        throw '-DbHost must be a non-empty hostname or IP address.'
    }
    if ($DbHost -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]{0,252}\z') {
        throw "Invalid -DbHost '$DbHost'. Expected a hostname or IPv4 address without scheme, port, or whitespace."
    }
}

function Assert-AzurePgPort {
    param([Parameter(Mandatory)][int]$Port)
    if ($Port -lt 1 -or $Port -gt 65535) {
        throw "Invalid -Port $Port. Must be between 1 and 65535."
    }
}

function Assert-AzurePgIdentifier {
    param(
        [Parameter(Mandatory)][string]$Value,
        [Parameter(Mandatory)][string]$ParameterName,
        [switch]$AllowUpperAndHyphen
    )
    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw "-$ParameterName must be non-empty."
    }
    $pattern = if ($AllowUpperAndHyphen) { '\A[A-Za-z_][A-Za-z0-9_-]{0,62}\z' } else { '\A[a-z_][a-z0-9_]{0,62}\z' }
    if ($Value -cnotmatch $pattern) {
        if ($AllowUpperAndHyphen) {
            throw "Invalid -$ParameterName '$Value'. Use 1-63 letters, digits, '_' or '-', starting with a letter or '_'."
        }
        throw "Invalid -$ParameterName '$Value'. Use 1-63 lowercase letters, digits, or '_', starting with a lowercase letter or '_'."
    }
}

function Assert-AzureSslMode {
    param([Parameter(Mandatory)][string]$SslMode)
    if ($script:AzureValidSslModes -notcontains $SslMode) {
        throw "Invalid -SslMode '$SslMode'. Allowed values: $($script:AzureValidSslModes -join ', ')."
    }
}

function Assert-AzureStorageAccountName {
    param([Parameter(Mandatory)][string]$StorageAccountName)
    if ($StorageAccountName -cnotmatch '\A[a-z0-9]{3,24}\z') {
        throw "Invalid -StorageAccountName '$StorageAccountName'. Azure storage account names must be 3-24 lowercase letters and digits."
    }
}

function Assert-AzureContainerName {
    param([Parameter(Mandatory)][string]$ContainerName)
    if ($ContainerName -cnotmatch '\A[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])\z' -or $ContainerName.Contains('--')) {
        throw "Invalid -ContainerName '$ContainerName'. Azure Blob container names must be 3-63 lowercase letters, digits, or single hyphens."
    }
}

function Format-AzureBlobPrefix {
    param([string]$Prefix)
    if ([string]::IsNullOrWhiteSpace($Prefix)) { return '' }
    $clean = $Prefix.Replace('\', '/').Trim('/')
    if ($clean -match '[\x00-\x1F\x7F]' -or $clean.Contains('..')) {
        throw "Invalid -BlobPrefix '$Prefix'."
    }
    if (-not $clean) { return '' }
    return "$clean/"
}

function New-AzurePgConnection {
    param(
        [Parameter(Mandatory)][string]$DbHost,
        [int]$Port = 5432,
        [Parameter(Mandatory)][string]$DbName,
        [Parameter(Mandatory)][string]$User,
        [Parameter(Mandatory)][string]$Password,
        [string]$SslMode = 'verify-full',
        [string]$SslRootCert = '',
        [ValidateSet('Auto', 'Native', 'Docker')][string]$ClientMode = 'Auto',
        [string]$PostgresImage = $script:AzurePostgresImage,
        [int]$ConnectTimeoutSeconds = 15,
        [string]$ApplicationName = 'stockroom-azure-ops'
    )
    Assert-AzurePgHost -DbHost $DbHost
    Assert-AzurePgPort -Port $Port
    Assert-AzurePgIdentifier -Value $DbName -ParameterName 'DbName' -AllowUpperAndHyphen
    Assert-AzurePgIdentifier -Value $User -ParameterName 'User' -AllowUpperAndHyphen
    Assert-AzureSslMode -SslMode $SslMode
    if ([string]::IsNullOrEmpty($Password)) {
        throw 'Database password cannot be empty.'
    }
    $resolvedRootCert = ''
    if (-not [string]::IsNullOrWhiteSpace($SslRootCert)) {
        if ($SslRootCert -ceq 'system') {
            $resolvedRootCert = 'system'
        }
        else {
            if (-not (Test-Path -LiteralPath $SslRootCert -PathType Leaf)) {
                throw "SSL root certificate file not found: $SslRootCert"
            }
            $resolvedRootCert = (Resolve-Path -LiteralPath $SslRootCert).Path
        }
    }
    [pscustomobject]@{
        Host                  = $DbHost
        Port                  = $Port
        Database              = $DbName
        User                  = $User
        Password              = $Password
        SslMode               = $SslMode
        SslRootCert           = $resolvedRootCert
        ClientMode            = $ClientMode
        PostgresImage         = $PostgresImage
        ConnectTimeoutSeconds = $ConnectTimeoutSeconds
        ApplicationName       = $ApplicationName
    }
}

function Copy-AzurePgConnection {
    param(
        [Parameter(Mandatory)]$Connection,
        [string]$DbName,
        [string]$User,
        [string]$Password,
        [string]$ApplicationName
    )
    New-AzurePgConnection `
        -DbHost $Connection.Host `
        -Port $Connection.Port `
        -DbName $(if ($PSBoundParameters.ContainsKey('DbName')) { $DbName } else { $Connection.Database }) `
        -User $(if ($PSBoundParameters.ContainsKey('User')) { $User } else { $Connection.User }) `
        -Password $(if ($PSBoundParameters.ContainsKey('Password')) { $Password } else { $Connection.Password }) `
        -SslMode $Connection.SslMode `
        -SslRootCert $Connection.SslRootCert `
        -ClientMode $Connection.ClientMode `
        -PostgresImage $Connection.PostgresImage `
        -ConnectTimeoutSeconds $Connection.ConnectTimeoutSeconds `
        -ApplicationName $(if ($PSBoundParameters.ContainsKey('ApplicationName')) { $ApplicationName } else { $Connection.ApplicationName })
}

function Format-WindowsArgument {
    param([AllowEmptyString()][string]$Value)
    if ($null -eq $Value -or $Value.Length -eq 0) { return '""' }
    if ($Value -notmatch '[\s"]') { return $Value }
    # Standard Windows CommandLineToArgvW escaping: double backslashes before a quote or end-of-arg.
    $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

function Invoke-AzureNativeProcess {
    <# Runs a native executable or .cmd script with separate stdout/stderr capture,
       exact UTF-8 (no BOM) stdin, isolated environment variables (for secrets),
       and mandatory secret redaction on captured output. #>
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$InputText,
        [hashtable]$Environment = @{},
        [string[]]$Redact = @(),
        [string]$WorkingDirectory
    )
    $quoted = @($Arguments | ForEach-Object { Format-WindowsArgument -Value $_ })
    $startInfo = New-Object Diagnostics.ProcessStartInfo
    $startInfo.FileName = $FilePath
    $startInfo.Arguments = ($quoted -join ' ')
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    if ($WorkingDirectory) { $startInfo.WorkingDirectory = $WorkingDirectory }
    foreach ($key in $Environment.Keys) {
        if ($null -eq $Environment[$key]) {
            if ($startInfo.EnvironmentVariables.ContainsKey($key)) {
                $startInfo.EnvironmentVariables.Remove($key)
            }
        }
        else {
            $startInfo.EnvironmentVariables[$key] = [string]$Environment[$key]
        }
    }

    $process = New-Object Diagnostics.Process
    $process.StartInfo = $startInfo
    try {
        try { $null = $process.Start() }
        catch { throw "Cannot start '$FilePath': $($_.Exception.Message)" }
        $outputTask = $process.StandardOutput.ReadToEndAsync()
        $errorTask = $process.StandardError.ReadToEndAsync()
        if ($PSBoundParameters.ContainsKey('InputText')) {
            $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($InputText)
            try {
                $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
                $process.StandardInput.BaseStream.Flush()
            }
            catch [IO.IOException] { } # process exited early; exit code and stderr explain why
        }
        try { $process.StandardInput.Close() } catch [IO.IOException] { }
        $process.WaitForExit()
        $exitCode = $process.ExitCode
        $standardOutput = $outputTask.Result.Replace("`r`n", "`n").Trim()
        $standardError = $errorTask.Result.Replace("`r`n", "`n").Trim()
    }
    finally {
        $process.Dispose()
    }
    foreach ($secret in $Redact) {
        if (-not [string]::IsNullOrEmpty($secret)) {
            $standardOutput = $standardOutput.Replace($secret, '***')
            $standardError = $standardError.Replace($secret, '***')
        }
    }
    [pscustomobject]@{
        ExitCode = $exitCode
        StdOut   = $standardOutput
        StdErr   = $standardError
    }
}

function Resolve-AzCli {
    <# Resolves the Azure CLI executable on PATH or standard Windows install paths. #>
    $cmd = Get-Command 'az' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $cmd -and $cmd.Source) { return $cmd.Source }
    $candidates = @(
        'C:\Program Files\Microsoft SDKs\Azure\CLI2\wbin\az.cmd',
        'C:\Program Files (x86)\Microsoft SDKs\Azure\CLI2\wbin\az.cmd'
    )
    foreach ($path in $candidates) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    }
    throw 'Azure CLI (az) was not found on PATH or in standard Windows install directories. Install Azure CLI and run `az login`.'
}

function Invoke-AzCli {
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [hashtable]$Environment = @{},
        [string[]]$Redact = @(),
        [switch]$AllowFailure
    )
    $azPath = Resolve-AzCli
    $result = Invoke-AzureNativeProcess -FilePath $azPath -Arguments $Arguments -Environment $Environment -Redact $Redact
    if ($result.ExitCode -ne 0 -and -not $AllowFailure) {
        $shown = $result.StdErr
        if (-not $shown) { $shown = $result.StdOut }
        if ($shown.Length -gt 1500) { $shown = $shown.Substring(0, 1500) + '...' }
        $verb = ($Arguments | Select-Object -First 3) -join ' '
        throw "az $verb failed (exit code $($result.ExitCode)): $shown"
    }
    return $result
}

function Assert-AzureDockerAvailable {
    $dockerCmd = Get-Command 'docker' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $dockerCmd) {
        throw 'Docker is not installed or not on PATH, and native PostgreSQL 17 client tools were not found.'
    }
    $check = Invoke-AzureNativeProcess -FilePath $dockerCmd.Source -Arguments @('version', '--format', '{{.Server.Version}}')
    if ($check.ExitCode -ne 0) {
        throw "Docker daemon is not available (needed as PostgreSQL 17 client fallback): $($check.StdErr)"
    }
    return $dockerCmd.Source
}

function Resolve-AzurePgClient {
    <# Resolves psql, pg_dump, or pg_restore.
       In Auto mode, uses native client tools on PATH when their major version is >= 17,
       otherwise falls back transparently to `docker run --rm postgres:17`. #>
    param(
        [Parameter(Mandatory)][ValidateSet('psql', 'pg_dump', 'pg_restore')][string]$Tool,
        [ValidateSet('Auto', 'Native', 'Docker')][string]$ClientMode = 'Auto',
        [string]$PostgresImage = $script:AzurePostgresImage
    )
    if ($ClientMode -in @('Auto', 'Native')) {
        $native = Get-Command $Tool -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $native -and $native.Source) {
            if ($ClientMode -eq 'Native') {
                return [pscustomobject]@{ Mode = 'Native'; Tool = $Tool; Executable = $native.Source; Image = $null }
            }
            $ver = Invoke-AzureNativeProcess -FilePath $native.Source -Arguments @('--version')
            if ($ver.ExitCode -eq 0 -and $ver.StdOut -match '\b(\d+)\.\d+') {
                if ([int]$Matches[1] -ge 17) {
                    return [pscustomobject]@{ Mode = 'Native'; Tool = $Tool; Executable = $native.Source; Image = $null }
                }
            }
        }
        elseif ($ClientMode -eq 'Native') {
            throw "Native PostgreSQL client '$Tool' was not found on PATH (-ClientMode Native)."
        }
    }
    $dockerPath = Assert-AzureDockerAvailable
    return [pscustomobject]@{ Mode = 'Docker'; Tool = $Tool; Executable = $dockerPath; Image = $PostgresImage }
}

function Get-AzurePgEnvForInvocation {
    param(
        [Parameter(Mandatory)]$Connection,
        [Parameter(Mandatory)][ValidateSet('Native', 'Docker')][string]$Mode,
        [switch]$ReadOnly
    )
    $envMap = @{
        'PGPASSWORD'        = $Connection.Password
        'PGSSLMODE'         = $Connection.SslMode
        'PGCONNECT_TIMEOUT' = [string]$Connection.ConnectTimeoutSeconds
        'PGAPPNAME'         = $Connection.ApplicationName
    }
    $dockerMounts = New-Object Collections.Generic.List[string]
    if ($Connection.SslRootCert -eq 'system') {
        $envMap['PGSSLROOTCERT'] = 'system'
    }
    elseif ($Connection.SslRootCert) {
        if ($Mode -eq 'Docker') {
            $dockerMounts.Add("$($Connection.SslRootCert):/certs/root.crt:ro")
            $envMap['PGSSLROOTCERT'] = '/certs/root.crt'
        }
        else {
            $envMap['PGSSLROOTCERT'] = $Connection.SslRootCert
        }
    }
    elseif ($Connection.SslMode -in @('verify-ca', 'verify-full')) {
        # PostgreSQL 16/17 libpq 'system' instructs OpenSSL to use the OS / container CA trust store.
        $envMap['PGSSLROOTCERT'] = 'system'
    }
    if ($ReadOnly) {
        $envMap['PGOPTIONS'] = '-c default_transaction_read_only=on'
    }
    $targetHost = $Connection.Host
    if ($Mode -eq 'Docker' -and ($targetHost -ieq 'localhost' -or $targetHost -eq '127.0.0.1')) {
        $targetHost = 'host.docker.internal'
    }
    [pscustomobject]@{
        Env          = $envMap
        DockerMounts = @($dockerMounts)
        TargetHost   = $targetHost
    }
}

function Build-DockerRunArgs {
    param(
        [Parameter(Mandatory)][string]$Image,
        [hashtable]$Environment = @{},
        [string[]]$Mounts = @(),
        [switch]$Interactive,
        [Parameter(Mandatory)][string[]]$Command
    )
    $args = New-Object Collections.Generic.List[string]
    $args.Add('run')
    $args.Add('--rm')
    if ($Interactive) { $args.Add('-i') }
    # Pass ONLY variable names to `-e` so secret values stay in docker's process environment
    # and never appear on the docker CLI command line.
    foreach ($key in ($Environment.Keys | Sort-Object)) {
        $args.Add('-e')
        $args.Add([string]$key)
    }
    foreach ($mount in $Mounts) {
        $args.Add('-v')
        $args.Add($mount)
    }
    $args.Add($Image)
    foreach ($item in $Command) { $args.Add($item) }
    return @($args)
}

function Invoke-AzurePsql {
    <# Runs a single psql session against a remote PostgreSQL 17 server.
       SQL is delivered over UTF-8 stdin (never via -c CLI args). Secrets in -Redact are scrubbed. #>
    param(
        [Parameter(Mandatory)]$Connection,
        [string]$Sql,
        [string]$SqlFile,
        [hashtable]$Variables = @{},
        [switch]$ReadOnly,
        [switch]$Csv,
        [switch]$RawOutput,
        [switch]$IncludeCommandTags,
        [string[]]$ExtraArguments = @(),
        [string[]]$Redact = @(),
        [switch]$AllowFailure
    )
    if ($SqlFile) {
        if (-not (Test-Path -LiteralPath $SqlFile -PathType Leaf)) { throw "SQL file not found: $SqlFile" }
        $Sql = Get-Content -LiteralPath $SqlFile -Raw
    }
    if ($null -eq $Sql) { throw 'Invoke-AzurePsql requires either -Sql or -SqlFile.' }
    $normalizedSql = $Sql.Replace("`r`n", "`n")

    $client = Resolve-AzurePgClient -Tool 'psql' -ClientMode $Connection.ClientMode -PostgresImage $Connection.PostgresImage
    $ctx = Get-AzurePgEnvForInvocation -Connection $Connection -Mode $client.Mode -ReadOnly:$ReadOnly

    $psqlArgs = New-Object Collections.Generic.List[string]
    $psqlArgs.Add('-h'); $psqlArgs.Add($ctx.TargetHost)
    $psqlArgs.Add('-p'); $psqlArgs.Add([string]$Connection.Port)
    $psqlArgs.Add('-U'); $psqlArgs.Add($Connection.User)
    $psqlArgs.Add('-d'); $psqlArgs.Add($Connection.Database)
    $psqlArgs.Add('-X')
    if (-not $IncludeCommandTags) { $psqlArgs.Add('-q') }
    if ($Csv) {
        $psqlArgs.Add('--csv')
    }
    elseif (-not $RawOutput) {
        $psqlArgs.Add('-A')
        $psqlArgs.Add('-t')
    }
    $psqlArgs.Add('-v'); $psqlArgs.Add('ON_ERROR_STOP=1')
    foreach ($key in ($Variables.Keys | Sort-Object)) {
        if ($key -cnotmatch '\A[A-Za-z_][A-Za-z0-9_]*\z') { throw "Invalid psql variable name: $key" }
        $psqlArgs.Add('-v')
        $psqlArgs.Add("${key}=$($Variables[$key])")
    }
    foreach ($extra in $ExtraArguments) { $psqlArgs.Add($extra) }
    $psqlArgs.Add('-f'); $psqlArgs.Add('-')

    $allRedact = @($Connection.Password) + @($Redact) | Where-Object { -not [string]::IsNullOrEmpty($_) }

    if ($client.Mode -eq 'Native') {
        $result = Invoke-AzureNativeProcess -FilePath $client.Executable -Arguments @($psqlArgs) -InputText $normalizedSql -Environment $ctx.Env -Redact $allRedact
    }
    else {
        $dockerArgs = Build-DockerRunArgs -Image $client.Image -Environment $ctx.Env -Mounts $ctx.DockerMounts -Interactive -Command (@('psql') + @($psqlArgs))
        $result = Invoke-AzureNativeProcess -FilePath $client.Executable -Arguments $dockerArgs -InputText $normalizedSql -Environment $ctx.Env -Redact $allRedact
    }
    if ($result.ExitCode -ne 0 -and -not $AllowFailure) {
        throw (Format-AzurePgError -Result $result -Redact $allRedact)
    }
    return $result
}

function Invoke-AzurePgDump {
    <# Runs pg_dump custom format (-Fc) to a local file without piping binary data through PowerShell. #>
    param(
        [Parameter(Mandatory)]$Connection,
        [Parameter(Mandatory)][string]$OutputFile,
        [string[]]$ExcludeTableData = @(),
        [string[]]$ExtraArguments = @(),
        [switch]$AllowFailure
    )
    $fullOutput = [IO.Path]::GetFullPath($OutputFile)
    $outputDir = Split-Path $fullOutput -Parent
    $outputLeaf = Split-Path $fullOutput -Leaf
    if (-not (Test-Path -LiteralPath $outputDir -PathType Container)) {
        New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
    }

    $client = Resolve-AzurePgClient -Tool 'pg_dump' -ClientMode $Connection.ClientMode -PostgresImage $Connection.PostgresImage
    $ctx = Get-AzurePgEnvForInvocation -Connection $Connection -Mode $client.Mode

    $dumpTarget = if ($client.Mode -eq 'Docker') { "/work/$outputLeaf" } else { $fullOutput }
    $dumpArgs = New-Object Collections.Generic.List[string]
    $dumpArgs.Add('-h'); $dumpArgs.Add($ctx.TargetHost)
    $dumpArgs.Add('-p'); $dumpArgs.Add([string]$Connection.Port)
    $dumpArgs.Add('-U'); $dumpArgs.Add($Connection.User)
    $dumpArgs.Add('-d'); $dumpArgs.Add($Connection.Database)
    $dumpArgs.Add('-w')
    $dumpArgs.Add('--format=custom')
    $dumpArgs.Add('--file'); $dumpArgs.Add($dumpTarget)
    foreach ($table in $ExcludeTableData) {
        $dumpArgs.Add("--exclude-table-data=$table")
    }
    foreach ($extra in $ExtraArguments) { $dumpArgs.Add($extra) }

    $redact = @($Connection.Password)
    if ($client.Mode -eq 'Native') {
        $result = Invoke-AzureNativeProcess -FilePath $client.Executable -Arguments @($dumpArgs) -Environment $ctx.Env -Redact $redact
    }
    else {
        $mounts = @($ctx.DockerMounts) + @("${outputDir}:/work")
        $dockerArgs = Build-DockerRunArgs -Image $client.Image -Environment $ctx.Env -Mounts $mounts -Command (@('pg_dump') + @($dumpArgs))
        $result = Invoke-AzureNativeProcess -FilePath $client.Executable -Arguments $dockerArgs -Environment $ctx.Env -Redact $redact
    }
    if ($result.ExitCode -ne 0 -and -not $AllowFailure) {
        $shown = $result.StdErr
        if ($shown.Length -gt 1500) { $shown = $shown.Substring(0, 1500) + '...' }
        throw "pg_dump failed (exit code $($result.ExitCode)): $shown"
    }
    return $result
}

function Invoke-AzurePgRestore {
    <# Runs pg_restore either in -ListOnly TOC verification mode or to restore into a target database. #>
    param(
        $Connection,
        [Parameter(Mandatory)][string]$DumpFile,
        [switch]$ListOnly,
        [switch]$SingleTransaction,
        [switch]$ExitOnError,
        [string[]]$ExtraArguments = @(),
        [ValidateSet('Auto', 'Native', 'Docker')][string]$ClientMode = 'Auto',
        [string]$PostgresImage = $script:AzurePostgresImage,
        [switch]$AllowFailure
    )
    if (-not (Test-Path -LiteralPath $DumpFile -PathType Leaf)) {
        throw "Dump file not found: $DumpFile"
    }
    $fullDump = (Resolve-Path -LiteralPath $DumpFile).Path
    $dumpDir = Split-Path $fullDump -Parent
    $dumpLeaf = Split-Path $fullDump -Leaf

    $effectiveMode = if ($null -ne $Connection) { $Connection.ClientMode } else { $ClientMode }
    $effectiveImage = if ($null -ne $Connection) { $Connection.PostgresImage } else { $PostgresImage }
    $client = Resolve-AzurePgClient -Tool 'pg_restore' -ClientMode $effectiveMode -PostgresImage $effectiveImage
    $dumpArg = if ($client.Mode -eq 'Docker') { "/work/$dumpLeaf" } else { $fullDump }

    if ($ListOnly) {
        $restoreArgs = @('--list', $dumpArg)
        if ($client.Mode -eq 'Native') {
            $result = Invoke-AzureNativeProcess -FilePath $client.Executable -Arguments $restoreArgs
        }
        else {
            $dockerArgs = Build-DockerRunArgs -Image $client.Image -Mounts @("${dumpDir}:/work:ro") -Command (@('pg_restore') + $restoreArgs)
            $result = Invoke-AzureNativeProcess -FilePath $client.Executable -Arguments $dockerArgs
        }
        if ($result.ExitCode -ne 0 -and -not $AllowFailure) {
            throw "pg_restore --list failed (exit code $($result.ExitCode)): $($result.StdErr)"
        }
        return $result
    }

    if ($null -eq $Connection) { throw 'Invoke-AzurePgRestore requires -Connection unless -ListOnly is set.' }
    $ctx = Get-AzurePgEnvForInvocation -Connection $Connection -Mode $client.Mode

    $restoreArgs = New-Object Collections.Generic.List[string]
    $restoreArgs.Add('-h'); $restoreArgs.Add($ctx.TargetHost)
    $restoreArgs.Add('-p'); $restoreArgs.Add([string]$Connection.Port)
    $restoreArgs.Add('-U'); $restoreArgs.Add($Connection.User)
    $restoreArgs.Add('-d'); $restoreArgs.Add($Connection.Database)
    $restoreArgs.Add('-w')
    if ($ExitOnError) { $restoreArgs.Add('--exit-on-error') }
    if ($SingleTransaction) { $restoreArgs.Add('--single-transaction') }
    foreach ($extra in $ExtraArguments) { $restoreArgs.Add($extra) }
    $restoreArgs.Add($dumpArg)

    $redact = @($Connection.Password)
    if ($client.Mode -eq 'Native') {
        $result = Invoke-AzureNativeProcess -FilePath $client.Executable -Arguments @($restoreArgs) -Environment $ctx.Env -Redact $redact
    }
    else {
        $mounts = @($ctx.DockerMounts) + @("${dumpDir}:/work:ro")
        $dockerArgs = Build-DockerRunArgs -Image $client.Image -Environment $ctx.Env -Mounts $mounts -Command (@('pg_restore') + @($restoreArgs))
        $result = Invoke-AzureNativeProcess -FilePath $client.Executable -Arguments $dockerArgs -Environment $ctx.Env -Redact $redact
    }
    if ($result.ExitCode -ne 0 -and -not $AllowFailure) {
        $shown = $result.StdErr
        if ($shown.Length -gt 1500) { $shown = $shown.Substring(0, 1500) + '...' }
        throw "pg_restore failed (exit code $($result.ExitCode)): $shown"
    }
    return $result
}

function Get-AzurePgClientVersion {
    param(
        [ValidateSet('psql', 'pg_dump', 'pg_restore')][string]$Tool = 'pg_dump',
        [ValidateSet('Auto', 'Native', 'Docker')][string]$ClientMode = 'Auto',
        [string]$PostgresImage = $script:AzurePostgresImage
    )
    $client = Resolve-AzurePgClient -Tool $Tool -ClientMode $ClientMode -PostgresImage $PostgresImage
    if ($client.Mode -eq 'Native') {
        $res = Invoke-AzureNativeProcess -FilePath $client.Executable -Arguments @('--version')
    }
    else {
        $dockerArgs = Build-DockerRunArgs -Image $client.Image -Command @($Tool, '--version')
        $res = Invoke-AzureNativeProcess -FilePath $client.Executable -Arguments $dockerArgs
    }
    if ($res.ExitCode -ne 0) { throw "Could not query $Tool version: $($res.StdErr)" }
    return "$($res.StdOut.Trim()) [$($client.Mode)]"
}

function Get-AzureTlsStatus {
    <# Queries pg_stat_ssl for the active backend connection and returns structured TLS details. #>
    param([Parameter(Mandatory)]$Connection)
    $sql = @"
SELECT json_build_object(
    'ssl', coalesce(ssl, false),
    'version', coalesce(version, ''),
    'cipher', coalesce(cipher, ''),
    'bits', coalesce(bits, 0),
    'client_dn', coalesce(client_dn, '')
)::text
FROM pg_stat_ssl
WHERE pid = pg_backend_pid();
"@
    $res = Invoke-AzurePsql -Connection $Connection -Sql $sql -ReadOnly
    $line = @($res.StdOut -split "`n" | Where-Object { $_.TrimStart().StartsWith('{') }) | Select-Object -Last 1
    if (-not $line) { throw 'Could not read TLS status from pg_stat_ssl.' }
    $obj = $line | ConvertFrom-Json
    return [pscustomobject]@{
        Ssl      = [bool]$obj.ssl
        Version  = [string]$obj.version
        Cipher   = [string]$obj.cipher
        Bits     = [int]$obj.bits
        SslMode  = $Connection.SslMode
    }
}

function Format-AzurePgError {
    param([Parameter(Mandatory)]$Result, [string[]]$Redact = @())
    $text = $Result.StdErr
    if (-not $text) { $text = $Result.StdOut }
    $m = [regex]::Match($text, 'MANAGE-ERROR:\s*([^\r\n]+)')
    if ($m.Success) { return $m.Groups[1].Value.Trim() }
    foreach ($secret in $Redact) {
        if (-not [string]::IsNullOrEmpty($secret)) { $text = $text.Replace($secret, '***') }
    }
    if ($text.Length -gt 1200) { $text = $text.Substring(0, 1200) + '...' }
    return "psql failed with exit code $($Result.ExitCode). $text"
}

function Get-AzureFileSha256 {
    param([Parameter(Mandatory)][string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-AzureTextSha256 {
    param([Parameter(Mandatory)][string]$Text)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($Text)
        return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Write-AzureUtf8File {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Text)
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false)))
}

function New-AzureRunSuffix {
    return ((Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmss') + 'Z-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
}

function Get-AzureScriptRevision {
    $gitCmd = Get-Command 'git' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $gitCmd) { return 'unknown' }
    $res = Invoke-AzureNativeProcess -FilePath $gitCmd.Source -Arguments @('-C', $script:AzureRepoRoot, 'rev-parse', '--short', 'HEAD')
    if ($res.ExitCode -eq 0 -and $res.StdOut) { return $res.StdOut.Trim() }
    return 'unknown'
}

function Get-AzureDatabaseFingerprint {
    <# Runs scripts/sql/database-fingerprint.sql read-only against the remote PostgreSQL server. #>
    param([Parameter(Mandatory)]$Connection)
    $fingerprintPath = Join-Path (Join-Path $script:AzureScriptRoot 'sql') 'database-fingerprint.sql'
    if (-not (Test-Path -LiteralPath $fingerprintPath -PathType Leaf)) {
        throw "Fingerprint SQL not found: $fingerprintPath"
    }
    $sql = (Get-Content -LiteralPath $fingerprintPath -Raw) -replace "`r`n", "`n"
    $result = Invoke-AzurePsql -Connection $Connection -Sql $sql -ReadOnly
    $jsonLine = @($result.StdOut -split "`n" | Where-Object { $_.TrimStart().StartsWith('{') }) | Select-Object -Last 1
    if (-not $jsonLine) { throw 'The fingerprint query returned no JSON.' }
    $fingerprint = $jsonLine | ConvertFrom-Json
    $uncovered = @($fingerprint.coverage.tables_not_hashed) + @($fingerprint.coverage.schemas_not_covered)
    if ($uncovered.Count -gt 0) {
        throw "The fingerprint does not cover: $($uncovered -join ', '). Extend scripts/sql/database-fingerprint.sql before relying on backups."
    }
    return $fingerprint
}

function Format-AzureTableCounts {
    param([Parameter(Mandatory)]$Fingerprint)
    return (@($Fingerprint.tables.PSObject.Properties | ForEach-Object { '{0}={1}' -f $_.Name, $_.Value.rows }) -join ' ')
}

function Get-AzureOriginalMovementHash {
    param([Parameter(Mandatory)]$Fingerprint)
    $entry = $Fingerprint.tables.PSObject.Properties['stock_movements']
    if ($null -eq $entry) { return $null }
    $property = $entry.Value.PSObject.Properties['original_columns_sha256']
    if ($null -eq $property) { return $null }
    return [string]$property.Value
}

function Get-AzureEphemeralAuthTables {
    param([Parameter(Mandatory)]$Fingerprint)
    $present = @()
    foreach ($name in @('auth_sessions', 'auth_login_throttle', 'auth_oidc_states', 'auth_account_invites', 'auth_action_tokens', 'auth_action_throttle')) {
        if (@($Fingerprint.schema.columns | Where-Object { ([string]$_).StartsWith("$name.") }).Count -gt 0) {
            $present += $name
        }
    }
    return $present
}

function Get-AzureFingerprintLegacyGaps {
    param([Parameter(Mandatory)]$Expected, [Parameter(Mandatory)]$Actual)
    $revisionColumn = @($Expected.schema.columns | Where-Object { ([string]$_).StartsWith('auth_sessions.user_password_changed_at|') }).Count -gt 0
    if ($revisionColumn) { return @() }
    $gaps = @()
    foreach ($name in $script:AzureLegacyOptionalSchemaKeys) {
        if (($null -eq $Expected.schema.PSObject.Properties[$name]) -and ($null -ne $Actual.schema.PSObject.Properties[$name])) {
            $gaps += $name
        }
    }
    return $gaps
}

function ConvertTo-AzureFingerprintMap {
    param([Parameter(Mandatory)]$Fingerprint, [switch]$OriginalMovementColumns, [string[]]$SkipSchemaKeys = @())
    $map = [ordered]@{}
    foreach ($table in $Fingerprint.tables.PSObject.Properties) {
        $map["table:$($table.Name):rows"] = [string]$table.Value.rows
        if ($OriginalMovementColumns -and $table.Name -eq 'stock_movements') {
            $original = Get-AzureOriginalMovementHash -Fingerprint $Fingerprint
            $map["table:$($table.Name):original_columns_sha256"] = $(if ($null -ne $original) { $original } else { [string]$table.Value.sha256 })
            continue
        }
        $map["table:$($table.Name):sha256"] = [string]$table.Value.sha256
        $originalHash = $table.Value.PSObject.Properties['original_columns_sha256']
        if ($null -ne $originalHash) {
            $map["table:$($table.Name):original_columns_sha256"] = [string]$originalHash.Value
        }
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

function Compare-AzureFingerprint {
    param([Parameter(Mandatory)]$Expected, [Parameter(Mandatory)]$Actual)
    $mixed = ($null -eq (Get-AzureOriginalMovementHash -Fingerprint $Expected)) -ne ($null -eq (Get-AzureOriginalMovementHash -Fingerprint $Actual))
    $legacyGaps = @(Get-AzureFingerprintLegacyGaps -Expected $Expected -Actual $Actual)
    $left = ConvertTo-AzureFingerprintMap -Fingerprint $Expected -OriginalMovementColumns:$mixed -SkipSchemaKeys $legacyGaps
    $right = ConvertTo-AzureFingerprintMap -Fingerprint $Actual -OriginalMovementColumns:$mixed -SkipSchemaKeys $legacyGaps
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

function Test-AzureBackupIntegrity {
    param([Parameter(Mandatory)][string]$DumpPath, [Parameter(Mandatory)]$Manifest)
    if (-not (Test-Path -LiteralPath $DumpPath -PathType Leaf)) { throw "Backup file not found: $DumpPath" }
    $actualSize = (Get-Item -LiteralPath $DumpPath).Length
    if ($actualSize -ne [int64]$Manifest.dump.sizeBytes) {
        throw "Checksum gate: size is $actualSize bytes but the manifest records $($Manifest.dump.sizeBytes)."
    }
    $actualHash = Get-AzureFileSha256 -Path $DumpPath
    if ($actualHash -ne ([string]$Manifest.dump.sha256).ToLowerInvariant()) {
        throw "Checksum gate: SHA-256 is $actualHash but the manifest records $($Manifest.dump.sha256)."
    }
}

function Get-AzureBlobAuthContext {
    <# Builds az storage blob auth arguments and environment variables.
       Defaults to Entra ID / Azure RBAC (--auth-mode login). Optional SAS token is
       passed via AZURE_STORAGE_SAS_TOKEN environment variable, never on the command line. #>
    param([securestring]$SasToken)
    if ($null -ne $SasToken -and $SasToken.Length -gt 0) {
        $plain = (ConvertFrom-AzureSecureString -Value $SasToken).TrimStart('?')
        if ([string]::IsNullOrWhiteSpace($plain)) { throw '-SasToken was empty.' }
        return [pscustomobject]@{
            Mode        = 'sas-token'
            AuthArgs    = @()
            Environment = @{ 'AZURE_STORAGE_SAS_TOKEN' = $plain }
            Redact      = @($plain)
        }
    }
    return [pscustomobject]@{
        Mode        = 'entra-login'
        AuthArgs    = @('--auth-mode', 'login')
        Environment = @{ 'AZURE_STORAGE_SAS_TOKEN' = $null }
        Redact      = @()
    }
}
