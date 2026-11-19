# Shared helpers for the local InsightForge analytics integration (Windows PowerShell 5.1).
# Dot-source this file; it is used by Setup-/Start-/Stop-/Test-InsightForge.ps1.
#
# Secret handling rules enforced here:
#   - generated secrets live only in <repo>\.insightforge\ (git-ignored, owner-only ACL);
#   - secrets reach child processes through their environment or standard input, never argv;
#   - nothing in this file prints a secret value.

Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'DatabaseOperations.Common.ps1')

$script:IfRepoRoot = Split-Path $PSScriptRoot -Parent
$script:IfStateDir = Join-Path $script:IfRepoRoot '.insightforge'
$script:IfIntegrationDir = Join-Path $script:IfRepoRoot 'integrations\insightforge'
$script:IfDevProject = 'stockroom-insightforge-dev'
$script:IfDevNetwork = 'stockroom-insightforge-dev_default'
$script:IfLiveProject = 'cloud-inventory'
$script:IfLiveNetwork = 'cloud-inventory_default'
$script:IfForwardProject = 'stockroom-insightforge-forward'
$script:IfDefaultHome = 'E:\InsightForgeAI'
$script:IfDefaultModel = 'qwen3:4b'
$script:IfApiPort = 8210
$script:IfForwardPort = 55440
$script:IfOllamaUrl = 'http://127.0.0.1:11434'

function Get-IfHome {
    param([string]$Path)
    if (-not $Path) { $Path = $env:INSIGHTFORGE_HOME }
    if (-not $Path) { $Path = $script:IfDefaultHome }
    $full = [IO.Path]::GetFullPath($Path)
    $python = Join-Path $full 'backend\.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
        throw "InsightForge virtual environment not found at $python. Pass -InsightForgeHome or set INSIGHTFORGE_HOME."
    }
    [pscustomobject]@{ Root = $full; Backend = (Join-Path $full 'backend'); Python = $python }
}

function Get-IfPath {
    param([ValidateSet('state', 'work', 'data', 'storage', 'logs', 'run', 'secrets', 'settings', 'stockroomEnv', 'state-json')][string]$Name)
    switch ($Name) {
        'state' { $script:IfStateDir }
        'work' { Join-Path $script:IfStateDir 'work' }
        'data' { Join-Path $script:IfStateDir 'data' }
        'storage' { Join-Path $script:IfStateDir 'storage' }
        'logs' { Join-Path $script:IfStateDir 'logs' }
        'run' { Join-Path $script:IfStateDir 'run' }
        'secrets' { Join-Path $script:IfStateDir 'secrets.env' }
        'settings' { Join-Path $script:IfStateDir 'settings.env' }
        'stockroomEnv' { Join-Path $script:IfStateDir 'stockroom-analytics.env' }
        'state-json' { Join-Path $script:IfStateDir 'state.json' }
    }
}

function Protect-IfPath {
    # Owner (and SYSTEM) only. Inheritance is removed once on the state directory; children inherit that.
    param([Parameter(Mandatory)][string]$Path)
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $isDirectory = Test-Path -LiteralPath $Path -PathType Container
    $grant = if ($isDirectory) { '(OI)(CI)F' } else { 'F' }
    $result = Invoke-NativeProcess -FilePath 'icacls.exe' -Arguments @($Path, '/inheritance:r', '/grant:r', "${user}:$grant", "SYSTEM:$grant")
    if ($result.ExitCode -ne 0) { throw "Could not restrict access to ${Path}: $($result.StdErr)" }
}

function Initialize-IfState {
    foreach ($name in 'state', 'work', 'data', 'storage', 'logs', 'run') {
        $path = Get-IfPath $name
        if (-not (Test-Path -LiteralPath $path -PathType Container)) { $null = New-Item -ItemType Directory -Path $path }
    }
    $marker = Join-Path (Get-IfPath 'state') '.acl-applied'
    if (-not (Test-Path -LiteralPath $marker)) {
        Protect-IfPath (Get-IfPath 'state')
        Set-Content -LiteralPath $marker -Value 'owner-only ACL applied' -Encoding ASCII
    }
}

function New-IfHexSecret {
    param([int]$Bytes = 32)
    $buffer = New-Object byte[] $Bytes
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($buffer) } finally { $rng.Dispose() }
    -join ($buffer | ForEach-Object { $_.ToString('x2') })
}

function Read-IfEnvFile {
    param([Parameter(Mandatory)][string]$Path)
    $table = [ordered]@{}
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        foreach ($line in Get-Content -LiteralPath $Path -Encoding UTF8) {
            if ($line -match '^\s*#' -or $line -notmatch '^([A-Za-z_][A-Za-z0-9_]*)=(.*)$') { continue }
            $table[$Matches[1]] = $Matches[2]
        }
    }
    return $table
}

function Write-IfEnvFile {
    # Atomic replace; the file is UTF-8 without BOM with LF line ends (Docker env_file friendly).
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Table)
    $lines = foreach ($key in $Table.Keys) {
        $value = [string]$Table[$key]
        if ($value -match "[\r\n]") { throw "Value of $key contains a line break." }
        "$key=$value"
    }
    $text = ($lines -join "`n") + "`n"
    $temporary = "$Path.new"
    [IO.File]::WriteAllText($temporary, $text, (New-Object Text.UTF8Encoding($false)))
    if (Test-Path -LiteralPath $Path) { Move-Item -LiteralPath $temporary -Destination $Path -Force } else { Move-Item -LiteralPath $temporary -Destination $Path }
}

function Get-IfSecrets {
    # Returns the secrets table, creating any missing secret. Existing values are never rotated here.
    Initialize-IfState
    $path = Get-IfPath 'secrets'
    $table = Read-IfEnvFile $path
    $changed = $false
    $wanted = [ordered]@{
        IF_JWT_SECRET = 32; IF_APP_SECRET = 32; IF_ACCOUNT_PASSWORD = 24
        ANALYTICS_DB_PASSWORD = 24; DEV_POSTGRES_PASSWORD = 24; DEV_APP_DB_PASSWORD = 32
        DEV_VIEWER_PASSWORD = 24; DEV_OPERATOR_PASSWORD = 24
    }
    foreach ($key in $wanted.Keys) {
        if (-not $table.Contains($key) -or -not $table[$key]) { $table[$key] = New-IfHexSecret $wanted[$key]; $changed = $true }
    }
    if ($changed -or -not (Test-Path -LiteralPath $path)) { Write-IfEnvFile $path $table }
    return $table
}

function Get-IfSettings {
    $table = Read-IfEnvFile (Get-IfPath 'settings')
    $defaults = [ordered]@{
        TARGET = 'dev'
        API_PORT = [string]$script:IfApiPort
        FORWARD_PORT = [string]$script:IfForwardPort
        LOCAL_MODEL = $script:IfDefaultModel
        INSIGHTFORGE_HOME = ''
    }
    foreach ($key in $defaults.Keys) { if (-not $table.Contains($key)) { $table[$key] = $defaults[$key] } }
    return $table
}

function Save-IfSettings {
    param([Parameter(Mandatory)]$Table)
    Initialize-IfState
    Write-IfEnvFile (Get-IfPath 'settings') $Table
}

function Read-IfState {
    $path = Get-IfPath 'state-json'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return [pscustomobject]@{} }
    return (Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json)
}

function Save-IfState {
    param([Parameter(Mandatory)]$Object)
    Initialize-IfState
    $json = $Object | ConvertTo-Json -Depth 6
    [IO.File]::WriteAllText((Get-IfPath 'state-json'), $json, (New-Object Text.UTF8Encoding($false)))
}

function Get-IfProcessRecord {
    # A pid file is trusted only while a process with the same pid AND start time exists.
    param([Parameter(Mandatory)][string]$Name)
    $file = Join-Path (Get-IfPath 'run') "$Name.json"
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return $null }
    try { $record = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json } catch { return $null }
    $process = Get-Process -Id ([int]$record.pid) -ErrorAction SilentlyContinue
    if ($null -eq $process) { return $null }
    $started = [DateTime]::Parse($record.started, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
    if ([Math]::Abs(($process.StartTime.ToUniversalTime() - $started.ToUniversalTime()).TotalSeconds) -gt 2) { return $null }
    return $process
}

function Save-IfProcessRecord {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][Diagnostics.Process]$Process)
    $record = @{ pid = $Process.Id; started = $Process.StartTime.ToUniversalTime().ToString('o'); name = $Name }
    [IO.File]::WriteAllText((Join-Path (Get-IfPath 'run') "$Name.json"), ($record | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
}

function Remove-IfProcessRecord {
    param([Parameter(Mandatory)][string]$Name)
    Remove-Item -LiteralPath (Join-Path (Get-IfPath 'run') "$Name.json") -Force -ErrorAction SilentlyContinue
}

function Stop-IfTrackedProcess {
    # Stops only a process this integration started (pid + start time match); includes its children.
    param([Parameter(Mandatory)][string]$Name)
    $process = Get-IfProcessRecord $Name
    if ($null -eq $process) { Remove-IfProcessRecord $Name; return $false }
    $null = Invoke-NativeProcess -FilePath 'taskkill.exe' -Arguments @('/PID', [string]$process.Id, '/T', '/F')
    for ($i = 0; $i -lt 30 -and -not $process.HasExited; $i++) { Start-Sleep -Milliseconds 200 }
    Remove-IfProcessRecord $Name
    return $true
}

function Wait-IfHttp {
    param([Parameter(Mandatory)][string]$Url, [int]$TimeoutSeconds = 60, [scriptblock]$Accept = { param($r) $r.StatusCode -eq 200 })
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        try {
            $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 5
            if (& $Accept $response) { return $true }
        }
        catch { }
        Start-Sleep -Milliseconds 700
    } while ((Get-Date) -lt $deadline)
    return $false
}

function Test-IfPortFree {
    param([Parameter(Mandatory)][int]$Port)
    $listeners = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
    return ($listeners.Count -eq 0)
}

function Invoke-IfDocker {
    # docker with a process-scoped environment (compose variables) and no secrets on the command line.
    param([Parameter(Mandatory)][string[]]$Arguments, [hashtable]$Environment = @{}, [switch]$AllowFailure)
    $saved = @{}
    foreach ($key in $Environment.Keys) { $saved[$key] = [Environment]::GetEnvironmentVariable($key, 'Process'); [Environment]::SetEnvironmentVariable($key, [string]$Environment[$key], 'Process') }
    try { $result = Invoke-NativeProcess -FilePath 'docker' -Arguments $Arguments }
    finally { foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key], 'Process') } }
    if ($result.ExitCode -ne 0 -and -not $AllowFailure) {
        $detail = $result.StdErr; if ($detail.Length -gt 600) { $detail = $detail.Substring(0, 600) }
        throw "docker $($Arguments[0..([Math]::Min(3, $Arguments.Count - 1))] -join ' ') failed: $detail"
    }
    return $result
}

function Get-IfLabel {
    param($Labels, [string]$Name)
    if ($null -eq $Labels) { return $null }
    $property = $Labels.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return [string]$property.Value
}

function Write-IfStep {
    param([string]$Message)
    Write-Host ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $Message)
}

function Get-IfApiEnvironment {
    param($Settings, $Secrets)
    $databaseFile = ((Get-IfPath 'data') + '\insightforge.db').Replace('\', '/')
    [ordered]@{
        DATABASE_URL = "sqlite:///$databaseFile"
        STORAGE_DIR = (Get-IfPath 'storage')
        JWT_SECRET = $Secrets['IF_JWT_SECRET']
        APP_SECRET = $Secrets['IF_APP_SECRET']
        ENVIRONMENT = 'development'
        # No cloud model client is ever built, and every dataset behaves as "local".
        LOCAL_ONLY = 'true'
        LLM_PROVIDER = 'fake'
        LLM_API_KEY = ''
        OPENAI_API_KEY = ''
        GEMINI_API_KEY = ''
        GROQ_API_KEY = ''
        CLOUD_MODELS = ''
        LOCAL_LLM_MODEL = $Settings['LOCAL_MODEL']
        LOCAL_LLM_BASE_URL = $script:IfOllamaUrl
        LOCAL_LLM_CONTEXT_TOKENS = '8192'
        LOCAL_LLM_MAX_OUTPUT_TOKENS = '1024'
        LOCAL_LLM_TIMEOUT_SECONDS = '300'
        # Only PostgreSQL connections; the database address is the loopback forwarder.
        ENABLED_CONNECTORS = 'postgres'
        ALLOW_PRIVATE_DATABASES = 'true'
        ALLOW_SQLITE_FILES = 'false'
        ALLOW_PRIVATE_URLS = 'false'
        REGISTRATION_ENABLED = 'false'
        SCHEDULER_ENABLED = 'false'
        SANDBOX_ENABLED = 'false'
        CORS_ORIGINS = ''
        RUN_WORKERS = '1'
        # Finished analyses (and their chart files) are removed after 30 days.
        RUN_RETENTION_DAYS = '30'
        QUERY_TIMEOUT_SECONDS = '60'
        PYTHONUTF8 = '1'
        PYTHONUNBUFFERED = '1'
    }
}

function Invoke-IfPython {
    # Runs the InsightForge virtual-environment Python with the InsightForge process environment.
    # Working directory is .insightforge\work, so the InsightForge backend\.env is never read.
    # Secrets travel in the environment or on stdin, never in Arguments.
    param(
        [Parameter(Mandatory)]$IfHome, [Parameter(Mandatory)][string[]]$Arguments,
        [Parameter(Mandatory)]$Settings, [Parameter(Mandatory)]$Secrets,
        [hashtable]$ExtraEnvironment = @{}, [string]$InputText, [string[]]$Redact = @()
    )
    $environment = Get-IfApiEnvironment $Settings $Secrets
    foreach ($key in $ExtraEnvironment.Keys) { $environment[$key] = $ExtraEnvironment[$key] }
    $saved = @{}
    foreach ($key in $environment.Keys) { $saved[$key] = [Environment]::GetEnvironmentVariable($key, 'Process'); [Environment]::SetEnvironmentVariable($key, [string]$environment[$key], 'Process') }
    $previousDirectory = [Environment]::CurrentDirectory
    [Environment]::CurrentDirectory = (Get-IfPath 'work')
    try {
        $splat = @{ FilePath = $IfHome.Python; Arguments = $Arguments; Redact = $Redact }
        if ($PSBoundParameters.ContainsKey('InputText')) { $splat['InputText'] = $InputText }
        return (Invoke-NativeProcess @splat)
    }
    finally {
        [Environment]::CurrentDirectory = $previousDirectory
        foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key], 'Process') }
    }
}
function Get-IfForwarderIp {
    # A fixed forwarder address: broadcast minus 5 of the network's first IPv4 subnet (for example
    # 172.18.255.250 in 172.18.0.0/16). Dynamic container addresses count up from .2, so a collision
    # needs thousands of containers.
    param([Parameter(Mandatory)][string]$Network)
    $inspect = Invoke-IfDocker -Arguments @('network', 'inspect', $Network, '--format', '{{range .IPAM.Config}}{{.Subnet}} {{end}}')
    $subnet = @($inspect.StdOut.Trim() -split '\s+' | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+/\d+$' }) | Select-Object -First 1
    if (-not $subnet) { throw "Network $Network has no IPv4 subnet." }
    $address, $prefix = $subnet -split '/'
    $prefix = [int]$prefix
    if ($prefix -gt 28) { throw "Network $Network subnet $subnet is too small." }
    $octets = [Net.IPAddress]::Parse($address).GetAddressBytes()
    [uint64]$base = 0
    foreach ($octet in $octets) { $base = $base * 256 + [uint64]$octet }
    [uint64]$size = [uint64][Math]::Pow(2, 32 - $prefix)
    [uint64]$networkBase = $base - ($base % $size)
    [uint64]$target = $networkBase + $size - 6
    $parts = for ($shift = 24; $shift -ge 0; $shift -= 8) { [string]([uint64][Math]::Floor($target / [Math]::Pow(2, $shift)) % 256) }
    return ($parts -join '.')
}

function Get-IfTargetNetwork {
    param([Parameter(Mandatory)]$Settings)
    if ($Settings['TARGET'] -eq 'live') { return $script:IfLiveNetwork }
    return $script:IfDevNetwork
}

function Invoke-IfForwarderRestriction {
    # Computes the forwarder address from the database network (no forwarder container is needed; the
    # address is recalculated on every call, so a changed subnet yields the new address) and applies and
    # validates the pg_hba.conf block for it (scripts\Set-ForwarderAccess.ps1). Throws when it cannot.
    # Setup-InsightForge.ps1 and Start-InsightForge.ps1 call this BEFORE the forwarder is started.
    param([Parameter(Mandatory)]$Settings)
    $project = if ($Settings['TARGET'] -eq 'live') { $script:IfLiveProject } else { $script:IfDevProject }
    $ip = Get-IfForwarderIp (Get-IfTargetNetwork $Settings)
    Invoke-IfScript -Name 'Set-ForwarderAccess.ps1' -Arguments @('-ProjectName', $project, '-ForwarderIp', $ip)
    return $ip
}

function Move-IfStaleStockroomEnv {
    # The Stockroom analytics env file (dataset id and ask token) belongs to one target. When the target
    # changes, the old file is renamed (kept, same owner-only folder), so the live backend overlay, which
    # requires the file, cannot be started against the other target's dataset until Setup has written a new one.
    param([Parameter(Mandatory)][string]$PreviousTarget, [Parameter(Mandatory)][string]$NewTarget)
    $path = Get-IfPath 'stockroomEnv'
    if ($PreviousTarget -eq $NewTarget -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    $aside = "$path.$PreviousTarget-$((Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))"
    Move-Item -LiteralPath $path -Destination $aside
    return $aside
}

function Invoke-IfScript {
    # Runs a sibling PowerShell script in its own process with extra process-scoped environment variables.
    param([Parameter(Mandatory)][string]$Name, [string[]]$Arguments = @(), [hashtable]$Environment = @{}, [string[]]$Redact = @())
    $saved = @{}
    foreach ($key in $Environment.Keys) { $saved[$key] = [Environment]::GetEnvironmentVariable($key, 'Process'); [Environment]::SetEnvironmentVariable($key, [string]$Environment[$key], 'Process') }
    # Output goes to files, not pipes: Start-InsightForge.ps1 leaves long-running daemons behind, and a
    # daemon that inherited a pipe would keep a pipe reader waiting for end-of-file forever.
    $outFile = [IO.Path]::GetTempFileName(); $errFile = [IO.Path]::GetTempFileName()
    try {
        $all = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot $Name)) + $Arguments
        $quoted = ($all | ForEach-Object { if ($_ -match '[\s"]') { '"' + $_.Replace('"', '\"') + '"' } else { $_ } }) -join ' '
        $process = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $quoted -WindowStyle Hidden -PassThru -RedirectStandardOutput $outFile -RedirectStandardError $errFile
        $null = $process.Handle   # Windows PowerShell 5.1 loses ExitCode unless the handle is cached first
        $null = $process.WaitForExit()
        $stdout = Get-Content -LiteralPath $outFile -Raw -ErrorAction SilentlyContinue
        $stderr = Get-Content -LiteralPath $errFile -Raw -ErrorAction SilentlyContinue
        if ($null -eq $stdout) { $stdout = '' }
        if ($null -eq $stderr) { $stderr = '' }
        foreach ($secret in $Redact) { if ($secret) { $stdout = $stdout.Replace($secret, '***'); $stderr = $stderr.Replace($secret, '***') } }
        $exitCode = $process.ExitCode
    }
    finally {
        Remove-Item -LiteralPath $outFile, $errFile -Force -ErrorAction SilentlyContinue
        foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key], 'Process') }
    }
    foreach ($line in ($stdout -split "`r?`n")) { if ($line.Trim()) { Write-Host "    $line" } }
    if ($exitCode -ne 0) { throw "$Name failed: $($stderr.Trim())" }
}
