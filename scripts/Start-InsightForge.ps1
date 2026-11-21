<#
.SYNOPSIS
Starts what the local InsightForge analytics integration needs: the loopback database
forwarder, the local Ollama model server and the InsightForge API (host Python).

.DESCRIPTION
Everything binds to 127.0.0.1. Nothing is started that Setup-InsightForge.ps1 has not
configured (run that first). Safe to run repeatedly: healthy parts are left alone.

  1. Forwarder: a tiny socat container joined to the existing Docker network of the
     database (the dev database by default). It publishes 127.0.0.1:<FORWARD_PORT> only.
     The database container itself is never touched (only its pg_hba.conf gets the managed block).
     On EVERY run, before the forwarder is started: the forwarder address is recomputed from the
     network (also when no forwarder container exists, and after a subnet change), and
     Set-ForwarderAccess.ps1 applies and validates the pg_hba.conf restriction for it. If that
     fails, no forwarder is started, an existing one is removed, and the script stops with an error.
     After the start the container's real address must equal the address that was restricted.
  2. Ollama: reused when it already answers on 127.0.0.1:11434, otherwise `ollama serve`
     is launched hidden and remembered, so Stop-InsightForge.ps1 can stop exactly it.
  3. InsightForge API: the host virtual environment, working directory
     .insightforge\work (so the existing InsightForge backend\.env is never read),
     configuration only from the process environment, LOCAL_ONLY=true (no cloud model
     client can be built), log files in .insightforge\logs.

Secrets are read from .insightforge\secrets.env and handed to the child process through its
environment; they never appear on a command line or in the output.

.PARAMETER InsightForgeHome
InsightForge checkout (default: INSIGHTFORGE_HOME or E:\InsightForgeAI).

.PARAMETER NoForwarder
Do not start the forwarder (use when the database is already reachable on FORWARD_PORT).

.PARAMETER DevStack
Also build and start the disposable Stockroom backend and frontend (project stockroom-insightforge-dev,
http://127.0.0.1:3110) from this working tree, with the analytics settings from
.insightforge\stockroom-analytics.env, and create the test accounts dev-viewer and dev-operator.
Dev target only; never the live stack.

.PARAMETER AllowMissingModel
Do not fail when the local model is not installed yet (used by Setup-InsightForge.ps1, which pulls it next).

.PARAMETER NoUi
Do not start the InsightForge web interface. By default the existing InsightForge Next.js app is built once
(production build in its own folder under frontend\.next, rebuilt only when its sources change) and started hidden on
http://127.0.0.1:3200 (UI_PORT in settings.env), proxying /api to the API above. It uses the existing
frontend\node_modules, binds loopback only, and is remembered by pid + start time so Stop-InsightForge.ps1 stops exactly it.
#>
[CmdletBinding()]
param(
    [string]$InsightForgeHome,
    [switch]$NoForwarder,
    [switch]$AllowMissingModel,
    [switch]$DevStack,
    [switch]$NoUi
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'InsightForge.Common.ps1')

function Get-IfForwarderContainerIds {
    param([switch]$IncludeStopped)
    $arguments = @('ps')
    if ($IncludeStopped) { $arguments += '-a' }
    $arguments += @('--no-trunc', '--filter', "label=com.docker.compose.project=$($script:IfForwardProject)", '--filter', 'label=com.cloud-inventory.insightforge-forwarder=true', '--format', '{{.ID}}')
    $result = Invoke-IfDocker -Arguments $arguments
    return @($result.StdOut -split "`n" | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() })
}

function Remove-IfForwarderContainers {
    # Only containers of the forwarder project that carry the forwarder label.
    foreach ($id in (Get-IfForwarderContainerIds -IncludeStopped)) { $null = Invoke-IfDocker -AllowFailure -Arguments @('rm', '-f', $id) }
}

function Get-IfContainerAddress {
    param([string]$ContainerId, [string]$Network)
    $format = '{{with index .NetworkSettings.Networks "' + $Network + '"}}{{.IPAddress}}{{end}}'
    $result = Invoke-IfDocker -AllowFailure -Arguments @('inspect', $ContainerId, '--format', $format)
    if ($result.ExitCode -ne 0) { return '' }
    return $result.StdOut.Trim()
}

function Start-IfForwarder {
    # Every call, in this order: (1) recompute the forwarder address from the database network (works with
    # no forwarder container; follows a changed subnet), (2) apply and validate the pg_hba.conf restriction for
    # that address, (3) only then start the forwarder, (4) check it really got that address. Any failure
    # removes the forwarder container (fail closed) and stops the script.
    param($Settings)
    $network = Get-IfTargetNetwork $Settings
    $inspect = Invoke-IfDocker -AllowFailure -Arguments @('network', 'inspect', $network, '--format', '{{.Name}}')
    if ($inspect.ExitCode -ne 0) { throw "Docker network '$network' does not exist. Start the database first (Setup-InsightForge.ps1 for the dev database, docker compose up for the live stack)." }
    $port = [int]$Settings['FORWARD_PORT']
    $existing = @(Get-IfForwarderContainerIds)
    if ($existing.Count -eq 0 -and -not (Test-IfPortFree $port)) { throw "Port 127.0.0.1:$port is already in use by something else; change FORWARD_PORT in .insightforge\settings.env." }
    $compose = Join-Path $script:IfIntegrationDir 'compose.forwarder.yaml'
    try {
        $forwardIp = Invoke-IfForwarderRestriction $Settings
        # A forwarder that does not hold exactly the address the restriction was written for is removed first.
        foreach ($id in (Get-IfForwarderContainerIds -IncludeStopped)) {
            if ((Get-IfContainerAddress $id $network) -ne $forwardIp) {
                Write-IfStep "Removing a forwarder container that does not hold $forwardIp on $network"
                $null = Invoke-IfDocker -Arguments @('rm', '-f', $id)
            }
        }
        $null = Invoke-IfDocker -Environment @{ FORWARD_NETWORK = $network; FORWARD_PORT = [string]$port; FORWARD_IP = $forwardIp } -Arguments @('compose', '-p', $script:IfForwardProject, '-f', $compose, 'up', '-d', '--wait', '--quiet-pull')
        $started = @(Get-IfForwarderContainerIds)
        if ($started.Count -ne 1) { throw "Expected exactly one forwarder container, found $($started.Count)." }
        $actual = Get-IfContainerAddress $started[0] $network
        if ($actual -ne $forwardIp) { throw "The forwarder holds address '$actual' on $network, not $forwardIp." }
    }
    catch {
        $reason = $_.Exception.Message
        try { Remove-IfForwarderContainers } catch { $reason = "$reason (and the forwarder could not be removed: $($_.Exception.Message))" }
        throw "Forwarder not started (access restriction not confirmed; any forwarder container was removed): $reason"
    }
    Write-IfStep "Forwarder up: 127.0.0.1:$port -> db:5432 on network $network (forwarder address $forwardIp, pg_hba.conf restriction confirmed first)"
}

function Start-IfOllama {
    param($Settings)
    if (Wait-IfHttp -Url "$($script:IfOllamaUrl)/api/tags" -TimeoutSeconds 3) { Write-IfStep 'Ollama already answering on 127.0.0.1:11434 (reused)'; return }
    $exe = Join-Path $env:LOCALAPPDATA 'Programs\Ollama\ollama.exe'
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Ollama is not installed at $exe." }
    $logs = Get-IfPath 'logs'
    $process = Start-Process -FilePath $exe -ArgumentList 'serve' -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $logs 'ollama.out.log') -RedirectStandardError (Join-Path $logs 'ollama.err.log')
    Save-IfProcessRecord 'ollama' $process
    if (-not (Wait-IfHttp -Url "$($script:IfOllamaUrl)/api/tags" -TimeoutSeconds 120)) { throw 'Ollama did not start within 120 seconds; see .insightforge\logs\ollama.err.log' }
    Write-IfStep "Ollama started (pid $($process.Id))"
}

function Assert-IfModelInstalled {
    param($Settings)
    $tags = Invoke-RestMethod -Uri "$($script:IfOllamaUrl)/api/tags" -TimeoutSec 20
    $wanted = $Settings['LOCAL_MODEL']
    $names = @($tags.models | ForEach-Object { $_.name })
    if ($names -notcontains $wanted -and $names -notcontains "${wanted}:latest") {
        throw "Local model '$wanted' is not installed in Ollama. Run scripts\Setup-InsightForge.ps1 (it pulls the model once) or: ollama pull $wanted"
    }
    Write-IfStep "Local model present: $wanted"
}

function Start-IfDevStack {
    param($Settings, $Secrets)
    if ($Settings['TARGET'] -ne 'dev') { throw '-DevStack is only for the disposable dev target.' }
    if (-not (Test-Path -LiteralPath (Get-IfPath 'stockroomEnv'))) { throw 'Run scripts\Setup-InsightForge.ps1 first (it writes the Stockroom analytics env file).' }
    $environment = @{ DEV_POSTGRES_PASSWORD = $Secrets['DEV_POSTGRES_PASSWORD']; DEV_APP_DB_PASSWORD = $Secrets['DEV_APP_DB_PASSWORD'] }
    $files = @('-f', (Join-Path $script:IfIntegrationDir 'compose.dev-db.yaml'), '-f', (Join-Path $script:IfIntegrationDir 'compose.dev-stack.yaml'))
    Write-IfStep 'Building and starting the disposable Stockroom backend and frontend (http://127.0.0.1:3110)'
    $null = Invoke-IfDocker -Environment $environment -Arguments (@('compose', '-p', $script:IfDevProject) + $files + @('up', '-d', '--build', '--wait', '--quiet-pull'))
    foreach ($account in @(@('dev-viewer', 'Dev Viewer', 'viewer', 'DEV_VIEWER_PASSWORD'), @('dev-operator', 'Dev Operator', 'operator', 'DEV_OPERATOR_PASSWORD'))) {
        try {
            Invoke-IfScript -Name 'Manage-Users.ps1' -Arguments @('-Operation', 'Add', '-Username', $account[0], '-DisplayName', $account[1], '-Role', $account[2], '-PasswordEnvironmentVariable', $account[3], '-ProjectName', $script:IfDevProject) `
                -Environment @{ $account[3] = $Secrets[$account[3]] } -Redact @($Secrets[$account[3]])
        }
        catch { if ($_.Exception.Message -like '*already exists*') { Write-IfStep "Account $($account[0]) already exists" } else { throw } }
    }
    Write-Host 'OK Dev Stockroom: http://127.0.0.1:3110 (accounts dev-viewer / dev-operator; passwords in .insightforge\secrets.env)'
}
try {
    $settings = Get-IfSettings
    if (-not (Test-Path -LiteralPath (Get-IfPath 'settings'))) { throw 'Not configured yet: run scripts\Setup-InsightForge.ps1 first.' }
    $home_ = Get-IfHome ($(if ($InsightForgeHome) { $InsightForgeHome } else { $settings['INSIGHTFORGE_HOME'] }))
    $secrets = Get-IfSecrets
    Initialize-IfState

    if (-not $NoForwarder) { Start-IfForwarder $settings }
    Start-IfOllama $settings
    if (-not $AllowMissingModel) { Assert-IfModelInstalled $settings }

    $port = [int]$settings['API_PORT']
    $health = "http://127.0.0.1:$port/api/health"
    $existing = Get-IfProcessRecord 'insightforge-api'
    if ($existing -and (Wait-IfHttp -Url $health -TimeoutSeconds 5)) {
        Write-IfStep "InsightForge API already running (pid $($existing.Id)) on 127.0.0.1:$port"
    }
    else {
        if ($existing) { $null = Stop-IfTrackedProcess 'insightforge-api' }
        if (-not (Test-IfPortFree $port)) { throw "Port 127.0.0.1:$port is in use by another program; change API_PORT in .insightforge\settings.env." }
        $environment = Get-IfApiEnvironment $settings $secrets
        $saved = @{}
        foreach ($key in $environment.Keys) { $saved[$key] = [Environment]::GetEnvironmentVariable($key, 'Process'); [Environment]::SetEnvironmentVariable($key, [string]$environment[$key], 'Process') }
        try {
            $logs = Get-IfPath 'logs'
            $arguments = @('-m', 'uvicorn', 'insightforge.api.main:app', '--host', '127.0.0.1', '--port', [string]$port, '--no-server-header')
            $process = Start-Process -FilePath $home_.Python -ArgumentList $arguments -WorkingDirectory (Get-IfPath 'work') -WindowStyle Hidden -PassThru `
                -RedirectStandardOutput (Join-Path $logs 'insightforge.out.log') -RedirectStandardError (Join-Path $logs 'insightforge.err.log')
        }
        finally { foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key], 'Process') } }
        Save-IfProcessRecord 'insightforge-api' $process
        if (-not (Wait-IfHttp -Url $health -TimeoutSeconds 120)) { throw 'InsightForge API did not become healthy; see .insightforge\logs\insightforge.err.log' }
        Write-IfStep "InsightForge API started (pid $($process.Id)) on 127.0.0.1:$port"
    }
    $info = Invoke-RestMethod -Uri $health -TimeoutSec 10
    if (-not $NoUi) { Start-IfUi $home_ $settings }
    if ($DevStack) { Start-IfDevStack $settings $secrets }
    Write-Host ("OK InsightForge health: status={0} provider={1} local_model={2} local_only={3}" -f $info.status, $info.provider, $info.local_model, $info.local_only)
    exit 0
}
catch {
    [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
    exit 1
}
