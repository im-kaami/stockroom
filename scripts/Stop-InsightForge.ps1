<#
.SYNOPSIS
Stops the local InsightForge analytics integration.

.DESCRIPTION
Stops only what this integration started:
  - the InsightForge web interface (pid AND start time must match the pid file);
  - the InsightForge API process (pid AND start time must match the pid file);
  - Ollama, only when Start-InsightForge.ps1 launched it (an Ollama that was already running
    is left alone, and so is the Ollama tray app);
  - the loopback forwarder container (Compose project stockroom-insightforge-forward).
The database containers are never stopped. State, secrets and InsightForge data stay on disk.

.PARAMETER RemoveDevDatabase
Also delete the disposable development database project (stockroom-insightforge-dev) with
its volume. Refuses anything that does not carry the disposable label and project name.
The live project cloud-inventory can never be removed by this script.
#>
[CmdletBinding()]
param([switch]$RemoveDevDatabase)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'InsightForge.Common.ps1')

try {
    if (Stop-IfTrackedProcess 'insightforge-ui') { Write-IfStep 'InsightForge web interface stopped' } else { Write-IfStep 'InsightForge web interface was not running (per pid file)' }
    if (Stop-IfTrackedProcess 'insightforge-api') { Write-IfStep 'InsightForge API stopped' } else { Write-IfStep 'InsightForge API was not running (per pid file)' }
    if (Stop-IfTrackedProcess 'ollama') { Write-IfStep 'Ollama (started by this integration) stopped' } else { Write-IfStep 'Ollama not started by this integration; left as it is' }

    # The disposable Stockroom application containers (only those carrying the disposable label).
    foreach ($service in 'frontend', 'backend') {
        $name = "$($script:IfDevProject)-$service-1"
        $inspect = Invoke-IfDocker -AllowFailure -Arguments @('inspect', $name, '--format', '{{index .Config.Labels "com.cloud-inventory.insightforge-disposable"}}')
        if ($inspect.ExitCode -eq 0 -and $inspect.StdOut.Trim() -eq 'true') {
            $null = Invoke-IfDocker -AllowFailure -Arguments @('stop', $name)
            Write-IfStep "Disposable Stockroom $service stopped"
        }
    }

    $compose = Join-Path $script:IfIntegrationDir 'compose.forwarder.yaml'
    $settings = Get-IfSettings
    $network = if ($settings['TARGET'] -eq 'live') { $script:IfLiveNetwork } else { $script:IfDevNetwork }
    $null = Invoke-IfDocker -AllowFailure -Environment @{ FORWARD_NETWORK = $network; FORWARD_PORT = $settings['FORWARD_PORT']; FORWARD_IP = (Get-IfForwarderIp $network) } -Arguments @('compose', '-p', $script:IfForwardProject, '-f', $compose, 'down', '--remove-orphans')
    Write-IfStep 'Forwarder removed'

    if ($RemoveDevDatabase) {
        $project = $script:IfDevProject
        $name = "$project-db-1"
        $inspect = Invoke-IfDocker -AllowFailure -Arguments @('inspect', $name, '--format', '{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.cloud-inventory.insightforge-disposable"}}')
        if ($inspect.ExitCode -eq 0) {
            if ($inspect.StdOut.Trim() -ne "$project|true") { throw "Refusing to remove ${name}: it is not labelled as the disposable $project database." }
            $secrets = Get-IfSecrets
            $dev = Join-Path $script:IfIntegrationDir 'compose.dev-db.yaml'
            $null = Invoke-IfDocker -Environment @{ DEV_POSTGRES_PASSWORD = $secrets['DEV_POSTGRES_PASSWORD'] } -Arguments @('compose', '-p', $project, '-f', $dev, 'down', '--volumes', '--remove-orphans')
            Write-IfStep "Disposable database project $project removed (container and volume)"
        }
        else { Write-IfStep 'Disposable database project was not present' }
    }
    Write-Host 'OK InsightForge integration stopped.'
    exit 0
}
catch {
    [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
    exit 1
}
