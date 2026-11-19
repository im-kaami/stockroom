<#
.SYNOPSIS
End-to-end evidence run for the Stockroom analytics integration on the DISPOSABLE dev stack.

.DESCRIPTION
Needs the dev target set up (Setup-InsightForge.ps1) and running with the disposable Stockroom
(Start-InsightForge.ps1 -DevStack). Runs integrations\insightforge\verify_e2e.py: signs in as the
disposable viewer account, asks the three fixed questions through /api/analytics, and compares every
result with the database, the chart PNG, the local model's summary and the security gates.
It never touches the live stack. Secrets are passed through the process environment only and are
removed from the evidence file. Evidence goes to .insightforge\evidence (git-ignored).

Exit code: 0 only when every check passed.
#>
[CmdletBinding()]
param([string]$InsightForgeHome)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'InsightForge.Common.ps1')

try {
    $settings = Get-IfSettings
    if ($settings['TARGET'] -ne 'dev') { throw 'This test only runs against the disposable dev target.' }
    $secrets = Get-IfSecrets
    $home_ = Get-IfHome ($(if ($InsightForgeHome) { $InsightForgeHome } else { $settings['INSIGHTFORGE_HOME'] }))
    $port = [int]$settings['API_PORT']
    if (-not (Wait-IfHttp -Url "http://127.0.0.1:$port/api/health" -TimeoutSeconds 10)) { throw 'The InsightForge API is not running: scripts\Start-InsightForge.ps1 -DevStack' }
    if (-not (Wait-IfHttp -Url 'http://127.0.0.1:3110/' -TimeoutSeconds 10)) { throw 'The disposable Stockroom is not running: scripts\Start-InsightForge.ps1 -DevStack' }
    $evidence = Join-Path (Get-IfPath 'state') 'evidence'
    $arguments = @((Join-Path $script:IfIntegrationDir 'verify_e2e.py'),
        '--insightforge', "http://127.0.0.1:$port", '--forwarder-port', $settings['FORWARD_PORT'],
        '--stockroom-env', (Get-IfPath 'stockroomEnv'), '--state', (Get-IfPath 'state-json'),
        '--storage', (Get-IfPath 'storage'), '--database-file', ((Get-IfPath 'data') + '\insightforge.db'), '--evidence-dir', $evidence)
    $extra = @{
        ANALYTICS_DB_PASSWORD = $secrets['ANALYTICS_DB_PASSWORD']; DEV_POSTGRES_PASSWORD = $secrets['DEV_POSTGRES_PASSWORD']; DEV_APP_DB_PASSWORD = $secrets['DEV_APP_DB_PASSWORD']
        DEV_VIEWER_PASSWORD = $secrets['DEV_VIEWER_PASSWORD']; DEV_OPERATOR_PASSWORD = $secrets['DEV_OPERATOR_PASSWORD']; IF_ACCOUNT_PASSWORD = $secrets['IF_ACCOUNT_PASSWORD']
    }
    $redact = @($secrets.Values | Where-Object { $_ })
    $result = Invoke-IfPython -IfHome $home_ -Settings $settings -Secrets $secrets -ExtraEnvironment $extra -Arguments $arguments -Redact $redact
    foreach ($line in ($result.StdOut -split "`n")) { Write-Host $line }
    if ($result.StdErr) { [Console]::Error.WriteLine($result.StdErr) }
    exit $result.ExitCode
}
catch {
    [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
    exit 1
}
