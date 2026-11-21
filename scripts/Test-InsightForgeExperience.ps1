<#
.SYNOPSIS
Verifies the personal InsightForge experience on the LIVE setup without writing to the inventory.

.DESCRIPTION
Runs integrations\insightforge\verify_experience.py with the InsightForge host Python. Safe for the live target:
the inventory database is only read (before/after fingerprints must be identical), and the only things written are
InsightForge sessions of the personal account, which are deleted again at the end.

Checks: sign-in through the web interface (127.0.0.1:3200), exactly two read-only datasets, the first dataset
unchanged, the exploration dataset (free-form), refused writes / raw tables / file access, bounded results,
least privilege of the database role, then every question in the evaluation set is asked in plain language and its
rows compared with an independent query on the analytics views. Wrong or missing free-form answers are REPORTED in the
evidence file (they do not fail the run); deterministic approved questions must be exact.

Not the dev test: scripts\Test-InsightForge.ps1 writes data and must never be run against the live target.

.PARAMETER Only
Comma separated question ids (default: all).

.PARAMETER SkipQuestions
Only the access and safety checks.

.PARAMETER ExpectItems
.PARAMETER ExpectMovements
Optional expected inventory sizes (for example 1819 and 18068).
#>
[CmdletBinding()]
param([string]$Only = '', [switch]$SkipQuestions, [int]$ExpectItems = 0, [int]$ExpectMovements = 0, [string]$InsightForgeHome)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'InsightForge.Common.ps1')

try {
    $settings = Get-IfSettings
    if ($settings['TARGET'] -ne 'live') { throw "This test targets the live setup (TARGET=live in .insightforge\settings.env); TARGET is '$($settings['TARGET'])'." }
    $home_ = Get-IfHome ($(if ($InsightForgeHome) { $InsightForgeHome } else { $settings['INSIGHTFORGE_HOME'] }))
    $secrets = Get-IfSecrets
    if (-not $secrets.Contains('IF_PERSONAL_PASSWORD')) { throw 'The personal account is not set up: run scripts\Set-InsightForgeExperience.ps1 first.' }
    $statePath = Join-Path (Get-IfPath 'state') 'experience.json'
    if (-not (Test-Path -LiteralPath $statePath -PathType Leaf)) { throw 'Run scripts\Set-InsightForgeExperience.ps1 first (no experience.json).' }
    $container = Get-ProjectContainer -ProjectName $script:IfLiveProject -Service 'db'
    $evidence = Join-Path (Get-IfPath 'state') 'evidence'
    if (-not (Test-Path -LiteralPath $evidence -PathType Container)) { $null = New-Item -ItemType Directory -Path $evidence }
    $arguments = @((Join-Path $script:IfIntegrationDir 'verify_experience.py'),
        '--ui', "http://127.0.0.1:$($settings['UI_PORT'])", '--api', "http://127.0.0.1:$($settings['API_PORT'])",
        '--forwarder-port', $settings['FORWARD_PORT'], '--db-container', $container.Name,
        '--experience-state', $statePath, '--evidence-dir', $evidence)
    if ($Only) { $arguments += @('--only', $Only) }
    if ($SkipQuestions) { $arguments += '--skip-questions' }
    if ($ExpectItems) { $arguments += @('--expect-items', [string]$ExpectItems, '--expect-movements', [string]$ExpectMovements) }
    $redact = @($secrets['IF_PERSONAL_PASSWORD'], $secrets['ANALYTICS_DB_PASSWORD'], $secrets['IF_ACCOUNT_PASSWORD'], $secrets['IF_JWT_SECRET'], $secrets['IF_APP_SECRET'])
    $result = Invoke-IfPython -IfHome $home_ -Settings $settings -Secrets $secrets -Arguments $arguments -Redact $redact `
        -ExtraEnvironment @{ IF_PERSONAL_PASSWORD = $secrets['IF_PERSONAL_PASSWORD']; ANALYTICS_DB_PASSWORD = $secrets['ANALYTICS_DB_PASSWORD']; IF_ACCOUNT_PASSWORD = $secrets['IF_ACCOUNT_PASSWORD']; PYTHONIOENCODING = 'utf-8' }
    Write-Host $result.StdOut
    if ($result.StdErr) { [Console]::Error.WriteLine($result.StdErr) }
    exit $result.ExitCode
}
catch {
    [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
    exit 1
}
