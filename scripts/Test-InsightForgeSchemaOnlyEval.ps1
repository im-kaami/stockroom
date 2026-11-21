[CmdletBinding()]
param(
    [ValidateSet('audit', 'discover', 'run', 'rescore')][string]$Phase = 'audit',
    [ValidateSet('gemini-3.8-flash', 'gemini-4-hydrogen')][string]$Model = 'gemini-3.8-flash',
    [switch]$ConfirmCloud,
    [string]$InsightForgeHome,
    [string]$Evidence,
    [string]$AuditEvidence,
    [string]$AuditPrompts,
    [string]$InputEvidence,
    [string]$Baseline,
    [string]$ResumeEvidence
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'InsightForge.Common.ps1')

try {
    if ($Phase -in @('discover', 'run') -and -not $ConfirmCloud) { throw 'Cloud confirmation required.' }
    if ($Phase -eq 'run' -and -not $AuditEvidence) { throw 'Reviewed audit evidence required.' }
    if ($ResumeEvidence -and $Phase -ne 'run') { throw 'Resume evidence is run-only.' }
    if ($ResumeEvidence -and $Model -ne 'gemini-3.8-flash') { throw 'Trial model does not allow resume.' }
    if ($ResumeEvidence) { $ResumeEvidence = (Resolve-Path -LiteralPath $ResumeEvidence -ErrorAction Stop).ProviderPath }
    $settings = Get-IfSettings
    if ($settings['TARGET'] -ne 'live') { throw 'Live target required.' }
    $home_ = Get-IfHome ($(if ($InsightForgeHome) { $InsightForgeHome } else { $settings['INSIGHTFORGE_HOME'] }))
    $secrets = Read-IfEnvFile (Get-IfPath 'secrets')
    if (-not $secrets.Contains('ANALYTICS_DB_PASSWORD') -or -not $secrets['ANALYTICS_DB_PASSWORD']) { throw 'Existing analytics secret required.' }
    $container = Get-ProjectContainer -ProjectName $script:IfLiveProject -Service 'db'
    $arguments = @('-B', (Join-Path $script:IfIntegrationDir 'evaluate_schema_only.py'), $Phase,
                   '--backend', $home_.Backend, '--forwarder-port', $settings['FORWARD_PORT'], '--db-container', $container.Name, '--model', $Model)
    if ($ConfirmCloud) { $arguments += '--confirm-cloud' }
    foreach ($option in @(@('--evidence', $Evidence), @('--audit-evidence', $AuditEvidence),
                           @('--audit-prompts', $AuditPrompts), @('--input', $InputEvidence), @('--baseline', $Baseline), @('--resume-evidence', $ResumeEvidence))) {
        if ($option[1]) { $arguments += $option }
    }
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $home_.Python
    $start.WorkingDirectory = $home_.Backend
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.Arguments = (($arguments | ForEach-Object { '"' + ([string]$_).Replace('"', '\"').TrimEnd('\') + '"' }) -join ' ')
    $start.EnvironmentVariables.Clear()
    foreach ($name in @('SystemRoot', 'WINDIR', 'COMSPEC', 'PATH', 'PATHEXT', 'TEMP', 'TMP', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'HOMEDRIVE', 'HOMEPATH')) {
        $value = [Environment]::GetEnvironmentVariable($name, 'Process')
        if ($value) { $start.EnvironmentVariables[$name] = $value }
    }
    $start.EnvironmentVariables['ANALYTICS_DB_PASSWORD'] = $secrets['ANALYTICS_DB_PASSWORD']
    $start.EnvironmentVariables['PYTHONIOENCODING'] = 'utf-8'
    $start.EnvironmentVariables['PYTHONDONTWRITEBYTECODE'] = '1'
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $start
    try {
        $null = $process.Start()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        $output = $stdout.Result
        $null = $stderr.Result
        $receipt = $output.Trim() | ConvertFrom-Json
        $safe = [ordered]@{ passed = [bool]$receipt.passed; phase = $Phase }
        foreach ($count in @(if ($Phase -eq 'run') { 'budget_limited'; 'unfinished' })) {
            if ($receipt.PSObject.Properties[$count] -and $receipt.$count -is [int]) { $safe[$count] = [int]$receipt.$count }
        }
        if ($receipt.PSObject.Properties['stop_reason'] -and [string]$receipt.stop_reason -match '^[a-z0-9_]{1,80}$') { $safe['stop_reason'] = [string]$receipt.stop_reason }
        if ($receipt.PSObject.Properties['evidence_file']) { $safe['evidence_file'] = [IO.Path]::GetFileName([string]$receipt.evidence_file) }
        $safe | ConvertTo-Json -Compress | Write-Output
        exit $process.ExitCode
    }
    finally {
        $start.EnvironmentVariables.Remove('ANALYTICS_DB_PASSWORD')
        $process.Dispose()
    }
}
catch {
    [Console]::Error.WriteLine('Schema-only evaluation failed; inspect sanitized local evidence. No raw exception displayed.')
    exit 1
}
