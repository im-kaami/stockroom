<#
.SYNOPSIS
Verifies Stockroom saved Exploration reports and per-item daily movement history on the LIVE loopback stack.

.DESCRIPTION
Runs integrations\insightforge\verify_reports.py with the InsightForge host Python. Checks the three saved
Exploration report definitions and their read-only SQL execution in InsightForge (zero LLM calls, zero sessions
created, zero inventory writes), and verifies Stockroom's /api/reports/daily-history endpoint against independent
read-only PostgreSQL queries as inventory_analytics over the loopback forwarder.

Writes an atomic, sanitized JSON receipt (schema_version=1, no raw row data or secrets) to
.insightforge\status\report-verification.json and appends a sanitized single-line run entry to
.insightforge\logs\verify-reports.log.

Secrets are read only from .insightforge\secrets.env and .insightforge\local-signin.txt (or process environment
variables STOCKROOM_VERIFY_USERNAME / STOCKROOM_VERIFY_PASSWORD), passed to the verifier via process-scoped
environment variables, never placed on the command line, and redacted from all console and log output.

When TARGET is not 'live' or when local services are offline, the verifier records a 'skipped' receipt preserving
the last passing timestamp and exits 0 (safe for scheduled background runs).

.PARAMETER InsightForgeHome
InsightForge checkout (default INSIGHTFORGE_HOME or E:\InsightForgeAI).

.PARAMETER StockroomFrontendUrl
Loopback Stockroom frontend URL (default http://127.0.0.1:3100).

.PARAMETER StockroomBackendUrl
Loopback Stockroom backend URL (default http://127.0.0.1:8100).

.PARAMETER ReceiptPath
Verification receipt JSON path (default .insightforge\status\report-verification.json).

.PARAMETER LockPath
Process lock file path (default .insightforge\run\verify-reports.lock).
#>
[CmdletBinding()]
param(
    [string]$InsightForgeHome,
    [string]$StockroomFrontendUrl = 'http://127.0.0.1:3100',
    [string]$StockroomBackendUrl = 'http://127.0.0.1:8100',
    [string]$ReceiptPath,
    [string]$LockPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'InsightForge.Common.ps1')

function Read-StockroomLocalSignIn {
    $signInFile = Join-Path (Get-IfPath 'state') 'local-signin.txt'
    $username = [Environment]::GetEnvironmentVariable('STOCKROOM_VERIFY_USERNAME', 'Process')
    $password = [Environment]::GetEnvironmentVariable('STOCKROOM_VERIFY_PASSWORD', 'Process')
    $url = $null
    if (Test-Path -LiteralPath $signInFile -PathType Leaf) {
        foreach ($line in Get-Content -LiteralPath $signInFile -Encoding UTF8) {
            if (-not $url -and $line -match '^\s*URL:\s*(\S+)\s*$') {
                $url = $Matches[1].Trim().TrimEnd('/')
            }
            elseif (-not $username -and $line -match '^\s*Username:\s*(\S+)\s*$') {
                $username = $Matches[1].Trim()
            }
            elseif (-not $password -and $line -match '^\s*Password:\s*(.+?)\s*$') {
                $password = $Matches[1]
            }
        }
    }
    [pscustomobject]@{
        Url      = $url
        Username = if ($username) { [string]$username } else { '' }
        Password = if ($password) { [string]$password } else { '' }
    }
}

try {
    Initialize-IfState
    $settings = Get-IfSettings
    $home_ = Get-IfHome ($(if ($InsightForgeHome) { $InsightForgeHome } else { $settings['INSIGHTFORGE_HOME'] }))
    $secrets = Read-IfEnvFile (Get-IfPath 'secrets')
    $stockroomSignIn = Read-StockroomLocalSignIn

    if (-not $PSBoundParameters.ContainsKey('StockroomFrontendUrl') -and $stockroomSignIn.Url) {
        $StockroomFrontendUrl = $stockroomSignIn.Url
    }
    if (-not $ReceiptPath) {
        $ReceiptPath = Join-Path (Get-IfPath 'status') 'report-verification.json'
    }
    if (-not $LockPath) {
        $LockPath = Join-Path (Get-IfPath 'run') 'verify-reports.lock'
    }

    $experienceState = Join-Path (Get-IfPath 'state') 'experience.json'
    $definitionPath = Join-Path $script:IfIntegrationDir 'experience-definition.json'
    $verifierScript = Join-Path $script:IfIntegrationDir 'verify_reports.py'

    $arguments = @(
        '-B',
        $verifierScript,
        '--target', [string]$settings['TARGET'],
        '--stockroom-frontend', $StockroomFrontendUrl,
        '--stockroom-backend', $StockroomBackendUrl,
        '--insightforge-ui', "http://127.0.0.1:$($settings['UI_PORT'])",
        '--insightforge-api', "http://127.0.0.1:$($settings['API_PORT'])",
        '--forwarder-port', [string]$settings['FORWARD_PORT'],
        '--personal-email', $script:IfPersonalEmail,
        '--definition-path', $definitionPath,
        '--experience-state', $experienceState,
        '--receipt-path', $ReceiptPath,
        '--lock-path', $LockPath
    )

    $analyticsPassword = if ($secrets.Contains('ANALYTICS_DB_PASSWORD')) { [string]$secrets['ANALYTICS_DB_PASSWORD'] } else { '' }
    $personalPassword = if ($secrets.Contains('IF_PERSONAL_PASSWORD')) { [string]$secrets['IF_PERSONAL_PASSWORD'] } else { '' }

    $extraEnv = @{
        ANALYTICS_DB_PASSWORD     = $analyticsPassword
        IF_PERSONAL_PASSWORD      = $personalPassword
        STOCKROOM_VERIFY_USERNAME = $stockroomSignIn.Username
        STOCKROOM_VERIFY_PASSWORD = $stockroomSignIn.Password
        PYTHONIOENCODING          = 'utf-8'
        PYTHONDONTWRITEBYTECODE   = '1'
    }

    $redact = @($secrets.Values | Where-Object { $_ }) + @($stockroomSignIn.Password) | Where-Object { $_ }
    $result = Invoke-IfPython -IfHome $home_ -Settings $settings -Secrets $secrets -Arguments $arguments -ExtraEnvironment $extraEnv -Redact $redact

    $logPath = Join-Path (Get-IfPath 'logs') 'verify-reports.log'
    $summaryLine = @($result.StdOut -split "`n" | Where-Object { $_ -like 'OUTCOME=*' }) | Select-Object -First 1
    if ($summaryLine) {
        $logEntry = "[{0:yyyy-MM-ddTHH:mm:ssZ}] EXIT={1} {2}`n" -f (Get-Date).ToUniversalTime(), $result.ExitCode, $summaryLine.Trim()
        [IO.File]::AppendAllText($logPath, $logEntry, (New-Object Text.UTF8Encoding($false)))
    }

    if ($result.StdOut) { Write-Host $result.StdOut }
    if ($result.StdErr) { [Console]::Error.WriteLine($result.StdErr) }
    exit $result.ExitCode
}
catch {
    $msg = $_.Exception.Message
    if (Test-Path Variable:redact -ErrorAction SilentlyContinue) {
        foreach ($secret in $redact) { if ($secret) { $msg = $msg.Replace($secret, '***') } }
    }
    [Console]::Error.WriteLine("ERROR: $msg")
    exit 1
}
