<#
.SYNOPSIS
Enables or rotates the read-only inventory_analytics login role on Azure Database
for PostgreSQL Flexible Server (pg-stockroom-8592e6-dk) and runs a live smoke test.

.DESCRIPTION
In-VNet operational wrapper around ops/configure_analytics_role.py.

Migration 0003 creates the analytics schema and views, while Azure-UpdateDatabase.ps1
provisions inventory_analytics as NOLOGIN. This script:
  1. Resolves PostgreSQL admin credentials and the target analytics role password
     (>= 24 chars) from SecureString, secret file, environment variable, or hidden
     interactive prompt.
  2. Invokes ops/configure_analytics_role.py with secrets passed ONLY in child process
     environment variables (never on any command line).
  3. ops/configure_analytics_role.py computes a SCRAM-SHA-256 verifier locally so the
     plaintext password never appears in SQL or PostgreSQL logs, enables LOGIN with
     CONNECTION LIMIT 3, applies read-only/timeout role defaults, verifies analytics
     view grants, and runs a live smoke test as inventory_analytics confirming
     public.app_users is denied.

Exit code: 0 success, 1 any failure (stderr).

.PARAMETER DbHost
Azure Database for PostgreSQL Flexible Server FQDN.
Default: pg-stockroom-8592e6-dk.postgres.database.azure.com.

.PARAMETER DbName
Target database name. Default: inventory.

.PARAMETER Port
PostgreSQL TCP port. Default: 5432.

.PARAMETER AdminUser
Flexible Server administrator username. Falls back to AZURE_PG_ADMIN_USER or PGUSER.

.PARAMETER AdminPassword
Administrator password as SecureString. Falls back to -AdminPasswordFile,
AZURE_PG_ADMIN_PASSWORD, PGPASSWORD, or hidden prompt.

.PARAMETER AdminPasswordFile
Optional path to a UTF-8 file containing the administrator password.

.PARAMETER AnalyticsPassword
New/rotated password for inventory_analytics as SecureString (>= 24 chars).
Falls back to -AnalyticsPasswordFile, ANALYTICS_ROLE_PASSWORD, or hidden prompt.

.PARAMETER AnalyticsPasswordFile
Optional path to a UTF-8 file containing the new analytics role password.

.PARAMETER SslRootCert
CA root certificate path or 'system'. Defaults to /etc/ssl/certs/ca-certificates.crt
when present, otherwise 'system'.

.PARAMETER PythonPath
Optional explicit Python 3 executable path with psycopg installed.

.EXAMPLE
pwsh -NoProfile -File scripts/Azure-ConfigureAnalyticsRole.ps1 -AdminUser stockroomadmin -AnalyticsPasswordFile /run/secrets/analytics.pw
#>
[CmdletBinding()]
param(
    [string]$DbHost = 'pg-stockroom-8592e6-dk.postgres.database.azure.com',
    [string]$DbName = 'inventory',
    [int]$Port = 5432,
    [string]$AdminUser,
    [securestring]$AdminPassword,
    [string]$AdminPasswordFile,
    [securestring]$AnalyticsPassword,
    [string]$AnalyticsPasswordFile,
    [string]$SslRootCert = '',
    [string]$PythonPath = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'Azure-Postgres.Common.ps1')

function Read-SecretFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Label
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Label file not found: $Path"
    }
    $utf8 = New-Object Text.UTF8Encoding($false, $true)
    try {
        $text = $utf8.GetString([IO.File]::ReadAllBytes($Path))
    }
    catch {
        throw "$Label file must be valid UTF-8 text."
    }
    $text = $text.TrimStart([char]0xFEFF)
    if ($text.EndsWith("`r`n")) { $text = $text.Substring(0, $text.Length - 2) }
    elseif ($text.EndsWith("`n")) { $text = $text.Substring(0, $text.Length - 1) }
    if ([string]::IsNullOrEmpty($text)) {
        throw "$Label file cannot be empty."
    }
    return $text
}

function Resolve-PythonWithPsycopg {
    param([string]$ExplicitPath)
    $candidates = New-Object Collections.Generic.List[object]
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        $candidates.Add(@{ Exe = $ExplicitPath; Prefix = @() })
    }
    else {
        foreach ($path in @('/opt/ops-venv/bin/python', '/opt/ops-venv/bin/python3')) {
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                $candidates.Add(@{ Exe = $path; Prefix = @() })
            }
        }
        foreach ($name in @('python3', 'python')) {
            $cmd = Get-Command $name -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -ne $cmd -and $cmd.Source) {
                $candidates.Add(@{ Exe = $cmd.Source; Prefix = @() })
            }
        }
        $pyCmd = Get-Command 'py' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $pyCmd -and $pyCmd.Source) {
            $candidates.Add(@{ Exe = $pyCmd.Source; Prefix = @('-3') })
        }
    }

    foreach ($candidate in $candidates) {
        $probe = Invoke-AzureNativeProcess -FilePath $candidate.Exe -Arguments ($candidate.Prefix + @('-c', 'import psycopg'))
        if ($probe.ExitCode -eq 0) {
            return [pscustomobject]@{ Executable = $candidate.Exe; Prefix = $candidate.Prefix }
        }
    }
    throw 'No Python 3 installation with psycopg 3 was found. Run inside the ops container or pass -PythonPath.'
}

$exitCode = 0
$adminPlain = $null
$analyticsPlain = $null
try {
    Assert-AzurePgHost -DbHost $DbHost
    Assert-AzurePgPort -Port $Port
    Assert-AzurePgIdentifier -Value $DbName -ParameterName 'DbName' -AllowUpperAndHyphen

    if ([string]::IsNullOrWhiteSpace($AdminUser)) {
        $AdminUser = [Environment]::GetEnvironmentVariable('AZURE_PG_ADMIN_USER', 'Process')
        if ([string]::IsNullOrWhiteSpace($AdminUser)) {
            $AdminUser = [Environment]::GetEnvironmentVariable('PGUSER', 'Process')
        }
    }
    Assert-AzurePgIdentifier -Value $AdminUser -ParameterName 'AdminUser' -AllowUpperAndHyphen
    if ($AdminUser -ceq 'inventory_analytics') {
        throw '-AdminUser must be an administrative role, not inventory_analytics.'
    }

    if ($null -ne $AdminPassword -and $AdminPassword.Length -gt 0) {
        $adminPlain = ConvertFrom-AzureSecureString -Value $AdminPassword
    }
    elseif (-not [string]::IsNullOrWhiteSpace($AdminPasswordFile)) {
        $adminPlain = Read-SecretFile -Path $AdminPasswordFile -Label 'AdminPasswordFile'
    }
    else {
        $envAdmin = [Environment]::GetEnvironmentVariable('AZURE_PG_ADMIN_PASSWORD', 'Process')
        if ([string]::IsNullOrEmpty($envAdmin)) {
            $envAdmin = [Environment]::GetEnvironmentVariable('PGPASSWORD', 'Process')
        }
        if (-not [string]::IsNullOrEmpty($envAdmin)) {
            $adminPlain = $envAdmin
        }
        else {
            $adminPlain = Resolve-AzureSecret -PromptLabel "PostgreSQL admin password for $AdminUser@$DbHost"
        }
    }
    if ([string]::IsNullOrEmpty($adminPlain)) {
        throw 'PostgreSQL admin password cannot be empty.'
    }

    if ($null -ne $AnalyticsPassword -and $AnalyticsPassword.Length -gt 0) {
        $analyticsPlain = ConvertFrom-AzureSecureString -Value $AnalyticsPassword
    }
    elseif (-not [string]::IsNullOrWhiteSpace($AnalyticsPasswordFile)) {
        $analyticsPlain = Read-SecretFile -Path $AnalyticsPasswordFile -Label 'AnalyticsPasswordFile'
    }
    else {
        $analyticsPlain = Resolve-AzureSecret -EnvVarName 'ANALYTICS_ROLE_PASSWORD' -PromptLabel 'New password for inventory_analytics (>= 24 chars)' -RequireConfirm
    }
    if ($analyticsPlain.Length -lt 24 -or $analyticsPlain.Length -gt 256) {
        throw 'ANALYTICS_ROLE_PASSWORD must be between 24 and 256 characters.'
    }
    if ($analyticsPlain -match '[\x00-\x1F\x7F]') {
        throw 'ANALYTICS_ROLE_PASSWORD must not contain control characters.'
    }

    $resolvedSslCert = $SslRootCert
    if ([string]::IsNullOrWhiteSpace($resolvedSslCert)) {
        if (Test-Path -LiteralPath '/etc/ssl/certs/ca-certificates.crt' -PathType Leaf) {
            $resolvedSslCert = '/etc/ssl/certs/ca-certificates.crt'
        }
        else {
            $resolvedSslCert = 'system'
        }
    }
    elseif ($resolvedSslCert -cne 'system' -and -not (Test-Path -LiteralPath $resolvedSslCert -PathType Leaf)) {
        throw "SSL root certificate file not found: $resolvedSslCert"
    }

    $helperPath = Join-Path (Join-Path $script:AzureRepoRoot 'ops') 'configure_analytics_role.py'
    if (-not (Test-Path -LiteralPath $helperPath -PathType Leaf)) {
        throw "Analytics role helper not found: $helperPath"
    }

    $py = Resolve-PythonWithPsycopg -ExplicitPath $PythonPath
    $childEnv = @{
        'PGHOST'                  = $DbHost
        'PGPORT'                  = [string]$Port
        'PGDATABASE'              = $DbName
        'PGUSER'                  = $AdminUser
        'PGPASSWORD'              = $adminPlain
        'DB_SSLROOTCERT'          = $resolvedSslCert
        'ANALYTICS_ROLE_PASSWORD' = $analyticsPlain
    }
    $redact = @($adminPlain, $analyticsPlain)
    $result = Invoke-AzureNativeProcess -FilePath $py.Executable -Arguments ($py.Prefix + @($helperPath)) -Environment $childEnv -Redact $redact

    if ($result.StdOut) { Write-Host $result.StdOut }
    if ($result.ExitCode -ne 0) {
        $errText = if ($result.StdErr) { $result.StdErr } else { "configure_analytics_role.py exited with code $($result.ExitCode)" }
        throw $errText
    }
}
catch {
    $message = $_.Exception.Message
    foreach ($secret in @($adminPlain, $analyticsPlain)) {
        if (-not [string]::IsNullOrEmpty($secret)) { $message = $message.Replace($secret, '***') }
    }
    [Console]::Error.WriteLine("ERROR: $message")
    $exitCode = 1
}

exit $exitCode
