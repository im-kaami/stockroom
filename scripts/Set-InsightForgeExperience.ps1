<#
.SYNOPSIS
Sets up (or reconciles) the personal InsightForge experience: your own sign-in, the approved dataset, and a
second "exploration" dataset for free-form questions. Repeatable; changes nothing that is already right.

.DESCRIPTION
Run after Setup-InsightForge.ps1 and with the InsightForge API running (Start-InsightForge.ps1).

  1. Creates the personal account (hafee@stockroom.example, a reserved example domain: no mail is ever sent)
     with the InsightForge create-user command. Sign-up stays closed. The password is random (28 characters),
     is kept only in .insightforge\secrets.env (IF_PERSONAL_PASSWORD) and in the owner-only file
     .insightforge\insightforge-signin.txt. It is never an argument, never printed, never logged.
  2. Runs integrations\insightforge\provision.py --experience-only: the exploration dataset over the same
     connection and the same two analytics views (approved questions not required, local policy, scope notes,
     approved metrics and questions), a workspace owned by the service account in which the personal account is a
     read-only viewer, both datasets shared with it. The first (approved) dataset keeps its questions, tables and
     policy. The database password and the service-account secret stay inside this process.

Nothing is written to the Stockroom inventory database.

.PARAMETER InsightForgeHome
InsightForge checkout (default INSIGHTFORGE_HOME or E:\InsightForgeAI).
#>
[CmdletBinding()]
param([string]$InsightForgeHome)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'InsightForge.Common.ps1')

try {
    if (-not (Test-Path -LiteralPath (Get-IfPath 'settings') -PathType Leaf)) { throw 'Not configured yet: run scripts\Setup-InsightForge.ps1 first.' }
    $settings = Get-IfSettings
    $home_ = Get-IfHome ($(if ($InsightForgeHome) { $InsightForgeHome } else { $settings['INSIGHTFORGE_HOME'] }))
    $secrets = Get-IfSecrets
    $port = [int]$settings['API_PORT']
    if (-not (Wait-IfHttp -Url "http://127.0.0.1:$port/api/health" -TimeoutSeconds 10)) { throw 'The InsightForge API is not running: scripts\Start-InsightForge.ps1' }
    $email = $script:IfPersonalEmail
    $uiUrl = "http://127.0.0.1:$($settings['UI_PORT'])/login"

    # ---- the personal account ---------------------------------------------------------------------
    $stored = $secrets.Contains('IF_PERSONAL_PASSWORD') -and [bool]$secrets['IF_PERSONAL_PASSWORD']
    $password = if ($stored) { [string]$secrets['IF_PERSONAL_PASSWORD'] } else { New-IfPassword 28 }
    $create = Invoke-IfPython -IfHome $home_ -Settings $settings -Secrets $secrets -ExtraEnvironment @{ IF_PERSONAL_PASSWORD = $password } `
        -Arguments @('-m', 'insightforge.cli', 'create-user', $email, '--password-env', 'IF_PERSONAL_PASSWORD') -Redact @($password)
    if ($create.ExitCode -eq 0) { Write-IfStep "Personal account created: $email" }
    elseif ($create.StdErr -like '*already exists*') {
        if (-not $stored) { throw "The account $email already exists but its password is not in secrets.env; nothing was changed. Reset it on purpose with the InsightForge reset-link command." }
        Write-IfStep "Personal account already exists: $email"
    }
    else { throw "create-user failed: $($create.StdErr)" }
    $signIn = Get-IfSignInPath
    if (-not $stored) {
        $backup = (Get-IfPath 'secrets') + '.bak-before-personal'
        if (-not (Test-Path -LiteralPath $backup)) { Copy-Item -LiteralPath (Get-IfPath 'secrets') -Destination $backup }
        $table = Read-IfEnvFile (Get-IfPath 'secrets')
        $table['IF_PERSONAL_PASSWORD'] = $password
        Write-IfEnvFile (Get-IfPath 'secrets') $table
        $secrets = Get-IfSecrets
    }
    if (-not $stored -or -not (Test-Path -LiteralPath $signIn -PathType Leaf)) {
        Write-IfSignInFile -Email $email -Password $password -Url $uiUrl
        Write-IfStep "Sign-in file written: $signIn"
    }

    # ---- datasets, workspace, access ----------------------------------------------------------------
    $statePath = Join-Path (Get-IfPath 'state') 'experience.json'
    $provision = Invoke-IfPython -IfHome $home_ -Settings $settings -Secrets $secrets `
        -ExtraEnvironment @{ IF_ACCOUNT_PASSWORD = $secrets['IF_ACCOUNT_PASSWORD']; IF_PERSONAL_PASSWORD = $password } `
        -Redact @($secrets['IF_ACCOUNT_PASSWORD'], $password, $secrets['ANALYTICS_DB_PASSWORD'], $secrets['IF_JWT_SECRET'], $secrets['IF_APP_SECRET']) `
        -Arguments @((Join-Path $script:IfIntegrationDir 'provision.py'), '--experience-only',
            '--base-url', "http://127.0.0.1:$port", '--personal-email', $email,
            '--definition', (Join-Path $script:IfIntegrationDir 'approved-queries.json'),
            '--experience-definition', (Join-Path $script:IfIntegrationDir 'experience-definition.json'),
            '--experience-state', $statePath)
    foreach ($line in ($provision.StdOut -split "`n")) { if ($line.Trim()) { Write-Host "    $line" } }
    if ($provision.ExitCode -ne 0) { throw "provision.py --experience-only failed: $($provision.StdErr)" }

    Write-Host ''
    Write-Host 'OK Personal InsightForge experience is in place.'
    Write-Host "   Web interface: http://127.0.0.1:$($settings['UI_PORT'])"
    Write-Host "   Sign-in file (owner-only, holds the password): $signIn"
    exit 0
}
catch {
    [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
    exit 1
}
