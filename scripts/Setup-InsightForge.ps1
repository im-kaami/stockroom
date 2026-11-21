<#
.SYNOPSIS
Builds (or reconciles) the local InsightForge analytics integration for Stockroom.

.DESCRIPTION
Repeatable and idempotent. Nothing here changes the live Stockroom stack unless -Target Live
is chosen together with -AdoptLive (see below). The default target is a labelled, disposable
database used until the integration is adopted.

  Target Dev (default)
    1. Generates secrets into .insightforge\secrets.env (git-ignored, owner-only ACL).
    2. Starts the disposable PostgreSQL project stockroom-insightforge-dev, applies the real
       migrations (0001-0004) with scripts\Update-Database.ps1, enables the read-only login with
       scripts\Set-AnalyticsAccess.ps1 and loads synthetic demo rows (integrations\insightforge\
       seed-dev.sql). The live project cloud-inventory is not touched.
  Target Live (requires -AdoptLive)
    Uses the live database as it is: migration 0004 must already have been applied by the
    operator (this script never migrates the live database). It only runs
    Set-AnalyticsAccess.ps1 -Enable for project cloud-inventory and points the forwarder at
    the existing network cloud-inventory_default. NOT exercised by the tests of this change.

  Both targets then:
    3. Restricts the forwarder to the inventory_analytics role in the database's pg_hba.conf
       (Set-ForwarderAccess.ps1) BEFORE any forwarder is started, then starts the forwarder,
       Ollama and the InsightForge API (Start-InsightForge.ps1, which applies and checks the
       restriction again before it starts the forwarder).
    4. Pulls the local model once when it is not installed yet (a download, no data upload).
    5. Creates the dedicated InsightForge service account (create-user, password from the
       environment) in the project-specific InsightForge database under .insightforge\data.
    6. Runs integrations\insightforge\provision.py: sign in, discover exactly the two analytics
       views, create the connection and dataset, approve the three questions, create the ask
       token and write .insightforge\stockroom-analytics.env for the Stockroom backend.

The existing InsightForge database, storage, users and .env are never read or written.
Passwords reach child processes only through their environment or standard input.

.PARAMETER Target
Dev (disposable database, default) or Live.

.PARAMETER AdoptLive
Required with -Target Live.

.PARAMETER InsightForgeHome
InsightForge checkout (default INSIGHTFORGE_HOME or E:\InsightForgeAI).

.PARAMETER LocalModel
Ollama model used for summaries (default qwen3:4b).
#>
[CmdletBinding()]
param(
    [ValidateSet('Dev', 'Live')][string]$Target = 'Dev',
    [switch]$AdoptLive,
    [string]$InsightForgeHome,
    [string]$LocalModel,
    [ValidateRange(1024, 65535)][int]$ApiPort,
    [ValidateRange(1024, 65535)][int]$ForwardPort
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'InsightForge.Common.ps1')

try {
    if ($Target -eq 'Live' -and -not $AdoptLive) { throw '-Target Live changes the live analytics access and needs -AdoptLive. The live database must already be at migration 0004.' }
    Assert-OpsProjectName $script:IfDevProject
    $null = Invoke-NativeProcess -FilePath 'docker' -Arguments @('version', '--format', '{{.Server.Version}}')

    $secrets = Get-IfSecrets
    $settings = Get-IfSettings
    $home_ = Get-IfHome ($(if ($InsightForgeHome) { $InsightForgeHome } elseif ($settings['INSIGHTFORGE_HOME']) { $settings['INSIGHTFORGE_HOME'] } else { '' }))
    $previousTarget = [string]$settings['TARGET']
    $settings['TARGET'] = $Target.ToLowerInvariant()
    $aside = Move-IfStaleStockroomEnv -PreviousTarget $previousTarget -NewTarget $settings['TARGET']
    if ($aside) { Write-IfStep "Target changed from $previousTarget to $($settings['TARGET']): the old Stockroom analytics env file was renamed to $(Split-Path $aside -Leaf) (kept); it is written again for the new target at the end of this script" }
    $settings['INSIGHTFORGE_HOME'] = $home_.Root
    if ($LocalModel) { $settings['LOCAL_MODEL'] = $LocalModel }
    if ($ApiPort) { $settings['API_PORT'] = [string]$ApiPort }
    if ($ForwardPort) { $settings['FORWARD_PORT'] = [string]$ForwardPort }
    Save-IfSettings $settings
    Write-IfStep "Target=$Target; InsightForge=$($home_.Root); state=$(Get-IfPath 'state')"

    # ---- database ---------------------------------------------------------------------------
    if ($Target -eq 'Dev') {
        $project = $script:IfDevProject
        $compose = Join-Path $script:IfIntegrationDir 'compose.dev-db.yaml'
        Write-IfStep "Starting disposable database project $project"
        $null = Invoke-IfDocker -Environment @{ DEV_POSTGRES_PASSWORD = $secrets['DEV_POSTGRES_PASSWORD'] } -Arguments @('compose', '-p', $project, '-f', $compose, 'up', '-d', '--wait', '--quiet-pull', 'db')
        Write-IfStep 'Applying all migrations (scripts\Update-Database.ps1 -Apply)'
        try {
            Invoke-IfScript -Name 'Update-Database.ps1' -Arguments @('-ProjectName', $project, '-Apply') -Environment @{ APP_DB_PASSWORD = $secrets['DEV_APP_DB_PASSWORD'] } -Redact @($secrets['DEV_APP_DB_PASSWORD'])
        }
        catch {
            if ($_.Exception.Message -like '*was changed after it was applied*') {
                throw "$($_.Exception.Message)`nThe disposable dev database was built from older migration files. It holds only synthetic data: run scripts\Stop-InsightForge.ps1 -RemoveDevDatabase and then this script again."
            }
            throw
        }
    }
    else {
        $project = $script:IfLiveProject
        $container = Get-ProjectContainer -ProjectName $project -Service 'db'
        $version = Invoke-AdminPsql -ContainerId $container.Id -ReadOnly -Sql 'SELECT coalesce(max(version), 0) FROM public.schema_migrations;'
        if ($version.ExitCode -ne 0 -or [int]$version.StdOut.Trim() -lt 4) { throw 'The live database is not at migration 0004 yet. Apply migrations with scripts\Update-Database.ps1 first; this script never migrates the live database.' }
    }
    Write-IfStep 'Enabling the read-only analytics login (scripts\Set-AnalyticsAccess.ps1 -Enable)'
    Invoke-IfScript -Name 'Set-AnalyticsAccess.ps1' -Arguments @('-Enable', '-ProjectName', $project) -Environment @{ ANALYTICS_DB_PASSWORD = $secrets['ANALYTICS_DB_PASSWORD'] } -Redact @($secrets['ANALYTICS_DB_PASSWORD'])
    if ($Target -eq 'Dev') {
        Write-IfStep 'Loading synthetic demo rows (only when the dev database is empty)'
        $container = Get-ProjectContainer -ProjectName $project -Service 'db'
        $seed = Get-Content -LiteralPath (Join-Path $script:IfIntegrationDir 'seed-dev.sql') -Raw -Encoding UTF8
        $result = Invoke-AdminPsql -ContainerId $container.Id -Sql $seed
        if ($result.ExitCode -ne 0) { throw (Format-OpsError $result) }
    }

    # ---- services -----------------------------------------------------------------------------
    # The restriction goes in first: no forwarder exists or is started until pg_hba.conf names it.
    Write-IfStep 'Restricting the forwarder to the inventory_analytics role in pg_hba.conf (scripts\Set-ForwarderAccess.ps1), before the forwarder starts'
    $forwarderIp = Invoke-IfForwarderRestriction $settings
    Write-IfStep "Forwarder address $forwarderIp restricted"

    Write-IfStep 'Starting forwarder, Ollama and the InsightForge API'
    Invoke-IfScript -Name 'Start-InsightForge.ps1' -Arguments @('-AllowMissingModel', '-NoUi')

    $model = $settings['LOCAL_MODEL']
    $tags = Invoke-RestMethod -Uri "$($script:IfOllamaUrl)/api/tags" -TimeoutSec 20
    $installed = @($tags.models | ForEach-Object { $_.name })
    if ($installed -notcontains $model -and $installed -notcontains "${model}:latest") {
        Write-IfStep "Pulling local model $model (one-time download; no data is uploaded)"
        $ollama = Join-Path $env:LOCALAPPDATA 'Programs\Ollama\ollama.exe'
        $pull = Invoke-NativeProcess -FilePath $ollama -Arguments @('pull', $model)
        if ($pull.ExitCode -ne 0) { throw "ollama pull $model failed." }
    }
    Write-IfStep "Local model ready: $model"

    # ---- InsightForge account and provisioning --------------------------------------------------
    $email = 'stockroom-analytics@stockroom.example'
    $create = Invoke-IfPython -IfHome $home_ -Settings $settings -Secrets $secrets -ExtraEnvironment @{ IF_ACCOUNT_PASSWORD = $secrets['IF_ACCOUNT_PASSWORD'] } `
        -Arguments @('-m', 'insightforge.cli', 'create-user', $email, '--password-env', 'IF_ACCOUNT_PASSWORD') -Redact @($secrets['IF_ACCOUNT_PASSWORD'])
    if ($create.ExitCode -eq 0) { Write-IfStep "Service account created: $email" }
    elseif ($create.StdErr -like '*already exists*') { Write-IfStep "Service account already exists: $email" }
    else { throw "create-user failed: $($create.StdErr)" }

    $apiPort = [int]$settings['API_PORT']
    $provision = Invoke-IfPython -IfHome $home_ -Settings $settings -Secrets $secrets `
        -ExtraEnvironment @{ IF_ACCOUNT_PASSWORD = $secrets['IF_ACCOUNT_PASSWORD']; ANALYTICS_DB_PASSWORD = $secrets['ANALYTICS_DB_PASSWORD'] } `
        -Redact @($secrets['IF_ACCOUNT_PASSWORD'], $secrets['ANALYTICS_DB_PASSWORD'], $secrets['IF_JWT_SECRET'], $secrets['IF_APP_SECRET']) `
        -Arguments @((Join-Path $script:IfIntegrationDir 'provision.py'),
            '--base-url', "http://127.0.0.1:$apiPort", '--email', $email,
            '--db-port', $settings['FORWARD_PORT'],
            '--definition', (Join-Path $script:IfIntegrationDir 'approved-queries.json'),
            '--state-json', (Get-IfPath 'state-json'), '--stockroom-env', (Get-IfPath 'stockroomEnv'),
            '--container-url', "http://host.docker.internal:$apiPort")
    foreach ($line in ($provision.StdOut -split "`n")) { if ($line.Trim()) { Write-Host "    $line" } }
    if ($provision.ExitCode -ne 0) { throw "provision.py failed: $($provision.StdErr)" }

    Write-Host ''
    Write-Host "OK InsightForge analytics integration is set up (target $Target)."
    Write-Host "   Stockroom env file (secret): $(Get-IfPath 'stockroomEnv')"
    Write-Host '   Next: scripts\Test-InsightForge.ps1 for the end-to-end evidence run.'
    exit 0
}
catch {
    [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
    exit 1
}
