Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-RequiredEnvironmentValue {
    param([Parameter(Mandatory)][string]$Name)

    $value = [Environment]::GetEnvironmentVariable($Name, 'Process')
    if ([string]::IsNullOrWhiteSpace($value)) {
        throw "Required environment variable $Name is not set."
    }
    return $value
}

function Get-OptionalEnvironmentValue {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][AllowEmptyString()][string]$DefaultValue
    )

    $value = [Environment]::GetEnvironmentVariable($Name, 'Process')
    if ([string]::IsNullOrWhiteSpace($value)) { return $DefaultValue }
    return $value
}

function Invoke-OpsScript {
    param(
        [Parameter(Mandatory)][string]$ScriptPath,
        [Parameter(Mandatory)][object[]]$Arguments
    )

    # The verified scripts use exit statements, so run each one in an isolated
    # pwsh process. Secrets remain inherited environment variables and never
    # appear in this command line or in the captured output.
    $childOutput = @(& pwsh -NoLogo -NoProfile -NonInteractive -File $ScriptPath @Arguments 2>&1)
    $childExitCode = $LASTEXITCODE
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($item in $childOutput) {
        $line = [string]$item
        $lines.Add($line)
        if ($item -is [System.Management.Automation.ErrorRecord]) {
            [Console]::Error.WriteLine($line)
        }
        else {
            [Console]::Out.WriteLine($line)
        }
    }
    return [pscustomobject]@{
        ExitCode = $childExitCode
        Output   = @($lines)
    }
}

function Assert-OpsSuccess {
    param(
        [Parameter(Mandatory)]$Result,
        [Parameter(Mandatory)][string]$Step
    )

    if ($Result.ExitCode -ne 0) { throw "$Step failed." }
}

function Initialize-ManagedIdentity {
    param([Parameter(Mandatory)][string]$Mode)

    if ($Mode -notin @('backup', 'restore-drill', 'backup-and-drill')) { return }
    $clientId = [Environment]::GetEnvironmentVariable('AZURE_CLIENT_ID', 'Process')
    if ([string]::IsNullOrWhiteSpace($clientId)) { return }

    # --allow-no-subscriptions supports a data-plane-only user-assigned
    # identity. Azure CLI output is explicitly disabled and stderr is hidden.
    $null = & az login --identity --client-id $clientId --allow-no-subscriptions --output none 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw 'Azure CLI managed identity login failed.'
    }
}

function Write-DrillReport {
    param([Parameter(Mandatory)]$Result)

    $reportPath = $null
    foreach ($line in $Result.Output) {
        if ($line -match '^\s*Report:\s*(?<path>.+?)\s*$') {
            $reportPath = $Matches.path
        }
    }
    if ($reportPath -and (Test-Path -LiteralPath $reportPath -PathType Leaf)) {
        [Console]::Out.WriteLine((Get-Content -LiteralPath $reportPath -Raw))
    }
}

$exitCode = 0
$adminPassword = $null
$appPassword = $null
$seedPassword = $null
$analyticsPassword = $null
try {
    $mode = (Get-RequiredEnvironmentValue -Name 'OPS_MODE').Trim().ToLowerInvariant()
    if ($mode -notin @('analytics-sync', 'configure-analytics-role', 'migrate-dry-run', 'migrate-apply', 'seed-user', 'backup', 'restore-drill', 'backup-and-drill')) {
        throw "Unsupported OPS_MODE '$mode'."
    }

    if ($mode -eq 'analytics-sync') {
        & python3 /ops/sync_insightforge.py
        exit $LASTEXITCODE
    }

    $dbHost = Get-OptionalEnvironmentValue -Name 'DB_HOST' -DefaultValue ''
    if (-not $dbHost -and $mode -eq 'configure-analytics-role') {
        $dbHost = Get-OptionalEnvironmentValue -Name 'PGHOST' -DefaultValue ''
    }
    if (-not $dbHost) { throw 'Required environment variable DB_HOST is not set.' }

    $dbNameDefault = if ($mode -eq 'configure-analytics-role') { Get-OptionalEnvironmentValue -Name 'PGDATABASE' -DefaultValue 'inventory' } else { 'inventory' }
    $dbName = Get-OptionalEnvironmentValue -Name 'DB_NAME' -DefaultValue $dbNameDefault

    $dbPortDefault = if ($mode -eq 'configure-analytics-role') { Get-OptionalEnvironmentValue -Name 'PGPORT' -DefaultValue '5432' } else { '5432' }
    $dbPortText = Get-OptionalEnvironmentValue -Name 'DB_PORT' -DefaultValue $dbPortDefault
    [int]$dbPort = 0
    if (-not [int]::TryParse($dbPortText, [ref]$dbPort) -or $dbPort -lt 1 -or $dbPort -gt 65535) {
        throw 'DB_PORT must be an integer between 1 and 65535.'
    }
    $sslMode = Get-OptionalEnvironmentValue -Name 'DB_SSLMODE' -DefaultValue 'verify-full'
    $sslRootCert = Get-OptionalEnvironmentValue -Name 'DB_SSLROOTCERT' -DefaultValue ''

    $adminUser = Get-OptionalEnvironmentValue -Name 'AZURE_PG_ADMIN_USER' -DefaultValue ''
    if (-not $adminUser -and $mode -eq 'configure-analytics-role') {
        $adminUser = Get-OptionalEnvironmentValue -Name 'PGUSER' -DefaultValue ''
    }
    if (-not $adminUser) { throw 'Required environment variable AZURE_PG_ADMIN_USER is not set.' }

    $adminPassword = Get-OptionalEnvironmentValue -Name 'AZURE_PG_ADMIN_PASSWORD' -DefaultValue ''
    if (-not $adminPassword -and $mode -eq 'configure-analytics-role') {
        $adminPassword = Get-OptionalEnvironmentValue -Name 'PGPASSWORD' -DefaultValue ''
    }
    if (-not $adminPassword) { throw 'Required environment variable AZURE_PG_ADMIN_PASSWORD is not set.' }

    $appUser = Get-OptionalEnvironmentValue -Name 'AZURE_PG_APP_USER' -DefaultValue 'inventory_app'
    $appPassword = Get-OptionalEnvironmentValue -Name 'AZURE_PG_APP_PASSWORD' -DefaultValue ''

    # All four verified scripts accept these secrets from their documented
    # process-environment fallbacks. This is safer than trying to serialize a
    # SecureString through pwsh -File, which would expose plaintext arguments.
    $commonArgs = @(
        '-DbHost', $dbHost,
        '-DbName', $dbName,
        '-Port', [string]$dbPort,
        '-AdminUser', $adminUser,
        '-SslMode', $sslMode,
        '-ClientMode', 'Native'
    )
    if ($sslRootCert) { $commonArgs += @('-SslRootCert', $sslRootCert) }

    Initialize-ManagedIdentity -Mode $mode

    switch ($mode) {
        'configure-analytics-role' {
            $analyticsPassword = Get-RequiredEnvironmentValue -Name 'ANALYTICS_ROLE_PASSWORD'
            [Environment]::SetEnvironmentVariable('PGHOST', $dbHost, 'Process')
            [Environment]::SetEnvironmentVariable('PGPORT', [string]$dbPort, 'Process')
            [Environment]::SetEnvironmentVariable('PGDATABASE', $dbName, 'Process')
            [Environment]::SetEnvironmentVariable('PGUSER', $adminUser, 'Process')
            [Environment]::SetEnvironmentVariable('PGPASSWORD', $adminPassword, 'Process')
            $effectiveCert = if ($sslRootCert) { $sslRootCert } elseif (Test-Path -LiteralPath '/etc/ssl/certs/ca-certificates.crt' -PathType Leaf) { '/etc/ssl/certs/ca-certificates.crt' } else { 'system' }
            [Environment]::SetEnvironmentVariable('DB_SSLROOTCERT', $effectiveCert, 'Process')
            & python3 /ops/configure_analytics_role.py
            exit $LASTEXITCODE
        }
        'migrate-dry-run' {
            $result = Invoke-OpsScript -ScriptPath '/app/scripts/Azure-UpdateDatabase.ps1' -Arguments (
                $commonArgs + @('-AppUser', $appUser, '-MigrationsPath', '/app/database/migrations')
            )
            Assert-OpsSuccess -Result $result -Step 'Database migration dry run'
        }
        'migrate-apply' {
            $result = Invoke-OpsScript -ScriptPath '/app/scripts/Azure-UpdateDatabase.ps1' -Arguments (
                $commonArgs + @('-AppUser', $appUser, '-MigrationsPath', '/app/database/migrations', '-Apply')
            )
            Assert-OpsSuccess -Result $result -Step 'Database migration apply'
        }
        'seed-user' {
            $stockroomUser = Get-RequiredEnvironmentValue -Name 'STOCKROOM_USER'
            $stockroomRole = Get-RequiredEnvironmentValue -Name 'STOCKROOM_USER_ROLE'
            $seedPassword = Get-RequiredEnvironmentValue -Name 'STOCKROOM_USER_PASSWORD'

            # Add is idempotent at the job boundary: the verified script
            # reports a duplicate without changing the existing account, and
            # a duplicate result is treated as a successful re-run here.
            $addResult = Invoke-OpsScript -ScriptPath '/app/scripts/Azure-ManageUsers.ps1' -Arguments (
                @(
                    '-Operation', 'Add',
                    '-Username', $stockroomUser,
                    '-DisplayName', $stockroomUser,
                    '-Role', $stockroomRole,
                    '-PasswordEnvironmentVariable', 'STOCKROOM_USER_PASSWORD'
                ) + $commonArgs + @('-HashMode', 'Python')
            )
            if ($addResult.ExitCode -ne 0) {
                $duplicate = @($addResult.Output | Where-Object { $_ -match 'already exists' }).Count -gt 0
                if ($duplicate) {
                    [Console]::Out.WriteLine("Seed user '$stockroomUser' was created by another run; continuing.")
                }
                else {
                    throw 'Seed-user Add failed.'
                }
            }
        }
        'backup' {
            $storageAccount = Get-RequiredEnvironmentValue -Name 'AZURE_STORAGE_ACCOUNT'
            $blobContainer = Get-RequiredEnvironmentValue -Name 'AZURE_BLOB_CONTAINER'
            $backupArgs = $commonArgs + @(
                '-StorageAccountName', $storageAccount,
                '-ContainerName', $blobContainer
            )
            $result = Invoke-OpsScript -ScriptPath '/app/scripts/Azure-BackupToBlob.ps1' -Arguments $backupArgs
            Assert-OpsSuccess -Result $result -Step 'Azure backup'
        }
        'restore-drill' {
            $storageAccount = Get-RequiredEnvironmentValue -Name 'AZURE_STORAGE_ACCOUNT'
            $blobContainer = Get-RequiredEnvironmentValue -Name 'AZURE_BLOB_CONTAINER'
            $backupName = Get-OptionalEnvironmentValue -Name 'BACKUP_NAME' -DefaultValue ''
            $restoreArgs = $commonArgs + @(
                '-AppUser', $appUser,
                '-StorageAccountName', $storageAccount,
                '-ContainerName', $blobContainer,
                '-ReportDirectory', '/tmp/stockroom-drill-reports'
            )
            if ($backupName) { $restoreArgs += @('-BackupName', $backupName) }
            $result = Invoke-OpsScript -ScriptPath '/app/scripts/Azure-RestoreDrill.ps1' -Arguments $restoreArgs
            Write-DrillReport -Result $result
            Assert-OpsSuccess -Result $result -Step 'Azure restore drill'
        }
        'backup-and-drill' {
            $storageAccount = Get-RequiredEnvironmentValue -Name 'AZURE_STORAGE_ACCOUNT'
            $blobContainer = Get-RequiredEnvironmentValue -Name 'AZURE_BLOB_CONTAINER'
            $backupArgs = $commonArgs + @(
                '-StorageAccountName', $storageAccount,
                '-ContainerName', $blobContainer
            )
            $backupResult = Invoke-OpsScript -ScriptPath '/app/scripts/Azure-BackupToBlob.ps1' -Arguments $backupArgs
            Assert-OpsSuccess -Result $backupResult -Step 'Azure backup'

            $backupName = $null
            foreach ($line in $backupResult.Output) {
                if ($line -match '^\s*BackupName:\s*(?<name>stockroom-\d{8}T\d{6}Z-[0-9a-f]{8})\s*$') {
                    $backupName = $Matches.name
                }
            }
            if (-not $backupName) { throw 'Azure backup completed without a parseable BackupName.' }

            $restoreArgs = $commonArgs + @(
                '-AppUser', $appUser,
                '-StorageAccountName', $storageAccount,
                '-ContainerName', $blobContainer,
                '-BackupName', $backupName,
                '-ReportDirectory', '/tmp/stockroom-drill-reports'
            )
            $drillResult = Invoke-OpsScript -ScriptPath '/app/scripts/Azure-RestoreDrill.ps1' -Arguments $restoreArgs
            Write-DrillReport -Result $drillResult
            Assert-OpsSuccess -Result $drillResult -Step 'Azure restore drill'
        }
    }
}
catch {
    $message = $_.Exception.Message
    foreach ($secret in @($adminPassword, $appPassword, $seedPassword, $analyticsPassword)) {
        if (-not [string]::IsNullOrEmpty($secret)) { $message = $message.Replace($secret, '***') }
    }
    [Console]::Error.WriteLine("OPS JOB FAILED: $message")
    $exitCode = 1
}

exit $exitCode
