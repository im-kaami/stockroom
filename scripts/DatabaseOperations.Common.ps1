# Shared helpers for Manage-Users.ps1 and Set-AnalyticsAccess.ps1 (Windows PowerShell 5.1).
# Dot-source this file. It never prints, logs or passes on a command line any secret:
# secrets travel only on a child process's standard input, as UTF-8 bytes.

Set-StrictMode -Version 2.0

$script:OpsRepoRoot = Split-Path $PSScriptRoot -Parent
$script:OpsDefaultProject = 'cloud-inventory'
$script:OpsDatabaseName = 'inventory'
$script:OpsDatabaseAdmin = 'inventory_admin'

function Invoke-NativeProcess {
    # Runs a native command; stdout and stderr are captured separately. The caller checks ExitCode.
    # Not Invoke-Native (DatabaseRecovery.Common.ps1): that one pipes text through the console
    # encoding, which would corrupt a password with non-ASCII characters.
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$InputText,
        [string[]]$Redact = @()
    )
    $quoted = foreach ($argument in $Arguments) {
        if ($argument -match '[\s"]' -or $argument -eq '') { '"' + $argument.Replace('"', '\"') + '"' } else { $argument }
    }
    $startInfo = New-Object Diagnostics.ProcessStartInfo
    $startInfo.FileName = $FilePath
    $startInfo.Arguments = ($quoted -join ' ')
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $startInfo
    try {
        try { $null = $process.Start() }
        catch { throw "Cannot start '$FilePath': $($_.Exception.Message)" }
        $outputTask = $process.StandardOutput.ReadToEndAsync()
        $errorTask = $process.StandardError.ReadToEndAsync()
        if ($PSBoundParameters.ContainsKey('InputText')) {
            $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($InputText)
            try { $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length); $process.StandardInput.BaseStream.Flush() }
            catch [IO.IOException] { }  # the process exited early; its exit code explains why
        }
        try { $process.StandardInput.Close() } catch [IO.IOException] { }
        $process.WaitForExit()
        $exitCode = $process.ExitCode
        $standardOutput = $outputTask.Result.Replace("`r`n", "`n").Trim()
        $standardError = $errorTask.Result.Replace("`r`n", "`n").Trim()
    }
    finally { $process.Dispose() }
    foreach ($secret in $Redact) {
        if ($secret) {
            $standardOutput = $standardOutput.Replace($secret, '***')
            $standardError = $standardError.Replace($secret, '***')
        }
    }
    [pscustomobject]@{ ExitCode = $exitCode; StdOut = $standardOutput; StdErr = $standardError }
}

function Assert-OpsProjectName {
    param([Parameter(Mandatory)][string]$ProjectName)
    # \A..\z (not ^..$) so a trailing newline cannot slip through.
    if ($ProjectName -cnotmatch '\A[a-z0-9][a-z0-9_-]{0,62}\z') {
        throw "Invalid -ProjectName. Use 1-63 lowercase letters, digits, '-' or '_', starting with a letter or digit."
    }
}

function Get-ProjectContainer {
    # Exactly one running container carrying the exact Compose project and service labels.
    param([Parameter(Mandatory)][string]$ProjectName, [Parameter(Mandatory)][string]$Service)
    $result = Invoke-NativeProcess -FilePath 'docker' -Arguments @(
        'ps', '--no-trunc',
        '--filter', "label=com.docker.compose.project=$ProjectName",
        '--filter', "label=com.docker.compose.service=$Service",
        '--format', '{{.ID}}|{{.Names}}')
    if ($result.ExitCode -ne 0) { throw "docker ps failed: $($result.StdErr)" }
    $rows = @($result.StdOut -split "`n" | Where-Object { $_.Trim() })
    if ($rows.Count -ne 1) {
        throw "Expected exactly one running '$ProjectName' '$Service' container, found $($rows.Count). Start it with: docker compose -p $ProjectName up -d --wait $Service"
    }
    $parts = $rows[0].Trim().Split('|')
    [pscustomobject]@{ Id = $parts[0]; Name = $parts[1] }
}

function Read-DotEnvValue {
    # Reads NAME=value from the repository .env (no expansion). Returns $null when absent.
    param([Parameter(Mandatory)][string]$Name)
    $envFile = Join-Path $script:OpsRepoRoot '.env'
    if (-not (Test-Path -LiteralPath $envFile -PathType Leaf)) { return $null }
    $line = Get-Content -LiteralPath $envFile | Where-Object { $_ -match ('^' + [regex]::Escape($Name) + '=') } | Select-Object -Last 1
    if (-not $line) { return $null }
    $value = $line.Substring($Name.Length + 1).Trim()
    if ($value.Length -ge 2 -and (($value[0] -eq '"' -and $value[-1] -eq '"') -or ($value[0] -eq "'" -and $value[-1] -eq "'"))) {
        $value = $value.Substring(1, $value.Length - 2)
    }
    return $value
}

function Invoke-AdminPsql {
    # Runs one psql session as the database admin over the container's local socket. The SQL
    # (which may contain a secret) goes in on standard input; nothing sensitive is an argument.
    param(
        [Parameter(Mandatory)][string]$ContainerId,
        [Parameter(Mandatory)][string]$Sql,
        [switch]$ReadOnly,
        [switch]$Csv,
        [string[]]$Redact = @()
    )
    $arguments = @('exec', '-i')
    if ($ReadOnly) { $arguments += @('-e', 'PGOPTIONS=-c default_transaction_read_only=on') }
    $arguments += @($ContainerId, 'psql', '-U', $script:OpsDatabaseAdmin, '-d', $script:OpsDatabaseName, '-X', '-q')
    if ($Csv) { $arguments += '--csv' } else { $arguments += @('-A', '-t') }
    $arguments += @('-v', 'ON_ERROR_STOP=1', '-f', '-')
    Invoke-NativeProcess -FilePath 'docker' -Arguments $arguments -InputText ($Sql.Replace("`r`n", "`n")) -Redact $Redact
}

function Format-OpsError {
    # Turns a psql failure into one short message: prefers our own 'MANAGE-ERROR:' text.
    param([Parameter(Mandatory)]$Result, [string[]]$Redact = @())
    $text = $Result.StdErr
    $m = [regex]::Match($text, 'MANAGE-ERROR:\s*([^\r\n]+)')
    if ($m.Success) { return $m.Groups[1].Value.Trim() }
    foreach ($secret in $Redact) { if ($secret) { $text = $text.Replace($secret, '***') } }
    if ($text.Length -gt 800) { $text = $text.Substring(0, 800) + '...' }
    return "psql failed with exit code $($Result.ExitCode). $text"
}
