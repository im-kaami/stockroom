<#
.SYNOPSIS
Registers, inspects, or removes the idempotent current-user 03:30 daily Windows Task Scheduler job for Stockroom report verification.

.DESCRIPTION
Manages a least-privilege Windows Task Scheduler entry under the current Windows user account (InteractiveToken,
RunLevel Limited / LeastPrivilege, no stored password, no SYSTEM or elevation required) that runs
scripts\Test-StockroomReports.ps1 daily at 03:30 local time (configurable via -DailyAt).

Task settings:
  - Daily trigger at 03:30 local time (default)
  - Current interactive user account only, LeastPrivilege
  - MultipleInstances = IgnoreNew (prevents overlapping runs in addition to the verifier's file lock)
  - StartWhenAvailable = true, ExecutionTimeLimit = 15 minutes
  - Hidden PowerShell execution invoking scripts\Test-StockroomReports.ps1 with working directory at repo root
  - No secrets in task arguments or XML definition

Supports -WhatIf / -Confirm (SupportsShouldProcess) so definitions can be validated without touching Task Scheduler.

.PARAMETER TaskName
Scheduled task name (default Stockroom-VerifyReports).

.PARAMETER DailyAt
Daily trigger time in HH:mm 24-hour format (default 03:30).

.PARAMETER Unregister
Removes the scheduled task if it exists (idempotent).

.PARAMETER Status
Displays the current registration status without modifying Task Scheduler.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
param(
    [ValidatePattern('\A[A-Za-z0-9._-]{3,64}\z')]
    [string]$TaskName = 'Stockroom-VerifyReports',

    [ValidatePattern('\A([01]\d|2[0-3]):[0-5]\d\z')]
    [string]$DailyAt = '03:30',

    [switch]$Unregister,
    [switch]$Status
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'InsightForge.Common.ps1')

try {
    $wrapperPath = Join-Path $PSScriptRoot 'Test-StockroomReports.ps1'
    if (-not (Test-Path -LiteralPath $wrapperPath -PathType Leaf)) {
        throw "Required verification wrapper not found at $wrapperPath"
    }

    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $powershellExe = Join-Path $PSHOME 'powershell.exe'
    $taskArguments = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$wrapperPath`""

    if ($Status) {
        $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if ($null -eq $existing) {
            Write-Host "Task '$TaskName' is not registered."
            exit 0
        }
        $info = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction SilentlyContinue
        [pscustomobject]@{
            TaskName       = $existing.TaskName
            State          = [string]$existing.State
            UserId         = $existing.Principal.UserId
            RunLevel       = [string]$existing.Principal.RunLevel
            LastRunTime    = if ($info) { $info.LastRunTime } else { $null }
            LastTaskResult = if ($info) { $info.LastTaskResult } else { $null }
            NextRunTime    = if ($info) { $info.NextRunTime } else { $null }
        } | Format-List | Out-String | ForEach-Object { $_.Trim() } | Write-Host
        exit 0
    }

    if ($Unregister) {
        $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if ($null -eq $existing) {
            Write-IfStep "Scheduled task '$TaskName' is already absent (nothing to remove)"
            exit 0
        }
        if ($PSCmdlet.ShouldProcess($TaskName, 'Unregister-ScheduledTask')) {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
            Write-IfStep "Scheduled task '$TaskName' removed"
        }
        exit 0
    }

    $action = New-ScheduledTaskAction -Execute $powershellExe -Argument $taskArguments -WorkingDirectory $script:IfRepoRoot
    $trigger = New-ScheduledTaskTrigger -Daily -At $DailyAt
    $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 15)

    $description = 'Daily read-only verification of Stockroom saved Exploration reports and daily movement history on local loopback.'

    if ($PSCmdlet.ShouldProcess("$TaskName (daily at $DailyAt as $currentUser)", 'Register-ScheduledTask')) {
        $null = Register-ScheduledTask `
            -TaskName $TaskName `
            -Action $action `
            -Trigger $trigger `
            -Principal $principal `
            -Settings $settings `
            -Description $description `
            -Force
        Write-IfStep "Scheduled task '$TaskName' registered (daily at $DailyAt as $currentUser, LeastPrivilege)"
    }
    exit 0
}
catch {
    [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
    exit 1
}
