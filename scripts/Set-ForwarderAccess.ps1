<#
.SYNOPSIS
Limits what the loopback forwarder can do inside PostgreSQL: it may log in only as
inventory_analytics, and only that role is accepted from it.

.DESCRIPTION
The forwarder (integrations\insightforge\compose.forwarder.yaml) publishes a port on this
computer's loopback address and relays it to the database container. Without further rules,
anything that can reach that port could try to log in as ANY database role. This script adds
a marked block at the TOP of the container's pg_hba.conf (first match wins):

    host  inventory  inventory_analytics  <forwarder-ip>/32  scram-sha-256
    host  all        all                  <forwarder-ip>/32  reject
    host  all        inventory_analytics  0.0.0.0/0          reject
    host  all        inventory_analytics  ::/0               reject

So: inventory_analytics is accepted from the forwarder only; the forwarder reaches no other
role; inventory_analytics is refused from every other network address (it may still use the
local socket through docker exec, as before). Other rules are untouched.

It is safe to run again and again (Start-InsightForge.ps1 runs it before every forwarder start):
the managed block is always rebuilt for the -ForwarderIp given, so a changed network subnet
replaces the old address instead of leaving it behind.

How it applies the change, without replacing or restarting the container:
  1. reads the current file (it must be readable and not empty); refuses a damaged managed
     block (unclosed, doubled or unmatched markers) instead of guessing;
  2. keeps pg_hba.conf.bak-before-forwarder, the file as it was when this script first changed
     it (created once, with cp -p). The change is NOT made unless that backup exists as a
     regular, non-empty file; a failed copy, a symbolic link, a directory or an empty file stop
     the script before pg_hba.conf is written;
  3. writes the new text to a temporary file beside pg_hba.conf, checks it is not empty, and
     renames it over pg_hba.conf (atomic: the file is never half written, never truncated);
     nothing is written when the file already has exactly the wanted content;
  4. runs pg_reload_conf(), reads the file back, and checks pg_hba_file_rules: no error rows and,
     when not removing, the four managed rules in the first four positions.
-Remove deletes the managed block again (same safeguards).

Rollback when step 3 or 4 fails: the managed block in the CURRENT file is put back to what it
was before this run (the old block, or no block if there was none), then reloaded and checked.
Every other line is left alone, including edits somebody made after this script read the file.
The backup file is NOT copied back automatically (that would discard such edits); it is for the
operator. If the rollback itself fails, the error says so and names the backup.

Exit code: 0 success, 1 failure (stderr).

.PARAMETER ProjectName
Compose project that owns the database (default stockroom-insightforge-dev).

.PARAMETER ForwarderIp
Fixed address of the forwarder container (see Get-IfForwarderIp; Start-InsightForge.ps1 uses it).
Required unless -Remove.

.PARAMETER Remove
Remove the managed block. -ForwarderIp is not needed.
#>
[CmdletBinding()]
param(
    [string]$ProjectName = 'stockroom-insightforge-dev',
    [ValidatePattern('\A\d{1,3}(\.\d{1,3}){3}\z')][string]$ForwarderIp,
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'DatabaseOperations.Common.ps1')

$BeginPrefix = '# BEGIN stockroom-insightforge-forwarder'
$EndPrefix = '# END stockroom-insightforge-forwarder'
$Begin = "$BeginPrefix (managed by scripts/Set-ForwarderAccess.ps1; do not edit)"
$End = $EndPrefix

function Invoke-DockerExec {
    param([string]$ContainerId, [string[]]$Command, [string]$InputText, [string]$User)
    $arguments = @('exec', '-i')
    if ($User) { $arguments += @('-u', $User) }
    $arguments += $ContainerId
    $arguments += $Command
    $splat = @{ FilePath = 'docker'; Arguments = $arguments }
    if ($PSBoundParameters.ContainsKey('InputText')) { $splat['InputText'] = $InputText }
    Invoke-NativeProcess @splat
}

function Split-ManagedBlock {
    # Returns the lines outside the managed block, the block itself (markers included) and whether one exists.
    param([string[]]$Lines)
    $kept = New-Object Collections.Generic.List[string]
    $block = New-Object Collections.Generic.List[string]
    $state = 'outside'
    foreach ($line in $Lines) {
        if ($line.StartsWith($BeginPrefix)) {
            if ($state -ne 'outside' -or $block.Count -gt 0) { throw 'The pg_hba.conf managed block appears more than once; refusing to edit it automatically.' }
            $state = 'inside'; $block.Add($line); continue
        }
        if ($line.StartsWith($EndPrefix)) {
            if ($state -ne 'inside') { throw 'The pg_hba.conf managed block has an end marker without a begin marker; refusing to edit it automatically.' }
            $state = 'closed'; $block.Add($line); continue
        }
        if ($state -eq 'inside') { $block.Add($line) } else { $kept.Add($line) }
    }
    if ($state -eq 'inside') { throw 'The pg_hba.conf managed block is not closed; refusing to edit it automatically.' }
    [pscustomobject]@{ Kept = @($kept); Block = @($block); HasBlock = ($block.Count -gt 0) }
}

function ConvertTo-HbaText {
    param([string[]]$Block, [string[]]$Kept)
    ((@($Block) + @($Kept)) -join "`n").TrimEnd("`n") + "`n"
}

function Read-HbaFile {
    param([string]$ContainerId, [string]$File)
    $read = Invoke-DockerExec -ContainerId $ContainerId -Command @('cat', $File)
    if ($read.ExitCode -ne 0) { throw "Cannot read ${File}: $($read.StdErr)" }
    if (-not $read.StdOut.Trim()) { throw "$File is empty; refusing to continue." }
    $text = $read.StdOut
    [pscustomobject]@{ Text = $text; Lines = @($text -split "`n" | ForEach-Object { $_.TrimEnd("`r") }) }
}

function Confirm-HbaBackup {
    # The backup must exist as a regular, non-empty file BEFORE pg_hba.conf is written.
    param([string]$ContainerId, [string]$File, [string]$Backup)
    $script = 'B=@B@; F=@F@; if [ -L $B ]; then exit 13; fi; if [ ! -e $B ]; then cp -p $F $B || exit 11; fi; if [ -f $B ] && [ -s $B ]; then exit 0; fi; exit 12'
    $script = $script.Replace('@B@', $Backup).Replace('@F@', $File)
    $result = Invoke-DockerExec -ContainerId $ContainerId -Command @('sh', '-c', $script)
    switch ($result.ExitCode) {
        0 { return }
        11 { throw "Cannot create the backup ${Backup} (cp exit 11: $($result.StdErr)); pg_hba.conf was not changed." }
        12 { throw "The backup ${Backup} exists but is not a non-empty regular file; pg_hba.conf was not changed. Check the file, move the bad backup away, and run again." }
        13 { throw "The backup path ${Backup} is a symbolic link; pg_hba.conf was not changed." }
        default { throw "Backup check of ${Backup} failed with exit code $($result.ExitCode): $($result.StdErr); pg_hba.conf was not changed." }
    }
}

function Write-HbaFile {
    # Temporary file beside the target, non-empty check, then an atomic rename. The target is untouched on any failure.
    param([string]$ContainerId, [string]$File, [string]$Text)
    if (-not $Text.Trim()) { throw 'Refusing to write an empty pg_hba.conf.' }
    $script = 'umask 077; T=@F@.new-forwarder; cat > $T || { rm -f $T; exit 21; }; [ -s $T ] || { rm -f $T; exit 22; }; mv -f $T @F@ || { rm -f $T; exit 23; }'
    $script = $script.Replace('@F@', $File)
    $result = Invoke-DockerExec -ContainerId $ContainerId -User 'postgres' -Command @('sh', '-c', $script) -InputText $Text
    if ($result.ExitCode -ne 0) { throw "Cannot write ${File} (exit $($result.ExitCode)): $($result.StdErr)" }
}

function Test-HbaLoaded {
    # Reloads the configuration and checks the rules. Returns $null when fine, otherwise a reason.
    param([string]$ContainerId, [string]$Ip)
    $reload = Invoke-AdminPsql -ContainerId $ContainerId -Sql "SELECT 'RELOAD ' || pg_reload_conf();`nSELECT 'ERRORS ' || count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL;"
    if ($reload.ExitCode -ne 0) { return "reload failed: $($reload.StdErr)" }
    $lines = @($reload.StdOut -split "`n")
    if (@($lines | Where-Object { $_ -eq 'RELOAD true' }).Count -ne 1) { return 'pg_reload_conf() did not return true' }
    if (@($lines | Where-Object { $_ -eq 'ERRORS 0' }).Count -ne 1) { return 'pg_hba_file_rules reports errors' }
    if ($Ip) {
        $first = Invoke-AdminPsql -ContainerId $ContainerId -ReadOnly -Sql "SELECT type || '|' || array_to_string(database, ',') || '|' || array_to_string(user_name, ',') || '|' || coalesce(address, '-') || '|' || coalesce(auth_method, '-') FROM pg_hba_file_rules ORDER BY rule_number LIMIT 4;"
        if ($first.ExitCode -ne 0) { return "cannot read pg_hba_file_rules: $($first.StdErr)" }
        $expected = @("host|inventory|inventory_analytics|$Ip|scram-sha-256", "host|all|all|$Ip|reject", 'host|all|inventory_analytics|0.0.0.0|reject', 'host|all|inventory_analytics|::|reject')
        $actual = @($first.StdOut -split "`n" | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() })
        if (($actual -join "`n") -ne ($expected -join "`n")) { return "the first four loaded rules are not the managed rules for $Ip" }
    }
    return $null
}

function Restore-PreviousBlock {
    # Puts the managed block of the CURRENT file back to what it was before this run. Never copies the backup over the file.
    param([string]$ContainerId, [string]$File, [string[]]$PreviousBlock)
    try {
        $now = Read-HbaFile -ContainerId $ContainerId -File $File
        $parts = Split-ManagedBlock $now.Lines
        $text = ConvertTo-HbaText -Block $PreviousBlock -Kept $parts.Kept
        if ($text.TrimEnd("`n") -ne $now.Text.TrimEnd("`n")) { Write-HbaFile -ContainerId $ContainerId -File $File -Text $text }
        $problem = Test-HbaLoaded -ContainerId $ContainerId -Ip ''
        if ($problem) { return "rollback written but did not validate ($problem)" }
        return $null
    }
    catch { return "rollback failed ($($_.Exception.Message))" }
}

try {
    Assert-OpsProjectName -ProjectName $ProjectName
    if (-not $Remove) {
        if (-not $ForwarderIp) { throw '-ForwarderIp is required unless -Remove is given.' }
        $parsed = $null
        if (-not [Net.IPAddress]::TryParse($ForwarderIp, [ref]$parsed) -or $parsed.ToString() -ne $ForwarderIp -or $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { throw "Invalid -ForwarderIp '$ForwarderIp'." }
        if ($ForwarderIp -in @('0.0.0.0', '255.255.255.255') -or $ForwarderIp.StartsWith('127.')) { throw "Invalid -ForwarderIp '$ForwarderIp'." }
    }
    $database = Get-ProjectContainer -ProjectName $ProjectName -Service 'db'

    $location = Invoke-AdminPsql -ContainerId $database.Id -ReadOnly -Sql 'SHOW hba_file;'
    if ($location.ExitCode -ne 0) { throw (Format-OpsError $location) }
    $file = $location.StdOut.Trim()
    if ($file -notmatch '\A/[A-Za-z0-9_./-]+\z') { throw "Unexpected hba_file path '$file'." }
    $backup = "$file.bak-before-forwarder"

    $current = Read-HbaFile -ContainerId $database.Id -File $file
    $parts = Split-ManagedBlock $current.Lines

    $block = @()
    if (-not $Remove) {
        $block = @(
            $Begin,
            "host  inventory  inventory_analytics  $ForwarderIp/32  scram-sha-256",
            "host  all        all                  $ForwarderIp/32  reject",
            'host  all        inventory_analytics  0.0.0.0/0  reject',
            'host  all        inventory_analytics  ::/0  reject',
            $End
        )
    }
    $newText = ConvertTo-HbaText -Block $block -Kept $parts.Kept

    if ($newText.TrimEnd("`n") -eq $current.Text.TrimEnd("`n")) {
        Write-Host "[$ProjectName] pg_hba.conf already has the wanted content; nothing to write"
    }
    else {
        Confirm-HbaBackup -ContainerId $database.Id -File $file -Backup $backup
        $failure = $null
        try {
            Write-HbaFile -ContainerId $database.Id -File $file -Text $newText
            $written = Read-HbaFile -ContainerId $database.Id -File $file
            if ($written.Text.TrimEnd("`n") -ne $newText.TrimEnd("`n")) { throw 'pg_hba.conf does not hold the text that was written.' }
        }
        catch { $failure = $_.Exception.Message }
        if ($failure) {
            $rollback = Restore-PreviousBlock -ContainerId $database.Id -File $file -PreviousBlock $parts.Block
            if ($rollback) { throw "$failure Then $rollback. Inspect $file; the original is in $backup." }
            throw "$failure The managed block was put back to its previous state."
        }
    }

    $problem = Test-HbaLoaded -ContainerId $database.Id -Ip $(if ($Remove) { '' } else { $ForwarderIp })
    if ($problem) {
        $rollback = Restore-PreviousBlock -ContainerId $database.Id -File $file -PreviousBlock $parts.Block
        if ($rollback) { throw "pg_hba.conf did not validate after the change ($problem). Then $rollback. Inspect $file; the original is in $backup." }
        throw "pg_hba.conf did not validate after the change ($problem). The managed block was put back to its previous state."
    }

    $rules = Invoke-AdminPsql -ContainerId $database.Id -ReadOnly -Sql "SELECT line_number || ' ' || type || ' ' || array_to_string(database, ',') || ' ' || array_to_string(user_name, ',') || ' ' || coalesce(address, '-') || coalesce('/' || netmask, '') || ' ' || auth_method FROM pg_hba_file_rules ORDER BY rule_number LIMIT 6;"
    if ($Remove) { Write-Host "OK [$ProjectName] forwarder access rules removed from $file" }
    else { Write-Host "OK [$ProjectName] forwarder access rules active for $ForwarderIp (first rules below)" }
    foreach ($line in ($rules.StdOut -split "`n")) { if ($line.Trim()) { Write-Host "    $line" } }
    exit 0
}
catch {
    [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
    exit 1
}
