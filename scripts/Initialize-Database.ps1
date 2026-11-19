# Compatibility wrapper. Database setup now lives in scripts/Update-Database.ps1,
# which applies the numbered migrations in database/migrations. This script keeps
# its old meaning ("make the database ready") by running that script with -Apply.
# Prefer calling Update-Database.ps1 directly: it defaults to a read-only dry run.
[CmdletBinding()]
param(
    [string]$ProjectName = 'cloud-inventory',
    [string]$MigrationsPath
)

$arguments = @{ ProjectName = $ProjectName; Apply = $true }
if ($MigrationsPath) { $arguments.MigrationsPath = $MigrationsPath }
Write-Host 'Initialize-Database.ps1 now runs: Update-Database.ps1 -Apply'
& (Join-Path $PSScriptRoot 'Update-Database.ps1') @arguments
exit $LASTEXITCODE
