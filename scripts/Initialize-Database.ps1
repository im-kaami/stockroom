$ErrorActionPreference = 'Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    $passwordLine = Get-Content -LiteralPath '.env' | Where-Object { $_ -match '^APP_DB_PASSWORD=' } | Select-Object -Last 1
    if (-not $passwordLine) { throw 'Add APP_DB_PASSWORD to .env first (a random hexadecimal string).' }
    $applicationPassword = $passwordLine.Substring('APP_DB_PASSWORD='.Length)
    if ($applicationPassword -notmatch '^[a-fA-F0-9]{32,128}$') { throw 'APP_DB_PASSWORD must contain 32 to 128 hexadecimal characters.' }
    $schema = Get-Content -LiteralPath 'database/001_inventory.sql' -Raw
    ("\set app_password '$applicationPassword'`n" + $schema) | docker compose exec -T db psql -U inventory_admin -d inventory -v ON_ERROR_STOP=1
    if ($LASTEXITCODE -ne 0) { throw 'Database initialization failed.' }
}
finally { Pop-Location }
