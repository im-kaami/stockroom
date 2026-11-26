# Stockroom

Stockroom is a web application for teams that receive, issue, and monitor physical inventory. It answers three everyday questions: what is on hand, which items need replenishment, and who recorded each stock change.

[Live application](https://stockroom.mihbuild.tech/) · [Quick start](#quick-start) · [Using Stockroom](#using-stockroom) · [Architecture](#architecture) · [Testing](#testing) · [Deployment and recovery](#deployment-and-recovery)

The hosted release runs on Azure Container Apps. Sign in with a Stockroom account to use it, or follow the quick start to run your own instance.

## Quick start

You need Git, Docker with Compose v2, and PowerShell. Run these commands from the repository root:

```powershell
git clone https://github.com/im-kaami/stockroom.git
Set-Location stockroom
Copy-Item .env.example .env
```

Edit `.env` and set `POSTGRES_PASSWORD` to a strong random password and `APP_DB_PASSWORD` to 64 random hexadecimal characters. Then start PostgreSQL, apply the schema, and bring up the web application:

```powershell
docker compose up -d --wait db
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Update-Database.ps1 -Apply
docker compose up -d --build --wait
```

Create an operator account. The script prompts for its password.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Manage-Users.ps1 -Operation Add -Username operator -DisplayName "Stockroom Operator" -Role operator
```

Open [Stockroom on localhost](http://127.0.0.1:3100) and sign in. You can create an item yourself or load sample inventory with `scripts/Import-SampleData.ps1`.

## Using Stockroom

1. **Find stock.** Search the catalog by SKU or name and switch between active, low-stock, out-of-stock, and archived items.
2. **Record a delivery or withdrawal.** Open an item and enter the quantity change and reason. Stockroom updates the balance and records the time and signed-in user in movement history.
3. **Maintain the catalog.** Operators can create items, edit details such as minimum stock and unit cost, and archive zero-stock items. Restoring an item makes it available for stock movements again.
4. **Review activity.** Use daily movement reports and saved reports to inspect stock and movement trends. Currency conversions are estimates.

A **viewer** can browse inventory and reports. An **operator** can also manage items and record movements. Account administration is a separate permission granted through `Manage-Users.ps1 -Operation GrantAccountAdmin`. Optional SMTP enables invitation, email verification, and password reset flows. Optional OpenID Connect lets administrators link an existing account to an identity provider.

## Architecture

```mermaid
flowchart LR
    Browser -->|"Web UI and same-origin API requests"| Web["Nginx + browser JavaScript"]
    Web -->|"/api/*"| API["FastAPI + Uvicorn"]
    API -->|"Inventory, accounts, sessions, and reports"| DB[("PostgreSQL 17")]
```

Nginx serves the static frontend and proxies API traffic. FastAPI checks session cookies, request origins, CSRF tokens, and account permissions. PostgreSQL stores inventory balances and movement records, and the API updates them in the same transaction. SQL migrations are versioned and checksum-verified. Optional analytics access uses a separate database role limited to approved views.

| Path | Contents |
| --- | --- |
| [`frontend/`](frontend/) | HTML, CSS, JavaScript, Nginx configuration, and browser DOM tests |
| [`backend/`](backend/) | Inventory API, authentication, accounts, reporting, and Python tests |
| [`database/migrations/`](database/migrations/) | PostgreSQL schema, permissions, and upgrade migrations |
| [`scripts/`](scripts/) | Setup, account management, verification, backup, and restore |
| [`integrations/insightforge/`](integrations/insightforge/) and [`ops/`](ops/) | Optional InsightForge integration and operational jobs |
| [`compose.yaml`](compose.yaml) and [`compose.test.yaml`](compose.test.yaml) | Local runtime and disposable test stack |

## Configuration

[.env.example](.env.example) lists local settings and optional identity, mail, and analytics integrations. Compose binds the UI to `127.0.0.1:3100` and the API to `127.0.0.1:8100`. Hosted deployments should set the precise HTTPS origins they serve, enable secure cookies, and keep database credentials and integration secrets in the deployment secret store.

## Testing

The application suite uses a disposable Compose project, database, and credentials. It checks migration and upgrade paths, database permissions, authentication, inventory and reporting workflows, the frontend DOM, and backup restoration. Install Node.js 20 or later for the frontend tests.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Test-Application.ps1 -InstallFrontendDependencies -LiveStackAbsentOk
```

`-InstallFrontendDependencies` installs the locked frontend test dependencies using Docker when needed. `-LiveStackAbsentOk` permits a run with the local development stack stopped.

## Deployment and recovery

For Azure, deploy the frontend and API images to Azure Container Apps, with public HTTPS ingress on the frontend and internal ingress on the API. Use Azure Database for PostgreSQL Flexible Server with `DB_SSLMODE=verify-full`. Point the frontend's `API_UPSTREAM` at the internal API origin and set `PUBLIC_SCHEME=https`. Use Azure Key Vault or Container Apps secrets for credentials.

- **Schema and accounts.** Use [Azure-UpdateDatabase.ps1](scripts/Azure-UpdateDatabase.ps1) to preview and apply migrations, then [Azure-ManageUsers.ps1](scripts/Azure-ManageUsers.ps1) to provision accounts.
- **Local recovery.** Use [Backup-Database.ps1](scripts/Backup-Database.ps1) and [Test-DatabaseRestore.ps1](scripts/Test-DatabaseRestore.ps1) to create and verify a backup.
- **Azure recovery.** Use [Azure-BackupToBlob.ps1](scripts/Azure-BackupToBlob.ps1) and [Azure-RestoreDrill.ps1](scripts/Azure-RestoreDrill.ps1) with a private Blob Storage container. Backup dumps contain account data and need restricted access.
