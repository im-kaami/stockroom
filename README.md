# Stockroom

Stockroom is a web application for teams that receive, issue, and monitor physical inventory. It answers three everyday operational questions—what is on hand, which items need replenishment, and who recorded each stock change—and pairs with [InsightForge](https://insights.mihbuild.tech/) for read-only inventory analytics, charts, and plain-language questioning.

[Live application](https://stockroom.mihbuild.tech/) · [InsightForge analytics](https://insights.mihbuild.tech/) · [Quick start](#quick-start) · [Using Stockroom](#using-stockroom) · [Inventory analytics](#inventory-analytics-with-insightforge) · [Architecture](#architecture) · [Testing](#testing) · [Deployment and recovery](#deployment-and-recovery)

The hosted release runs on Azure Container Apps with Azure Database for PostgreSQL Flexible Server. Sign in with a Stockroom account (or linked Google SSO) to use it, or follow the quick start to run your own instance.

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

Open [Stockroom on localhost](http://127.0.0.1:3100) and sign in. You can create an item yourself or load sample inventory with `scripts/Import-SampleData.ps1 -Apply`.

## Using Stockroom

1. **Find stock.** Search the catalog by SKU or name and switch between active, low-stock, out-of-stock, and archived items.
2. **Record a delivery or withdrawal.** Open an item and enter the quantity change and reason. Stockroom locks the item row, updates the balance, and records the timestamp and signed-in user in movement history in one transaction.
3. **Maintain the catalog.** Operators can create items, edit details such as minimum stock and unit cost, and archive zero-stock items. Restoring an item makes it available for stock movements again.
4. **Review activity and analyze trends.** Open per-item UTC daily movement reports, run Stockroom's built-in saved reports, or launch [InsightForge](https://insights.mihbuild.tech/) from the **Reports & Analytics** tab for deeper inventory analysis. Currency conversions are reference estimates.

A **viewer** can browse inventory and reports. An **operator** can also manage items and record movements. Account administration is a separate permission granted through `Manage-Users.ps1 -Operation GrantAccountAdmin`. Optional SMTP enables invitation, email verification, and password reset flows. Optional OpenID Connect links existing accounts to an identity provider such as Google.

## Inventory analytics with InsightForge

Stockroom handles inventory transactions and uses the existing [InsightForge](https://insights.mihbuild.tech/) platform for natural-language questions, SQL results, charts, and AI summaries. The Stockroom project provides the inventory application, curated data views, read-only access, approved questions, and integration and deployment tooling.

### How inventory is analyzed

- **Built-in deterministic reports (inside Stockroom):** Exact, on-demand PostgreSQL reports for per-SKU UTC daily movement history (`Daily report`) plus three saved reports (*Low-stock value*, *Last week's movements*, and *Yesterday's top withdrawal*).
- **Approved questions (InsightForge):** Pre-reviewed, deterministic SQL queries in [`approved-queries.json`](integrations/insightforge/approved-queries.json) covering recurring checks such as low-stock shortfalls, out-of-stock active items, and top 30-day withdrawals.
- **Natural-language exploration and read-only SQL (InsightForge):** Authorized users can ask plain-language questions—such as 90-day top withdrawals, slow-moving stock with no recent withdrawals, current purchase-cost valuation, or monthly movement trends—guided by [`experience-definition.json`](integrations/insightforge/experience-definition.json). Answers pair inspectable SQL and result tables with charts and short summaries, alongside a read-only SQL editor for exact ad-hoc checks.

### Data isolation and governance

- **Curated read-only views:** Migration [`0003_analytics_views.sql`](database/migrations/0003_analytics_views.sql) exposes only two views—`analytics.item_stock` and `analytics.stock_movement_daily`—to the least-privilege `inventory_analytics` role. User accounts, password hashes, sessions, movement reasons, actor usernames, and FX snapshots are excluded by design.
- **Scheduled signed dataset sync:** The hosted deployment script configures a [15-minute sync job](scripts/Azure-SyncInsightForge.ps1). On each run, [the exporter](ops/sync_insightforge.py) reads both views in one `REPEATABLE READ READ ONLY` transaction as `inventory_analytics` and sends a signed snapshot to InsightForge over HTTPS. Hosted results reflect the last successful snapshot.
- **Unified SSO, access sync, and session revocation:** Signed-in Google SSO users launch InsightForge in one click from **Reports & Analytics**. PostgreSQL triggers ([`0007_org_access_sync.sql`](database/migrations/0007_org_access_sync.sql)) and a background worker ([`backend/access_sync.py`](backend/access_sync.py)) automatically sync verified Stockroom users to the InsightForge workspace, while [`backend/session_revocation.py`](backend/session_revocation.py) propagates logouts, password resets, role changes, and account disablement via HMAC-signed webhooks.
- **Interpreting results:** The available measures are physical quantities and purchase cost. Review the SQL and result table before relying on a chart or AI summary. Withdrawals can include adjustments or write-offs, so the data cannot establish sales or profit.
- **Optional local-only mode:** For offline or private deployments, [`integrations/insightforge/`](integrations/insightforge/) and [`backend/analytics.py`](backend/analytics.py) support a local InsightForge instance backed by a `pg_hba`-restricted loopback forwarder and a local Ollama model (`LOCAL_ONLY=true`) with zero cloud AI data transfer.

## Architecture

```mermaid
flowchart TD
    Browser["Browser"]

    subgraph App["Stockroom Web & API"]
        Web["Nginx + Web UI"]
        API["FastAPI + Uvicorn"]
    end

    subgraph Data["PostgreSQL 17"]
        CoreDB[("Operational tables")]
        Views[("Read-only analytics views")]
    end

    SyncJob["Analytics Sync Job (15m)"]
    IF["InsightForge (insights.mihbuild.tech)"]

    Browser -->|"HTTPS UI & /api/*"| Web
    Web -->|"Same-origin proxy"| API
    API -->|"inventory_app (R/W)"| CoreDB
    CoreDB -.->|"Curated views"| Views
    Views -->|"inventory_analytics (read-only)"| SyncJob
    SyncJob -->|"HMAC dataset sync"| IF
    API -->|"HMAC access sync & revocation"| IF
    Browser -.->|"Shared OIDC SSO"| IF
```

Nginx serves the static frontend and proxies same-origin `/api/*` traffic to FastAPI. FastAPI enforces HttpOnly session cookies, allowed origins, CSRF tokens, and role permissions, updating inventory balances and movement history in the same PostgreSQL transaction as the restricted `inventory_app` role. SQL migrations are numbered and checksum-verified. Analytics reads flow exclusively through the two curated `analytics` views under the separate `inventory_analytics` role, keeping InsightForge decoupled from operational credentials and tables while staying synchronized on data and user access.

Locally, Docker Compose gives the frontend, backend, and database their own containers. Nginx reaches the API as `backend:8000`, and FastAPI connects to `db:5432` on the Compose network. PostgreSQL has no published port, and the named `inventory_data` volume preserves its files across container replacements. The local InsightForge setup queries the same two views through a restricted loopback forwarder. The hosted InsightForge setup reads the exported snapshots in the diagram above.

| Path | Contents |
| --- | --- |
| [`frontend/`](frontend/) | HTML, CSS, JavaScript, Nginx configuration, and browser DOM tests |
| [`backend/`](backend/) | Inventory API, authentication, OIDC, accounts, reporting, access sync, session revocation, and Python tests |
| [`database/migrations/`](database/migrations/) | Versioned PostgreSQL schema, least-privilege roles, analytics views, and sync triggers |
| [`ops/`](ops/) | Containerized operational jobs for scheduled InsightForge dataset sync, migrations, and backups |
| [`integrations/insightforge/`](integrations/insightforge/) | Approved query catalog, exploration definitions, report verifiers, and local InsightForge stack |
| [`scripts/`](scripts/) | Local and Azure setup, account management, analytics sync, verification, backup, and restore |
| [`compose.yaml`](compose.yaml) and [`compose.test.yaml`](compose.test.yaml) | Local runtime and disposable test stack |

## Configuration

[.env.example](.env.example) documents local settings alongside optional OIDC, SMTP mail, session revocation webhook (`ORG_SESSION_REVOKE_*`), workspace roster sync (`ORG_ACCESS_SYNC_*`), and scheduled analytics export (`INSIGHTFORGE_SYNC_*`, `ORG_DATASET_SYNC_SECRET`) settings. Compose binds the UI to `127.0.0.1:3100` and the API to `127.0.0.1:8100`. Hosted deployments should configure exact HTTPS origins, keep `Secure` cookies enabled, and store database credentials and HMAC shared secrets in the deployment secret store.

## Testing

Use `docker compose ps` for container status and `docker compose logs frontend backend db` for local logs. The API exposes separate liveness and readiness checks. The hosted analytics sync job emits a sanitized run summary with status and counts.

The application suite uses a disposable Compose project, database, and credentials. It checks migration and upgrade paths, database role privileges, authentication, inventory and reporting workflows, access sync and revocation contracts, the frontend DOM, and backup restoration. Install Node.js 20 or later for the frontend tests.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Test-Application.ps1 -InstallFrontendDependencies -LiveStackAbsentOk
```

`-InstallFrontendDependencies` installs the locked frontend test dependencies using Docker when needed. `-LiveStackAbsentOk` permits a run with the local development stack stopped.

## Deployment and recovery

For Azure, deploy the frontend and API images to Azure Container Apps behind public HTTPS ingress, routing frontend `/api/*` requests to the API via `API_UPSTREAM` with `PUBLIC_SCHEME=https` (either as an internal Container App or as a sidecar container on loopback). Use Azure Database for PostgreSQL Flexible Server with `DB_SSLMODE=verify-full`, and keep database credentials, OIDC/SMTP secrets, and HMAC integration keys in Container Apps secrets or Azure Key Vault.

- **Schema and accounts.** Use [Azure-UpdateDatabase.ps1](scripts/Azure-UpdateDatabase.ps1) to preview and apply migrations, then [Azure-ManageUsers.ps1](scripts/Azure-ManageUsers.ps1) to provision accounts and link OIDC identities.
- **Scheduled analytics sync.** Use [Azure-ConfigureAnalyticsRole.ps1](scripts/Azure-ConfigureAnalyticsRole.ps1) and [Azure-SyncInsightForge.ps1](scripts/Azure-SyncInsightForge.ps1) to provision the `inventory_analytics` role and the 15-minute `stockroom-analytics-sync` Container App Job targeting hosted InsightForge.
- **Local recovery.** Use [Backup-Database.ps1](scripts/Backup-Database.ps1) and [Test-DatabaseRestore.ps1](scripts/Test-DatabaseRestore.ps1) to create and verify a backup.
- **Azure recovery.** Use [Azure-BackupToBlob.ps1](scripts/Azure-BackupToBlob.ps1) and [Azure-RestoreDrill.ps1](scripts/Azure-RestoreDrill.ps1) with a private Blob Storage container. Backup dumps contain account data and need restricted access.
