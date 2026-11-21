# Stockroom

Stockroom is a containerized inventory management web application built with **FastAPI**, **PostgreSQL 17**, and **Nginx**. It supports authenticated operator and viewer workflows, auditable stock movements, daily history and FX valuation estimates, versioned SQL migrations, isolated test verification, and deployment to **Azure Container Apps**, **Azure Database for PostgreSQL Flexible Server**, and **Azure Blob Storage**.

---

## Architecture

Stockroom runs as a three-tier containerized stack:

```text
Browser
  │  HTTP (local loopback) / HTTPS (Azure Container Apps ingress)
  ▼
Frontend (Nginx 1.28 Alpine)
  ├─ Serves static SPA assets (index.html, app.js, styles.css)
  └─ Reverse-proxies /api/* to the backend (${API_UPSTREAM})
  ▼
Backend (FastAPI + Uvicorn, Python 3.12 non-root user)
  ├─ Inventory items, stock movements, audit actors, FX estimates, saved reports
  ├─ Cookie sessions, CSRF & Origin enforcement, login throttling, readiness probes
  └─ Connects to PostgreSQL as least-privilege role `inventory_app`
  ▼
Database (PostgreSQL 17)
  ├─ Versioned schema under `database/migrations/`
  ├─ Least-privilege application role (`inventory_app`)
  └─ Optional read-only analytics role (`inventory_analytics`) restricted to analytics views
```

### Repository Layout

- `frontend/` — Static web client (`index.html`, `app.js`, `styles.css`), Nginx template config (`nginx.conf`), `Dockerfile`, and Node DOM test suite (`frontend/tests/interface.test.cjs`).
- `backend/` — FastAPI application (`main.py`, `auth.py`, `analytics.py`, `exchange.py`, `manage_users.py`), `Dockerfile`, and verification/unit tests.
- `database/migrations/` — Sequential, checksum-verified SQL migrations (`0001_inventory_baseline.sql` through `0004_session_password_revision.sql`).
- `scripts/` — PowerShell operational, testing, backup/restore, and Azure PostgreSQL/Blob scripts.
- `integrations/insightforge/` — Optional local read-only analytics integration and report verification suite.
- `compose.yaml` / `compose.test.yaml` — Local development stack and isolated disposable test stack definitions.

---

## Local Setup

### Prerequisites

- Docker Desktop (with Compose v2)
- PowerShell (`powershell` or `pwsh`)
- Node.js (for running the frontend DOM test suite inside `Test-Application.ps1`)

### 1. Configure Environment Variables

Copy `.env.example` to `.env` and replace the placeholder secrets:

```powershell
Copy-Item .env.example .env
```

Set strong random values in `.env` for:
- `POSTGRES_PASSWORD` — Local PostgreSQL admin password (`inventory_admin`).
- `APP_DB_PASSWORD` — 32–128 hexadecimal characters for the application login (`inventory_app`).

Keep `.env` local (it is git-ignored).

### 2. Start the Stack

```powershell
docker compose up -d --build
```

Services bind strictly to loopback by default:
- Frontend UI: `http://127.0.0.1:3100`
- Backend API (direct health/debug): `http://127.0.0.1:8100`

### 3. Apply Database Migrations and Create Your First Account

Preview migrations (read-only dry run), then apply them:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Update-Database.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Update-Database.ps1 -Apply
```

There is no public sign-up and no default seeded account. Create an operator account interactively:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Manage-Users.ps1 `
  -Operation Add -Username admin -DisplayName "Stockroom Admin" -Role operator
```

Optionally import repeatable sample inventory data:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Import-SampleData.ps1
```

Open `http://127.0.0.1:3100` and sign in with the account you created.

---

## Tests

### Full Isolated Application Suite

`scripts/Test-Application.ps1` builds and runs a brand-new, disposable Compose stack (`compose.test.yaml`) with ephemeral per-run credentials and an isolated database volume. It fingerprints your live stack before and after the run to verify zero side effects, and cleans up only resources labeled for that run.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Test-Application.ps1
```

The suite verifies:
- Migration dry-run, apply, idempotent re-run, and legacy-upgrade migration path
- PostgreSQL privilege matrix for `inventory_app` and `inventory_analytics`
- Backend readiness, authentication, CSRF/Origin checks, inventory CRUD, stock movements, item lifecycle, and FX conversion
- Account management lifecycle (`Manage-Users.ps1`: add, role change, disable, password reset, unlock, session revocation)
- Frontend DOM interface tests (`frontend/tests/interface.test.cjs`)
- Isolated backup and restore verification

### Targeted Verification Scripts

- `scripts/Test-AuthDatabase.ps1` — Authentication schema and role privilege checks.
- `scripts/Test-SessionRevision.ps1` — Session invalidation on password change.
- `scripts/Test-SampleImport.ps1` — Repeatable sample data import verification.
- `scripts/Test-DatabaseRestore.ps1` — Isolated PostgreSQL backup restore drill.

---

## Migrations and Accounts

### Versioned SQL Migrations

All schema changes live in `database/migrations/` as sequential `NNNN_snake_case.sql` files tracked in `public.schema_migrations` with SHA-256 checksums:

- `0001_inventory_baseline.sql` — Core inventory items, stock movements, and baseline constraints.
- `0002_authentication_and_actor.sql` — `app_users`, `auth_sessions`, `auth_login_throttle`, and movement actor auditing.
- `0003_analytics_views.sql` — Read-only analytics views and `inventory_analytics` access grants.
- `0004_session_password_revision.sql` — Password revision binding on sessions for immediate invalidation on password reset.

`scripts/Update-Database.ps1` defaults to a read-only dry run and holds a PostgreSQL session advisory lock across validation and execution. Pass `-Apply` to provision roles and apply pending migrations transactionally.

### Account Management

Use `scripts/Manage-Users.ps1` (local Compose) or `scripts/Azure-ManageUsers.ps1` (Azure PostgreSQL Flexible Server). Supported `-Operation` values:

| Operation | Description |
| --- | --- |
| `List` | Show accounts, active session counts, and lock status (never prints password hashes). |
| `Add` | Create a `viewer` or `operator` account (`-Username`, `-DisplayName`, `-Role`). |
| `SetRole` | Switch between `viewer` and `operator` and revoke active sessions in one transaction. |
| `ResetPassword` | Hash and store a new password and revoke active sessions in one transaction. |
| `Disable` / `Enable` | Block or restore sign-in (disabling revokes active sessions atomically). |
| `Unlock` | Clear failed-login throttling for a username. |
| `RevokeSessions` | Sign a user out everywhere. |

Accounts are immutable by username and are disabled rather than deleted to preserve stock-movement audit history. Passwords are read via hidden prompt or `SecureString`/environment variable and piped over stdin to `backend/manage_users.py hash` (Argon2id) — never passed on a command line.

---

## Azure Deployment

Stockroom's containers and operational scripts are built for:
- **Azure Container Registry (ACR)** — Hosts the `frontend` and `backend` container images.
- **Azure Container Apps (ACA)** — Runs:
  - `frontend` with external HTTPS ingress, proxying `/api/*` to the internal backend.
  - `backend` with internal-only ingress inside the Container Apps environment.
- **Azure Database for PostgreSQL 17 Flexible Server** — Managed PostgreSQL with TLS enforced (`verify-full`).
- **Azure Blob Storage** — Private container storing verified logical backup dumps and JSON manifests.

### Container Runtime Configuration (ACA)

**Frontend container (`frontend/Dockerfile` + `frontend/nginx.conf`):**
- `API_UPSTREAM` — Internal backend origin, scheme and authority only, no trailing slash (for example, `https://<backend-app>.internal.<env-domain>`).
- `PUBLIC_SCHEME` — `https`.
- Upstream TLS verification (`proxy_ssl_server_name on`, `proxy_ssl_verify on`) uses `/etc/ssl/certs/ca-certificates.crt`.

**Backend container (`backend/Dockerfile`):**
- `DB_HOST`, `DB_NAME` (`inventory`), `DB_USER` (`inventory_app`), `DB_PASSWORD` (stored as an ACA secret).
- `DB_SSLMODE=verify-full` — Verifies the Azure PostgreSQL server certificate and hostname.
- `AUTH_ALLOWED_ORIGINS` — Exact HTTPS frontend origin (for example, `https://<frontend-app>.<region>.azurecontainerapps.io`), no trailing slash.
- Do **not** set `AUTH_COOKIE_SECURE=false` in Azure; production defaults to `Secure` cookies over HTTPS.
- `AUTH_IDLE_TIMEOUT_MINUTES` (default `120`) and `AUTH_ABSOLUTE_TIMEOUT_HOURS` (default `12`).

### Azure Database Migrations and Users

The Azure scripts avoid superuser-only SQL statements so they run cleanly under Azure Flexible Server's `azure_pg_admin` role, connect over strict TLS (`PGSSLMODE=verify-full`), and automatically fall back to a `postgres:17` Docker container if local `psql`/`pg_dump`/`pg_restore` binaries are not installed.

```powershell
# 1. Dry-run migrations against Azure PostgreSQL Flexible Server
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Azure-UpdateDatabase.ps1 `
  -DbHost <server>.postgres.database.azure.com -AdminUser <admin_user>

# 2. Apply migrations and provision inventory_app / inventory_analytics roles
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Azure-UpdateDatabase.ps1 `
  -DbHost <server>.postgres.database.azure.com -AdminUser <admin_user> -Apply

# 3. Create an application operator account
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Azure-ManageUsers.ps1 `
  -Operation Add -Username admin -DisplayName "Stockroom Admin" -Role operator `
  -DbHost <server>.postgres.database.azure.com -AdminUser <admin_user>
```

---

## Security

- **Least-privilege database roles:** The backend runs as `inventory_app` (no DDL rights, no write access to `app_users`, no access to migration writes). Optional analytics runs as `inventory_analytics` (read-only access to approved analytics views only).
- **Authentication and sessions:** Passwords are hashed with Argon2id (`12–256` characters). Sessions use HttpOnly cookies, idle and absolute expiration, per-user password-revision validation, and failed-login throttling.
- **CSRF and Origin protection:** State-changing API requests require an allow-listed `Origin` header and a matching `X-CSRF-Token`. The backend refuses to start with `AUTH_COOKIE_SECURE=false` unless every allowed origin is loopback.
- **Transport and browser headers:** Nginx sets `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: same-origin`, and verifies TLS certificates when proxying to an HTTPS backend. Azure PostgreSQL connections enforce `verify-full` TLS and check `pg_stat_ssl`.
- **Audit integrity:** Stock movements require an authenticated actor, and a database trigger (`SQLSTATE 23001`) prevents deleting accounts or altering usernames/creation timestamps.

---

## Backup and Restore

### Local Docker Compose

Take a verified logical backup (`pg_dump -Fc`) and manifest into `backups/` (git-ignored):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Backup-Database.ps1
```

Prove the latest backup restores cleanly into a throwaway, network-isolated (`--network none`) PostgreSQL container and passes fingerprint + role permission checks:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Test-DatabaseRestore.ps1
```

### Azure PostgreSQL + Private Blob Storage

Create a fingerprint-verified logical backup and upload the dump first and manifest last (using Entra ID RBAC via `az storage blob upload --auth-mode login` by default):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Azure-BackupToBlob.ps1 `
  -DbHost <server>.postgres.database.azure.com -AdminUser <admin_user> `
  -StorageAccountName <storage_account> -ContainerName <private_container>
```

Run an isolated restore drill from private Blob Storage into a temporary `inventory_drill_<random>` database (never touching production `inventory`), verify SHA-256 checksums, fingerprints, invariants, and role permission probes, write a sanitized JSON drill report with measured RTO, and drop the temporary drill database automatically:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Azure-RestoreDrill.ps1 `
  -DbHost <server>.postgres.database.azure.com -AdminUser <admin_user> `
  -StorageAccountName <storage_account> -ContainerName <private_container>
```

### Backup Security Notes

- Dumps exclude row data for `public.auth_sessions` and `public.auth_login_throttle` (keeping table definitions), so restoring a backup signs all users out cleanly.
- Dumps **do** include `public.app_users` (including Argon2id password hashes): treat `.dump` files as sensitive secrets and keep backup storage containers private with RBAC access only. JSON manifests store counts, checksums, and fingerprints — never password hashes or credentials.
