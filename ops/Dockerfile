FROM mcr.microsoft.com/powershell:7.4-debian-12

ENV DEBIAN_FRONTEND=noninteractive \
    POWERSHELL_TELEMETRY_OPTOUT=1 \
    AZURE_CORE_COLLECT_TELEMETRY=false \
    HOME=/home/appuser \
    AZURE_CONFIG_DIR=/home/appuser/.azure \
    PATH=/opt/ops-venv/bin:${PATH}

# Install the native PostgreSQL 17 client and Azure CLI from their official
# Debian repositories.  The Python environment contains the backend hash
# helper's complete import surface, not only argon2-cffi.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        gnupg \
        python3 \
        python3-pip \
        python3-venv; \
    install -d -m 0755 /etc/apt/keyrings; \
    curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc \
        | gpg --dearmor --yes -o /usr/share/keyrings/postgresql.gpg; \
    printf '%s\n' \
        'deb [signed-by=/usr/share/keyrings/postgresql.gpg] https://apt.postgresql.org/pub/repos/apt bookworm-pgdg main' \
        > /etc/apt/sources.list.d/pgdg.list; \
    curl -fsSL https://packages.microsoft.com/keys/microsoft.asc \
        | gpg --dearmor --yes -o /etc/apt/keyrings/microsoft.gpg; \
    printf '%s\n' \
        'deb [signed-by=/etc/apt/keyrings/microsoft.gpg] https://packages.microsoft.com/repos/azure-cli/ bookworm main' \
        > /etc/apt/sources.list.d/azure-cli.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        azure-cli \
        postgresql-client-17; \
    python3 -m venv /opt/ops-venv; \
    /opt/ops-venv/bin/pip install --no-cache-dir \
        'fastapi==0.115.6' \
        'psycopg[binary]==3.2.3' \
        'argon2-cffi==25.1.0' \
        'argon2-cffi-bindings==25.1.0'; \
    ln -sf /opt/ops-venv/bin/python /usr/local/bin/python; \
    ln -sf /opt/ops-venv/bin/python3 /usr/local/bin/python3; \
    ln -sf /opt/ops-venv/bin/pip /usr/local/bin/pip; \
    test -s /etc/ssl/certs/ca-certificates.crt; \
    rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --shell /usr/sbin/nologin appuser; \
    mkdir -p /app/backups/azure-drills /home/appuser/.azure /tmp /ops; \
    chmod 1777 /tmp; \
    chown -R appuser:appuser /app /home/appuser /ops

WORKDIR /app

COPY database/migrations/ /app/database/migrations/
COPY scripts/sql/database-fingerprint.sql /app/scripts/sql/database-fingerprint.sql
COPY scripts/Azure-Postgres.Common.ps1 /app/scripts/Azure-Postgres.Common.ps1
COPY scripts/Azure-UpdateDatabase.ps1 /app/scripts/Azure-UpdateDatabase.ps1
COPY scripts/Azure-ManageUsers.ps1 /app/scripts/Azure-ManageUsers.ps1
COPY scripts/Azure-BackupToBlob.ps1 /app/scripts/Azure-BackupToBlob.ps1
COPY scripts/Azure-RestoreDrill.ps1 /app/scripts/Azure-RestoreDrill.ps1
# manage_users.py imports auth.py to keep Argon2 policy in one place.
COPY backend/manage_users.py /app/backend/manage_users.py
COPY backend/auth.py /app/backend/auth.py
COPY ops/run-job.ps1 /app/ops/run-job.ps1
COPY ops/sync_insightforge.py /ops/sync_insightforge.py
COPY ops/configure_analytics_role.py /ops/configure_analytics_role.py

RUN chown -R appuser:appuser /app /ops

USER appuser

ENTRYPOINT ["pwsh", "-NoProfile", "-File", "/app/ops/run-job.ps1"]
