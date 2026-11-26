"""Enable or rotate the read-only ``inventory_analytics`` PostgreSQL login role.

Designed for Azure Database for PostgreSQL Flexible Server (in-VNet execution):
  - Connects as the PostgreSQL admin user with ``sslmode=verify-full``.
  - Computes a standards-compliant PostgreSQL ``SCRAM-SHA-256`` verifier locally
    using Python stdlib so the plaintext password never appears in SQL statements
    or PostgreSQL server logs.
  - Enables ``LOGIN`` with ``CONNECTION LIMIT 3``, sets safe session defaults
    (``default_transaction_read_only = on``, ``statement_timeout = '10s'``), and
    verifies ``USAGE`` on schema ``analytics`` and ``SELECT`` on both reporting views.
  - Immediately runs a live smoke test connecting back as ``inventory_analytics``
    to verify both views are readable and ``public.app_users`` raises
    ``InsufficientPrivilege``.
  - Outputs only a sanitized JSON summary (never secrets or verifiers).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
from dataclasses import dataclass

try:
    import psycopg
except ImportError:  # pragma: no cover - exercised only when psycopg is absent
    psycopg = None  # type: ignore[assignment]

ANALYTICS_ROLE = "inventory_analytics"
MIN_ANALYTICS_PASSWORD_LENGTH = 24
MAX_ANALYTICS_PASSWORD_LENGTH = 256
SCRAM_ITERATIONS = 4096
SCRAM_SALT_BYTES = 16
SCRAM_VERIFIER_RE = re.compile(
    r"\ASCRAM-SHA-256\$[0-9]+:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+\Z"
)


class RoleConfigError(Exception):
    """Raised when configuration, provisioning, or smoke testing fails."""


@dataclass(frozen=True)
class RoleSettings:
    pghost: str
    pgport: int
    pgdatabase: str
    pguser: str
    pgpassword: str
    db_sslrootcert: str
    analytics_role_password: str
    connect_timeout: int = 10


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def build_scram_sha256_verifier(
    password: str,
    *,
    salt: bytes | None = None,
    iterations: int = SCRAM_ITERATIONS,
) -> str:
    """Build a PostgreSQL-compatible SCRAM-SHA-256 verifier (RFC 5802 / RFC 7677)."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string")
    if iterations < 4096:
        raise ValueError("SCRAM-SHA-256 iterations must be at least 4096")
    salt_bytes = secrets.token_bytes(SCRAM_SALT_BYTES) if salt is None else salt
    if len(salt_bytes) < 8:
        raise ValueError("SCRAM-SHA-256 salt must be at least 8 bytes")

    password_bytes = password.encode("utf-8")
    salted_password = hashlib.pbkdf2_hmac(
        "sha256", password_bytes, salt_bytes, iterations, dklen=32
    )
    client_key = hmac.new(salted_password, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted_password, b"Server Key", hashlib.sha256).digest()

    salt_b64 = base64.b64encode(salt_bytes).decode("ascii")
    stored_b64 = base64.b64encode(stored_key).decode("ascii")
    server_b64 = base64.b64encode(server_key).decode("ascii")
    return f"SCRAM-SHA-256${iterations}:{salt_b64}${stored_b64}:{server_b64}"


def load_role_settings(environ: dict[str, str] | os._Environ[str] | None = None) -> RoleSettings:
    env = os.environ if environ is None else environ

    pghost = env.get("PGHOST", "").strip()
    if not pghost or _has_control_chars(pghost) or any(ch.isspace() for ch in pghost):
        raise RoleConfigError("PGHOST is required and must be a valid hostname")

    raw_port = env.get("PGPORT", "5432").strip() or "5432"
    try:
        pgport = int(raw_port)
    except ValueError:
        raise RoleConfigError("PGPORT must be an integer") from None
    if not (1 <= pgport <= 65535):
        raise RoleConfigError("PGPORT must be between 1 and 65535")

    pgdatabase = env.get("PGDATABASE", "inventory").strip() or "inventory"
    if _has_control_chars(pgdatabase):
        raise RoleConfigError("PGDATABASE must not contain control characters")

    pguser = env.get("PGUSER", "").strip()
    if not pguser or _has_control_chars(pguser):
        raise RoleConfigError("PGUSER (admin role) is required")
    if pguser == ANALYTICS_ROLE:
        raise RoleConfigError("PGUSER must be an administrative role, not inventory_analytics")

    pgpassword = env.get("PGPASSWORD", "")
    if not pgpassword or "\x00" in pgpassword:
        raise RoleConfigError("PGPASSWORD is required")

    ssl_root_raw = env.get("DB_SSLROOTCERT", "").strip()
    if _has_control_chars(ssl_root_raw):
        raise RoleConfigError("DB_SSLROOTCERT must not contain control characters")
    if not ssl_root_raw or ssl_root_raw == "system":
        db_sslrootcert = "system"
    else:
        if not os.path.isfile(ssl_root_raw):
            raise RoleConfigError("DB_SSLROOTCERT must point to an existing CA certificate file or 'system'")
        db_sslrootcert = ssl_root_raw

    analytics_pw = env.get("ANALYTICS_ROLE_PASSWORD", "")
    if not analytics_pw:
        raise RoleConfigError("ANALYTICS_ROLE_PASSWORD is required")
    if _has_control_chars(analytics_pw):
        raise RoleConfigError("ANALYTICS_ROLE_PASSWORD must not contain control characters")
    if not (MIN_ANALYTICS_PASSWORD_LENGTH <= len(analytics_pw) <= MAX_ANALYTICS_PASSWORD_LENGTH):
        raise RoleConfigError(
            f"ANALYTICS_ROLE_PASSWORD must be {MIN_ANALYTICS_PASSWORD_LENGTH} to "
            f"{MAX_ANALYTICS_PASSWORD_LENGTH} characters"
        )

    return RoleSettings(
        pghost=pghost,
        pgport=pgport,
        pgdatabase=pgdatabase,
        pguser=pguser,
        pgpassword=pgpassword,
        db_sslrootcert=db_sslrootcert,
        analytics_role_password=analytics_pw,
    )


def configure_analytics_role(settings: RoleSettings) -> dict:
    if psycopg is None:
        raise RoleConfigError("psycopg 3 is required to configure the analytics role")

    verifier = build_scram_sha256_verifier(settings.analytics_role_password)
    if not SCRAM_VERIFIER_RE.match(verifier):
        raise RoleConfigError("Generated SCRAM-SHA-256 verifier failed format validation")

    try:
        with psycopg.connect(
            host=settings.pghost,
            port=settings.pgport,
            dbname=settings.pgdatabase,
            user=settings.pguser,
            password=settings.pgpassword,
            sslmode="verify-full",
            sslrootcert=settings.db_sslrootcert,
            gssencmode="disable",
            connect_timeout=settings.connect_timeout,
            autocommit=False,
        ) as admin_conn:
            with admin_conn.cursor() as cur:
                cur.execute(
                    "SELECT rolsuper FROM pg_roles WHERE rolname = %s",
                    (ANALYTICS_ROLE,),
                )
                role_row = cur.fetchone()
                if not role_row:
                    raise RoleConfigError(
                        f"Role {ANALYTICS_ROLE} does not exist; run database migrations first"
                    )
                if role_row[0]:
                    raise RoleConfigError(f"Role {ANALYTICS_ROLE} must not be a superuser")

                cur.execute(
                    "SELECT to_regclass('analytics.item_stock')::text, "
                    "to_regclass('analytics.stock_movement_daily')::text"
                )
                views_row = cur.fetchone()
                if not views_row or not views_row[0] or not views_row[1]:
                    raise RoleConfigError(
                        "Analytics views do not exist; apply migration 0003_analytics_views.sql first"
                    )

                cur.execute(
                    f"ALTER ROLE {ANALYTICS_ROLE} WITH LOGIN CONNECTION LIMIT 3 PASSWORD '{verifier}'"
                )
                cur.execute(
                    f"ALTER ROLE {ANALYTICS_ROLE} SET default_transaction_read_only = on"
                )
                cur.execute(
                    f"ALTER ROLE {ANALYTICS_ROLE} SET statement_timeout = '10s'"
                )

                cur.execute(
                    "SELECT "
                    "has_schema_privilege(%s, 'analytics', 'USAGE'), "
                    "has_table_privilege(%s, 'analytics.item_stock', 'SELECT'), "
                    "has_table_privilege(%s, 'analytics.stock_movement_daily', 'SELECT')",
                    (ANALYTICS_ROLE, ANALYTICS_ROLE, ANALYTICS_ROLE),
                )
                priv_row = cur.fetchone()
                if not priv_row or not all(bool(flag) for flag in priv_row):
                    raise RoleConfigError(
                        f"Role {ANALYTICS_ROLE} is missing required USAGE/SELECT privileges on analytics views"
                    )
            admin_conn.commit()
    except RoleConfigError:
        raise
    except Exception as exc:
        raise RoleConfigError(f"Admin role configuration failed ({type(exc).__name__})") from None

    insufficient_privilege_exc = getattr(getattr(psycopg, "errors", None), "InsufficientPrivilege", None)

    try:
        with psycopg.connect(
            host=settings.pghost,
            port=settings.pgport,
            dbname=settings.pgdatabase,
            user=ANALYTICS_ROLE,
            password=settings.analytics_role_password,
            sslmode="verify-full",
            sslrootcert=settings.db_sslrootcert,
            gssencmode="disable",
            connect_timeout=settings.connect_timeout,
            autocommit=True,
        ) as smoke_conn:
            with smoke_conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM analytics.item_stock")
                item_stock_count = int(cur.fetchone()[0])

                cur.execute("SELECT count(*) FROM analytics.stock_movement_daily")
                movement_daily_count = int(cur.fetchone()[0])

                denied = False
                try:
                    cur.execute("SELECT 1 FROM public.app_users LIMIT 1")
                except Exception as exc:
                    if insufficient_privilege_exc is not None and isinstance(exc, insufficient_privilege_exc):
                        denied = True
                    elif type(exc).__name__ == "InsufficientPrivilege":
                        denied = True
                    else:
                        raise RoleConfigError(
                            f"Unexpected error verifying public.app_users denial ({type(exc).__name__})"
                        ) from None

                if not denied:
                    raise RoleConfigError(
                        "Security smoke test failed: inventory_analytics was able to read public.app_users"
                    )
    except RoleConfigError:
        raise
    except Exception as exc:
        raise RoleConfigError(f"Smoke test connection as {ANALYTICS_ROLE} failed ({type(exc).__name__})") from None

    return {
        "status": "ok",
        "role": ANALYTICS_ROLE,
        "login": True,
        "connection_limit": 3,
        "default_transaction_read_only": "on",
        "statement_timeout": "10s",
        "analytics_usage": True,
        "item_stock_select": True,
        "stock_movement_daily_select": True,
        "item_stock_count": item_stock_count,
        "stock_movement_daily_count": movement_daily_count,
        "public_app_users_denied": True,
    }


def main(environ: dict[str, str] | os._Environ[str] | None = None) -> int:
    try:
        settings = load_role_settings(environ)
        summary = configure_analytics_role(settings)
    except RoleConfigError as exc:
        print(f"CONFIGURE ANALYTICS ROLE FAILED: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
