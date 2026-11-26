"""Scheduled read-only analytics export and HTTPS delivery to InsightForge.

Security & reliability invariants:
  - Uses only Python 3.11+ stdlib and pinned psycopg (3.2.3).
  - Hard-codes the least-privilege PostgreSQL role ``inventory_analytics`` and refuses
    execution (exit code 2) if ``PGUSER`` is set to any other value.
  - Exports both analytics views inside a single ``REPEATABLE READ READ ONLY``
    transaction using PostgreSQL ``COPY (...) TO STDOUT WITH (FORMAT CSV, HEADER TRUE,
    ENCODING 'UTF8')``, enforcing row and byte caps incrementally while streaming.
  - Closes the PostgreSQL connection completely before opening any outbound HTTPS socket.
  - Enforces TLS 1.2+, certificate & hostname verification, no redirects, no environment
    proxies, bounded per-target and total deadlines, and capped response reads.
  - Prints one sanitized summary line per target to stdout; never logs passwords,
    HMAC secrets, signatures, or CSV row data.

Exit codes:
  0  All configured dataset targets succeeded (HTTP 200 + valid JSON contract).
  1  At least one target failed delivery or returned an unexpected response.
  2  Configuration error or database export/cap failure (before any outbound HTTPS call).
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlsplit

try:
    import psycopg
except ImportError:  # pragma: no cover - exercised only when psycopg is absent
    psycopg = None  # type: ignore[assignment]

HARD_MAX_BODY_BYTES = 16 * 1024 * 1024  # 16 MiB
DEFAULT_MAX_ROWS_PER_VIEW = 100_000
DEFAULT_DB_CONNECT_TIMEOUT = 10
DEFAULT_DB_STATEMENT_TIMEOUT_MS = 10_000
DEFAULT_HTTP_TIMEOUT = 45
DEFAULT_TOTAL_DEADLINE = 180
DEFAULT_MAX_RESPONSE_BYTES = 65_536

ANALYTICS_ROLE = "inventory_analytics"
MIN_SECRET_LENGTH = 32
MAX_SECRET_LENGTH = 512
MAX_URL_LENGTH = 512

TIMESTAMP_HEADER = "X-Stockroom-Timestamp"
SIGNATURE_HEADER = "X-Stockroom-Signature"
EXPECTED_TABLES = ["item_stock", "stock_movement_daily"]

DATASET_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{8,128}\Z")
_NUMERIC_HOST_RE = re.compile(r"\A(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}\Z")

ITEM_STOCK_COLUMNS = (
    "id, sku, name, quantity, minimum_stock, unit_cost, "
    "cost_currency, stock_value, status, archived, created_at"
)
STOCK_MOVEMENT_DAILY_COLUMNS = (
    "item_id, sku, day, receipts, issues, net, movement_count"
)


class ConfigError(Exception):
    """Raised when configuration validation fails (exit code 2)."""


class ExportError(Exception):
    """Raised when database export or snapshot cap enforcement fails (exit code 2)."""


@dataclass(frozen=True)
class SyncSettings:
    pghost: str
    pgport: int
    pgdatabase: str
    pguser: str
    pgpassword: str
    db_sslrootcert: str
    sync_url: str
    dataset_ids: tuple[str, ...]
    sync_secret: str
    max_body_bytes: int
    max_rows_per_view: int
    db_connect_timeout: int
    db_statement_timeout_ms: int
    http_timeout: int
    total_deadline: int
    max_response_bytes: int
    ca_bundle: str


@dataclass(frozen=True)
class ExportSnapshot:
    captured_at: str
    item_stock_csv: str
    stock_movement_daily_csv: str
    item_stock_rows: int
    stock_movement_daily_rows: int
    item_stock_bytes: int
    stock_movement_daily_bytes: int


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses 3xx redirects on outbound analytics sync requests."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are not allowed for InsightForge sync requests",
            headers,
            fp,
        )


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _sanitize_token(value: str, max_len: int = 128) -> str:
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in value)
    return cleaned[:max_len]


def _parse_int_env(
    env: dict[str, str] | os._Environ[str],
    name: str,
    default: int,
    low: int,
    high: int,
) -> int:
    raw = env.get(name, "")
    if _has_control_chars(raw):
        raise ConfigError(f"{name} must not contain control characters")
    stripped = raw.strip()
    if not stripped:
        return default
    try:
        value = int(stripped)
    except ValueError:
        raise ConfigError(f"{name} must be an integer") from None
    if not (low <= value <= high):
        raise ConfigError(f"{name} must be between {low} and {high}")
    return value


def _validate_target_host(host: str) -> None:
    if "%" in host:
        raise ConfigError("INSIGHTFORGE_SYNC_URL hostname must not contain a zone identifier")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if _NUMERIC_HOST_RE.match(host):
            raise ConfigError("INSIGHTFORGE_SYNC_URL must not use a non-canonical numeric IP host") from None
        return

    candidates = [ip]
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        candidates.append(ip.ipv4_mapped)
    for addr in candidates:
        if addr.is_link_local:
            raise ConfigError("INSIGHTFORGE_SYNC_URL must not target a link-local IP address")
        if addr.is_unspecified:
            raise ConfigError("INSIGHTFORGE_SYNC_URL must not target an unspecified IP address")
        if addr.is_multicast:
            raise ConfigError("INSIGHTFORGE_SYNC_URL must not target a multicast IP address")


def _validate_sync_url(raw_url: str) -> str:
    if not raw_url:
        raise ConfigError("INSIGHTFORGE_SYNC_URL is required")
    if len(raw_url) > MAX_URL_LENGTH:
        raise ConfigError(f"INSIGHTFORGE_SYNC_URL must not exceed {MAX_URL_LENGTH} characters")
    if _has_control_chars(raw_url) or any(ch.isspace() for ch in raw_url):
        raise ConfigError("INSIGHTFORGE_SYNC_URL must not contain whitespace or control characters")
    if "?" in raw_url or "#" in raw_url:
        raise ConfigError("INSIGHTFORGE_SYNC_URL must not include a query string or fragment")

    try:
        parts = urlsplit(raw_url)
        port = parts.port
    except ValueError:
        raise ConfigError("INSIGHTFORGE_SYNC_URL is not a valid URL") from None

    if parts.scheme != "https":
        raise ConfigError("INSIGHTFORGE_SYNC_URL must use https://")
    if not parts.hostname:
        raise ConfigError("INSIGHTFORGE_SYNC_URL must include a valid host")
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError("INSIGHTFORGE_SYNC_URL port must be between 1 and 65535")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ConfigError("INSIGHTFORGE_SYNC_URL must not contain embedded credentials")
    if parts.path or parts.query or parts.fragment:
        raise ConfigError("INSIGHTFORGE_SYNC_URL must be an origin only (no path, query, or fragment)")

    host = parts.hostname.lower()
    _validate_target_host(host)
    netloc = f"[{host}]" if ":" in host else host
    return f"https://{netloc}" + (f":{port}" if port is not None else "")


def _validate_readable_ca_file(path: str, env_name: str) -> str:
    if _has_control_chars(path):
        raise ConfigError(f"{env_name} must not contain control characters")
    cleaned = path.strip()
    if not cleaned:
        raise ConfigError(f"{env_name} is required")
    if not os.path.isfile(cleaned):
        raise ConfigError(f"{env_name} must point to an existing readable CA certificate file")
    try:
        with open(cleaned, "rb") as handle:
            handle.read(1)
    except OSError:
        raise ConfigError(f"{env_name} must point to an existing readable CA certificate file") from None
    return cleaned


def _build_ssl_context(ca_bundle: str) -> ssl.SSLContext:
    cafile_arg = ca_bundle or None
    try:
        context = ssl.create_default_context(cafile=cafile_arg)
    except (ssl.SSLError, OSError, ValueError):
        raise ConfigError("INSIGHTFORGE_SYNC_CA_BUNDLE must be a valid PEM CA certificate file") from None
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    if ca_bundle and context.cert_store_stats().get("x509", 0) < 1:
        raise ConfigError("INSIGHTFORGE_SYNC_CA_BUNDLE does not contain any PEM CA certificates")
    return context


def load_settings(environ: dict[str, str] | os._Environ[str] | None = None) -> SyncSettings:
    env = os.environ if environ is None else environ

    if "PGUSER" in env and env["PGUSER"] != ANALYTICS_ROLE:
        raise ConfigError(f"PGUSER must be '{ANALYTICS_ROLE}' or unset; refusing to run as another role")

    pghost_raw = env.get("PGHOST", "")
    if _has_control_chars(pghost_raw) or any(ch.isspace() for ch in pghost_raw.strip()):
        raise ConfigError("PGHOST must not contain whitespace or control characters")
    pghost = pghost_raw.strip()
    if not pghost:
        raise ConfigError("PGHOST is required")

    pgpassword = env.get("PGPASSWORD", "")
    if not pgpassword or "\x00" in pgpassword:
        raise ConfigError("PGPASSWORD is required")

    pgport = _parse_int_env(env, "PGPORT", 5432, 1, 65535)

    pgdatabase_raw = env.get("PGDATABASE", "inventory")
    if _has_control_chars(pgdatabase_raw):
        raise ConfigError("PGDATABASE must not contain control characters")
    pgdatabase = pgdatabase_raw.strip() or "inventory"

    ssl_root_raw = env.get("DB_SSLROOTCERT", "")
    if _has_control_chars(ssl_root_raw):
        raise ConfigError("DB_SSLROOTCERT must not contain control characters")
    ssl_root_stripped = ssl_root_raw.strip()
    if not ssl_root_stripped:
        raise ConfigError("DB_SSLROOTCERT is required")
    if ssl_root_stripped == "system":
        db_sslrootcert = "system"
    else:
        db_sslrootcert = _validate_readable_ca_file(ssl_root_stripped, "DB_SSLROOTCERT")

    sync_url = _validate_sync_url(env.get("INSIGHTFORGE_SYNC_URL", ""))

    raw_ids = env.get("INSIGHTFORGE_SYNC_DATASET_IDS", "")
    if _has_control_chars(raw_ids):
        raise ConfigError("INSIGHTFORGE_SYNC_DATASET_IDS must not contain control characters")
    if not raw_ids.strip():
        raise ConfigError("INSIGHTFORGE_SYNC_DATASET_IDS is required")
    dataset_ids: list[str] = []
    seen_ids: set[str] = set()
    for part in raw_ids.split(","):
        item = part.strip()
        if not item:
            raise ConfigError("INSIGHTFORGE_SYNC_DATASET_IDS must not contain empty dataset IDs")
        if not DATASET_ID_RE.match(item):
            raise ConfigError("INSIGHTFORGE_SYNC_DATASET_IDS contains an invalid dataset ID")
        if item in seen_ids:
            raise ConfigError("INSIGHTFORGE_SYNC_DATASET_IDS must not contain duplicate dataset IDs")
        seen_ids.add(item)
        dataset_ids.append(item)

    sync_secret = env.get("ORG_DATASET_SYNC_SECRET", "")
    if not sync_secret:
        raise ConfigError("ORG_DATASET_SYNC_SECRET is required")
    if sync_secret != sync_secret.strip():
        raise ConfigError("ORG_DATASET_SYNC_SECRET must not have leading or trailing whitespace")
    if _has_control_chars(sync_secret):
        raise ConfigError("ORG_DATASET_SYNC_SECRET must not contain control characters")
    if not (MIN_SECRET_LENGTH <= len(sync_secret) <= MAX_SECRET_LENGTH):
        raise ConfigError(
            f"ORG_DATASET_SYNC_SECRET must be {MIN_SECRET_LENGTH} to {MAX_SECRET_LENGTH} characters"
        )

    max_body_bytes = _parse_int_env(
        env, "INSIGHTFORGE_SYNC_MAX_BODY_BYTES", HARD_MAX_BODY_BYTES, 1, HARD_MAX_BODY_BYTES
    )
    max_rows_per_view = _parse_int_env(
        env, "INSIGHTFORGE_SYNC_MAX_ROWS_PER_VIEW", DEFAULT_MAX_ROWS_PER_VIEW, 1, 10_000_000
    )
    db_connect_timeout = _parse_int_env(
        env, "INSIGHTFORGE_SYNC_DB_CONNECT_TIMEOUT", DEFAULT_DB_CONNECT_TIMEOUT, 1, 120
    )
    db_statement_timeout_ms = _parse_int_env(
        env, "INSIGHTFORGE_SYNC_DB_STATEMENT_TIMEOUT_MS", DEFAULT_DB_STATEMENT_TIMEOUT_MS, 100, 120_000
    )
    http_timeout = _parse_int_env(
        env, "INSIGHTFORGE_SYNC_HTTP_TIMEOUT", DEFAULT_HTTP_TIMEOUT, 1, 300
    )
    total_deadline = _parse_int_env(
        env, "INSIGHTFORGE_SYNC_TOTAL_DEADLINE", DEFAULT_TOTAL_DEADLINE, 1, 600
    )
    max_response_bytes = _parse_int_env(
        env, "INSIGHTFORGE_SYNC_MAX_RESPONSE_BYTES", DEFAULT_MAX_RESPONSE_BYTES, 64, 1_048_576
    )

    raw_ca_bundle = env.get("INSIGHTFORGE_SYNC_CA_BUNDLE", "")
    ca_bundle = ""
    if raw_ca_bundle.strip():
        ca_bundle = _validate_readable_ca_file(raw_ca_bundle, "INSIGHTFORGE_SYNC_CA_BUNDLE")
        _build_ssl_context(ca_bundle)
    elif _has_control_chars(raw_ca_bundle):
        raise ConfigError("INSIGHTFORGE_SYNC_CA_BUNDLE must not contain control characters")

    return SyncSettings(
        pghost=pghost,
        pgport=pgport,
        pgdatabase=pgdatabase,
        pguser=ANALYTICS_ROLE,
        pgpassword=pgpassword,
        db_sslrootcert=db_sslrootcert,
        sync_url=sync_url,
        dataset_ids=tuple(dataset_ids),
        sync_secret=sync_secret,
        max_body_bytes=max_body_bytes,
        max_rows_per_view=max_rows_per_view,
        db_connect_timeout=db_connect_timeout,
        db_statement_timeout_ms=db_statement_timeout_ms,
        http_timeout=http_timeout,
        total_deadline=total_deadline,
        max_response_bytes=max_response_bytes,
        ca_bundle=ca_bundle,
    )


def _copy_view_csv(
    cur,
    *,
    view_name: str,
    columns_sql: str,
    order_by_sql: str,
    max_rows: int,
    max_bytes: int,
) -> tuple[str, int, int]:
    limit_rows = int(max_rows) + 1
    copy_sql = (
        f"COPY (SELECT {columns_sql} FROM analytics.{view_name} "
        f"ORDER BY {order_by_sql} LIMIT {limit_rows}) "
        f"TO STDOUT WITH (FORMAT CSV, HEADER TRUE, ENCODING 'UTF8')"
    )
    chunks: list[bytes] = []
    total_bytes = 0
    with cur.copy(copy_sql) as copy:
        for chunk in copy:
            raw = bytes(chunk)
            total_bytes += len(raw)
            if total_bytes > max_bytes:
                raise ExportError(f"Export of analytics.{view_name} exceeded byte cap ({max_bytes} bytes)")
            chunks.append(raw)

    rowcount = getattr(cur, "rowcount", -1)
    if rowcount is None or rowcount < 0:
        raise ExportError(f"Driver did not report rowcount for analytics.{view_name}")
    if rowcount > max_rows:
        raise ExportError(
            f"Export of analytics.{view_name} exceeded row cap ({rowcount} > {max_rows})"
        )

    try:
        csv_text = b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        raise ExportError(f"Export of analytics.{view_name} produced invalid UTF-8") from None

    return csv_text, int(rowcount), total_bytes


def export_views(settings: SyncSettings) -> ExportSnapshot:
    if psycopg is None:
        raise ExportError("psycopg 3 is required to export analytics views")

    options = (
        f"-c default_transaction_read_only=on "
        f"-c statement_timeout={settings.db_statement_timeout_ms} "
        f"-c DateStyle=ISO,YMD "
        f"-c TimeZone=UTC"
    )

    try:
        with psycopg.connect(
            host=settings.pghost,
            port=settings.pgport,
            dbname=settings.pgdatabase,
            user=ANALYTICS_ROLE,
            password=settings.pgpassword,
            sslmode="verify-full",
            sslrootcert=settings.db_sslrootcert,
            gssencmode="disable",
            connect_timeout=settings.db_connect_timeout,
            options=options,
            autocommit=True,
        ) as conn:
            with conn.cursor() as cur:
                cur.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
                try:
                    cur.execute(
                        "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')"
                    )
                    ts_row = cur.fetchone()
                    if not ts_row or not isinstance(ts_row[0], str) or not ts_row[0]:
                        raise ExportError("Failed to capture UTC snapshot timestamp from PostgreSQL")
                    captured_at = ts_row[0]

                    item_csv, item_rows, item_bytes = _copy_view_csv(
                        cur,
                        view_name="item_stock",
                        columns_sql=ITEM_STOCK_COLUMNS,
                        order_by_sql="id",
                        max_rows=settings.max_rows_per_view,
                        max_bytes=settings.max_body_bytes,
                    )

                    remaining_csv_budget = settings.max_body_bytes - item_bytes
                    if remaining_csv_budget < 0:
                        raise ExportError(
                            f"Combined CSV export exceeded byte cap ({settings.max_body_bytes} bytes)"
                        )

                    mov_csv, mov_rows, mov_bytes = _copy_view_csv(
                        cur,
                        view_name="stock_movement_daily",
                        columns_sql=STOCK_MOVEMENT_DAILY_COLUMNS,
                        order_by_sql="day, item_id",
                        max_rows=settings.max_rows_per_view,
                        max_bytes=remaining_csv_budget,
                    )
                finally:
                    try:
                        cur.execute("ROLLBACK")
                    except Exception:
                        pass
    except ExportError:
        raise
    except Exception as exc:
        raise ExportError(f"PostgreSQL export failed ({type(exc).__name__})") from None

    return ExportSnapshot(
        captured_at=captured_at,
        item_stock_csv=item_csv,
        stock_movement_daily_csv=mov_csv,
        item_stock_rows=item_rows,
        stock_movement_daily_rows=mov_rows,
        item_stock_bytes=item_bytes,
        stock_movement_daily_bytes=mov_bytes,
    )


def build_payload(
    dataset_id: str,
    captured_at: str,
    item_stock_csv: str,
    stock_movement_daily_csv: str,
) -> bytes:
    body = {
        "schema_version": 1,
        "dataset_id": dataset_id,
        "captured_at": captured_at,
        "files": {
            "item_stock.csv": item_stock_csv,
            "stock_movement_daily.csv": stock_movement_daily_csv,
        },
    }
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def sign_payload(secret: str, timestamp: int, raw_body: bytes) -> str:
    signing_input = f"{timestamp}.".encode("ascii") + raw_body
    digest = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _build_https_opener(ca_bundle: str) -> urllib.request.OpenerDirector:
    ssl_context = _build_ssl_context(ca_bundle)
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.ProxyHandler({}))
    opener.add_handler(urllib.request.UnknownHandler())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(_NoRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPSHandler(context=ssl_context))
    return opener


def _validate_sync_response(raw_bytes: bytes, dataset_id: str) -> tuple[bool, str]:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("InvalidJson") from None

    if not isinstance(parsed, dict):
        raise ValueError("InvalidResponseShape")
    changed = parsed.get("changed")
    if type(changed) is not bool:
        raise ValueError("InvalidChangedField")
    version_id = parsed.get("version_id")
    if not isinstance(version_id, str) or not version_id.strip():
        raise ValueError("InvalidVersionId")
    if parsed.get("dataset_id") != dataset_id:
        raise ValueError("DatasetIdMismatch")
    if parsed.get("tables") != EXPECTED_TABLES:
        raise ValueError("TablesMismatch")
    return changed, _sanitize_token(version_id.strip())


def _deliver_target(
    opener: urllib.request.OpenerDirector,
    settings: SyncSettings,
    dataset_id: str,
    raw_body: bytes,
    timeout_seconds: float,
) -> dict:
    url = f"{settings.sync_url}/api/org/datasets/{dataset_id}/sync"
    timestamp = int(time.time())
    signature = sign_payload(settings.sync_secret, timestamp, raw_body)

    request = urllib.request.Request(
        url,
        data=raw_body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            TIMESTAMP_HEADER: str(timestamp),
            SIGNATURE_HEADER: signature,
        },
    )

    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            status = getattr(response, "status", response.getcode())
            raw_resp = response.read(settings.max_response_bytes + 1)
    except urllib.error.HTTPError as exc:
        status_code = exc.code
        try:
            if exc.fp is not None:
                exc.read(settings.max_response_bytes)
        except (OSError, http.client.HTTPException):
            pass
        finally:
            try:
                exc.close()
            except Exception:
                pass
        return {
            "outcome": "error",
            "http_status": status_code,
            "changed": None,
            "version_id": None,
            "error": f"HTTP_{status_code}",
        }
    except (urllib.error.URLError, http.client.HTTPException, ssl.SSLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", None)
        err_name = type(reason).__name__ if reason is not None and isinstance(reason, BaseException) else type(exc).__name__
        return {
            "outcome": "error",
            "http_status": None,
            "changed": None,
            "version_id": None,
            "error": err_name,
        }

    if len(raw_resp) > settings.max_response_bytes:
        return {
            "outcome": "error",
            "http_status": status,
            "changed": None,
            "version_id": None,
            "error": "ResponseTooLarge",
        }
    if status != 200:
        return {
            "outcome": "error",
            "http_status": status,
            "changed": None,
            "version_id": None,
            "error": f"UnexpectedStatus_{status}",
        }

    try:
        changed, version_id = _validate_sync_response(raw_resp, dataset_id)
    except ValueError as exc:
        return {
            "outcome": "error",
            "http_status": status,
            "changed": None,
            "version_id": None,
            "error": str(exc),
        }

    return {
        "outcome": "ok",
        "http_status": status,
        "changed": changed,
        "version_id": version_id,
        "error": None,
    }


def run_sync(environ: dict[str, str] | os._Environ[str] | None = None) -> int:
    try:
        settings = load_settings(environ)
        snapshot = export_views(settings)

        payloads: list[tuple[str, bytes]] = []
        for dataset_id in settings.dataset_ids:
            body_bytes = build_payload(
                dataset_id,
                snapshot.captured_at,
                snapshot.item_stock_csv,
                snapshot.stock_movement_daily_csv,
            )
            if len(body_bytes) > settings.max_body_bytes:
                raise ExportError(
                    f"JSON payload for {dataset_id} exceeds max_body_bytes "
                    f"({len(body_bytes)} > {settings.max_body_bytes})"
                )
            payloads.append((dataset_id, body_bytes))
    except (ConfigError, ExportError) as exc:
        print(f"ANALYTICS SYNC ABORTED: {exc}", file=sys.stderr)
        return 2

    opener = _build_https_opener(settings.ca_bundle)
    deadline = time.monotonic() + settings.total_deadline
    all_ok = True

    for dataset_id, body_bytes in payloads:
        started = time.monotonic()
        remaining = deadline - started
        if remaining <= 0:
            result = {
                "outcome": "error",
                "http_status": None,
                "changed": None,
                "version_id": None,
                "error": "DeadlineExceeded",
            }
        else:
            target_timeout = min(float(settings.http_timeout), remaining)
            result = _deliver_target(opener, settings, dataset_id, body_bytes, target_timeout)

        duration_ms = int((time.monotonic() - started) * 1000)
        if result["outcome"] != "ok":
            all_ok = False

        summary = {
            "dataset_id": dataset_id,
            "outcome": result["outcome"],
            "http_status": result["http_status"],
            "changed": result["changed"],
            "version_id": result["version_id"],
            "error": result["error"],
            "captured_at": snapshot.captured_at,
            "item_stock_rows": snapshot.item_stock_rows,
            "stock_movement_daily_rows": snapshot.stock_movement_daily_rows,
            "item_stock_bytes": snapshot.item_stock_bytes,
            "stock_movement_daily_bytes": snapshot.stock_movement_daily_bytes,
            "payload_bytes": len(body_bytes),
            "duration_ms": duration_ms,
        }
        print(json.dumps(summary, separators=(",", ":")), flush=True)

    return 0 if all_ok else 1


def main() -> int:
    return run_sync()


if __name__ == "__main__":
    raise SystemExit(main())
