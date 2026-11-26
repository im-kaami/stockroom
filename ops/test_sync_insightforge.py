"""Comprehensive unit and loopback-TLS tests for InsightForge sync and role setup."""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import io
import ipaddress
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

OPS_DIR = Path(__file__).resolve().parent
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

import configure_analytics_role  # noqa: E402
import sync_insightforge  # noqa: E402

VALID_SECRET = "S" * 40
VALID_DB_PASSWORD = "DbPassword_Secret_Value_123456"
VALID_ROLE_PASSWORD = "AnalyticsRole_Secret_Password_123456"


def _generate_localhost_cert(directory: str) -> tuple[str, str]:
    """Generate a temporary self-signed X.509 cert valid for 127.0.0.1 and localhost."""
    cert_path = os.path.join(directory, "test-ca.pem")
    key_path = os.path.join(directory, "test-key.pem")
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.datetime.now(datetime.timezone.utc)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName("localhost"),
                        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                    ]
                ),
                critical=False,
            )
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256())
        )
        with open(cert_path, "wb") as handle:
            handle.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(key_path, "wb") as handle:
            handle.write(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption(),
                )
            )
        return cert_path, key_path
    except ImportError:
        openssl_bin = shutil.which("openssl")
        if not openssl_bin:
            raise RuntimeError("Neither cryptography nor openssl is available to create test TLS certs")
        cfg_path = os.path.join(directory, "openssl.cnf")
        with open(cfg_path, "w", encoding="utf-8") as handle:
            handle.write(
                "[req]\n"
                "distinguished_name=dn\n"
                "x509_extensions=v3_req\n"
                "prompt=no\n"
                "[dn]\n"
                "CN=localhost\n"
                "[v3_req]\n"
                "basicConstraints=critical,CA:TRUE\n"
                "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
            )
        subprocess.run(
            [
                openssl_bin,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-keyout",
                key_path,
                "-out",
                cert_path,
                "-config",
                cfg_path,
            ],
            check=True,
            capture_output=True,
        )
        return cert_path, key_path


class _LoopbackHttpsServer:
    """Synthetic InsightForge HTTPS receiver recording raw requests and headers."""

    def __init__(self, cert_path: str, key_path: str):
        self.requests: list[dict] = []
        self.redirect_target_hits = 0
        self.responses_by_path: dict[str, tuple[int, bytes, dict[str, str]]] = {}
        self.default_status = 200
        self.default_body = b""
        self.delay_seconds = 0.0
        self.on_request = None
        self._lock = threading.Lock()

        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length) if length > 0 else b""
                tls_version = self.connection.version() if hasattr(self.connection, "version") else None

                if self.path == "/redirect-target":
                    with parent._lock:
                        parent.redirect_target_hits += 1
                    body = b'{"redirected":true}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if parent.on_request is not None:
                    parent.on_request()

                if parent.delay_seconds > 0:
                    time.sleep(parent.delay_seconds)

                with parent._lock:
                    parent.requests.append(
                        {
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "raw_body": raw_body,
                            "tls_version": tls_version,
                        }
                    )
                    if self.path in parent.responses_by_path:
                        status, body, extra_headers = parent.responses_by_path[self.path]
                    else:
                        status, body, extra_headers = parent.default_status, parent.default_body, {}

                try:
                    self.send_response(status)
                    for hdr_name, hdr_val in extra_headers.items():
                        self.send_header(hdr_name, hdr_val)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        self._server.socket = ctx.wrap_socket(self._server.socket, server_side=True)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def origin(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


class _FakeCopy:
    def __init__(self, chunks: list[bytes], on_iter=None):
        self._chunks = chunks
        self._on_iter = on_iter

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def __iter__(self):
        for chunk in self._chunks:
            if self._on_iter is not None:
                self._on_iter()
            yield memoryview(chunk)


class _FakeExportCursor:
    def __init__(self, state: "_FakeExportDB"):
        self._state = state
        self._result = None
        self.rowcount = -1

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql: str, params=()):
        self._state.executed_sql.append(sql)
        if "clock_timestamp()" in sql:
            self._result = (self._state.captured_at,)
        else:
            self._result = None

    def fetchone(self):
        return self._result

    def copy(self, sql: str):
        self._state.copy_sql.append(sql)
        if "FROM analytics.item_stock" in sql:
            self.rowcount = self._state.item_stock_rowcount
            return _FakeCopy(self._state.item_stock_chunks)
        if "FROM analytics.stock_movement_daily" in sql:
            self.rowcount = self._state.movement_rowcount
            return _FakeCopy(self._state.movement_chunks)
        raise AssertionError(f"Unexpected COPY SQL: {sql}")


class _FakeExportConn:
    def __init__(self, state: "_FakeExportDB"):
        self._state = state
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.closed = True
        return False

    def cursor(self):
        return _FakeExportCursor(self._state)


class _FakeExportDB:
    def __init__(self):
        self.connect_calls: list[dict] = []
        self.connections: list[_FakeExportConn] = []
        self.executed_sql: list[str] = []
        self.copy_sql: list[str] = []
        self.captured_at = "2026-11-23T15:00:00Z"
        self.item_stock_chunks = [
            b"id,sku,name,quantity,minimum_stock,unit_cost,cost_currency,stock_value,status,archived,created_at\n"
        ]
        self.item_stock_rowcount = 0
        self.movement_chunks = [
            b"item_id,sku,day,receipts,issues,net,movement_count\n"
        ]
        self.movement_rowcount = 0

    def connect(self, **kwargs):
        self.connect_calls.append(kwargs)
        conn = _FakeExportConn(self)
        self.connections.append(conn)
        return conn


class _FakePsycopgModule:
    def __init__(self, db):
        self._db = db

    def connect(self, **kwargs):
        return self._db.connect(**kwargs)


def _base_env(ca_bundle: str = "", sync_url: str = "https://insightforge.example.com") -> dict[str, str]:
    env = {
        "PGHOST": "pg-stockroom-8592e6-dk.postgres.database.azure.com",
        "PGPORT": "5432",
        "PGDATABASE": "inventory",
        "PGUSER": "inventory_analytics",
        "PGPASSWORD": VALID_DB_PASSWORD,
        "DB_SSLROOTCERT": "system",
        "INSIGHTFORGE_SYNC_URL": sync_url,
        "INSIGHTFORGE_SYNC_DATASET_IDS": "dataset_alpha_01",
        "ORG_DATASET_SYNC_SECRET": VALID_SECRET,
    }
    if ca_bundle:
        env["INSIGHTFORGE_SYNC_CA_BUNDLE"] = ca_bundle
    return env


class SyncConfigValidationTests(unittest.TestCase):
    def test_pguser_unset_defaults_to_inventory_analytics(self):
        env = _base_env()
        del env["PGUSER"]
        settings = sync_insightforge.load_settings(env)
        self.assertEqual(settings.pguser, "inventory_analytics")

    def test_pguser_non_analytics_fails_fast_exit_2(self):
        for bad_user in ("postgres", "inventory_app", "stockroomadmin", "", " inventory_analytics "):
            with self.subTest(bad_user=bad_user):
                env = _base_env()
                env["PGUSER"] = bad_user
                stderr = io.StringIO()
                with patch.object(sync_insightforge, "psycopg", side_effect=AssertionError("must not connect")):
                    with redirect_stderr(stderr):
                        code = sync_insightforge.run_sync(env)
                self.assertEqual(code, 2)
                self.assertNotIn(VALID_DB_PASSWORD, stderr.getvalue())
                self.assertNotIn(VALID_SECRET, stderr.getvalue())

    def test_missing_required_db_fields_fail_exit_2(self):
        for missing in ("PGHOST", "PGPASSWORD", "DB_SSLROOTCERT", "INSIGHTFORGE_SYNC_URL", "INSIGHTFORGE_SYNC_DATASET_IDS", "ORG_DATASET_SYNC_SECRET"):
            with self.subTest(missing=missing):
                env = _base_env()
                del env[missing]
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    code = sync_insightforge.run_sync(env)
                self.assertEqual(code, 2)

    def test_invalid_sslrootcert_path_rejected(self):
        env = _base_env()
        env["DB_SSLROOTCERT"] = "/nonexistent/ca-bundle.crt"
        with self.assertRaises(sync_insightforge.ConfigError):
            sync_insightforge.load_settings(env)

    def test_short_or_whitespace_secret_rejected(self):
        for bad_secret in ("short", "x" * 31, " " + "x" * 32, "x" * 32 + "\n"):
            with self.subTest(bad_secret=repr(bad_secret)):
                env = _base_env()
                env["ORG_DATASET_SYNC_SECRET"] = bad_secret
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    code = sync_insightforge.run_sync(env)
                self.assertEqual(code, 2)

    def test_bad_sync_urls_rejected(self):
        bad_urls = [
            "http://insightforge.example.com",
            "https://insightforge.example.com/",
            "https://insightforge.example.com/api",
            "https://insightforge.example.com?foo=bar",
            "https://insightforge.example.com#frag",
            "https://user:pass@insightforge.example.com",
            "https://@insightforge.example.com",
            "https://169.254.169.254",
            "https://0.0.0.0",
            "https://224.0.0.1",
            "https://2130706433",
            "https://[fe80::1%eth0]",
            "ftp://insightforge.example.com",
        ]
        for bad_url in bad_urls:
            with self.subTest(bad_url=bad_url):
                env = _base_env(sync_url=bad_url)
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    code = sync_insightforge.run_sync(env)
                self.assertEqual(code, 2)

    def test_dataset_ids_validation(self):
        good_env = _base_env()
        good_env["INSIGHTFORGE_SYNC_DATASET_IDS"] = " ds_alpha_01 , ds-beta_02 "
        settings = sync_insightforge.load_settings(good_env)
        self.assertEqual(settings.dataset_ids, ("ds_alpha_01", "ds-beta_02"))

        bad_lists = [
            "",
            "   ",
            "ds_alpha_01,",
            "ds_alpha_01,,ds_beta_02",
            "short",
            "bad/slash_id",
            "bad space id",
            "a" * 129,
            "ds_alpha_01,ds_alpha_01",
        ]
        for bad in bad_lists:
            with self.subTest(bad=bad):
                env = _base_env()
                env["INSIGHTFORGE_SYNC_DATASET_IDS"] = bad
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    code = sync_insightforge.run_sync(env)
                self.assertEqual(code, 2)

    def test_over_cap_body_size_config_rejected(self):
        env = _base_env()
        env["INSIGHTFORGE_SYNC_MAX_BODY_BYTES"] = str(16 * 1024 * 1024 + 1)
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = sync_insightforge.run_sync(env)
        self.assertEqual(code, 2)


class CsvExportAndCapTests(unittest.TestCase):
    def test_empty_header_only_csv_and_connection_params(self):
        db = _FakeExportDB()
        env = _base_env()
        settings = sync_insightforge.load_settings(env)

        with patch.object(sync_insightforge, "psycopg", _FakePsycopgModule(db)):
            snap = sync_insightforge.export_views(settings)

        self.assertEqual(snap.captured_at, "2026-11-23T15:00:00Z")
        self.assertEqual(snap.item_stock_rows, 0)
        self.assertEqual(snap.stock_movement_daily_rows, 0)
        self.assertEqual(
            snap.item_stock_csv,
            "id,sku,name,quantity,minimum_stock,unit_cost,cost_currency,stock_value,status,archived,created_at\n",
        )
        self.assertEqual(
            snap.stock_movement_daily_csv,
            "item_id,sku,day,receipts,issues,net,movement_count\n",
        )
        self.assertTrue(db.connections[0].closed)

        conn_kwargs = db.connect_calls[0]
        self.assertEqual(conn_kwargs["user"], "inventory_analytics")
        self.assertEqual(conn_kwargs["sslmode"], "verify-full")
        self.assertEqual(conn_kwargs["sslrootcert"], "system")
        self.assertEqual(conn_kwargs["gssencmode"], "disable")
        self.assertIn("default_transaction_read_only=on", conn_kwargs["options"])
        self.assertIn("DateStyle=ISO,YMD", conn_kwargs["options"])
        self.assertIn("TimeZone=UTC", conn_kwargs["options"])
        self.assertIn("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY", db.executed_sql)
        self.assertIn("ROLLBACK", db.executed_sql)
        self.assertIn("ORDER BY id LIMIT 100001", db.copy_sql[0])
        self.assertIn("ORDER BY day, item_id LIMIT 100001", db.copy_sql[1])

    def test_complex_csv_nulls_decimals_unicode_quotes_and_embedded_newlines(self):
        db = _FakeExportDB()
        row1 = (
            '1,SKU-001,"Café ""Espresso""\nLine2",12,5,19.95,EUR,239.40,in,false,2026-11-23 10:00:00+00\n'
        ).encode("utf-8")
        row2 = (
            '2,SKU-002,"",0,0,0.00,,0.00,out,false,2026-11-23 11:00:00+00\n'
        ).encode("utf-8")
        db.item_stock_chunks = [
            b"id,sku,name,quantity,minimum_stock,unit_cost,cost_currency,stock_value,status,archived,created_at\n",
            row1[:25],
            row1[25:],
            row2,
        ]
        # Even though row1 has an embedded newline, PostgreSQL COPY reports exact rowcount = 2.
        db.item_stock_rowcount = 2
        db.movement_chunks = [
            b"item_id,sku,day,receipts,issues,net,movement_count\n",
            b"1,SKU-001,2026-11-23,15,3,12,4\n",
        ]
        db.movement_rowcount = 1

        env = _base_env()
        env["INSIGHTFORGE_SYNC_MAX_ROWS_PER_VIEW"] = "2"
        settings = sync_insightforge.load_settings(env)

        with patch.object(sync_insightforge, "psycopg", _FakePsycopgModule(db)):
            snap = sync_insightforge.export_views(settings)

        self.assertEqual(snap.item_stock_rows, 2)
        self.assertEqual(snap.stock_movement_daily_rows, 1)
        self.assertIn("Café", snap.item_stock_csv)
        self.assertIn('Café ""Espresso""\nLine2', snap.item_stock_csv)

    def test_row_cap_breach_exits_2_before_http(self):
        db = _FakeExportDB()
        db.item_stock_chunks = [
            b"id,sku,name,quantity,minimum_stock,unit_cost,cost_currency,stock_value,status,archived,created_at\n",
            b"1,SKU-1,Item1,1,0,1.00,USD,1.00,in,false,2026-11-23 00:00:00+00\n",
            b"2,SKU-2,Item2,1,0,1.00,USD,1.00,in,false,2026-11-23 00:00:00+00\n",
            b"3,SKU-3,Item3,1,0,1.00,USD,1.00,in,false,2026-11-23 00:00:00+00\n",
        ]
        db.item_stock_rowcount = 3

        env = _base_env()
        env["INSIGHTFORGE_SYNC_MAX_ROWS_PER_VIEW"] = "2"
        stderr = io.StringIO()
        with patch.object(sync_insightforge, "psycopg", _FakePsycopgModule(db)), \
             patch.object(sync_insightforge, "_build_https_opener", side_effect=AssertionError("no socket expected")):
            with redirect_stderr(stderr):
                code = sync_insightforge.run_sync(env)
        self.assertEqual(code, 2)
        self.assertIn("row cap", stderr.getvalue())

    def test_streaming_byte_cap_breach_exits_2_before_http(self):
        db = _FakeExportDB()
        db.item_stock_chunks = [
            b"id,sku,name,quantity,minimum_stock,unit_cost,cost_currency,stock_value,status,archived,created_at\n",
            b"1,SKU-SECRET-ROW," + (b"A" * 500) + b",1,0,1.00,USD,1.00,in,false,2026-11-23 00:00:00+00\n",
        ]
        db.item_stock_rowcount = 1

        env = _base_env()
        env["INSIGHTFORGE_SYNC_MAX_BODY_BYTES"] = "300"
        stderr = io.StringIO()
        with patch.object(sync_insightforge, "psycopg", _FakePsycopgModule(db)), \
             patch.object(sync_insightforge, "_build_https_opener", side_effect=AssertionError("no socket expected")):
            with redirect_stderr(stderr):
                code = sync_insightforge.run_sync(env)
        self.assertEqual(code, 2)
        self.assertNotIn("SKU-SECRET-ROW", stderr.getvalue())

    def test_json_envelope_over_cap_exits_2_before_http(self):
        db = _FakeExportDB()
        # Raw CSVs fit inside 240 bytes, but JSON envelope pushes total payload > 240 bytes.
        db.item_stock_chunks = [b"id,sku\n1,A\n"]
        db.item_stock_rowcount = 1
        db.movement_chunks = [b"item_id,sku\n1,A\n"]
        db.movement_rowcount = 1

        env = _base_env()
        env["INSIGHTFORGE_SYNC_MAX_BODY_BYTES"] = "120"
        stderr = io.StringIO()
        with patch.object(sync_insightforge, "psycopg", _FakePsycopgModule(db)), \
             patch.object(sync_insightforge, "_build_https_opener", side_effect=AssertionError("no socket expected")):
            with redirect_stderr(stderr):
                code = sync_insightforge.run_sync(env)
        self.assertEqual(code, 2)
        self.assertIn("max_body_bytes", stderr.getvalue())


class LoopbackHttpsDeliveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.cert_path, cls.key_path = _generate_localhost_cert(cls._tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def setUp(self):
        self.server = _LoopbackHttpsServer(self.cert_path, self.key_path)

    def tearDown(self):
        self.server.close()

    def _populated_db(self) -> _FakeExportDB:
        db = _FakeExportDB()
        db.item_stock_chunks = [
            b"id,sku,name,quantity,minimum_stock,unit_cost,cost_currency,stock_value,status,archived,created_at\n",
            b'1,SECRET-SKU-999,"Confidential Widget \xc3\xa9",10,2,5.50,USD,55.00,in,false,2026-11-23 12:00:00+00\n',
        ]
        db.item_stock_rowcount = 1
        db.movement_chunks = [
            b"item_id,sku,day,receipts,issues,net,movement_count\n",
            b"1,SECRET-SKU-999,2026-11-23,12,2,10,3\n",
        ]
        db.movement_rowcount = 1
        return db

    def test_two_target_sync_wire_contract_and_sanitized_logs(self):
        db = self._populated_db()
        ds1 = "dataset_alpha_01"
        ds2 = "dataset_bravo_02"
        self.server.responses_by_path[f"/api/org/datasets/{ds1}/sync"] = (
            200,
            json.dumps(
                {
                    "changed": True,
                    "dataset_id": ds1,
                    "version_id": "ver-001",
                    "tables": ["item_stock", "stock_movement_daily"],
                }
            ).encode("utf-8"),
            {},
        )
        self.server.responses_by_path[f"/api/org/datasets/{ds2}/sync"] = (
            200,
            json.dumps(
                {
                    "changed": False,
                    "dataset_id": ds2,
                    "version_id": "ver-001",
                    "tables": ["item_stock", "stock_movement_daily"],
                }
            ).encode("utf-8"),
            {},
        )

        db_closed_before_https = []
        self.server.on_request = lambda: db_closed_before_https.append(all(c.closed for c in db.connections))

        env = _base_env(ca_bundle=self.cert_path, sync_url=self.server.origin)
        env["INSIGHTFORGE_SYNC_DATASET_IDS"] = f"{ds1}, {ds2}"
        # Ensure env proxies are ignored.
        env["HTTPS_PROXY"] = "http://127.0.0.1:9"
        env["https_proxy"] = "http://127.0.0.1:9"

        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9"}), \
             patch.object(sync_insightforge, "psycopg", _FakePsycopgModule(db)):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = sync_insightforge.run_sync(env)

        self.assertEqual(code, 0, stderr.getvalue())
        self.assertEqual(db_closed_before_https, [True, True])
        self.assertEqual(len(self.server.requests), 2)

        for ds_id, req in zip((ds1, ds2), self.server.requests):
            self.assertEqual(req["path"], f"/api/org/datasets/{ds_id}/sync")
            self.assertEqual(req["headers"].get("content-type"), "application/json")
            self.assertIsNone(req["headers"].get("content-encoding"))
            self.assertEqual(req["headers"].get("accept"), "application/json")
            self.assertIn(req["tls_version"], ("TLSv1.2", "TLSv1.3"))

            ts_header = req["headers"].get("x-stockroom-timestamp")
            sig_header = req["headers"].get("x-stockroom-signature")
            self.assertIsNotNone(ts_header)
            self.assertIsNotNone(sig_header)
            self.assertRegex(ts_header, r"\A\d+\Z")
            expected_sig = "sha256=" + hmac.new(
                VALID_SECRET.encode("utf-8"),
                f"{ts_header}.".encode("ascii") + req["raw_body"],
                hashlib.sha256,
            ).hexdigest()
            self.assertEqual(sig_header, expected_sig)

            parsed = json.loads(req["raw_body"].decode("utf-8"))
            self.assertEqual(parsed["schema_version"], 1)
            self.assertEqual(parsed["dataset_id"], ds_id)
            self.assertEqual(parsed["captured_at"], "2026-11-23T15:00:00Z")
            self.assertEqual(
                set(parsed["files"].keys()),
                {"item_stock.csv", "stock_movement_daily.csv"},
            )
            self.assertIn("Confidential Widget é", parsed["files"]["item_stock.csv"])

        out_text = stdout.getvalue()
        err_text = stderr.getvalue()
        lines = [json.loads(line) for line in out_text.strip().splitlines()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["outcome"], "ok")
        self.assertTrue(lines[0]["changed"])
        self.assertEqual(lines[1]["outcome"], "ok")
        self.assertFalse(lines[1]["changed"])

        combined_logs = out_text + err_text
        self.assertNotIn(VALID_SECRET, combined_logs)
        self.assertNotIn(VALID_DB_PASSWORD, combined_logs)
        self.assertNotIn("sha256=", combined_logs)
        self.assertNotIn("SECRET-SKU-999", combined_logs)
        self.assertNotIn("Confidential Widget", combined_logs)

    def test_first_target_409_still_attempts_second_target_and_exits_1(self):
        db = self._populated_db()
        ds1 = "dataset_fail_409"
        ds2 = "dataset_good_200"
        self.server.responses_by_path[f"/api/org/datasets/{ds1}/sync"] = (
            409,
            b'{"error":"stale snapshot"}',
            {},
        )
        self.server.responses_by_path[f"/api/org/datasets/{ds2}/sync"] = (
            200,
            json.dumps(
                {
                    "changed": True,
                    "dataset_id": ds2,
                    "version_id": "ver-002",
                    "tables": ["item_stock", "stock_movement_daily"],
                }
            ).encode("utf-8"),
            {},
        )

        env = _base_env(ca_bundle=self.cert_path, sync_url=self.server.origin)
        env["INSIGHTFORGE_SYNC_DATASET_IDS"] = f"{ds1},{ds2}"
        stdout = io.StringIO()
        with patch.object(sync_insightforge, "psycopg", _FakePsycopgModule(db)):
            with redirect_stdout(stdout):
                code = sync_insightforge.run_sync(env)

        self.assertEqual(code, 1)
        self.assertEqual(len(self.server.requests), 2)
        lines = [json.loads(line) for line in stdout.getvalue().strip().splitlines()]
        self.assertEqual(lines[0]["outcome"], "error")
        self.assertEqual(lines[0]["http_status"], 409)
        self.assertEqual(lines[1]["outcome"], "ok")
        self.assertEqual(lines[1]["http_status"], 200)

    def test_redirect_refused_without_following(self):
        db = self._populated_db()
        ds1 = "dataset_redir_01"
        self.server.responses_by_path[f"/api/org/datasets/{ds1}/sync"] = (
            302,
            b"",
            {"Location": f"{self.server.origin}/redirect-target"},
        )
        env = _base_env(ca_bundle=self.cert_path, sync_url=self.server.origin)
        env["INSIGHTFORGE_SYNC_DATASET_IDS"] = ds1
        stdout = io.StringIO()
        with patch.object(sync_insightforge, "psycopg", _FakePsycopgModule(db)):
            with redirect_stdout(stdout):
                code = sync_insightforge.run_sync(env)

        self.assertEqual(code, 1)
        self.assertEqual(self.server.redirect_target_hits, 0)
        summary = json.loads(stdout.getvalue().strip())
        self.assertEqual(summary["http_status"], 302)
        self.assertEqual(summary["outcome"], "error")

    def test_untrusted_cert_rejected(self):
        db = self._populated_db()
        # Omit INSIGHTFORGE_SYNC_CA_BUNDLE so system store refuses self-signed loopback cert.
        env = _base_env(ca_bundle="", sync_url=self.server.origin)
        stdout = io.StringIO()
        with patch.object(sync_insightforge, "psycopg", _FakePsycopgModule(db)):
            with redirect_stdout(stdout):
                code = sync_insightforge.run_sync(env)

        self.assertEqual(code, 1)
        self.assertEqual(len(self.server.requests), 0)
        summary = json.loads(stdout.getvalue().strip())
        self.assertEqual(summary["outcome"], "error")
        self.assertIn("SSL", summary["error"].upper())

    def test_oversized_response_rejected(self):
        db = self._populated_db()
        ds1 = "dataset_bigresp_1"
        self.server.responses_by_path[f"/api/org/datasets/{ds1}/sync"] = (
            200,
            b'{"changed":true,"dataset_id":"dataset_bigresp_1","version_id":"' + (b"x" * 200) + b'"}',
            {},
        )
        env = _base_env(ca_bundle=self.cert_path, sync_url=self.server.origin)
        env["INSIGHTFORGE_SYNC_DATASET_IDS"] = ds1
        env["INSIGHTFORGE_SYNC_MAX_RESPONSE_BYTES"] = "64"
        stdout = io.StringIO()
        with patch.object(sync_insightforge, "psycopg", _FakePsycopgModule(db)):
            with redirect_stdout(stdout):
                code = sync_insightforge.run_sync(env)

        self.assertEqual(code, 1)
        summary = json.loads(stdout.getvalue().strip())
        self.assertEqual(summary["error"], "ResponseTooLarge")

    def test_malformed_or_contract_mismatch_response_rejected(self):
        bad_bodies = [
            b"not-json",
            b'{"changed":"true","dataset_id":"dataset_alpha_01","version_id":"v1","tables":["item_stock","stock_movement_daily"]}',
            b'{"changed":true,"dataset_id":"wrong_id","version_id":"v1","tables":["item_stock","stock_movement_daily"]}',
            b'{"changed":true,"dataset_id":"dataset_alpha_01","version_id":"","tables":["item_stock","stock_movement_daily"]}',
            b'{"changed":true,"dataset_id":"dataset_alpha_01","version_id":"v1","tables":["item_stock"]}',
        ]
        for idx, body in enumerate(bad_bodies):
            with self.subTest(idx=idx):
                db = self._populated_db()
                self.server.responses_by_path["/api/org/datasets/dataset_alpha_01/sync"] = (200, body, {})
                env = _base_env(ca_bundle=self.cert_path, sync_url=self.server.origin)
                stdout = io.StringIO()
                with patch.object(sync_insightforge, "psycopg", _FakePsycopgModule(db)):
                    with redirect_stdout(stdout):
                        code = sync_insightforge.run_sync(env)
                self.assertEqual(code, 1)

    def test_http_timeout_handled(self):
        db = self._populated_db()
        self.server.delay_seconds = 1.5
        self.server.responses_by_path["/api/org/datasets/dataset_alpha_01/sync"] = (
            200,
            b'{"changed":true,"dataset_id":"dataset_alpha_01","version_id":"v1","tables":["item_stock","stock_movement_daily"]}',
            {},
        )
        env = _base_env(ca_bundle=self.cert_path, sync_url=self.server.origin)
        env["INSIGHTFORGE_SYNC_HTTP_TIMEOUT"] = "1"
        stdout = io.StringIO()
        with patch.object(sync_insightforge, "psycopg", _FakePsycopgModule(db)):
            with redirect_stdout(stdout):
                code = sync_insightforge.run_sync(env)
        self.assertEqual(code, 1)
        summary = json.loads(stdout.getvalue().strip())
        self.assertEqual(summary["outcome"], "error")


class _InsufficientPrivilege(Exception):
    pass


class _FakeRoleAdminCursor:
    def __init__(self, state: "_FakeRoleDB", user: str):
        self._state = state
        self._user = user
        self._row = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql: str, params=()):
        self._state.queries.append((self._user, sql))
        if "FROM pg_roles" in sql:
            self._row = (False,)
        elif "to_regclass('analytics.item_stock')" in sql:
            self._row = ("analytics.item_stock", "analytics.stock_movement_daily")
        elif "has_schema_privilege" in sql:
            self._row = (True, True, True)
        elif "SELECT count(*) FROM analytics.item_stock" in sql:
            self._row = (19,)
        elif "SELECT count(*) FROM analytics.stock_movement_daily" in sql:
            self._row = (39,)
        elif "FROM public.app_users" in sql:
            if self._state.allow_app_users_leak:
                self._row = (1,)
            else:
                raise _InsufficientPrivilege("permission denied for table app_users")
        else:
            self._row = None

    def fetchone(self):
        return self._row


class _FakeRoleConn:
    def __init__(self, state: "_FakeRoleDB", user: str):
        self._state = state
        self._user = user

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def cursor(self):
        return _FakeRoleAdminCursor(self._state, self._user)

    def commit(self):
        self._state.commits += 1


class _FakeRoleDB:
    def __init__(self, *, allow_app_users_leak: bool = False):
        self.queries: list[tuple[str, str]] = []
        self.connect_users: list[str] = []
        self.commits = 0
        self.allow_app_users_leak = allow_app_users_leak

    def connect(self, **kwargs):
        self.connect_users.append(kwargs["user"])
        return _FakeRoleConn(self, kwargs["user"])


class _FakeRolePsycopgModule:
    class errors:
        InsufficientPrivilege = _InsufficientPrivilege

    def __init__(self, db: _FakeRoleDB):
        self._db = db

    def connect(self, **kwargs):
        return self._db.connect(**kwargs)


class ConfigureAnalyticsRoleTests(unittest.TestCase):
    def test_scram_sha256_verifier_format_and_rfc5802_roundtrip(self):
        salt = b"\x01\x23\x45\x67\x89\xab\xcd\xef" * 2
        password = VALID_ROLE_PASSWORD
        verifier = configure_analytics_role.build_scram_sha256_verifier(password, salt=salt)

        self.assertRegex(verifier, configure_analytics_role.SCRAM_VERIFIER_RE)
        prefix, rest = verifier.split("$", 1)
        self.assertEqual(prefix, "SCRAM-SHA-256")
        iter_part, keys_part = rest.split("$", 1)
        iterations_str, salt_b64 = iter_part.split(":", 1)
        stored_b64, server_b64 = keys_part.split(":", 1)

        self.assertEqual(int(iterations_str), 4096)
        self.assertEqual(base64.b64decode(salt_b64), salt)

        stored_key = base64.b64decode(stored_b64)
        server_key = base64.b64decode(server_b64)
        self.assertEqual(len(stored_key), 32)
        self.assertEqual(len(server_key), 32)

        # Simulate RFC 5802 client proof and server verification round-trip.
        salted = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 4096, dklen=32)
        client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
        auth_message = b"n=inventory_analytics,r=cNonce,r=cNonce+sNonce,s=" + salt_b64.encode("ascii") + b",i=4096,c=biws,r=cNonce+sNonce"
        client_sig = hmac.new(stored_key, auth_message, hashlib.sha256).digest()
        client_proof = bytes(a ^ b for a, b in zip(client_key, client_sig))

        # Server recovers ClientKey from ClientProof and compares H(ClientKey) == StoredKey.
        recovered_client_key = bytes(a ^ b for a, b in zip(client_proof, hmac.new(stored_key, auth_message, hashlib.sha256).digest()))
        self.assertEqual(hashlib.sha256(recovered_client_key).digest(), stored_key)

        expected_server_sig = hmac.new(server_key, auth_message, hashlib.sha256).digest()
        client_server_sig = hmac.new(
            hmac.new(salted, b"Server Key", hashlib.sha256).digest(),
            auth_message,
            hashlib.sha256,
        ).digest()
        self.assertEqual(expected_server_sig, client_server_sig)

    def test_role_config_rejects_short_password(self):
        env = {
            "PGHOST": "pg-stockroom-8592e6-dk.postgres.database.azure.com",
            "PGUSER": "stockroomadmin",
            "PGPASSWORD": "AdminPassword_1234567890",
            "DB_SSLROOTCERT": "system",
            "ANALYTICS_ROLE_PASSWORD": "too-short-password-23ch",
        }
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = configure_analytics_role.main(env)
        self.assertEqual(code, 1)
        self.assertIn("24", stderr.getvalue())

    def test_configure_analytics_role_and_smoke_test_without_secret_leaks(self):
        db = _FakeRoleDB()
        env = {
            "PGHOST": "pg-stockroom-8592e6-dk.postgres.database.azure.com",
            "PGPORT": "5432",
            "PGDATABASE": "inventory",
            "PGUSER": "stockroomadmin",
            "PGPASSWORD": "AdminPassword_1234567890",
            "DB_SSLROOTCERT": "system",
            "ANALYTICS_ROLE_PASSWORD": VALID_ROLE_PASSWORD,
        }
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch.object(configure_analytics_role, "psycopg", _FakeRolePsycopgModule(db)):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = configure_analytics_role.main(env)

        self.assertEqual(code, 0, stderr.getvalue())
        self.assertEqual(db.connect_users, ["stockroomadmin", "inventory_analytics"])
        self.assertEqual(db.commits, 1)

        all_sql = "\n".join(sql for _, sql in db.queries)
        self.assertIn("ALTER ROLE inventory_analytics WITH LOGIN CONNECTION LIMIT 3 PASSWORD 'SCRAM-SHA-256$", all_sql)
        self.assertNotIn(VALID_ROLE_PASSWORD, all_sql)
        self.assertIn("SET default_transaction_read_only = on", all_sql)
        self.assertIn("SET statement_timeout = '10s'", all_sql)

        out = stdout.getvalue()
        summary = json.loads(out.strip())
        self.assertEqual(summary["status"], "ok")
        self.assertEqual(summary["item_stock_count"], 19)
        self.assertEqual(summary["stock_movement_daily_count"], 39)
        self.assertTrue(summary["public_app_users_denied"])
        self.assertNotIn(VALID_ROLE_PASSWORD, out)
        self.assertNotIn("AdminPassword_1234567890", out)
        self.assertNotIn("SCRAM-SHA-256$", out)

    def test_smoke_test_fails_if_app_users_not_denied(self):
        db = _FakeRoleDB(allow_app_users_leak=True)
        env = {
            "PGHOST": "pg-stockroom-8592e6-dk.postgres.database.azure.com",
            "PGUSER": "stockroomadmin",
            "PGPASSWORD": "AdminPassword_1234567890",
            "DB_SSLROOTCERT": "system",
            "ANALYTICS_ROLE_PASSWORD": VALID_ROLE_PASSWORD,
        }
        stderr = io.StringIO()
        with patch.object(configure_analytics_role, "psycopg", _FakeRolePsycopgModule(db)):
            with redirect_stderr(stderr):
                code = configure_analytics_role.main(env)
        self.assertEqual(code, 1)
        self.assertIn("public.app_users", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
