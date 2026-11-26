"""Focused security and transport regression tests for backend/mailer.py."""
import datetime
import email
import ipaddress
import os
import socket
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from auth import AuthService, AuthSettings
from mailer import MailDeliveryError, MailService, load_mail_settings


def _generate_localhost_cert(directory: str) -> tuple[str, str]:
    """Create a self-signed certificate valid for 127.0.0.1 and localhost for TLS SMTP tests."""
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
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            ]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = os.path.join(directory, "smtp.crt")
    key_path = os.path.join(directory, "smtp.key")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
    return cert_path, key_path


class _TinySmtpServer:
    """Minimal synthetic SMTP server supporting plain, STARTTLS, and implicit TLS."""

    def __init__(self, *, mode: str = "none", cert_path: str | None = None, key_path: str | None = None, fail_data: bool = False):
        self.mode = mode
        self.fail_data = fail_data
        self.messages: list[dict] = []
        self.used_tls = False
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._ssl_ctx = None
        if mode in ("starttls", "tls"):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
            self._ssl_ctx = ctx
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self._handle(conn)
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def _handle(self, raw_conn: socket.socket):
        raw_conn.settimeout(5.0)
        conn_tls = self.mode == "tls"
        conn = self._ssl_ctx.wrap_socket(raw_conn, server_side=True) if conn_tls else raw_conn
        if conn_tls:
            self.used_tls = True
        rfile = conn.makefile("rb")
        wfile = conn.makefile("wb")

        def send(line: str):
            wfile.write((line + "\r\n").encode("ascii"))
            wfile.flush()

        send("220 localhost ESMTP synthetic")
        mail_from = ""
        rcpt_to: list[str] = []
        while True:
            raw = rfile.readline(4096)
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").strip()
            upper = line.upper()
            if upper.startswith("EHLO") or upper.startswith("HELO"):
                if self.mode == "starttls" and not conn_tls:
                    send("250-localhost")
                    send("250 STARTTLS")
                else:
                    send("250-localhost")
                    send("250 AUTH PLAIN")
            elif upper == "STARTTLS" and self.mode == "starttls" and not conn_tls:
                send("220 Ready to start TLS")
                rfile.close()
                wfile.close()
                conn = self._ssl_ctx.wrap_socket(conn, server_side=True)
                conn_tls = True
                self.used_tls = True
                rfile = conn.makefile("rb")
                wfile = conn.makefile("wb")
            elif upper.startswith("AUTH"):
                send("235 Authentication succeeded")
            elif upper.startswith("MAIL FROM:"):
                mail_from = line[10:].strip()
                send("250 OK")
            elif upper.startswith("RCPT TO:"):
                rcpt_to.append(line[8:].strip())
                send("250 OK")
            elif upper == "DATA":
                if self.fail_data:
                    send("451 Temporary failure")
                    continue
                send("354 End data with <CR><LF>.<CR><LF>")
                data_lines = []
                while True:
                    chunk = rfile.readline(65536)
                    if not chunk:
                        break
                    if chunk in (b".\r\n", b".\n"):
                        break
                    data_lines.append(chunk.decode("utf-8", errors="replace"))
                self.messages.append({"from": mail_from, "to": rcpt_to, "raw": "".join(data_lines)})
                mail_from = ""
                rcpt_to = []
                send("250 Queued")
            elif upper == "QUIT":
                send("221 Bye")
                break
            else:
                send("250 OK")

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


class MailConfigTests(unittest.TestCase):
    def setUp(self):
        self.secure_auth = AuthSettings(
            cookie_secure=True,
            cookie_name="__Host-stockroom_session",
            allowed_origins=frozenset({"https://stockroom.example.com"}),
            idle_seconds=7200,
            absolute_seconds=43200,
        )
        self.local_auth = AuthSettings(
            cookie_secure=False,
            cookie_name="stockroom_session",
            allowed_origins=frozenset({"http://127.0.0.1:3100", "http://localhost:3100"}),
            idle_seconds=7200,
            absolute_seconds=43200,
        )

    def test_disabled_by_default(self):
        with patch.dict(os.environ, {}, clear=True):
            settings = load_mail_settings(self.secure_auth)
        self.assertFalse(settings.enabled)
        self.assertEqual(settings.invite_ttl_hours, 48)
        self.assertEqual(settings.email_verify_ttl_minutes, 30)
        self.assertEqual(settings.password_reset_ttl_minutes, 30)

    def test_production_refuses_plaintext_smtp(self):
        env = {
            "MAIL_ENABLED": "true",
            "MAIL_PUBLIC_BASE_URL": "https://stockroom.example.com",
            "MAIL_FROM_ADDRESS": "no-reply@example.com",
            "MAIL_SMTP_HOST": "smtp.example.com",
            "MAIL_SMTP_SECURITY": "none",
        }
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaisesRegex(RuntimeError, "MAIL_SMTP_SECURITY=none is not allowed"):
                load_mail_settings(self.secure_auth)

    def test_public_base_url_must_be_in_allowed_origins(self):
        env = {
            "MAIL_ENABLED": "true",
            "MAIL_PUBLIC_BASE_URL": "https://evil.example.com",
            "MAIL_FROM_ADDRESS": "no-reply@example.com",
            "MAIL_SMTP_HOST": "smtp.example.com",
            "MAIL_SMTP_SECURITY": "starttls",
        }
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaisesRegex(RuntimeError, "AUTH_ALLOWED_ORIGINS"):
                load_mail_settings(self.secure_auth)

    def test_half_configured_smtp_auth_rejected(self):
        env = {
            "MAIL_ENABLED": "true",
            "MAIL_PUBLIC_BASE_URL": "https://stockroom.example.com",
            "MAIL_FROM_ADDRESS": "no-reply@example.com",
            "MAIL_SMTP_HOST": "smtp.example.com",
            "MAIL_SMTP_SECURITY": "starttls",
            "MAIL_SMTP_USERNAME": "smtp-user",
        }
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaisesRegex(RuntimeError, "both be set or both be empty"):
                load_mail_settings(self.secure_auth)

    def test_header_injection_in_from_name_rejected(self):
        env = {
            "MAIL_ENABLED": "true",
            "MAIL_PUBLIC_BASE_URL": "https://stockroom.example.com",
            "MAIL_FROM_ADDRESS": "no-reply@example.com",
            "MAIL_FROM_NAME": "Stockroom\r\nBcc: attacker@example.com",
            "MAIL_SMTP_HOST": "smtp.example.com",
            "MAIL_SMTP_SECURITY": "starttls",
        }
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaisesRegex(RuntimeError, "control characters"):
                load_mail_settings(self.secure_auth)


class MailTransportTests(unittest.TestCase):
    def _make_service(self, env: dict[str, str]) -> MailService:
        auth = AuthService(connect=lambda: None)
        with patch.dict(os.environ, env, clear=True):
            auth.start()
            mailer = MailService(auth)
            mailer.start()
        return mailer

    def test_starttls_delivery_and_fragment_links(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path, key_path = _generate_localhost_cert(tmpdir)
            server = _TinySmtpServer(mode="starttls", cert_path=cert_path, key_path=key_path)
            try:
                env = {
                    "AUTH_COOKIE_SECURE": "true",
                    "AUTH_ALLOWED_ORIGINS": "https://stockroom.example.com",
                    "MAIL_ENABLED": "true",
                    "MAIL_PUBLIC_BASE_URL": "https://stockroom.example.com",
                    "MAIL_FROM_ADDRESS": "no-reply@example.com",
                    "MAIL_FROM_NAME": "Stockroom Ops",
                    "MAIL_SMTP_HOST": "127.0.0.1",
                    "MAIL_SMTP_PORT": str(server.port),
                    "MAIL_SMTP_SECURITY": "starttls",
                    "MAIL_SMTP_CA_FILE": cert_path,
                }
                mailer = self._make_service(env)
                mailer.send_invite(
                    to_email="new.user@example.com",
                    display_name="New User",
                    username="new.user",
                    role="viewer",
                    token="tok-invite-123",
                )
                mailer.send_email_verification(
                    to_email="old.user@example.com",
                    display_name="Old User",
                    username="old.user",
                    token="tok-verify-456",
                )
                mailer.send_password_reset(
                    to_email="reset.user@example.com",
                    display_name="Reset User",
                    username="reset.user",
                    token="tok-reset-789",
                )
                self.assertTrue(server.used_tls)
                self.assertEqual(len(server.messages), 3)
                decoded = [
                    email.message_from_string(m["raw"]).get_payload(decode=True).decode("utf-8")
                    for m in server.messages
                ]
                self.assertIn("https://stockroom.example.com/#accept-invite?token=tok-invite-123", decoded[0])
                self.assertIn("https://stockroom.example.com/#verify-email?token=tok-verify-456", decoded[1])
                self.assertIn("https://stockroom.example.com/#reset-password?token=tok-reset-789", decoded[2])
                self.assertIn("Content-Type: text/plain; charset=\"utf-8\"", server.messages[0]["raw"])
            finally:
                server.close()

    def test_implicit_tls_delivery_and_cert_verification(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path, key_path = _generate_localhost_cert(tmpdir)
            server = _TinySmtpServer(mode="tls", cert_path=cert_path, key_path=key_path)
            try:
                env = {
                    "AUTH_COOKIE_SECURE": "true",
                    "AUTH_ALLOWED_ORIGINS": "https://stockroom.example.com",
                    "MAIL_ENABLED": "true",
                    "MAIL_PUBLIC_BASE_URL": "https://stockroom.example.com",
                    "MAIL_FROM_ADDRESS": "no-reply@example.com",
                    "MAIL_SMTP_HOST": "localhost",
                    "MAIL_SMTP_PORT": str(server.port),
                    "MAIL_SMTP_SECURITY": "tls",
                    "MAIL_SMTP_CA_FILE": cert_path,
                }
                mailer = self._make_service(env)
                mailer.send_password_reset(
                    to_email="alice@example.com",
                    display_name="Alice",
                    username="alice",
                    token="tls-token-1",
                )
                self.assertTrue(server.used_tls)
                self.assertEqual(len(server.messages), 1)

                # Without trusting the self-signed cert, TLS verification must fail closed.
                env_untrusted = dict(env)
                del env_untrusted["MAIL_SMTP_CA_FILE"]
                untrusted_mailer = self._make_service(env_untrusted)
                with self.assertRaises(MailDeliveryError) as ctx:
                    untrusted_mailer.send_password_reset(
                        to_email="alice@example.com",
                        display_name="Alice",
                        username="alice",
                        token="super-secret-token-value",
                    )
                self.assertNotIn("super-secret-token-value", str(ctx.exception))
            finally:
                server.close()

    def test_header_injection_and_smtp_failure_fail_closed(self):
        server = _TinySmtpServer(mode="none", fail_data=True)
        try:
            env = {
                "AUTH_COOKIE_SECURE": "false",
                "AUTH_ALLOWED_ORIGINS": "http://127.0.0.1:3100",
                "MAIL_ENABLED": "true",
                "MAIL_PUBLIC_BASE_URL": "http://127.0.0.1:3100",
                "MAIL_FROM_ADDRESS": "no-reply@example.com",
                "MAIL_SMTP_HOST": "127.0.0.1",
                "MAIL_SMTP_PORT": str(server.port),
                "MAIL_SMTP_SECURITY": "none",
            }
            mailer = self._make_service(env)
            with self.assertRaises(MailDeliveryError):
                mailer.send_password_reset(
                    to_email="victim@example.com\r\nBcc: spy@example.com",
                    display_name="Victim",
                    username="victim",
                    token="secret-tok-1",
                )
            with self.assertRaises(MailDeliveryError) as ctx:
                mailer.send_password_reset(
                    to_email="victim@example.com",
                    display_name="Victim",
                    username="victim",
                    token="secret-tok-2",
                )
            self.assertNotIn("secret-tok-2", str(ctx.exception))
        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()
