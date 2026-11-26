"""Synthetic STARTTLS SMTP capture server for the disposable test stack only.

Generates an ephemeral self-signed X.509 certificate for the internal service hostname
(default: ``mail``), publishes only the public CA certificate PEM into the shared read-only
volume (``TEST_MAIL_CA_PATH``), refuses SMTP transactions until STARTTLS is negotiated, and
exposes an internal-only HTTP capture API on port 8025 for ``verify_accounts.py``.
"""
import datetime
import email
from email import policy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import socket
import ssl
import tempfile
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

SMTP_PORT = int(os.environ.get("TEST_MAIL_SMTP_PORT", "587"))
HTTP_PORT = int(os.environ.get("TEST_MAIL_HTTP_PORT", "8025"))
MAIL_HOSTNAME = os.environ.get("TEST_MAIL_HOSTNAME", "mail").strip() or "mail"
CA_CERT_PATH = os.environ.get("TEST_MAIL_CA_PATH", "/mail-tls/ca.pem").strip()

_messages_lock = threading.Lock()
_messages: list[dict] = []
_next_id = 1


def _generate_tls_material(hostname: str, ca_cert_path: str) -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(hostname)]),
            critical=False,
        )
        .sign(private_key=key, algorithm=hashes.SHA256())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    ca_dir = os.path.dirname(ca_cert_path)
    if ca_dir:
        os.makedirs(ca_dir, exist_ok=True)
    tmp_cert = ca_cert_path + ".tmp"
    with open(tmp_cert, "wb") as handle:
        handle.write(cert_pem)
    os.chmod(tmp_cert, 0o644)
    os.replace(tmp_cert, ca_cert_path)

    key_fd, key_path = tempfile.mkstemp(prefix="mail-server-", suffix=".key")
    try:
        os.chmod(key_path, 0o600)
        with os.fdopen(key_fd, "wb") as handle:
            handle.write(key_pem)
    except Exception:
        os.unlink(key_path)
        raise

    return ca_cert_path, key_path


def _extract_text_body(raw_bytes: bytes) -> tuple[str, str, str, str]:
    parsed = email.message_from_bytes(raw_bytes, policy=policy.default)
    subject = str(parsed.get("Subject", ""))
    to_header = str(parsed.get("To", ""))
    from_header = str(parsed.get("From", ""))
    if parsed.is_multipart():
        parts = []
        for part in parsed.walk():
            if part.get_content_type() == "text/plain":
                payload = part.get_payload(decode=True)
                if payload is not None:
                    parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
        body_text = "\n".join(parts)
    else:
        payload = parsed.get_payload(decode=True)
        if payload is not None:
            body_text = payload.decode(parsed.get_content_charset() or "utf-8", errors="replace")
        else:
            body_text = str(parsed.get_payload() or "")
    return subject, to_header, from_header, body_text


def _store_message(mail_from: str, rcpt_to: list[str], raw_bytes: bytes, tls_version: str) -> None:
    global _next_id
    subject, to_header, from_header, body_text = _extract_text_body(raw_bytes)
    with _messages_lock:
        entry = {
            "id": _next_id,
            "mail_from": mail_from,
            "rcpt_to": list(rcpt_to),
            "subject": subject,
            "to": to_header,
            "from": from_header,
            "body_text": body_text,
            "tls_version": tls_version,
            "received_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        _next_id += 1
        _messages.append(entry)


def _extract_angle_address(arg: str) -> str:
    text = arg.strip()
    if "<" in text and ">" in text:
        return text.split("<", 1)[1].split(">", 1)[0].strip()
    return text.split()[0].strip() if text else ""


class _LineReader:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.buf = bytearray()

    def readline(self, max_len: int = 65536) -> bytes:
        while True:
            idx = self.buf.find(b"\n")
            if idx != -1:
                line = bytes(self.buf[: idx + 1])
                del self.buf[: idx + 1]
                return line
            if len(self.buf) >= max_len:
                raise ValueError("Line too long")
            chunk = self.sock.recv(4096)
            if not chunk:
                if self.buf:
                    line = bytes(self.buf)
                    self.buf.clear()
                    return line
                return b""
            self.buf.extend(chunk)


def _handle_smtp_client(conn: socket.socket, ssl_context: ssl.SSLContext) -> None:
    tls_active = False
    tls_version = ""
    mail_from = ""
    rcpt_to: list[str] = []
    try:
        conn.settimeout(30)
        reader = _LineReader(conn)
        conn.sendall(f"220 {MAIL_HOSTNAME} ESMTP Stockroom Test Mailer\r\n".encode("ascii"))

        while True:
            raw_line = reader.readline()
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            parts = line.split(" ", 1)
            cmd = parts[0].upper()
            arg = parts[1] if len(parts) > 1 else ""

            if cmd == "EHLO":
                caps = [f"250-{MAIL_HOSTNAME}", "250-SIZE 1048576", "250-8BITMIME"]
                if not tls_active:
                    caps.append("250 STARTTLS")
                else:
                    caps[-1] = "250 8BITMIME"
                conn.sendall(("\r\n".join(caps) + "\r\n").encode("ascii"))
            elif cmd == "HELO":
                conn.sendall(f"250 {MAIL_HOSTNAME}\r\n".encode("ascii"))
            elif cmd == "STARTTLS":
                if tls_active:
                    conn.sendall(b"503 TLS already active\r\n")
                    continue
                conn.sendall(b"220 Ready to start TLS\r\n")
                conn = ssl_context.wrap_socket(conn, server_side=True)
                conn.settimeout(30)
                reader = _LineReader(conn)
                tls_active = True
                tls_version = conn.version() or "TLS"
                mail_from = ""
                rcpt_to = []
            elif cmd == "NOOP":
                conn.sendall(b"250 OK\r\n")
            elif cmd == "RSET":
                mail_from = ""
                rcpt_to = []
                conn.sendall(b"250 OK\r\n")
            elif cmd == "QUIT":
                conn.sendall(b"221 Bye\r\n")
                break
            elif cmd == "MAIL":
                if not tls_active:
                    conn.sendall(b"530 Must issue a STARTTLS command first\r\n")
                    continue
                upper_arg = arg.upper()
                if not upper_arg.startswith("FROM:"):
                    conn.sendall(b"501 Syntax: MAIL FROM:<address>\r\n")
                    continue
                mail_from = _extract_angle_address(arg[5:])
                rcpt_to = []
                conn.sendall(b"250 OK\r\n")
            elif cmd == "RCPT":
                if not tls_active:
                    conn.sendall(b"530 Must issue a STARTTLS command first\r\n")
                    continue
                upper_arg = arg.upper()
                if not upper_arg.startswith("TO:"):
                    conn.sendall(b"501 Syntax: RCPT TO:<address>\r\n")
                    continue
                rcpt_to.append(_extract_angle_address(arg[3:]))
                conn.sendall(b"250 OK\r\n")
            elif cmd == "DATA":
                if not tls_active:
                    conn.sendall(b"530 Must issue a STARTTLS command first\r\n")
                    continue
                if not mail_from or not rcpt_to:
                    conn.sendall(b"503 Need MAIL and RCPT first\r\n")
                    continue
                conn.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                data_lines: list[bytes] = []
                while True:
                    data_line = reader.readline(max_len=1048576)
                    if not data_line:
                        return
                    if data_line in (b".\r\n", b".\n"):
                        break
                    if data_line.startswith(b".."):
                        data_line = data_line[1:]
                    data_lines.append(data_line)
                _store_message(mail_from, rcpt_to, b"".join(data_lines), tls_version)
                mail_from = ""
                rcpt_to = []
                conn.sendall(b"250 OK queued\r\n")
            else:
                conn.sendall(b"502 Command not implemented\r\n")
    except (OSError, ssl.SSLError, ValueError):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _serve_smtp(ssl_context: ssl.SSLContext) -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", SMTP_PORT))
    server.listen(32)
    while True:
        client, _addr = server.accept()
        thread = threading.Thread(target=_handle_smtp_client, args=(client, ssl_context), daemon=True)
        thread.start()


class _CaptureHttpHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            ready = os.path.isfile(CA_CERT_PATH)
            with _messages_lock:
                count = len(_messages)
            self._send_json(200 if ready else 503, {"status": "ok" if ready else "starting", "tls": ready, "messages": count})
            return
        if self.path == "/messages":
            with _messages_lock:
                snapshot = list(_messages)
            self._send_json(200, {"messages": snapshot})
            return
        self._send_json(404, {"detail": "Not found"})

    def do_DELETE(self) -> None:  # noqa: N802
        if self.path == "/messages":
            with _messages_lock:
                cleared = len(_messages)
                _messages.clear()
            self._send_json(200, {"cleared": cleared})
            return
        self._send_json(404, {"detail": "Not found"})


def main() -> None:
    cert_path, key_path = _generate_tls_material(MAIL_HOSTNAME, CA_CERT_PATH)
    ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
    ssl_context.load_cert_chain(certfile=cert_path, keyfile=key_path)

    smtp_thread = threading.Thread(target=_serve_smtp, args=(ssl_context,), daemon=True)
    smtp_thread.start()

    httpd = ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), _CaptureHttpHandler)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
