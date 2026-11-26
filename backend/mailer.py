"""Outbound transactional email over SMTP with strict TLS and header-safety controls.

Design:
  - Uses only the Python standard library (smtplib, ssl, email.message); no external mail SDK.
  - Disabled by default (MAIL_ENABLED=false). When disabled, invite, email-verification, and
    password-reset mail flows fail closed without opening network sockets.
  - When enabled, MAIL_PUBLIC_BASE_URL must exactly match an entry in AUTH_ALLOWED_ORIGINS
    (and use https:// whenever AUTH_COOKIE_SECURE=true) so links cannot be steered to an
    untrusted host.
  - Production deployments (AUTH_COOKIE_SECURE=true) refuse MAIL_SMTP_SECURITY=none; TLS
    certificate and hostname verification are always enforced via ssl.create_default_context().
  - Action links place single-use tokens in the URL fragment (`/#accept-invite?token=...`,
    `/#verify-email?token=...`, `/#reset-password?token=...`) so tokens are never sent in HTTP
    request lines, nginx access logs, or Referer headers.
  - Plain-text UTF-8 messages only; no HTML injection surface. Tokens and SMTP credentials are
    never logged.
"""
import logging
import os
import re
import smtplib
import ssl
import threading
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formataddr
from urllib.parse import quote

from auth import AuthService, AuthSettings, _integer, _origin

logger = logging.getLogger("uvicorn.error")

MAIL_ADDRESS_RE = re.compile(r"\A[^@\s]+@[^@\s]+\.[^@\s]+\Z")
MAIL_MAX_ADDRESS_LENGTH = 254
MAIL_SECURITY_MODES = frozenset({"starttls", "tls", "none"})
DEFAULT_PORTS = {"starttls": 587, "tls": 465, "none": 1025}


class MailDeliveryError(Exception):
    """Raised when transactional email cannot be delivered (never carries secrets or tokens)."""


@dataclass(frozen=True)
class MailSettings:
    enabled: bool
    public_base_url: str = ""
    from_address: str = ""
    from_name: str = "Stockroom"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_security: str = "starttls"
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_timeout_seconds: int = 10
    smtp_ca_file: str = ""
    invite_ttl_hours: int = 48
    email_verify_ttl_minutes: int = 30
    password_reset_ttl_minutes: int = 30


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _assert_header_safe(value: str, label: str, *, max_length: int = 200) -> str:
    cleaned = value.strip()
    if not cleaned or len(cleaned) > max_length:
        raise RuntimeError(f"{label} must be 1 to {max_length} characters")
    if _has_control_chars(cleaned):
        raise RuntimeError(f"{label} must not contain control characters")
    return cleaned


def _validate_mail_address(raw: str, label: str) -> str:
    address = raw.strip().lower()
    if (
        not address
        or len(address) > MAIL_MAX_ADDRESS_LENGTH
        or _has_control_chars(address)
        or any(ch.isspace() for ch in address)
        or any(ch in ",;<>\"\\" for ch in address)
        or not MAIL_ADDRESS_RE.match(address)
    ):
        raise RuntimeError(f"{label} must be a single valid email address")
    return address


def load_mail_settings(auth_settings: AuthSettings) -> MailSettings:
    raw_enabled = os.environ.get("MAIL_ENABLED", "false").strip().lower()
    if raw_enabled not in ("true", "false"):
        raise RuntimeError("MAIL_ENABLED must be 'true' or 'false'")
    enabled = raw_enabled == "true"

    invite_ttl_hours = _integer("AUTH_INVITE_TTL_HOURS", 48, 1, 168)
    email_verify_ttl_minutes = _integer("AUTH_EMAIL_VERIFY_TTL_MINUTES", 30, 5, 1440)
    password_reset_ttl_minutes = _integer("AUTH_PASSWORD_RESET_TTL_MINUTES", 30, 5, 120)

    if not enabled:
        return MailSettings(
            enabled=False,
            invite_ttl_hours=invite_ttl_hours,
            email_verify_ttl_minutes=email_verify_ttl_minutes,
            password_reset_ttl_minutes=password_reset_ttl_minutes,
        )

    raw_base_url = os.environ.get("MAIL_PUBLIC_BASE_URL", "").strip()
    if not raw_base_url:
        raise RuntimeError("MAIL_PUBLIC_BASE_URL is required while MAIL_ENABLED is true")
    public_base_url, _ = _origin(raw_base_url)
    if public_base_url not in auth_settings.allowed_origins:
        raise RuntimeError("MAIL_PUBLIC_BASE_URL must match one of AUTH_ALLOWED_ORIGINS")
    if auth_settings.cookie_secure and not public_base_url.startswith("https://"):
        raise RuntimeError("MAIL_PUBLIC_BASE_URL must use https:// while AUTH_COOKIE_SECURE is true")

    from_address = _validate_mail_address(os.environ.get("MAIL_FROM_ADDRESS", ""), "MAIL_FROM_ADDRESS")
    from_name = _assert_header_safe(os.environ.get("MAIL_FROM_NAME", "Stockroom"), "MAIL_FROM_NAME", max_length=100)

    smtp_host = os.environ.get("MAIL_SMTP_HOST", "").strip()
    if not smtp_host or len(smtp_host) > 253 or _has_control_chars(smtp_host) or any(ch.isspace() for ch in smtp_host):
        raise RuntimeError("MAIL_SMTP_HOST must be a valid hostname while MAIL_ENABLED is true")

    smtp_security = os.environ.get("MAIL_SMTP_SECURITY", "starttls").strip().lower()
    if smtp_security not in MAIL_SECURITY_MODES:
        raise RuntimeError("MAIL_SMTP_SECURITY must be one of: starttls, tls, none")
    if auth_settings.cookie_secure and smtp_security == "none":
        raise RuntimeError("MAIL_SMTP_SECURITY=none is not allowed while AUTH_COOKIE_SECURE is true")

    smtp_port = _integer("MAIL_SMTP_PORT", DEFAULT_PORTS[smtp_security], 1, 65535)
    smtp_timeout_seconds = _integer("MAIL_SMTP_TIMEOUT_SECONDS", 10, 2, 30)

    smtp_username = os.environ.get("MAIL_SMTP_USERNAME", "").strip()
    smtp_password = os.environ.get("MAIL_SMTP_PASSWORD", "")
    if bool(smtp_username) != bool(smtp_password):
        raise RuntimeError("MAIL_SMTP_USERNAME and MAIL_SMTP_PASSWORD must either both be set or both be empty")
    if smtp_username and _has_control_chars(smtp_username):
        raise RuntimeError("MAIL_SMTP_USERNAME must not contain control characters")
    if smtp_password and ("\r" in smtp_password or "\n" in smtp_password or "\x00" in smtp_password):
        raise RuntimeError("MAIL_SMTP_PASSWORD must not contain line breaks or NUL characters")

    smtp_ca_file = os.environ.get("MAIL_SMTP_CA_FILE", "").strip()
    if smtp_ca_file:
        if _has_control_chars(smtp_ca_file) or not os.path.isfile(smtp_ca_file):
            raise RuntimeError("MAIL_SMTP_CA_FILE must point to an existing readable CA certificate file")

    return MailSettings(
        enabled=True,
        public_base_url=public_base_url,
        from_address=from_address,
        from_name=from_name,
        smtp_host=smtp_host,
        smtp_port=smtp_port,
        smtp_security=smtp_security,
        smtp_username=smtp_username,
        smtp_password=smtp_password,
        smtp_timeout_seconds=smtp_timeout_seconds,
        smtp_ca_file=smtp_ca_file,
        invite_ttl_hours=invite_ttl_hours,
        email_verify_ttl_minutes=email_verify_ttl_minutes,
        password_reset_ttl_minutes=password_reset_ttl_minutes,
    )


class MailService:
    """Sends plain-text transactional emails for invites, email verification, and password resets."""

    def __init__(self, auth_service: AuthService):
        self._auth = auth_service
        self._settings: MailSettings | None = None
        self._lock = threading.Lock()

    @property
    def settings(self) -> MailSettings:
        if self._settings is not None:
            return self._settings
        with self._lock:
            if self._settings is None:
                self._settings = load_mail_settings(self._auth.settings)
            return self._settings

    @property
    def enabled(self) -> bool:
        return self.settings.enabled

    def start(self) -> MailSettings:
        return self.settings

    def _build_fragment_url(self, route: str, token: str) -> str:
        base = self.settings.public_base_url
        return f"{base}/#{route}?token={quote(token, safe='')}"

    def _ssl_context(self) -> ssl.SSLContext:
        cafile = self.settings.smtp_ca_file or None
        context = ssl.create_default_context(cafile=cafile)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context

    def _send_plain_text(self, *, to_email: str, subject: str, body: str) -> None:
        settings = self.settings
        if not settings.enabled:
            raise MailDeliveryError("Transactional mail is not enabled")

        try:
            recipient = _validate_mail_address(to_email, "Recipient email")
            safe_subject = _assert_header_safe(subject, "Subject", max_length=200)
        except RuntimeError:
            raise MailDeliveryError("Invalid email header value") from None

        message = EmailMessage()
        message["From"] = formataddr((settings.from_name, settings.from_address))
        message["To"] = recipient
        message["Subject"] = safe_subject
        message.set_content(body, subtype="plain", charset="utf-8")

        try:
            if settings.smtp_security == "tls":
                context = self._ssl_context()
                with smtplib.SMTP_SSL(
                    settings.smtp_host,
                    settings.smtp_port,
                    timeout=settings.smtp_timeout_seconds,
                    context=context,
                ) as client:
                    client.ehlo()
                    if settings.smtp_username:
                        client.login(settings.smtp_username, settings.smtp_password)
                    client.send_message(message)
            elif settings.smtp_security == "starttls":
                context = self._ssl_context()
                with smtplib.SMTP(
                    settings.smtp_host,
                    settings.smtp_port,
                    timeout=settings.smtp_timeout_seconds,
                ) as client:
                    client.ehlo()
                    client.starttls(context=context)
                    client.ehlo()
                    if settings.smtp_username:
                        client.login(settings.smtp_username, settings.smtp_password)
                    client.send_message(message)
            else:
                with smtplib.SMTP(
                    settings.smtp_host,
                    settings.smtp_port,
                    timeout=settings.smtp_timeout_seconds,
                ) as client:
                    client.ehlo()
                    if settings.smtp_username:
                        client.login(settings.smtp_username, settings.smtp_password)
                    client.send_message(message)
        except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
            logger.warning("Transactional mail delivery failed (%s)", type(exc).__name__)
            raise MailDeliveryError("Unable to send email right now") from None

    def send_invite(self, *, to_email: str, display_name: str, username: str, role: str, token: str) -> None:
        settings = self.settings
        link = self._build_fragment_url("accept-invite", token)
        safe_name = display_name.replace("\r", " ").replace("\n", " ").strip()
        body = (
            f"Hello {safe_name},\n\n"
            f"You have been invited to Stockroom with username '{username}' and role '{role}'.\n\n"
            f"Open the link below to set your password and activate your account:\n"
            f"{link}\n\n"
            f"This single-use invitation expires in {settings.invite_ttl_hours} hour(s).\n"
            f"If you did not expect this invitation, you can ignore this email.\n"
        )
        self._send_plain_text(
            to_email=to_email,
            subject="Your Stockroom account invitation",
            body=body,
        )

    def send_email_verification(self, *, to_email: str, display_name: str, username: str, token: str) -> None:
        settings = self.settings
        link = self._build_fragment_url("verify-email", token)
        safe_name = display_name.replace("\r", " ").replace("\n", " ").strip()
        body = (
            f"Hello {safe_name},\n\n"
            f"A request was made to verify this email address for Stockroom account '{username}'.\n\n"
            f"Open the link below to confirm your email address:\n"
            f"{link}\n\n"
            f"This single-use link expires in {settings.email_verify_ttl_minutes} minute(s).\n"
            f"If you did not request this, you can ignore this email.\n"
        )
        self._send_plain_text(
            to_email=to_email,
            subject="Verify your Stockroom email address",
            body=body,
        )

    def send_password_reset(self, *, to_email: str, display_name: str, username: str, token: str) -> None:
        settings = self.settings
        link = self._build_fragment_url("reset-password", token)
        safe_name = display_name.replace("\r", " ").replace("\n", " ").strip()
        body = (
            f"Hello {safe_name},\n\n"
            f"A password reset was requested for your Stockroom account ('{username}').\n\n"
            f"Open the link below to choose a new password:\n"
            f"{link}\n\n"
            f"This single-use link expires in {settings.password_reset_ttl_minutes} minute(s).\n"
            f"Completing a password reset signs out all active Stockroom sessions.\n"
            f"If you did not request this, you can ignore this email.\n"
        )
        self._send_plain_text(
            to_email=to_email,
            subject="Reset your Stockroom password",
            body=body,
        )
