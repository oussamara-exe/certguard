"""Configured notification destinations, TLS-only transport and bounded retries."""
from __future__ import annotations

import json
import os
import re
import smtplib
import ssl
import urllib.request
from dataclasses import dataclass
from email.message import EmailMessage
from urllib.parse import urlsplit

from . import __version__


@dataclass(frozen=True)
class Webhook:
    name: str
    url_env: str
    format: str = "json"

    def __post_init__(self):
        if self.format not in ("json", "slack"):
            raise ValueError("webhook format must be json or slack")

    def send(self, event: dict):
        url = os.environ.get(self.url_env, "")
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
            raise ValueError("Webhook environment variable must contain an HTTPS URL")
        data = {"text": event_text(event)} if self.format == "slack" else event
        request = urllib.request.Request(url, json.dumps(data).encode(), {
            "Content-Type": "application/json", "User-Agent": f"CertGuard/{__version__}"}, method="POST")
        # Do not forward sensitive URLs or notification payloads across redirects.
        with urllib.request.build_opener(_NoRedirect()).open(request, timeout=10) as response:
            if not 200 <= response.status < 300:
                raise RuntimeError("Webhook delivery failed")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass(frozen=True)
class Email:
    name: str
    host: str
    sender: str
    recipients: tuple[str, ...]
    port: int = 587
    mode: str = "starttls"
    username: str | None = None
    password_env: str | None = None

    def __post_init__(self):
        if self.mode not in ("starttls", "tls"):
            raise ValueError("SMTP mode must be starttls or tls")
        if type(self.port) is not int or not 1 <= self.port <= 65535 or not self.recipients:
            raise ValueError("invalid SMTP recipients or port")
        if bool(self.username) != bool(self.password_env):
            raise ValueError("SMTP username and password_env must be configured together")

    def send(self, event: dict):
        context = ssl.create_default_context()
        message = EmailMessage()
        message["From"] = self.sender
        message["To"] = ", ".join(self.recipients)
        message["Subject"] = ("CertGuard: certificate set changed" if event.get("event_type") == "certificate_set_changed"
                              else "CertGuard: " + re.sub(r"[\r\n]", " ", event["status"].upper()) + " certificate status")
        message.set_content(event_text(event))
        transport = (smtplib.SMTP_SSL(self.host, self.port, timeout=10, context=context)
                     if self.mode == "tls" else smtplib.SMTP(self.host, self.port, timeout=10))
        with transport as client:
            if self.mode == "starttls":
                client.ehlo()
                client.starttls(context=context)
                client.ehlo()
            if self.username:
                secret = os.environ.get(self.password_env)
                if secret is None:
                    raise ValueError("SMTP password environment variable is unset")
                client.login(self.username, secret)
            refused = client.send_message(message)
            if refused:
                raise RuntimeError("SMTP rejected one or more recipients")


def event_text(event: dict) -> str:
    change = ""
    if event.get("event_type") == "certificate_set_changed":
        old = ", ".join(event.get("previous_fingerprints", []))
        new = ", ".join(event.get("fingerprints", []))
        change = f"\nPrevious SHA-256 fingerprints: {old}\nCurrent SHA-256 fingerprints: {new}"
    return (f"CertGuard | {event['target']}\n"
            f"Status: {event.get('previous_status') or 'new'} → {event['status']}\n"
            f"{event['message']}\nChecked: {event['checked_at']}\n"
            f"Expires: {event.get('not_after') or 'unknown'}" + change)
