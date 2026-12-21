"""TLS and PEM expiry checks. Network checks always verify peer identity."""
from __future__ import annotations

import os
import socket
import ssl
import subprocess
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

Status = Literal["ok", "warning", "critical", "error"]
EXIT_CODES: dict[Status, int] = {"ok": 0, "warning": 1, "critical": 2, "error": 3}


@dataclass(frozen=True)
class Thresholds:
    warning_days: int = 30
    critical_days: int = 7

    def __post_init__(self) -> None:
        if type(self.warning_days) is not int or type(self.critical_days) is not int:
            raise ValueError("thresholds must be integers")
        if not 0 <= self.critical_days <= self.warning_days <= 3650:
            raise ValueError("thresholds must satisfy 0 <= critical <= warning <= 3650")


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int = 443
    name: str | None = None
    ca_file: Path | None = None
    client_cert: Path | None = None
    client_key: Path | None = None
    password_env: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not self.host or any(c.isspace() for c in self.host):
            raise ValueError("host must be a nonempty DNS name or IP address")
        if "://" in self.host or "/" in self.host or "[" in self.host or "]" in self.host:
            raise ValueError("give a hostname or IP address, not a URL")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("port must be an integer between 1 and 65535")
        if self.client_key is not None and self.client_cert is None:
            raise ValueError("client_key requires client_cert")
        if self.password_env is not None and self.client_cert is None:
            raise ValueError("password_env requires client_cert")

    @property
    def label(self) -> str:
        return self.name or (f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}")


@dataclass(frozen=True)
class CertificateFile:
    path: Path
    name: str | None = None

    @property
    def label(self) -> str:
        return self.name or str(self.path)


@dataclass(frozen=True)
class CheckResult:
    name: str
    kind: Literal["endpoint", "file"]
    status: Status
    message: str
    checked_at: str
    not_before: str | None = None
    not_after: str | None = None
    remaining_days: float | None = None
    tls_version: str | None = None
    certificates: list[dict] | None = None


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _date(value: str) -> datetime:
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), timezone.utc)


def evaluate_dates(
    name: str,
    kind: Literal["endpoint", "file"],
    not_before: datetime,
    not_after: datetime,
    thresholds: Thresholds,
    *,
    now: datetime | None = None,
    tls_version: str | None = None,
) -> CheckResult:
    now = now or _utcnow()
    days = (not_after - now).total_seconds() / 86400
    status: Status
    if not_before > not_after:
        status, message = "error", "Invalid certificate validity interval"
    elif now < not_before:
        status, message = "critical", "Certificate is not yet valid"
    elif days <= 0:
        status, message = "critical", "Certificate has expired"
    elif days <= thresholds.critical_days:
        status, message = "critical", "Certificate expires within the critical threshold"
    elif days <= thresholds.warning_days:
        status, message = "warning", "Certificate expires within the warning threshold"
    else:
        status, message = "ok", "Certificate is outside expiry thresholds"
    return CheckResult(
        name, kind, status, message, now.isoformat(), not_before.isoformat(),
        not_after.isoformat(), round(days, 4), tls_version
    )


def check_endpoint(endpoint: Endpoint, thresholds: Thresholds, timeout: float = 5.0) -> CheckResult:
    """Connect using system trust (or an explicit CA), without an insecure fallback."""
    try:
        context = ssl.create_default_context(cafile=str(endpoint.ca_file) if endpoint.ca_file else None)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if endpoint.client_cert:
            password = None
            if endpoint.password_env:
                password = os.environ.get(endpoint.password_env)
                if password is None:
                    raise ValueError(f"Environment variable {endpoint.password_env!r} is unset")
            # Empty callback avoids OpenSSL's interactive passphrase prompt.
            context.load_cert_chain(
                str(endpoint.client_cert),
                str(endpoint.client_key) if endpoint.client_key else None,
                password=password if password is not None else (lambda: ""),
            )
        with socket.create_connection((endpoint.host, endpoint.port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=endpoint.host) as secure:
                cert = secure.getpeercert()
                if not cert:
                    raise ValueError("Peer did not provide a verified certificate")
                result = evaluate_dates(
                    endpoint.label, "endpoint", _date(cert["notBefore"]), _date(cert["notAfter"]),
                    thresholds, tls_version=secure.version(),
                )
                # Python 3.13+ exposes the validated chain; earlier versions expose the leaf.
                from cryptography import x509
                from .inventory import certificate_details
                get_chain = getattr(secure, "get_verified_chain", None)
                ders = get_chain() if get_chain else [secure.getpeercert(binary_form=True)]
                details = [certificate_details(x509.load_der_x509_certificate(der), thresholds) for der in ders]
                if details:
                    worst = max(details, key=lambda d: (EXIT_CODES[d["status"]], -d["remaining_days"]))
                    if EXIT_CODES[worst["status"]] > EXIT_CODES[result.status]:
                        result = replace(result, status=worst["status"],
                            message="A verified chain certificate is within expiry thresholds",
                            not_before=worst["not_before"], not_after=worst["not_after"],
                            remaining_days=worst["remaining_days"])
                return replace(result, certificates=details)

    except ssl.SSLCertVerificationError as exc:
        # OpenSSL verification codes 9 and 10 refer to not-yet-valid and expired certs;
        # the failing cert may be a chain member, so don't infer leaf metadata here.
        status: Status = "critical" if exc.verify_code in (9, 10) else "error"
        return CheckResult(endpoint.label, "endpoint", status,
                           f"TLS verification failed: {exc.verify_message}", _utcnow().isoformat())
    except (OSError, ValueError, KeyError, OverflowError) as exc:
        return CheckResult(endpoint.label, "endpoint", "error", str(exc), _utcnow().isoformat())


def check_file(certificate: CertificateFile, thresholds: Thresholds, timeout: float = 5.0) -> CheckResult:
    """Read validity dates of the first PEM certificate using the optional OpenSSL CLI."""
    try:
        env = {**os.environ, "LC_ALL": "C"}
        completed = subprocess.run(
            ["openssl", "x509", "-in", str(certificate.path.resolve()), "-noout", "-startdate", "-enddate"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, check=False, env=env, stdin=subprocess.DEVNULL,
        )
        if completed.returncode:
            raise ValueError(completed.stderr.strip() or "OpenSSL could not read the certificate")
        fields = dict(line.split("=", 1) for line in completed.stdout.splitlines() if "=" in line)
        return evaluate_dates(certificate.label, "file", _date(fields["notBefore"]),
                              _date(fields["notAfter"]), thresholds)
    except FileNotFoundError:
        message = "OpenSSL executable not found: install OpenSSL to inspect PEM files"
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired, OverflowError) as exc:
        message = str(exc)
    return CheckResult(certificate.label, "file", "error", message, _utcnow().isoformat())
