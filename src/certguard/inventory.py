"""Read-only public certificate inventory for PEM, DER, PKCS#12 and JKS."""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from datetime import datetime, timezone
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import pkcs12

from .core import CheckResult, EXIT_CODES, Thresholds, evaluate_dates

MAX_BYTES = 16 * 1024 * 1024
PEM_PATTERN = re.compile(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


@dataclass(frozen=True)
class InventoryFile:
    path: Path
    name: str | None = None
    format: Literal["auto", "pem", "der", "pkcs12", "jks"] = "auto"
    password_env: str | None = None

    def __post_init__(self):
        if self.format not in {"auto", "pem", "der", "pkcs12", "jks"}:
            raise ValueError("unsupported inventory format")

    @property
    def label(self) -> str:
        return self.name or str(self.path)


def certificate_details(cert: x509.Certificate, thresholds: Thresholds) -> dict:
    result = evaluate_dates("certificate", "file", cert.not_valid_before_utc,
                            cert.not_valid_after_utc, thresholds)
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [str(v.value) for v in sans if isinstance(v, (x509.DNSName, x509.IPAddress))]
    except x509.ExtensionNotFound:
        names = []
    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        is_ca = False
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "serial": format(cert.serial_number, "x"),
        "not_before": result.not_before, "not_after": result.not_after,
        "remaining_days": result.remaining_days, "status": result.status,
        "dns_ip_names": names, "is_ca": is_ca,
    }


def _password(source: InventoryFile) -> bytes | None:
    if not source.password_env:
        return None
    value = os.environ.get(source.password_env)
    if value is None:
        raise ValueError(f"Environment variable {source.password_env!r} is unset")
    return value.encode()


def read_certificates(source: InventoryFile, timeout: float) -> list[x509.Certificate]:
    with source.path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("inventory file exceeds 16 MiB")
    fmt = source.format
    if fmt == "auto":
        fmt = {".jks": "jks", ".p12": "pkcs12", ".pfx": "pkcs12",
               ".pkcs12": "pkcs12", ".der": "der"}.get(source.path.suffix.lower(),
               "pem" if b"-----BEGIN CERTIFICATE-----" in data else "der")
    if fmt == "pem":
        return x509.load_pem_x509_certificates(data)
    if fmt == "der":
        return [x509.load_der_x509_certificate(data)]
    if fmt == "pkcs12":
        _, cert, chain = pkcs12.load_key_and_certificates(data, _password(source))
        return ([cert] if cert else []) + (chain or [])
    if fmt == "jks":
        # keytool emits only public certificates; password value never appears in argv.
        if not source.password_env or _password(source) is None:
            raise ValueError("JKS requires password_env for noninteractive inspection")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", source.password_env):
            raise ValueError("invalid password_env variable name")
        completed = subprocess.run(
            ["keytool", "-list", "-rfc", "-storetype", "JKS", "-keystore",
             str(source.path.resolve()), "-storepass:env", source.password_env],
            capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL, check=False,
        )
        if completed.returncode:
            raise ValueError("keytool could not inspect JKS (check format and password)")
        return [x509.load_pem_x509_certificate(pem) for pem in PEM_PATTERN.findall(completed.stdout)]
    raise ValueError("unsupported certificate format")


def check_inventory(source: InventoryFile, thresholds: Thresholds, timeout: float = 5) -> CheckResult:
    now = datetime.now(timezone.utc).isoformat()
    try:
        certificates = read_certificates(source, timeout)
        if not certificates:
            raise ValueError("no public certificates found")
        # De-duplicate repeated certificates in a truststore/bundle.
        details = list({c.fingerprint(hashes.SHA256()): certificate_details(c, thresholds)
                        for c in certificates}.values())
        worst = max(details, key=lambda d: (EXIT_CODES[d["status"]], -d["remaining_days"]))
        return CheckResult(source.label, "file", worst["status"],
                           f"{len(details)} unique certificate(s); worst status: {worst['status']}",
                           now, worst["not_before"], worst["not_after"],
                           worst["remaining_days"], certificates=details)
    except FileNotFoundError:
        message = "Inventory file or keytool executable not found"
    except (ValueError, OSError, subprocess.TimeoutExpired, TypeError) as exc:
        message = str(exc)
    return CheckResult(source.label, "file", "error", message, now)
