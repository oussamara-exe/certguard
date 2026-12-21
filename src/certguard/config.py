"""Strict TOML configuration with paths resolved relative to the configuration file."""
from __future__ import annotations

import math
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .core import CertificateFile, Endpoint, Thresholds
from .inventory import InventoryFile


@dataclass(frozen=True)
class ScanConfig:
    thresholds: Thresholds
    timeout: float
    workers: int
    targets: tuple[Endpoint | CertificateFile | InventoryFile, ...]


def validate_timeout(value: Any) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 300:
        raise ValueError("timeout must be a finite number in (0, 300]")
    return float(value)


def validate_workers(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= 32:
        raise ValueError("workers must be an integer between 1 and 32")
    return value


def _keys(obj: dict, allowed: set[str], label: str) -> None:
    if not isinstance(obj, dict):
        raise ValueError(f"{label} must be a table")
    unknown = set(obj) - allowed
    if unknown:
        raise ValueError(f"Unknown {label} keys: {', '.join(sorted(unknown))}")


def _string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a nonempty string")
    return value


def load_config(path: Path) -> ScanConfig:
    with path.open("rb") as stream:
        data = tomllib.load(stream)
    _keys(data, {"warning_days", "critical_days", "timeout", "workers", "endpoint", "certificate", "inventory", "monitor", "notifications"}, "config")
    thresholds = Thresholds(data.get("warning_days", 30), data.get("critical_days", 7))
    timeout = validate_timeout(data.get("timeout", 5))
    workers = validate_workers(data.get("workers", 8))
    base = path.resolve().parent
    targets: list[Endpoint | CertificateFile | InventoryFile] = []
    for item in ("endpoint", "certificate", "inventory"):
        entries = data.get(item, [])
        if not isinstance(entries, list):
            raise ValueError(f"[[{item}]] must be an array of tables")
        for entry in entries:
            allowed = ({"name", "host", "port", "ca_file", "client_cert", "client_key", "password_env"}
                       if item == "endpoint" else ({"name", "path", "format", "password_env"} if item == "inventory" else {"name", "path"}))
            _keys(entry, allowed, item)
            name = _string(entry["name"], "name") if "name" in entry else None
            if item == "endpoint":
                kwargs = {key: base / _string(entry[key], key) for key in
                          ("ca_file", "client_cert", "client_key") if key in entry}
                if "password_env" in entry:
                    kwargs["password_env"] = _string(entry["password_env"], "password_env")
                targets.append(Endpoint(_string(entry.get("host"), "host"), entry.get("port", 443),
                                        name, **kwargs))
            elif item == "inventory":
                targets.append(InventoryFile(base / _string(entry.get("path"), "path"), name,
                                             entry.get("format", "auto"),
                                             _string(entry["password_env"], "password_env") if "password_env" in entry else None))
            else:
                targets.append(CertificateFile(base / _string(entry.get("path"), "path"), name))
    if not targets:
        raise ValueError("config must include at least one target")
    labels = [target.label for target in targets]
    if len(set(labels)) != len(labels):
        raise ValueError("target names must be unique")
    return ScanConfig(thresholds, timeout, workers, tuple(targets))
