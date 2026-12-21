"""Command-line interface and stable, automation-friendly output."""
from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from typing import Sequence

from . import __version__
from .inventory import InventoryFile, check_inventory
from .config import load_config, validate_timeout
from .core import CertificateFile, CheckResult, Endpoint, EXIT_CODES, Thresholds, check_endpoint, check_file


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--warning-days", type=int, default=30)
    parser.add_argument("--critical-days", type=int, default=7)
    parser.add_argument("--timeout", type=float, default=5)
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of human-readable output")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="certguard", description="Monitor TLS and PEM certificate validity.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    endpoint = commands.add_parser("check", help="Check a verified TLS endpoint")
    endpoint.add_argument("host")
    endpoint.add_argument("--port", type=int, default=443)
    endpoint.add_argument("--ca-file", type=Path)
    endpoint.add_argument("--client-cert", type=Path)
    endpoint.add_argument("--client-key", type=Path)
    endpoint.add_argument("--password-env", help="Environment variable containing client key passphrase")
    _common(endpoint)
    file = commands.add_parser("file", help="Inspect the first certificate in a PEM file (requires OpenSSL)")
    file.add_argument("path", type=Path)
    _common(file)
    inventory = commands.add_parser("inventory", help="Inspect PEM bundles, DER, PKCS#12 or JKS")
    inventory.add_argument("path", type=Path)
    inventory.add_argument("--format", choices=["auto", "pem", "der", "pkcs12", "jks"], default="auto")
    inventory.add_argument("--password-env")
    _common(inventory)
    serve = commands.add_parser("serve", help="Run scheduled monitoring and the web dashboard")
    serve.add_argument("config", type=Path)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    scan = commands.add_parser("scan", help="Check all configured targets concurrently")
    scan.add_argument("config", type=Path)
    scan.add_argument("--json", action="store_true", help="Emit JSON instead of human-readable output")
    return parser


def _print_results(results: list[CheckResult], use_json: bool) -> int:
    exit_code = max(EXIT_CODES[r.status] for r in results)
    if use_json:
        print(json.dumps({"schema_version": 1, "exit_code": exit_code,
                          "results": [asdict(r) for r in results]}, indent=2, ensure_ascii=True))
    else:
        for result in results:
            expiry = f" | expires {result.not_after} ({result.remaining_days:.2f} days)" if result.not_after else ""
            # Represent control characters in untrusted target labels/messages rather than executing terminal escapes.
            safe_name = result.name.encode("unicode_escape").decode("ascii")
            safe_message = result.message.encode("unicode_escape").decode("ascii")
            print(f"{result.status.upper():8} {safe_name} | {safe_message}{expiry}")
    return exit_code


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "serve":
            try:
                from .server import serve
            except ImportError:
                raise ValueError("Install the dashboard with pip install '.[server]'") from None
            return serve(args.config, args.host, args.port)
        if args.command == "scan":
            config = load_config(args.config)
            def run(target: Endpoint | CertificateFile | InventoryFile) -> CheckResult:
                if isinstance(target, Endpoint):
                    return check_endpoint(target, config.thresholds, config.timeout)
                if isinstance(target, InventoryFile):
                    return check_inventory(target, config.thresholds, config.timeout)
                return check_file(target, config.thresholds, config.timeout)
            with ThreadPoolExecutor(max_workers=config.workers) as pool:
                results = list(pool.map(run, config.targets))
        else:
            thresholds = Thresholds(args.warning_days, args.critical_days)
            timeout = validate_timeout(args.timeout)
            if args.command == "check":
                endpoint = Endpoint(args.host, args.port, ca_file=args.ca_file, client_cert=args.client_cert,
                                    client_key=args.client_key, password_env=args.password_env)
                results = [check_endpoint(endpoint, thresholds, timeout)]
            elif args.command == 'inventory':
                results = [check_inventory(InventoryFile(args.path, format=args.format, password_env=args.password_env), thresholds, timeout)]
            else:
                results = [check_file(CertificateFile(args.path), thresholds, timeout)]
        return _print_results(results, args.json)
    except (ValueError, OSError) as exc:
        print(f"certguard: {str(exc).encode('unicode_escape').decode('ascii')}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
