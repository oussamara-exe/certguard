# CertGuard

**Self-hosted certificate inventory and expiry monitoring for private PKI, Java estates and mTLS infrastructure.**

CertGuard helps platform engineers keep track of certificates before they expire, including
local/private truststores and service endpoints that may not be reachable by a hosted monitor.
It keeps history on disk, provides a dashboard and Prometheus metrics, and queues status-change
notifications until delivery succeeds. No private keys or certificate passphrases are collected
by the dashboard.

**v0.3.0 · MIT · Early-stage preview** — An original project, not affiliated with a railway,
customer, or cloud provider. No production usage or independent security audit is claimed.

[![CI](https://github.com/oussamara-exe/certguard/actions/workflows/ci.yml/badge.svg)](https://github.com/oussamara-exe/certguard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/oussamara-exe/certguard?include_prereleases)](https://github.com/oussamara-exe/certguard/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## Capabilities

| Area | Implementation |
|---|---|
| Remote certificates | Verified TLS 1.2+ connections, hostname verification, custom CA, optional mTLS client identity |
| Local inventory | PEM bundles, DER, PFX/PKCS#12, JKS via Java keytool; duplicate public certificates collapsed |
| Certificate details | Subject, issuer, SHA-256 fingerprint, serial, validity, CA role and DNS/IP SANs |
| Monitoring | Concurrent checks, configurable schedule, SQLite history, expiry thresholds |
| Operations | FastAPI dashboard, target search and status filters, certificate details, history, scan trigger, JSON export |
| Alerting | Status transitions and certificate set changes via email (TLS or STARTTLS), generic HTTPS or Slack-format webhook, durable retry queue |
| Observability | Prometheus status, expiry and check timestamp metrics; Grafana dashboard configuration |
| Deployment | Python CLI, Dockerfile and optional Compose stack |

Certificate verification is fail-closed. On Python 3.13+ a successful remote probe also reports
the verified chain; on Python 3.11–3.12 it reports the verified leaf. Local inventory reports
validity rather than establishing trust.

## Quick start

Requirements: Python 3.11+, OpenSSL CLI for the legacy `file` command, Java keytool for JKS.
Install from the source directory (the package is not yet published to PyPI).

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install '.[server]'
certguard --version
certguard check example.com
```

PowerShell activation: `.venv\Scripts\Activate.ps1`.

### Try the dashboard offline

Generate disposable certificates with realistic expiration dates, using only synthetic names.
No private keys are saved and no external services are contacted.

```sh
python examples/generate_demo.py demo-local
certguard serve demo-local/config.toml
```

Open **http://127.0.0.1:8080**. The demo exercises real local certificate parsing, including
a deliberately missing file; it is not a representation of actual production adoption.

### Inspect certificate files

```sh
certguard inventory ./bundle.pem --json
certguard inventory ./client.pfx --format pkcs12 --password-env PFX_PASSWORD
certguard inventory ./truststore.jks --format jks --password-env TRUSTSTORE_PASSWORD
```

Set passphrase variables in a protected process environment. Never pass secrets on the
command line or commit them to source control. PKCS#12 parsing may temporarily decrypt private
key material inside the process, but only certificate metadata is returned. The JKS command
uses keytool to extract public certificates.

The existing `certguard file ./client.pem` command remains available for first-certificate
PEM inspection through OpenSSL.

### Configure monitoring

Copy `examples/monitor.toml` and modify it for authorized targets. Relative paths resolve
against the configuration directory.

```toml
warning_days = 30
critical_days = 7
timeout = 5
workers = 4

[monitor]
database = "certguard.sqlite3"
interval_seconds = 300
retention_days = 30
notify_certificate_changes = true

[[endpoint]]
name = "Internal API"
host = "api.example.internal"
port = 8443
ca_file = "ca.pem"
client_cert = "client.pem"
client_key = "client.key"
password_env = "CLIENT_KEY_PASSWORD"

[[inventory]]
name = "Gateway truststore"
path = "truststore.jks"
format = "jks"
password_env = "TRUSTSTORE_PASSWORD"

[[inventory]]
name = "Client certificate bundle"
path = "client.pfx"
password_env = "PFX_PASSWORD"
```

```sh
certguard scan my-config.toml --json
certguard serve my-config.toml
```

Names must be unique and stable. Change the name when replacing a target with a different
service identity. Configuration is read at startup; restart after editing it.
The UI cannot add arbitrary network targets or upload sensitive files.

## Dashboard authentication

The default bind address is loopback only. For authentication on that interface, set
`CERTGUARD_DASHBOARD_PASSWORD` (username is `certguard`). A non-loopback bind requires a
password of at least 16 characters. Alternatively set
`CERTGUARD_DASHBOARD_PASSWORD_FILE` to a local secret file. Do not set both.

**Use an authenticated HTTPS reverse proxy or a private loopback/SSH tunnel for remote access.**
HTTP Basic authentication alone does not encrypt the connection. All dashboard, API and metrics
routes are protected when a password is configured. Run one process/worker per database to
avoid duplicate scheduled work and notification delivery.

## Notifications

Configure optional channels in your TOML file:

```toml
[[notifications.webhook]]
name = "Operations webhook"
url_env = "CERTGUARD_WEBHOOK_URL"
format = "slack" # or "json"

[[notifications.email]]
name = "Operations email"
host = "smtp.example.internal"
port = 587
mode = "starttls" # or "tls"
sender = "certguard@example.internal"
recipients = ["ops@example.internal"]
username = "certguard"
password_env = "SMTP_PASSWORD"
```

Environment variables store sensitive destinations and credentials. The webhook must use
HTTPS; redirects are rejected. SMTP requires TLS. Configure the correct certificate trust
store on the host for internal servers.

An initial non-healthy status or subsequent status change produces one event per destination.
Starting in v0.3, a change in the observed public certificate fingerprint set also produces
an event, independently of expiry status. The first observation establishes a baseline;
reordering or duplicate certificates do not cause notifications. The baseline survives check
failures and restarts. A change may be an ordinary renewal, a change in the chain or a change
in which certificates are visible to the runtime — it is not proof of an incident.
Set `notify_certificate_changes = false` in the monitor section to disable these alerts.
Use the `inventory` command rather than legacy `file` checks for metadata-based tracking.
Successful recovery to healthy also produces an event. Identical states do not repeatedly
enqueue alerts. Result history and new events commit in one SQLite transaction. Failed deliveries
are retried with exponential backoff (30 seconds up to one hour) and survive process restarts.
Delivered notification records are retained for the configured period. Undelivered events are
retained until delivery; check and manage disk capacity. Delivery is **at least once**, not exactly
once: a crash after a provider accepts a message may cause duplicates. A provider accepting a
message does not prove a human has read it. Outbox records retain the originally configured
channel name, so keep it stable while deliveries are pending.

By design, a slow notification provider may delay the next scan. Limit destination count.

## REST API and metrics

| Method | Route | Purpose |
|---|---|---|
| GET | /api/overview | Latest target results, status counts, schedule and alert counts |
| GET | /api/history?target=NAME&limit=60 | Recent checks for a configured target |
| GET | /api/alerts | Most recent 100 notification deliveries |
| POST | /api/scan | Queue a scan; requires `X-CertGuard-Request: 1` header |
| GET | /metrics | Prometheus text exposition |
| GET | /healthz | Scheduler state |

Metrics include `certguard_target_status` (one-hot), `certguard_certificate_days_remaining`,
`certguard_last_check_timestamp_seconds` and `certguard_alerts_pending`.
For missing validity metadata, the expiry metric is absent. Track staleness with
`time() - certguard_last_check_timestamp_seconds` as well as status and expiry.

## Docker and Grafana

See [deploy/README.md](deploy/README.md) for the included Compose configuration, requirements,
credentials and Grafana dashboard. A container smoke test is configured in CI; the full Compose/Grafana deployment and live notification delivery still require operator validation.

## CLI exit codes

| Code | Status |
|---|---|
| 0 | All checks healthy |
| 1 | Warning threshold reached |
| 2 | Critical threshold, expired/not-yet-valid certificate |
| 3 | Check/configuration error |

Batch commands return the highest status code. Malformed CLI syntax uses argparse's exit
code 2. JSON includes `schema_version: 1`, `exit_code`, and `results`; v0.2 adds an optional
`certificates` list to individual results.

## Limitations & security

- Only monitor systems you own or are authorized to inspect.
- Remote checks do not disable certificate validation. A successful TLS exchange is not an
  application-level authorization test; separately monitor application availability.
- Python 3.11–3.12 report the leaf certificate only. A failed handshake cannot provide trusted
  expiry metadata; expired/not-yet-valid chain verification failures are flagged critical.
- Local certificate content is inspected, not validated against a trust policy. No certificate
  renewal, revocation/OCSP checks, compromise detection, HSM functionality or automated repair.
- Private key format and provider compatibility vary; encrypted PFX and JKS are supported
  through cryptography and Java keytool. The project does not export private keys.
- Timeouts are per operation and do not necessarily bound DNS resolution or multi-address
  connection duration. Files are limited to 16 MiB.
- Single-operator, single-process design; no multi-tenant isolation or RBAC. Do not expose a
  server with confidential inventories to the public internet.
- SQLite data and backups contain infrastructure metadata. Protect the database directory
  and keep both database and configuration out of source control.
- No independent audit or production hardening review yet.

## Development

```sh
python -m pip install '.[server,test]'
python -m unittest discover -s tests -v
```

Tests generate disposable TLS and keystore fixtures, use loopback connections, and mock
notification delivery. No live mail, webhook, or public network is needed. CI is configured
for Python 3.11–3.14 and installs Java for JKS tests.

A browser smoke test is configured in CI and can be run locally with
`python -m pip install playwright`, `python -m playwright install chromium`, then
`python tests/browser_smoke.py`. The screenshot is generated from disposable fixtures in CI, never live internal data.

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and
[CHANGELOG.md](CHANGELOG.md).

## Roadmap

- Collect real operator feedback and compatibility reports.
- Add chain policy validation and multi-instance outbox leases.
- Add integrations with more deployment systems and review the threat model.
- Collect compatibility reports, expand integration tests and improve reproducible container builds.

MIT license. See [LICENSE](LICENSE).
