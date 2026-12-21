# Changelog

## 0.2.0 — PKI monitoring platform preview

- Multi-certificate PEM, DER, PKCS#12/PFX and JKS inventory with fingerprints and metadata.
- Verified remote certificate details; verified chain on compatible Python versions.
- Scheduled concurrent scans, SQLite check history, durable notification outbox.
- Self-hosted FastAPI dashboard, history API, scan trigger, metrics and JSON export.
- TLS-protected SMTP and HTTPS/Slack-format webhooks; exponential retry and recovery events.
- Docker/Compose and provisioned Prometheus/Grafana configuration.
- Offline demo generator and new inventory, persistence, scheduler and API tests.

This is an early-stage source release, not a production certification or public release claim.

## 0.1.0 — Initial source release

- Verified TLS endpoint expiry checks with custom CA and optional client identity.
- Local PEM inspection through OpenSSL.
- Strict TOML configuration, configurable thresholds, parallel checks, human and JSON output.
- Unit and loopback TLS integration tests.
- Initial contribution, security and CI configuration.
