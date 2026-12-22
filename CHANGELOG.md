# Changelog

## 0.3.0 — Certificate change detection and deployment verification

- Persist public certificate fingerprint sets across failed checks and restarts.
- Emit a dedicated, optionally disabled certificate-change notification without confusing it with an incident.
- Show certificate-change events in the delivery log.
- Add targeted rotation and migration tests, container smoke testing, and downloadable release packages and dashboard preview in CI.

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
