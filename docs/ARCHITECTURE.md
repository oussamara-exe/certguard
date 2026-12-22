# Architecture

CertGuard is deliberately local-first and operator-configured. It reads a trusted
TOML file and never accepts arbitrary hostnames or certificate paths from the dashboard API.

```mermaid
flowchart LR
    Config[TOML inventory] --> Scheduler[Scheduled monitor]
    Scheduler --> TLS[Verified TLS / mTLS probes]
    Scheduler --> Files[Local PEM DER PFX JKS inventory]
    TLS --> Store[(SQLite snapshots and history)]
    Files --> Store
    Store --> Outbox[(Persistent notification outbox)]
    Outbox --> Worker[Retry delivery]
    Worker --> SMTP[SMTP over TLS]
    Worker --> Hook[HTTPS webhook]
    Store --> API[FastAPI]
    API --> Dashboard[Local dashboard]
    API --> Metrics[Prometheus]
    Metrics --> Grafana[Grafana]
```

## Main modules

- `core.py` — verified network and legacy PEM checks, validity classification.
- `inventory.py` — certificate extraction and metadata, no private key export.
- `config.py` — strict operator-managed inventory, path resolution and thresholds.
- `monitor.py` — scheduler, concurrency, SQLite history, atomic status transition outbox.
- `notifications.py` — explicit destinations, TLS transport, no credential logging.
- `server.py` and `web/` — read-only inventory and metrics, protected scan trigger, UI.

## Delivery contract

A scan records each result, the last successfully observed public certificate fingerprint set, and any status-transition or certificate-set-change events in one transaction. Failures retain the fingerprint baseline.
A delivery attempt updates its outbox row only after the transport returns. Failure
records a redacted error category and schedules retry. This gives at-least-once
semantics across process crashes. The current implementation uses one scheduler
and one database owner; distributed workers would require durable leases.

Trust boundaries include the local configuration, filesystem certificate data,
explicitly configured services, notification endpoints and the REST interface.
Deploy only inside trusted operator networks, authenticate access, and do not
share the SQLite database or credentials with third parties.
