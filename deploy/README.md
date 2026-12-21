# Local Compose stack

Includes CertGuard, Prometheus and Grafana. Requires modern Docker Compose with
environment-backed secrets support. The ports are bound to localhost.

1. Edit `config.toml` for endpoints you administer. For local certificates,
   place files in `certs/` and reference them via `/certs/`. Ensure files
   are readable by the container's UID 10001 while protecting private keys.
2. Set a strong, randomly generated `CERTGUARD_DASHBOARD_PASSWORD` (16+ characters)
   and a distinct `GRAFANA_ADMIN_PASSWORD` in your shell. Avoid committing them.
3. From this directory run:

   ```sh
   docker compose -f compose.yml up --build
   ```

4. Open http://localhost:8080 (user: certguard), http://localhost:9090
   (Prometheus) and http://localhost:3000 (Grafana, user: admin).

Prometheus reads the dashboard password from the shared Docker secret and scrapes
the private service network. Grafana is provisioned with a datasource and one dashboard.
These containers are for local/private evaluation; use an HTTPS reverse proxy,
network controls, current image versions and explicit security review for production.
Prometheus and Grafana also expose infrastructure metrics; restrict their access.

The server stores persistent SQLite state in the certguard-data volume. Back it up
with appropriate SQLite backup procedures. The volume is not removed by normal
`docker compose down`; deleting it deletes monitoring history and pending alerts.

If using notification or keystore credentials, pass the explicitly referenced environment
variables or secret mounts into the CertGuard service. The example intentionally does not
forward host secrets by default.

Docker/Compose execution and live Grafana rendering were not validated in the development
environment, so verify this setup on your own machine.
