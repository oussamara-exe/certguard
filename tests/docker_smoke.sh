#!/usr/bin/env bash
# Verify the built image and authenticated API using only disposable certificates.
set -euo pipefail
name="certguard-smoke-$RANDOM"
root="$(mktemp -d)"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$root"' EXIT
mkdir "$root/config"
chmod 755 "$root/config"
openssl req -x509 -newkey rsa:2048 -nodes -days 90 -subj "/CN=docker-smoke.invalid" \
  -keyout "$root/fixture.key" -out "$root/config/fixture.pem" >/dev/null 2>&1
cat > "$root/config/config.toml" <<'EOF'
warning_days = 30
critical_days = 7
[monitor]
database = "/data/certguard.sqlite3"
interval_seconds = 60
[[inventory]]
name = "Disposable Docker smoke certificate"
path = "fixture.pem"
EOF
chmod 644 "$root/config/"*
password="$(openssl rand -hex 20)"
# A release workflow can provide the exact prebuilt image it will push.
image="${CERTGUARD_TEST_IMAGE:-certguard-ci}"
if [ -z "${CERTGUARD_TEST_IMAGE:-}" ]; then
  docker build -t "$image" .
else
  docker image inspect "$image" >/dev/null
fi
docker run -d --name "$name" -p 127.0.0.1::8080 \
    -e "CERTGUARD_DASHBOARD_PASSWORD=$password" \
    -v "$root/config:/config:ro" "$image" >/dev/null
port="$(docker port "$name" 8080/tcp | head -1 | awk -F: '{print $NF}')"
base="http://127.0.0.1:$port"
for attempt in $(seq 1 45); do
  if curl -fsS --max-time 2 -u "certguard:$password" "$base/api/overview" > "$root/result.json" 2>/dev/null &&
      python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["counts"]["ok"]==1 and d["total"]==1' "$root/result.json" 2>/dev/null; then
      break
  fi
  if [ "$attempt" = 45 ]; then
      docker logs "$name"
      exit 1
  fi
  sleep 1
done
test "$(curl -s -o /dev/null -w '%{http_code}' "$base/api/overview")" = 401
curl -fsS -u "certguard:$password" "$base/metrics" | grep -q certguard_certificate_days_remaining
curl -fsS -u "certguard:$password" "$base/" | grep -q CertGuard
echo "Container startup, authentication, certificate inventory, metrics and dashboard verified."
