# CYRUS

CYRUS is a unified DevSecOps and observability realm built around **Cyrus Mail**, a warrior-themed webmail application called **The Citadel**. Security scanners and application telemetry flow into one **Watchtower** so findings, metrics, logs, traces, and alerts share a single battle map.

Every component is a named defender in the realm:

| Warrior | Component | Duty |
| --- | --- | --- |
| **The Citadel / Cyrus Mail** | Node.js webmail + PostgreSQL + Mailpit | Application and mail sandbox |
| **Forge Inspection** | Semgrep | Static application security testing |
| **Spy Catcher** | Gitleaks | Secret scanning |
| **Supply Line Audit** | Trivy | Dependency and container image scanning |
| **Mock Siege** | OWASP ZAP | Dynamic application security testing |
| **Horde Assault** | k6 | Load and stress testing |
| **The Iron Gate** | `security/gatekeeper.py` | Normalizes findings and blocks on HIGH/CRITICAL |
| **The Watchtower** | Prometheus, Loki, Tempo, Grafana | Unified metrics, logs, traces, dashboards, alerts |
| **The War Horn** | Grafana Alerting + webhook receiver | Alert delivery and audible/structured incident handoff |

## Architecture

```text
                       +-----------------------------+
                       |         The Citadel         |
                       |  Node.js webmail + HUD      |
                       |  PostgreSQL + Mailpit       |
                       +------+------+------+--------+
                              |      |      |
                    metrics   |      | logs | traces (OTLP)
                              v      v      v
                       +----------------------------------+
                       |          The Watchtower          |
                       | Prometheus  Loki  Tempo  Grafana |
                       +----^----------------------+------+
                            |                      |
             security       |                      | alert rules
             metrics        |                      v
                    +-------+--------+       +-----------+
                    |  Pushgateway   |       | War Horn  |
                    +-------^--------+       | receiver  |
                            |                +-----------+
                    +-------+---------+
                    |  The Iron Gate  |
                    | gatekeeper.py   |
                    +-------+---------+
                            |
          +-----------------+------------------+
          |        |               |           |
       Semgrep  Gitleaks         Trivy        ZAP
       (SAST)   (secrets)   (SCA/container)  (DAST)
                                           k6 -> Prometheus
                                            remote write
```

## Quick Start on Ubuntu 24.04 EC2

Prerequisites: Docker Engine with Compose v2, `curl`, `python3`, and roughly 8 GB RAM. Host Node.js is not required; builds run in containers.

```bash
cd /home/ubuntu/projects/cyrus
chmod +x demo/*.sh siege-tests/*.sh security/gatekeeper.py

# One command: create .env if needed, build, start, scan, enforce the gate.
demo/run-local-pipeline.sh
```

`run-local-pipeline.sh` generates `.env` from `.env.example` with random secrets when `.env` is missing, starts the stack, runs Semgrep, Gitleaks, Trivy, ZAP, and k6, then publishes the Iron Gate verdict to Pushgateway.

For a faster first boot without browser DAST or load testing:

```bash
demo/run-local-pipeline.sh --skip-zap --skip-k6
```

## Realm Access

After the stack is running:

| Service | URL | Notes |
| --- | --- | --- |
| The Citadel (Cyrus Mail) | http://localhost:3000 | Demo login below |
| The Watchtower (Grafana) | http://localhost:3001 | `GRAFANA_ADMIN_USER` / `GRAFANA_ADMIN_PASSWORD` from `.env` |
| Prometheus | http://localhost:9090 | Raw metrics and targets |
| Pushgateway | http://localhost:9091 | Security gate metrics |
| Mailpit | http://localhost:8025 | Captured outbound mail |
| Tempo | http://localhost:3200 | Trace backend |
| War Horn | http://localhost:8090/health | Alert receiver health |

Demo Citadel accounts:

```text
commander@cyrus.local / DefendTheRealm!
scout@cyrus.local     / ScoutTheHorde!
```

Override the demo passwords with `CYRUS_DEMO_PASSWORD` and `CYRUS_SCOUT_PASSWORD` in `.env` before first start. Change the Grafana admin password and database/JWT secrets for any shared environment. The generated `.env` is ignored by Git.

## The SQL Injection Drill

The Citadel intentionally contains a clearly marked safe implementation for Scout Archives search. `demo/1-inject-vuln.sh` swaps it for a deliberately vulnerable SQL string concatenation, and `--revert` restores the safe version exactly.

```bash
# Show current state
demo/1-inject-vuln.sh --status

# Inject the flaw and rebuild the Citadel
demo/1-inject-vuln.sh

# Run Forge Inspection through the full pipeline
demo/run-local-pipeline.sh --skip-zap --skip-k6

# Restore the safe parameterized query
demo/1-inject-vuln.sh --revert
```

Expected result after injection:

- Semgrep reports `security.cyrus-sqli-string-concatenation` at HIGH severity.
- `reports/security-gate.json` shows `"gate": "GATE BREACHED"`.
- The pipeline exits `1`.
- Grafana shows the blocked gate and scanner findings.
- Restoring the safe query and rerunning returns `"gate": "FORTRESS SECURE"` and exit `0`.

Markers live in `citadel-webmail/src/server.js`:

```text
// CYRUS_SEARCH_IMPL_START
// CYRUS_SEARCH_IMPL_END
```

Do not commit the injected version.

## Individual Commands

```bash
# Start and stop the realm
docker compose up -d
docker compose ps
docker compose logs -f citadel-webmail
docker compose down

# Rebuild only the webmail after source changes
docker compose up -d --build citadel-webmail

# Security scanners
docker run --rm -v "$PWD:/src" -w /src semgrep/semgrep:1.90.0 \
  semgrep scan --config security/semgrep-rules.yml \
  --json --output reports/semgrep.json --metrics=off \
  --exclude reports --exclude .git .

docker run --rm -v "$PWD:/repo" -w /repo zricethezav/gitleaks:v8.18.4 \
  detect --source . --config security/.gitleaks.toml \
  --report-format json --report-path reports/gitleaks.json \
  --no-git --redact --exit-code 0

# Mock Siege and Horde Assault
siege-tests/mock-siege-zap.sh
docker run --rm --user "$(id -u):$(id -g)" --network cyrus-net \
  -v "$PWD/siege-tests:/scripts:ro" \
  -v "$PWD/reports:/reports:rw" \
  -e BASE_URL=http://citadel-webmail:3000 \
  -e K6_SUMMARY_PATH=/reports/k6-summary.json \
  -e K6_PROMETHEUS_RW_SERVER_URL=http://prometheus:9090/api/v1/write \
  -e 'K6_PROMETHEUS_RW_TREND_STATS=p(95),p(99),avg' \
  grafana/k6:0.54.0 \
  run --out experimental-prometheus-rw /scripts/horde-assault-k6.js

# Enforce the gate manually
python3 security/gatekeeper.py \
  --reports-dir reports \
  --pushgateway http://localhost:9091 \
  --require semgrep,gitleaks,trivy,zap \
  --output reports/security-gate.json
```

## Security Telemetry

The Iron Gate emits a stable metric contract to Pushgateway:

```text
cyrus_security_findings{scanner,severity}
cyrus_security_gate_status{gate="iron"}
cyrus_security_score
cyrus_security_scan_duration_seconds{scanner}
cyrus_security_scanner_status{scanner}
cyrus_security_last_run_timestamp_seconds
cyrus_security_gate_findings_total{severity}
cyrus_security_pipeline_errors
```

The Citadel emits application telemetry including:

```text
cyrus_http_requests_total{method,route,status}
cyrus_http_request_duration_seconds_bucket
cyrus_http_in_flight
cyrus_db_query_duration_seconds_bucket
cyrus_emails_sent_total
cyrus_auth_failures_total
cyrus_search_requests_total
```

Grafana provisions the `CYRUS Watchtower` dashboard (`cyrus-watchtower`) with application health, HTTP latency, database timing, container resources, logs, traces, and security gate panels. Datasource UIDs are fixed as `prometheus`, `loki`, and `tempo`.

The War Horn receiver logs structured alerts from Grafana at `/webhook` and exposes `/health`. Grafana alert rules cover Citadel downtime, 5xx rate, p95 latency, CPU/memory pressure, Prometheus target loss, a breached Iron Gate, security score, and finding growth.

## Repository Layout

```text
.
├── citadel-webmail/                 # Cyrus Mail application and Dockerfile
│   ├── src/                         # Express API, PostgreSQL, OpenTelemetry
│   └── public/                      # Warrior HUD
├── demo/
│   ├── 1-inject-vuln.sh             # Marked SQL injection drill
│   └── run-local-pipeline.sh        # End-to-end build, scan, and gate
├── security/
│   ├── gatekeeper.py                # Iron Gate policy engine
│   ├── semgrep-rules.yml            # Custom SAST rules
│   └── .gitleaks.toml               # Secret scanning configuration
├── siege-tests/
│   ├── mock-siege-zap.sh            # ZAP baseline DAST
│   └── horde-assault-k6.js          # k6 load and stress scenario
├── watchtower/
│   ├── prometheus/prometheus.yml
│   ├── loki/loki-config.yml
│   ├── promtail/promtail-config.yml
│   ├── tempo/tempo.yml
│   ├── grafana/provisioning/        # Datasources, dashboard, alert rules
│   └── war-horn/receiver.py
├── docker-compose.yml
├── .env.example
└── .github/workflows/cyrus-iron-gate.yml
```

## CI

`.github/workflows/cyrus-iron-gate.yml` builds the Citadel, validates Compose and Python, runs Semgrep, Gitleaks, and Trivy, then convenes the Iron Gate. Reports are uploaded as workflow artifacts. The CI job fails on HIGH or CRITICAL findings.

## Hardening Notes

- PostgreSQL is never published to the host.
- Containers run with `no-new-privileges`, dropped capabilities where possible, resource limits, and log rotation.
- The Citadel runs as a non-root user with a read-only root filesystem and `/tmp` tmpfs.
- JWTs use a generated secret; login is rate-limited; password hashes use bcrypt; SQL uses parameterized queries in the safe implementation.
- Promtail reads Docker logs through a read-only socket.
- Grafana and Prometheus are exposed for the demo; restrict security-group access to trusted IPs in production.
- ZAP and k6 join the internal `cyrus-net` network and target the Citadel by service name.
- `.env` and scanner reports are ignored by Git.

## Troubleshooting

```bash
# Container health and logs
docker compose ps
docker compose logs --tail=200 citadel-webmail
docker compose logs --tail=200 prometheus grafana loki tempo

# Prometheus scrape targets
curl -s http://localhost:9090/api/v1/targets | jq '.data.activeTargets[] | {scrapeUrl, health}'

# Grafana health and provisioning
curl -s http://localhost:3001/api/health | jq
docker compose logs grafana | grep -i provisioning

# Pushgateway security metrics
curl -s http://localhost:9091/metrics | grep cyrus_security

# Recent Loki logs
curl -sG http://localhost:3100/loki/api/v1/query_range \
  --data-urlencode 'query={container="cyrus-citadel-webmail"}' \
  --data-urlencode 'limit=20' | jq

# Confirm the gate report
jq '{gate,score,blocking_findings,errors,warnings}' reports/security-gate.json
```

If Docker healthchecks report unhealthy for Prometheus, Loki, Tempo, or Grafana, inspect whether the image contains `wget`; adjust the healthcheck to the image's available shell/HTTP client. On Docker 29 with the containerd image store, cAdvisor uses the containerd factory instead of the Docker factory; do not set `--docker_only=true`, or container metrics will be absent. If cAdvisor rejects `no-new-privileges` with `privileged`, relax that single security option and document the exception.

The stack is designed for a single EC2 demonstration host, not a multi-tenant production deployment. Use managed secrets, TLS, authentication for Prometheus, private networking, and a remote Terraform/Ansible workflow before exposing it publicly.
