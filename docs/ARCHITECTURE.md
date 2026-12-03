# CYRUS Architecture

CYRUS unifies application observability and security assurance on one Docker Compose host. The design deliberately shares one Prometheus, one Grafana, and one alert path between runtime monitoring and DevSecOps results.

## 1. Runtime Plane

### The Citadel (Cyrus Mail)

`citadel-webmail/` is an Express application backed by PostgreSQL. It exposes:

- JWT authentication and demo accounts.
- Inbox, sent, compose, message read, and Scout Archives search APIs.
- A warrior HUD served from `public/`.
- A defense endpoint that queries Prometheus for gate status, findings, scanner health, and firing alerts.
- JSON logs through Pino.
- Prometheus metrics through `prom-client`.
- OpenTelemetry traces exported over OTLP/HTTP to Tempo.
- Outbound mail through Mailpit SMTP.

The Citadel runs as UID `10001` with a read-only root filesystem, a `/tmp` tmpfs, dropped capabilities, and a 512 MB memory limit.

### PostgreSQL

PostgreSQL 16 stores users and emails. It is private to `cyrus-net`, never published to the host. The schema is created idempotently at startup and demo users/messages are seeded.

### Mailpit

Mailpit captures all outbound messages. The SMTP listener is `1025`; the inspection UI is `8025`. Mailpit data persists in a named volume.

## 2. Observability Plane

### Prometheus

Prometheus scrapes:

- `citadel-webmail:3000/metrics`
- `cadvisor:8080/metrics`
- `pushgateway:9091/metrics`
- Prometheus, Loki, and Tempo self-metrics
- Tempo metrics-generator remote-write data

It enables the remote-write receiver so k6 and Tempo can publish into it. Retention is seven days.

### cAdvisor

cAdvisor exports container CPU, memory, filesystem, and network metrics. On Docker 29 with the containerd image store, the Docker factory cannot resolve overlayfs layer IDs, so cAdvisor is configured to use the containerd factory against `/run/containerd/containerd.sock` in the `moby` namespace. It is privileged because it reads host cgroups, and Prometheus drops non-container cgroup series during scrape relabeling.

### Loki and Promtail

Promtail uses Docker service discovery over the read-only Docker socket. It reads container JSON logs from `/var/lib/docker/containers`, attaches Compose labels including `container_name` and `compose_service`, and pushes to Loki. Promtail excludes its own container and Loki to avoid ingestion loops.

### Tempo

Tempo accepts OTLP over gRPC `4317` and HTTP `4318`. The Citadel exports spans to `http://tempo:4318/v1/traces`. Tempo stores traces on a named volume and uses its metrics generator to remote-write span metrics to Prometheus.

### Grafana

Grafana provisions from `watchtower/grafana/provisioning/`:

- Datasources: Prometheus (`prometheus`), Loki (`loki`), Tempo (`tempo`).
- Dashboard: `CYRUS Watchtower`, UID `cyrus-watchtower`.
- Alerting: contact point, notification policy, and rule group.

The dashboard links metrics, logs, and traces so an operator can move from a latency spike to container logs and then to a trace without leaving Grafana.

## 3. Security Plane

### Scanners

| Scanner | Output | Notes |
| --- | --- | --- |
| Semgrep | `reports/semgrep.json` | Custom rules in `security/semgrep-rules.yml` |
| Gitleaks | `reports/gitleaks.json` | Config in `security/.gitleaks.toml` |
| Trivy filesystem | `reports/trivy-fs.json` | Vulnerabilities, secrets, misconfigurations |
| Trivy image | `reports/trivy-image.json` | Citadel image vulnerabilities and secrets |
| ZAP baseline | `reports/zap.json` | Mock Siege DAST |
| k6 | `reports/k6-summary.json` | Horde Assault load test |

Semgrep maps `ERROR` to `HIGH`. Gitleaks findings default to `HIGH`. Trivy severities are used directly. ZAP `riskcode` values map `3 -> HIGH`, `2 -> MEDIUM`, `1/0 -> LOW`.

### The Iron Gate

`security/gatekeeper.py`:

1. Loads each scanner report from `reports/` or explicit paths.
2. Requires configured scanners to produce usable JSON. Missing or invalid required reports are pipeline errors.
3. Normalizes findings by scanner and severity.
4. Blocks on HIGH and CRITICAL by default.
5. Computes a score: `100 - 25*CRITICAL - 10*HIGH - 3*MEDIUM - 1*LOW - 2*UNKNOWN`, clamped to `0..100`.
6. Writes `reports/security-gate.json`.
7. Publishes the security metric contract to Pushgateway with job `cyrus-security-gate`.
8. Exits `0` secure, `1` findings breach, `2` pipeline/report failure.

Pushgateway keeps the last gate result for Prometheus. Prometheus scrapes Pushgateway and exposes the result to Grafana and the Citadel defense HUD.

### Demo Flaw

`citadel-webmail/src/server.js` has a marked safe block:

```text
// CYRUS_SEARCH_IMPL_START
// CYRUS_SEARCH_IMPL_END
```

`demo/1-inject-vuln.sh` replaces it with deliberate SQL string concatenation. The custom Semgrep rule `cyrus-sqli-string-concatenation` detects the concatenated assignment and `pool.query(sql)` pattern. Restoring uses the exact original safe block.

## 4. Alert Path

Grafana evaluates rules every minute. Firing alerts go to the `war-horn` contact point at `http://war-horn:8080/webhook`. `watchtower/war-horn/receiver.py` validates and logs the payload with structured context, exposing `/health` for Compose healthchecks.

Rules cover:

- Citadel down.
- High HTTP 5xx rate.
- High p95 request latency.
- Container CPU and memory pressure.
- Prometheus target loss.
- Iron Gate breached.
- Security score below 80.
- New HIGH/CRITICAL findings.

## 5. Network and Ports

```text
Host -> 3000  Citadel
Host -> 3001  Grafana
Host -> 8025  Mailpit UI
Host -> 1025  Mailpit SMTP
Host -> 9090  Prometheus
Host -> 9091  Pushgateway
Host -> 3100  Loki
Host -> 3200  Tempo
Host -> 4317  Tempo OTLP gRPC
Host -> 4318  Tempo OTLP HTTP
Host -> 8090  War Horn
Internal      PostgreSQL 5432
Internal      cAdvisor 8080
```

All containers join `cyrus-net`. ZAP and k6 are run as temporary containers on the same network and target `http://citadel-webmail:3000`.

## 6. Persistence

Named volumes:

- `postgres_data`
- `mailpit_data`
- `prometheus_data`
- `pushgateway_data`
- `loki_data`
- `tempo_data`
- `grafana_data`
- `cyrus-trivy-cache` (created by Trivy scans)

Reports are written to the host `reports/` directory and are Git-ignored except for `.gitkeep`.

## 7. Trust Boundaries and Limitations

- The demo intentionally contains a switchable SQL injection for scanner demonstration. Never enable it outside a controlled drill.
- Grafana and Prometheus are exposed for demonstration; production requires TLS, authentication, and restricted security-group ingress.
- Secrets live in `.env` for simplicity. Production should use a managed secret store.
- The stack is single-host and not highly available.
- ZAP baseline is non-destructive and limited; it is not a full authenticated penetration test.
- Trivy databases are cached in a named volume and refreshed by scanner runs.
- Mailpit accepts any SMTP authentication for the sandbox and is not a production mail server.
