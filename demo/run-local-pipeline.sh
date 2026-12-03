#!/usr/bin/env bash
# CYRUS end-to-end Iron Gate pipeline for an EC2 Ubuntu host.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

SKIP_ZAP=0
SKIP_K6=0
SKIP_BUILD=0
CITADEL_IMAGE="${CITADEL_IMAGE:-cyrus-citadel:1.0.0}"

usage() {
  cat <<'EOF'
CYRUS local Iron Gate pipeline

Usage: demo/run-local-pipeline.sh [options]

Options:
  --skip-zap     Skip Mock Siege (OWASP ZAP baseline)
  --skip-k6      Skip Horde Assault (k6 load test)
  --skip-build   Reuse the existing Citadel image
  -h, --help     Show this help

The pipeline starts the full Watchtower stack, runs Forge Inspection,
Spy Catcher, Supply Line Audit, Mock Siege, and Horde Assault, pushes
security metrics to Pushgateway, and enforces The Iron Gate.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-zap) SKIP_ZAP=1; shift ;;
    --skip-k6) SKIP_K6=1; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

log() { printf '\n\033[1;33m[%s]\033[0m %s\n' "$(date +%H:%M:%S)" "$*"; }
ok() { printf '  \033[1;32m[OK]\033[0m %s\n' "$*"; }
warn() { printf '  \033[1;33m[WARN]\033[0m %s\n' "$*"; }
fail() { printf '  \033[1;31m[FAIL]\033[0m %s\n' "$*"; }

for tool in docker python3 curl; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "ERROR: ${tool} is required." >&2
    exit 2
  fi
done

if ! docker compose version >/dev/null 2>&1; then
  echo "ERROR: Docker Compose v2 is required." >&2
  exit 2
fi

if [[ ! -f .env ]]; then
  log "Creating .env with generated CYRUS secrets"
  python3 - <<'PY'
import secrets
from pathlib import Path

target = Path('.env')
if target.exists():
    raise SystemExit(0)
text = Path('.env.example').read_text(encoding='utf-8')
text = text.replace('CHANGE_ME_POSTGRES_PASSWORD', secrets.token_hex(24))
text = text.replace('CHANGE_ME_JWT_SECRET', secrets.token_hex(32))
text = text.replace('CHANGE_ME_GRAFANA_PASSWORD', secrets.token_hex(16))
target.write_text(text, encoding='utf-8')
target.chmod(0o600)
PY
fi

get_env() {
  local key="$1"
  local fallback="${2:-}"
  local value
  value="$(grep -E "^${key}=" .env | head -n1 | cut -d= -f2- || true)"
  printf '%s' "${value:-${fallback}}"
}

log "Validating Docker Compose configuration"
docker compose config --quiet
ok "Compose configuration is valid"

mkdir -p reports
rm -f reports/semgrep.json reports/gitleaks.json reports/trivy-fs.json \
  reports/trivy-image.json reports/zap.json reports/k6-summary.json \
  reports/security-gate.json 2>/dev/null || true

if [[ ${SKIP_BUILD} -eq 0 ]]; then
  log "Building The Citadel (Cyrus Mail)"
  docker compose build citadel-webmail
  ok "Citadel image built"
else
  warn "Skipping Citadel image build"
fi

log "Raising the realm (PostgreSQL, Mailpit, Citadel, Watchtower)"
docker compose up -d
ok "Compose stack requested"

wait_http() {
  local name="$1"
  local url="$2"
  local attempts="${3:-120}"
  local i
  for i in $(seq 1 "${attempts}"); do
    if curl -fsS --max-time 3 "${url}" >/dev/null 2>&1; then
      ok "${name} is ready"
      return 0
    fi
    sleep 1
  done
  fail "${name} did not become ready at ${url}"
  return 1
}

log "Waiting for The Watchtower and The Citadel"
WAIT_FAILED=0
wait_http "Citadel Webmail" "http://localhost:3000/health" || WAIT_FAILED=1
wait_http "Prometheus" "http://localhost:9090/-/ready" || WAIT_FAILED=1
wait_http "Pushgateway" "http://localhost:9091/metrics" || WAIT_FAILED=1
wait_http "Loki" "http://localhost:3100/ready" || WAIT_FAILED=1
wait_http "Tempo" "http://localhost:3200/ready" || WAIT_FAILED=1
wait_http "Grafana" "http://localhost:3001/api/health" || WAIT_FAILED=1
wait_http "The War Horn" "http://localhost:8090/health" || WAIT_FAILED=1

if [[ ${WAIT_FAILED} -ne 0 ]]; then
  echo
  docker compose ps || true
  echo
  echo "One or more services did not become ready. Inspect logs with:" >&2
  echo "  docker compose logs --tail=100 citadel-webmail prometheus grafana loki tempo" >&2
  exit 1
fi

sleep 2

# Forge Inspection (Semgrep SAST)
log "Deploying Forge Inspection (Semgrep SAST)"
set +e
docker run --rm \
  -v "${ROOT_DIR}:/src" \
  -w /src \
  semgrep/semgrep:1.90.0 \
  semgrep scan \
  --config security/semgrep-rules.yml \
  --json \
  --output reports/semgrep.json \
  --metrics=off \
  --quiet \
  --exclude reports \
  --exclude .git \
  .
SEMGREP_RC=$?
set -e
if [[ -s reports/semgrep.json ]]; then
  ok "Semgrep report written (exit ${SEMGREP_RC})"
else
  warn "Semgrep did not write a report (exit ${SEMGREP_RC})"
fi

# Spy Catcher (Gitleaks secrets)
log "Deploying Spy Catcher (Gitleaks secret scanning)"
set +e
docker run --rm \
  -v "${ROOT_DIR}:/repo" \
  -w /repo \
  zricethezav/gitleaks:v8.18.4 \
  detect \
  --source . \
  --config security/.gitleaks.toml \
  --report-format json \
  --report-path reports/gitleaks.json \
  --no-git \
  --redact \
  --exit-code 0
GITLEAKS_RC=$?
set -e
if [[ -s reports/gitleaks.json ]]; then
  ok "Gitleaks report written (exit ${GITLEAKS_RC})"
else
  warn "Gitleaks did not write a report (exit ${GITLEAKS_RC})"
fi

# Supply Line Audit (Trivy filesystem)
log "Deploying Supply Line Audit (Trivy filesystem scan)"
set +e
docker run --rm \
  -v "${ROOT_DIR}:/src" \
  -v cyrus-trivy-cache:/root/.cache/trivy \
  -w /src \
  aquasec/trivy:0.55.0 \
  fs \
  --format json \
  --output reports/trivy-fs.json \
  --scanners vuln,secret,misconfig \
  --severity CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN \
  --ignore-unfixed \
  --skip-dirs reports \
  --skip-dirs .git \
  --skip-dirs node_modules \
  --skip-files .env \
  --skip-files .env.example \
  --quiet \
  .
TRIVY_FS_RC=$?
set -e
if [[ -s reports/trivy-fs.json ]]; then
  ok "Trivy filesystem report written (exit ${TRIVY_FS_RC})"
else
  warn "Trivy filesystem scan did not write a report (exit ${TRIVY_FS_RC})"
fi

# Supply Line Audit (Trivy container image)
log "Deploying Supply Line Audit (Trivy container image scan)"
TMP_IMAGE_TAR="$(mktemp /tmp/cyrus-citadel-image.XXXXXX.tar)"
set +e
docker save "${CITADEL_IMAGE}" -o "${TMP_IMAGE_TAR}"
SAVE_RC=$?
set -e
if [[ ${SAVE_RC} -eq 0 ]]; then
  set +e
  docker run --rm \
    -v "${TMP_IMAGE_TAR}:/image.tar:ro" \
    -v "${ROOT_DIR}/reports:/reports" \
    -v cyrus-trivy-cache:/root/.cache/trivy \
    aquasec/trivy:0.55.0 \
    image \
    --input /image.tar \
    --format json \
    --output /reports/trivy-image.json \
    --scanners vuln,secret \
    --severity CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN \
    --ignore-unfixed \
    --quiet
  TRIVY_IMAGE_RC=$?
  set -e
  if [[ -s reports/trivy-image.json ]]; then
    ok "Trivy image report written (exit ${TRIVY_IMAGE_RC})"
  else
    warn "Trivy image scan did not write a report (exit ${TRIVY_IMAGE_RC})"
  fi
else
  warn "Could not save ${CITADEL_IMAGE} for the container scan"
fi
rm -f "${TMP_IMAGE_TAR}"

# Mock Siege (OWASP ZAP DAST)
ZAP_REQUIRED=1
if [[ ${SKIP_ZAP} -eq 1 ]]; then
  warn "Mock Siege skipped by request"
  ZAP_REQUIRED=0
else
  log "Deploying Mock Siege (OWASP ZAP baseline DAST)"
  set +e
  siege-tests/mock-siege-zap.sh --target http://citadel-webmail:3000 --network cyrus-net --output "${ROOT_DIR}/reports"
  ZAP_RC=$?
  set -e
  if [[ ${ZAP_RC} -eq 0 && -s reports/zap.json ]]; then
    ok "ZAP report written"
  else
    warn "Mock Siege did not complete cleanly (exit ${ZAP_RC})"
  fi
fi

# Horde Assault (k6 load & stress)
if [[ ${SKIP_K6} -eq 1 ]]; then
  warn "Horde Assault skipped by request"
else
  log "Deploying Horde Assault (k6 load & stress)"
  set +e
  docker run --rm \
    --user "$(id -u):$(id -g)" \
    --network cyrus-net \
    -v "${ROOT_DIR}/siege-tests:/scripts:ro" \
    -v "${ROOT_DIR}/reports:/reports:rw" \
    -e BASE_URL=http://citadel-webmail:3000 \
    -e K6_SUMMARY_PATH=/reports/k6-summary.json \
    -e K6_PROMETHEUS_RW_SERVER_URL=http://prometheus:9090/api/v1/write \
    -e 'K6_PROMETHEUS_RW_TREND_STATS=p(95),p(99),avg' \
    grafana/k6:0.54.0 \
    run --out experimental-prometheus-rw /scripts/horde-assault-k6.js
  K6_RC=$?
  set -e
  if [[ ${K6_RC} -eq 0 ]]; then
    ok "Horde Assault completed"
  else
    warn "Horde Assault thresholds were not fully met (exit ${K6_RC}); security gate continues"
  fi
fi

# The Iron Gate
REQUIRE="semgrep,gitleaks,trivy"
if [[ ${ZAP_REQUIRED} -eq 1 ]]; then
  REQUIRE="${REQUIRE},zap"
fi

log "Convening The Iron Gate (Automated Blocking Policy)"
set +e
python3 security/gatekeeper.py \
  --reports-dir reports \
  --pushgateway http://localhost:9091 \
  --require "${REQUIRE}" \
  --output reports/security-gate.json
GATE_RC=$?
set -e

GRAFANA_USER="$(get_env GRAFANA_ADMIN_USER admin)"
GRAFANA_PASS="$(get_env GRAFANA_ADMIN_PASSWORD '<see .env>')"
DEMO_PASS="$(get_env CYRUS_DEMO_PASSWORD 'DefendTheRealm!')"

cat <<EOF

==============================================================
CYRUS - REALM ACCESS
==============================================================
The Citadel (Cyrus Mail):  http://localhost:3000
  commander@cyrus.local / ${DEMO_PASS}
  scout@cyrus.local     / $(get_env CYRUS_SCOUT_PASSWORD 'ScoutTheHorde!')

The Watchtower (Grafana):  http://localhost:3001
  ${GRAFANA_USER} / ${GRAFANA_PASS}

Prometheus:                http://localhost:9090
Pushgateway:               http://localhost:9091
Mailpit:                   http://localhost:8025
Tempo:                     http://localhost:3200
War Horn receiver:         http://localhost:8090
==============================================================
Security summary:          reports/security-gate.json
Grafana dashboard:         CYRUS Watchtower / CYRUS Watchtower
==============================================================

EOF

if [[ ${GATE_RC} -eq 0 ]]; then
  ok "THE IRON GATE HELD - the realm is secure"
  echo "Dashboards: http://localhost:3001/d/cyrus-watchtower"
  exit 0
fi

fail "THE IRON GATE BLOCKED THE PIPELINE (exit ${GATE_RC})"
echo "Review reports/security-gate.json and open Grafana for the unified battle map." >&2
echo "Revert the demo flaw with: demo/1-inject-vuln.sh --revert" >&2
exit "${GATE_RC}"
