#!/usr/bin/env bash
# CYRUS Mock Siege (DAST) - OWASP ZAP baseline assault on The Citadel.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

TARGET="${ZAP_TARGET:-http://citadel-webmail:3000}"
NETWORK="${ZAP_NETWORK:-cyrus-net}"
OUTPUT_DIR="${ZAP_OUTPUT_DIR:-${ROOT_DIR}/reports}"
ZAP_IMAGE="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:stable}"

usage() {
  cat <<'EOF'
The Mock Siege (DAST) - OWASP ZAP baseline scan

Usage: siege-tests/mock-siege-zap.sh [options]

Options:
  --target URL      Target URL from inside the Docker network
                    (default: http://citadel-webmail:3000)
  --network NAME    Docker network to join (default: cyrus-net)
  --output DIR      Host directory for reports (default: ./reports)
  --image IMAGE     ZAP image (default: ghcr.io/zaproxy/zaproxy:stable)
  -h, --help        Show this help

Reports:
  reports/zap.json, reports/zap-report.html, reports/zap-report.md
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target) TARGET="${2:?missing value for --target}"; shift 2 ;;
    --network) NETWORK="${2:?missing value for --network}"; shift 2 ;;
    --output) OUTPUT_DIR="${2:?missing value for --output}"; shift 2 ;;
    --image) ZAP_IMAGE="${2:?missing value for --image}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: Docker is required to deploy the Mock Siege." >&2
  exit 2
fi

if ! docker network inspect "${NETWORK}" >/dev/null 2>&1; then
  echo "ERROR: Docker network '${NETWORK}' was not found." >&2
  echo "Start the realm first: docker compose up -d" >&2
  exit 2
fi

mkdir -p "${OUTPUT_DIR}"
rm -f "${OUTPUT_DIR}/zap.json" "${OUTPUT_DIR}/zap-report.html" "${OUTPUT_DIR}/zap-report.md"

echo "=============================================================="
echo "CYRUS - MOCK SIEGE (OWASP ZAP DAST)"
echo "Target:  ${TARGET}"
echo "Network: ${NETWORK}"
echo "=============================================================="

set +e
docker run --rm \
  --name cyrus-zap-baseline \
  --network "${NETWORK}" \
  --memory 2g \
  -v "${OUTPUT_DIR}:/zap/wrk:rw" \
  "${ZAP_IMAGE}" \
  zap-baseline.py \
  -t "${TARGET}" \
  -J zap.json \
  -r zap-report.html \
  -w zap-report.md \
  -I
ZAP_RC=$?
set -e

if [[ ! -s "${OUTPUT_DIR}/zap.json" ]]; then
  echo "ERROR: ZAP did not produce ${OUTPUT_DIR}/zap.json (exit ${ZAP_RC})." >&2
  echo "Check that The Citadel is healthy at ${TARGET} and that the image can be pulled." >&2
  exit 1
fi

if [[ ${ZAP_RC} -ne 0 ]]; then
  echo "WARNING: ZAP exited with code ${ZAP_RC}; the report exists and will be evaluated by The Iron Gate." >&2
else
  echo "Mock Siege completed. The gatekeeper will inspect the ZAP report."
fi

if command -v jq >/dev/null 2>&1; then
  ALERT_COUNT="$(jq '[.site[]?.alerts[]?] | length' "${OUTPUT_DIR}/zap.json" 2>/dev/null || echo "?")"
  echo "ZAP alerts recorded: ${ALERT_COUNT}"
fi

echo "Reports: ${OUTPUT_DIR}/zap.json, ${OUTPUT_DIR}/zap-report.html"
echo "Open the HTML report in a browser for the full siege narrative."
