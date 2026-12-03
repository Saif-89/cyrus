#!/usr/bin/env bash
# CYRUS demo - safely inject a SQL injection flaw into Scout Archives.
# The Iron Gate should detect it with Forge Inspection (Semgrep).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SERVER_FILE="${ROOT_DIR}/citadel-webmail/src/server.js"

usage() {
  cat <<'EOF'
CYRUS demo - Forge Inspection (Semgrep) SQL injection drill

Usage: demo/1-inject-vuln.sh [--revert|--status] [--no-rebuild]

  --revert      Restore the safe parameterized search implementation
  --status      Show whether the deliberate flaw is present
  --no-rebuild  Change source only; do not rebuild the Citadel container
  -h, --help    Show this help

The script only edits a clearly marked block in citadel-webmail/src/server.js.
Run demo/run-local-pipeline.sh afterwards to see The Iron Gate block the build.
EOF
}

MODE="inject"
REBUILD=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --revert) MODE="revert"; shift ;;
    --status) MODE="status"; shift ;;
    --no-rebuild) REBUILD=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ ! -f "${SERVER_FILE}" ]]; then
  echo "ERROR: ${SERVER_FILE} was not found." >&2
  exit 2
fi

set +e
python3 - "${SERVER_FILE}" "${MODE}" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
mode = sys.argv[2]
text = path.read_text(encoding="utf-8")

start_marker = "// CYRUS_SEARCH_IMPL_START"
end_marker = "// CYRUS_SEARCH_IMPL_END"

if start_marker not in text or end_marker not in text:
    raise SystemExit("ERROR: CYRUS search markers are missing from server.js")

start = text.index(start_marker) + len(start_marker)
end = text.index(end_marker)
current = text[start:end]
is_injected = 'let sql = "SELECT' in current

safe_block = r'''async function searchEmails(userId, query) {
  const stop = dbQueryDuration.startTimer({ operation: 'search' });
  try {
    const { rows } = await pool.query(
      `SELECT id, folder, from_name, from_email, to_email, subject, body, is_read, created_at
         FROM emails
        WHERE user_id = $1
          AND (subject ILIKE $2 OR body ILIKE $2)
        ORDER BY created_at DESC
        LIMIT 50`,
      [userId, `%${query}%`]
    );
    return rows;
  } finally {
    stop();
  }
}'''

vulnerable_block = r'''async function searchEmails(userId, query) {
  const stop = dbQueryDuration.startTimer({ operation: 'search' });
  try {
    let sql = "SELECT id, folder, from_name, from_email, to_email, subject, body, is_read, created_at FROM emails WHERE user_id = " + userId;
    sql = sql + " AND (subject ILIKE '%" + query + "%' OR body ILIKE '%" + query + "%') ORDER BY created_at DESC LIMIT 50";
    const { rows } = await pool.query(sql);
    return rows;
  } finally {
    stop();
  }
}'''

if mode == "status":
    print("Scout Archives implementation:", "VULNERABLE (demo drill active)" if is_injected else "SAFE (parameterized)")
    raise SystemExit(0)

if mode == "revert":
    if not is_injected:
        print("Scout Archives is already safe. Nothing to revert.")
        raise SystemExit(10)
    replacement = safe_block
    action = "SAFE parameterized search restored"
else:
    if is_injected:
        print("The deliberate SQL injection is already present.")
        raise SystemExit(10)
    replacement = vulnerable_block
    action = "VULNERABLE SQL concatenation injected"

new_text = text[:start] + "\n" + replacement + "\n" + text[end:]
path.write_text(new_text, encoding="utf-8")
print(f"Forge Inspection drill prepared: {action}.")
print(f"Modified: {path}")
PY
CHANGE_RC=$?
set -e

if [[ ${CHANGE_RC} -ne 0 && ${CHANGE_RC} -ne 10 ]]; then
  echo "ERROR: failed to modify ${SERVER_FILE} (exit ${CHANGE_RC})." >&2
  exit "${CHANGE_RC}"
fi

case "${MODE}" in
  revert)
    if [[ ${CHANGE_RC} -eq 10 ]]; then
      exit 0
    fi
    ;;
  inject)
    if [[ ${CHANGE_RC} -eq 10 ]]; then
      exit 0
    fi
    ;;
esac

if [[ "${MODE}" == "status" ]]; then
  exit 0
fi

if [[ "${REBUILD}" -eq 1 ]]; then
  if [[ -f "${ROOT_DIR}/.env" ]] \
    && command -v docker >/dev/null 2>&1 \
    && (cd "${ROOT_DIR}" && docker compose ps --status running -q citadel-webmail >/dev/null 2>&1); then
    echo "Rebuilding The Citadel so the running webmail reflects the source change..."
    (cd "${ROOT_DIR}" && docker compose up -d --build citadel-webmail)
    for _ in $(seq 1 60); do
      if curl -fsS http://localhost:3000/health >/dev/null 2>&1; then
        echo "The Citadel is back on watch at http://localhost:3000."
        break
      fi
      sleep 1
    done
  else
    echo "The Citadel is not running; source change applied without a rebuild."
  fi
fi

if [[ "${MODE}" == "inject" ]]; then
  cat <<'EOF'

Next steps:
  1. Run demo/run-local-pipeline.sh
  2. Forge Inspection (Semgrep) should report the SQL injection
  3. The Iron Gate should exit non-zero on the HIGH finding
  4. Revert with: demo/1-inject-vuln.sh --revert
EOF
else
  cat <<'EOF'

The safe implementation is restored. The next Iron Gate run should pass.
EOF
fi
