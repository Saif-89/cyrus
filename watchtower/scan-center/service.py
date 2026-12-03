#!/usr/bin/env python3
"""Internal, allowlisted scanner worker for the Security Center."""

from __future__ import annotations

import hmac
import json
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


HOST = os.environ.get("SCAN_CENTER_HOST", "0.0.0.0")
PORT = int(os.environ.get("SCAN_CENTER_PORT", "8081"))
TOKEN = os.environ.get("CYRUS_SCAN_API_TOKEN", "")
SOURCE = Path("/source")
JOB_DIR = Path("/reports/security-center")
REPORTS = JOB_DIR / "reports"
ZAP_API_URL = os.environ.get("ZAP_API_URL", "http://zap:8090").rstrip("/")
TARGET_URL = "http://citadel-webmail:3000"
PUSHGATEWAY_URL = os.environ.get("PUSHGATEWAY_URL", "http://pushgateway:9091")
VALID_SCANNERS = {"sast", "sca", "secrets", "dast"}
SCAN_FILES = (
    "semgrep.json",
    "gitleaks.json",
    "trivy-fs.json",
    "trivy-image.json",
    "zap.json",
    "security-gate.json",
)
REPORT_FILES = {
    "sast": ("semgrep", "semgrep.json"),
    "secrets": ("gitleaks", "gitleaks.json"),
    "sca": ("trivy", "trivy-fs.json"),
    "dast": ("zap", "zap.json"),
}
MAX_REPORT_SIZE = 20 * 1024 * 1024
JOB_LOCK = threading.RLock()
ACTIVE_JOB_ID: str | None = None
MAX_BODY = 16 * 1024


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_job(job: dict[str, Any]) -> None:
    with JOB_LOCK:
        JOB_DIR.mkdir(parents=True, exist_ok=True)
        latest_temp = JOB_DIR / ".latest.tmp"
        latest_temp.write_text(json.dumps(job, indent=2) + "\n", encoding="utf-8")
        os.replace(latest_temp, JOB_DIR / "latest.json")


def read_job(job_id: str | None = None) -> dict[str, Any] | None:
    path = JOB_DIR / "latest.json"
    if not path.is_file():
        return None
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if job_id is not None and value.get("id") != job_id:
        return None
    return value


def recover_interrupted_job() -> None:
    job = read_job()
    if job is not None and job.get("status") in {"queued", "running"}:
        job["status"] = "failed"
        job["finished_at"] = utc_now()
        job["error"] = "The scanner worker restarted before this job completed."
        write_job(job)


def require_source() -> None:
    if not (SOURCE / "citadel-webmail").is_dir():
        raise RuntimeError("The read-only source tree is not mounted at /source.")
    if not (SOURCE / "security" / "semgrep-rules.yml").is_file():
        raise RuntimeError("The CYRUS security rules are missing from the source mount.")


def run_command(name: str, arguments: list[str], timeout: int) -> None:
    environment = os.environ.copy()
    environment["HOME"] = "/tmp"
    try:
        result = subprocess.run(
            arguments,
            cwd=SOURCE,
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{name} exceeded its {timeout}-second time limit.") from exc
    if result.returncode != 0:
        output = (result.stdout or "").strip()[-2000:]
        raise RuntimeError(f"{name} exited with status {result.returncode}: {output}")


def run_sast() -> None:
    run_command("Semgrep", [
        "semgrep", "scan",
        "--config", "/source/security/semgrep-rules.yml",
        "--json", "--output", str(REPORTS / "semgrep.json"),
        "--metrics=off", "--quiet",
        "--exclude", ".env", "--exclude", "reports", "--exclude", ".git",
        ".",
    ], 900)


def run_secrets() -> None:
    run_command("Gitleaks", [
        "gitleaks", "detect",
        "--source", "/source",
        "--config", "/source/security/.gitleaks.toml",
        "--report-format", "json",
        "--report-path", str(REPORTS / "gitleaks.json"),
        "--no-git", "--redact", "--exit-code", "0",
    ], 300)


def run_sca() -> None:
    run_command("Trivy filesystem scan", [
        "trivy", "fs",
        "--timeout", "10m",
        "--format", "json",
        "--output", str(REPORTS / "trivy-fs.json"),
        "--scanners", "vuln,secret,misconfig",
        "--severity", "CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN",
        "--ignore-unfixed",
        "--skip-dirs", "reports",
        "--skip-dirs", "node_modules",
        "--skip-files", ".env",
        "--skip-files", ".env.example",
        "--quiet", ".",
    ], 900)


def zap_request(endpoint: str, parameters: dict[str, str] | None = None) -> dict[str, Any]:
    url = f"{ZAP_API_URL}{endpoint}"
    if parameters:
        url = f"{url}?{urllib.parse.urlencode(parameters)}"
    request = urllib.request.Request(url)
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"OWASP ZAP API request failed: {exc}") from exc
    if not isinstance(payload, dict):
        raise RuntimeError("OWASP ZAP returned an invalid API response.")
    return payload


def wait_for_zap() -> None:
    deadline = time.monotonic() + 120
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            version = zap_request("/JSON/core/view/version/")
            if version.get("version"):
                return
        except RuntimeError as exc:
            last_error = exc
        time.sleep(2)
    raise RuntimeError(f"OWASP ZAP did not become ready: {last_error or 'startup timeout'}")


def run_dast() -> None:
    wait_for_zap()
    scan = zap_request("/JSON/spider/action/scan/", {
        "url": TARGET_URL,
        "maxChildren": "10",
        "recurse": "true",
    })
    scan_id = str(scan.get("scan", ""))
    if not scan_id.isdigit():
        raise RuntimeError("OWASP ZAP did not return a spider scan identifier.")

    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        status = zap_request("/JSON/spider/view/status/", {"scanId": scan_id})
        if str(status.get("status")) == "100":
            break
        time.sleep(2)
    else:
        raise RuntimeError("OWASP ZAP spider exceeded its 300-second time limit.")

    passive_deadline = time.monotonic() + 180
    while time.monotonic() < passive_deadline:
        queue = zap_request("/JSON/pscan/view/recordsToScan/")
        if int(queue.get("recordsToScan", "0")) == 0:
            break
        time.sleep(2)
    else:
        raise RuntimeError("OWASP ZAP passive scan queue did not drain within 180 seconds.")

    result = zap_request("/JSON/core/view/alerts/", {"baseurl": TARGET_URL})
    alerts = result.get("alerts", [])
    if not isinstance(alerts, list):
        raise RuntimeError("OWASP ZAP returned an invalid alerts list.")
    report = {"site": [{"name": TARGET_URL, "alerts": alerts}]}
    (REPORTS / "zap.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def evaluate_opa(report_path: Path) -> dict[str, Any]:
    def evaluate(query: str) -> Any:
        result = subprocess.run(
            [
                "opa", "eval", "--format", "json",
                "--input", str(report_path),
                "--data", "/app/security/policies/cyrus.rego",
                query,
            ],
            cwd=SOURCE,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(f"OPA evaluation failed: {result.stderr.strip()[-1000:]}")
        payload = json.loads(result.stdout)
        results = payload.get("result") or []
        if not results:
            return []
        return results[0]["expressions"][0]["value"]

    allowed = evaluate("data.cyrus.iron_gate.allow") is True
    reasons = evaluate("data.cyrus.iron_gate.deny")
    return {
        "engine": "Open Policy Agent",
        "policy": "security/policies/cyrus.rego",
        "decision": "allow" if allowed else "deny",
        "reasons": reasons,
        "evaluated_at": utc_now(),
    }


def verify_policy_tests() -> dict[str, Any]:
    result = subprocess.run(
        ["opa", "test", "/app/security/policies", "-v"],
        cwd=SOURCE,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=30,
        check=False,
    )
    if result.returncode != 0:
        output = (result.stdout or "").strip()[-2000:]
        raise RuntimeError(f"OPA policy tests failed: {output}")
    match = re.search(r"PASS:\s*(\d+)/(\d+)", result.stdout or "")
    if not match:
        raise RuntimeError("OPA policy tests did not report a verifiable test count.")
    return {
        "status": "passed",
        "passed": int(match.group(1)),
        "total": int(match.group(2)),
        "verified_at": utc_now(),
    }


def run_gate() -> tuple[dict[str, Any], dict[str, Any]]:
    required = ["semgrep", "gitleaks", "trivy", "zap"]
    policy_tests = verify_policy_tests()
    run_command("The Iron Gate report", [
        "python", "/app/security/gatekeeper.py",
        "--reports-dir", str(REPORTS),
        "--require", ",".join(required),
        "--output", str(REPORTS / "security-gate.json"),
        "--pushgateway", PUSHGATEWAY_URL,
        "--defer-gate",
    ], 120)
    summary = json.loads((REPORTS / "security-gate.json").read_text(encoding="utf-8"))
    policy = evaluate_opa(REPORTS / "security-gate.json")
    policy["tests"] = policy_tests
    summary["opa"] = policy
    summary["gate"] = "FORTRESS SECURE" if policy["decision"] == "allow" else "GATE BREACHED"
    summary["gate_ok"] = policy["decision"] == "allow"
    (REPORTS / "security-gate.json").write_text(
        json.dumps(summary, indent=2) + "\n",
        encoding="utf-8",
    )
    return summary, policy


def execute_job(job: dict[str, Any]) -> None:
    global ACTIVE_JOB_ID
    scanner_errors = []
    try:
        require_source()
        REPORTS.mkdir(parents=True, exist_ok=True)
        for name in SCAN_FILES:
            (REPORTS / name).unlink(missing_ok=True)
        runners = {
            "sast": ("Semgrep SAST", run_sast),
            "secrets": ("Gitleaks secret scan", run_secrets),
            "sca": ("Trivy software composition and configuration scan", run_sca),
            "dast": ("OWASP ZAP passive baseline DAST", run_dast),
        }
        for scanner in job["scanners"]:
            label, runner = runners[scanner]
            job["status"] = "running"
            job["current_scanner"] = scanner
            job["message"] = f"Running {label}."
            write_job(job)
            try:
                runner()
            except Exception as exc:
                scanner_errors.append(f"{scanner.upper()}: {str(exc)[:1000]}")

        summary, policy = run_gate()
        job["summary"] = summary
        job["policy"] = policy
        if scanner_errors:
            job["status"] = "failed"
            job["error"] = "\n".join(scanner_errors)
            job["message"] = "Partial scan results are shown; one or more scanners failed."
        else:
            job["status"] = "completed"
            job["message"] = (
                "OPA allowed the scan result."
                if policy["decision"] == "allow"
                else "OPA blocked the scan result."
            )
    except Exception as exc:
        job["status"] = "failed"
        job["error"] = str(exc)[:2000]
        job["message"] = "The scan did not complete successfully."
    finally:
        job["current_scanner"] = None
        job["finished_at"] = utc_now()
        with JOB_LOCK:
            ACTIVE_JOB_ID = None
            write_job(job)


class ScanCenterHandler(BaseHTTPRequestHandler):
    server_version = "CYRUS-Scan-Center/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        print(json.dumps({
            "level": "info",
            "service": "scan-center",
            "event_type": "http_request",
            "msg": fmt % args,
            "client": self.client_address[0],
        }), flush=True)

    def send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def authorized(self) -> bool:
        presented = self.headers.get("X-Cyrus-Scan-Token", "")
        try:
            return bool(TOKEN) and hmac.compare_digest(presented, TOKEN)
        except TypeError:
            return False

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self.send_json(200, {"status": "ok", "service": "scan-center"})
            return
        if not self.authorized():
            self.send_json(401, {"error": "Internal scanner authorization failed."})
            return

        if self.path == "/scans/latest":
            job = read_job()
            self.send_json(200, {"job": job})
            return
        report_match = re.fullmatch(r"/scans/([0-9a-f-]{36})/reports/(sast|secrets|sca|dast)", self.path)
        if report_match:
            try:
                job_id = str(uuid.UUID(report_match.group(1)))
            except ValueError:
                self.send_json(400, {"error": "Invalid scan identifier."})
                return
            scanner = report_match.group(2)
            job = read_job(job_id)
            if job is None:
                self.send_json(404, {"error": "Scan not found."})
                return
            scanner_key, filename = REPORT_FILES[scanner]
            summary = job.get("summary")
            status = summary.get("scanner_status", {}) if isinstance(summary, dict) else {}
            if not status.get(scanner_key):
                self.send_json(404, {"error": "The requested scanner report is not ready."})
                return
            report_path = REPORTS / filename
            try:
                if report_path.stat().st_size > MAX_REPORT_SIZE:
                    self.send_json(413, {"error": "The scanner report is too large to download."})
                    return
                report = json.loads(report_path.read_text(encoding="utf-8"))
            except FileNotFoundError:
                self.send_json(404, {"error": "The scanner report is no longer available."})
                return
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                self.send_json(500, {"error": f"The scanner report could not be read: {exc}"})
                return
            self.send_json(200, {
                "scan": {
                    "id": job["id"],
                    "status": job["status"],
                    "started_at": job.get("started_at"),
                    "finished_at": job.get("finished_at"),
                },
                "summary": {
                    "generated_at": summary.get("generated_at"),
                    "gate": summary.get("gate"),
                    "score": summary.get("score"),
                    "scanner_counts": summary.get("scanner_counts", {}).get(scanner_key, {}),
                    "opa": summary.get("opa"),
                },
                "report": report,
            })
            return
        match = re.fullmatch(r"/scans/([0-9a-f-]{36})", self.path)
        if match:
            try:
                job_id = str(uuid.UUID(match.group(1)))
            except ValueError:
                self.send_json(400, {"error": "Invalid scan identifier."})
                return
            job = read_job(job_id)
            if job is None:
                self.send_json(404, {"error": "Scan not found."})
                return
            self.send_json(200, {"job": job})
            return
        self.send_json(404, {"error": "Not found."})

    def do_POST(self) -> None:  # noqa: N802
        global ACTIVE_JOB_ID
        if self.path != "/scans":
            self.send_json(404, {"error": "Not found."})
            return
        if not self.authorized():
            self.send_json(401, {"error": "Internal scanner authorization failed."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            self.send_json(400, {"error": "Scan request body is required and must be under 16 KB."})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.send_json(400, {"error": "Scan request must be valid JSON."})
            return
        scanners = payload.get("scanners") if isinstance(payload, dict) else None
        if not isinstance(scanners, list) or not scanners:
            self.send_json(400, {"error": "Select at least one scanner."})
            return
        if any(not isinstance(item, str) or item not in VALID_SCANNERS for item in scanners):
            self.send_json(400, {"error": "The request includes an unsupported scanner."})
            return
        scanners = list(dict.fromkeys(scanners))

        with JOB_LOCK:
            if ACTIVE_JOB_ID is not None:
                self.send_json(409, {"error": "A security scan is already running."})
                return
            job_id = str(uuid.uuid4())
            ACTIVE_JOB_ID = job_id
            job: dict[str, Any] = {
                "id": job_id,
                "status": "queued",
                "scanners": scanners,
                "current_scanner": None,
                "started_at": utc_now(),
                "finished_at": None,
                "message": "Security scan queued.",
                "summary": None,
                "policy": None,
                "error": None,
            }
            write_job(job)
            threading.Thread(target=execute_job, args=(job,), daemon=True).start()
        self.send_json(202, {"job": job})


def main() -> int:
    if len(TOKEN) < 40:
        raise RuntimeError("CYRUS_SCAN_API_TOKEN must contain at least 40 characters.")
    JOB_DIR.mkdir(parents=True, exist_ok=True)
    recover_interrupted_job()
    server = ThreadingHTTPServer((HOST, PORT), ScanCenterHandler)
    print(json.dumps({
        "level": "info",
        "service": "scan-center",
        "msg": "The isolated scanner service is ready",
        "address": f"{HOST}:{PORT}",
    }), flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
