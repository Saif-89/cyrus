#!/usr/bin/env python3
"""CYRUS The Iron Gate - unified DevSecOps policy engine.

Parses Semgrep, Trivy, Gitleaks, and OWASP ZAP JSON reports, publishes
security telemetry to Prometheus Pushgateway, writes a consolidated
security summary, and fails the pipeline on HIGH or CRITICAL findings.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
FAIL_SEVERITIES = ("HIGH", "CRITICAL")
WEIGHTS = {
    "CRITICAL": 25,
    "HIGH": 10,
    "MEDIUM": 3,
    "LOW": 1,
    "UNKNOWN": 2,
}

WARRIORS = {
    "semgrep": "Forge Inspection (SAST)",
    "gitleaks": "Spy Catcher (Secret Scanning)",
    "trivy": "Supply Line Audit (SCA & Container Security)",
    "zap": "Mock Siege (DAST)",
}

DEFAULT_REPORTS = {
    "semgrep": "reports/semgrep.json",
    "gitleaks": "reports/gitleaks.json",
    "trivy_fs": "reports/trivy-fs.json",
    "trivy_image": "reports/trivy-image.json",
    "zap": "reports/zap.json",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_severity(value: Any, fallback: str = "UNKNOWN") -> str:
    raw = str(value or "").strip().upper()
    aliases = {
        "CRITICAL": "CRITICAL",
        "HIGH": "HIGH",
        "ERROR": "HIGH",
        "SECRET": "HIGH",
        "MEDIUM": "MEDIUM",
        "WARNING": "MEDIUM",
        "WARN": "MEDIUM",
        "MODERATE": "MEDIUM",
        "LOW": "LOW",
        "INFO": "LOW",
        "INFORMATIONAL": "LOW",
        "UNKNOWN": "UNKNOWN",
        "NONE": "UNKNOWN",
    }
    return aliases.get(raw, fallback)


def load_json(path: Path) -> tuple[Any | None, str | None]:
    if not path.exists():
        return None, "missing"
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle), None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, str(exc)


def finding(
    scanner: str,
    severity: str,
    title: str,
    *,
    rule: str | None = None,
    file: str | None = None,
    line: int | None = None,
    url: str | None = None,
    message: str | None = None,
    target: str | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "scanner": scanner,
        "severity": normalize_severity(severity),
        "title": title or "Unnamed finding",
    }
    if rule:
        item["rule"] = str(rule)
    if file:
        item["file"] = str(file)
    if line is not None:
        item["line"] = line
    if url:
        item["url"] = str(url)
    if message:
        item["message"] = str(message)[:500]
    if target:
        item["target"] = str(target)
    return item


def parse_semgrep(data: Any) -> list[dict[str, Any]]:
    if not isinstance(data, dict):
        raise ValueError("Semgrep report must be a JSON object")
    results = data.get("results") or []
    if not isinstance(results, list):
        raise ValueError("Semgrep results must be a list")

    findings: list[dict[str, Any]] = []
    for result in results:
        if not isinstance(result, dict):
            continue
        extra = result.get("extra") or {}
        metadata = extra.get("metadata") or {}
        severity = normalize_severity(metadata.get("severity") or extra.get("severity"))
        start = result.get("start") or {}
        findings.append(finding(
            "semgrep",
            severity,
            extra.get("message") or result.get("check_id") or "SAST finding",
            rule=result.get("check_id"),
            file=result.get("path"),
            line=start.get("line"),
            message=extra.get("message"),
        ))
    return findings


def parse_gitleaks(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, dict):
        raw_findings = data.get("findings") or data.get("Results") or []
    elif isinstance(data, list):
        raw_findings = data
    else:
        raise ValueError("Gitleaks report must be a JSON array or object")

    if not isinstance(raw_findings, list):
        raise ValueError("Gitleaks findings must be a list")

    findings: list[dict[str, Any]] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        findings.append(finding(
            "gitleaks",
            normalize_severity(item.get("Severity") or item.get("severity") or "HIGH"),
            item.get("Description") or item.get("RuleID") or "Potential secret",
            rule=item.get("RuleID") or item.get("Rule"),
            file=item.get("File") or item.get("file"),
            line=item.get("StartLine") or item.get("line"),
            message="Secret value intentionally omitted from the report.",
        ))
    return findings


def parse_trivy(data: Any, target: str) -> list[dict[str, Any]]:
    if not isinstance(data, dict):
        raise ValueError("Trivy report must be a JSON object")
    results = data.get("Results") or []
    if not isinstance(results, list):
        raise ValueError("Trivy Results must be a list")

    findings: list[dict[str, Any]] = []
    for result in results:
        if not isinstance(result, dict):
            continue
        target_name = result.get("Target") or target

        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            findings.append(finding(
                "trivy",
                normalize_severity(vuln.get("Severity")),
                vuln.get("Title") or vuln.get("VulnerabilityID") or "Vulnerability",
                rule=vuln.get("VulnerabilityID"),
                file=target_name,
                message=vuln.get("Description"),
                target=target,
            ))

        for secret in result.get("Secrets") or []:
            if not isinstance(secret, dict):
                continue
            findings.append(finding(
                "trivy",
                normalize_severity(secret.get("Severity") or "HIGH"),
                secret.get("Title") or "Secret detected",
                rule=secret.get("RuleID"),
                file=target_name,
                line=secret.get("StartLine"),
                message="Secret value intentionally omitted from the report.",
                target=target,
            ))

        for misconfig in result.get("Misconfigurations") or []:
            if not isinstance(misconfig, dict):
                continue
            if str(misconfig.get("Status", "")).upper() == "PASS":
                continue
            findings.append(finding(
                "trivy",
                normalize_severity(misconfig.get("Severity")),
                misconfig.get("Title") or misconfig.get("ID") or "Misconfiguration",
                rule=misconfig.get("ID"),
                file=target_name,
                message=misconfig.get("Message"),
                target=target,
            ))

    return findings


def parse_zap(data: Any) -> list[dict[str, Any]]:
    if not isinstance(data, dict):
        raise ValueError("ZAP report must be a JSON object")

    sites = data.get("site") or data.get("sites") or []
    if isinstance(sites, dict):
        sites = [sites]
    if not isinstance(sites, list):
        raise ValueError("ZAP site data must be a list")

    risk_map = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "LOW"}
    findings: list[dict[str, Any]] = []

    for site in sites:
        if not isinstance(site, dict):
            continue
        alerts = site.get("alerts") or []
        if not isinstance(alerts, list):
            continue
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            risk = str(alert.get("riskcode", ""))
            severity = normalize_severity(
                risk_map.get(risk) or alert.get("riskdesc") or alert.get("severity")
            )
            instances = alert.get("instances") or []
            first_url = None
            if isinstance(instances, list) and instances and isinstance(instances[0], dict):
                first_url = instances[0].get("uri")
            findings.append(finding(
                "zap",
                severity,
                alert.get("alert") or alert.get("name") or "DAST finding",
                rule=alert.get("pluginid"),
                url=first_url,
                message=alert.get("riskdesc") or alert.get("desc"),
            ))
    return findings


def run_scanner(
    scanner: str,
    paths: list[Path],
    parser: Callable[[Any], list[dict[str, Any]]],
    warnings: list[str],
    errors: list[str],
) -> tuple[list[dict[str, Any]], bool, float]:
    started = time.perf_counter()
    present_paths = [path for path in paths if path.exists()]
    findings: list[dict[str, Any]] = []
    usable = False

    if not present_paths:
        warnings.append(f"{scanner}: no report found at {', '.join(str(path) for path in paths)}")
        return findings, usable, time.perf_counter() - started

    for path in present_paths:
        data, error = load_json(path)
        if error == "missing":
            continue
        if error:
            errors.append(f"{scanner}: failed to read {path}: {error}")
            continue
        try:
            findings.extend(parser(data))
            usable = True
        except (ValueError, TypeError, KeyError) as exc:
            errors.append(f"{scanner}: failed to parse {path}: {exc}")

    return findings, usable, time.perf_counter() - started


def run_trivy(
    fs_path: Path,
    image_path: Path,
    warnings: list[str],
    errors: list[str],
) -> tuple[list[dict[str, Any]], bool, float]:
    started = time.perf_counter()
    findings: list[dict[str, Any]] = []
    usable = False
    any_present = False

    for path, target in ((fs_path, "filesystem"), (image_path, "image")):
        if not path.exists():
            warnings.append(f"trivy: no {target} report found at {path}")
            continue
        any_present = True
        data, error = load_json(path)
        if error:
            errors.append(f"trivy: failed to read {path}: {error}")
            continue
        try:
            findings.extend(parse_trivy(data, target))
            usable = True
        except (ValueError, TypeError, KeyError) as exc:
            errors.append(f"trivy: failed to parse {path}: {exc}")

    if not any_present:
        warnings.append("trivy: no filesystem or image report was available")
    return findings, usable, time.perf_counter() - started


def prom_escape(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def build_metrics(
    counts: dict[str, dict[str, int]],
    scanner_status: dict[str, int],
    scanner_durations: dict[str, float],
    score: int,
    gate_ok: bool,
    pipeline_errors: int,
) -> str:
    lines: list[str] = [
        "# HELP cyrus_security_findings Security findings by scanner and severity",
        "# TYPE cyrus_security_findings gauge",
    ]
    for scanner in ("semgrep", "gitleaks", "trivy", "zap"):
        for severity in SEVERITIES:
            value = counts.get(scanner, {}).get(severity, 0)
            lines.append(
                f'cyrus_security_findings{{scanner="{prom_escape(scanner)}",severity="{severity}"}} {value}'
            )

    lines.extend([
        "# HELP cyrus_security_gate_status Iron Gate verdict: 1 secure, 0 blocked",
        "# TYPE cyrus_security_gate_status gauge",
        f'cyrus_security_gate_status{{gate="iron"}} {1 if gate_ok else 0}',
        "# HELP cyrus_security_score Aggregate security score from 0 to 100",
        "# TYPE cyrus_security_score gauge",
        f"cyrus_security_score {score}",
        "# HELP cyrus_security_gate_findings_total Findings grouped by severity across all scanners",
        "# TYPE cyrus_security_gate_findings_total gauge",
    ])
    for severity in SEVERITIES:
        total = sum(counts.get(scanner, {}).get(severity, 0) for scanner in counts)
        lines.append(f'cyrus_security_gate_findings_total{{severity="{severity}"}} {total}')

    lines.extend([
        "# HELP cyrus_security_scan_duration_seconds Time spent parsing scanner reports",
        "# TYPE cyrus_security_scan_duration_seconds gauge",
    ])
    for scanner, duration in scanner_durations.items():
        lines.append(
            f'cyrus_security_scan_duration_seconds{{scanner="{prom_escape(scanner)}"}} {duration:.6f}'
        )

    lines.extend([
        "# HELP cyrus_security_scanner_status Scanner report usability: 1 usable, 0 missing or invalid",
        "# TYPE cyrus_security_scanner_status gauge",
    ])
    for scanner in ("semgrep", "gitleaks", "trivy", "zap"):
        lines.append(
            f'cyrus_security_scanner_status{{scanner="{prom_escape(scanner)}"}} {scanner_status.get(scanner, 0)}'
        )

    lines.extend([
        "# HELP cyrus_security_last_run_timestamp_seconds Unix timestamp of the last Iron Gate run",
        "# TYPE cyrus_security_last_run_timestamp_seconds gauge",
        f"cyrus_security_last_run_timestamp_seconds {int(time.time())}",
        "# HELP cyrus_security_pipeline_errors Number of report or pipeline errors",
        "# TYPE cyrus_security_pipeline_errors gauge",
        f"cyrus_security_pipeline_errors {pipeline_errors}",
    ])
    return "\n".join(lines) + "\n"


def push_to_gateway(base_url: str, job: str, payload: str, timeout: float) -> None:
    base = base_url.rstrip("/")
    encoded_job = urllib.parse.quote(job, safe="")
    delete_url = f"{base}/metrics/job/{encoded_job}"

    try:
        request = urllib.request.Request(delete_url, method="DELETE")
        with urllib.request.urlopen(request, timeout=timeout):
            pass
    except urllib.error.HTTPError as exc:
        if exc.code not in (404, 405):
            raise
    except urllib.error.URLError:
        pass

    request = urllib.request.Request(
        delete_url,
        data=payload.encode("utf-8"),
        method="POST",
        headers={"Content-Type": "text/plain; version=0.0.4; charset=utf-8"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        response.read()


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="CYRUS The Iron Gate - parse security reports and enforce policy",
    )
    parser.add_argument("--reports-dir", default="reports", help="Directory containing scanner reports")
    parser.add_argument("--semgrep", default=None, help="Path to the Semgrep JSON report")
    parser.add_argument("--gitleaks", default=None, help="Path to the Gitleaks JSON report")
    parser.add_argument("--trivy-fs", default=None, help="Path to the Trivy filesystem JSON report")
    parser.add_argument("--trivy-image", default=None, help="Path to the Trivy image JSON report")
    parser.add_argument("--zap", default=None, help="Path to the OWASP ZAP JSON report")
    parser.add_argument(
        "--fail-on",
        default="HIGH,CRITICAL",
        help="Comma-separated severities that block the Iron Gate (default: HIGH,CRITICAL)",
    )
    parser.add_argument(
        "--require",
        default="semgrep,gitleaks,trivy,zap",
        help="Comma-separated scanners that must produce usable reports; use 'none' to disable",
    )
    parser.add_argument("--pushgateway", default=os.environ.get("PUSHGATEWAY_URL", ""),
                        help="Pushgateway base URL, for example http://localhost:9091")
    parser.add_argument("--job", default="cyrus-security-gate", help="Pushgateway job name")
    parser.add_argument("--output", default=None, help="Path for the consolidated JSON summary")
    parser.add_argument("--require-push", action="store_true", help="Fail when metrics cannot be pushed")
    parser.add_argument(
        "--defer-gate",
        action="store_true",
        help="Write reports and metrics without enforcing the gate; evaluate with OPA afterward",
    )
    parser.add_argument("--timeout", type=float, default=5.0, help="Pushgateway timeout in seconds")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    reports_dir = Path(args.reports_dir)
    paths = {
        "semgrep": Path(args.semgrep) if args.semgrep else reports_dir / Path(DEFAULT_REPORTS["semgrep"]).name,
        "gitleaks": Path(args.gitleaks) if args.gitleaks else reports_dir / Path(DEFAULT_REPORTS["gitleaks"]).name,
        "trivy_fs": Path(args.trivy_fs) if args.trivy_fs else reports_dir / Path(DEFAULT_REPORTS["trivy_fs"]).name,
        "trivy_image": Path(args.trivy_image) if args.trivy_image else reports_dir / Path(DEFAULT_REPORTS["trivy_image"]).name,
        "zap": Path(args.zap) if args.zap else reports_dir / Path(DEFAULT_REPORTS["zap"]).name,
    }

    fail_on = {
        normalize_severity(item)
        for item in args.fail_on.split(",")
        if item.strip()
    }
    fail_on = {severity for severity in fail_on if severity in SEVERITIES}
    if not fail_on:
        fail_on = set(FAIL_SEVERITIES)

    required = set()
    if args.require.strip().lower() != "none":
        required = {item.strip().lower() for item in args.require.split(",") if item.strip()}

    warnings: list[str] = []
    errors: list[str] = []
    details: list[dict[str, Any]] = []
    counts: dict[str, dict[str, int]] = {
        scanner: {severity: 0 for severity in SEVERITIES}
        for scanner in ("semgrep", "gitleaks", "trivy", "zap")
    }
    scanner_status: dict[str, int] = {}
    scanner_durations: dict[str, float] = {}

    scanner_runs = [
        ("semgrep", [paths["semgrep"]], parse_semgrep),
        ("gitleaks", [paths["gitleaks"]], parse_gitleaks),
        ("zap", [paths["zap"]], parse_zap),
    ]

    for scanner, scanner_paths, parser in scanner_runs:
        findings, usable, duration = run_scanner(scanner, scanner_paths, parser, warnings, errors)
        scanner_status[scanner] = 1 if usable else 0
        scanner_durations[scanner] = duration
        details.extend(findings)
        for item in findings:
            counts[scanner][item["severity"]] = counts[scanner].get(item["severity"], 0) + 1

    trivy_findings, trivy_usable, trivy_duration = run_trivy(
        paths["trivy_fs"], paths["trivy_image"], warnings, errors
    )
    scanner_status["trivy"] = 1 if trivy_usable else 0
    scanner_durations["trivy"] = trivy_duration
    details.extend(trivy_findings)
    for item in trivy_findings:
        counts["trivy"][item["severity"]] = counts["trivy"].get(item["severity"], 0) + 1

    missing_required = sorted(
        scanner for scanner in required if scanner_status.get(scanner, 0) != 1
    )
    if missing_required:
        errors.append(
            "required scanner reports missing or invalid: " + ", ".join(missing_required)
        )

    severity_totals = {
        severity: sum(counts[scanner].get(severity, 0) for scanner in counts)
        for severity in SEVERITIES
    }
    blocking_findings = sum(severity_totals.get(severity, 0) for severity in fail_on)
    pipeline_errors = len(errors)
    pipeline_ok = pipeline_errors == 0
    findings_ok = blocking_findings == 0
    gate_ok = findings_ok and pipeline_ok

    score = 100
    for severity in SEVERITIES:
        score -= severity_totals.get(severity, 0) * WEIGHTS[severity]
    score = max(0, min(100, score))

    if not details and not errors:
        warnings.append("No findings were present in the available reports")

    summary = {
        "warrior": "The Iron Gate (Automated Blocking Policy)",
        "generated_at": utc_now(),
        "gate": "FORTRESS SECURE" if gate_ok else "GATE BREACHED",
        "gate_ok": gate_ok,
        "pipeline_ok": pipeline_ok,
        "findings_ok": findings_ok,
        "score": score,
        "fail_on": sorted(fail_on),
        "blocking_findings": blocking_findings,
        "total_findings": sum(severity_totals.values()),
        "severity_totals": severity_totals,
        "scanner_counts": counts,
        "scanner_status": scanner_status,
        "scanner_durations_seconds": {
            scanner: round(duration, 6) for scanner, duration in scanner_durations.items()
        },
        "required_scanners": sorted(required),
        "missing_required": missing_required,
        "warnings": warnings,
        "errors": errors,
        "details": details[:200],
        "reports": {name: str(path) for name, path in paths.items()},
    }

    output_path = Path(args.output) if args.output else reports_dir / "security-gate.json"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("=" * 74)
    print("CYRUS - THE IRON GATE (Automated Blocking Policy)")
    print("The Defender of the Realm | unified DevSecOps verdict")
    print("=" * 74)
    for scanner in ("gitleaks", "semgrep", "trivy", "zap"):
        status = "READY" if scanner_status.get(scanner, 0) == 1 else "MISSING"
        counts_text = ", ".join(
            f"{severity}={counts[scanner].get(severity, 0)}" for severity in SEVERITIES
        )
        print(f"{WARRIORS[scanner]:<52} [{status}]")
        print(f"  {counts_text}")
    print("-" * 74)
    print(f"Security score:      {score}/100")
    print(f"Total findings:      {sum(severity_totals.values())}")
    print(f"Blocking findings:   {blocking_findings} ({', '.join(sorted(fail_on))})")
    print(f"Required scanners:   {', '.join(sorted(required)) if required else 'none'}")
    for warning in warnings:
        print(f"WARNING: {warning}")
    for error in errors:
        print(f"ERROR: {error}")
    print("-" * 74)
    print(f"Verdict: {summary['gate']}")
    print(f"Summary: {output_path}")

    metrics = build_metrics(
        counts,
        scanner_status,
        scanner_durations,
        score,
        gate_ok,
        pipeline_errors,
    )

    push_failed = False
    if args.pushgateway:
        try:
            push_to_gateway(args.pushgateway, args.job, metrics, args.timeout)
            print(f"Telemetry: pushed to Pushgateway at {args.pushgateway} (job={args.job})")
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
            push_failed = True
            print(f"WARNING: Pushgateway delivery failed: {exc}", file=sys.stderr)
    else:
        print("Telemetry: Pushgateway disabled (SSE reports still written)")

    if push_failed and args.require_push:
        return 2
    if args.defer_gate:
        print("Policy decision deferred to Open Policy Agent.")
        return 0
    if not findings_ok:
        return 1
    if not pipeline_ok:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
