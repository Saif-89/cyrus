#!/usr/bin/env python3
"""The War Horn webhook receiver.

Accepts Grafana Alerting webhook payloads, prints a structured line to
stdout, and exposes a small health endpoint for Docker healthchecks.
"""

from __future__ import annotations

import json
import hmac
import os
import signal
import sys
import threading
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


HOST = os.environ.get("WAR_HORN_HOST", "0.0.0.0")
PORT = int(os.environ.get("WAR_HORN_PORT", "8080"))
MAX_BODY = 1024 * 1024
STATUS_TOKEN = os.environ.get("WAR_HORN_STATUS_TOKEN", "")
ALERTS_LOCK = threading.Lock()
ACTIVE_ALERTS: dict[str, dict] = {}
ALERT_EVENTS = deque(maxlen=200)
ALERT_STATE_KNOWN = False


class WarHornHandler(BaseHTTPRequestHandler):
    server_version = "CYRUS-WarHorn/1.0"

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        return

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path in ("/health", "/healthz"):
            self._send(200, {
                "status": "ok",
                "warrior": "The War Horn (Incident Alerting)",
                "time": datetime.now(timezone.utc).isoformat(),
            })
            return
        if self.path == "/alerts":
            presented = self.headers.get("X-Cyrus-War-Horn-Token", "")
            try:
                authorized = bool(STATUS_TOKEN) and hmac.compare_digest(presented, STATUS_TOKEN)
            except TypeError:
                authorized = False
            if not authorized:
                self._send(401, {"error": "Internal War Horn authorization failed."})
                return
            with ALERTS_LOCK:
                alerts = list(ACTIVE_ALERTS.values())
                events = list(ALERT_EVENTS)
                known = ALERT_STATE_KNOWN
            self._send(200, {
                "status": "ok",
                "known": known,
                "firing_count": len(alerts),
                "alerts": alerts,
                "events": events,
            })
            return
        self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path not in ("/webhook", "/", "/alerts"):
            self._send(404, {"error": "not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0

        if length > MAX_BODY:
            self._send(413, {"error": "payload too large"})
            return

        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send(400, {"error": "invalid JSON"})
            return

        alerts = payload.get("alerts", []) if isinstance(payload, dict) else []
        if not isinstance(alerts, list):
            alerts = []

        global ALERT_STATE_KNOWN
        normalized_alerts = []
        firing_count = 0
        resolved_count = 0
        received_at = datetime.now(timezone.utc).isoformat()
        with ALERTS_LOCK:
            ALERT_STATE_KNOWN = True
            for alert in alerts:
                if not isinstance(alert, dict):
                    continue
                labels = alert.get("labels")
                annotations = alert.get("annotations")
                labels = labels if isinstance(labels, dict) else {}
                annotations = annotations if isinstance(annotations, dict) else {}
                status = str(alert.get("status") or payload.get("status") or "unknown").lower()
                name = str(labels.get("alertname") or "Grafana alert")
                normalized = {
                    "name": name,
                    "severity": str(labels.get("severity") or "unknown").lower(),
                    "status": status,
                    "summary": str(annotations.get("summary") or ""),
                }
                key = str(alert.get("fingerprint") or json.dumps(labels, sort_keys=True))
                normalized_alerts.append(normalized)
                previous = ACTIVE_ALERTS.get(key)
                event = {
                    **normalized,
                    "active_since": (
                        (previous or {}).get("active_since")
                        or alert.get("startsAt")
                        or received_at
                    ) if status == "firing" else None,
                    "received_at": received_at,
                }
                ALERT_EVENTS.append(event)
                if status == "firing":
                    ACTIVE_ALERTS[key] = event
                    firing_count += 1
                elif status == "resolved":
                    ACTIVE_ALERTS.pop(key, None)
                    resolved_count += 1
        record = {
            "level": "warn" if firing_count else "info",
            "service": "war-horn",
            "warrior": "The War Horn (Incident Alerting)",
            "event_type": "alert_notification",
            "msg": f"Grafana alert update: {firing_count} firing, {resolved_count} resolved",
            "received_at": received_at,
            "status": payload.get("status") if isinstance(payload, dict) else None,
            "alert_count": len(alerts),
            "firing_count": firing_count,
            "resolved_count": resolved_count,
            "alerts": normalized_alerts,
        }
        print(json.dumps(record), flush=True)
        self._send(200, {"received": True, "alerts": len(alerts)})


def main() -> int:
    if len(STATUS_TOKEN) < 40:
        raise RuntimeError("WAR_HORN_STATUS_TOKEN must contain at least 40 characters.")
    server = ThreadingHTTPServer((HOST, PORT), WarHornHandler)
    print(json.dumps({
        "level": "info",
        "service": "war-horn",
        "msg": "The War Horn is listening",
        "address": f"{HOST}:{PORT}",
    }), flush=True)

    def shutdown(signum, frame):  # noqa: ARG001
        print(json.dumps({
            "level": "info",
            "service": "war-horn",
            "msg": "The War Horn falls silent",
            "signal": signum,
        }), flush=True)
        server.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
