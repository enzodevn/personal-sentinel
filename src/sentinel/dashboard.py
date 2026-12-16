"""Local dashboard and its reduced, read-only telemetry projection."""

from __future__ import annotations

from contextlib import closing
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
import json
from pathlib import Path
import sqlite3

from sentinel.collectors.system import SystemCollector
from sentinel.storage import SCHEMA_VERSION
from sentinel.windows_events import CHANNEL_EVENT_IDS


LOOPBACK = "127.0.0.1"
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
    "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
}


def read_host_health() -> dict | None:
    """Project a live system sample without host identity or local paths."""
    try:
        sample = SystemCollector().collect().data
    except OSError:
        return None
    return {
        "sampled_at": datetime.now(UTC).isoformat(),
        "cpu_percent": sample.cpu_percent,
        "memory_percent": sample.memory_percent,
        "disk_percent": sample.disk_percent,
    }


def read_snapshot(database: Path) -> dict:
    """Return aggregate telemetry without host identifiers or raw event data."""
    now = datetime.now(UTC)
    first_hour = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=11)
    snapshot = {"version": 1, "generated_at": now.isoformat(), "state": "ready"}
    try:
        uri = database.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute("BEGIN")
            schema = connection.execute("PRAGMA user_version").fetchone()[0]
            if not 1 <= schema <= SCHEMA_VERSION:
                return {**snapshot, "state": "unsupported"}
            event_totals = {
                "all": connection.execute("SELECT COUNT(*) FROM events").fetchone()[0],
            }
            for key, source in (("process", "process.snapshot"), ("network", "network.snapshot")):
                event_totals[key] = connection.execute(
                    "SELECT COUNT(*) FROM events WHERE source = ?", (source,),
                ).fetchone()[0]
            latest = connection.execute("SELECT MAX(timestamp) FROM events").fetchone()[0]
            hours = {
                row["hour"]: row["count"]
                for row in connection.execute(
                    "SELECT substr(timestamp, 1, 13) AS hour, COUNT(*) AS count "
                    "FROM events WHERE timestamp >= ? AND timestamp <= ? GROUP BY hour",
                    (first_hour.isoformat(), now.isoformat()),
                )
            }
            checkpoints = {
                row[0] for row in connection.execute("SELECT source FROM source_checkpoints")
            }
            has_alerts = connection.execute(
                "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='detections'"
            ).fetchone() is not None
            alerts = []
            alert_total = None
            if has_alerts:
                alert_total = connection.execute("SELECT COUNT(*) FROM detections").fetchone()[0]
                for row in connection.execute(
                    "SELECT detection_id, rule_id, timestamp, risk_score, payload_json "
                    "FROM detections ORDER BY timestamp DESC, detection_id DESC LIMIT 10"
                ):
                    payload = json.loads(row["payload_json"])
                    alerts.append({
                        "id": row["detection_id"],
                        "rule_id": row["rule_id"],
                        "timestamp": row["timestamp"],
                        "risk_score": row["risk_score"],
                        "name": payload["name"],
                        "risk_level": payload["risk_level"],
                        "severity": payload["severity"],
                        "confidence": payload["confidence"],
                        "criteria": payload["criteria"],
                        "evidence": [
                            {
                                "source": item["source"],
                                "event_type": item["event_type"],
                                "source_event_id": item["source_event_id"],
                            }
                            for item in payload["evidence"][:8]
                        ],
                        "recommendations": payload["recommendations"][:5],
                    })
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, RuntimeError):
        try:
            state = "unavailable" if database.exists() else "missing"
        except OSError:
            state = "unavailable"
        return {**snapshot, "state": state}

    activity = []
    for offset in range(12):
        hour = (first_hour + timedelta(hours=offset)).isoformat()
        activity.append({"hour": hour, "count": hours.get(hour[:13], 0)})
    return {
        **snapshot,
        "events": event_totals,
        "last_event_at": latest,
        "activity": activity,
        "alerts": alerts,
        "alert_total": alert_total,
        "sources": [
            {"channel": channel, "checkpoint_recorded": channel in checkpoints}
            for channel in CHANNEL_EVENT_IDS
        ],
    }


def create_server(database: Path, port: int) -> ThreadingHTTPServer:
    root = files("sentinel").joinpath("dashboard_assets")
    assets = {
        route: (content_type, root.joinpath(name).read_bytes())
        for route, (name, content_type) in ASSETS.items()
    }

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(5)
            super().setup()

        def do_GET(self):
            if (
                self.headers.get_all("Host") != [f"{LOOPBACK}:{self.server.server_port}"]
                or self.headers.get("Sec-Fetch-Site") == "cross-site"
                or self.headers.get("Origin") not in (
                    None, f"http://{LOOPBACK}:{self.server.server_port}"
                )
            ):
                self.reply(403, "text/plain", b"Forbidden")
            elif self.path == "/api/v1/snapshot":
                snapshot = read_snapshot(database)
                snapshot["host_health"] = read_host_health()
                body = json.dumps(snapshot).encode("utf-8")
                self.reply(200, "application/json; charset=utf-8", body)
            elif self.path in assets:
                self.reply(200, *assets[self.path])
            else:
                self.reply(404, "text/plain", b"Not found")

        def reply(self, status: int, content_type: str, body: bytes):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'self'; style-src 'self'; "
                             "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    return ThreadingHTTPServer((LOOPBACK, port), Handler)


def serve_dashboard(database: Path, port: int) -> int:
    try:
        with create_server(database, port) as server:
            print(f"Sentinel dashboard: http://{LOOPBACK}:{server.server_port}/ (Ctrl+C to stop)", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        print("\nDashboard stopped.")
    except OSError as error:
        print(f"Could not start the dashboard: {error}")
        return 1
    return 0
