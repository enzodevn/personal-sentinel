from datetime import UTC, datetime
from http.client import HTTPConnection
import json
import sqlite3
from threading import Thread

from sentinel.dashboard import create_server, read_host_health, read_snapshot
from sentinel.detection.engine import DetectionEngine
from sentinel.models import CollectionResult, SecurityEvent, SystemSnapshot
from sentinel.storage import EventStore, SCHEMA_VERSION


def test_snapshot_projects_events_and_alerts_without_raw_evidence(tmp_path):
    database = tmp_path / "Sentinel #1.db"
    store = EventStore(database)
    now = datetime.now(UTC)
    process = SecurityEvent("process-fixture", "process.snapshot", "process.started", now, 999, {"path": "local-secret"})
    registry = SecurityEvent(
        "registry-fixture", "Microsoft-Windows-Sysmon/Operational", "system.autostart_registry_changed",
        now, 999, {"registry_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Fixture", "operation": "SetValue"},
        source_event_id=13,
    )
    detections = DetectionEngine().evaluate([registry])
    store.persist_cycle([process, registry], detections, {"System": 1})
    before = database.read_bytes()

    snapshot = read_snapshot(database)

    assert snapshot["version"] == 1
    assert snapshot["state"] == "ready"
    assert snapshot["events"] == {"all": 2, "process": 1, "network": 0}
    assert snapshot["activity"][-1]["count"] == 2
    assert snapshot["alert_total"] == 1
    alert = snapshot["alerts"][0]
    assert alert["id"] == detections[0].detection_id
    assert alert["rule_id"] == "PS-WIN-AUTOSTART-001"
    assert alert["confidence"] == detections[0].confidence
    assert alert["criteria"] == detections[0].criteria
    assert alert["recommendations"] == list(detections[0].recommendations)
    assert alert["evidence"] == [{
        "source": "Microsoft-Windows-Sysmon/Operational",
        "event_type": "system.autostart_registry_changed",
        "source_event_id": 13,
    }]
    assert snapshot["sources"][0] == {"channel": "System", "checkpoint_recorded": True}
    for private in ("local-secret", "registry-fixture", "process-fixture", "registry_path"):
        assert private not in json.dumps(snapshot)
    assert database.read_bytes() == before


def test_snapshot_handles_missing_and_older_databases_without_migration(tmp_path):
    database = tmp_path / "sentinel.db"
    assert read_snapshot(database)["state"] == "missing"
    assert not database.exists()

    with sqlite3.connect(database) as connection:
        connection.executescript("""
            CREATE TABLE events (source TEXT, timestamp TEXT);
            CREATE TABLE source_checkpoints (source TEXT);
            PRAGMA user_version = 1;
        """)
        before = database.read_bytes()
        snapshot = read_snapshot(database)
        assert snapshot["state"] == "ready"
        assert snapshot["alert_total"] is None
        assert database.read_bytes() == before
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
        assert read_snapshot(database)["state"] == "unsupported"
    connection.close()


def test_host_health_preserves_missing_metrics_and_hides_identity(monkeypatch):
    sample = SystemSnapshot("private-host", "Windows", "11", 24.5, None, 68.0, 40)
    monkeypatch.setattr(
        "sentinel.dashboard.SystemCollector.collect", lambda self: CollectionResult(data=sample)
    )

    health = read_host_health()

    assert health is not None
    assert set(health) == {"sampled_at", "cpu_percent", "memory_percent", "disk_percent"}
    assert health["cpu_percent"] == 24.5
    assert health["memory_percent"] is None
    assert health["disk_percent"] == 68.0


def test_dashboard_serves_local_assets_and_rejects_foreign_origins(tmp_path):
    database = tmp_path / "absent.db"
    with create_server(database, 0) as server:
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            client = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            try:
                client.request("GET", "/")
                page = client.getresponse()
                assert page.status == 200
                assert "frame-ancestors 'none'" in page.getheader("Content-Security-Policy")
                assert b"System overview" in page.read()

                client.request("GET", "/api/v1/snapshot")
                snapshot = client.getresponse()
                assert snapshot.status == 200
                assert snapshot.getheader("Cache-Control") == "no-store"
                payload = json.loads(snapshot.read())
                assert payload["state"] == "missing"
                assert "host_health" in payload

                for headers in ({"Host": "other.example"}, {"Origin": "https://other.example"}):
                    client.request("GET", "/api/v1/snapshot", headers=headers)
                    denied = client.getresponse()
                    assert denied.status == 403
                    denied.read()
            finally:
                client.close()
        finally:
            server.shutdown()
            worker.join()
    assert not database.exists()
