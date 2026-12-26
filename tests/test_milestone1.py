import pandas as pd
import pytest
from fastapi.testclient import TestClient

from backend.agents.investigation_agents import (
    change_agent,
    correlation_agent,
    log_agent,
    metrics_agent,
)
from backend.app.main import app
from backend.config import DATA_DIR
from backend.detection.anomaly_detector import detect_incidents
from backend.investigation.engine import investigate
from backend.security.read_only import validate_safe_path

client = TestClient(app)


def test_root_and_health():
    r_root = client.get("/")
    assert r_root.status_code == 200
    assert r_root.json()["read_only"] is True

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "healthy"
    assert r_health.json()["read_only"] is True


def test_metrics_endpoint_iso_timestamps():
    r = client.get("/metrics")
    assert r.status_code == 200
    records = r.json()["records"]
    assert len(records) > 0
    assert "T" in records[0]["timestamp"]


def test_incidents_and_investigation_endpoints():
    r_inc = client.get("/incidents")
    assert r_inc.status_code == 200
    incidents = r_inc.json()["incidents"]
    assert len(incidents) == 1
    inc_id = incidents[0]["incident_id"]
    assert inc_id == "AURA-INC-001"
    assert incidents[0]["service"] == "payment-api"

    r_inv = client.get(f"/investigations/{inc_id}")
    assert r_inv.status_code == 200
    body = r_inv.json()
    assert body["incident_id"] == inc_id
    assert body["read_only"] is True
    assert body["leading_hypothesis"]["cause"] == "Database connection-pool exhaustion"


def test_unknown_incident_returns_404():
    r = client.get("/investigations/UNKNOWN-999")
    assert r.status_code == 404


@pytest.mark.parametrize("method", ["post", "put", "delete", "patch"])
def test_non_read_only_http_methods_blocked(method):
    r = getattr(client, method)("/incidents")
    assert r.status_code == 405
    assert "read-only policy" in r.json()["detail"].lower()


def test_path_traversal_blocked():
    with pytest.raises(PermissionError):
        validate_safe_path(DATA_DIR, "../README.md")


def test_anomaly_detector_handles_zero_baseline_and_empty_df():
    assert detect_incidents(pd.DataFrame()) == []
    df = pd.DataFrame(
        [
            {
                "timestamp": pd.Timestamp("2026-01-01T10:00:00"),
                "service": "billing-api",
                "window": "normal",
                "api_latency_ms": 0.0,
                "db_connection_utilisation_pct": 10.0,
                "error_rate_pct": 0.0,
                "cpu_utilisation_pct": 15.0,
            },
            {
                "timestamp": pd.Timestamp("2026-01-01T10:05:00"),
                "service": "billing-api",
                "window": "incident",
                "api_latency_ms": 900.0,
                "db_connection_utilisation_pct": 85.0,
                "error_rate_pct": 2.0,
                "cpu_utilisation_pct": 60.0,
            },
        ]
    )
    incidents = detect_incidents(df)
    assert len(incidents) == 1
    assert incidents[0]["service"] == "billing-api"
    assert incidents[0]["deviation_percent"] == 0.0


def test_correlation_agent_reacts_to_inputs():
    no_evidence = correlation_agent(
        {"signals": {"db_pressure": False}},
        {"evidence": []},
        {"evidence": []},
    )
    assert no_evidence["supporting_evidence_types"] == []
    assert no_evidence["has_deployment_context"] is False
    assert "insufficient" in no_evidence["findings"][0]["finding"].lower()

    full = correlation_agent(metrics_agent(), log_agent(), change_agent())
    assert set(full["supporting_evidence_types"]) == {"metrics", "application logs"}
    assert full["has_deployment_context"] is True


def test_engine_returns_structured_evidence_summary():
    result = investigate("AURA-INC-001")
    assert result["investigation_status"] == "completed"
    assert len(result["agents"]) == 5
    assert set(result["validation"]["supporting_evidence_types"]) == {
        "metrics",
        "application logs",
        "distributed traces",
    }
