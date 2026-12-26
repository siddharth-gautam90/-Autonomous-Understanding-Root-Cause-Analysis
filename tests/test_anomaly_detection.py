import pandas as pd
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.data_access import load_metrics_df
from backend.detection.anomaly_detector import (
    METHODS_RUN,
    detect_incidents,
    run_anomaly_detection,
)
from backend.detection.methods import (
    detect_isolation_forest,
    detect_rolling_average_anomalies,
    detect_statistical_thresholds,
    detect_z_score_anomalies,
)

client = TestClient(app)


def _flat_df(rows: int = 20) -> pd.DataFrame:
    return pd.DataFrame(
        {
            "timestamp": pd.date_range("2026-12-01T10:00:00", periods=rows, freq="5min"),
            "service": ["checkout-api"] * rows,
            "api_latency_ms": [200.0] * rows,
            "db_connection_utilisation_pct": [40.0] * rows,
            "error_rate_pct": [0.2] * rows,
            "cpu_utilisation_pct": [35.0] * rows,
            "memory_utilisation_pct": [50.0] * rows,
        }
    )


def test_detection_works_without_window_label():
    df = load_metrics_df().drop(columns=["window"])
    summary = run_anomaly_detection(df)

    assert summary.metadata["requires_window_labels"] is False
    assert summary.metadata["uses_llm"] is False
    assert summary.methods_run == METHODS_RUN
    assert summary.signal_count > 0
    assert len(summary.incidents) == 1

    inc = summary.incidents[0]
    assert inc.service == "payment-api"
    assert inc.severity == "critical"
    assert inc.anomaly_count > 0
    assert set(inc.detection_methods) == set(METHODS_RUN)
    assert "api_latency_ms" in inc.affected_metrics
    assert "error_rate_pct" in inc.affected_metrics
    assert "memory_utilisation_pct" in inc.affected_metrics


def test_flat_zero_variance_data_produces_no_false_positives():
    df = _flat_df(20)
    cols = [
        "api_latency_ms",
        "db_connection_utilisation_pct",
        "error_rate_pct",
        "cpu_utilisation_pct",
        "memory_utilisation_pct",
    ]
    assert detect_statistical_thresholds(df, cols) == []
    assert detect_rolling_average_anomalies(df, cols) == []
    assert detect_z_score_anomalies(df, cols) == []
    assert detect_isolation_forest(df, cols) == []
    assert detect_incidents(df) == []


def test_each_method_detects_clear_spike():
    df = _flat_df(20)
    df.loc[19, "api_latency_ms"] = 2400.0
    df.loc[19, "error_rate_pct"] = 5.5
    df.loc[19, "cpu_utilisation_pct"] = 92.0
    df.loc[19, "memory_utilisation_pct"] = 90.0
    df.loc[19, "db_connection_utilisation_pct"] = 95.0
    cols = [
        "api_latency_ms",
        "db_connection_utilisation_pct",
        "error_rate_pct",
        "cpu_utilisation_pct",
        "memory_utilisation_pct",
    ]

    stat_sigs = detect_statistical_thresholds(df, cols)
    roll_sigs = detect_rolling_average_anomalies(df, cols)
    z_sigs = detect_z_score_anomalies(df, cols)
    if_sigs = detect_isolation_forest(df, cols)

    assert len(stat_sigs) >= 4
    assert len(roll_sigs) >= 4
    assert len(if_sigs) >= 1
    # Flat baseline yields zero std so Z-score safely skips instead of dividing by zero.
    assert z_sigs == []

    # Now add mild jitter to baseline so Z-score also triggers cleanly.
    jitter = df.copy()
    jitter["api_latency_ms"] = [200.0 + (i % 3) * 5.0 for i in range(19)] + [2400.0]
    z_jitter = detect_z_score_anomalies(jitter, ["api_latency_ms"])
    assert len(z_jitter) == 1
    assert z_jitter[0].score > 3.0


def test_anomalies_api_endpoint_and_read_only():
    r = client.get("/anomalies")
    assert r.status_code == 200
    body = r.json()
    assert body["read_only"] is True
    assert body["signal_count"] == len(body["signals"])
    assert len(body["incidents"]) == 1
    assert body["metadata"]["uses_llm"] is False

    r_post = client.post("/anomalies")
    assert r_post.status_code == 405
