"""Centralized read-only loaders for synthetic demo data sources."""

import json
from typing import Any
import pandas as pd

from backend.config import DATA_DIR
from backend.security.read_only import assert_read_only, validate_safe_path

REQUIRED_METRIC_COLUMNS: frozenset[str] = frozenset(
    {
        "timestamp",
        "service",
        "window",
        "api_latency_ms",
        "db_connection_utilisation_pct",
        "error_rate_pct",
        "cpu_utilisation_pct",
    }
)


def _read_json_list(operation: str, filename: str, label: str) -> list[dict[str, Any]]:
    assert_read_only(operation)
    path = validate_safe_path(DATA_DIR, filename)
    if not path.is_file():
        raise FileNotFoundError(f"{label} file not found: {path.name}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"{label} file must contain a JSON array of records")
    return data


def load_metrics_df() -> pd.DataFrame:
    """Load and validate operational metrics CSV in read-only mode."""
    assert_read_only("read_metrics")
    path = validate_safe_path(DATA_DIR, "metrics.csv")
    if not path.is_file():
        raise FileNotFoundError(f"Metrics file not found: {path.name}")
    df = pd.read_csv(path, parse_dates=["timestamp"])
    missing = REQUIRED_METRIC_COLUMNS - set(df.columns)
    if missing:
        raise ValueError(f"Metrics file missing required columns: {sorted(missing)}")
    return df.sort_values("timestamp").reset_index(drop=True)


def load_logs() -> list[dict[str, Any]]:
    """Load structured application logs JSON in read-only mode."""
    return _read_json_list("read_logs", "logs.json", "Logs")


def load_deployments() -> list[dict[str, Any]]:
    """Load deployment change events JSON in read-only mode."""
    return _read_json_list("read_deployment_events", "deployments.json", "Deployments")


def load_traces() -> list[dict[str, Any]]:
    """Load distributed OpenTelemetry-style traces JSON in read-only mode."""
    return _read_json_list("read_traces", "traces.json", "Traces")
