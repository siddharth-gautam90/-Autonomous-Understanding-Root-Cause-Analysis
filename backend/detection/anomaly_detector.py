"""Multi-method anomaly detection engine (Layer 2 — Milestone 2).

Combines statistical thresholds, shifted rolling averages, robust Z-score
detection, and multivariate Isolation Forest without relying on an LLM or a
pre-labelled incident window column.
"""

from typing import Any
import pandas as pd

from backend.data_access import load_metrics_df
from backend.detection.methods import (
    METRIC_RULES,
    _estimate_baseline,
    detect_isolation_forest,
    detect_rolling_average_anomalies,
    detect_statistical_thresholds,
    detect_z_score_anomalies,
)
from backend.schemas import AnomalySignal, DetectionSummary, IncidentEvent, SeverityLevel
from backend.security.read_only import assert_read_only

MONITORED_METRICS: tuple[str, ...] = (
    "api_latency_ms",
    "db_connection_utilisation_pct",
    "error_rate_pct",
    "cpu_utilisation_pct",
    "memory_utilisation_pct",
)

METHODS_RUN: list[str] = [
    "statistical_threshold",
    "rolling_average",
    "z_score",
    "isolation_forest",
]


def load_metrics() -> pd.DataFrame:
    """Backward-compatible wrapper returning sorted metrics DataFrame."""
    return load_metrics_df()


def _available_metric_columns(df: pd.DataFrame) -> list[str]:
    return [col for col in MONITORED_METRICS if col in df.columns]


def _build_incidents(df: pd.DataFrame, signals: list[AnomalySignal]) -> list[IncidentEvent]:
    """Aggregate anomaly signals per service into structured incident events."""
    if not signals:
        return []

    by_service: dict[str, list[AnomalySignal]] = {}
    for sig in signals:
        by_service.setdefault(sig.service, []).append(sig)

    incidents: list[IncidentEvent] = []
    for idx, (service, svc_signals) in enumerate(by_service.items(), start=1):
        # Require at least one critical signal or corroboration across >=2 signals/methods
        methods_triggered = sorted({s.method for s in svc_signals})
        if len(svc_signals) < 2 and not any(s.severity == "critical" for s in svc_signals):
            continue

        svc_df = df[df["service"] == service].sort_values("timestamp")
        timestamps = sorted({s.timestamp for s in svc_signals})
        affected_metrics = sorted({s.metric for s in svc_signals if s.metric != "multivariate"})

        if "api_latency_ms" in svc_df.columns and not svc_df.empty:
            baseline_ms, _ = _estimate_baseline(svc_df["api_latency_ms"])
            peak_row = svc_df.loc[svc_df["api_latency_ms"].idxmax()]
            peak_ms = float(peak_row["api_latency_ms"])
            lat_rule = METRIC_RULES["api_latency_ms"]
            threshold_ms = max(lat_rule.min_threshold, baseline_ms * lat_rule.multiplier)
            detected_at = pd.Timestamp(peak_row["timestamp"]).strftime("%Y-%m-%dT%H:%M:%S")
        else:
            baseline_ms = 0.0
            peak_ms = 0.0
            threshold_ms = 0.0
            detected_at = timestamps[-1]

        deviation_pct = round((peak_ms / baseline_ms - 1) * 100, 1) if baseline_ms > 0 else 0.0
        severity: SeverityLevel = (
            "critical" if any(s.severity == "critical" for s in svc_signals) else "warning"
        )
        human_service = service.replace("-", " ").title()
        title = (
            f"{human_service} latency spike"
            if "api_latency_ms" in affected_metrics
            else f"{human_service} multi-signal anomaly"
        )

        incidents.append(
            IncidentEvent(
                incident_id=f"AURA-INC-{idx:03d}",
                title=title,
                service=service,
                severity=severity,
                detected_at=detected_at,
                first_detected_at=timestamps[0],
                last_detected_at=timestamps[-1],
                baseline_ms=round(baseline_ms, 1),
                observed_peak_ms=round(peak_ms, 1),
                threshold_ms=round(threshold_ms, 1),
                deviation_percent=deviation_pct,
                detection_method=(
                    f"Multi-method ensemble ({', '.join(m.replace('_', ' ') for m in methods_triggered)})"
                ),
                detection_methods=methods_triggered,
                affected_metrics=affected_metrics,
                anomaly_count=len(svc_signals),
                signals=svc_signals,
                data_mode="synthetic_demo",
            )
        )
    return incidents


def run_anomaly_detection(df: pd.DataFrame | None = None) -> DetectionSummary:
    """Run all Layer 2 anomaly detectors and return a structured summary."""
    assert_read_only("detect_incidents")
    metrics = load_metrics_df() if df is None else df.copy()
    if metrics.empty:
        return DetectionSummary(
            total_points=0,
            services=[],
            monitored_metrics=[],
            methods_run=list(METHODS_RUN),
            anomalous_timestamps=[],
            signal_count=0,
            signals=[],
            incidents=[],
        )

    if "timestamp" in metrics.columns:
        metrics["timestamp"] = pd.to_datetime(metrics["timestamp"])
        metrics = metrics.sort_values("timestamp").reset_index(drop=True)

    metric_cols = _available_metric_columns(metrics)
    services = sorted(metrics["service"].astype(str).unique().tolist())

    signals: list[AnomalySignal] = []
    signals.extend(detect_statistical_thresholds(metrics, metric_cols))
    signals.extend(detect_rolling_average_anomalies(metrics, metric_cols))
    signals.extend(detect_z_score_anomalies(metrics, metric_cols))
    signals.extend(detect_isolation_forest(metrics, metric_cols))
    signals.sort(key=lambda s: (s.timestamp, s.service, s.method, s.metric))

    incidents = _build_incidents(metrics, signals)
    anomalous_timestamps = sorted({s.timestamp for s in signals})

    return DetectionSummary(
        total_points=len(metrics),
        services=services,
        monitored_metrics=metric_cols,
        methods_run=list(METHODS_RUN),
        anomalous_timestamps=anomalous_timestamps,
        signal_count=len(signals),
        signals=signals,
        incidents=incidents,
        metadata={
            "uses_llm": False,
            "requires_window_labels": False,
            "signals_by_method": {
                m: sum(1 for s in signals if s.method == m) for m in METHODS_RUN
            },
        },
    )


def detect_incidents(df: pd.DataFrame | None = None) -> list[dict[str, Any]]:
    """Backward-compatible wrapper returning incident dicts."""
    summary = run_anomaly_detection(df)
    return [inc.model_dump(mode="json") for inc in summary.incidents]
