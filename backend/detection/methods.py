"""Deterministic, unlabelled anomaly detection methods (Layer 2).

All methods operate purely on numeric time-series columns without relying on
pre-labelled incident windows or an LLM.
"""

from dataclasses import dataclass
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from backend.schemas import AnomalySignal, SeverityLevel


@dataclass(frozen=True)
class MetricRule:
    """Domain safety floor and multiplier for statistical threshold detection."""

    min_threshold: float
    multiplier: float
    critical_threshold: float
    unit: str


METRIC_RULES: dict[str, MetricRule] = {
    "api_latency_ms": MetricRule(
        min_threshold=500.0,
        multiplier=2.5,
        critical_threshold=1500.0,
        unit="ms",
    ),
    "db_connection_utilisation_pct": MetricRule(
        min_threshold=75.0,
        multiplier=1.6,
        critical_threshold=88.0,
        unit="%",
    ),
    "error_rate_pct": MetricRule(
        min_threshold=1.0,
        multiplier=3.0,
        critical_threshold=3.0,
        unit="%",
    ),
    "cpu_utilisation_pct": MetricRule(
        min_threshold=70.0,
        multiplier=1.45,
        critical_threshold=85.0,
        unit="%",
    ),
    "memory_utilisation_pct": MetricRule(
        min_threshold=78.0,
        multiplier=1.35,
        critical_threshold=86.0,
        unit="%",
    ),
}


def _iso_ts(value: object) -> str:
    return pd.Timestamp(value).strftime("%Y-%m-%dT%H:%M:%S")


def _estimate_baseline(series: pd.Series) -> tuple[float, float]:
    """Estimate robust baseline median and std without relying on labels.

    Uses the lower 60% of observations only as an initial seed to compute an
    upper inlier fence, then estimates median/std across all non-outlier points.
    This prevents sustained incident tails from masking themselves while also
    avoiding artificial std collapse on normal jitter.
    """
    clean = series.dropna().astype(float)
    if clean.empty:
        return 0.0, 0.0
    if len(clean) < 5:
        sorted_vals = clean.sort_values()
        lower = sorted_vals.iloc[: max(1, len(sorted_vals) // 2)]
        return float(lower.median()), float(lower.std(ddof=0))

    sorted_vals = clean.sort_values()
    seed = sorted_vals.iloc[: max(5, int(len(sorted_vals) * 0.6))]
    seed_med = float(seed.median())
    q1 = float(seed.quantile(0.25))
    q3 = float(seed.quantile(0.75))
    iqr = q3 - q1
    fence = q3 + max(1.5 * iqr, abs(seed_med) * 0.15)
    inliers = clean[clean <= fence]
    if inliers.empty:
        inliers = seed
    return float(inliers.median()), float(inliers.std(ddof=0))


def _severity_for_metric(metric: str, value: float, threshold: float) -> SeverityLevel:
    rule = METRIC_RULES.get(metric)
    if rule and value >= rule.critical_threshold:
        return "critical"
    if threshold > 0 and value >= threshold * 1.5:
        return "critical"
    return "warning"


def detect_statistical_thresholds(
    df: pd.DataFrame,
    metric_cols: list[str],
) -> list[AnomalySignal]:
    """Flag points exceeding robust baseline multiplier or domain safety floor."""
    signals: list[AnomalySignal] = []
    if df.empty:
        return signals

    for service, group in df.groupby("service", sort=False):
        group = group.sort_values("timestamp")
        for col in metric_cols:
            rule = METRIC_RULES.get(col)
            if rule is None:
                continue
            baseline, _ = _estimate_baseline(group[col])
            threshold = max(rule.min_threshold, baseline * rule.multiplier)
            flagged = group[group[col] > threshold]
            for _, row in flagged.iterrows():
                val = float(row[col])
                ratio = (val / baseline) if baseline > 0 else val
                signals.append(
                    AnomalySignal(
                        timestamp=_iso_ts(row["timestamp"]),
                        service=str(service),
                        metric=col,
                        method="statistical_threshold",
                        observed_value=round(val, 2),
                        baseline_value=round(baseline, 2),
                        threshold=round(threshold, 2),
                        score=round(ratio, 2),
                        severity=_severity_for_metric(col, val, threshold),
                        reason=(
                            f"{col}={val:.2f}{rule.unit} exceeds threshold "
                            f"{threshold:.2f}{rule.unit} (baseline {baseline:.2f}{rule.unit})."
                        ),
                    )
                )
    return signals


def detect_rolling_average_anomalies(
    df: pd.DataFrame,
    metric_cols: list[str],
    window: int = 5,
    std_factor: float = 3.0,
) -> list[AnomalySignal]:
    """Detect sudden shifts against a shifted trailing rolling average and std."""
    signals: list[AnomalySignal] = []
    if df.empty:
        return signals

    for service, group in df.groupby("service", sort=False):
        group = group.sort_values("timestamp")
        if len(group) < window + 1:
            continue
        for col in metric_cols:
            rule = METRIC_RULES.get(col)
            shifted = group[col].astype(float).shift(1)
            rolling_mean = shifted.rolling(window=window, min_periods=window).mean()
            rolling_std = shifted.rolling(window=window, min_periods=window).std(ddof=0)

            for idx, row in group.iterrows():
                mean_val = rolling_mean.loc[idx]
                std_val = rolling_std.loc[idx]
                if pd.isna(mean_val) or pd.isna(std_val):
                    continue
                val = float(row[col])
                min_delta = max(abs(float(mean_val)) * 0.25, 1e-6)
                dynamic_band = float(mean_val) + max(std_factor * float(std_val), min_delta)
                floor = rule.min_threshold * 0.8 if rule else 0.0
                if val > dynamic_band and val >= floor:
                    deviation = (val - float(mean_val)) / max(float(std_val), min_delta)
                    signals.append(
                        AnomalySignal(
                            timestamp=_iso_ts(row["timestamp"]),
                            service=str(service),
                            metric=col,
                            method="rolling_average",
                            observed_value=round(val, 2),
                            baseline_value=round(float(mean_val), 2),
                            threshold=round(dynamic_band, 2),
                            score=round(float(deviation), 2),
                            severity=_severity_for_metric(col, val, dynamic_band),
                            reason=(
                                f"{col}={val:.2f} deviates from trailing {window}-point "
                                f"rolling mean {float(mean_val):.2f} (band {dynamic_band:.2f})."
                            ),
                        )
                    )
    return signals


def detect_z_score_anomalies(
    df: pd.DataFrame,
    metric_cols: list[str],
    z_threshold: float = 3.0,
) -> list[AnomalySignal]:
    """Detect outliers using robust baseline Z-score without needing labels."""
    signals: list[AnomalySignal] = []
    if df.empty:
        return signals

    for service, group in df.groupby("service", sort=False):
        group = group.sort_values("timestamp")
        if len(group) < 5:
            continue
        for col in metric_cols:
            clean = group[col].dropna().astype(float)
            if len(clean) < 5:
                continue
            baseline_mean, baseline_std = _estimate_baseline(clean)
            if baseline_std <= 1e-9:
                continue
            z_scores = (group[col].astype(float) - baseline_mean) / baseline_std
            flagged = group[z_scores > z_threshold]
            for idx, row in flagged.iterrows():
                val = float(row[col])
                z_val = float(z_scores.loc[idx])
                severity: SeverityLevel = "critical" if z_val >= z_threshold * 2 else "warning"
                signals.append(
                    AnomalySignal(
                        timestamp=_iso_ts(row["timestamp"]),
                        service=str(service),
                        metric=col,
                        method="z_score",
                        observed_value=round(val, 2),
                        baseline_value=round(baseline_mean, 2),
                        threshold=round(z_threshold, 2),
                        score=round(z_val, 2),
                        severity=severity,
                        reason=(
                            f"{col}={val:.2f} has Z-score {z_val:.2f} "
                            f"(threshold {z_threshold:.2f}, baseline {baseline_mean:.2f})."
                        ),
                    )
                )
    return signals


def detect_isolation_forest(
    df: pd.DataFrame,
    metric_cols: list[str],
    contamination: float = 0.15,
    random_state: int = 42,
    min_samples: int = 10,
) -> list[AnomalySignal]:
    """Detect multivariate anomalies across monitored metrics using Isolation Forest."""
    signals: list[AnomalySignal] = []
    if df.empty or len(metric_cols) == 0:
        return signals

    for service, group in df.groupby("service", sort=False):
        group = group.sort_values("timestamp").copy()
        valid = group.dropna(subset=metric_cols)
        if len(valid) < min_samples:
            continue

        # Skip degenerate all-constant inputs where Isolation Forest adds noise.
        feature_matrix = valid[metric_cols].astype(float).to_numpy()
        if np.all(np.std(feature_matrix, axis=0) <= 1e-9):
            continue

        scaler = StandardScaler()
        scaled = scaler.fit_transform(feature_matrix)
        model = IsolationForest(
            contamination=contamination,
            random_state=random_state,
            n_estimators=100,
        )
        preds = model.fit_predict(scaled)
        raw_scores = -model.decision_function(scaled)  # Higher = more anomalous

        for pos, pred in enumerate(preds):
            if pred != -1:
                continue
            row = valid.iloc[pos]
            score = float(raw_scores[pos])
            # Report the metric with the largest positive standardised deviation.
            row_z = scaled[pos]
            top_idx = int(np.argmax(row_z))
            top_metric = metric_cols[top_idx]
            top_val = float(row[top_metric])
            severity: SeverityLevel = "critical" if score >= 0.08 else "warning"
            signals.append(
                AnomalySignal(
                    timestamp=_iso_ts(row["timestamp"]),
                    service=str(service),
                    metric="multivariate",
                    method="isolation_forest",
                    observed_value=round(top_val, 2),
                    baseline_value=None,
                    threshold=0.0,
                    score=round(score, 4),
                    severity=severity,
                    reason=(
                        f"Isolation Forest flagged multivariate anomaly "
                        f"(score={score:.3f}); top driver: {top_metric}={top_val:.2f}."
                    ),
                )
            )
    return signals
