"""Layer 7 — Structured advisory-only incident report generator."""

from typing import Any

from backend.schemas import ConfidenceBreakdown, Hypothesis, IncidentReport


def build_incident_report(
    incident_id: str,
    service: str,
    detection_time: str,
    severity: str,
    metrics: dict[str, Any],
    timeline: list[dict[str, str]],
    hypotheses: list[Hypothesis],
    confidence: ConfidenceBreakdown,
) -> IncidentReport:
    """Assemble a complete advisory-only IncidentReport from investigation outputs."""
    leading = hypotheses[0]
    ms = metrics.get("metrics_summary", {})
    abnormal = (
        f"Service '{service}' experienced an API latency spike peaking at "
        f"{ms.get('latency_peak_ms', 'N/A')} ms (baseline {ms.get('latency_baseline_ms', 'N/A')} ms), "
        f"error rate {ms.get('error_rate_peak_pct', 'N/A')}%, and DB pool utilisation "
        f"{ms.get('db_pool_peak_pct', 'N/A')}%."
    )

    recommendations = [
        "ADVISORY ONLY — Inspect active database connections, wait queues, and max_connections / pool limits on postgres-db.",
        "ADVISORY ONLY — Review slow query logs and lock contention during the spike window.",
        "ADVISORY ONLY — Compare payment-api v1.4.2 code/config changes for connection lifecycle or retry-loop regressions.",
        "ADVISORY ONLY — Verify downstream timeouts and circuit-breaker thresholds before considering manual rollback.",
    ]

    unresolved = [
        "Whether payment-api v1.4.2 directly introduced a connection leak or coincided with a traffic burst.",
        "Actual PostgreSQL server-side pg_stat_activity / lock-wait snapshot during the incident window.",
        "Confidence calibration against a larger set of labelled historical incidents.",
    ]

    sev = severity if severity in {"info", "warning", "critical"} else "warning"
    return IncidentReport(
        incident_id=incident_id,
        detection_time=detection_time,
        severity=sev,  # type: ignore[arg-type]
        affected_services=[service, "postgres-db"] if leading.hypothesis_id == "HYP-DB-POOL" else [service],
        abnormal_behaviour=abnormal,
        investigation_timeline=timeline,
        leading_root_cause=leading.cause,
        confidence_level=confidence,
        supporting_evidence=leading.supporting_evidence,
        contradictory_evidence=leading.contradictory_evidence,
        alternative_hypotheses=hypotheses[1:],
        potential_impact=(
            "Elevated payment request latency and increased error rate risking failed checkouts and retries."
        ),
        recommendations=recommendations,
        unresolved_questions=unresolved,
        advisory_only=True,
        read_only=True,
    )
