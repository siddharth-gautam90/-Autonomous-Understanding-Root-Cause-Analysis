"""Layer 5 — Transparent, deterministic confidence evaluation (never LLM-invented)."""

from typing import Any

from backend.schemas import ConfidenceBreakdown, ConfidenceFactor, Hypothesis


def evaluate_confidence(
    leading: Hypothesis,
    metrics: dict[str, Any],
    logs: dict[str, Any],
    traces: dict[str, Any],
    changes: dict[str, Any],
    correlation: dict[str, Any],
) -> ConfidenceBreakdown:
    """Compute an explainable confidence breakdown from retrieved evidence signals."""
    independent_sources = set(leading.supporting_sources)
    num_sources = len(independent_sources)
    shared_trace_ids = correlation.get("shared_trace_ids", [])

    # 1. Independent source coverage (max 3: metrics, logs, traces)
    source_score = min(1.0, num_sources / 3.0)
    # 2. Evidence reliability (deterministic telemetry + trace_id linkage)
    reliability_score = 0.85 if traces.get("evidence") else 0.70 if logs.get("evidence") else 0.50
    # 3. Temporal alignment
    temporal_score = 0.90 if (metrics.get("signals", {}).get("latency_spike") and logs.get("evidence")) else 0.45
    # 4. Cross-source consistency
    consistency_score = 0.92 if shared_trace_ids else (0.72 if num_sources >= 2 else 0.35)

    factors = [
        ConfidenceFactor(
            factor="Independent source coverage",
            score=round(source_score, 3),
            weight=0.35,
            contribution=round(source_score * 0.35, 3),
            explanation=f"{num_sources}/3 core telemetry sources support the leading hypothesis ({', '.join(sorted(independent_sources)) or 'none'}).",
        ),
        ConfidenceFactor(
            factor="Evidence reliability",
            score=round(reliability_score, 3),
            weight=0.25,
            contribution=round(reliability_score * 0.25, 3),
            explanation="Grounded in structured metrics, application logs, and distributed span timings.",
        ),
        ConfidenceFactor(
            factor="Temporal alignment",
            score=round(temporal_score, 3),
            weight=0.20,
            contribution=round(temporal_score * 0.20, 3),
            explanation="Checks whether abnormal metrics, timeout logs, and error spans overlap in time.",
        ),
        ConfidenceFactor(
            factor="Cross-source consistency",
            score=round(consistency_score, 3),
            weight=0.20,
            contribution=round(consistency_score * 0.20, 3),
            explanation=(
                f"{len(shared_trace_ids)} shared trace_id(s) directly link log errors to failing trace spans."
                if shared_trace_ids
                else "No shared trace_id linkage confirmed across logs and traces."
            ),
        ),
    ]

    raw_score = sum(f.contribution for f in factors)
    penalties: list[str] = []
    missing: list[str] = []

    if changes.get("evidence"):
        raw_score -= 0.05
        penalties.append("Nearby deployment event remains unverified as a potential trigger (-0.05).")
    if not traces.get("evidence"):
        raw_score -= 0.08
        missing.append("No error traces retrieved to isolate downstream dependency latency.")
    if not logs.get("evidence"):
        raw_score -= 0.10
        missing.append("No matching database timeout/pool-exhaustion logs found.")
    if not metrics.get("signals", {}).get("db_pressure"):
        raw_score -= 0.10
        missing.append("Database connection utilisation did not cross saturation threshold.")

    missing.append("Synthetic dataset — not yet calibrated against labelled production incidents.")
    final_score = round(max(0.0, min(0.95, raw_score)), 3)
    sufficient = num_sources >= 2 and final_score >= 0.55

    if not sufficient:
        label = "Insufficient evidence for reliable diagnosis"
    elif final_score >= 0.80:
        label = "High (deterministic evidence score; not calibrated probability)"
    elif final_score >= 0.60:
        label = "Moderate-to-high (deterministic evidence score)"
    else:
        label = "Low-to-moderate (human verification recommended)"

    return ConfidenceBreakdown(
        overall_score=final_score,
        label=label,
        sufficient_evidence=sufficient,
        factors=factors,
        penalties=penalties,
        missing_information=missing,
    )
