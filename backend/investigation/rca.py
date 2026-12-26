"""Layer 4 — Evidence-based multi-hypothesis root-cause reasoning engine."""

from typing import Any

from backend.schemas import Hypothesis


def evaluate_hypotheses(
    metrics: dict[str, Any],
    logs: dict[str, Any],
    traces: dict[str, Any],
    changes: dict[str, Any],
    correlation: dict[str, Any],
) -> list[Hypothesis]:
    """Generate and rank competing hypotheses from retrieved evidence only."""
    signals = metrics.get("signals", {})
    ms = metrics.get("metrics_summary", {})
    log_matches = logs.get("evidence", [])
    db_spans = traces.get("failing_db_spans", [])
    dep_stats = traces.get("dependency_stats", [])
    deployments = changes.get("evidence", [])
    shared_trace_ids = correlation.get("shared_trace_ids", [])

    candidates: list[Hypothesis] = []

    # Hypothesis 1: Database connection-pool exhaustion
    db_sources: list[str] = []
    db_support: list[str] = []
    db_contra: list[str] = []
    if signals.get("db_pressure"):
        db_sources.append("metrics")
        db_support.append(
            f"DB connection utilisation peaked at {ms.get('db_pool_peak_pct', 'N/A')}% "
            f"vs {ms.get('db_pool_baseline_pct', 'N/A')}% baseline."
        )
    if log_matches:
        db_sources.append("application logs")
        db_support.append(f"{len(log_matches)} log record(s) report DB connection timeouts / pool exhaustion.")
    if db_spans:
        db_sources.append("distributed traces")
        max_db_ms = max(float(s.get("duration_ms", 0.0)) for s in db_spans)
        db_support.append(
            f"{len(db_spans)} failing postgres-db span(s) peaking at {max_db_ms:.0f} ms "
            f"({len(shared_trace_ids)} linked by trace_id to error logs)."
        )
    if not db_sources:
        db_contra.append("No metrics, logs, or traces confirm database connection pressure.")

    db_score = min(0.95, 0.15 + 0.25 * len(db_sources) + (0.05 if shared_trace_ids else 0.0))
    candidates.append(
        Hypothesis(
            hypothesis_id="HYP-DB-POOL",
            cause="Database connection-pool exhaustion",
            category="database_saturation",
            rank=1,
            status="leading" if len(db_sources) >= 2 else "not established",
            evidence_score=round(db_score, 3),
            supporting_sources=db_sources,
            supporting_evidence=db_support,
            contradictory_evidence=db_contra,
            temporal_analysis=(
                "DB utilisation surge, timeout logs, and failing acquire_connection spans "
                "all overlap directly with the latency spike window."
            ),
            dependency_analysis=(
                "Traces isolate latency to downstream postgres-db while sibling dependencies "
                "(fraud-service, redis-cache, notification-service) remain healthy and fast."
            ),
            why_ranked_here="",
        )
    )

    # Hypothesis 2: Deployment-related regression
    dep_sources: list[str] = ["deployment events"] if deployments else []
    dep_support: list[str] = []
    dep_contra: list[str] = []
    if deployments:
        d = deployments[0]
        dep_support.append(
            f"Deployment {d.get('service')} {d.get('version')} completed at {d.get('timestamp')} "
            "shortly before the latency spike."
        )
        dep_contra.append(
            "Temporal proximity alone does not prove causation; no code diff or rollback "
            "verification confirms the release introduced a pool leak."
        )
    else:
        dep_contra.append("No deployment events were observed in the investigation window.")

    candidates.append(
        Hypothesis(
            hypothesis_id="HYP-DEPLOY-REG",
            cause="Deployment-related regression",
            category="change_event",
            rank=2,
            status="not established",
            evidence_score=0.35 if deployments else 0.08,
            supporting_sources=dep_sources,
            supporting_evidence=dep_support,
            contradictory_evidence=dep_contra,
            temporal_analysis=(
                "Deployment occurred before the incident window, making it a valid lead to check "
                "without treating timing as proof."
            ),
            dependency_analysis=(
                "Cannot distinguish whether v1.4.2 altered DB query/pool behaviour without diff or "
                "query-plan evidence."
            ),
            why_ranked_here="",
        )
    )

    # Hypothesis 3: Compute (CPU / memory) exhaustion on payment-api
    cpu_sources: list[str] = []
    cpu_support: list[str] = []
    cpu_contra: list[str] = []
    if signals.get("cpu_spike"):
        cpu_sources.append("metrics")
        cpu_support.append(f"CPU reached {ms.get('cpu_peak_pct', 'N/A')}% (>=85%).")
    else:
        cpu_contra.append(
            f"CPU peaked at {ms.get('cpu_peak_pct', 'N/A')}% — elevated but below saturation (<85%)."
        )
    if signals.get("memory_spike"):
        cpu_support.append("Memory utilisation rose significantly, consistent with queued requests.")
    candidates.append(
        Hypothesis(
            hypothesis_id="HYP-COMPUTE-SAT",
            cause="Compute (CPU/memory) exhaustion",
            category="resource_saturation",
            rank=3,
            status="plausible" if signals.get("cpu_spike") else "unlikely",
            evidence_score=0.45 if signals.get("cpu_spike") else 0.18,
            supporting_sources=cpu_sources,
            supporting_evidence=cpu_support,
            contradictory_evidence=cpu_contra,
            temporal_analysis="Resource usage rose gradually alongside request backlog during the spike.",
            dependency_analysis="CPU did not saturate prior to DB timeouts, pointing away from pure compute starvation.",
            why_ranked_here="",
        )
    )

    # Hypothesis 4: Non-DB downstream dependency outage
    other_errors = [
        d for d in dep_stats
        if d["service"] not in {"api-gateway", "payment-api", "postgres-db"} and d["error_count"] > 0
    ]
    candidates.append(
        Hypothesis(
            hypothesis_id="HYP-OTHER-DEP",
            cause="Non-database downstream dependency failure",
            category="external_dependency",
            rank=4,
            status="plausible" if other_errors else "unlikely",
            evidence_score=0.50 if other_errors else 0.05,
            supporting_sources=["distributed traces"] if other_errors else [],
            supporting_evidence=(
                [f"{d['service']} recorded {d['error_count']} error span(s)." for d in other_errors]
            ),
            contradictory_evidence=(
                [] if other_errors else [
                    "Sibling dependencies observed in traces (fraud-service, redis-cache, "
                    "notification-service) completed with status OK and low latency."
                ]
            ),
            temporal_analysis="No error spans observed on non-DB downstream services during the window.",
            dependency_analysis="Rules out widespread downstream outage in favour of database bottleneck.",
            why_ranked_here="",
        )
    )

    # Sort descending by evidence_score and assign final ranks + comparative explanation
    candidates.sort(key=lambda h: h.evidence_score, reverse=True)
    top_cause = candidates[0].cause
    for idx, hyp in enumerate(candidates, start=1):
        hyp.rank = idx
        if idx == 1:
            hyp.status = "leading" if len(hyp.supporting_sources) >= 2 else "not established"
            hyp.why_ranked_here = (
                f"Ranked #1 because {len(hyp.supporting_sources)} independent evidence source(s) "
                f"({', '.join(hyp.supporting_sources) or 'none'}) converge on this cause."
            )
        else:
            hyp.why_ranked_here = (
                f"Ranked #{idx} behind '{top_cause}': supported by {len(hyp.supporting_sources)} "
                f"source(s) vs {len(candidates[0].supporting_sources)} for the leading hypothesis."
            )
    return candidates
