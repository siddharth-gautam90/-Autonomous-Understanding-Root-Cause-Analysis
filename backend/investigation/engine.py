"""Unified investigation engine tying together LangGraph, RCA, Confidence, Graph & Report."""

from typing import Any

from backend.agents.graph import run_langgraph_investigation
from backend.db.store import save_investigation_snapshot
from backend.detection.anomaly_detector import detect_incidents
from backend.investigation.confidence import evaluate_confidence
from backend.investigation.evidence_graph import build_evidence_graph
from backend.investigation.rca import evaluate_hypotheses
from backend.investigation.reporting import build_incident_report
from backend.security.read_only import assert_read_only


def investigate(incident_id: str, persist: bool = True) -> dict[str, Any]:
    """Run the full 7-layer read-only investigation pipeline for an incident."""
    assert_read_only("investigate_incident")

    incidents = detect_incidents()
    inc_meta = next((i for i in incidents if i["incident_id"] == incident_id), None)
    service = inc_meta["service"] if inc_meta else "payment-api"
    detection_time = inc_meta["detected_at"] if inc_meta else ""
    severity = inc_meta["severity"] if inc_meta else "warning"

    state = run_langgraph_investigation(incident_id=incident_id, service=service)
    metrics = state.get("metrics_result", {})
    logs = state.get("logs_result", {})
    traces = state.get("traces_result", {})
    changes = state.get("changes_result", {})
    correlation = state.get("correlation_result", {})
    timeline = state.get("timeline", [])

    hypotheses = evaluate_hypotheses(metrics, logs, traces, changes, correlation)
    leading = hypotheses[0]
    confidence = evaluate_confidence(leading, metrics, logs, traces, changes, correlation)
    evidence_graph = build_evidence_graph(
        incident_id, service, metrics, logs, traces, changes, hypotheses
    )
    report = build_incident_report(
        incident_id=incident_id,
        service=service,
        detection_time=detection_time,
        severity=severity,
        metrics=metrics,
        timeline=timeline,
        hypotheses=hypotheses,
        confidence=confidence,
    )

    result: dict[str, Any] = {
        "incident_id": incident_id,
        "investigation_status": "completed",
        "mode": "langgraph_multi_agent_read_only",
        "orchestration": {
            "framework": "LangGraph",
            "plan": state.get("plan", []),
            "timeline": timeline,
        },
        # Backward-compatible keys expected by existing clients & M1 tests
        "leading_hypothesis": {
            "cause": leading.cause,
            "confidence_score": confidence.overall_score,
            "confidence_label": confidence.label,
            "explanation": (
                f"{leading.why_ranked_here} {leading.temporal_analysis} "
                f"{leading.dependency_analysis}"
            ),
        },
        "alternative_hypotheses": [
            {
                "cause": h.cause,
                "status": h.status,
                "reason": " ".join(h.contradictory_evidence or [h.why_ranked_here]),
                "evidence_score": h.evidence_score,
            }
            for h in hypotheses[1:]
        ],
        "hypotheses": [h.model_dump(mode="json") for h in hypotheses],
        "confidence_breakdown": confidence.model_dump(mode="json"),
        "evidence_graph": evidence_graph.model_dump(mode="json"),
        "report": report.model_dump(mode="json"),
        "agents": [metrics, logs, traces, changes, correlation],
        "validation": {
            "supporting_evidence_types": correlation.get("supporting_evidence_types", []),
            "contradictions": leading.contradictory_evidence
            + (
                ["No direct proof that the deployment caused the incident."]
                if changes.get("evidence")
                else []
            ),
            "limitations": confidence.missing_information,
            "result": (
                "The leading hypothesis has corroborating support from multiple independent evidence types; human verification is required in production."
                if confidence.sufficient_evidence
                else "A reliable diagnosis cannot yet be established from the available evidence."
            ),
        },
        "read_only": True,
        "advisory_only": True,
    }

    if persist:
        try:
            save_investigation_snapshot(
                incident_id=incident_id,
                leading_cause=leading.cause,
                confidence_score=confidence.overall_score,
                payload={"incident_id": incident_id, "leading_cause": leading.cause, "confidence": confidence.overall_score},
            )
        except Exception:
            pass

    return result
