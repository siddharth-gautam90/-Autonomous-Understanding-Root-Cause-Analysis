"""LangGraph StateGraph orchestrator for adaptive multi-agent investigation (Layer 3)."""

from datetime import datetime, timezone
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from backend.agents.investigation_agents import (
    change_agent,
    correlation_agent,
    log_agent,
    metrics_agent,
    trace_agent,
)


class InvestigationState(TypedDict, total=False):
    """Typed LangGraph workflow state carried across all specialist agents."""

    incident_id: str
    service: str | None
    plan: list[str]
    timeline: list[dict[str, str]]
    metrics_result: dict[str, Any]
    logs_result: dict[str, Any]
    traces_result: dict[str, Any]
    changes_result: dict[str, Any]
    correlation_result: dict[str, Any]
    needs_change_context: bool
    read_only: bool


def _step(agent: str, action: str) -> dict[str, str]:
    return {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "agent": agent,
        "action": action,
    }


def _orchestrator_plan(state: InvestigationState) -> InvestigationState:
    plan = [
        "Inspect metrics (latency, DB pool, error rate, CPU, memory)",
        "Search structured logs for timeouts and exceptions",
        "Inspect distributed traces for slow/failing dependencies",
        "Inspect deployment/change events for temporal context",
        "Correlate cross-source findings and trace_id links",
    ]
    timeline = list(state.get("timeline", []))
    timeline.append(
        _step(
            "Orchestrator Agent",
            f"Planned {len(plan)}-step read-only investigation for {state['incident_id']}",
        )
    )
    return {"plan": plan, "timeline": timeline, "read_only": True}


def _metrics_node(state: InvestigationState) -> InvestigationState:
    result = metrics_agent(service=state.get("service"))
    timeline = list(state.get("timeline", []))
    timeline.append(_step("Metrics Agent", f"Collected {len(result.get('findings', []))} metric finding(s)"))
    return {"metrics_result": result, "timeline": timeline}


def _logs_node(state: InvestigationState) -> InvestigationState:
    result = log_agent(service=state.get("service"))
    timeline = list(state.get("timeline", []))
    timeline.append(
        _step("Log Agent", f"Matched {len(result.get('evidence', []))} relevant log record(s)")
    )
    return {"logs_result": result, "timeline": timeline}


def _traces_node(state: InvestigationState) -> InvestigationState:
    result = trace_agent(service=state.get("service"))
    timeline = list(state.get("timeline", []))
    timeline.append(
        _step(
            "Trace Agent",
            f"Inspected {len(result.get('evidence', []))} error trace(s) and isolated dependencies",
        )
    )
    return {"traces_result": result, "timeline": timeline}


def _should_check_changes(state: InvestigationState) -> str:
    """Adaptive routing: always inspect change context when anomalies are confirmed."""
    signals = state.get("metrics_result", {}).get("signals", {})
    has_log_matches = bool(state.get("logs_result", {}).get("evidence"))
    has_trace_errors = bool(state.get("traces_result", {}).get("evidence"))
    if any(signals.values()) or has_log_matches or has_trace_errors:
        return "changes"
    return "correlate"


def _changes_node(state: InvestigationState) -> InvestigationState:
    result = change_agent(service=state.get("service"))
    timeline = list(state.get("timeline", []))
    timeline.append(
        _step(
            "Change Agent",
            f"Retrieved {len(result.get('evidence', []))} deployment/change event(s)",
        )
    )
    return {"changes_result": result, "timeline": timeline}


def _correlation_node(state: InvestigationState) -> InvestigationState:
    metrics = state.get("metrics_result", {})
    logs = state.get("logs_result", {})
    traces = state.get("traces_result", {})
    changes = state.get("changes_result", {"agent": "Change Agent", "status": "skipped", "findings": [], "evidence": []})
    result = correlation_agent(metrics, logs, changes, traces=traces)
    timeline = list(state.get("timeline", []))
    timeline.append(
        _step(
            "Correlation Agent",
            f"Correlated {len(result.get('supporting_evidence_types', []))} independent supporting source type(s)",
        )
    )
    return {"correlation_result": result, "changes_result": changes, "timeline": timeline}


def build_investigation_graph():
    """Compile and return the LangGraph multi-agent investigation workflow."""
    graph = StateGraph(InvestigationState)
    graph.add_node("orchestrator_plan", _orchestrator_plan)
    graph.add_node("metrics", _metrics_node)
    graph.add_node("logs", _logs_node)
    graph.add_node("traces", _traces_node)
    graph.add_node("changes", _changes_node)
    graph.add_node("correlate", _correlation_node)

    graph.add_edge(START, "orchestrator_plan")
    graph.add_edge("orchestrator_plan", "metrics")
    graph.add_edge("metrics", "logs")
    graph.add_edge("logs", "traces")
    graph.add_conditional_edges(
        "traces",
        _should_check_changes,
        {"changes": "changes", "correlate": "correlate"},
    )
    graph.add_edge("changes", "correlate")
    graph.add_edge("correlate", END)
    return graph.compile()


INVESTIGATION_GRAPH = build_investigation_graph()


def run_langgraph_investigation(incident_id: str, service: str | None = None) -> InvestigationState:
    """Execute the compiled LangGraph investigation workflow."""
    initial: InvestigationState = {
        "incident_id": incident_id,
        "service": service,
        "timeline": [],
        "read_only": True,
    }
    return INVESTIGATION_GRAPH.invoke(initial)
