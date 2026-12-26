"""Layer 6 — NetworkX evidence relationship graph builder built from real findings."""

from typing import Any
import networkx as nx

from backend.schemas import EvidenceGraph, EvidenceGraphEdge, EvidenceGraphNode, Hypothesis


def build_evidence_graph(
    incident_id: str,
    service: str,
    metrics: dict[str, Any],
    logs: dict[str, Any],
    traces: dict[str, Any],
    changes: dict[str, Any],
    hypotheses: list[Hypothesis],
) -> EvidenceGraph:
    """Construct a directed evidence graph connecting all retrieved artifacts."""
    g = nx.DiGraph()
    nodes: list[EvidenceGraphNode] = []
    edges: list[EvidenceGraphEdge] = []

    def add_node(node: EvidenceGraphNode) -> None:
        if node.id not in g:
            g.add_node(node.id, **node.model_dump())
            nodes.append(node)

    def add_edge(source: str, target: str, relation: str, label: str = "") -> None:
        if source in g and target in g:
            g.add_edge(source, target, relation=relation, label=label)
            edges.append(
                EvidenceGraphEdge(source=source, target=target, relation=relation, label=label)
            )

    inc_id = f"inc:{incident_id}"
    svc_id = f"svc:{service}"
    add_node(EvidenceGraphNode(id=inc_id, label=incident_id, node_type="incident", severity="critical"))
    add_node(EvidenceGraphNode(id=svc_id, label=service, node_type="service", severity="warning"))
    add_edge(inc_id, svc_id, "affects", "affects")

    lead_hyp_id = f"hyp:{hypotheses[0].hypothesis_id}" if hypotheses else None
    for hyp in hypotheses[:3]:
        hid = f"hyp:{hyp.hypothesis_id}"
        add_node(
            EvidenceGraphNode(
                id=hid,
                label=hyp.cause,
                node_type="hypothesis",
                severity="critical" if hyp.rank == 1 else "info",
                metadata={"rank": hyp.rank, "score": hyp.evidence_score, "status": hyp.status},
            )
        )

    for idx, finding in enumerate(metrics.get("findings", [])[:3]):
        mid = f"metric:{idx}"
        add_node(
            EvidenceGraphNode(
                id=mid,
                label=finding.get("finding", f"Metric {idx}"),
                node_type="metric",
                severity="warning",
                metadata={"value": finding.get("value", "")},
            )
        )
        add_edge(mid, svc_id, "associated_with", "observed on")
        if lead_hyp_id and "database" in finding.get("finding", "").lower():
            add_edge(mid, lead_hyp_id, "supports", "supports")

    for idx, log_entry in enumerate(logs.get("evidence", [])[:3]):
        lid = f"log:{log_entry.get('trace_id', idx)}"
        add_node(
            EvidenceGraphNode(
                id=lid,
                label=f"Log {log_entry.get('level', 'ERROR')}: {str(log_entry.get('message', ''))[:38]}",
                node_type="log",
                severity="critical" if log_entry.get("level") == "ERROR" else "warning",
                metadata=log_entry,
            )
        )
        if lead_hyp_id:
            add_edge(lid, lead_hyp_id, "supports", "supports")

    for trace in traces.get("evidence", [])[:3]:
        tid = f"trace:{trace.get('trace_id')}"
        add_node(
            EvidenceGraphNode(
                id=tid,
                label=f"Trace {trace.get('trace_id')} ({trace.get('total_duration_ms', 0):.0f} ms)",
                node_type="trace",
                severity="critical" if trace.get("status") == "ERROR" else "info",
                metadata={"operation": trace.get("operation"), "status": trace.get("status")},
            )
        )
        if lead_hyp_id:
            add_edge(tid, lead_hyp_id, "supports", "isolates postgres-db")
        lid = f"log:{trace.get('trace_id')}"
        if lid in g:
            add_edge(lid, tid, "associated_with", "trace_id link")

    deploy_hyp_id = next(
        (f"hyp:{h.hypothesis_id}" for h in hypotheses if h.hypothesis_id == "HYP-DEPLOY-REG"),
        None,
    )
    for idx, dep in enumerate(changes.get("evidence", [])):
        did = f"deploy:{idx}"
        add_node(
            EvidenceGraphNode(
                id=did,
                label=f"Deploy {dep.get('service')} {dep.get('version')}",
                node_type="deployment",
                severity="info",
                metadata=dep,
            )
        )
        add_edge(did, inc_id, "occurred_before", "occurred before")
        if deploy_hyp_id:
            add_edge(did, deploy_hyp_id, "contradicts", "timing ≠ proof")

    return EvidenceGraph(incident_id=incident_id, nodes=nodes, edges=edges)
