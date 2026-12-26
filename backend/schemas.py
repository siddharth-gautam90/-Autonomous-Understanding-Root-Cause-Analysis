"""Pydantic schemas across all 7 layers of AURA."""

from typing import Any, Literal
from pydantic import BaseModel, Field

DetectionMethod = Literal[
    "statistical_threshold",
    "rolling_average",
    "z_score",
    "isolation_forest",
]

SeverityLevel = Literal["info", "warning", "critical"]

EventType = Literal["metric", "log", "trace", "deployment"]


class CommonEvent(BaseModel):
    """Normalized observability event schema produced by all Layer 1 connectors."""

    timestamp: str
    source: str
    service: str
    event_type: EventType
    metadata: dict[str, Any] = Field(default_factory=dict)


class AnomalySignal(BaseModel):
    """Single abnormal observation flagged by a deterministic detector."""

    timestamp: str
    service: str
    metric: str
    method: DetectionMethod
    observed_value: float
    baseline_value: float | None = None
    threshold: float | None = None
    score: float
    severity: SeverityLevel
    reason: str


class IncidentEvent(BaseModel):
    """Structured incident event aggregated from one or more anomaly signals."""

    incident_id: str
    title: str
    service: str
    severity: SeverityLevel
    detected_at: str
    first_detected_at: str
    last_detected_at: str
    baseline_ms: float
    observed_peak_ms: float
    threshold_ms: float
    deviation_percent: float
    detection_method: str
    detection_methods: list[str] = Field(default_factory=list)
    affected_metrics: list[str] = Field(default_factory=list)
    anomaly_count: int = 0
    signals: list[AnomalySignal] = Field(default_factory=list)
    data_mode: str = "synthetic_demo"


class DetectionSummary(BaseModel):
    """Output payload for the multi-method anomaly detection engine."""

    data_mode: str = "synthetic_demo"
    total_points: int
    services: list[str]
    monitored_metrics: list[str]
    methods_run: list[str]
    anomalous_timestamps: list[str]
    signal_count: int
    signals: list[AnomalySignal]
    incidents: list[IncidentEvent]
    read_only: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)


class Hypothesis(BaseModel):
    """Candidate root-cause hypothesis with explicit supporting and contradicting evidence."""

    hypothesis_id: str
    cause: str
    category: str
    rank: int
    status: Literal["leading", "plausible", "not established", "unlikely"]
    evidence_score: float = Field(ge=0.0, le=1.0)
    supporting_sources: list[str] = Field(default_factory=list)
    supporting_evidence: list[str] = Field(default_factory=list)
    contradictory_evidence: list[str] = Field(default_factory=list)
    temporal_analysis: str = ""
    dependency_analysis: str = ""
    why_ranked_here: str = ""


class ConfidenceFactor(BaseModel):
    """Single explainable component inside the transparent confidence calculation."""

    factor: str
    score: float = Field(ge=0.0, le=1.0)
    weight: float = Field(ge=0.0, le=1.0)
    contribution: float
    explanation: str


class ConfidenceBreakdown(BaseModel):
    """Transparent, deterministic confidence evaluation (never LLM-invented)."""

    overall_score: float = Field(ge=0.0, le=1.0)
    label: str
    sufficient_evidence: bool
    formula_note: str = (
        "Weighted deterministic score across independent sources, evidence reliability, "
        "temporal alignment, cross-source consistency, minus contradiction & missing-source penalties."
    )
    factors: list[ConfidenceFactor] = Field(default_factory=list)
    penalties: list[str] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)


class EvidenceGraphNode(BaseModel):
    """Node in the visual evidence relationship graph."""

    id: str
    label: str
    node_type: Literal["incident", "service", "metric", "log", "trace", "deployment", "hypothesis"]
    severity: str = "info"
    metadata: dict[str, Any] = Field(default_factory=dict)


class EvidenceGraphEdge(BaseModel):
    """Directed relationship between two evidence nodes."""

    source: str
    target: str
    relation: Literal["affects", "supports", "contradicts", "occurred_before", "associated_with"]
    label: str = ""


class EvidenceGraph(BaseModel):
    """Graph connecting incident, service, metrics, logs, traces, changes, and hypotheses."""

    incident_id: str
    nodes: list[EvidenceGraphNode] = Field(default_factory=list)
    edges: list[EvidenceGraphEdge] = Field(default_factory=list)


class IncidentReport(BaseModel):
    """Layer 7 structured advisory incident report."""

    incident_id: str
    detection_time: str
    severity: SeverityLevel
    affected_services: list[str]
    abnormal_behaviour: str
    investigation_timeline: list[dict[str, str]]
    leading_root_cause: str
    confidence_level: ConfidenceBreakdown
    supporting_evidence: list[str]
    contradictory_evidence: list[str]
    alternative_hypotheses: list[Hypothesis]
    potential_impact: str
    recommendations: list[str]
    unresolved_questions: list[str]
    advisory_only: bool = True
    read_only: bool = True
