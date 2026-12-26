"""Specialised, strictly read-only investigation agents (Layer 3)."""

from datetime import datetime, timezone
from typing import Any

from backend.connectors import get_active_connector

DB_ERROR_TERMS: tuple[str, ...] = (
    "connection timeout",
    "pool exhausted",
    "database unavailable",
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def metrics_agent(service: str | None = None) -> dict[str, Any]:
    """Inspect latency, DB connection, error rate, CPU, and memory metrics."""
    started = _now_iso()
    df = get_active_connector().fetch_metrics(service=service)
    normal = df[df["window"] == "normal"] if "window" in df.columns else df.iloc[: len(df) // 2]
    incident = df[df["window"] == "incident"] if "window" in df.columns else df.iloc[len(df) // 2 :]
    if normal.empty or incident.empty:
        return {
            "agent": "Metrics Agent",
            "status": "completed",
            "started_at": started,
            "completed_at": _now_iso(),
            "findings": [],
            "signals": {
                "latency_spike": False,
                "db_pressure": False,
                "error_spike": False,
                "cpu_spike": False,
                "memory_spike": False,
            },
        }

    lat_peak = float(incident["api_latency_ms"].max())
    lat_base = float(normal["api_latency_ms"].median())
    db_peak = float(incident["db_connection_utilisation_pct"].max())
    db_base = float(normal["db_connection_utilisation_pct"].median())
    err_peak = float(incident["error_rate_pct"].max())
    err_base = float(normal["error_rate_pct"].median())
    cpu_peak = float(incident["cpu_utilisation_pct"].max())
    cpu_base = float(normal["cpu_utilisation_pct"].median())

    findings = [
        {
            "finding": "Payment API latency increased",
            "value": f"{lat_peak:.0f} ms peak vs {lat_base:.0f} ms normal median",
            "supports": "Confirms a latency anomaly in the sample data.",
        },
        {
            "finding": "Database connection utilisation increased",
            "value": f"{db_peak:.0f}% peak vs {db_base:.0f}% normal median",
            "supports": "Database connection saturation is a plausible contributor.",
        },
        {
            "finding": "Payment API error rate increased",
            "value": f"{err_peak:.2f}% peak vs {err_base:.2f}% normal median",
            "supports": "The latency event coincides with degraded service behaviour.",
        },
        {
            "finding": "CPU utilisation rose moderately",
            "value": f"{cpu_peak:.1f}% peak vs {cpu_base:.1f}% normal median",
            "supports": "Moderate CPU load suggests waiting/blocking rather than pure CPU exhaustion.",
        },
    ]

    mem_spike = False
    if "memory_utilisation_pct" in df.columns:
        mem_peak = float(incident["memory_utilisation_pct"].max())
        mem_base = float(normal["memory_utilisation_pct"].median())
        mem_spike = mem_peak >= 80.0 and mem_peak > mem_base + 15.0
        findings.append(
            {
                "finding": "Memory utilisation increased",
                "value": f"{mem_peak:.1f}% peak vs {mem_base:.1f}% normal median",
                "supports": "Elevated memory may reflect queued requests waiting for DB connections.",
            }
        )

    return {
        "agent": "Metrics Agent",
        "status": "completed",
        "started_at": started,
        "completed_at": _now_iso(),
        "findings": findings,
        "signals": {
            "latency_spike": lat_peak > max(500.0, lat_base * 2.5),
            "db_pressure": db_peak >= 80.0 and db_peak > db_base,
            "error_spike": err_peak > max(1.0, err_base * 3.0),
            "cpu_spike": cpu_peak >= 85.0,
            "memory_spike": mem_spike,
        },
        "metrics_summary": {
            "latency_peak_ms": round(lat_peak, 1),
            "latency_baseline_ms": round(lat_base, 1),
            "db_pool_peak_pct": round(db_peak, 1),
            "db_pool_baseline_pct": round(db_base, 1),
            "error_rate_peak_pct": round(err_peak, 2),
            "cpu_peak_pct": round(cpu_peak, 1),
        },
    }


def log_agent(service: str | None = None) -> dict[str, Any]:
    """Search structured application logs for exceptions, timeouts, and pool exhaustion."""
    started = _now_iso()
    logs = get_active_connector().fetch_logs(service=service)
    matches = [
        entry
        for entry in logs
        if any(term in str(entry.get("message", "")).lower() for term in DB_ERROR_TERMS)
    ]
    error_count = sum(1 for entry in logs if entry.get("level") == "ERROR")
    trace_ids = sorted({str(e["trace_id"]) for e in matches if e.get("trace_id")})

    return {
        "agent": "Log Agent",
        "status": "completed",
        "started_at": started,
        "completed_at": _now_iso(),
        "findings": [
            {
                "finding": (
                    "Database connection timeout messages found"
                    if matches
                    else "No database connection timeout messages found"
                ),
                "value": f"{len(matches)} matching log records ({error_count} total ERROR logs)",
                "supports": (
                    "Consistent with database connection pressure."
                    if matches
                    else "Log evidence does not currently confirm database pressure."
                ),
            }
        ],
        "evidence": matches,
        "trace_ids": trace_ids,
    }


def trace_agent(service: str | None = None) -> dict[str, Any]:
    """Inspect distributed traces to pinpoint slow or failing downstream dependencies."""
    started = _now_iso()
    traces = get_active_connector().fetch_traces(service=service)
    error_traces = [t for t in traces if t.get("status") == "ERROR"]

    dependency_stats: dict[str, dict[str, Any]] = {}
    failing_db_spans: list[dict[str, Any]] = []

    for trace in traces:
        for span in trace.get("spans", []):
            dep = str(span.get("service", "unknown"))
            stat = dependency_stats.setdefault(
                dep, {"service": dep, "span_count": 0, "error_count": 0, "max_duration_ms": 0.0}
            )
            stat["span_count"] += 1
            dur = float(span.get("duration_ms", 0.0))
            stat["max_duration_ms"] = max(stat["max_duration_ms"], dur)
            if span.get("status") == "ERROR":
                stat["error_count"] += 1
                if "db" in dep.lower() or "postgres" in dep.lower():
                    failing_db_spans.append(
                        {
                            "trace_id": trace.get("trace_id"),
                            "service": dep,
                            "operation": span.get("operation"),
                            "duration_ms": dur,
                            "error": span.get("error", ""),
                        }
                    )

    bottleneck = max(
        (s for s in dependency_stats.values() if s["service"] not in {"api-gateway", "payment-api"}),
        key=lambda s: (s["error_count"], s["max_duration_ms"]),
        default=None,
    )

    findings: list[dict[str, str]] = []
    if bottleneck:
        findings.append(
            {
                "finding": f"Slow/failing downstream dependency: {bottleneck['service']}",
                "value": (
                    f"{bottleneck['error_count']} error span(s), "
                    f"max duration {bottleneck['max_duration_ms']:.0f} ms across "
                    f"{len(error_traces)}/{len(traces)} error traces"
                ),
                "supports": (
                    "Distributed traces isolate latency to a specific downstream dependency."
                ),
            }
        )
    else:
        findings.append(
            {
                "finding": "No failing downstream dependencies isolated in traces",
                "value": f"{len(traces)} trace(s) inspected",
                "supports": "Trace evidence is currently insufficient to pinpoint a dependency.",
            }
        )

    return {
        "agent": "Trace Agent",
        "status": "completed",
        "started_at": started,
        "completed_at": _now_iso(),
        "findings": findings,
        "evidence": error_traces,
        "dependency_stats": sorted(
            dependency_stats.values(), key=lambda s: s["max_duration_ms"], reverse=True
        ),
        "failing_db_spans": failing_db_spans,
        "trace_ids": sorted({str(t["trace_id"]) for t in error_traces if t.get("trace_id")}),
    }


def change_agent(service: str | None = None) -> dict[str, Any]:
    """Inspect deployment and configuration change events for temporal context."""
    started = _now_iso()
    events = get_active_connector().fetch_deployments(service=service)
    if not events:
        summary = "No deployment events found in window"
    else:
        summary = "; ".join(
            f'{e.get("service", "unknown")} {e.get("version", "unknown")} at {e.get("timestamp", "unknown")}'
            for e in events
        )
    return {
        "agent": "Change Agent",
        "status": "completed",
        "started_at": started,
        "completed_at": _now_iso(),
        "findings": [
            {
                "finding": (
                    "Deployment event exists in the investigation window"
                    if events
                    else "No deployment events in the investigation window"
                ),
                "value": summary,
                "supports": "Temporal proximity is context, not proof of causation.",
            }
        ],
        "evidence": events,
    }


def correlation_agent(
    metrics: dict[str, Any],
    logs: dict[str, Any],
    changes: dict[str, Any],
    traces: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Correlate findings across metrics, logs, distributed traces, and change events."""
    started = _now_iso()
    signals = metrics.get("signals", {})
    db_metric_support = bool(signals.get("db_pressure"))
    db_log_matches = logs.get("evidence", [])
    deployments = changes.get("evidence", [])
    db_trace_spans = (traces or {}).get("failing_db_spans", [])

    log_trace_ids = set(logs.get("trace_ids", []))
    otel_trace_ids = set((traces or {}).get("trace_ids", []))
    shared_trace_ids = sorted(log_trace_ids & otel_trace_ids)

    supporting_types: list[str] = []
    if db_metric_support:
        supporting_types.append("metrics")
    if db_log_matches:
        supporting_types.append("application logs")
    if db_trace_spans:
        supporting_types.append("distributed traces")

    findings: list[dict[str, str]] = []
    if len(supporting_types) >= 2:
        findings.append(
            {
                "finding": "Cross-source evidence converges on database connection pressure",
                "value": (
                    f"{len(supporting_types)} independent source types agree "
                    f"({', '.join(supporting_types)}). "
                    f"Shared trace IDs linking logs and traces: {len(shared_trace_ids)}."
                ),
                "supports": "Independent multi-source corroboration strengthens the database hypothesis.",
            }
        )
    elif len(supporting_types) == 1:
        findings.append(
            {
                "finding": "Partial evidence for database connection pressure",
                "value": f"Only {supporting_types[0]} currently support this hypothesis.",
                "supports": "Additional corroborating evidence is needed for higher confidence.",
            }
        )
    else:
        findings.append(
            {
                "finding": "Insufficient evidence for database connection pressure",
                "value": "Retrieved sources do not indicate database connection saturation.",
                "supports": "Avoids unsupported diagnosis when evidence is missing.",
            }
        )

    if deployments:
        findings.append(
            {
                "finding": "Deployment is an alternative lead, not a confirmed cause",
                "value": (
                    f"{len(deployments)} deployment event(s) present, but no evidence "
                    "establishes that it caused the incident."
                ),
                "supports": "Avoids treating correlation as causation.",
            }
        )

    return {
        "agent": "Dependency & Correlation Agent",
        "status": "completed",
        "started_at": started,
        "completed_at": _now_iso(),
        "findings": findings,
        "supporting_evidence_types": supporting_types,
        "shared_trace_ids": shared_trace_ids,
        "has_deployment_context": bool(deployments),
    }
