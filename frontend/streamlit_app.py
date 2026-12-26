"""AURA — 5-page professional dark Streamlit dashboard (strictly read-only)."""

import json
import os
import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
import streamlit as st

API = os.getenv("AURA_API_URL", "http://127.0.0.1:8000").rstrip("/")

st.set_page_config(page_title="AURA | Incident Intelligence", page_icon="◈", layout="wide")
st.markdown(
    """
<style>
.stApp {background:#0b1220;color:#e8eef7}
[data-testid="stSidebar"] {background:#0f172a;border-right:1px solid #1e293b}
div[data-testid="stMetric"] {background:#132036;border:1px solid #263b58;padding:13px;border-radius:12px}
.hero {background:linear-gradient(110deg,#142b49,#111d31);border:1px solid #294768;border-radius:16px;padding:20px 24px;margin-bottom:18px}
.muted {color:#9db0c8;font-size:0.9rem}
.badge {display:inline-block;padding:3px 10px;border-radius:999px;font-size:0.78rem;background:#1e3a5f;border:1px solid #3b82f6;color:#dbeafe;margin-right:6px}
</style>
""",
    unsafe_allow_html=True,
)


def get_api(path: str):
    try:
        r = requests.get(f"{API}{path}", timeout=10)
        r.raise_for_status()
        return r.json()
    except requests.RequestException as exc:
        st.error(f"Backend unavailable: {exc}. Start FastAPI with `uvicorn backend.app.main:app --reload`.")
        st.stop()


def render_evidence_graph(graph_data: dict):
    nodes = graph_data.get("nodes", [])
    edges = graph_data.get("edges", [])
    if not nodes:
        st.info("No evidence graph nodes available.")
        return

    g = nx.DiGraph()
    for n in nodes:
        g.add_node(n["id"], **n)
    for e in edges:
        g.add_edge(e["source"], e["target"], **e)

    pos = nx.spring_layout(g, seed=42, k=1.15)
    color_map = {
        "incident": "#ef4444",
        "service": "#f59e0b",
        "metric": "#38bdf8",
        "log": "#fb7185",
        "trace": "#a78bfa",
        "deployment": "#94a3b8",
        "hypothesis": "#10b981",
    }

    edge_x, edge_y, mid_x, mid_y, mid_text = [], [], [], [], []
    for e in edges:
        if e["source"] not in pos or e["target"] not in pos:
            continue
        x0, y0 = pos[e["source"]]
        x1, y1 = pos[e["target"]]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])
        mid_x.append((x0 + x1) / 2)
        mid_y.append((y0 + y1) / 2)
        mid_text.append(e.get("label") or e.get("relation", ""))

    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=edge_x,
            y=edge_y,
            mode="lines",
            line=dict(width=1.6, color="#64748b"),
            hoverinfo="none",
            showlegend=False,
        )
    )
    fig.add_trace(
        go.Scatter(
            x=mid_x,
            y=mid_y,
            mode="text",
            text=mid_text,
            textfont=dict(size=9, color="#cbd5e1"),
            hoverinfo="none",
            showlegend=False,
        )
    )

    for ntype, color in color_map.items():
        subset = [n for n in nodes if n["node_type"] == ntype]
        if not subset:
            continue
        fig.add_trace(
            go.Scatter(
                x=[pos[n["id"]][0] for n in subset],
                y=[pos[n["id"]][1] for n in subset],
                mode="markers+text",
                name=ntype.title(),
                text=[n["label"] for n in subset],
                textposition="top center",
                textfont=dict(size=10, color="#e2e8f0"),
                marker=dict(size=20 if ntype in {"incident", "hypothesis"} else 15, color=color, line=dict(width=1.5, color="#0f172a")),
                hovertext=[f"{ntype.upper()}: {n['label']}" for n in subset],
                hoverinfo="text",
            )
        )

    fig.update_layout(
        title="Interactive Evidence Relationship Graph",
        template="plotly_dark",
        paper_bgcolor="#0b1220",
        plot_bgcolor="#0b1220",
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        height=520,
        legend=dict(orientation="h", yanchor="bottom", y=1.01, xanchor="left", x=0),
    )
    st.plotly_chart(fig, width="stretch")


# Sidebar navigation
st.sidebar.markdown("## ◈ AURA")
st.sidebar.caption("Autonomous Understanding & Root-Cause Analysis")
page = st.sidebar.radio(
    "Navigation",
    [
        "Command Centre",
        "Incident Monitoring",
        "Agent Investigation Room",
        "Root Cause Analysis",
        "Evidence Explorer",
    ],
)

health = get_api("/health")
incidents = get_api("/incidents")["incidents"]
metrics_df = pd.DataFrame(get_api("/metrics")["records"])
metrics_df["timestamp"] = pd.to_datetime(metrics_df["timestamp"])

backend_status = health.get("status", "unknown").upper()
access_mode = "Read-only" if health.get("read_only", True) else "Non-read-only"
db_mode = health.get("database", {}).get("mode", "unknown")

st.sidebar.markdown("---")
st.sidebar.write(f"**API:** `{backend_status}`")
st.sidebar.write(f"**Access:** `{access_mode}`")
st.sidebar.write(f"**DB:** `{db_mode}`")
st.sidebar.write(f"**Data:** `synthetic_demo`")

st.markdown(
    f"""
<div class="hero">
  <div class="muted">AUTONOMOUS UNDERSTANDING &amp; ROOT-CAUSE ANALYSIS</div>
  <h1 style="margin:4px 0 8px 0">AURA Incident Intelligence</h1>
  <div>
    <span class="badge">SYNTHETIC DEMO DATA</span>
    <span class="badge">{access_mode.upper()}</span>
    <span class="badge">LANGGRAPH ORCHESTRATED</span>
    <span class="badge">API: {backend_status}</span>
  </div>
</div>
""",
    unsafe_allow_html=True,
)

if not incidents:
    st.success("No active anomalies detected.")
    st.stop()

inc = incidents[0]
inv_key = f'investigation_{inc["incident_id"]}'


def ensure_investigation(trigger: bool = False):
    if trigger or inv_key not in st.session_state:
        st.session_state[inv_key] = get_api(f'/investigations/{inc["incident_id"]}')
    return st.session_state[inv_key]


# ============================================================
# PAGE 1: Command Centre
# ============================================================
if page == "Command Centre":
    a, b, c, d = st.columns(4)
    a.metric("Active incidents", len(incidents))
    b.metric("Peak API latency", f'{inc["observed_peak_ms"]:.0f} ms')
    c.metric("Normal baseline", f'{inc["baseline_ms"]:.0f} ms')
    d.metric("Latency deviation", f'+{inc["deviation_percent"]:.0f}%')

    st.subheader("Active incident summary")
    left, right = st.columns([1.6, 1])
    with left:
        st.markdown(f'**{inc["incident_id"]} — {inc["title"]}**')
        st.write(f'Service: `{inc["service"]}` · Severity: **{inc["severity"].upper()}**')
        st.write(f'Detected at: `{inc["detected_at"]}`')
        st.write(f'Method: {inc["detection_method"]}')
        if inc.get("affected_metrics"):
            st.write("Affected metrics: " + ", ".join(f"`{m}`" for m in inc["affected_metrics"]))
    with right:
        st.markdown("**System posture**")
        conn_info = health.get("connectors", {}).get("connectors", {})
        for name, details in conn_info.items():
            st.write(f"- `{name}`: **{details['status']}** (read-only)")

    st.subheader("Quick actions")
    if st.button("Run LangGraph evidence-based investigation", type="primary"):
        res = ensure_investigation(trigger=True)
        st.success(
            f'Completed! Leading hypothesis: **{res["leading_hypothesis"]["cause"]}** '
            f'({res["leading_hypothesis"]["confidence_score"]*100:.1f}% deterministic score)'
        )

    with st.expander("Read-only security boundary & API routes"):
        st.write(
            "AURA enforces GET/HEAD/OPTIONS-only HTTP access, operation allowlists, query keyword "
            "validation, path traversal checks, and persistent audit logging. No automated remediation is enabled."
        )
        st.code(
            "GET /health\nGET /security/policy\nGET /metrics\nGET /logs\nGET /traces\n"
            "GET /deployments\nGET /events\nGET /incidents\nGET /anomalies\n"
            "GET /investigations/{incident_id}\nGET /evidence-graph/{incident_id}\n"
            "GET /reports/{incident_id}\nGET /audit-logs"
        )
        st.write(f"OpenAPI documentation: {API}/docs")


# ============================================================
# PAGE 2: Incident Monitoring
# ============================================================
elif page == "Incident Monitoring":
    st.subheader("Operational telemetry signals")
    fig = px.line(
        metrics_df,
        x="timestamp",
        y=["api_latency_ms", "db_connection_utilisation_pct"],
        title="API latency (ms) and DB connection utilisation (%)",
        labels={"value": "Observed value", "timestamp": "Time", "variable": "Signal"},
        template="plotly_dark",
    )
    fig.update_layout(paper_bgcolor="#0b1220", plot_bgcolor="#0b1220", legend_title_text="")
    st.plotly_chart(fig, width="stretch")

    extra_cols = [c for c in ["cpu_utilisation_pct", "memory_utilisation_pct", "error_rate_pct"] if c in metrics_df.columns]
    if extra_cols:
        fig_res = px.line(
            metrics_df,
            x="timestamp",
            y=extra_cols,
            title="Resource & error-rate signals (CPU %, memory %, error rate %)",
            labels={"value": "Observed value", "timestamp": "Time", "variable": "Signal"},
            template="plotly_dark",
        )
        fig_res.update_layout(paper_bgcolor="#0b1220", plot_bgcolor="#0b1220", legend_title_text="")
        st.plotly_chart(fig_res, width="stretch")

    st.subheader("Multi-method anomaly detection")
    anomaly_data = get_api("/anomalies")
    counts = anomaly_data.get("metadata", {}).get("signals_by_method", {})
    if counts:
        cols = st.columns(len(counts))
        for col, (m_name, cnt) in zip(cols, counts.items()):
            col.metric(m_name.replace("_", " ").title(), cnt)
    if anomaly_data["signals"]:
        sig_df = pd.DataFrame(anomaly_data["signals"])
        method_filter = st.multiselect(
            "Filter by detection method",
            options=sorted(sig_df["method"].unique().tolist()),
            default=sorted(sig_df["method"].unique().tolist()),
        )
        filtered = sig_df[sig_df["method"].isin(method_filter)] if method_filter else sig_df
        st.dataframe(
            filtered[["timestamp", "service", "metric", "method", "observed_value", "score", "severity", "reason"]],
            width="stretch",
        )


# ============================================================
# PAGE 3: Agent Investigation Room
# ============================================================
elif page == "Agent Investigation Room":
    st.subheader("LangGraph multi-agent orchestration")
    if st.button("Run / Refresh LangGraph investigation", type="primary"):
        ensure_investigation(trigger=True)

    result = st.session_state.get(inv_key)
    if not result:
        st.info("Click the button above to execute the read-only LangGraph investigation pipeline.")
    else:
        orch = result.get("orchestration", {})
        c1, c2 = st.columns([1.2, 1])
        with c1:
            st.markdown("**Orchestrator plan**")
            for idx, step in enumerate(orch.get("plan", []), start=1):
                st.write(f"{idx}. {step}")
        with c2:
            st.markdown("**Execution timeline**")
            for entry in orch.get("timeline", []):
                st.write(f"- `{entry['agent']}`: {entry['action']}")

        st.markdown("### Specialist agent findings")
        for agent in result["agents"]:
            with st.expander(f'{agent["agent"]} · {agent["status"]}', expanded=(agent["agent"] in {"Trace Agent", "Dependency & Correlation Agent"})):
                for f in agent.get("findings", []):
                    st.markdown(f'**{f["finding"]}**')
                    st.write(f["value"])
                    st.caption(f["supports"])
                if agent.get("dependency_stats"):
                    st.dataframe(pd.DataFrame(agent["dependency_stats"]), width="stretch")
                if agent.get("evidence"):
                    st.json(agent["evidence"])


# ============================================================
# PAGE 4: Root Cause Analysis
# ============================================================
elif page == "Root Cause Analysis":
    result = ensure_investigation(trigger=False)
    h = result["leading_hypothesis"]
    cb = result["confidence_breakdown"]

    st.subheader("Leading root-cause hypothesis")
    st.success(h["cause"])
    x, y, z = st.columns(3)
    x.metric("Deterministic confidence", f'{cb["overall_score"]*100:.1f}%')
    y.metric("Sufficient evidence", "Yes" if cb["sufficient_evidence"] else "No")
    z.metric("Supporting sources", len(result["validation"]["supporting_evidence_types"]))
    st.caption(cb["label"])
    st.write(h["explanation"])

    st.subheader("Transparent confidence breakdown")
    factors_df = pd.DataFrame(cb["factors"])
    fig_conf = px.bar(
        factors_df,
        x="factor",
        y="contribution",
        color="score",
        title="Confidence score contribution by factor (not LLM-invented)",
        template="plotly_dark",
    )
    fig_conf.update_layout(paper_bgcolor="#0b1220", plot_bgcolor="#0b1220")
    st.plotly_chart(fig_conf, width="stretch")
    st.dataframe(factors_df, width="stretch")

    if cb["penalties"]:
        st.warning("**Penalties applied:** " + " | ".join(cb["penalties"]))
    if cb["missing_information"]:
        st.info("**Missing / limitations:** " + " | ".join(cb["missing_information"]))

    st.subheader("Competing hypotheses (ranked)")
    for hyp in result["hypotheses"]:
        with st.expander(f'#{hyp["rank"]} {hyp["cause"]} · {hyp["status"]} (score: {hyp["evidence_score"]:.2f})'):
            st.write(hyp["why_ranked_here"])
            st.write("**Supporting:** " + ("; ".join(hyp["supporting_evidence"]) or "None"))
            st.write("**Contradictory:** " + ("; ".join(hyp["contradictory_evidence"]) or "None"))
            st.caption(f"Temporal: {hyp['temporal_analysis']} | Dependency: {hyp['dependency_analysis']}")

    st.subheader("Advisory incident report")
    report = result["report"]
    st.write(report["abnormal_behaviour"])
    for rec in report["recommendations"]:
        st.write("- " + rec)
    st.download_button(
        "Download Incident Report (JSON)",
        data=json.dumps(report, indent=2),
        file_name=f'{report["incident_id"]}_report.json',
        mime="application/json",
    )


# ============================================================
# PAGE 5: Evidence Explorer
# ============================================================
elif page == "Evidence Explorer":
    result = ensure_investigation(trigger=False)
    tab_graph, tab_logs, tab_traces, tab_changes, tab_audit = st.tabs(
        ["Evidence Graph", "Logs", "Distributed Traces", "Deployments", "Audit Log"]
    )
    with tab_graph:
        render_evidence_graph(result["evidence_graph"])
    with tab_logs:
        st.dataframe(pd.DataFrame(get_api("/logs")["records"]), width="stretch")
    with tab_traces:
        traces_data = get_api("/traces")["records"]
        for t in traces_data:
            with st.expander(f'{t["trace_id"]} · {t["operation"]} · {t["status"]} ({t["total_duration_ms"]:.1f} ms)'):
                st.dataframe(pd.DataFrame(t["spans"]), width="stretch")
    with tab_changes:
        st.dataframe(pd.DataFrame(get_api("/deployments")["records"]), width="stretch")
    with tab_audit:
        audit_data = get_api("/audit-logs?limit=50")
        st.markdown("**Recent security & read-only audit events**")
        st.dataframe(pd.DataFrame(audit_data["audit_logs"]), width="stretch")
        if audit_data["investigation_history"]:
            st.markdown("**Saved investigation snapshots**")
            st.dataframe(pd.DataFrame(audit_data["investigation_history"]), width="stretch")
