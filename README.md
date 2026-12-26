# AURA — Autonomous Understanding & Root-Cause Analysis

**An Evidence-Driven, Multi-Agent System for Automated Incident Investigation**

AURA is an intelligent, read-only root-cause analysis platform designed to help engineering teams investigate abnormal system behaviour, identify potential root causes, and understand the relationships between different system events.

Built around a multi-agent investigation architecture, AURA analyses metrics, application logs, distributed traces, and deployment changes to generate evidence-backed incident reports with transparent confidence scoring.

Instead of relying on isolated alerts or assumptions, AURA connects information from multiple observability sources to explain what happened, what might have caused it, and how strongly the available evidence supports each hypothesis.

**Core Philosophy: Investigate. Correlate. Validate. Explain.**

---

## 1. The Problem

Modern software systems consist of interconnected services, databases, APIs, and distributed infrastructure.

When something goes wrong, engineers often need to investigate multiple sources independently:

- Monitoring metrics to identify abnormal behaviour.
- Application logs to understand errors.
- Distributed traces to investigate request execution.
- Deployment history to identify recent changes.
- Service dependencies to understand possible failure propagation.

The challenge is not simply detecting an anomaly. It is understanding why it happened.

Manually connecting these disconnected sources can make incident investigation time-consuming and difficult.

## 2. The Solution — AURA

AURA aims to simplify this investigation process through an evidence-driven, multi-agent architecture.

It coordinates specialized investigation agents that examine different aspects of an incident, correlate their findings, evaluate competing root-cause hypotheses, and generate structured reports.

AURA focuses on answering five important questions:

1. **What happened?** — Identify abnormal system behaviour.
2. **Where did it happen?** — Investigate affected services and components.
3. **Why might it have happened?** — Generate and evaluate potential root causes.
4. **What evidence supports the conclusion?** — Connect metrics, logs, traces, and changes.
5. **How reliable is the conclusion?** — Calculate transparent confidence scores and identify missing or contradictory evidence.

---

## 3. Key Features

- **Automated Anomaly Detection:** Detect abnormal behaviour using statistical methods and machine learning.
- **Multi-Agent Investigation:** Coordinate specialized agents for metrics, logs, traces, changes, and correlation analysis.
- **Evidence-Based Root Cause Analysis:** Evaluate competing hypotheses instead of relying on assumptions.
- **Confidence Scoring:** Calculate transparent confidence scores using evidence reliability, consistency, and temporal alignment.
- **Evidence Graph:** Visualize relationships between incidents, services, metrics, logs, traces, deployments, and hypotheses.
- **Distributed Trace Correlation:** Use trace identifiers to connect related events across services.
- **Read-Only Architecture:** Investigate monitored systems without executing corrective actions or modifying their state.
- **Incident Reporting:** Generate structured investigation reports with downloadable JSON exports.
- **Audit Logging:** Maintain an append-only record of investigation-related operations.

---

## 4. How AURA Works

AURA follows a seven-layer investigation pipeline.

```text
       Observability Sources
                 |
                 v
         Data Ingestion
                 |
                 v
        Anomaly Detection
                 |
                 v
      Multi-Agent Investigation
                 |
        +--------+--------+
        |        |        |
      Metrics   Logs    Traces
        |        |        |
        +--------+--------+
                 |
                 v
        Root Cause Analysis
                 |
                 v
       Evidence Validation
                 |
                 v
        Confidence Scoring
                 |
                 v
           Evidence Graph
                 |
                 v
         Incident Reporting
```

Each layer contributes to the overall investigation process.

---

## 5. System Architecture

### Layer 1 — Data Ingestion

**Module:** `backend/connectors/`

Responsible for collecting and normalizing observability data.

Implemented connectors include:

- SyntheticConnector (default, credential-free).
- Prometheus.
- Elasticsearch.
- OpenTelemetry/Jaeger.

All connectors normalize collected information into a common `CommonEvent` representation.

### Layer 2 — Anomaly Detection

**Module:** `backend/detection/`

Identifies abnormal system behaviour using:

- Statistical thresholds.
- Shifted rolling averages.
- Robust Z-score.
- Multivariate Isolation Forest.

Detection covers important operational signals, including latency, database connection pools, error rates, CPU, and memory.

### Layer 3 — Agentic Investigation

**Module:** `backend/agents/`

Uses LangGraph `StateGraph` to orchestrate specialized investigation agents:

- Orchestrator Agent.
- Metrics Agent.
- Log Agent.
- Trace Agent.
- Change Agent.
- Correlation Agent.

Agents investigate available evidence and contribute findings to the overall investigation.

### Layer 4 — Root Cause Analysis

**Module:** `backend/investigation/rca.py`

Evaluates competing root-cause hypotheses using:

- Supporting evidence.
- Contradictory evidence.
- Temporal analysis.
- Dependency analysis.
- Evidence relationships.

AURA does not treat temporal correlation alone as proof of causation.

### Layer 5 — Confidence & Validation

**Module:** `backend/investigation/confidence.py`

Calculates transparent, deterministic confidence scores using:

- Independent evidence sources.
- Evidence reliability.
- Temporal alignment.
- Evidence consistency.
- Contradictory evidence penalties.
- Missing information.

Confidence is calculated through explicit evaluation logic rather than being invented by an LLM.

### Layer 6 — Evidence Graph

**Module:** `backend/investigation/evidence_graph.py`

Uses NetworkX to construct a directed evidence graph.

The graph connects:

- Incidents.
- Services.
- Metrics.
- Logs.
- Distributed traces.
- Deployments.
- Root-cause hypotheses.

Relationship types include:

- `affects`
- `supports`
- `contradicts`
- `occurred_before`
- `associated_with`

This provides a structured representation of how different pieces of evidence relate to an incident.

### Layer 7 — Incident Reporting

**Module:** `backend/investigation/reporting.py`

Generates structured, advisory-only `IncidentReport` outputs.

Reports include investigation findings and downloadable JSON exports.

---

## 6. Read-Only Security Architecture

AURA is designed as an investigation-only platform.

Its purpose is to understand system behaviour without changing the monitored environment.

Security mechanisms include:

- GET/HEAD/OPTIONS-only HTTP middleware.
- Operation allowlists.
- Mutating-query validation.
- Path-traversal protection.
- Append-only audit logging.

The platform supports PostgreSQL through `AURA_DATABASE_URL`, with SQLite as the local fallback.

**AURA investigates incidents; it does not automatically execute remediation or modify production systems.**

---

## 7. Technology Stack

| Category             | Technologies                                    |
| -------------------- | ----------------------------------------------- |
| Programming Language | Python                                          |
| Backend              | FastAPI                                         |
| Frontend             | Streamlit                                       |
| Agent Orchestration  | LangGraph                                       |
| Data Processing      | Pandas, NumPy                                   |
| Machine Learning     | Scikit-learn                                    |
| Graph Analysis       | NetworkX                                        |
| Database             | SQLAlchemy, PostgreSQL, SQLite                  |
| Visualization        | Plotly                                          |
| Testing              | Pytest                                          |
| Observability        | Prometheus, Elasticsearch, OpenTelemetry/Jaeger |

---

## 8. Project Structure

The main application modules are organized as follows:

```text
AURA/
│
├── backend/
│   ├── agents/
│   ├── app/
│   ├── connectors/
│   ├── db/
│   ├── detection/
│   ├── investigation/
│   └── security/
│
├── frontend/
│   └── streamlit_app.py
│
├── data/
│
├── tests/
│
├── requirements.txt
├── .env.example
└── README.md
```

---

## 9. Quick Start (Windows + VS Code)

### Prerequisites

- Python 3.12
- Git
- VS Code

### Step 1 — Clone the Repository

```bash
git clone https://github.com/siddharth-gautam90/-Autonomous-Understanding-Root-Cause-Analysis.git

cd -Autonomous-Understanding-Root-Cause-Analysis
```

### Step 2 — Create a Virtual Environment

```powershell
py -3.12 -m venv .venv
```

### Step 3 — Activate the Environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### Step 4 — Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 5 — Start the FastAPI Backend

Open the first terminal:

```bash
uvicorn backend.app.main:app --reload
```

API documentation:

http://127.0.0.1:8000/docs

### Step 6 — Start the Streamlit Dashboard

Open a second terminal:

```bash
streamlit run frontend/streamlit_app.py
```

---

## 10. Dashboard

AURA provides a five-page Streamlit dashboard:

| Page                     | Purpose                                                            |
| ------------------------ | ------------------------------------------------------------------ |
| Command Centre           | Central investigation overview                                     |
| Incident Monitoring      | Monitor detected incidents                                         |
| Agent Investigation Room | Examine agent investigation activities                             |
| Root Cause Analysis      | Review competing root-cause hypotheses                             |
| Evidence Explorer        | Explore evidence graphs, logs, traces, deployments, and audit logs |

---

## 11. Configuration

Copy `.env.example` to `.env` and configure the required environment variables.

| Variable            | Description                                           |
| ------------------- | ----------------------------------------------------- |
| `AURA_DATABASE_URL` | Database connection string; SQLite fallback available |
| `PROMETHEUS_URL`    | Optional Prometheus endpoint                          |
| `ELASTICSEARCH_URL` | Optional Elasticsearch endpoint                       |
| `OTEL_JAEGER_URL`   | Optional OpenTelemetry/Jaeger endpoint                |
| `AURA_API_URL`      | Backend API URL                                       |
| `AURA_CORS_ORIGINS` | Allowed CORS origins                                  |
| `AURA_LOG_LEVEL`    | Application logging level                             |

---

## 12. Running Tests

Execute the test suite using:

```bash
pytest -v
```

---

## 13. Project Vision

The long-term vision of AURA is to make complex incident investigation more systematic, explainable, and evidence-driven.

By combining anomaly detection, agentic investigation, observability data, graph-based evidence analysis, and transparent confidence evaluation, AURA aims to help engineering teams move beyond simply detecting system failures toward understanding their underlying causes.

**The goal is not just to identify an anomaly. It is to understand the story behind it.**

---

## Author

**Siddharth Gautam**

GitHub: [@siddharth-gautam90](https://github.com/siddharth-gautam90)

---

_AURA — Autonomous Understanding & Root-Cause Analysis_

**Evidence-driven investigation. Explainable conclusions. Read-only by design.**
