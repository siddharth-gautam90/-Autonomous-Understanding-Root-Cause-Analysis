"""FastAPI strictly read-only backend for AURA (full 7-layer platform)."""

from contextlib import asynccontextmanager
import logging
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.config import CORS_ORIGINS, LOG_LEVEL
from backend.connectors import get_active_connector, get_connector_status
from backend.db.store import get_audit_logs, get_db_status, init_db, list_investigation_history
from backend.detection.anomaly_detector import (
    detect_incidents,
    load_metrics,
    run_anomaly_detection,
)
from backend.investigation.engine import investigate
from backend.security.read_only import (
    ALLOWED_HTTP_METHODS,
    assert_read_only,
    describe_security_policy,
    emit_audit_event,
)

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
audit_logger = logging.getLogger("aura.api.audit")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="AURA API",
    description="Strictly read-only multi-agent root-cause analysis platform.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["GET"],
    allow_headers=["Accept", "Content-Type"],
    allow_credentials=False,
)


@app.middleware("http")
async def enforce_read_only_http(request: Request, call_next):
    """Block any non-read-only HTTP method globally and record an audit log entry."""
    if request.method.upper() not in ALLOWED_HTTP_METHODS:
        emit_audit_event("HTTP_METHOD_BLOCKED", "BLOCKED", f"method={request.method} path={request.url.path}")
        return JSONResponse(
            status_code=405,
            content={"detail": f"Method {request.method} blocked by AURA read-only policy."},
            headers={"Allow": "GET, HEAD, OPTIONS"},
        )
    return await call_next(request)


@app.exception_handler(PermissionError)
async def permission_error_handler(request: Request, exc: PermissionError):
    audit_logger.warning("PERMISSION_DENIED path=%s detail=%s", request.url.path, exc)
    return JSONResponse(status_code=403, content={"detail": str(exc)})


@app.exception_handler(FileNotFoundError)
async def file_not_found_handler(request: Request, exc: FileNotFoundError):
    audit_logger.error("DATA_FILE_MISSING path=%s detail=%s", request.url.path, exc)
    return JSONResponse(status_code=503, content={"detail": f"Data source unavailable: {exc}"})


@app.get("/")
def root() -> dict[str, Any]:
    return {
        "project": "AURA",
        "version": "1.0.0",
        "mode": "synthetic_demo",
        "read_only": True,
    }


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "healthy",
        "read_only": True,
        "data_mode": "synthetic_demo",
        "database": get_db_status(),
        "connectors": get_connector_status(),
    }


@app.get("/security/policy")
def security_policy() -> dict[str, Any]:
    return describe_security_policy()


@app.get("/metrics")
def metrics() -> dict[str, list[dict[str, Any]]]:
    assert_read_only("read_metrics")
    df = load_metrics().copy()
    df["timestamp"] = df["timestamp"].dt.strftime("%Y-%m-%dT%H:%M:%S")
    return {"records": df.to_dict("records")}


@app.get("/logs")
def logs() -> dict[str, list[dict[str, Any]]]:
    assert_read_only("read_logs")
    return {"records": get_active_connector().fetch_logs()}


@app.get("/traces")
def traces() -> dict[str, list[dict[str, Any]]]:
    assert_read_only("read_traces")
    return {"records": get_active_connector().fetch_traces()}


@app.get("/deployments")
def deployments() -> dict[str, list[dict[str, Any]]]:
    assert_read_only("read_deployment_events")
    return {"records": get_active_connector().fetch_deployments()}


@app.get("/events")
def common_events() -> dict[str, list[dict[str, Any]]]:
    assert_read_only("read_events")
    events = get_active_connector().fetch_common_events()
    return {"events": [e.model_dump(mode="json") for e in events]}


@app.get("/incidents")
def incidents() -> dict[str, list[dict[str, Any]]]:
    assert_read_only("detect_incidents")
    return {"incidents": detect_incidents()}


@app.get("/anomalies")
def anomalies() -> dict[str, Any]:
    assert_read_only("detect_incidents")
    return run_anomaly_detection().model_dump(mode="json")


@app.get("/investigations/{incident_id}")
def investigation(incident_id: str) -> dict[str, Any]:
    assert_read_only("investigate_incident")
    if incident_id not in {x["incident_id"] for x in detect_incidents()}:
        raise HTTPException(status_code=404, detail="Incident not found")
    return investigate(incident_id)


@app.get("/evidence-graph/{incident_id}")
def evidence_graph(incident_id: str) -> dict[str, Any]:
    assert_read_only("investigate_incident")
    if incident_id not in {x["incident_id"] for x in detect_incidents()}:
        raise HTTPException(status_code=404, detail="Incident not found")
    return investigate(incident_id, persist=False)["evidence_graph"]


@app.get("/reports/{incident_id}")
def incident_report(incident_id: str) -> dict[str, Any]:
    assert_read_only("investigate_incident")
    if incident_id not in {x["incident_id"] for x in detect_incidents()}:
        raise HTTPException(status_code=404, detail="Incident not found")
    return investigate(incident_id, persist=False)["report"]


@app.get("/audit-logs")
def audit_logs(limit: int = 50) -> dict[str, Any]:
    assert_read_only("read_audit_logs")
    return {
        "audit_logs": get_audit_logs(limit=limit),
        "investigation_history": list_investigation_history(limit=20),
    }
