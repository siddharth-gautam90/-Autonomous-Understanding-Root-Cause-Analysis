import pytest
from fastapi.testclient import TestClient

from backend.agents.graph import run_langgraph_investigation
from backend.agents.investigation_agents import trace_agent
from backend.app.main import app
from backend.connectors import get_active_connector, get_connector_status
from backend.connectors.elasticsearch import ElasticsearchReadOnlyConnector
from backend.connectors.prometheus import PrometheusReadOnlyConnector
from backend.db.store import get_audit_logs, init_db
from backend.investigation.engine import investigate
from backend.security.read_only import validate_read_only_query

client = TestClient(app)


def test_common_event_schema_normalization():
    conn = get_active_connector()
    events = conn.fetch_common_events()
    types = {e.event_type for e in events}
    assert types == {"metric", "log", "trace", "deployment"}


def test_connector_status_is_honest():
    status = get_connector_status()
    assert status["connectors"]["synthetic_demo"]["status"] == "active"
    assert status["connectors"]["prometheus"]["status"] == "not_configured"
    assert status["connectors"]["elasticsearch"]["status"] == "not_configured"
    assert status["connectors"]["opentelemetry"]["status"] == "not_configured"


@pytest.mark.parametrize(
    "bad_query",
    [
        "DROP TABLE payments",
        "DELETE FROM logs WHERE id = 1",
        "UPDATE config SET pool=10",
        "RESTART service payment-api",
        "INSERT INTO audit VALUES (1)",
    ],
)
def test_read_only_query_validator_blocks_mutations(bad_query):
    with pytest.raises(PermissionError):
        validate_read_only_query(bad_query, source="test")

    prom = PrometheusReadOnlyConnector("http://localhost:9090")
    with pytest.raises(PermissionError):
        prom.query_instant(bad_query)

    es = ElasticsearchReadOnlyConnector("http://localhost:9200")
    with pytest.raises(PermissionError):
        es.search_logs(bad_query)


def test_valid_read_only_query_passes():
    assert validate_read_only_query("rate(http_requests_total[5m])", "prometheus") == (
        "rate(http_requests_total[5m])"
    )


def test_trace_agent_identifies_postgres_bottleneck():
    res = trace_agent(service="payment-api")
    assert res["agent"] == "Trace Agent"
    assert len(res["failing_db_spans"]) >= 1
    assert any("postgres-db" in f["finding"].lower() for f in res["findings"])


def test_langgraph_orchestration_and_full_investigation():
    state = run_langgraph_investigation("AURA-INC-001", service="payment-api")
    assert len(state["plan"]) == 5
    assert len(state["timeline"]) == 6
    assert set(state["correlation_result"]["supporting_evidence_types"]) == {
        "metrics",
        "application logs",
        "distributed traces",
    }

    full = investigate("AURA-INC-001")
    assert full["orchestration"]["framework"] == "LangGraph"
    assert full["leading_hypothesis"]["cause"] == "Database connection-pool exhaustion"
    assert full["confidence_breakdown"]["sufficient_evidence"] is True
    assert len(full["confidence_breakdown"]["factors"]) == 4
    assert len(full["hypotheses"]) == 4
    assert full["hypotheses"][0]["rank"] == 1
    assert full["report"]["advisory_only"] is True
    assert full["read_only"] is True

    graph = full["evidence_graph"]
    node_types = {n["node_type"] for n in graph["nodes"]}
    assert {"incident", "service", "metric", "log", "trace", "deployment", "hypothesis"}.issubset(
        node_types
    )
    relations = {e["relation"] for e in graph["edges"]}
    assert {"affects", "supports", "contradicts", "occurred_before", "associated_with"}.issubset(
        relations
    )


def test_new_read_only_api_endpoints_and_audit_log():
    init_db()
    with TestClient(app) as tc:
        for path in [
            "/security/policy",
            "/logs",
            "/traces",
            "/deployments",
            "/events",
            "/evidence-graph/AURA-INC-001",
            "/reports/AURA-INC-001",
            "/audit-logs",
        ]:
            r = tc.get(path)
            assert r.status_code == 200, f"GET {path} failed with {r.status_code}"

        logs = get_audit_logs(limit=20)
        assert len(logs) > 0
