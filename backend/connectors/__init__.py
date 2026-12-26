"""Layer 1 connector factory and status helper."""

from typing import Any

from backend.config import (
    CONNECTOR_MODE,
    ELASTICSEARCH_LOG_INDEX,
    ELASTICSEARCH_READ_ONLY_API_KEY,
    ELASTICSEARCH_URL,
    OTEL_JAEGER_URL,
    PROMETHEUS_READ_ONLY_TOKEN,
    PROMETHEUS_URL,
)
from backend.connectors.base import BaseReadOnlyConnector
from backend.connectors.elasticsearch import ElasticsearchReadOnlyConnector
from backend.connectors.otel import OTelReadOnlyConnector
from backend.connectors.prometheus import PrometheusReadOnlyConnector
from backend.connectors.synthetic import SyntheticConnector


def get_active_connector() -> BaseReadOnlyConnector:
    """Return the active read-only observability connector."""
    return SyntheticConnector()


def get_connector_status() -> dict[str, Any]:
    """Report configuration status for synthetic and optional live read-only connectors."""
    prom = PrometheusReadOnlyConnector(PROMETHEUS_URL, PROMETHEUS_READ_ONLY_TOKEN)
    es = ElasticsearchReadOnlyConnector(
        ELASTICSEARCH_URL, ELASTICSEARCH_LOG_INDEX, ELASTICSEARCH_READ_ONLY_API_KEY
    )
    otel = OTelReadOnlyConnector(OTEL_JAEGER_URL)
    return {
        "mode": CONNECTOR_MODE,
        "active_source": "synthetic_demo",
        "connectors": {
            "synthetic_demo": {"configured": True, "read_only": True, "status": "active"},
            "prometheus": {
                "configured": prom.is_configured(),
                "read_only": True,
                "status": "ready" if prom.is_configured() else "not_configured",
            },
            "elasticsearch": {
                "configured": es.is_configured(),
                "read_only": True,
                "status": "ready" if es.is_configured() else "not_configured",
            },
            "opentelemetry": {
                "configured": otel.is_configured(),
                "read_only": True,
                "status": "ready" if otel.is_configured() else "not_configured",
            },
        },
    }
