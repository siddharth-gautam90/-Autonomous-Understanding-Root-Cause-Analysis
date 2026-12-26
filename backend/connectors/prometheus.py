"""Read-only Prometheus HTTP API connector (GET query_range only)."""

from typing import Any
import requests

from backend.security.read_only import assert_read_only, validate_read_only_query


class PrometheusReadOnlyConnector:
    """Queries Prometheus using strictly GET-only read endpoints and validated PromQL."""

    def __init__(self, base_url: str, token: str = "", timeout_s: int = 10) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout_s = timeout_s

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def is_configured(self) -> bool:
        return bool(self.base_url)

    def query_instant(self, promql: str) -> dict[str, Any]:
        """Execute a validated read-only Prometheus instant query."""
        assert_read_only("query_prometheus")
        safe_query = validate_read_only_query(promql, source="prometheus")
        if not self.is_configured():
            raise RuntimeError("PROMETHEUS_URL is not configured; using synthetic connector instead.")
        resp = requests.get(
            f"{self.base_url}/api/v1/query",
            params={"query": safe_query},
            headers=self._headers(),
            timeout=self.timeout_s,
        )
        resp.raise_for_status()
        return resp.json()
