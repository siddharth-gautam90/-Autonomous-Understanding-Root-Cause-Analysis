"""Read-only OpenTelemetry / Jaeger distributed trace connector."""

from typing import Any
import requests

from backend.security.read_only import assert_read_only


class OTelReadOnlyConnector:
    """Fetches distributed traces from Jaeger-compatible read-only HTTP API."""

    def __init__(self, base_url: str, timeout_s: int = 10) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_s = timeout_s

    def is_configured(self) -> bool:
        return bool(self.base_url)

    def fetch_traces(self, service: str, limit: int = 20) -> list[dict[str, Any]]:
        assert_read_only("query_otel")
        if not self.is_configured():
            raise RuntimeError("OTEL_JAEGER_URL is not configured; using synthetic connector instead.")
        safe_limit = max(1, min(int(limit), 100))
        resp = requests.get(
            f"{self.base_url}/api/traces",
            params={"service": service, "limit": safe_limit},
            headers={"Accept": "application/json"},
            timeout=self.timeout_s,
        )
        resp.raise_for_status()
        return resp.json().get("data", [])
