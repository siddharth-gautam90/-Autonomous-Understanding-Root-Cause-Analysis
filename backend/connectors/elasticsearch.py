"""Read-only Elasticsearch search connector (no index/document mutation methods)."""

from typing import Any
import requests

from backend.security.read_only import assert_read_only, validate_read_only_query


class ElasticsearchReadOnlyConnector:
    """Queries Elasticsearch _search using read-only credentials and query validation."""

    def __init__(
        self,
        base_url: str,
        index_pattern: str = "app-logs-*",
        api_key: str = "",
        timeout_s: int = 10,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.index_pattern = index_pattern
        self.api_key = api_key
        self.timeout_s = timeout_s

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"ApiKey {self.api_key}"
        return headers

    def is_configured(self) -> bool:
        return bool(self.base_url)

    def search_logs(self, query_string: str, size: int = 100) -> list[dict[str, Any]]:
        """Run a validated read-only Lucene query_string search against logs."""
        assert_read_only("query_elasticsearch")
        safe_q = validate_read_only_query(query_string, source="elasticsearch")
        if not self.is_configured():
            raise RuntimeError("ELASTICSEARCH_URL is not configured; using synthetic connector instead.")
        safe_size = max(1, min(int(size), 500))
        resp = requests.get(
            f"{self.base_url}/{self.index_pattern}/_search",
            params={"q": safe_q, "size": safe_size},
            headers=self._headers(),
            timeout=self.timeout_s,
        )
        resp.raise_for_status()
        hits = resp.json().get("hits", {}).get("hits", [])
        return [hit.get("_source", {}) for hit in hits]
