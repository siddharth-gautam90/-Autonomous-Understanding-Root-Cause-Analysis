"""Synthetic read-only connector for credential-free local demos and tests."""

from typing import Any
import pandas as pd

from backend.connectors.base import BaseReadOnlyConnector
from backend.data_access import load_deployments, load_logs, load_metrics_df, load_traces


class SyntheticConnector(BaseReadOnlyConnector):
    """Reads local synthetic operational datasets through read-only guards."""

    source_name = "synthetic_demo"

    def fetch_metrics(self, service: str | None = None) -> pd.DataFrame:
        df = load_metrics_df()
        if service:
            return df[df["service"] == service].reset_index(drop=True)
        return df

    def fetch_logs(self, service: str | None = None) -> list[dict[str, Any]]:
        logs = load_logs()
        if service:
            return [entry for entry in logs if entry.get("service") == service]
        return logs

    def fetch_traces(self, service: str | None = None) -> list[dict[str, Any]]:
        traces = load_traces()
        if service:
            return [trace for trace in traces if trace.get("service") == service]
        return traces

    def fetch_deployments(self, service: str | None = None) -> list[dict[str, Any]]:
        deps = load_deployments()
        if service:
            return [dep for dep in deps if dep.get("service") == service]
        return deps
