"""Base interface for strictly read-only Layer 1 observability connectors."""

from abc import ABC, abstractmethod
from typing import Any
import pandas as pd

from backend.schemas import CommonEvent


class BaseReadOnlyConnector(ABC):
    """Contract implemented by synthetic and live read-only data connectors."""

    source_name: str = "base"

    @abstractmethod
    def fetch_metrics(self, service: str | None = None) -> pd.DataFrame:
        """Read operational metrics time-series as a DataFrame."""

    @abstractmethod
    def fetch_logs(self, service: str | None = None) -> list[dict[str, Any]]:
        """Read structured application log records."""

    @abstractmethod
    def fetch_traces(self, service: str | None = None) -> list[dict[str, Any]]:
        """Read distributed trace records with spans."""

    @abstractmethod
    def fetch_deployments(self, service: str | None = None) -> list[dict[str, Any]]:
        """Read deployment and configuration change events."""

    def fetch_common_events(self, service: str | None = None) -> list[CommonEvent]:
        """Normalize records from all streams into the common AURA event schema."""
        events: list[CommonEvent] = []

        metrics_df = self.fetch_metrics(service=service)
        for _, row in metrics_df.iterrows():
            ts = pd.Timestamp(row["timestamp"]).strftime("%Y-%m-%dT%H:%M:%S")
            meta = {
                k: (float(v) if isinstance(v, (int, float)) else v)
                for k, v in row.to_dict().items()
                if k not in {"timestamp", "service"}
            }
            events.append(
                CommonEvent(
                    timestamp=ts,
                    source=f"{self.source_name}:metrics",
                    service=str(row["service"]),
                    event_type="metric",
                    metadata=meta,
                )
            )

        for entry in self.fetch_logs(service=service):
            events.append(
                CommonEvent(
                    timestamp=str(entry.get("timestamp", "")),
                    source=f"{self.source_name}:logs",
                    service=str(entry.get("service", "unknown")),
                    event_type="log",
                    metadata={k: v for k, v in entry.items() if k not in {"timestamp", "service"}},
                )
            )

        for trace in self.fetch_traces(service=service):
            events.append(
                CommonEvent(
                    timestamp=str(trace.get("timestamp", "")),
                    source=f"{self.source_name}:traces",
                    service=str(trace.get("service", "unknown")),
                    event_type="trace",
                    metadata={k: v for k, v in trace.items() if k not in {"timestamp", "service"}},
                )
            )

        for dep in self.fetch_deployments(service=service):
            events.append(
                CommonEvent(
                    timestamp=str(dep.get("timestamp", "")),
                    source=f"{self.source_name}:deployments",
                    service=str(dep.get("service", "unknown")),
                    event_type="deployment",
                    metadata={k: v for k, v in dep.items() if k not in {"timestamp", "service"}},
                )
            )

        events.sort(key=lambda e: e.timestamp)
        return events
