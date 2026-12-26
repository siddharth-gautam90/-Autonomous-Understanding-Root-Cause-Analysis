"""Centralized runtime configuration for AURA."""

from pathlib import Path
import os

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

_raw_data_dir = os.getenv("AURA_DATA_DIR", "data")
_candidate_data_dir = Path(_raw_data_dir)
DATA_DIR: Path = (
    _candidate_data_dir.resolve()
    if _candidate_data_dir.is_absolute()
    else (PROJECT_ROOT / _candidate_data_dir).resolve()
)

CORS_ORIGINS: list[str] = [
    origin.strip()
    for origin in os.getenv(
        "AURA_CORS_ORIGINS",
        "http://localhost:8501,http://127.0.0.1:8501",
    ).split(",")
    if origin.strip()
]

LOG_LEVEL: str = os.getenv("AURA_LOG_LEVEL", "INFO").upper()
READ_ONLY_MODE: bool = os.getenv("AURA_READ_ONLY_MODE", "true").lower() == "true"

CONNECTOR_MODE: str = os.getenv("AURA_CONNECTOR_MODE", "synthetic").lower()
DATABASE_URL: str = os.getenv(
    "AURA_DATABASE_URL",
    f"sqlite:///{(DATA_DIR / 'aura_state.db').as_posix()}",
)

# Optional real read-only observability endpoints
PROMETHEUS_URL: str = os.getenv("PROMETHEUS_URL", "")
PROMETHEUS_READ_ONLY_TOKEN: str = os.getenv("PROMETHEUS_READ_ONLY_TOKEN", "")
ELASTICSEARCH_URL: str = os.getenv("ELASTICSEARCH_URL", "")
ELASTICSEARCH_READ_ONLY_API_KEY: str = os.getenv("ELASTICSEARCH_READ_ONLY_API_KEY", "")
ELASTICSEARCH_LOG_INDEX: str = os.getenv("ELASTICSEARCH_LOG_INDEX", "app-logs-*")
OTEL_JAEGER_URL: str = os.getenv("OTEL_JAEGER_URL", "")
