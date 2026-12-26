"""Read-only operation allowlist, query validation, path safety, and audit logging."""

import logging
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

logger = logging.getLogger("aura.security.audit")

ALLOWED_OPERATIONS: frozenset[str] = frozenset(
    {
        "read_metrics",
        "read_logs",
        "read_traces",
        "read_deployment_events",
        "read_events",
        "read_audit_logs",
        "detect_incidents",
        "investigate_incident",
        "query_prometheus",
        "query_elasticsearch",
        "query_otel",
    }
)

ALLOWED_HTTP_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})

FORBIDDEN_QUERY_PATTERN = re.compile(
    r"\b("
    r"DROP|DELETE|TRUNCATE|ALTER|INSERT|UPDATE|REPLACE|MERGE|CREATE|GRANT|REVOKE|"
    r"EXEC|EXECUTE|CALL|SHUTDOWN|RESTART|DEPLOY|SCALE|PATCH|PUT|POST"
    r")\b",
    re.IGNORECASE,
)

# Optional sink wired up by backend.db.store so every security event is persisted
_audit_sink: Callable[[str, str, str], None] | None = None


def register_audit_sink(sink: Callable[[str, str, str], None] | None) -> None:
    """Register an optional persistent audit log writer."""
    global _audit_sink
    _audit_sink = sink


def emit_audit_event(action: str, status: str, detail: str = "") -> None:
    """Emit structured audit event to logger and optional persistent sink."""
    msg = f"{action} status={status} detail={detail}" if detail else f"{action} status={status}"
    if status.upper() == "BLOCKED":
        logger.warning(msg)
    else:
        logger.info(msg)
    if _audit_sink is not None:
        try:
            _audit_sink(action, status, detail)
        except Exception:  # pragma: no cover - never break security gate on sink failure
            logger.exception("Failed writing audit event to persistent sink")


def assert_read_only(operation: str) -> bool:
    """Allow only explicitly allowlisted read-only operations and audit every check."""
    if operation not in ALLOWED_OPERATIONS:
        emit_audit_event("READ_ONLY_CHECK", "BLOCKED", f"operation={operation}")
        raise PermissionError(f"Blocked by AURA read-only policy: {operation}")
    emit_audit_event("READ_ONLY_CHECK", "ALLOWED", f"operation={operation}")
    return True


def validate_read_only_query(query: str, source: str = "generic") -> str:
    """Reject any query string containing mutating, DDL, or operational keywords."""
    if not isinstance(query, str) or not query.strip():
        emit_audit_event("QUERY_VALIDATION", "BLOCKED", f"source={source} reason=empty")
        raise ValueError("Query must be a non-empty string")
    match = FORBIDDEN_QUERY_PATTERN.search(query)
    if match:
        emit_audit_event(
            "QUERY_VALIDATION",
            "BLOCKED",
            f"source={source} forbidden_token={match.group(0)}",
        )
        raise PermissionError(
            f"Blocked non-read-only query token '{match.group(0)}' for source '{source}'"
        )
    emit_audit_event("QUERY_VALIDATION", "ALLOWED", f"source={source}")
    return query.strip()


def validate_safe_path(base_dir: Path, filename: str) -> Path:
    """Ensure a resolved data file path stays strictly within base_dir."""
    base_resolved = base_dir.resolve()
    target = (base_resolved / filename).resolve()
    if base_resolved not in target.parents:
        emit_audit_event(
            "PATH_VALIDATION",
            "BLOCKED",
            f"base={base_resolved.name} filename={filename}",
        )
        raise PermissionError(f"Blocked path outside allowed data directory: {filename}")
    return target


def assert_http_method_read_only(method: str, path: str = "") -> bool:
    """Validate that an HTTP method is strictly read-only."""
    upper = method.upper()
    if upper not in ALLOWED_HTTP_METHODS:
        emit_audit_event("HTTP_METHOD_CHECK", "BLOCKED", f"method={upper} path={path}")
        raise PermissionError(f"Method {upper} blocked by AURA read-only policy.")
    return True


def describe_security_policy() -> dict[str, Any]:
    """Return a transparent summary of active read-only guardrails."""
    return {
        "strict_read_only": True,
        "allowed_operations": sorted(ALLOWED_OPERATIONS),
        "allowed_http_methods": sorted(ALLOWED_HTTP_METHODS),
        "query_validation_enabled": True,
        "path_traversal_protection": True,
        "shell_execution_enabled": False,
        "auto_remediation_enabled": False,
    }
