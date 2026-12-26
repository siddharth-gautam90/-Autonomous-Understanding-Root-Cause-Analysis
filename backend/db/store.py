"""Database persistence layer (PostgreSQL-ready via SQLAlchemy, SQLite local fallback)."""

from datetime import datetime, timezone
import json
from typing import Any

from sqlalchemy import DateTime, Integer, String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from backend.config import DATABASE_URL
from backend.security.read_only import register_audit_sink


class Base(DeclarativeBase):
    pass


class AuditLogRecord(Base):
    __tablename__ = "aura_audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    detail: Mapped[str] = mapped_column(Text, default="")


class InvestigationRecord(Base):
    __tablename__ = "aura_investigations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    leading_cause: Mapped[str] = mapped_column(String(256), nullable=False)
    confidence_score: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)


_connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=_connect_args, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)


def init_db() -> None:
    """Create tables if missing and attach the persistent audit sink."""
    Base.metadata.create_all(bind=engine)
    register_audit_sink(append_audit_log)


def append_audit_log(action: str, status: str, detail: str = "") -> None:
    """Persist an append-only security/investigation audit entry."""
    with SessionLocal() as session:
        session.add(AuditLogRecord(action=action, status=status, detail=detail[:1000]))
        session.commit()


def get_audit_logs(limit: int = 50) -> list[dict[str, Any]]:
    """Retrieve recent audit log records."""
    safe_limit = max(1, min(int(limit), 200))
    with SessionLocal() as session:
        rows = session.execute(
            select(AuditLogRecord).order_by(AuditLogRecord.id.desc()).limit(safe_limit)
        ).scalars().all()
        return [
            {
                "id": r.id,
                "timestamp": r.timestamp.isoformat() if r.timestamp else "",
                "action": r.action,
                "status": r.status,
                "detail": r.detail,
            }
            for r in rows
        ]


def save_investigation_snapshot(
    incident_id: str,
    leading_cause: str,
    confidence_score: float,
    payload: dict[str, Any],
) -> None:
    """Store an immutable investigation snapshot for history & auditability."""
    with SessionLocal() as session:
        session.add(
            InvestigationRecord(
                incident_id=incident_id,
                leading_cause=leading_cause[:256],
                confidence_score=f"{confidence_score:.3f}",
                payload_json=json.dumps(payload, default=str),
            )
        )
        session.commit()


def list_investigation_history(limit: int = 20) -> list[dict[str, Any]]:
    """Return recent saved investigation snapshots."""
    safe_limit = max(1, min(int(limit), 100))
    with SessionLocal() as session:
        rows = session.execute(
            select(InvestigationRecord).order_by(InvestigationRecord.id.desc()).limit(safe_limit)
        ).scalars().all()
        return [
            {
                "id": r.id,
                "incident_id": r.incident_id,
                "leading_cause": r.leading_cause,
                "confidence_score": float(r.confidence_score),
                "created_at": r.created_at.isoformat() if r.created_at else "",
            }
            for r in rows
        ]


def get_db_status() -> dict[str, Any]:
    """Return database backend metadata without exposing credentials."""
    dialect = engine.dialect.name
    return {
        "backend": dialect,
        "postgresql_ready": True,
        "mode": "postgresql" if dialect == "postgresql" else "sqlite_local_fallback",
    }
