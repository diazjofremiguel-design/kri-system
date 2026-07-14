"""Modelos ORM del sistema KRI."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, Float, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class KRIMeasurement(Base):
    """Un valor calculado de un KRI en un momento dado."""

    __tablename__ = "kri_measurements"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kri_code: Mapped[str] = mapped_column(String(64), index=True)
    kri_name: Mapped[str] = mapped_column(String(255))
    category: Mapped[str] = mapped_column(String(128))
    value: Mapped[float] = mapped_column(Float)
    unit: Mapped[str] = mapped_column(String(32), default="")
    level: Mapped[str] = mapped_column(String(16))  # Bajo | Medio | Alto
    source: Mapped[str] = mapped_column(String(64), default="csv")
    measured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    __table_args__ = (
        Index("ix_measure_code_time", "kri_code", "measured_at"),
    )


class Alert(Base):
    """Alerta generada cuando un KRI supera su umbral crítico."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kri_code: Mapped[str] = mapped_column(String(64), index=True)
    kri_name: Mapped[str] = mapped_column(String(255))
    value: Mapped[float] = mapped_column(Float)
    threshold: Mapped[float] = mapped_column(Float)
    level: Mapped[str] = mapped_column(String(16))
    message: Mapped[str] = mapped_column(Text)
    channel: Mapped[str] = mapped_column(String(32), default="log")  # log | email
    delivered: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class IngestionState(Base):
    """Marca de la última extracción por fuente, para consultas delta (sin duplicados)."""

    __tablename__ = "ingestion_state"

    source: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_cursor: Mapped[str] = mapped_column(String(255), default="")
    last_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_status: Mapped[str] = mapped_column(String(255), default="")
