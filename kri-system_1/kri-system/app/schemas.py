"""Esquemas Pydantic (contratos de la API)."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class MeasurementOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    kri_code: str
    kri_name: str
    category: str
    value: float
    unit: str
    level: str
    source: str
    measured_at: datetime


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    kri_code: str
    kri_name: str
    value: float
    threshold: float
    level: str
    message: str
    channel: str
    delivered: bool
    created_at: datetime


class KRIStatus(BaseModel):
    """Estado actual de un KRI para el dashboard."""

    code: str
    name: str
    category: str
    description: str
    unit: str
    direction: str
    source: str = "csv"
    warning: float
    high: float
    critical: float
    value: float | None = None
    level: str | None = None
    measured_at: datetime | None = None


class IngestionResult(BaseModel):
    processed_periods: int
    measurements_created: int
    alerts_created: int
