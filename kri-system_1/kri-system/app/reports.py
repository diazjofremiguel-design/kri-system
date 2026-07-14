"""Reportes mensuales y anuales de KRIs.

Agrega las mediciones por periodo y KRI, calculando promedio, máximo, mínimo,
último valor y nivel de riesgo predominante, además del conteo de alertas.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.config import load_kri_catalog
from app.models import Alert, KRIMeasurement

_MONTHS_ES = [
    "", "Enero", "Febrero", "Marzo", "Abril", "Mayo", "Junio",
    "Julio", "Agosto", "Septiembre", "Octubre", "Noviembre", "Diciembre",
]


def _bounds(year: int, month: int | None) -> tuple[datetime, datetime, str]:
    if month:
        start = datetime(year, month, 1)
        end = datetime(year + (month // 12), (month % 12) + 1, 1)
        label = f"{_MONTHS_ES[month]} {year}"
    else:
        start = datetime(year, 1, 1)
        end = datetime(year + 1, 1, 1)
        label = f"Año {year}"
    return start, end, label


def generate_report(db: Session, year: int, month: int | None = None) -> dict:
    """Construye un reporte agregado para un mes (month=1..12) o un año (month=None)."""
    start, end, label = _bounds(year, month)
    catalog = load_kri_catalog()

    rows = (
        db.query(KRIMeasurement)
        .filter(KRIMeasurement.measured_at >= start, KRIMeasurement.measured_at < end)
        .order_by(KRIMeasurement.measured_at)
        .all()
    )

    by_kri: dict[str, list[KRIMeasurement]] = {}
    for r in rows:
        by_kri.setdefault(r.kri_code, []).append(r)

    items = []
    for code, definition in catalog.items():
        measurements = by_kri.get(code, [])
        if not measurements:
            items.append({
                "code": code, "name": definition.name, "category": definition.category,
                "unit": definition.unit, "count": 0, "avg": None, "max": None,
                "min": None, "last": None, "dominant_level": "Sin datos",
            })
            continue
        values = [m.value for m in measurements]
        levels = Counter(m.level for m in measurements)
        items.append({
            "code": code,
            "name": definition.name,
            "category": definition.category,
            "unit": definition.unit,
            "count": len(values),
            "avg": round(sum(values) / len(values), 2),
            "max": round(max(values), 2),
            "min": round(min(values), 2),
            "last": round(measurements[-1].value, 2),
            "dominant_level": levels.most_common(1)[0][0],
        })

    alert_count = (
        db.query(func.count(Alert.id))
        .filter(Alert.created_at >= start, Alert.created_at < end)
        .scalar()
    )

    level_totals = Counter(r.level for r in rows)

    return {
        "label": label,
        "year": year,
        "month": month,
        "scope": "mensual" if month else "anual",
        "generated_at": datetime.utcnow().isoformat(),
        "period_start": start.isoformat(),
        "period_end": end.isoformat(),
        "total_measurements": len(rows),
        "total_alerts": int(alert_count or 0),
        "level_summary": {
            "Alto": level_totals.get("Alto", 0),
            "Medio": level_totals.get("Medio", 0),
            "Bajo": level_totals.get("Bajo", 0),
        },
        "indicators": items,
    }
