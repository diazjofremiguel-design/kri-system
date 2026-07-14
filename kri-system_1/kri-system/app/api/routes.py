"""Endpoints REST del sistema KRI."""
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.config import load_kri_catalog
from app.connectors import registry
from app.connectors.wazuh import ingest_webhook
from app.database import get_db
from app.ingestion import run_ingestion
from app.models import Alert, IngestionState, KRIMeasurement
from app.reports import generate_report
from app.schemas import AlertOut, IngestionResult, KRIStatus, MeasurementOut

router = APIRouter(prefix="/api", tags=["kri"])


@router.get("/kris/status", response_model=list[KRIStatus])
def kris_status(db: Session = Depends(get_db)) -> list[KRIStatus]:
    """Estado más reciente de cada KRI del catálogo."""
    catalog = load_kri_catalog()
    out: list[KRIStatus] = []
    for code, d in catalog.items():
        latest = (
            db.query(KRIMeasurement)
            .filter(KRIMeasurement.kri_code == code)
            .order_by(KRIMeasurement.measured_at.desc())
            .first()
        )
        out.append(KRIStatus(
            code=d.code, name=d.name, category=d.category, description=d.description,
            unit=d.unit, direction=d.direction, source=d.source,
            warning=d.warning, high=d.high, critical=d.critical,
            value=latest.value if latest else None,
            level=latest.level if latest else None,
            measured_at=latest.measured_at if latest else None,
        ))
    return out


@router.get("/kris/{code}/history", response_model=list[MeasurementOut])
def kri_history(
    code: str,
    limit: int = Query(180, ge=1, le=1000),
    db: Session = Depends(get_db),
) -> list[KRIMeasurement]:
    if code not in load_kri_catalog():
        raise HTTPException(status_code=404, detail=f"KRI '{code}' no existe")
    rows = (
        db.query(KRIMeasurement)
        .filter(KRIMeasurement.kri_code == code)
        .order_by(KRIMeasurement.measured_at.asc())
        .limit(limit)
        .all()
    )
    return rows


@router.get("/summary")
def summary(db: Session = Depends(get_db)) -> dict:
    """KPIs de cabecera para el dashboard."""
    catalog = load_kri_catalog()
    levels = {"Alto": 0, "Medio": 0, "Bajo": 0, "Sin datos": 0}
    for code in catalog:
        latest = (
            db.query(KRIMeasurement)
            .filter(KRIMeasurement.kri_code == code)
            .order_by(KRIMeasurement.measured_at.desc())
            .first()
        )
        levels[latest.level if latest else "Sin datos"] += 1

    open_alerts = db.query(func.count(Alert.id)).scalar() or 0
    total_measurements = db.query(func.count(KRIMeasurement.id)).scalar() or 0
    return {
        "total_kris": len(catalog),
        "levels": levels,
        "total_alerts": int(open_alerts),
        "total_measurements": int(total_measurements),
    }


@router.get("/alerts", response_model=list[AlertOut])
def list_alerts(
    limit: int = Query(50, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[Alert]:
    return (
        db.query(Alert).order_by(Alert.created_at.desc()).limit(limit).all()
    )


@router.post("/ingest", response_model=IngestionResult)
def trigger_ingestion(
    payload: dict = Body(default={}),
    db: Session = Depends(get_db),
) -> dict:
    """Dispara una ingesta manual.

    Cuerpo opcional:
      {"source": "csv"}                                  (por defecto)
      {"source": "api", "url": "https://..."}
      {"source": "database", "connection_url": "...", "sql": "SELECT ..."}
    """
    source = payload.pop("source", "csv")
    try:
        return run_ingestion(db, source=source, **payload)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/reports")
def report(
    year: int = Query(..., ge=2000, le=2100),
    month: int | None = Query(None, ge=1, le=12),
    db: Session = Depends(get_db),
) -> dict:
    return generate_report(db, year=year, month=month)


@router.get("/reports/available-years")
def available_years(db: Session = Depends(get_db)) -> list[int]:
    rows = db.query(KRIMeasurement.measured_at).all()
    years = sorted({r[0].year for r in rows if r[0]}, reverse=True)
    return years or [datetime.utcnow().year]


# --------------------------------------------------------------------------- #
# Conectores de seguridad (Sophos XDR, Duo MFA, Wazuh)
# --------------------------------------------------------------------------- #
@router.get("/connectors")
def list_connectors_status(db: Session = Depends(get_db)) -> list[dict]:
    """Estado de cada conector: modo (real/demo) y última sincronización."""
    out = []
    for c in registry.list_connectors():
        state = db.get(IngestionState, c.source)
        out.append({
            "source": c.source,
            "label": c.label,
            "configured": c.configured,
            "mode": "real" if c.configured else "demo",
            "last_run_at": state.last_run_at.isoformat() if state else None,
            "last_status": state.last_status if state else "sin ejecutar",
        })
    return out


@router.post("/connectors/{name}/sync")
def sync_connector(name: str, db: Session = Depends(get_db)) -> dict:
    """Dispara una sincronización delta de un conector."""
    try:
        return registry.run_connector(db, name)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/connectors/{name}/test")
def test_connector(name: str) -> dict:
    """Verifica credenciales y conectividad contra la API real (sin ingerir datos)."""
    try:
        connector = registry.get_connector(name)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    result = connector.test_connection()
    return {"source": name, "label": connector.label, **result}


@router.get("/connectors/{name}/config")
def connector_config(name: str) -> dict:
    """Resumen de configuración del conector (secretos enmascarados)."""
    try:
        connector = registry.get_connector(name)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {
        "source": name,
        "label": connector.label,
        "configured": connector.configured,
        "mode": "real" if connector.configured else "demo",
        "config": connector.config_summary(),
    }


@router.post("/connectors/sync-all")
def sync_all_connectors(db: Session = Depends(get_db)) -> list[dict]:
    return registry.run_all_connectors(db)


@router.post("/connectors/wazuh/webhook")
def wazuh_webhook(payload: dict | list = Body(...), db: Session = Depends(get_db)) -> dict:
    """Recibe eventos push del Wazuh Integratord (formato JSON de alertas Wazuh)."""
    try:
        return ingest_webhook(db, payload)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(exc)) from exc
