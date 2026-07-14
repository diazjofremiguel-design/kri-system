"""Ingesta de datos y orquestación del cálculo de KRIs.

Fuentes soportadas:
  - CSV        : archivo con una fila por periodo y columnas = métricas crudas.
  - API REST   : endpoint que devuelve una lista de registros (JSON).
  - Base datos : cualquier tabla accesible vía SQLAlchemy (parámetro sql).

Cada registro de entrada representa un *periodo* y aporta las métricas crudas
que las fórmulas del catálogo combinan para producir el valor de cada KRI.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

import pandas as pd
import requests
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from app.config import get_settings, load_kri_catalog
from app.kri_engine import FormulaError, compute_kri
from app.models import KRIMeasurement
from app.alerts import raise_alert

logger = logging.getLogger("kri.ingestion")

# Columna que identifica el periodo/fecha de la medición.
PERIOD_COLUMN = "period"


# --------------------------------------------------------------------------- #
# Lectores de fuentes -> devuelven un DataFrame homogéneo
# --------------------------------------------------------------------------- #
def read_from_csv(path: str) -> pd.DataFrame:
    logger.info("Leyendo métricas desde CSV: %s", path)
    return pd.read_csv(path)


def read_from_api(url: str, params: dict | None = None, timeout: int = 20) -> pd.DataFrame:
    logger.info("Leyendo métricas desde API: %s", url)
    resp = requests.get(url, params=params, timeout=timeout)
    resp.raise_for_status()
    payload = resp.json()
    # Acepta tanto una lista de registros como {"data": [...]}.
    records = payload["data"] if isinstance(payload, dict) and "data" in payload else payload
    return pd.DataFrame(records)


def read_from_database(connection_url: str, sql: str) -> pd.DataFrame:
    logger.info("Leyendo métricas desde base de datos externa")
    ext_engine = create_engine(connection_url)
    with ext_engine.connect() as conn:
        return pd.read_sql(text(sql), conn)


# --------------------------------------------------------------------------- #
# Procesamiento
# --------------------------------------------------------------------------- #
def _parse_period(raw) -> datetime:
    if pd.isna(raw):
        return datetime.now(timezone.utc)
    ts = pd.to_datetime(raw, utc=True, errors="coerce")
    if pd.isna(ts):
        return datetime.now(timezone.utc)
    return ts.to_pydatetime()


def process_dataframe(db: Session, df: pd.DataFrame, source: str = "csv") -> dict[str, int]:
    """Calcula y almacena los KRIs de una fuente para cada fila (periodo) del DataFrame.

    Solo se evalúan los KRIs cuyo campo ``source`` coincide con el de la ingesta,
    de modo que cada conector alimenta únicamente sus propios indicadores.
    """
    catalog = {c: d for c, d in load_kri_catalog().items() if d.source == source}
    measurements_created = 0
    alerts_created = 0
    periods = 0

    for _, row in df.iterrows():
        periods += 1
        measured_at = _parse_period(row.get(PERIOD_COLUMN))
        # Métricas crudas: todas las columnas numéricas menos la de periodo.
        metrics = {
            col: float(row[col])
            for col in df.columns
            if col != PERIOD_COLUMN and pd.notna(row[col]) and _is_number(row[col])
        }

        for code, definition in catalog.items():
            try:
                result = compute_kri(definition, metrics)
            except FormulaError as exc:
                logger.warning("KRI %s omitido en periodo %s: %s", code, measured_at, exc)
                continue

            db.add(
                KRIMeasurement(
                    kri_code=code,
                    kri_name=definition.name,
                    category=definition.category,
                    value=result.value,
                    unit=definition.unit,
                    level=result.level,
                    source=source,
                    measured_at=measured_at,
                )
            )
            measurements_created += 1

            if result.is_critical:
                raise_alert(db, result)
                alerts_created += 1

    db.commit()
    logger.info(
        "Ingesta completada: %s periodos, %s mediciones, %s alertas",
        periods, measurements_created, alerts_created,
    )
    return {
        "processed_periods": periods,
        "measurements_created": measurements_created,
        "alerts_created": alerts_created,
    }


def _is_number(value) -> bool:
    try:
        float(value)
        return True
    except (TypeError, ValueError):
        return False


def run_ingestion(db: Session, source: str = "csv", **kwargs) -> dict[str, int]:
    """Punto de entrada único para disparar una ingesta desde cualquier fuente."""
    settings = get_settings()

    if source == "csv":
        df = read_from_csv(kwargs.get("path", settings.data_source_csv))
    elif source == "api":
        df = read_from_api(kwargs["url"], params=kwargs.get("params"))
    elif source == "database":
        df = read_from_database(kwargs["connection_url"], kwargs["sql"])
    else:
        raise ValueError(f"Fuente de datos no soportada: {source}")

    return process_dataframe(db, df, source=source)
