"""Registro central de conectores de seguridad."""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from app.connectors.base import BaseConnector
from app.connectors.duo import DuoMFAConnector
from app.connectors.sophos import SophosXDRConnector
from app.connectors.wazuh import WazuhConnector

logger = logging.getLogger("kri.connector.registry")

_CONNECTOR_CLASSES = [SophosXDRConnector, DuoMFAConnector, WazuhConnector]


def get_connector(name: str) -> BaseConnector:
    for cls in _CONNECTOR_CLASSES:
        if cls.source == name:
            return cls()
    raise KeyError(f"Conector desconocido: {name}")


def list_connectors() -> list[BaseConnector]:
    return [cls() for cls in _CONNECTOR_CLASSES]


def run_connector(db: Session, name: str) -> dict:
    return get_connector(name).collect(db)


def run_all_connectors(db: Session) -> list[dict]:
    results = []
    for connector in list_connectors():
        try:
            results.append(connector.collect(db))
        except Exception as exc:  # noqa: BLE001
            logger.error("Fallo en conector %s: %s", connector.source, exc)
            results.append({"source": connector.source, "error": str(exc)})
    return results
