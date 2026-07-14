"""Infraestructura común de los conectores de seguridad.

Aporta:
  - una sesión HTTP resiliente (reintentos ante 502/503/504 y errores de red/SSL),
  - persistencia del estado de extracción (última marca de tiempo) para consultas
    delta que evitan reprocesar datos ya ingeridos,
  - la plantilla de flujo `collect()` que cada conector reutiliza.

Cada conector implementa la obtención de eventos (`_fetch_real` / `_fetch_demo`)
y su agregación a métricas (`_to_metrics`); la base se encarga del resto.
"""
from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone

import pandas as pd
import requests
from requests.adapters import HTTPAdapter
from sqlalchemy.orm import Session
from urllib3.util.retry import Retry

from app.ingestion import PERIOD_COLUMN, process_dataframe
from app.models import IngestionState

logger = logging.getLogger("kri.connector")


def build_session(total_retries: int = 4, backoff: float = 1.5, verify_ssl: bool = True) -> requests.Session:
    """Sesión con reintentos automáticos ante errores transitorios (incl. HTTP 504)."""
    session = requests.Session()
    session.verify = verify_ssl
    retry = Retry(
        total=total_retries,
        connect=total_retries,
        read=total_retries,
        status=total_retries,
        backoff_factor=backoff,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset(["GET", "POST"]),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class BaseConnector(ABC):
    """Contrato común de un conector de fuente de seguridad."""

    #: identificador de la fuente (debe coincidir con `source` en kris.yaml)
    source: str = "base"
    #: nombre legible
    label: str = "Conector"
    #: ventana por defecto la primera vez que se ejecuta (sin estado previo)
    default_lookback = timedelta(hours=24)

    # ---- ganchos que implementa cada conector ------------------------------
    @property
    @abstractmethod
    def configured(self) -> bool:
        """True si hay credenciales reales; si no, el conector opera en modo demo."""

    @abstractmethod
    def _fetch_real(self, since: datetime, until: datetime) -> list[dict]:
        """Extrae eventos/alertas reales de la API entre `since` y `until`."""

    @abstractmethod
    def _fetch_demo(self, since: datetime, until: datetime) -> list[dict]:
        """Genera eventos sintéticos para poder operar sin credenciales."""

    @abstractmethod
    def _to_metrics(self, events: list[dict]) -> dict[str, float]:
        """Agrega los eventos a las métricas que consumen las fórmulas de los KRIs."""

    # ---- estado de extracción (delta) --------------------------------------
    def get_state(self, db: Session) -> IngestionState:
        state = db.get(IngestionState, self.source)
        if state is None:
            state = IngestionState(
                source=self.source,
                last_timestamp=_utcnow() - self.default_lookback,
                last_run_at=_utcnow(),
            )
            db.add(state)
            db.flush()
        return state

    def save_state(self, db: Session, last_ts: datetime, status: str, cursor: str = "") -> None:
        state = self.get_state(db)
        state.last_timestamp = last_ts
        state.last_cursor = cursor
        state.last_run_at = _utcnow()
        state.last_status = status[:255]

    # ---- flujo principal ---------------------------------------------------
    def collect(self, db: Session) -> dict:
        """Ejecuta una sincronización delta completa del conector."""
        state = self.get_state(db)
        since = state.last_timestamp
        until = _utcnow()

        mode = "real" if self.configured else "demo"
        try:
            events = (self._fetch_real if self.configured else self._fetch_demo)(since, until)
        except Exception as exc:  # noqa: BLE001 - un fallo del origen no debe tumbar el sistema
            kind = "Error de red" if isinstance(exc, requests.RequestException) else "Error del origen"
            msg = f"{kind}: {exc}"
            logger.error("[%s] %s", self.source, msg)
            self.save_state(db, last_ts=since, status=msg)  # no avanzamos la marca (reintentable)
            db.commit()
            return {"source": self.source, "mode": mode, "events": 0, "error": str(exc),
                    "measurements_created": 0, "alerts_created": 0}

        metrics = self._to_metrics(events)
        # Una fila = la ventana de extracción actual (marca = fin de ventana).
        df = pd.DataFrame([{PERIOD_COLUMN: until.isoformat(), **metrics}])
        result = process_dataframe(db, df, source=self.source)

        self.save_state(
            db, last_ts=until,
            status=f"{len(events)} eventos · {result['measurements_created']} mediciones ({mode})",
        )
        db.commit()

        logger.info("[%s] sync %s: %s eventos, %s mediciones, %s alertas",
                    self.source, mode, len(events),
                    result["measurements_created"], result["alerts_created"])
        return {"source": self.source, "mode": mode, "events": len(events), **result}

    # ---- puesta en producción ----------------------------------------------
    def test_connection(self) -> dict:
        """Verifica credenciales y conectividad contra la API real (sin ingerir datos)."""
        if not self.configured:
            return {"ok": False, "mode": "demo",
                    "detail": "Sin credenciales: el conector opera en modo demo."}
        try:
            detail = self._probe()
            return {"ok": True, "mode": "real", "detail": detail}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "mode": "real", "detail": f"{type(exc).__name__}: {exc}"}

    def _probe(self) -> str:
        """Autenticación/lectura mínima para validar la conexión. Lo define cada conector."""
        raise NotImplementedError

    def config_summary(self) -> dict:
        """Resumen de configuración (sin exponer secretos). Lo define cada conector."""
        return {}

    @staticmethod
    def _mask(value: str) -> str:
        if not value:
            return ""
        if len(value) <= 6:
            return "•" * len(value)
        return f"{value[:3]}…{value[-3:]}"
