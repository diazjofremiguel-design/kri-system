"""Planificador de ingesta periódica."""
from __future__ import annotations

import logging

from apscheduler.schedulers.background import BackgroundScheduler

from app.config import get_settings
from app.connectors import registry
from app.database import SessionLocal
from app.ingestion import run_ingestion

logger = logging.getLogger("kri.scheduler")
scheduler = BackgroundScheduler(timezone="UTC")


def _scheduled_ingestion() -> None:
    db = SessionLocal()
    try:
        run_ingestion(db, source="csv")
    except Exception as exc:  # noqa: BLE001
        logger.error("Fallo en la ingesta programada: %s", exc)
    finally:
        db.close()


def _scheduled_connectors() -> None:
    db = SessionLocal()
    try:
        registry.run_all_connectors(db)
    except Exception as exc:  # noqa: BLE001
        logger.error("Fallo en la sincronización de conectores: %s", exc)
    finally:
        db.close()


def start_scheduler() -> None:
    settings = get_settings()
    interval = settings.ingestion_interval_minutes
    if interval > 0:
        scheduler.add_job(
            _scheduled_ingestion, trigger="interval", minutes=interval,
            id="csv_ingestion", replace_existing=True,
        )
        logger.info("Programada ingesta CSV cada %s min", interval)

    conn_interval = settings.connector_interval_minutes
    if conn_interval > 0:
        scheduler.add_job(
            _scheduled_connectors, trigger="interval", minutes=conn_interval,
            id="connector_sync", replace_existing=True,
        )
        logger.info("Programada sincronización de conectores cada %s min", conn_interval)

    if scheduler.get_jobs():
        scheduler.start()
        logger.info("Scheduler iniciado")
    else:
        logger.info("Scheduler desactivado (sin jobs configurados)")


def stop_scheduler() -> None:
    if scheduler.running:
        scheduler.shutdown(wait=False)
