"""Aplicación FastAPI del sistema KRI."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.routes import router as api_router
from app.config import get_settings
from app.database import SessionLocal, get_db, init_db
from app.ingestion import run_ingestion
from app.models import KRIMeasurement
from app.reports import generate_report
from app.scheduler import start_scheduler, stop_scheduler

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
)
logger = logging.getLogger("kri.app")

BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    settings = get_settings()

    if settings.seed_demo_data:
        db = SessionLocal()
        try:
            existing = db.query(func.count(KRIMeasurement.id)).scalar() or 0
            if existing == 0:
                logger.info("Base vacía: ejecutando ingesta inicial de datos demo")
                run_ingestion(db, source="csv")
                # Poblar los KRIs de los conectores de seguridad (modo demo/real)
                from app.connectors import registry
                registry.run_all_connectors(db)
        except Exception as exc:  # noqa: BLE001
            logger.error("No se pudo sembrar datos demo: %s", exc)
        finally:
            db.close()

    start_scheduler()
    yield
    stop_scheduler()


app = FastAPI(title="Sistema KRI", version="1.0.0", lifespan=lifespan)
app.include_router(api_router)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    return templates.TemplateResponse(request, "dashboard.html")


@app.get("/reports", response_class=HTMLResponse)
def report_view(
    request: Request,
    year: int,
    month: int | None = None,
    db: Session = Depends(get_db),
):
    data = generate_report(db, year=year, month=month)
    return templates.TemplateResponse(request, "report.html", {"report": data})


@app.get("/health")
def health():
    return {"status": "ok"}
