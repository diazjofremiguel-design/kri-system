"""Generación y envío de alertas tempranas.

Cada alerta se persiste en base de datos y se emite por:
  - log (siempre), y
  - correo SMTP (si hay servidor configurado en las variables de entorno).
"""
from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage

from sqlalchemy.orm import Session

from app.config import get_settings
from app.kri_engine import KRIResult
from app.models import Alert

logger = logging.getLogger("kri.alerts")


def _build_message(result: KRIResult) -> str:
    d = result.definition
    arrow = "≥" if d.direction == "higher_worse" else "≤"
    return (
        f"ALERTA KRI [{d.code}] {d.name}: valor actual {result.value}{d.unit} "
        f"{arrow} umbral crítico {d.critical}{d.unit}. Nivel de riesgo: {result.level}."
    )


def _send_email(subject: str, body: str) -> bool:
    settings = get_settings()
    recipients = [r.strip() for r in settings.alert_to.split(",") if r.strip()]
    if not settings.smtp_host or not recipients:
        return False

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings.alert_from
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as server:
            if settings.smtp_use_tls:
                server.starttls()
            if settings.smtp_user:
                server.login(settings.smtp_user, settings.smtp_password)
            server.send_message(msg)
        logger.info("Correo de alerta enviado a %s", recipients)
        return True
    except Exception as exc:  # noqa: BLE001 - no queremos que el fallo de SMTP rompa la ingesta
        logger.error("No se pudo enviar el correo de alerta: %s", exc)
        return False


def raise_alert(db: Session, result: KRIResult) -> Alert:
    """Persiste y emite una alerta para un KRI en estado crítico."""
    d = result.definition
    message = _build_message(result)

    # Log (canal siempre disponible)
    logger.warning(message)

    delivered = _send_email(subject=f"[KRI] {d.name} en nivel crítico", body=message)

    alert = Alert(
        kri_code=d.code,
        kri_name=d.name,
        value=result.value,
        threshold=d.critical,
        level=result.level,
        message=message,
        channel="email" if delivered else "log",
        delivered=delivered,
    )
    db.add(alert)
    db.flush()
    return alert
