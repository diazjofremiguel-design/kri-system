"""Conector Sophos XDR / Sophos Central (SIEM API v1).

Autenticación OAuth2 (client credentials) -> token Bearer temporal -> whoami para
resolver la región de datos y el tenant -> consulta de `/siem/v1/events` y
`/siem/v1/alerts` con paginación por cursor y extracción delta por `from_date`.

Modela dos familias de indicadores:
  - IOA: detecciones de *comportamiento* del atacante (intrusión en curso).
  - IoC: indicadores de compromiso ponderados con MITRE ATT&CK.
"""
from __future__ import annotations

import logging
from datetime import datetime

from app.config import get_settings
from app.connectors import mitre
from app.connectors.base import BaseConnector, build_session

logger = logging.getLogger("kri.connector.sophos")

# Tipos de evento Sophos considerados detecciones de comportamiento (IOA).
_IOA_TYPES = {
    "Event::Endpoint::Threat::Detected",
    "Event::Endpoint::Threat::HmpaDetection",
    "Event::Endpoint::Application::Detected",
    "Event::Endpoint::Denc::EncryptionEnforced",
    "Event::Endpoint::CoreDetection",
}


class SophosXDRConnector(BaseConnector):
    source = "sophos"
    label = "Sophos XDR"

    def __init__(self) -> None:
        self.s = get_settings()
        self.session = build_session(verify_ssl=True)
        self._token: str | None = None
        self._tenant: str | None = None
        self._api_host: str | None = None

    @property
    def configured(self) -> bool:
        return bool(self.s.sophos_client_id and self.s.sophos_client_secret)

    # ---- autenticación -----------------------------------------------------
    def _authenticate(self) -> None:
        resp = self.session.post(
            self.s.sophos_auth_url,
            data={
                "grant_type": "client_credentials",
                "client_id": self.s.sophos_client_id,
                "client_secret": self.s.sophos_client_secret,
                "scope": "token",
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=30,
        )
        resp.raise_for_status()
        self._token = resp.json()["access_token"]

        who = self.session.get(
            self.s.sophos_whoami_url,
            headers={"Authorization": f"Bearer {self._token}"},
            timeout=30,
        )
        who.raise_for_status()
        data = who.json()
        self._tenant = data["id"]
        self._api_host = data.get("apiHosts", {}).get("dataRegion") \
            or f"https://api-{self.s.sophos_data_region}.central.sophos.com"

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "X-Tenant-ID": self._tenant or "",
            "Accept": "application/json",
        }

    def _paginate(self, endpoint: str, since: datetime) -> list[dict]:
        """Recorre un endpoint SIEM con paginación por cursor (delta por from_date)."""
        items: list[dict] = []
        cursor = None
        url = f"{self._api_host}/siem/v1/{endpoint}"
        params = {"limit": 1000, "from_date": since.strftime("%Y-%m-%dT%H:%M:%S.000Z")}
        for _ in range(50):  # tope de páginas de seguridad
            if cursor:
                params = {"limit": 1000, "cursor": cursor}
            resp = self.session.get(url, headers=self._headers(), params=params, timeout=60)
            resp.raise_for_status()
            payload = resp.json()
            items.extend(payload.get("items", []))
            if not payload.get("has_more"):
                break
            cursor = payload.get("next_cursor")
            if not cursor:
                break
        return items

    # ---- obtención ---------------------------------------------------------
    def _fetch_real(self, since: datetime, until: datetime) -> list[dict]:
        self._authenticate()
        events = self._paginate("events", since)
        alerts = self._paginate("alerts", since)
        for a in alerts:
            a["_kind"] = "alert"
        return events + alerts

    def _fetch_demo(self, since: datetime, until: datetime) -> list[dict]:
        import random
        random.seed(int(until.timestamp()) // 900)
        events = []
        for _ in range(random.randint(0, 6)):
            events.append({
                "type": random.choice(list(_IOA_TYPES)),
                "severity": random.choice(["low", "medium", "high"]),
            })
        for _ in range(random.randint(0, 5)):
            events.append({
                "_kind": "alert",
                "severity": random.choice(["medium", "high", "critical"]),
                "technique": random.choice(["T1110", "T1078", "T1486", "T1041", "T1003", "T1059"]),
            })
        return events

    # ---- agregación --------------------------------------------------------
    def _to_metrics(self, events: list[dict]) -> dict[str, float]:
        ioa = [e for e in events if e.get("type") in _IOA_TYPES]
        alerts = [e for e in events if e.get("_kind") == "alert"]
        criticals = [a for a in alerts if str(a.get("severity", "")).lower() in ("high", "critical")]
        ioc_detections = [a for a in alerts if a.get("technique") or a.get("tactic")]
        return {
            "ioa_detections": float(len(ioa)),
            "ioc_mitre_score": mitre.score(ioc_detections),
            "critical_alerts": float(len(criticals)),
        }

    # ---- producción --------------------------------------------------------
    def _probe(self) -> str:
        self._authenticate()  # OAuth2 + whoami
        return f"Autenticado · tenant {self._tenant} · {self._api_host}"

    def config_summary(self) -> dict:
        return {
            "auth_url": self.s.sophos_auth_url,
            "data_region": self.s.sophos_data_region,
            "client_id": self._mask(self.s.sophos_client_id),
            "client_secret": "configurado" if self.s.sophos_client_secret else "(vacío)",
            "endpoints": ["/siem/v1/events", "/siem/v1/alerts"],
        }
