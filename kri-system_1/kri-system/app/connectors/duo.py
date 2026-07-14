"""Conector Cisco Duo MFA (Admin API).

Autenticación por firma HMAC-SHA1 (Integration Key + Secret Key), extracción
delta con `mintime` (Unix timestamp) y paginación con `next_offset`.

Indicadores de riesgo derivados de los logs de autenticación:
  - viaje imposible (geo-velocidad entre inicios de sesión),
  - reputación de IP (proxy anónimo, Tor, botnet),
  - dispositivos nuevos o no reconocidos,
  - anomalías de comportamiento (horarios inusuales).
"""
from __future__ import annotations

import base64
import email.utils
import hashlib
import hmac
import logging
import math
import urllib.parse
from datetime import datetime, timezone

from app.config import get_settings
from app.connectors.base import BaseConnector, build_session

logger = logging.getLogger("kri.connector.duo")

# Umbral de velocidad para "viaje imposible" (km/h). Un vuelo comercial ~900 km/h.
_IMPOSSIBLE_SPEED_KMH = 1000.0
# Horario laboral considerado normal (hora local del evento).
_WORK_START, _WORK_END = 7, 20
_BAD_IP_TAGS = {"tor", "proxy", "anonymous", "botnet", "malicious"}


def _haversine_km(lat1, lon1, lat2, lon2) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


class DuoMFAConnector(BaseConnector):
    source = "duo"
    label = "Duo MFA"

    def __init__(self) -> None:
        self.s = get_settings()
        self.session = build_session(verify_ssl=True)

    @property
    def configured(self) -> bool:
        return bool(self.s.duo_integration_key and self.s.duo_secret_key and self.s.duo_api_host)

    # ---- firma HMAC-SHA1 ---------------------------------------------------
    def _signed_get(self, path: str, params: dict) -> dict:
        host = self.s.duo_api_host.lower()
        now = email.utils.formatdate()  # RFC 2822
        # Parámetros canónicos: ordenados y codificados según RFC 3986.
        canon_params = "&".join(
            f"{urllib.parse.quote(str(k), safe='~')}={urllib.parse.quote(str(v), safe='~')}"
            for k, v in sorted(params.items())
        )
        canon = "\n".join([now, "GET", host, path, canon_params])
        sig = hmac.new(self.s.duo_secret_key.encode(), canon.encode(), hashlib.sha1).hexdigest()
        auth = base64.b64encode(f"{self.s.duo_integration_key}:{sig}".encode()).decode()

        resp = self.session.get(
            f"https://{host}{path}",
            params=params,
            headers={"Date": now, "Authorization": f"Basic {auth}"},
            timeout=60,
        )
        resp.raise_for_status()
        return resp.json()

    def _fetch_endpoint(self, path: str, since: datetime) -> list[dict]:
        mintime = int(since.timestamp())
        results: list[dict] = []
        offset = None
        for _ in range(50):
            params: dict = {"mintime": mintime, "limit": 1000}
            if offset is not None:
                params["next_offset"] = offset
            payload = self._signed_get(path, params)
            response = payload.get("response", payload)
            rows = response.get("authlogs") if isinstance(response, dict) else response
            if rows is None and isinstance(response, list):
                rows = response
            results.extend(rows or [])
            meta = payload.get("metadata", {}) if isinstance(payload, dict) else {}
            offset = meta.get("next_offset")
            if not offset:
                break
        return results

    # ---- obtención ---------------------------------------------------------
    def _fetch_real(self, since: datetime, until: datetime) -> list[dict]:
        auth = self._fetch_endpoint("/admin/v1/logs/authentication", since)
        # Telefonía: se consulta para correlación/costos; no altera los KRIs base.
        try:
            self._fetch_endpoint("/admin/v1/logs/telephony", since)
        except Exception as exc:  # noqa: BLE001
            logger.warning("[duo] telefonía no disponible: %s", exc)
        return [self._normalize(a) for a in auth]

    @staticmethod
    def _normalize(a: dict) -> dict:
        loc = a.get("access_device", {}).get("location", {}) or a.get("location", {})
        ts = a.get("timestamp") or a.get("isotimestamp")
        if isinstance(ts, str):
            try:
                ts = int(datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp())
            except ValueError:
                ts = 0
        return {
            "user": (a.get("user") or {}).get("name") if isinstance(a.get("user"), dict) else a.get("username"),
            "timestamp": int(ts or 0),
            "lat": loc.get("latitude") or loc.get("lat"),
            "lon": loc.get("longitude") or loc.get("lng"),
            "ip_tags": [t.lower() for t in (a.get("ip_tags") or [])],
            "new_device": bool(a.get("new_enrollment") or a.get("factor") == "not_available"),
            "result": a.get("result"),
        }

    def _fetch_demo(self, since: datetime, until: datetime) -> list[dict]:
        import random
        random.seed(int(until.timestamp()) // 900)
        events = []
        base = int(until.timestamp())
        for i in range(random.randint(5, 20)):
            hour = random.choice([9, 10, 11, 14, 15, 16, 2, 3, 23])  # incluye horas raras
            events.append({
                "user": f"user{random.randint(1, 12)}",
                "timestamp": base - i * 120,
                "hour_override": hour,
                "lat": random.uniform(-55, 60),
                "lon": random.uniform(-120, 120),
                "ip_tags": (["tor"] if random.random() < 0.12 else []),
                "new_device": random.random() < 0.25,
                "result": "success",
            })
        return events

    # ---- agregación --------------------------------------------------------
    def _to_metrics(self, events: list[dict]) -> dict[str, float]:
        impossible = 0
        bad_ip = 0
        new_dev = 0
        anomalies = 0

        # Viaje imposible: por usuario, ordenar por tiempo y medir geo-velocidad.
        by_user: dict[str, list[dict]] = {}
        for e in events:
            if e.get("ip_tags") and set(e["ip_tags"]) & _BAD_IP_TAGS:
                bad_ip += 1
            if e.get("new_device"):
                new_dev += 1
            # hora del evento (permite override en demo)
            hour = e.get("hour_override")
            if hour is None and e.get("timestamp"):
                hour = datetime.fromtimestamp(e["timestamp"], tz=timezone.utc).hour
            if hour is not None and not (_WORK_START <= hour < _WORK_END):
                anomalies += 1
            if e.get("user"):
                by_user.setdefault(e["user"], []).append(e)

        for evs in by_user.values():
            evs = [x for x in evs if x.get("lat") is not None and x.get("timestamp")]
            evs.sort(key=lambda x: x["timestamp"])
            for a, b in zip(evs, evs[1:]):
                dt_h = abs(b["timestamp"] - a["timestamp"]) / 3600.0
                if dt_h <= 0:
                    continue
                dist = _haversine_km(a["lat"], a["lon"], b["lat"], b["lon"])
                if dist / dt_h > _IMPOSSIBLE_SPEED_KMH:
                    impossible += 1

        return {
            "impossible_travel": float(impossible),
            "bad_ip_auths": float(bad_ip),
            "new_devices": float(new_dev),
            "behavior_anomalies": float(anomalies),
        }

    # ---- producción --------------------------------------------------------
    def _probe(self) -> str:
        import time
        # Lectura mínima firmada (última hora, 1 registro) para validar ikey/skey/host.
        self._signed_get("/admin/v1/logs/authentication",
                         {"mintime": int(time.time()) - 3600, "limit": 1})
        return f"Firma HMAC válida · {self.s.duo_api_host} accesible"

    def config_summary(self) -> dict:
        return {
            "api_host": self.s.duo_api_host or "(vacío)",
            "integration_key": self._mask(self.s.duo_integration_key),
            "secret_key": "configurado" if self.s.duo_secret_key else "(vacío)",
            "endpoints": ["/admin/v1/logs/authentication", "/admin/v1/logs/telephony"],
        }
