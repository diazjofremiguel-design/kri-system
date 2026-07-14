"""Conector Wazuh (Manager API + Indexer).

Autenticación por token JWT: POST /security/user/authenticate (Basic con las
credenciales) para obtener el token y usarlo en las consultas posteriores.

Fuentes de datos:
  - Manager API (puerto 55000): estado de agentes y vulnerabilidades (CVE).
  - Indexer / OpenSearch (puerto 9200): alertas `wazuh-alerts-*` filtradas por
    nivel de severidad y marca de tiempo (extracción delta).

Alternativa push: `ingest_webhook()` permite que el Wazuh Integratord reenvíe
eventos críticos en JSON directamente al sistema KRI (ver API /connectors/wazuh/webhook).

KRIs derivados: exfiltración de datos, fuerza bruta, CVE críticos e integridad (FIM).
"""
from __future__ import annotations

import logging
from datetime import datetime

from app.config import get_settings
from app.connectors.base import BaseConnector, build_session

logger = logging.getLogger("kri.connector.wazuh")

# Clasificación de alertas Wazuh por grupos de regla -> categoría de KRI.
_BRUTE_FORCE_GROUPS = {"authentication_failed", "authentication_failures", "win_authentication_failed"}
_EXFIL_GROUPS = {"data_exfiltration", "high_data_transfer", "netflow"}
_INTEGRITY_GROUPS = {"syscheck", "ossec", "fim"}


def classify_alert(groups: list[str]) -> str | None:
    g = {str(x).lower() for x in groups}
    if g & _BRUTE_FORCE_GROUPS:
        return "brute_force"
    if g & _EXFIL_GROUPS:
        return "exfiltration"
    if g & _INTEGRITY_GROUPS:
        return "integrity"
    return None


class WazuhConnector(BaseConnector):
    source = "wazuh"
    label = "Wazuh"

    def __init__(self) -> None:
        self.s = get_settings()
        self.session = build_session(verify_ssl=self.s.wazuh_verify_ssl)
        self._token: str | None = None

    @property
    def configured(self) -> bool:
        return bool(self.s.wazuh_api_url and self.s.wazuh_user and self.s.wazuh_password)

    # ---- autenticación JWT -------------------------------------------------
    def _authenticate(self) -> None:
        resp = self.session.post(
            f"{self.s.wazuh_api_url}/security/user/authenticate",
            auth=(self.s.wazuh_user, self.s.wazuh_password),
            timeout=30,
        )
        resp.raise_for_status()
        self._token = resp.json()["data"]["token"]

    def _api_get(self, path: str, params: dict | None = None) -> dict:
        resp = self.session.get(
            f"{self.s.wazuh_api_url}{path}",
            headers={"Authorization": f"Bearer {self._token}"},
            params=params, timeout=60,
        )
        resp.raise_for_status()
        return resp.json()

    # ---- Indexer (alertas) -------------------------------------------------
    def _query_alerts(self, since: datetime) -> list[dict]:
        if not self.s.wazuh_indexer_url:
            return []
        query = {
            "size": 5000,
            "query": {"bool": {"filter": [
                {"range": {"rule.level": {"gte": self.s.wazuh_min_level}}},
                {"range": {"timestamp": {"gt": since.strftime("%Y-%m-%dT%H:%M:%S.000Z")}}},
            ]}},
            "sort": [{"timestamp": "asc"}],
        }
        resp = self.session.post(
            f"{self.s.wazuh_indexer_url}/wazuh-alerts-*/_search",
            json=query, auth=(self.s.wazuh_user, self.s.wazuh_password), timeout=90,
        )
        resp.raise_for_status()
        hits = resp.json().get("hits", {}).get("hits", [])
        out = []
        for h in hits:
            src = h.get("_source", {})
            rule = src.get("rule", {})
            out.append({
                "kind": "alert",
                "groups": rule.get("groups", []),
                "level": rule.get("level"),
                "agent": src.get("agent", {}).get("id"),
            })
        return out

    def _query_vulnerabilities(self) -> list[dict]:
        """Cuenta endpoints con CVE de severidad Alta/Crítica (Manager API)."""
        out = []
        try:
            agents = self._api_get("/agents", {"limit": 500, "status": "active"})
            agent_ids = [a["id"] for a in agents.get("data", {}).get("affected_items", [])]
        except Exception as exc:  # noqa: BLE001
            logger.warning("[wazuh] no se pudo listar agentes: %s", exc)
            return out
        for aid in agent_ids:
            try:
                vres = self._api_get(f"/vulnerability/{aid}",
                                     {"severity": "Critical,High", "limit": 1})
                total = vres.get("data", {}).get("total_affected_items", 0)
                if total > 0:
                    out.append({"kind": "cve", "agent": aid, "count": total})
            except Exception:  # noqa: BLE001
                continue
        return out

    # ---- obtención ---------------------------------------------------------
    def _fetch_real(self, since: datetime, until: datetime) -> list[dict]:
        self._authenticate()
        events = self._query_alerts(since)
        events += self._query_vulnerabilities()
        return events

    def _fetch_demo(self, since: datetime, until: datetime) -> list[dict]:
        import random
        random.seed(int(until.timestamp()) // 900)
        events = []
        for _ in range(random.randint(0, 4)):
            events.append({"kind": "alert", "groups": ["authentication_failed"], "level": 13,
                           "agent": f"00{random.randint(1, 9)}"})
        for _ in range(random.randint(0, 2)):
            events.append({"kind": "alert", "groups": ["syscheck"], "level": 15,
                           "agent": f"00{random.randint(1, 9)}"})
        if random.random() < 0.3:
            events.append({"kind": "alert", "groups": ["data_exfiltration"], "level": 16,
                           "agent": f"00{random.randint(1, 9)}"})
        for _ in range(random.randint(0, 12)):
            events.append({"kind": "cve", "agent": f"0{random.randint(10, 40)}", "count": 1})
        return events

    # ---- agregación --------------------------------------------------------
    def _to_metrics(self, events: list[dict]) -> dict[str, float]:
        return _aggregate(events)

    # ---- producción --------------------------------------------------------
    def _probe(self) -> str:
        self._authenticate()  # JWT
        info = self._api_get("/manager/info")
        version = ""
        items = info.get("data", {}).get("affected_items", [])
        if items:
            version = items[0].get("version", "")
        detail = f"Manager API OK{(' ' + version) if version else ''}"
        if self.s.wazuh_indexer_url:
            resp = self.session.get(
                f"{self.s.wazuh_indexer_url}/_cluster/health",
                auth=(self.s.wazuh_user, self.s.wazuh_password), timeout=30,
            )
            resp.raise_for_status()
            detail += f" · Indexer {resp.json().get('status', 'ok')}"
        return detail

    def config_summary(self) -> dict:
        return {
            "api_url": self.s.wazuh_api_url or "(vacío)",
            "indexer_url": self.s.wazuh_indexer_url or "(no configurado)",
            "user": self.s.wazuh_user,
            "password": "configurado" if self.s.wazuh_password else "(vacío)",
            "min_level": self.s.wazuh_min_level,
            "verify_ssl": self.s.wazuh_verify_ssl,
        }


def _aggregate(events: list[dict]) -> dict[str, float]:
    brute = exfil = integrity = 0
    cve_agents = set()
    for e in events:
        if e.get("kind") == "cve":
            cve_agents.add(e.get("agent"))
            continue
        cat = classify_alert(e.get("groups", []))
        if cat == "brute_force":
            brute += 1
        elif cat == "exfiltration":
            exfil += 1
        elif cat == "integrity":
            integrity += 1
    return {
        "exfiltration_events": float(exfil),
        "brute_force_incidents": float(brute),
        "endpoints_critical_cve": float(len(cve_agents)),
        "integrity_violations": float(integrity),
    }


def ingest_webhook(db, payload: list[dict] | dict) -> dict:
    """Ingesta push desde el Wazuh Integratord (webhook).

    Acepta una alerta o una lista de alertas en el formato JSON de Wazuh y las
    convierte en mediciones de KRI, sin necesidad de consultar la API.
    """
    import pandas as pd
    from datetime import timezone
    from app.ingestion import PERIOD_COLUMN, process_dataframe

    alerts = payload if isinstance(payload, list) else [payload]
    events = []
    for a in alerts:
        rule = a.get("rule", {})
        events.append({
            "kind": "alert",
            "groups": rule.get("groups", []),
            "level": rule.get("level"),
            "agent": (a.get("agent", {}) or {}).get("id"),
        })
    metrics = _aggregate(events)
    now = datetime.now(timezone.utc).isoformat()
    df = pd.DataFrame([{PERIOD_COLUMN: now, **metrics}])
    result = process_dataframe(db, df, source="wazuh")
    db.commit()
    return {"source": "wazuh", "mode": "webhook", "events": len(events), **result}
