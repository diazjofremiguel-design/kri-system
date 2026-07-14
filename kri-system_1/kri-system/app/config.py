"""Configuración central de la aplicación y carga del catálogo de KRIs."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Parámetros de ejecución (sobre-escribibles por variables de entorno)."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Base de datos. Por defecto SQLite para arranque local sin dependencias;
    # docker-compose inyecta una URL de PostgreSQL.
    database_url: str = f"sqlite:///{BASE_DIR / 'data' / 'kri.db'}"

    kri_config_path: str = str(BASE_DIR / "config" / "kris.yaml")
    data_source_csv: str = str(BASE_DIR / "data" / "sample_metrics.csv")

    # Periodicidad de la ingesta automática (minutos). 0 desactiva el scheduler.
    ingestion_interval_minutes: int = 60

    # --- Alertas por correo (SMTP). Si smtp_host queda vacío, solo se registra en log.
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_use_tls: bool = True
    alert_from: str = "kri-system@example.com"
    alert_to: str = ""  # lista separada por comas

    seed_demo_data: bool = True

    # Periodicidad de sincronización de conectores de seguridad (minutos). 0 desactiva.
    connector_interval_minutes: int = 30

    # --- Sophos XDR / Sophos Central -----------------------------------------
    sophos_client_id: str = ""
    sophos_client_secret: str = ""
    sophos_data_region: str = "us01"          # p.ej. us01, us02, eu01, eu02
    sophos_auth_url: str = "https://id.sophos.com/api/v2/oauth2/token"
    sophos_whoami_url: str = "https://api.central.sophos.com/whoami/v1"

    # --- Cisco Duo MFA -------------------------------------------------------
    duo_integration_key: str = ""
    duo_secret_key: str = ""
    duo_api_host: str = ""                     # api-XXXXXXXX.duosecurity.com

    # --- Wazuh ---------------------------------------------------------------
    wazuh_api_url: str = ""                    # https://IP_WAZUH:55000
    wazuh_user: str = "wazuh"
    wazuh_password: str = "wazuh"
    wazuh_min_level: int = 12                  # severidad mínima de alertas a ingestar
    wazuh_verify_ssl: bool = False             # los certificados suelen ser autofirmados
    wazuh_indexer_url: str = ""                # https://IP_WAZUH:9200 (OpenSearch de alertas)


@lru_cache
def get_settings() -> Settings:
    return Settings()


# --------------------------------------------------------------------------- #
# Catálogo de KRIs
# --------------------------------------------------------------------------- #
Direction = Literal["higher_worse", "lower_worse"]


@dataclass(frozen=True)
class KRIDefinition:
    code: str
    name: str
    category: str
    description: str
    formula: str
    unit: str
    direction: Direction
    warning: float
    high: float
    critical: float
    source: str = "csv"

    def classify(self, value: float) -> str:
        """Devuelve el nivel de riesgo ('Bajo' | 'Medio' | 'Alto') de un valor."""
        if self.direction == "higher_worse":
            if value >= self.high:
                return "Alto"
            if value >= self.warning:
                return "Medio"
            return "Bajo"
        # lower_worse: valores bajos son peores
        if value <= self.high:
            return "Alto"
        if value <= self.warning:
            return "Medio"
        return "Bajo"

    def is_critical(self, value: float) -> bool:
        if self.direction == "higher_worse":
            return value >= self.critical
        return value <= self.critical


@lru_cache
def load_kri_catalog() -> dict[str, KRIDefinition]:
    """Lee el YAML de configuración y devuelve {code: KRIDefinition}."""
    path = get_settings().kri_config_path
    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)

    catalog: dict[str, KRIDefinition] = {}
    for item in raw.get("kris", []):
        th = item["thresholds"]
        catalog[item["code"]] = KRIDefinition(
            code=item["code"],
            name=item["name"],
            category=item.get("category", "General"),
            description=item.get("description", ""),
            formula=item["formula"],
            unit=item.get("unit", ""),
            direction=item.get("direction", "higher_worse"),
            warning=float(th["warning"]),
            high=float(th["high"]),
            critical=float(item.get("critical", th["high"])),
            source=item.get("source", "csv"),
        )
    return catalog
