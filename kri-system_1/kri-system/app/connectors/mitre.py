"""Ponderación de detecciones según el marco MITRE ATT&CK.

Cada táctica ATT&CK recibe un peso (0-100) según su gravedad relativa dentro de
la cadena de ataque: las fases finales (exfiltración, impacto, C2) pesan más que
las iniciales (reconocimiento). El puntaje IoC de Sophos se calcula sumando los
pesos de las tácticas observadas, escalado a un máximo de 100.
"""
from __future__ import annotations

# Peso por táctica (identificador y nombre ATT&CK).
TACTIC_WEIGHTS: dict[str, int] = {
    "TA0043": 5,   # Reconnaissance
    "TA0042": 8,   # Resource Development
    "TA0001": 20,  # Initial Access
    "TA0002": 25,  # Execution
    "TA0003": 30,  # Persistence
    "TA0004": 35,  # Privilege Escalation
    "TA0005": 30,  # Defense Evasion
    "TA0006": 40,  # Credential Access
    "TA0007": 15,  # Discovery
    "TA0008": 35,  # Lateral Movement
    "TA0009": 45,  # Collection
    "TA0011": 50,  # Command and Control
    "TA0010": 70,  # Exfiltration
    "TA0040": 75,  # Impact
}

# Mapa mínimo de técnicas comunes -> táctica (para normalizar detecciones que
# solo traen el ID de técnica). Ampliable según el catálogo de la organización.
TECHNIQUE_TO_TACTIC: dict[str, str] = {
    "T1078": "TA0001",  # Valid Accounts
    "T1110": "TA0006",  # Brute Force
    "T1059": "TA0002",  # Command and Scripting Interpreter
    "T1547": "TA0003",  # Boot or Logon Autostart Execution
    "T1055": "TA0004",  # Process Injection
    "T1562": "TA0005",  # Impair Defenses
    "T1003": "TA0006",  # OS Credential Dumping
    "T1021": "TA0008",  # Remote Services
    "T1071": "TA0011",  # Application Layer Protocol (C2)
    "T1041": "TA0010",  # Exfiltration Over C2 Channel
    "T1486": "TA0040",  # Data Encrypted for Impact (ransomware)
    "T1490": "TA0040",  # Inhibit System Recovery
}


def tactic_of(detection: dict) -> str | None:
    """Devuelve el ID de táctica de una detección, resolviendo desde la técnica si hace falta."""
    tactic = detection.get("tactic")
    if tactic in TACTIC_WEIGHTS:
        return tactic
    technique = detection.get("technique")
    return TECHNIQUE_TO_TACTIC.get(technique)


def score(detections: list[dict]) -> float:
    """Puntaje de compromiso ponderado (0-100) a partir de una lista de detecciones IoC."""
    if not detections:
        return 0.0
    total = 0
    for d in detections:
        tactic = tactic_of(d)
        total += TACTIC_WEIGHTS.get(tactic, 10)  # peso base para tácticas no mapeadas
    # Normalización suave: satura hacia 100 evitando que un único evento lo dispare.
    return round(min(100.0, total * 100 / (total + 60)), 2)
