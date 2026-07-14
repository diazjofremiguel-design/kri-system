# Sistema KRI — Panel de Riesgo Operacional

Sistema de **Key Risk Indicators (KRIs)** construido con Python (FastAPI) y Docker.
Ingesta métricas operativas desde fuentes externas, calcula indicadores de riesgo
según fórmulas y umbrales configurables, clasifica cada uno en nivel **Alto / Medio /
Bajo**, genera **alertas tempranas** cuando se supera un umbral crítico, y expone un
**dashboard web interactivo** con histórico, KPIs y **reportes mensuales y anuales**.

---

## 1. Arquitectura

```
                 ┌─────────────┐
  CSV / API / DB │  Ingesta    │  lee métricas crudas por periodo
  (fuentes)  ───▶│ (ingestion) │
                 └──────┬──────┘
                        ▼
                 ┌─────────────┐   fórmulas + umbrales (config/kris.yaml)
                 │ Motor KRI   │   evalúa y clasifica (Alto/Medio/Bajo)
                 └──────┬──────┘
                 ┌──────┴───────┐
                 ▼              ▼
          ┌───────────┐   ┌───────────┐
          │  Alertas  │   │   Base de │
          │ log/correo│   │   datos   │
          └───────────┘   └─────┬─────┘
                                ▼
                    ┌───────────────────────┐
                    │ FastAPI: API + Dashboard│
                    │ + Reportes + Scheduler  │
                    └───────────────────────┘
```

Componentes (`app/`):

| Archivo          | Responsabilidad                                              |
|------------------|--------------------------------------------------------------|
| `config.py`      | Ajustes y carga del catálogo de KRIs (fórmulas/umbrales).    |
| `ingestion.py`   | Lectura desde CSV, API REST o base de datos externa.         |
| `kri_engine.py`  | Evaluación **segura** de fórmulas y clasificación de nivel.  |
| `alerts.py`      | Alertas por log y correo SMTP.                               |
| `reports.py`     | Agregación de reportes mensuales y anuales.                  |
| `scheduler.py`   | Ingesta y sincronización periódicas (APScheduler).          |
| `connectors/`    | Conectores de seguridad: Sophos XDR, Duo MFA, Wazuh, MITRE.  |
| `api/routes.py`  | Endpoints REST.                                              |
| `main.py`        | App FastAPI, dashboard y páginas de reporte.                 |

---

## 2. Requisitos cubiertos

1. **Ingesta de datos** — fuentes conectables: CSV, API REST (`GET` JSON) y bases
   de datos vía SQLAlchemy. Ver `app/ingestion.py`.
2. **Cálculo de KRIs** — fórmulas y umbrales declarados en `config/kris.yaml`;
   clasificación automática en Alto / Medio / Bajo con soporte para indicadores
   donde *más es peor* (`higher_worse`) o *menos es peor* (`lower_worse`).
3. **Alertas tempranas** — al superar el umbral crítico se registra en log y, si
   hay SMTP configurado, se envía correo. Toda alerta queda persistida.
4. **Dashboard** — interfaz web con estado actual, histórico (gráficos),
   KPIs, tabla de alertas, filtro por fuente, panel de conectores y generación de
   **reportes mensuales y anuales** (imprimibles a PDF desde el navegador).

## 2.1 Módulos de seguridad (conectores)

Además de la fuente operacional (CSV), el sistema integra tres fuentes de
telemetría de seguridad. Cada conector se autentica, extrae eventos de forma
**incremental (delta)** con reintentos ante errores transitorios, y alimenta sus
propios KRIs. Sin credenciales, cada conector opera en **modo demo** (datos
sintéticos) para poder probar el sistema de inmediato.

**Módulo 1 · Sophos XDR** (`app/connectors/sophos.py`, fuente `sophos`)
OAuth2 (client credentials) → token Bearer → `whoami` para resolver región y
tenant → consulta de `/siem/v1/events` y `/siem/v1/alerts` con paginación por
cursor y `from_date`. KRIs: detecciones IOA (comportamiento del atacante),
riesgo IoC ponderado con **MITRE ATT&CK** (`app/connectors/mitre.py`) y alertas
críticas. Variables: `SOPHOS_CLIENT_ID`, `SOPHOS_CLIENT_SECRET`, `SOPHOS_DATA_REGION`.

**Módulo 2 · Cisco Duo MFA** (`app/connectors/duo.py`, fuente `duo`)
Firma **HMAC-SHA1** (Integration Key + Secret Key), filtro delta con `mintime`
(Unix timestamp) y paginación con `next_offset` sobre `/admin/v1/logs/authentication`
y `/admin/v1/logs/telephony`. KRIs: viaje imposible (geo-velocidad por haversine),
reputación de IP (Tor/proxy/botnet), dispositivos nuevos y anomalías de horario.
Variables: `DUO_INTEGRATION_KEY`, `DUO_SECRET_KEY`, `DUO_API_HOST`.

**Módulo 3 · Wazuh** (`app/connectors/wazuh.py`, fuente `wazuh`)
Autenticación por **token JWT** (`POST /security/user/authenticate`), consulta de
agentes y vulnerabilidades en la Manager API (puerto 55000) y de alertas en el
Indexer/OpenSearch (`wazuh-alerts-*`, filtradas por `rule.level`). KRIs:
exfiltración de datos, fuerza bruta, endpoints con CVE crítico e integridad (FIM).
Alternativa **push**: el Wazuh Integratord puede reenviar alertas por webhook a
`POST /api/connectors/wazuh/webhook`. Variables: `WAZUH_API_URL`, `WAZUH_USER`,
`WAZUH_PASSWORD`, `WAZUH_INDEXER_URL`, `WAZUH_MIN_LEVEL`, `WAZUH_VERIFY_SSL`.

Sincronización: automática (`CONNECTOR_INTERVAL_MINUTES`), manual por conector
(`POST /api/connectors/{sophos|duo|wazuh}/sync`) o global (`POST /api/connectors/sync-all`).

### Puesta en producción de un conector

Cada conector arranca en **modo demo** y pasa a **modo real (`conectado`)** en
cuanto detecta credenciales. Procedimiento para conectar contra las APIs reales:

1. **Obtener credenciales** en cada plataforma:
   - *Sophos Central*: Configuración global → Gestión de credenciales API → nueva
     credencial con rol *Service Principal Super Admin*; copia `Client ID` y `Client Secret`.
   - *Cisco Duo*: crea una aplicación *Admin API* en el panel de Duo; copia
     `Integration Key`, `Secret Key` y el `API hostname` (`api-XXXX.duosecurity.com`).
   - *Wazuh*: usuario de la API (por defecto `wazuh`), la URL del Manager
     (`https://IP:55000`) y, para las alertas, la URL del Indexer (`https://IP:9200`).
2. **Rellenar las variables** en `.env` (local) o en `docker-compose.yml` (contenedor):
   `SOPHOS_*`, `DUO_*`, `WAZUH_*` (ver sección 6).
3. **Reiniciar** el servicio y **verificar la conexión** sin ingerir datos:
   ```bash
   curl -X POST http://localhost:8000/api/connectors/sophos/test
   # -> {"ok": true, "mode": "real", "detail": "Autenticado · tenant ... "}
   ```
   O desde el dashboard, botón **“Probar conexión”** en cada tarjeta de conector.
   El enlace **“ver configuración”** muestra qué está cargado (con los secretos
   enmascarados) para diagnosticar sin exponer credenciales.
4. **Sincronizar** manualmente la primera vez (`.../sync`) o dejar que el scheduler
   lo haga cada `CONNECTOR_INTERVAL_MINUTES`. La extracción es delta: solo trae lo
   nuevo desde la última marca de tiempo, con reintentos ante 429/5xx/errores de red.

Notas de producción por conector:
- **Sophos**: alcanza `https://id.sophos.com` para el token y luego la región de
  datos resuelta por `whoami` (`api-{region}.central.sophos.com`).
- **Duo**: la firma HMAC-SHA1 exige que la hora del servidor esté sincronizada (NTP).
- **Wazuh**: los certificados suelen ser autofirmados; deja `WAZUH_VERIFY_SSL=false`
  o monta el CA. Para no consultar en continuo, puedes usar el **webhook** del
  Integratord hacia `POST /api/connectors/wazuh/webhook`.

---

## 3. Puesta en marcha con Docker (recomendado)

```bash
docker compose up --build
```

> Si obtienes `unknown flag: --build`, tu Docker usa Compose v1: ejecuta
> `docker-compose up --build` (con guion), o separa los pasos con
> `docker compose build` y luego `docker compose up`.

Luego abre <http://localhost:8000>.

En el primer arranque, si la base está vacía, se ejecuta una ingesta inicial con
los datos de muestra (`data/sample_metrics.csv`, ~6 meses de datos diarios con
varias brechas críticas). El servicio `db` es PostgreSQL 16.

Para detener:

```bash
docker compose down          # conserva los datos
docker compose down -v       # elimina también el volumen de la base
```

---

## 4. Ejecución local sin Docker

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Usa SQLite por defecto (`data/kri.db`), sin necesidad de PostgreSQL.

---

## 5. Configuración de KRIs

Edita `config/kris.yaml`. Cada indicador define su fórmula, unidad, dirección del
riesgo y umbrales. Ejemplo:

```yaml
- code: FAIL_RATE
  name: "Tasa de fallos de transacciones"
  category: "Operacional"
  formula: "failed_transactions / total_transactions * 100"
  unit: "%"
  direction: higher_worse      # valores altos = más riesgo
  thresholds:
    warning: 2.0               # a partir de aquí: Medio
    high: 5.0                  # a partir de aquí: Alto
  critical: 5.0                # dispara alerta
```

Las fórmulas se evalúan en un intérprete restringido (solo aritmética y las
métricas de entrada), por lo que no pueden ejecutar código arbitrario.

Los **nombres de las métricas** en las fórmulas deben coincidir con las columnas
de la fuente de datos (CSV/API/DB). Cada fila/registro representa un periodo.

---

## 6. Variables de entorno

Copia `.env.example` a `.env`. Claves principales:

| Variable                     | Descripción                                            |
|------------------------------|--------------------------------------------------------|
| `DATABASE_URL`               | Conexión SQLAlchemy (SQLite o PostgreSQL).             |
| `DATA_SOURCE_CSV`            | Ruta del CSV de métricas.                              |
| `INGESTION_INTERVAL_MINUTES` | Frecuencia de ingesta automática (`0` = desactivada).  |
| `SMTP_HOST` … `ALERT_TO`     | Correo de alertas. Sin `SMTP_HOST` solo se registra en log. |

---

## 7. API REST

| Método | Ruta                              | Descripción                          |
|--------|-----------------------------------|--------------------------------------|
| GET    | `/api/summary`                    | KPIs de cabecera.                    |
| GET    | `/api/kris/status`                | Estado actual de cada KRI.           |
| GET    | `/api/kris/{code}/history`        | Serie histórica de un KRI.           |
| GET    | `/api/alerts`                     | Alertas recientes.                   |
| POST   | `/api/ingest`                     | Dispara ingesta manual.              |
| GET    | `/api/reports?year=&month=`       | Reporte agregado (JSON).             |
| GET    | `/reports?year=&month=`           | Reporte imprimible (HTML/PDF).       |
| GET    | `/api/connectors`                 | Estado de los conectores de seguridad. |
| POST   | `/api/connectors/{name}/test`     | Verifica credenciales/conectividad real (sin ingerir). |
| GET    | `/api/connectors/{name}/config`   | Configuración del conector (secretos enmascarados). |
| POST   | `/api/connectors/{name}/sync`     | Sincroniza un conector (sophos/duo/wazuh). |
| POST   | `/api/connectors/sync-all`        | Sincroniza todos los conectores.     |
| POST   | `/api/connectors/wazuh/webhook`   | Recibe alertas push del Wazuh Integratord. |
| GET    | `/health`                         | Chequeo de salud.                    |

Ejemplos de ingesta manual:

```bash
# Desde CSV (por defecto)
curl -X POST localhost:8000/api/ingest -H "Content-Type: application/json" -d '{"source":"csv"}'

# Desde una API REST que devuelve una lista de registros
curl -X POST localhost:8000/api/ingest -H "Content-Type: application/json" \
  -d '{"source":"api","url":"https://tu-api/metricas"}'

# Desde una base de datos externa
curl -X POST localhost:8000/api/ingest -H "Content-Type: application/json" \
  -d '{"source":"database","connection_url":"postgresql+psycopg2://u:p@host/db","sql":"SELECT * FROM metricas"}'
```

---

## 8. Formato de datos de entrada

Una fila por periodo; una columna `period` (fecha) más las métricas crudas que
usan las fórmulas:

```csv
period,failed_transactions,total_transactions,downtime_minutes,sla_met,sla_total,fraud_amount,key_staff_departures,key_staff_total
2025-01-01,111,9326,13,412,424,5081.10,15,120
```

Para una API, el endpoint debe devolver una lista de objetos con esas mismas
claves (o `{"data": [...]}`).

---

## 9. Notas de producción

- Cambia las credenciales de PostgreSQL en `docker-compose.yml`.
- Para migraciones de esquema en entornos serios, integra Alembic.
- Configura SMTP real para activar el canal de correo de las alertas.
