/* Panel de Riesgo Operacional — lógica de cliente */

const LEVEL_COLOR = { Alto: "#e5484d", Medio: "#e8b923", Bajo: "#2fbf71" };
const MONTHS = ["Enero","Febrero","Marzo","Abril","Mayo","Junio","Julio","Agosto","Septiembre","Octubre","Noviembre","Diciembre"];
const SOURCE_LABELS = { csv: "Operacional (CSV)", sophos: "Sophos XDR", duo: "Duo MFA", wazuh: "Wazuh" };

let statusCache = [];
let historyChart = null;
let activeSource = "all";

async function fetchJSON(url, options) {
  const res = await fetch(url, options);
  if (!res.ok) {
    const detail = await res.json().catch(() => ({}));
    throw new Error(detail.detail || `Error ${res.status}`);
  }
  return res.json();
}

function classify(value, dir, warning, high) {
  if (value == null) return "none";
  if (dir === "higher_worse") {
    if (value >= high) return "Alto";
    if (value >= warning) return "Medio";
    return "Bajo";
  }
  if (value <= high) return "Alto";
  if (value <= warning) return "Medio";
  return "Bajo";
}

function fmt(v, unit) {
  if (v == null) return "—";
  const n = Math.abs(v) >= 1000 ? v.toLocaleString("es") : v;
  return `${n}<small>${unit || ""}</small>`;
}

function toast(msg, isError = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.toggle("toast--error", isError);
  el.classList.add("is-show");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.remove("is-show"), 3200);
}

/* ---- Banda de umbrales (elemento distintivo) --------------------------- */
function buildBand(k) {
  const lo = Math.min(k.value ?? k.warning, k.warning, k.high);
  const hi = Math.max(k.value ?? k.high, k.warning, k.high);
  let dMin = lo, dMax = hi;
  const pad = (hi - lo) * 0.28 || hi * 0.2 || 1;
  dMin = Math.max(0, lo - pad);
  dMax = hi + pad;
  const span = dMax - dMin || 1;

  // límites ordenados
  const ts = [k.warning, k.high].sort((a, b) => a - b);
  const bounds = [dMin, ts[0], ts[1], dMax];
  const zones = [];
  for (let i = 0; i < 3; i++) {
    const mid = (bounds[i] + bounds[i + 1]) / 2;
    const lvl = classify(mid, k.direction, k.warning, k.high);
    const width = ((bounds[i + 1] - bounds[i]) / span) * 100;
    const cls = lvl === "Alto" ? "high" : lvl === "Medio" ? "med" : "low";
    zones.push(`<div class="band__zone band__zone--${cls}" style="width:${width}%"></div>`);
  }
  let marker = "";
  if (k.value != null) {
    const pos = Math.min(100, Math.max(0, ((k.value - dMin) / span) * 100));
    marker = `<div class="band__marker" style="left:${pos}%" title="valor ${k.value}"></div>`;
  }
  return `
    <div class="band">
      <div class="band__track">${zones.join("")}${marker}</div>
      <div class="band__labels">
        <span>${dMin.toFixed(0)}</span>
        <span>aviso ${k.warning}</span>
        <span>crítico ${k.critical}</span>
        <span>${dMax.toFixed(0)}</span>
      </div>
    </div>`;
}

/* ---- Filtro por fuente ------------------------------------------------- */
function renderFilter() {
  const sources = ["all", ...Array.from(new Set(statusCache.map((k) => k.source)))];
  const bar = document.getElementById("source-filter");
  bar.innerHTML = sources.map((s) => {
    const label = s === "all" ? "Todas" : (SOURCE_LABELS[s] || s);
    const n = s === "all" ? statusCache.length : statusCache.filter((k) => k.source === s).length;
    return `<button class="filter__btn ${s === activeSource ? "is-active" : ""}" data-source="${s}">${label} · ${n}</button>`;
  }).join("");
  bar.querySelectorAll(".filter__btn").forEach((b) =>
    b.addEventListener("click", () => { activeSource = b.dataset.source; applyFilter(); }));
}

function applyFilter() {
  renderFilter();
  const items = activeSource === "all"
    ? statusCache
    : statusCache.filter((k) => k.source === activeSource);
  renderCards(items);
  renderSparklines(items);
}

/* ---- Conectores de seguridad ------------------------------------------- */
async function loadConnectors() {
  const grid = document.getElementById("conn-grid");
  const conns = await fetchJSON("/api/connectors");
  grid.innerHTML = conns.map((c) => `
    <div class="conn" data-source="${c.source}">
      <div class="conn__top">
        <span class="conn__name">${c.label}</span>
        <span class="conn__mode conn__mode--${c.mode}">${c.mode === "real" ? "conectado" : "demo"}</span>
      </div>
      <div class="conn__status" data-status="${c.source}">${c.last_status || "sin ejecutar"}</div>
      <div class="conn__actions">
        <button class="btn" data-test="${c.source}">Probar conexión</button>
        <button class="btn" data-sync="${c.source}">Sincronizar</button>
      </div>
      <button class="conn__cfglink" data-cfg="${c.source}">ver configuración</button>
      <pre class="conn__cfg" data-cfgbox="${c.source}" hidden></pre>
    </div>`).join("");
  grid.querySelectorAll("[data-sync]").forEach((b) =>
    b.addEventListener("click", () => syncConnector(b.dataset.sync, b)));
  grid.querySelectorAll("[data-test]").forEach((b) =>
    b.addEventListener("click", () => testConnector(b.dataset.test, b)));
  grid.querySelectorAll("[data-cfg]").forEach((b) =>
    b.addEventListener("click", () => toggleConfig(b.dataset.cfg)));
}

async function testConnector(name, btn) {
  btn.disabled = true;
  const original = btn.textContent;
  btn.textContent = "Probando…";
  try {
    const r = await fetchJSON(`/api/connectors/${name}/test`, { method: "POST" });
    const statusEl = document.querySelector(`[data-status="${name}"]`);
    if (statusEl) {
      statusEl.textContent = (r.ok ? "✓ " : "✕ ") + r.detail;
      statusEl.style.color = r.ok ? "var(--low)" : (r.mode === "demo" ? "var(--med)" : "var(--high)");
    }
    toast(`${SOURCE_LABELS[name] || name}: ${r.ok ? "conexión correcta" : r.detail}`, !r.ok && r.mode !== "demo");
  } catch (err) {
    toast(`Error al probar ${name}: ${err.message}`, true);
  } finally {
    btn.disabled = false;
    btn.textContent = original;
  }
}

async function toggleConfig(name) {
  const box = document.querySelector(`[data-cfgbox="${name}"]`);
  if (!box.hidden) { box.hidden = true; return; }
  try {
    const r = await fetchJSON(`/api/connectors/${name}/config`);
    box.textContent = JSON.stringify(r.config, null, 2);
    box.hidden = false;
  } catch (err) {
    toast("No se pudo leer la configuración: " + err.message, true);
  }
}

async function syncConnector(name, btn) {
  btn.disabled = true;
  try {
    const r = await fetchJSON(`/api/connectors/${name}/sync`, { method: "POST" });
    if (r.error) throw new Error(r.error);
    toast(`${SOURCE_LABELS[name] || name}: ${r.events} eventos · ${r.measurements_created} mediciones`);
    await loadAll();
  } catch (err) {
    toast(`Error al sincronizar ${name}: ${err.message}`, true);
  } finally {
    btn.disabled = false;
  }
}

/* ---- Tarjetas de estado ------------------------------------------------ */
function renderCards(items) {
  const grid = document.getElementById("kri-grid");
  grid.innerHTML = "";
  items.forEach((k) => {
    const level = k.level || "none";
    const card = document.createElement("div");
    card.className = `card card--${level}`;
    card.dataset.code = k.code;
    card.innerHTML = `
      <div class="card__eyebrow">${k.category}</div>
      <div class="card__name">${k.name}</div>
      <div class="card__row">
        <div class="card__value">${fmt(k.value, k.unit)}</div>
        <div class="badge badge--${level}">${k.level || "sin datos"}</div>
      </div>
      ${buildBand(k)}
      <div class="spark"><canvas id="spark-${k.code}"></canvas></div>`;
    card.addEventListener("click", () => selectHistory(k.code));
    grid.appendChild(card);
  });
}

/* ---- Sparklines -------------------------------------------------------- */
async function renderSparklines(items) {
  if (typeof Chart === "undefined") return;
  for (const k of items) {
    try {
      const hist = await fetchJSON(`/api/kris/${k.code}/history?limit=40`);
      const ctx = document.getElementById(`spark-${k.code}`);
      if (!ctx || hist.length === 0) continue;
      new Chart(ctx, {
        type: "line",
        data: {
          labels: hist.map((h) => h.measured_at),
          datasets: [{
            data: hist.map((h) => h.value),
            borderColor: LEVEL_COLOR[k.level] || "#4fd1c5",
            borderWidth: 1.5,
            pointRadius: 0,
            tension: 0.3,
            fill: false,
          }],
        },
        options: {
          responsive: true, maintainAspectRatio: false,
          plugins: { legend: { display: false }, tooltip: { enabled: false } },
          scales: { x: { display: false }, y: { display: false } },
          elements: { line: { borderCapStyle: "round" } },
        },
      });
    } catch (_) { /* sin histórico */ }
  }
}

/* ---- Histórico completo ------------------------------------------------ */
async function selectHistory(code) {
  document.getElementById("history-select").value = code;
  document.querySelectorAll(".card").forEach((c) =>
    c.classList.toggle("is-selected", c.dataset.code === code));

  const k = statusCache.find((s) => s.code === code);
  if (typeof Chart === "undefined") return;
  const hist = await fetchJSON(`/api/kris/${code}/history?limit=180`);
  const labels = hist.map((h) => new Date(h.measured_at).toLocaleDateString("es"));
  const values = hist.map((h) => h.value);

  const ctx = document.getElementById("history-chart");
  if (historyChart) historyChart.destroy();
  historyChart = new Chart(ctx, {
    type: "line",
    data: {
      labels,
      datasets: [
        {
          label: `${k.name} (${k.unit})`,
          data: values,
          borderColor: "#4fd1c5",
          backgroundColor: "rgba(79,209,197,0.10)",
          borderWidth: 2, pointRadius: 0, tension: 0.25, fill: true,
        },
        {
          label: `Aviso (${k.warning})`,
          data: labels.map(() => k.warning),
          borderColor: "#e8b923", borderWidth: 1, borderDash: [5, 4], pointRadius: 0,
        },
        {
          label: `Crítico (${k.critical})`,
          data: labels.map(() => k.critical),
          borderColor: "#e5484d", borderWidth: 1, borderDash: [5, 4], pointRadius: 0,
        },
      ],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      interaction: { mode: "index", intersect: false },
      plugins: {
        legend: { labels: { color: "#8497ad", font: { family: "IBM Plex Mono", size: 11 } } },
      },
      scales: {
        x: { ticks: { color: "#5a6b80", maxTicksLimit: 10 }, grid: { color: "#1f2b3b" } },
        y: { ticks: { color: "#5a6b80" }, grid: { color: "#1f2b3b" } },
      },
    },
  });
}

/* ---- Alertas ----------------------------------------------------------- */
async function loadAlerts() {
  const body = document.getElementById("alerts-body");
  const alerts = await fetchJSON("/api/alerts?limit=40");
  if (alerts.length === 0) {
    body.innerHTML = `<tr><td colspan="6" class="empty">Sin alertas registradas.</td></tr>`;
    return;
  }
  body.innerHTML = alerts.map((a) => `
    <tr>
      <td class="mono">${new Date(a.created_at).toLocaleString("es")}</td>
      <td>${a.kri_name}</td>
      <td class="mono">${a.value}</td>
      <td class="mono">${a.threshold}</td>
      <td><span class="badge badge--${a.level}">${a.level}</span></td>
      <td class="mono">${a.channel === "email" ? "correo" : "log"}</td>
    </tr>`).join("");
}

/* ---- Resumen KPIs ------------------------------------------------------ */
async function loadSummary() {
  const s = await fetchJSON("/api/summary");
  document.getElementById("kpi-total").textContent = s.total_kris;
  document.getElementById("kpi-high").textContent = s.levels.Alto;
  document.getElementById("d-alto").textContent = s.levels.Alto;
  document.getElementById("d-medio").textContent = s.levels.Medio;
  document.getElementById("d-bajo").textContent = s.levels.Bajo;
  document.getElementById("kpi-alerts").textContent = s.total_alerts;
  document.getElementById("kpi-measures").textContent = s.total_measurements.toLocaleString("es");
}

/* ---- Reportes ---------------------------------------------------------- */
async function initReports() {
  const years = await fetchJSON("/api/reports/available-years");
  const ySel = document.getElementById("report-year");
  ySel.innerHTML = years.map((y) => `<option value="${y}">${y}</option>`).join("");
  const mSel = document.getElementById("report-month");
  MONTHS.forEach((m, i) => {
    mSel.insertAdjacentHTML("beforeend", `<option value="${i + 1}">${m}</option>`);
  });
  document.getElementById("btn-report").addEventListener("click", () => {
    const y = ySel.value;
    const m = mSel.value;
    const url = m ? `/reports?year=${y}&month=${m}` : `/reports?year=${y}`;
    window.open(url, "_blank");
  });
}

/* ---- Selector de histórico -------------------------------------------- */
function initHistorySelect() {
  const sel = document.getElementById("history-select");
  sel.innerHTML = statusCache.map((k) => `<option value="${k.code}">${k.name}</option>`).join("");
  sel.addEventListener("change", (e) => selectHistory(e.target.value));
}

/* ---- Carga general ----------------------------------------------------- */
async function loadAll() {
  await loadSummary();
  statusCache = await fetchJSON("/api/kris/status");
  document.getElementById("last-update").textContent =
    "actualizado " + new Date().toLocaleString("es");
  applyFilter();
  initHistorySelect();
  try {
    if (statusCache.length) await selectHistory(statusCache[0].code);
  } catch (_) { /* el histórico no debe bloquear el resto del panel */ }
  await loadAlerts();
  await loadConnectors();
}

document.getElementById("btn-refresh").addEventListener("click", () => {
  loadAll().then(() => toast("Datos actualizados"));
});

document.getElementById("btn-ingest").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true;
  try {
    const r = await fetchJSON("/api/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: "csv" }),
    });
    toast(`Ingesta OK · ${r.measurements_created} mediciones · ${r.alerts_created} alertas`);
    await loadAll();
  } catch (err) {
    toast("Error en la ingesta: " + err.message, true);
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("btn-sync-all").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true;
  try {
    const results = await fetchJSON("/api/connectors/sync-all", { method: "POST" });
    const events = results.reduce((s, r) => s + (r.events || 0), 0);
    toast(`Conectores sincronizados · ${events} eventos procesados`);
    await loadAll();
  } catch (err) {
    toast("Error al sincronizar: " + err.message, true);
  } finally {
    btn.disabled = false;
  }
});

loadAll().catch((err) => toast("Error al cargar: " + err.message, true));
initReports().catch(() => {});
