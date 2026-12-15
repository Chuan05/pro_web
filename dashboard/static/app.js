"use strict";

const state = {
  demo: false,
  engine: "all",
  category: "all",
  action: "all",
  search: "",
};

const CATEGORIES = ["SQLi", "XSS", "LFI", "Command Injection", "Other"];

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

async function fetchEvents() {
  const params = new URLSearchParams({
    engine: state.engine,
    category: state.category,
    action: state.action,
    search: state.search,
    demo: state.demo ? "1" : "0",
    limit: "200",
  });
  const resp = await fetch(`/api/events?${params.toString()}`);
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
}

async function fetchBenchmark() {
  const resp = await fetch("/api/benchmark");
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
}

function renderStats(data) {
  const s = data.stats;
  document.getElementById("kpi-total").textContent = String(s.total);
  const modsecCount = s.by_engine.ModSecurity || 0;
  const corazaCount = s.by_engine.Coraza || 0;
  document.getElementById("kpi-sources").textContent = `ModSecurity: ${modsecCount} | Coraza: ${corazaCount}`;

  document.getElementById("kpi-blocked").textContent = String(s.blocked);
  const pct = s.total > 0 ? Math.round((s.blocked / s.total) * 100) : 0;
  document.getElementById("kpi-block-rate").textContent = `Tỷ lệ chặn: ${pct}%`;
  document.getElementById("kpi-detected").textContent = String(s.detected);

  const topRule = s.top_rules && s.top_rules.length > 0 ? s.top_rules[0] : null;
  document.getElementById("kpi-top-rule").textContent = topRule ? topRule.rule_id : "—";
  document.getElementById("kpi-top-rule-count").textContent = topRule
    ? `${topRule.count} lần kích hoạt`
    : "Chưa có kích hoạt";

  // Category distribution bars
  const barsContainer = document.getElementById("category-bars");
  barsContainer.replaceChildren();
  const maxCat = Math.max(1, ...CATEGORIES.map((c) => s.by_category[c] || 0));
  for (const cat of CATEGORIES) {
    const count = s.by_category[cat] || 0;
    const row = el("div", "bar-row");
    row.appendChild(el("span", "", cat));
    const track = el("div", "bar-track");
    const fill = el("div", "bar-fill");
    fill.style.width = `${Math.round((count / maxCat) * 100)}%`;
    track.appendChild(fill);
    row.appendChild(track);
    row.appendChild(el("strong", "", String(count)));
    barsContainer.appendChild(row);
  }

  // Top rule chips
  const rulesContainer = document.getElementById("top-rules-list");
  rulesContainer.replaceChildren();
  if (!s.top_rules || s.top_rules.length === 0) {
    rulesContainer.appendChild(el("span", "panel-meta", "Chưa có Rule ID nào được ghi nhận."));
  } else {
    for (const r of s.top_rules) {
      const chip = el("div", "rule-chip");
      chip.appendChild(el("span", "rule-id", `#${r.rule_id}`));
      chip.appendChild(el("span", "rule-count", String(r.count)));
      rulesContainer.appendChild(chip);
    }
  }

  const demoBanner = document.getElementById("demo-banner");
  demoBanner.classList.toggle("hidden", !data.is_demo_data);
}

function renderEventsTable(events) {
  const tbody = document.getElementById("events-tbody");
  const emptyState = document.getElementById("empty-state");
  tbody.replaceChildren();

  if (!events || events.length === 0) {
    emptyState.classList.remove("hidden");
    return;
  }
  emptyState.classList.add("hidden");

  for (const ev of events) {
    const tr = document.createElement("tr");
    tr.addEventListener("click", () => openEventModal(ev));

    tr.appendChild(el("td", "mono-cell", ev.timestamp || "—"));

    const tdEngine = document.createElement("td");
    const engBadge = el(
      "span",
      `badge ${ev.engine === "ModSecurity" ? "badge-modsec" : "badge-coraza"}`,
      ev.engine
    );
    tdEngine.appendChild(engBadge);
    tr.appendChild(tdEngine);

    const tdCat = document.createElement("td");
    tdCat.appendChild(el("span", "badge badge-cat", ev.category));
    tr.appendChild(tdCat);

    const tdAct = document.createElement("td");
    const actBadge = el(
      "span",
      `badge ${ev.action === "BLOCKED" ? "badge-blocked" : "badge-detected"}`,
      `${ev.action} (${ev.status})`
    );
    tdAct.appendChild(actBadge);
    tr.appendChild(tdAct);

    tr.appendChild(el("td", "mono-cell", String(ev.anomaly_score || 0)));
    tr.appendChild(el("td", "mono-cell", ev.primary_rule_id || "—"));

    const tdUri = document.createElement("td");
    tdUri.appendChild(el("div", "mono-cell", `${ev.method} ${ev.uri}`));
    if (ev.payload_preview) {
      tdUri.appendChild(el("div", "payload-sub", ev.payload_preview));
    }
    tr.appendChild(tdUri);

    tbody.appendChild(tr);
  }
}

function openEventModal(ev) {
  const modal = document.getElementById("detail-modal");
  const body = document.getElementById("modal-body");
  document.getElementById("modal-title").textContent = `${ev.engine} — ${ev.category} (${ev.action} ${ev.status})`;
  body.replaceChildren();

  const kv = el("div", "detail-kv");
  const fields = [
    ["Transaction ID", ev.transaction_id || "—"],
    ["Timestamp", ev.timestamp || "—"],
    ["Client IP", ev.client_ip || "—"],
    ["Request", `${ev.method} ${ev.uri}`],
    ["Request Body", ev.request_body || "(trống)"],
    ["Anomaly Score", String(ev.anomaly_score || 0)],
    ["Rule IDs", (ev.rule_ids || []).join(", ") || "—"],
    ["Tags", (ev.tags || []).join(", ") || "—"],
  ];
  for (const [k, v] of fields) {
    kv.appendChild(el("div", "k", k));
    kv.appendChild(el("div", "mono-cell", v));
  }
  body.appendChild(kv);

  body.appendChild(el("h4", "", "Matched Rules"));
  for (const msg of ev.messages || []) {
    const box = el("div", "rule-box");
    const header = el(
      "strong",
      "",
      `Rule #${msg.rule_id || "?"} (${msg.severity || "N/A"}): ${msg.message || ""}`
    );
    box.appendChild(header);
    if (msg.file) {
      box.appendChild(el("div", "panel-meta", `File: ${msg.file}`));
    }
    if (msg.data || msg.match) {
      box.appendChild(el("pre", "", msg.data || msg.match));
    }
    body.appendChild(box);
  }

  modal.classList.remove("hidden");
}

function closeModal() {
  document.getElementById("detail-modal").classList.add("hidden");
}

function renderBenchmark(bench) {
  const container = document.getElementById("benchmark-content");
  container.replaceChildren();

  if (!bench || !bench.available) {
    const empty = el("div", "empty-state");
    empty.appendChild(document.createTextNode("Chưa có dữ liệu benchmark. Hãy chạy: "));
    empty.appendChild(el("code", "", "python tests/run_waf_benchmark.py"));
    container.appendChild(empty);
    return;
  }

  const targetKeys = Object.keys(bench.targets || {});
  const summaryWrap = el("div", "kpi-grid");
  for (const t of targetKeys) {
    const sum = bench.summaries[t];
    const info = bench.targets[t];
    const card = el("div", `kpi-card ${t === "direct" ? "kpi-danger" : "kpi-accent"}`);
    card.appendChild(el("span", "kpi-label", info.label));
    card.appendChild(
      el("strong", "kpi-value", `${sum.attacks_blocked}/${sum.attack_cases} (${sum.block_rate_pct}%)`)
    );
    card.appendChild(
      el(
        "span",
        "kpi-sub",
        `Exploited: ${sum.attacks_exploited} | False Positives: ${sum.false_positives}/${sum.legit_cases}`
      )
    );
    summaryWrap.appendChild(card);
  }
  container.appendChild(summaryWrap);

  const tableWrap = el("div", "table-wrap");
  const table = document.createElement("table");
  const thead = document.createElement("thead");
  const headRow = document.createElement("tr");
  for (const h of ["ID", "Nhóm", "Mô tả kịch bản", ...targetKeys.map((k) => bench.targets[k].label)]) {
    headRow.appendChild(el("th", "", h));
  }
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = document.createElement("tbody");
  for (const c of bench.cases || []) {
    const tr = document.createElement("tr");
    tr.appendChild(el("td", "mono-cell", c.case_id));
    tr.appendChild(el("td", "", c.category));
    tr.appendChild(el("td", "", c.name));
    for (const t of targetKeys) {
      const res = (bench.results[t] || []).find((r) => r.case_id === c.case_id);
      const td = document.createElement("td");
      if (!res) {
        td.textContent = "—";
      } else {
        let cls = "badge-cat";
        if (res.verdict === "BLOCKED" || res.verdict === "ALLOWED") cls = "badge-ok";
        if (res.verdict === "VULNERABLE" || res.verdict === "FALSE_POSITIVE") cls = "badge-blocked";
        if (res.verdict === "ERROR" || res.verdict === "BYPASSED") cls = "badge-detected";
        td.appendChild(el("span", `badge ${cls}`, `${res.verdict} (${res.status_code})`));
      }
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  tableWrap.appendChild(table);
  container.appendChild(tableWrap);
}

async function refreshAll() {
  try {
    const [eventsData, benchData] = await Promise.all([fetchEvents(), fetchBenchmark()]);
    renderStats(eventsData);
    renderEventsTable(eventsData.events);
    renderBenchmark(benchData);
  } catch (err) {
    console.error("Dashboard refresh error:", err);
  }
}

function setupSSE() {
  const pill = document.getElementById("live-pill");
  const label = document.getElementById("live-label");
  if (!window.EventSource) {
    label.textContent = "Polling (3s)";
    setInterval(refreshAll, 3000);
    return;
  }

  const es = new EventSource("/api/stream");
  es.onopen = () => {
    pill.classList.remove("offline");
    label.textContent = "Live Stream";
  };
  es.addEventListener("update", () => {
    refreshAll();
  });
  es.onerror = () => {
    pill.classList.add("offline");
    label.textContent = "Đang kết nối lại...";
  };
}

function bindEvents() {
  document.getElementById("demo-toggle").addEventListener("change", (e) => {
    state.demo = e.target.checked;
    refreshAll();
  });
  document.getElementById("filter-engine").addEventListener("change", (e) => {
    state.engine = e.target.value;
    refreshAll();
  });
  document.getElementById("filter-category").addEventListener("change", (e) => {
    state.category = e.target.value;
    refreshAll();
  });
  document.getElementById("filter-action").addEventListener("change", (e) => {
    state.action = e.target.value;
    refreshAll();
  });
  document.getElementById("filter-search").addEventListener("input", (e) => {
    state.search = e.target.value;
    refreshAll();
  });
  document.getElementById("refresh-btn").addEventListener("click", refreshAll);

  document.getElementById("modal-close-btn").addEventListener("click", closeModal);
  document.getElementById("modal-close-bg").addEventListener("click", closeModal);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeModal();
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(btn.dataset.tab).classList.add("active");
    });
  });
}

bindEvents();
refreshAll();
setupSSE();
