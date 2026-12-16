"use strict";
(() => {
  const byId = (id) => document.getElementById(id);
  const state = { report: null, apiKey: "", info: null, examplesLoaded: false };
  const SEV = ["critical", "high", "medium", "low", "info"];

  if (window.mermaid) {
    window.mermaid.initialize({ startOnLoad: false, securityLevel: "strict", theme: "neutral",
      flowchart: { htmlLabels: false } });
  }

  function el(tag, attrs = {}, ...children) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") e.className = v; else if (k === "text") e.textContent = v; else e.setAttribute(k, v);
    }
    for (const c of children) if (c != null) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
    return e;
  }

  async function api(path, opts = {}) {
    const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
    if (state.apiKey) headers["X-API-Key"] = state.apiKey;
    const res = await fetch(path, { ...opts, headers });
    const type = res.headers.get("content-type") || "";
    const body = type.includes("json") ? await res.json() : await res.text();
    if (!res.ok) {
      let msg = typeof body === "string" ? body : body.detail;
      if (msg && typeof msg === "object") {
        msg = (msg.message || "error") + (msg.errors ? ": " + msg.errors.map((e) => `${e.loc} ${e.msg}`).join("; ") : "");
      }
      throw new Error(`${res.status}: ${msg || res.statusText}`);
    }
    return body;
  }

  function showError(err) {
    const box = byId("error");
    box.textContent = err ? String(err.message || err) : "";
    box.classList.toggle("hidden", !err);
  }

  function busy(btn, on) { btn.disabled = on; btn.dataset.label ||= btn.textContent; btn.textContent = on ? "Working…" : btn.dataset.label; }

  // ---------------------------------------------------------------- tabs
  document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x === b));
    document.querySelectorAll(".tabpane").forEach((p) => p.classList.toggle("hidden", p.id !== "pane-" + b.dataset.tab));
  }));
  document.querySelectorAll(".rtab").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".rtab").forEach((x) => x.classList.toggle("active", x === b));
    document.querySelectorAll(".rpane").forEach((p) => p.classList.toggle("hidden", p.id !== "r-" + b.dataset.rtab));
    if (b.dataset.rtab === "diagram") renderDiagram();
  }));
  byId("api-key").addEventListener("input", (e) => { state.apiKey = e.target.value.trim(); });

  // ---------------------------------------------------------------- init
  const canAnalyze = () => state.info && state.info.user.role !== "viewer";

  async function init() {
    showError(null);
    try {
      const info = state.info = await api("/api/v1/info");
      byId("status").textContent = `v${info.version} · ${info.rules} rules · LLM: ${info.llm.enabled ? info.llm.model : "off"}` +
        (info.auth_required ? ` · ${info.user.name} (${info.user.role})` : "");
      byId("whoami").textContent = `Signed in as ${info.user.name}, role ${info.user.role}`;
      byId("use-llm").disabled = byId("describe-llm").disabled = !info.llm.enabled;
      byId("analyze").disabled = byId("describe").disabled = !canAnalyze();
      byId("save").classList.toggle("hidden", !(info.storage && canAnalyze()));
      byId("tab-saved").classList.toggle("hidden", !info.storage);
      if (info.storage) loadSaved();
      if (state.examplesLoaded) return;
      const ex = await api("/api/v1/examples");
      state.examplesLoaded = true;
      const sel = byId("example");
      sel.append(el("option", { value: "", text: "— choose —" }));
      ex.forEach((e, i) => sel.append(el("option", { value: String(i), text: e.name })));
      sel.addEventListener("change", () => { if (sel.value !== "") byId("yaml").value = ex[+sel.value].yaml; });
      const pick = ex.findIndex((e) => e.id === "rag-support-agent");
      if (pick >= 0) { sel.value = String(pick); byId("yaml").value = ex[pick].yaml; }
    } catch (err) {
      byId("status").textContent = "not connected";
      if (String(err.message).startsWith("401")) showError("This server needs an API key or single sign-on. Add your key under Settings and press Connect.");
      else showError(err);
    }
  }

  // ---------------------------------------------------------------- analyze
  byId("analyze").addEventListener("click", async () => {
    showError(null);
    const btn = byId("analyze");
    busy(btn, true);
    try {
      state.report = await api("/api/v1/analyze", { method: "POST",
        body: JSON.stringify({ model_yaml: byId("yaml").value, use_llm: byId("use-llm").checked }) });
      render();
    } catch (err) { showError(err); } finally { busy(btn, false); }
  });

  byId("describe").addEventListener("click", async () => {
    showError(null);
    const btn = byId("describe");
    busy(btn, true);
    try {
      const out = await api("/api/v1/describe", { method: "POST",
        body: JSON.stringify({ text: byId("describe-text").value, use_llm: byId("describe-llm").checked }) });
      byId("yaml").value = `# drafted by ${out.source}: check and edit before relying on it\n` + out.yaml;
      document.querySelector('.tab[data-tab="yaml"]').click();
    } catch (err) { showError(err); } finally { busy(btn, false); }
  });

  byId("connect").addEventListener("click", init);

  // ---------------------------------------------------------------- saved analyses
  byId("save").addEventListener("click", async () => {
    showError(null);
    const btn = byId("save");
    busy(btn, true);
    try {
      const out = await api("/api/v1/analyses", { method: "POST",
        body: JSON.stringify({ model_yaml: byId("yaml").value, use_llm: byId("use-llm").checked }) });
      state.report = out.report;
      render();
      loadSaved();
    } catch (err) { showError(err); } finally { busy(btn, false); }
  });

  async function loadSaved() {
    try {
      const q = encodeURIComponent(byId("saved-q").value.trim());
      const out = await api(`/api/v1/analyses?limit=100&q=${q}`);
      const list = byId("saved-list");
      if (!out.items.length) { list.replaceChildren(el("p", { class: "muted", text: "Nothing saved yet." })); return; }
      const rows = out.items.map((it) => {
        const open = el("button", { text: "Open" });
        open.addEventListener("click", async () => {
          try {
            const rec = await api(`/api/v1/analyses/${encodeURIComponent(it.id)}`);
            state.report = rec.report;
            render();
          } catch (err) { showError(err); }
        });
        const cells = [
          el("td", {}, el("strong", { text: it.name }), el("div", { class: "muted", text: `${it.created_at} · ${it.created_by}` })),
          el("td", { text: `${it.open}/${it.total} open` }),
          el("td", { text: `risk ${it.risk_score}` }),
          el("td", {}, open),
        ];
        if (state.info && state.info.user.role === "admin") {
          const del = el("button", { text: "Delete", class: "danger" });
          del.addEventListener("click", async () => {
            if (!window.confirm(`Delete "${it.name}"? This cannot be undone.`)) return;
            try { await api(`/api/v1/analyses/${encodeURIComponent(it.id)}`, { method: "DELETE" }); loadSaved(); }
            catch (err) { showError(err); }
          });
          cells.push(el("td", {}, del));
        }
        return el("tr", {}, ...cells);
      });
      list.replaceChildren(el("table", { class: "saved" }, el("tbody", {}, ...rows)));
    } catch (err) { showError(err); }
  }
  byId("saved-refresh").addEventListener("click", loadSaved);
  byId("saved-q").addEventListener("keydown", (e) => { if (e.key === "Enter") loadSaved(); });

  // ---------------------------------------------------------------- render
  function render() {
    const r = state.report, s = r.summary;
    byId("empty").classList.add("hidden");
    byId("result").classList.remove("hidden");
    const cards = byId("cards");
    cards.replaceChildren(
      card("Risk score", `${s.risk_score}/100`, s.risk_score >= 70 ? "bad" : s.risk_score >= 40 ? "warn" : "good"),
      card("Open threats", `${s.open} of ${s.total}`),
      card("Accepted", s.accepted || 0),
      ...SEV.slice(0, 4).map((k) => card(k, s.by_severity[k] || 0, "sev-" + k)),
    );
    renderThreats();
    renderControls();
    byId("mermaid-src").textContent = r.mermaid;
    byId("mermaid-out").dataset.rendered = "";
    if (!byId("r-diagram").classList.contains("hidden")) renderDiagram();
    const notes = byId("notes");
    notes.replaceChildren();
    if (r.llm_used) notes.append(el("p", { class: "muted", text: `LLM: ${r.llm_model}. Threats marked "LLM" need human review.` }));
    (r.llm_notes || []).forEach((n) => notes.append(el("p", { class: "muted", text: "• " + n })));
  }

  function card(label, value, cls = "") {
    return el("div", { class: "card " + cls }, el("div", { class: "v", text: String(value) }), el("div", { class: "l", text: label }));
  }

  function renderThreats() {
    const q = byId("filter").value.toLowerCase(), sev = byId("f-sev").value, st = byId("f-status").value, fw = byId("f-fw").value;
    const list = state.report.threats.filter((t) =>
      (!sev || t.severity === sev) && (!st || t.status === st) && (!fw || t.framework === fw) &&
      (!q || (t.title + " " + t.category + " " + t.element_id + " " + t.description).toLowerCase().includes(q)));
    const box = byId("threats");
    box.replaceChildren();
    if (!list.length) { box.append(el("p", { class: "muted", text: "No threats match these filters." })); return; }
    for (const t of list) {
      const d = el("details", { class: "threat" });
      d.append(el("summary", {},
        el("span", { class: "pill sev-" + t.severity, text: t.severity }),
        el("span", { class: "pill st-" + t.status, text: t.status }),
        t.source === "llm" ? el("span", { class: "pill llm", text: "LLM" }) : null,
        el("span", { class: "title", text: t.title }),
        el("span", { class: "cat", text: t.category })));
      d.append(el("p", { text: t.description }));
      d.append(el("p", { class: "muted", text: `Element: ${t.element_id} (${t.element_kind}) · likelihood ${t.likelihood} · impact ${t.impact} · ${t.id}` }));
      if (t.mitigations.length) {
        const ul = el("ul");
        t.mitigations.forEach((m) => ul.append(el("li", { text: m })));
        d.append(el("strong", { text: "Mitigations" }), ul);
      }
      if (t.acceptance) d.append(el("p", { class: "muted", text: "Accepted: " + t.acceptance }));
      if (t.controls.length) d.append(el("p", { class: "muted", text: "Closed by any of: " + t.controls.join(", ") }));
      if (t.references.length) d.append(el("p", { class: "muted", text: "References: " + t.references.join(", ") }));
      box.append(d);
    }
  }
  ["filter", "f-sev", "f-status", "f-fw"].forEach((id) => byId(id).addEventListener("input", () => state.report && renderThreats()));

  function renderControls() {
    const box = byId("controls");
    box.replaceChildren();
    const entries = Object.entries(state.report.suggested_controls);
    if (!entries.length) { box.append(el("p", { text: "No open rule-based threats. Nice work." })); return; }
    box.append(el("p", { class: "muted", text: "Add these keys under controls: for each element once you have implemented them, then analyze again." }));
    const tbl = el("table");
    tbl.append(el("tr", {}, el("th", { text: "Element" }), el("th", { text: "Controls to add" })));
    entries.forEach(([k, v]) => tbl.append(el("tr", {}, el("td", { text: k }), el("td", { text: v.join(", ") }))));
    box.append(tbl);
  }

  async function renderDiagram() {
    const out = byId("mermaid-out");
    if (!state.report || out.dataset.rendered === "1" || !window.mermaid) return;
    try {
      const { svg } = await window.mermaid.render("dfd" + Date.now(), state.report.mermaid);
      // parse as XML and adopt the node: no innerHTML, scripts in parsed SVG never run
      const doc = new DOMParser().parseFromString(svg, "image/svg+xml");
      const node = doc.documentElement;
      if (node.nodeName !== "svg") throw new Error("unexpected diagram output");
      node.querySelectorAll("script,foreignObject").forEach((n) => n.remove());
      out.replaceChildren(document.importNode(node, true));
      out.dataset.rendered = "1";
    } catch (err) { out.textContent = "Could not draw the diagram: " + err.message; }
  }

  // ---------------------------------------------------------------- export
  document.querySelectorAll("[data-fmt]").forEach((b) => b.addEventListener("click", async () => {
    showError(null);
    const fmt = b.dataset.fmt;
    try {
      const headers = { "Content-Type": "application/json" };
      if (state.apiKey) headers["X-API-Key"] = state.apiKey;
      const res = await fetch(`/api/v1/report?format=${fmt}`, { method: "POST", headers,
        body: JSON.stringify({ model_yaml: byId("yaml").value, use_llm: false }) });
      if (!res.ok) throw new Error(`${res.status}`);
      const blob = await res.blob();
      const a = el("a", { href: URL.createObjectURL(blob), download: `threat-model.${fmt === "markdown" ? "md" : fmt === "sarif" ? "sarif" : "json"}` });
      document.body.append(a); a.click(); a.remove();
    } catch (err) { showError(err); }
  }));

  init();
})();
