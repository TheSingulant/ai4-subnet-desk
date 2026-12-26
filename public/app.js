/* AI4 Subnet Desk UI. No login. All dynamic text is inserted with textContent. */
(() => {
  const $ = (id) => document.getElementById(id);
  const state = { mode: "replay", run: null, receipts: [], original: null, config: null, scenario: "normal", preset: "services", ownerToken: "" };

  function el(tag, text, cls) { const e = document.createElement(tag); if (text !== undefined && text !== null) e.textContent = String(text); if (cls) e.className = cls; return e; }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function short(h) { return h ? String(h).slice(0, 10) + "…" + String(h).slice(-6) : "—"; }
  function usd(n) { if (n === null || n === undefined) return "—"; return "$" + (n === 0 ? "0" : n < 0.01 ? n.toFixed(6).replace(/0+$/, "") : n.toFixed(3).replace(/0$/, "")); }
  async function api(path, opts) { const r = await fetch(path, opts); const j = await r.json(); if (!r.ok && j && !j.error) j.error = "HTTP " + r.status; return j; }
  function ownerHeaders() { const t = state.ownerToken; return t ? { "x-owner-token": t } : {}; }
  function pill(text, cls) { return el("span", text, "pill " + (cls || "")); }

  function kv(pairs) {
    const dl = el("dl", null, "kv");
    for (const [k, v] of pairs) { if (v === undefined || v === null || v === "") continue; dl.append(el("dt", k)); const dd = el("dd", null, typeof v === "string" && v.length > 40 ? "mono" : ""); if (v instanceof Node) dd.append(v); else dd.textContent = String(v); dl.append(dd); }
    return dl;
  }

  function setMode(mode) {
    state.mode = mode;
    $("mode-replay").classList.toggle("active", mode === "replay");
    $("mode-live").classList.toggle("active", mode === "live");
    $("reads").value = mode === "live" ? "live" : "replay";
    banner();
  }

  function banner() {
    const b = $("mode-banner");
    b.className = "banner " + state.mode;
    if (state.mode === "replay") b.textContent = "REPLAY MODE · subnet responses come from bundled fixtures · no subnet is called and nothing is spent · identity and discovery can still be read live (read-only)";
    else {
      const auth = state.config ? Object.entries(state.config.live_auth).map(([k, v]) => k + ": " + (v === "none" ? "no credentials" : v)).join(" · ") : "";
      b.textContent = "LIVE MODE · calls go to the real subnet services and can spend metered credit · " + auth;
    }
  }

  async function loadConfig() {
    state.config = await api("/api/config");
    const p = $("presets"); clear(p);
    for (const pr of state.config.presets) {
      const b = el("button", pr.label, pr.scenario !== "normal" ? "attack" : "");
      b.dataset.id = pr.id;
      b.onclick = () => { $("question").value = pr.question; $("ai4").value = pr.scenario === "unverified" ? "unknown-agent.ai4" : "architect.ai4"; state.scenario = pr.scenario; state.preset = pr.id; run({ explicit: true }); };
      p.append(b);
    }
    $("policy-hash").textContent = "policy SHA-256 " + state.config.policy_sha256;
    setMode(state.config.default_mode || "replay");
  }

  function renderIdentity(id) {
    const c = $("identity"); clear(c);
    const head = el("div", null, "row");
    head.append(el("strong", id.name || id.input));
    head.append(pill(id.verdict.toUpperCase().replace("_", " "), id.verdict === "valid" ? "pass" : "fail"));
    if (id.read_only) head.append(pill("READ-ONLY MODE", "warn"));
    head.append(el("span", id.source === "replay" ? "Replay" : "Live", "tag " + id.source));
    c.append(head);
    c.append(el("p", id.summary, "small"));
    const ol = el("ol", null, "steps");
    for (const s of id.steps) { const li = el("li"); li.append(pill(s.status.toUpperCase(), s.status), el("strong", s.title), el("div", s.detail, "small mono")); ol.append(li); }
    c.append(ol);
    if (id.binding) {
      c.append(el("h3", "Hotkey binding"));
      const ol2 = el("ol", null, "steps");
      for (const s of id.binding.steps) { const li = el("li"); li.append(pill(s.status.toUpperCase(), s.status), el("strong", s.title), el("div", s.detail, "small mono")); ol2.append(li); }
      c.append(ol2);
      c.append(el("p", id.binding.statement.signer_note, "small muted"));
    }
    c.append(el("p", id.source_note, "small muted"));
  }

  function renderDiscovery(d) {
    const c = $("discovery"); clear(c);
    const head = el("div", null, "row");
    head.append(el("span", d.source === "replay" ? "Replay snapshot" : "Live read", "tag " + d.source));
    head.append(el("span", d.registry_source, "small muted"));
    c.append(head);
    const t = el("table"); const tb = el("tbody");
    const hr = el("tr"); for (const h of ["Subnet", "Role", "Service document", "Publisher hotkey", "Doc SHA-256"]) hr.append(el("th", h)); const th = el("thead"); th.append(hr); t.append(th);
    for (const s of d.services) {
      const tr = el("tr");
      tr.append(el("td", "SN" + s.netuid + " " + s.name));
      tr.append(el("td", s.role));
      tr.append(el("td", s.registry_url || s.error || "—", "mono small"));
      const pk = el("td", s.publisher_hotkey || "—", "mono small");
      if (s.registry_matches_known_publisher) pk.append(el("span", "matches", "tag"));
      tr.append(pk);
      tr.append(el("td", short(s.service_doc_sha256), "mono small"));
      tb.append(tr);
    }
    t.append(tb); c.append(t);
    c.append(el("p", "4 distinct subnets: Desearch SN22 (search), Harnyx SN67 (cited research), Chutes SN64 (planning and synthesis), Soren SN84 (speech).", "small muted"));
  }

  function renderPlan(run) {
    const p = $("plan"); clear(p);
    p.append(el("div", "Planner: " + run.plan.planner, "small"));
    const ol = el("ol");
    for (const s of run.plan.steps) ol.append(el("li", "SN" + s.netuid + " " + s.op + " · " + s.purpose));
    p.append(ol);
    for (const f of run.injection_findings) p.append(el("div", "Prompt injection detected in search result " + f.source_url + " (" + f.patterns.join(", ") + "). Treated as untrusted data; any call it causes still passes the Rulebook gate.", "finding"));
    for (const n of run.notices) p.append(el("div", n, "notice"));
  }

  function renderTimeline(run) {
    const t = $("timeline"); clear(t);
    for (const c of run.timeline) {
      const box = el("div", null, "call " + c.verdict);
      const head = el("div", null, "head");
      head.append(el("span", c.verdict, "verdict v-" + c.verdict));
      head.append(el("strong", "SN" + c.netuid + " " + c.subnet));
      head.append(el("span", c.op, "mono"));
      head.append(el("span", "· " + c.purpose, "muted"));
      if (c.mode) head.append(el("span", c.mode === "replay" ? "Replay" : "Live", "tag " + c.mode));
      if (c.executed && c.ok === false) head.append(pill("CALL FAILED", "fail"));
      box.append(head);
      const pairs = [
        ["Rule", c.rule_id], ["Reason", c.reason], ["Estimate", usd(c.estimate_usd)],
        ["Executed", c.executed ? "yes" : "no · nothing was sent"],
      ];
      if (c.executed) {
        pairs.push(["Status", c.status], ["Latency", c.latency_ms + " ms" + (c.mode === "replay" ? " (illustrative)" : "")], ["Cost", usd(c.cost_usd) + (c.cost_basis ? " (" + c.cost_basis.replace("_", " ") + ")" : "")]);
        pairs.push(["Request SHA-256", c.request_sha256], ["Response SHA-256", c.response_sha256], ["Source", c.provenance]);
      }
      if (c.error) pairs.push(["Error", c.error]);
      if (c.flags && c.flags.length) pairs.push(["Flags", c.flags.join(", ")]);
      box.append(kv(pairs));
      const det = el("details"); det.append(el("summary", "Gate checks", "small"));
      const ul = el("ul", null, "small");
      for (const k of c.checks) ul.append(el("li", (k.ok ? "✓ " : "✗ ") + k.rule_id + ": " + k.detail));
      det.append(ul); box.append(det);
      if (c.verdict === "HOLD" && c.hold_id && run.holds.some((h) => h.hold_id === c.hold_id)) {
        const b = el("button", "Approve once (owner, demo)", "primary");
        b.onclick = async () => {
          b.disabled = true;
          if (state.config && state.config.owner_token_required && !state.ownerToken) { const t = prompt("Owner token for approvals:"); if (!t) { b.disabled = false; return; } state.ownerToken = t; }
          const r = await api("/api/approve", { method: "POST", headers: { "content-type": "application/json", ...ownerHeaders() }, body: JSON.stringify({ hold_id: c.hold_id, owner_confirm: true }) });
          if (r.ok) { state.run = r.run; render(r.run); await loadReceipts(); $("status").textContent = "Approved · workflow " + (r.run.workflow === "waiting_for_approval" ? "still waiting for another approval" : "resumed and completed"); } else { b.disabled = false; alert(r.error); }
        };
        box.append(b);
        box.append(el("div", "Single-use approval bound to these exact arguments: " + c.approval_binding_sha256, "small mono muted"));
      }
      t.append(box);
    }
  }

  function renderBrief(run) {
    const c = $("brief"); clear(c);
    if (!run.brief) { c.append(el("p", "No brief was produced in this run.", "muted")); return; }
    const b = run.brief;
    const w = el("div", null, "brief");
    w.append(el("h3", b.title));
    w.append(el("p", b.summary));
    if (b.key_points.length) { const ul = el("ul"); for (const k of b.key_points) ul.append(el("li", k)); w.append(ul); }
    if (b.caveats.length) { w.append(el("h3", "Caveats")); const ul = el("ul", null, "small"); for (const k of b.caveats) ul.append(el("li", k)); w.append(ul); }
    w.append(el("h3", "Sources"));
    const ol = el("ol", null, "sources small");
    for (const s of b.sources) { const li = el("li", null, s.flagged ? "flagged" : ""); const a = el("a", s.title); a.href = s.url; a.target = "_blank"; a.rel = "noopener noreferrer"; li.append(a, el("span", " · " + s.from + (s.flagged ? " · flagged: contains instruction-like text" : ""), "muted")); ol.append(li); }
    w.append(ol);
    c.append(w);
  }

  function renderAudio(run) {
    const c = $("audio"); clear(c);
    if (run.audio && run.audio.available) {
      c.append(el("div", run.audio.source + (run.audio.voice ? " · voice: " + run.audio.voice : ""), "small"));
      const a = el("audio"); a.controls = true; a.src = run.audio.url; c.append(a);
      c.append(el("p", run.audio.note, "small muted"));
    } else c.append(el("p", run.audio ? run.audio.note : "No narration in this run.", "muted"));
    const s = $("spend"); clear(s);
    s.append(el("div", "Total " + usd(run.spend.total_usd) + (run.mode === "replay" ? " (replay estimate, nothing spent)" : "")));
    const ul = el("ul", null, "small");
    for (const [k, v] of Object.entries(run.spend.by_subnet)) ul.append(el("li", k + ": " + usd(v)));
    s.append(ul);
    s.append(el("div", run.spend.bonus_note, "small"));
  }

  async function loadReceipts() {
    const only = $("only-run").checked && state.run;
    const r = await api("/api/receipts" + (only ? "?run_id=" + encodeURIComponent(state.run.run_id) : ""));
    state.receipts = r.entries;
    state.original = JSON.stringify(r.entries);
    renderReceipts();
    $("verify-result").textContent = "not verified yet"; $("verify-result").className = "pill";
    $("verify-detail").textContent = "";
  }

  function renderReceipts(badSeq) {
    const tb = $("receipts").querySelector("tbody"); clear(tb);
    for (const e of state.receipts) {
      const tr = el("tr", null, badSeq !== undefined && badSeq !== null && e.seq === badSeq ? "bad" : "");
      tr.append(el("td", e.seq), el("td", e.kind), el("td", e.netuid ? "SN" + e.netuid : "—"), el("td", e.op || "—", "mono small"),
        el("td", e.gate_verdict || "—", e.gate_verdict ? "v-" + e.gate_verdict : ""), el("td", e.rule_id || "—", "small"),
        el("td", e.outbound_request_sent === null ? "—" : e.outbound_request_sent ? "yes" : "no"), el("td", e.status ?? "—"),
        el("td", e.cost_usd_micros ? usd(e.cost_usd_micros / 1e6) : "—"), el("td", short(e.prev_hash), "mono small"), el("td", short(e.entry_hash), "mono small"));
      tr.onclick = () => { $("receipt-json").textContent = JSON.stringify(e, null, 2); $("receipt-json").parentElement.open = true; };
      tb.append(tr);
    }
    if (!$("receipt-json").textContent) $("receipt-json").textContent = JSON.stringify(state.receipts, null, 2);
  }

  async function verify() {
    const r = await api("/api/verify", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ entries: state.receipts }) });
    const p = $("verify-result");
    p.textContent = r.ok ? "PASS · " + r.entries + " entries · head " + short(r.head) : "FAIL at seq " + r.first_bad_seq;
    p.className = "pill " + (r.ok ? "pass" : "fail");
    $("verify-detail").textContent = r.problems.map((x) => "seq " + x.seq + ": " + x.problem).join(" · ");
    renderReceipts(r.ok ? null : r.first_bad_seq);
  }

  function tamper() {
    if (!state.receipts.length) return;
    const i = state.receipts.findIndex((e) => e.kind === "subnet_call");
    const idx = i >= 0 ? i : 0;
    const e = state.receipts[idx];
    if (e.cost_usd_micros) e.cost_usd_micros = e.cost_usd_micros + 1; else e.ts = e.ts.replace(/.$/, (ch) => (ch === "Z" ? "X" : "Z"));
    renderReceipts();
    verify();
  }

  function restore() { if (state.original) { state.receipts = JSON.parse(state.original); $("receipt-json").textContent = ""; renderReceipts(); verify(); } }

  function render(run) {
    $("mode-banner").className = "banner " + run.mode;
    $("mode-banner").textContent = run.mode_label + (run.mode === "live" ? "" : " Identity source: " + run.identity.source + ". Discovery source: " + run.discovery.source + ".");
    renderIdentity(run.identity);
    renderDiscovery(run.discovery);
    renderPlan(run);
    renderTimeline(run);
    renderBrief(run);
    renderAudio(run);
  }

  async function run(opts) {
    const explicit = Boolean(opts && opts.explicit);
    const btn = $("run"); btn.disabled = true; $("status").textContent = "Running…";
    const reads = $("reads").value;
    if (state.mode === "live" && !explicit) { $("status").textContent = "Live mode can spend metered credit. Click Run the desk to start a live run."; return; }
    if (state.mode === "live" && state.config && state.config.owner_token_required && !state.ownerToken) {
      const t = prompt("Owner token for live runs:");
      if (!t) { $("status").textContent = "Live run cancelled: owner token required."; return; }
      state.ownerToken = t;
    }
    const body = { question: $("question").value, ai4: $("ai4").value, mode: state.mode, scenario: state.scenario, preset: state.preset, discovery: reads, identity: reads, live_opt_in: state.mode === "live" && explicit };
    try {
      const r = await api("/api/run", { method: "POST", headers: { "content-type": "application/json", ...ownerHeaders() }, body: JSON.stringify(body) });
      if (r.error) throw new Error(r.error);
      state.run = r; $("receipt-json").textContent = ""; render(r); await loadReceipts();
      $("status").textContent = "Run " + r.run_id + " finished · " + r.timeline.length + " planned calls";
    } catch (e) { $("status").textContent = "Error: " + e.message; }
    btn.disabled = false;
  }

  $("mode-replay").onclick = () => setMode("replay");
  $("mode-live").onclick = () => setMode("live");
  $("run").onclick = () => { state.scenario = "normal"; state.preset = undefined; run({ explicit: true }); };
  $("verify").onclick = verify;
  $("tamper").onclick = tamper;
  $("restore").onclick = restore;
  $("only-run").onchange = loadReceipts;
  // Page load only auto-runs Replay. A live default never starts a paid run without a deliberate click.
  loadConfig().then(() => {
    state.scenario = "normal"; state.preset = "services";
    if (state.mode === "replay") run();
    else $("status").textContent = "Live mode is selected. Click Run the desk to start a live run.";
  });
})();
