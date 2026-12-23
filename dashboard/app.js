// NetGuard Live Dashboard & Interactive Attack Launcher.
// Plain JavaScript: REST load at start, live WebSocket updates, zero recorded pcaps.
// Security: every untrusted field uses textContent (never innerHTML) so attack payloads cannot XSS the dashboard.
"use strict";

const PROTOS = ["TCP", "UDP", "ICMP", "ARP", "OTHER"];
const PROTO_COLOURS = { TCP: "#009a4d", UDP: "#0e7490", ICMP: "#7c3aed", ARP: "#d6810c", OTHER: "#646b66" };
const MAX_FEED = 100;
const POINTS = 60;
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

const $ = (id) => document.getElementById(id);
const topo = window.NetGuardTopology;

const state = {
  tab: "launch",
  blocks: new Map(),
  scores: [],
  latencies: [],
  feed: [],
  catalog: null,
  selectedAttack: null,
  formValues: {},
  seenProtos: new Set(),
};

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}

const fmtTime = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour12: false });
const fmtNum = (n) => Number(n || 0).toLocaleString();
const hostOf = (key) => String(key || "").replace(/^(ip|mac):/, "");

async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, headers: { "X-NetGuard": "1", ...(opts.headers || {}) } });
  if (!r.ok) {
    let msg = `${r.status}`;
    try {
      const j = await r.json();
      msg = j.detail || msg;
    } catch {
      msg = `${r.status} ${await r.text()}`;
    }
    throw new Error(msg);
  }
  const type = r.headers.get("content-type") || "";
  return type.includes("json") ? r.json() : r.text();
}

function toast(text, kind = "info") {
  const t = el("div", `toast ${kind}`, text);
  $("toasts").appendChild(t);
  setTimeout(() => t.remove(), 4000);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = el("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  toast("Copied to clipboard", "ok");
}

// ---------------------------------------------------------------- Tabs
function showTab(name, push = true) {
  if (!$("tab-" + name)) name = "launch";
  state.tab = name;
  for (const b of document.querySelectorAll("[role=tab]")) {
    const on = b.dataset.tab === name;
    b.setAttribute("aria-selected", String(on));
    b.tabIndex = on ? 0 : -1;
  }
  for (const s of document.querySelectorAll(".tab")) {
    s.hidden = s.id !== "tab-" + name;
  }
  if (push) history.replaceState(null, "", "#" + name);
  if (name === "live") {
    $("live-dot").hidden = true;
    if (topo) requestAnimationFrame(() => topo.refreshLayout());
  }
  if (name === "analysis") {
    chart.resize();
    search();
  }
  if (name === "blocked") {
    refreshAcl();
    loadBlockHistory();
  }
  if (name === "dns") {
    loadDnsShield();
  }
}

document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-tab]");
  if (btn) {
    e.preventDefault();
    showTab(btn.dataset.tab);
  }
});

// ---------------------------------------------------------------- Launch Form
function renderCatalog(cat) {
  state.catalog = cat;
  const list = $("attacks");
  list.replaceChildren();
  for (const a of cat.attacks) {
    const b = el("button", "");
    b.type = "button";
    b.dataset.id = a.id;
    b.setAttribute("aria-pressed", "false");
    b.append(el("span", "", a.name), el("span", "layer", a.layer || ""));
    b.onclick = () => selectAttack(a.id);
    list.append(b);
  }
  selectAttack(cat.attacks[0].id);
}

function selectAttack(id) {
  const a = state.catalog.attacks.find((x) => x.id === id);
  if (!a) return;
  state.selectedAttack = a;
  state.formValues = {
    type: a.id,
    src_ip: a.default_src || "198.51.100.50",
  };
  if (!a.fixed_target) state.formValues.dst_ip = a.target;
  if (a.port) state.formValues.dst_port = a.port;
  state.formValues[a.knob.name] = a.knob.value;
  if (a.options) state.formValues[a.options.name] = a.options.choices[0][0];
  if (a.text) state.formValues[a.text.name] = a.text.value;

  for (const b of $("attacks").children) {
    b.setAttribute("aria-pressed", String(b.dataset.id === id));
  }
  $("what").textContent = a.what;
  $("rule").textContent = "Rule: " + a.rule;
  $("launch-err").textContent = "";
  renderLaunchFields();
}

function renderLaunchFields() {
  const a = state.selectedAttack;
  const k = a.knob;
  const wrap = $("fields");
  wrap.replaceChildren();

  // Source IP
  const fSrc = el("div", "field");
  const lSrc = el("label", "", a.id === "normal" ? "Source PC (Client)" : a.id === "arp_spoof" ? "Source PC (Insider)" : "Source address (Attacker)");
  lSrc.htmlFor = "f-src";
  const srcRow = el("div", "row");
  const srcIn = el("input");
  srcIn.id = "f-src";
  srcIn.type = "text";
  srcIn.value = state.formValues.src_ip;
  srcIn.spellcheck = false;
  srcIn.oninput = () => { state.formValues.src_ip = srcIn.value.trim(); updateLabCmd(); };

  const randBtn = el("button", "ghost", "Lab IP");
  randBtn.type = "button";
  randBtn.title = "Cycle between lab attacker IP and random external IP";
  randBtn.onclick = () => {
    const def = a.default_src || "198.51.100.50";
    srcIn.value = srcIn.value === def ? `198.51.100.${51 + Math.floor(Math.random() * 40)}` : def;
    state.formValues.src_ip = srcIn.value;
    updateLabCmd();
  };
  srcRow.append(srcIn, randBtn);
  fSrc.append(lSrc, srcRow);
  wrap.append(fSrc);

  // Target host & optional port
  const fDst = el("div", "field");
  const lDst = el("label", "", a.port ? "Target server & port" : "Target");
  fDst.append(lDst);
  if (a.fixed_target) {
    const fixedIn = el("input");
    fixedIn.type = "text";
    fixedIn.disabled = true;
    fixedIn.value = a.id === "ping_sweep"
      ? "172.16.0.0/24 (all lab hosts)"
      : `${a.target} · ${state.catalog.hosts[a.target] || "host"}`;
    fDst.append(fixedIn);
  } else {
    const dstRow = el("div", "row");
    const sel = el("select");
    sel.id = "f-dst";
    for (const [ip, label] of Object.entries(state.catalog.hosts)) {
      const opt = el("option", "", `${ip} · ${label}`);
      opt.value = ip;
      if (ip === state.formValues.dst_ip) opt.selected = true;
      sel.append(opt);
    }
    sel.onchange = () => { state.formValues.dst_ip = sel.value; updateLabCmd(); };
    dstRow.append(sel);
    if (a.port) {
      const pIn = el("input", "num");
      pIn.type = "number";
      pIn.min = "1";
      pIn.max = "65535";
      pIn.value = String(state.formValues.dst_port);
      pIn.oninput = () => { state.formValues.dst_port = Number(pIn.value); updateLabCmd(); };
      dstRow.append(pIn);
    }
    fDst.append(dstRow);
  }
  wrap.append(fDst);

  // Intensity slider + number input
  const fKnob = el("div", a.options ? "field" : "field full");
  const lKnob = el("label", "", k.label);
  lKnob.htmlFor = "f-knob";
  const kRow = el("div", "row");
  const range = el("input");
  range.id = "f-knob";
  range.type = "range";
  range.min = String(k.min);
  range.max = String(k.max);
  range.value = String(state.formValues[k.name]);
  const numIn = el("input", "num");
  numIn.type = "number";
  numIn.min = String(k.min);
  numIn.max = String(k.max);
  numIn.value = String(state.formValues[k.name]);
  const hintEl = el("span", "hint");
  const syncHint = (val) => {
    state.formValues[k.name] = Number(val);
    if (!k.limit) { hintEl.textContent = ""; return; }
    const over = Number(val) > k.limit;
    hintEl.className = over ? "hint over" : "hint";
    hintEl.textContent = over
      ? `Above the rule limit of ${k.limit}: NetGuard should detect & block.`
      : `At or under the limit of ${k.limit}: should pass without alerting.`;
  };
  range.oninput = () => { numIn.value = range.value; syncHint(range.value); updateLabCmd(); };
  numIn.oninput = () => { range.value = numIn.value; syncHint(numIn.value); updateLabCmd(); };
  kRow.append(range, numIn);
  fKnob.append(lKnob, kRow, hintEl);
  syncHint(state.formValues[k.name]);
  wrap.append(fKnob);

  // Optional dropdown (e.g., scan type)
  if (a.options) {
    const fOpt = el("div", "field");
    const lOpt = el("label", "", a.options.label);
    const sel = el("select");
    for (const [val, label] of a.options.choices) {
      const opt = el("option", "", label);
      opt.value = val;
      if (val === state.formValues[a.options.name]) opt.selected = true;
      sel.append(opt);
    }
    sel.onchange = () => { state.formValues[a.options.name] = sel.value; updateLabCmd(); };
    fOpt.append(lOpt, sel);
    wrap.append(fOpt);
  }

  // Optional payload/qname text + presets
  if (a.text) {
    const fTxt = el("div", "field full");
    const lTxt = el("label", "", a.text.label);
    const tIn = el("input");
    tIn.type = "text";
    tIn.value = state.formValues[a.text.name];
    tIn.spellcheck = false;
    tIn.placeholder = a.id === "dns_tunnel" ? "Leave empty for a random high-entropy tunnel query…" : "/path?query=…";
    tIn.oninput = () => { state.formValues[a.text.name] = tIn.value; updateLabCmd(); };
    const presets = el("div", "presets");
    for (const [label, val] of a.text.presets) {
      const pb = el("button", "", label);
      pb.type = "button";
      pb.onclick = () => { tIn.value = val; state.formValues[a.text.name] = val; updateLabCmd(); };
      presets.append(pb);
    }
    fTxt.append(lTxt, tIn, presets);
    wrap.append(fTxt);
  }

  updateLabCmd();
}

function updateLabCmd() {
  const a = state.selectedAttack;
  if (!a) return;
  $("lab-cmd").textContent = a.lab_cmd || `./lab/attack.sh ${a.id}`;
}

$("launch-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("launch-err").textContent = "";
  const src = String(state.formValues.src_ip || "").trim();
  if (src && !IPV4.test(src)) {
    $("launch-err").textContent = `"${src}" is not a valid IPv4 address (e.g. 198.51.100.50).`;
    return;
  }
  const goBtn = $("go");
  goBtn.disabled = true;
  goBtn.textContent = "Launching…";
  try {
    const res = await api("/api/launch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(state.formValues),
    });
    showTab("live");
    onLaunchBanner(res);
    toast(`Streaming live ${state.selectedAttack.name} packets`, "info");
  } catch (err) {
    $("launch-err").textContent = err.message;
  } finally {
    goBtn.disabled = false;
    goBtn.textContent = "Launch and watch";
  }
});

function onLaunchBanner(meta) {
  const a = state.catalog && state.catalog.attacks.find((x) => x.id === meta.type);
  const name = a ? a.name : meta.type;
  $("live-title").textContent = name;
  $("live-sub").textContent = `${meta.src_ip} → Host Router → ${meta.dst_ip}${meta.dst_port ? ":" + meta.dst_port : ""}`;
  setLiveState("streaming live", "run");
  updateStages({ capturing: true });
}

function setLiveState(text, cls) {
  const s = $("live-state");
  s.textContent = text;
  s.className = "tag " + (cls || "");
}

function updateStages(opts = {}) {
  const items = $("stages").children;
  if (!items || items.length < 5) return;
  if (opts.capturing) items[0].className = "on";
  if (state.seenProtos.size > 0) {
    items[1].className = "on";
    $("st-separate").textContent = [...state.seenProtos].join(", ");
  }
  if (opts.alertsCount > 0) {
    items[2].className = "hit";
    $("st-analyse").textContent = `${fmtNum(opts.alertsCount)} alert${opts.alertsCount === 1 ? "" : "s"}`;
  }
  if (opts.topRisk !== undefined) {
    items[3].className = opts.topRisk >= 70 ? "stop" : opts.topRisk >= 35 ? "hit" : opts.topRisk > 0 ? "on" : "";
    $("st-score").textContent = `risk ${opts.topRisk} / 100`;
  }
  if (opts.blockedCount !== undefined) {
    items[4].className = opts.blockedCount > 0 ? "stop" : "";
    $("st-respond").textContent = `${opts.blockedCount} blocked`;
  }
}

// ---------------------------------------------------------------- Traffic Chart
const chart = new Chart($("traffic"), {
  type: "line",
  data: {
    labels: Array(POINTS).fill(""),
    datasets: PROTOS.map((p) => ({
      label: p, data: Array(POINTS).fill(0), borderColor: PROTO_COLOURS[p],
      backgroundColor: PROTO_COLOURS[p] + "22", borderWidth: 2, pointRadius: 0, tension: 0.3, fill: false,
    })),
  },
  options: {
    animation: false, responsive: true, maintainAspectRatio: false,
    interaction: { mode: "index", intersect: false },
    scales: {
      x: { ticks: { color: "#646b66", maxTicksLimit: 7 }, grid: { color: "#dce6de" } },
      y: { beginAtZero: true, ticks: { color: "#646b66" }, grid: { color: "#dce6de" } },
    },
    plugins: { legend: { labels: { color: "#262d28", boxWidth: 12 } } },
  },
});

function pushTraffic(row) {
  chart.data.labels.push(fmtTime(row.ts));
  chart.data.labels.shift();
  chart.data.datasets.forEach((ds) => {
    const v = row.counts[ds.label] || 0;
    if (v > 0) state.seenProtos.add(ds.label);
    ds.data.push(v);
    ds.data.shift();
  });
  chart.update("none");
  $("k-pps").textContent = fmtNum(row.packets);
}

// ---------------------------------------------------------------- Alerts
function alertRow(a, flash) {
  const li = el("li", flash ? "flash" : "");
  const top = el("div", "feed-row");
  top.append(
    el("span", `tag ${a.severity}`, a.severity),
    el("strong", "", a.attack),
    el("span", "mono", `${a.src_ip || a.src_mac || "?"} → ${a.dst_ip || "?"}`),
    el("span", "mono", fmtTime(a.ts)),
  );
  top.lastChild.style.marginLeft = "auto";
  top.lastChild.style.color = "var(--subtle)";

  const mid = el("div", "feed-ev", a.evidence);
  const bottom = el("div", "feed-meta");
  bottom.append(
    el("span", "", `Risk ${a.risk_score}`),
    el("span", a.action.startsWith("BLOCKED") ? "tag blocked" : "", a.action),
    el("span", "", a.layer),
  );
  if (a.cisco_acl) {
    const b = el("button", "ghost", "Copy ACL");
    b.type = "button";
    b.style.marginLeft = "auto";
    b.style.height = "26px";
    b.style.fontSize = "12px";
    b.onclick = () => copyText(a.cisco_acl);
    bottom.append(b);
  }
  li.append(top, mid, bottom);
  return li;
}

function filterFeed() {
  const query = $("feed-query").value.trim().toLowerCase();
  const severity = $("feed-severity").value;
  let visible = 0;
  for (const { alert, row } of state.feed) {
    const searchable = [alert.attack, alert.src_ip, alert.src_mac, alert.dst_ip, alert.evidence].join(" ").toLowerCase();
    row.hidden = Boolean((severity && alert.severity !== severity) || !searchable.includes(query));
    if (!row.hidden) visible++;
  }
  const total = state.feed.length;
  $("feed-count").textContent = `${visible} of ${total} alerts`;
  $("feed-empty").hidden = visible > 0;
  $("feed-empty").textContent = total ? "No live alerts match these filters." : "Waiting for live alerts…";
}

function clearFeed() {
  state.feed = [];
  $("feed").replaceChildren();
  filterFeed();
}

function addAlert(a, live) {
  const row = alertRow(a, live);
  state.feed.unshift({ alert: a, row });
  $("feed").prepend(row);
  if (state.feed.length > MAX_FEED) state.feed.pop().row.remove();
  if (live) {
    filterFeed();
    setLiveState(a.action.startsWith("BLOCKED") ? "blocked at router" : "alert raised", a.action.startsWith("BLOCKED") ? "blocked" : "alert");
    const latency = Date.now() / 1000 - a.ts;
    if (latency >= 0 && latency < 60) {
      state.latencies.push(latency);
      if (state.latencies.length > 50) state.latencies.shift();
      const avg = state.latencies.reduce((x, y) => x + y, 0) / state.latencies.length;
      $("k-latency").textContent = `${(latency * 1000).toFixed(0)} ms (avg ${(avg * 1000).toFixed(0)} ms)`;
    }
  }
}

// ---------------------------------------------------------------- Risk Scores & Blocks
function renderScores(scores) {
  state.scores = scores || [];
  const ul = $("scores");
  ul.replaceChildren();
  $("scores-empty").hidden = state.scores.length > 0;
  const top = state.scores[0];
  $("k-risk-who").textContent = top ? `top risk ${top.score} (${hostOf(top.key)})` : "highest risk 0";
  updateStages({ topRisk: top ? top.score : 0 });

  for (const s of state.scores.slice(0, 8)) {
    const li = el("li");
    const row = el("div", "score-top");
    row.append(el("span", "mono", hostOf(s.key)), el("span", "", `${s.score} · ${s.last_attack}`));
    const track = el("div", "score-track");
    const fill = el("div", `score-fill ${s.score >= 70 ? "high" : s.score >= 35 ? "mid" : "low"}`);
    fill.style.width = `${Math.min(100, s.score)}%`;
    track.append(fill);
    li.append(row, track);
    ul.append(li);
  }
}

async function doUnblock(key) {
  try {
    await api(`/api/blocks/${encodeURIComponent(key)}/unblock`, { method: "POST" });
  } catch (e) {
    toast(`Unblock failed: ${e.message}`, "err");
  }
}

function renderBlocks() {
  const list = [...state.blocks.values()].sort((a, b) => b.blocked_at - a.blocked_at);
  $("k-blocked").textContent = String(list.length);
  $("blocked-count").textContent = String(list.length);
  $("blocked-count").hidden = list.length === 0;
  updateStages({ blockedCount: list.length });

  const renderInto = (tbodyId, emptyId, compact) => {
    const tbody = $(tbodyId);
    tbody.replaceChildren();
    $(emptyId).hidden = list.length > 0;
    for (const b of list) {
      const tr = el("tr");
      const host = el("td", "mono");
      host.append(el("div", "", b.value));
      if (!compact) host.append(el("small", "", b.kind.toUpperCase()));
      const left = Math.max(0, Math.round(b.expires_at - Date.now() / 1000));
      const timeStr = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;

      const actions = el("td");
      const ub = el("button", "ghost", "Unblock");
      ub.type = "button";
      ub.style.height = "28px";
      ub.style.fontSize = "12px";
      ub.onclick = () => doUnblock(b.key);
      actions.append(ub);
      if (!compact && b.cisco_acl) {
        const cp = el("button", "ghost", "Copy ACL");
        cp.type = "button";
        cp.style.height = "28px";
        cp.style.fontSize = "12px";
        cp.style.marginLeft = "6px";
        cp.onclick = () => copyText(b.cisco_acl);
        actions.append(cp);
      }
      tr.append(host, el("td", "", b.reason), el("td", "mono", timeStr), actions);
      tbody.append(tr);
    }
  };
  renderInto("blocks", "blocks-empty", false);
  renderInto("blocks-mini", "blocks-mini-empty", true);
}

async function refreshAcl() {
  try { $("acl").textContent = await api("/api/acl"); } catch { /* server restarting */ }
}

function downloadAcl() {
  const text = $("acl").textContent || "";
  const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "netguard-acl.txt";
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

async function submitManualBlock(ev) {
  ev.preventDefault();
  const raw = $("manual-block-key").value.trim();
  if (!raw) return;
  let key = raw;
  if (!raw.startsWith("ip:") && !raw.startsWith("mac:")) {
    key = raw.includes(":") ? `mac:${raw}` : `ip:${raw}`;
  }
  const reason = $("manual-block-reason").value.trim() || "Manual block";
  const ttl = Number($("manual-block-ttl").value) || 600;
  try {
    await api("/api/blocks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key, reason, ttl_seconds: ttl }),
    });
    $("manual-block-key").value = "";
    $("manual-block-reason").value = "";
  } catch (e) {
    toast(`Block refused: ${e.message}`, "err");
  }
}

async function loadBlockHistory() {
  try {
    const rows = await api("/api/blocks/history?limit=100");
    const tbody = $("block-history");
    tbody.replaceChildren();
    $("block-history-empty").hidden = rows.length > 0;
    $("block-history-count").textContent = `${rows.length} record${rows.length === 1 ? "" : "s"}`;
    for (const row of rows) {
      const tr = el("tr");
      const statusTd = el("td");
      if (row.unblocked_at) {
        const by = row.unblocked_by || "timer";
        statusTd.append(el("span", "tag LOW", `Unblocked (${by}) ${fmtTime(row.unblocked_at)}`));
      } else {
        statusTd.append(el("span", "tag blocked", "Active"));
      }
      tr.append(
        el("td", "mono", new Date(row.blocked_at * 1000).toLocaleString([], { hour12: false })),
        el("td", "mono", hostOf(row.block_key)),
        el("td", "", row.reason || "–"),
        statusTd,
      );
      tbody.append(tr);
    }
  } catch { /* database may be offline */ }
}

async function loadRules() {
  try {
    const rules = await api("/api/rules");
    const tbody = $("rules-table");
    tbody.replaceChildren();
    for (const r of rules) {
      const tr = el("tr");
      const sevTd = el("td");
      sevTd.append(el("span", `tag ${r.severity}`, r.severity));
      const params = Object.entries(r.params || {}).map(([k, v]) => `${k}=${v}`).join(", ");
      tr.append(
        el("td", "", r.attack),
        el("td", "mono", r.layer),
        sevTd,
        el("td", "mono", `${r.cooldown_s}s`),
        el("td", "mono", params || "–"),
      );
      tbody.append(tr);
    }
  } catch { /* ignore */ }
}

// ---------------------------------------------------------------- History Search
let historyRequest = 0;
async function search(ev) {
  if (ev) ev.preventDefault();
  const req = ++historyRequest;
  $("hist-count").textContent = "Searching…";
  const f = new FormData($("search"));
  const q = new URLSearchParams({ limit: "500" });
  for (const k of ["attack", "ip", "severity"]) if (f.get(k)) q.set(k, f.get(k));
  if (f.get("minutes")) q.set("since", String(Date.now() / 1000 - Number(f.get("minutes")) * 60));
  try {
    const rows = await api(`/api/alerts?${q}`);
    if (req !== historyRequest) return;
    const tbody = $("history");
    tbody.replaceChildren();
    for (const a of rows) {
      const tr = el("tr");
      tr.title = a.evidence;
      const sevTd = el("td");
      sevTd.append(el("span", `tag ${a.severity}`, a.severity));
      tr.append(
        el("td", "mono", new Date(a.ts * 1000).toLocaleString([], { hour12: false })),
        el("td", "", a.attack),
        sevTd,
        el("td", "mono", a.src_ip || a.src_mac || "–"),
        el("td", "mono", a.dst_ip || "–"),
        el("td", "mono", a.risk_score),
        el("td", "", a.action),
      );
      tbody.append(tr);
    }
    $("hist-count").textContent = `${rows.length} alert${rows.length === 1 ? "" : "s"}`;
  } catch (e) {
    if (req !== historyRequest) return;
    $("history").replaceChildren();
    $("hist-count").textContent = `Search failed: ${e.message}`;
  }
}

// ---------------------------------------------------------------- Stats
function renderStats(s) {
  $("k-packets").textContent = fmtNum(s.packets);
  $("k-alerts").textContent = fmtNum(s.alerts);
  $("k-drops").textContent = `capture drops ${fmtNum(s.capture_dropped || 0)}`;
  $("k-mode").textContent = `mode: ${s.mode}`;
  $("fw-pill").textContent = `firewall: ${s.firewall}`;
  $("db").textContent = `db: ${s.database}`;
  const u = s.uptime_s || 0;
  $("uptime").textContent = `up ${Math.floor(u / 3600)}h ${Math.floor((u % 3600) / 60)}m ${u % 60}s`;
  $("st-capture").textContent = `${fmtNum(s.packets)} packets`;
  const sup = s.hits_from_blocked || 0;
  $("blocked-suppressed").textContent = `${fmtNum(sup)} suppressed hit${sup === 1 ? "" : "s"}`;
  updateStages({ capturing: s.packets > 0, alertsCount: s.alerts, blockedCount: s.blocked });
}

// ---------------------------------------------------------------- WebSocket
let retry = 1000;
let blockFetchSeq = 0;

function connect() {
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
  ws.onopen = () => {
    retry = 1000;
    $("conn").textContent = "live";
    $("conn").className = "status ok";
    loadInitial();
  };
  ws.onclose = () => {
    $("conn").textContent = "reconnecting…";
    $("conn").className = "status bad";
    setTimeout(connect, retry);
    retry = Math.min(retry * 2, 10000);
  };
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    const d = msg.data;
    switch (msg.type) {
      case "hello":
        renderStats(d.stats);
        if (topo) topo.onStats(d.stats);
        break;
      case "launch":
        onLaunchBanner(d);
        if (state.tab !== "live") $("live-dot").hidden = false;
        break;
      case "flows":
        if (d.items && d.items.length) {
          for (const f of d.items) if (f.proto) state.seenProtos.add(f.proto);
          updateStages({ capturing: true });
          if (state.tab !== "live") $("live-dot").hidden = false;
        }
        if (topo) topo.onFlows(d);
        break;
      case "alert":
        addAlert(d, true);
        if (topo) topo.onAlert(d);
        break;
      case "dns":
        if (d && d.result) renderDnsResult(d.result);
        loadDnsShield();
        break;
      case "block": {
        const seq = ++blockFetchSeq;
        api("/api/blocks").then((list) => {
          if (seq !== blockFetchSeq) return;
          state.blocks = new Map(list.map((b) => [b.key, b]));
          renderBlocks();
          if (topo) topo.onBlocks(state.blocks);
        }).catch(() => {});
        toast(`Blocked ${d.value}: ${d.reason}`, "block");
        refreshAcl();
        loadBlockHistory();
        break;
      }
      case "unblock":
        blockFetchSeq++;
        state.blocks.delete(d.key);
        renderBlocks();
        refreshAcl();
        loadBlockHistory();
        if (topo) topo.onBlocks(state.blocks);
        toast(`Unblocked ${hostOf(d.key)} (${d.by})`, "ok");
        break;
      case "tick":
        pushTraffic(d.traffic);
        renderScores(d.scores);
        renderStats(d.stats);
        renderBlocks();
        if (topo) {
          topo.onScores(d.scores);
          topo.onStats(d.stats);
          topo.onBlocks(state.blocks);
          topo.onNodeStats(d.nodes || {});
        }
        break;
      case "reset":
        blockFetchSeq++;
        state.blocks.clear();
        state.seenProtos.clear();
        clearFeed();
        renderBlocks();
        renderScores([]);
        refreshAcl();
        loadBlockHistory();
        $("live-title").textContent = "Listening for live packets";
        $("live-sub").textContent = "Host Router · NetGuard IDPS";
        setLiveState("idle", "");
        $("st-separate").textContent = "Host Router";
        $("st-analyse").textContent = "9 rules active";
        for (const li of $("stages").children) li.className = "";
        if (topo) topo.onReset();
        toast("NetGuard state reset", "info");
        break;
    }
  };
}

function renderDnsResult(result) {
  const box = $("dns-result");
  box.replaceChildren();
  const card = el("div", "dns-result-card");
  card.appendChild(el("h3", "", `${result.status.toUpperCase()} · ${result.domain}`));
  const risk = el("div", "dns-risk");
  risk.appendChild(el("b", "", String(result.risk_score)));
  risk.appendChild(el("span", "", "risk score / 100"));
  card.appendChild(risk);
  card.appendChild(el("p", "", `Prevention: ${result.prevention_action}`));
  card.appendChild(el("p", "", `Recommended: ${result.recommended_action}`));
  if (result.reasons && result.reasons.length) {
    const ul = el("ul", "dns-reasons");
    result.reasons.forEach((reason) => ul.appendChild(el("li", "", reason)));
    card.appendChild(ul);
  }
  if (result.simulated) card.appendChild(el("p", "tag alert", "SIMULATED"));
  box.appendChild(card);

  const tbody = $("dns-resolvers");
  tbody.replaceChildren();
  (result.resolvers || []).forEach((r) => {
    const tr = document.createElement("tr");
    const values = [
      r.name,
      (r.addresses || []).join(", ") || "—",
      (r.cnames || []).join(", ") || "—",
      r.ttl == null ? "—" : String(r.ttl),
      r.error ? `ERROR: ${r.error}` : r.rcode,
      `${r.response_time_ms} ms`,
      r.dnssec,
    ];
    values.forEach((value) => tr.appendChild(el("td", "", value)));
    tbody.appendChild(tr);
  });
  $("dns-result-status").textContent = result.status;
  $("dns-result-status").className = `tag ${result.status === "normal" ? "ok" : "alert"}`;
}

async function loadDnsShield() {
  try {
    const [summary, history] = await Promise.all([
      api("/api/dns/summary"),
      api("/api/dns/history?limit=100"),
    ]);
    $("dns-total").textContent = fmtNum(summary.totals.checks);
    $("dns-normal").textContent = fmtNum(summary.totals.normal);
    $("dns-suspicious").textContent = fmtNum(summary.totals.suspicious);
    $("dns-blocked").textContent = fmtNum(summary.totals.blocked);
    $("dns-enabled").checked = summary.enabled;
    $("dns-trusted").value = summary.trusted_resolver;

    const tbody = $("dns-history");
    tbody.replaceChildren();
    history.forEach((item) => {
      const details = item.details || item;
      const tr = document.createElement("tr");
      const ts = item.ts || details.timestamp || 0;
      const values = [
        ts ? fmtTime(ts) : "—",
        item.domain || details.domain,
        item.detection_status || details.status,
        item.risk_score || details.risk_score || 0,
        item.resolver || (details.resolvers || []).map((r) => r.name).join(", "),
        item.prevention_action || details.prevention_action,
        item.simulated || details.simulated ? "SIMULATED" : "REAL",
      ];
      values.forEach((value) => tr.appendChild(el("td", "", value)));
      tbody.appendChild(tr);
    });
    $("dns-history-empty").hidden = history.length > 0;
  } catch (e) {
    $("dns-error").textContent = e.message;
  }
}

async function loadInitial() {
  try {
    const [alerts, blocks, scores, traffic, topology, cat] = await Promise.all([
      api("/api/alerts?limit=50"),
      api("/api/blocks"),
      api("/api/scores"),
      api(`/api/traffic?seconds=${POINTS}`),
      api("/api/topology").catch(() => null),
      state.catalog ? Promise.resolve(state.catalog) : api("/api/catalog").catch(() => null),
    ]);
    if (cat && !state.catalog) renderCatalog(cat);
    clearFeed();
    alerts.slice().reverse().forEach((a) => addAlert(a, false));
    filterFeed();
    state.blocks = new Map(blocks.map((b) => [b.key, b]));
    renderBlocks();
    renderScores(scores);
    chart.data.labels = Array(POINTS).fill("");
    chart.data.datasets.forEach((ds) => { ds.data = Array(POINTS).fill(0); });
    traffic.forEach(pushTraffic);
    if (topo) {
      if (topology) topo.init(topology);
      topo.onBlocks(state.blocks);
      topo.onScores(scores);
    }
    refreshAcl();
    loadBlockHistory();
    loadDnsShield();
    loadRules();
    search();
  } catch (e) {
    console.error("initial load failed", e);
  }
}

if (topo) {
  topo.mount({ onUnblock: doUnblock });
}

$("search").addEventListener("submit", search);
$("manual-block-form").addEventListener("submit", submitManualBlock);
$("copy-acl").onclick = () => copyText($("acl").textContent);
$("download-acl").onclick = downloadAcl;
$("refresh-block-history").onclick = loadBlockHistory;
$("copy-lab-cmd").onclick = () => copyText($("lab-cmd").textContent);
$("clear-feed").onclick = clearFeed;
$("feed-query").addEventListener("input", filterFeed);
$("feed-severity").addEventListener("change", filterFeed);
$("reset-btn").onclick = async () => {
  try { await api("/api/reset", { method: "POST" }); }
  catch (e) { toast(`Reset failed: ${e.message}`, "err"); }
};

$("dns-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("dns-error").textContent = "";
  $("dns-check").disabled = true;
  try {
    const result = await api("/api/dns/check", {
      method: "POST",
      body: JSON.stringify({
        domain: $("dns-domain").value,
        resolver: $("dns-resolver").value,
        timeout: 3,
      }),
      headers: { "Content-Type": "application/json" },
    });
    renderDnsResult(result);
    await loadDnsShield();
  } catch (err) {
    $("dns-error").textContent = err.message;
  } finally {
    $("dns-check").disabled = false;
  }
});

$("dns-simulate").addEventListener("click", async () => {
  $("dns-error").textContent = "";
  try {
    const result = await api("/api/dns/simulate", {
      method: "POST",
      body: JSON.stringify({ domain: $("dns-domain").value || "example.com", kind: "conflict" }),
      headers: { "Content-Type": "application/json" },
    });
    renderDnsResult(result);
    await loadDnsShield();
  } catch (err) {
    $("dns-error").textContent = err.message;
  }
});

$("dns-enabled").addEventListener("change", saveDnsSettings);
$("dns-trusted").addEventListener("change", saveDnsSettings);

async function saveDnsSettings() {
  try {
    await api("/api/dns/settings", {
      method: "POST",
      body: JSON.stringify({
        enabled: $("dns-enabled").checked,
        trusted_resolver: $("dns-trusted").value,
      }),
      headers: { "Content-Type": "application/json" },
    });
  } catch (err) {
    $("dns-error").textContent = err.message;
  }
}

$("dns-clear").addEventListener("click", async () => {
  if (!window.confirm("Clear DNS Shield incident history?")) return;
  try {
    await api("/api/dns/history/clear", { method: "POST" });
    await loadDnsShield();
  } catch (err) {
    $("dns-error").textContent = err.message;
  }
});

const initialHash = location.hash.replace(/^#/, "");
if (initialHash && $("tab-" + initialHash)) showTab(initialHash, false);
filterFeed();
connect();
