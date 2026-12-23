// NetGuard attack lab. Plain JavaScript, no libraries.
// Data: /api/catalog once, /api/state every 2 s, /api/analysis while its tabs are open, /api/attack on launch.
"use strict";

const $ = (id) => document.getElementById(id);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const NUM = new Intl.NumberFormat();
const num = (n) => NUM.format(Number(n || 0));
const cssCache = new Map();
const css = (name) => {  // colour tokens for the canvas; read once, they never change
  if (!cssCache.has(name)) cssCache.set(name, getComputedStyle(document.documentElement).getPropertyValue(name).trim());
  return cssCache.get(name);
};
const PROTO = { TCP: "--tcp", UDP: "--udp", ICMP: "--icmp", ARP: "--arp", OTHER: "--oth" };
const REDUCED = matchMedia("(prefers-reduced-motion: reduce)").matches;
const topo = window.NetGuardTopology;
const LAB_IPS = new Set(["198.51.100.50", "172.16.0.10", "172.16.0.20", "172.16.0.66", "172.16.0.67", "172.16.0.68"]);
const SWEEP_TARGETS = ["172.16.0.66", "172.16.0.67", "172.16.0.68", "172.16.0.10", "172.16.0.20"];

function mapCloudIpToNode(ip) {
  if (!ip) return "ext-other";
  if (ip === "198.51.100.1" || ip === "172.16.0.1" || ip === "172.16.0.65") return "router";
  if (LAB_IPS.has(ip)) return ip;
  if (ip.startsWith("172.16.0.")) {
    const last = Number(ip.split(".")[3]);
    if (last >= 64 && last <= 79) return "dmz-other";
    if (last >= 0 && last <= 63) return "office-other";
  }
  return "ext-other";
}

function zoneOfNode(id) {
  if (id === "198.51.100.50" || id === "ext-other") return "inet";
  if (id === "172.16.0.10" || id === "172.16.0.20" || id === "office-other") return "office";
  if (id === "172.16.0.66" || id === "172.16.0.67" || id === "172.16.0.68" || id === "dmz-other") return "dmz";
  return "router";
}

function emitCloudTopologyFlows(r, bucketIdx, bucket, a) {
  if (!topo) return;
  const items = [];
  const srcIp = r.src_ip || (r.type === "arp_spoof" ? "172.16.0.20" : r.type === "normal" ? "172.16.0.10" : "198.51.100.50");
  const srcNode = mapCloudIpToNode(srcIp);
  const srcZone = zoneOfNode(srcNode);
  const lastStep = a.shown > 0 ? r.steps[a.shown - 1] : null;
  const attackLabel = lastStep ? lastStep.attack : (r.type === "normal" ? null : attackName(r.type));

  const targetFor = (proto) => {
    if (r.type === "normal") return proto === "UDP" ? "172.16.0.68" : "172.16.0.66";
    if (r.type === "ping_sweep") return SWEEP_TARGETS[bucketIdx % SWEEP_TARGETS.length];
    if (r.type === "arp_spoof") return "172.16.0.10";
    return r.dst_ip || "172.16.0.66";
  };

  const nodeCounts = {};
  const bump = (id, k, n) => {
    if (!nodeCounts[id]) nodeCounts[id] = { tx: 0, rx: 0, dropped: 0 };
    nodeCounts[id][k] += n;
  };

  for (const [proto, count] of Object.entries(bucket.a || {})) {
    if (!count) continue;
    const dstIp = targetFor(proto);
    const dstNode = mapCloudIpToNode(dstIp);
    const dstZone = zoneOfNode(dstNode);
    const verdict = a.shown > 0 && r.type !== "normal" ? "alert" : "normal";
    const hop = (srcNode !== "router" && dstNode !== "router" && srcZone === dstZone) ? "intra"
      : dstNode === "router" ? "to-router"
      : srcNode === "router" ? "from-router"
      : "routed";
    items.push({
      src: srcNode, dst: dstNode, src_ip: srcIp, dst_ip: dstIp,
      proto, dport: r.dst_port || (proto === "UDP" ? 53 : proto === "TCP" ? 80 : null),
      count, bytes: count * 64, verdict, hop, attack: verdict === "alert" ? attackLabel : null,
    });
    bump(srcNode, "tx", count);
    bump(dstNode, "rx", count);
    if (hop === "routed") { bump("router", "tx", count); bump("router", "rx", count); }
  }

  if (bucket.d > 0) {
    const proto = a.protos[0] || "TCP";
    const dstIp = targetFor(proto);
    const dstNode = mapCloudIpToNode(dstIp);
    const dstZone = zoneOfNode(dstNode);
    const isIntraArp = r.type === "arp_spoof" && srcZone === dstZone;
    const hop = isIntraArp ? "intra" : "to-router";
    items.push({
      src: srcNode, dst: dstNode, src_ip: srcIp, dst_ip: dstIp,
      proto: isIntraArp ? "ARP" : proto, dport: r.dst_port || null,
      count: bucket.d, bytes: bucket.d * 60, verdict: "blocked", hop, attack: attackLabel,
    });
    bump(srcNode, "tx", bucket.d);
    bump(srcNode, "dropped", bucket.d);
    if (!isIntraArp) bump("router", "dropped", bucket.d);
  }

  if (items.length) topo.onFlows({ items, nodes: nodeCounts });
}

let catalog = null;
let current = null;      // selected attack spec
let values = {};         // form values of the selected attack
let clockSkew = 0;       // server time minus browser time, for block countdowns
let tab = "launch";
let knownRun = null;     // id of the newest launch this page has already shown
let lastRun = null;      // the launch in the replay panel
let sending = false;     // a launch from this page is on its way; do not replay it twice

async function api(path, body, extraHeaders = {}) {
  let res;
  try {
    res = await fetch(path, body === undefined ? { cache: "no-store" } : {
      method: "POST", headers: { "Content-Type": "application/json", ...extraHeaders },
      body: JSON.stringify(body) });
  } catch {
    throw new Error("Can't reach the server. Check your connection and try again.");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(typeof data.detail === "string" ? data.detail : `The server answered ${res.status}. Try again in a moment.`);
  return data;
}

// Destructive actions need the deployment admin token. It is asked for each time and
// never stored in the page, local storage, or a cookie; public launches need no token.
async function adminApi(path, body) {
  const token = prompt("Lab admin token (reset/unblock only):");
  if (!token) throw new Error("Admin action cancelled.");
  return api(path, body, { "X-NetGuard-Admin-Token": token });
}

const randomIp = () => `203.0.113.${2 + Math.floor(Math.random() * 253)}`;
const RTF = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
const ago = (ts) => {  // minute steps on purpose: the text then only changes once a minute
  const m = Math.floor(Math.max(0, Date.now() / 1000 + clockSkew - ts) / 60);
  return m < 60 ? RTF.format(-m, "minute") : RTF.format(-Math.floor(m / 60), "hour");
};
const TIME = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
const clock = (ts) => TIME.format(new Date(ts * 1000));
const now = () => Date.now() / 1000 + clockSkew;

// Replace a panel only when its content changed. Re-rendering every 2 s would otherwise throw
// away keyboard focus (e.g. on an Unblock button) and restart screen-reader reading.
function setHTML(id, html) {
  const el = $(id);
  if (el._html === html) return;
  el._html = html;
  const focused = document.activeElement && el.contains(document.activeElement) ? document.activeElement : null;
  const key = focused && (focused.dataset.run || focused.dataset.unblock);
  el.innerHTML = html;
  if (key) { const again = el.querySelector(`[data-run="${CSS.escape(key)}"],[data-unblock="${CSS.escape(key)}"]`); if (again) again.focus(); }
}

// view.panel = html  is  setHTML("panel", html)
const view = new Proxy({}, { set(_, id, html) { setHTML(id, html); return true; } });

// Block countdowns tick in place every second instead of re-rendering their panel.
const countdown = (expires) => `<span class="cd" data-exp="${expires}"></span>`;
function tickCountdowns() {
  for (const el of document.querySelectorAll(".cd")) {
    const s = Math.max(0, Math.round(Number(el.dataset.exp) - now()));
    el.textContent = `${left(s)} left`;
  }
}

let toastTimer = 0;
function toast(message) {
  const el = $("toast");
  el.textContent = message; el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.hidden = true), 5000);
}
const who = (key) => String(key || "").replace(/^(ip|mac):/, "");
const left = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
const attackName = (id) => (catalog.attacks.find((a) => a.id === id) || {}).name || id;

// ------------------------------------------------------------ tabs

function show(name, push = true) {
  if (!$("tab-" + name)) name = "launch";
  tab = name;
  for (const b of document.querySelectorAll("[role=tab]")) {
    b.setAttribute("aria-selected", b.dataset.tab === name);
    b.tabIndex = b.dataset.tab === name ? 0 : -1;
  }
  for (const s of document.querySelectorAll(".tab")) s.hidden = s.id !== "tab-" + name;
  if (push) history.replaceState(null, "", "#" + name);
  if (name === "live") {
    $("live-dot").hidden = true;
    if (topo) requestAnimationFrame(() => topo.refreshLayout());
  }
  if (name === "analysis" || name === "blocked") refreshAnalysis();
  window.scrollTo({ top: 0 });
}
document.addEventListener("click", (e) => {
  const t = e.target.closest("[data-tab],[data-goto]");
  if (t) { e.preventDefault(); show(t.dataset.tab || t.dataset.goto); }
});
document.querySelector(".brand").addEventListener("click", (e) => { e.preventDefault(); show("launch"); });
document.querySelector("[role=tablist]").addEventListener("keydown", (e) => {  // ARIA tabs pattern
  const tabs = [...document.querySelectorAll("[role=tab]")];
  const i = tabs.indexOf(document.activeElement);
  if (i < 0) return;
  const to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
  if (to === undefined) return;
  e.preventDefault();
  const t = tabs[(to + tabs.length) % tabs.length];
  show(t.dataset.tab); t.focus();
});

// ------------------------------------------------------------ launch form

function selectAttack(id) {
  current = catalog.attacks.find((a) => a.id === id);
  values = { type: id, src_ip: id === "arp_spoof" ? "172.16.0.20" : id === "normal" ? "172.16.0.10" : randomIp() };
  if (!current.fixed_target) values.dst_ip = current.target;
  if (current.port) values.dst_port = current.port;
  values[current.knob.name] = current.knob.value;
  if (current.options) values[current.options.name] = current.options.choices[0][0];
  if (current.text) values[current.text.name] = current.text.value;
  for (const b of $("attacks").children) b.setAttribute("aria-pressed", b.dataset.id === id);
  $("what").textContent = current.what;
  $("rule").textContent = "Rule: " + current.rule;
  $("err").textContent = "";
  renderFields();
}

function renderFields() {
  const a = current, k = a.knob, f = [];
  f.push(`<div class="field"><label for="f-src">Source address (the attacker)</label><div class="row">
    <input id="f-src" name="src_ip" type="text" data-name="src_ip" value="${esc(values.src_ip)}" spellcheck="false" inputmode="decimal"
      autocomplete="off" translate="no" aria-describedby="f-src-err" placeholder="e.g. 203.0.113.9…">
    <button type="button" class="ghost" id="f-rand">Random</button></div><span id="f-src-err" class="field-err" aria-live="polite"></span></div>`);
  if (a.fixed_target) {
    f.push(`<div class="field"><label>Target</label><input type="text" value="${esc(a.id === "ping_sweep" ? "172.16.0.0/24, one ping per host" : a.target + " (" + (catalog.hosts[a.target] || "host") + ")")}" disabled></div>`);
  } else {
    const opts = Object.entries(catalog.hosts).filter(([ip]) => ip !== "172.16.0.1")
      .map(([ip, name]) => `<option value="${ip}" ${ip === values.dst_ip ? "selected" : ""}>${ip} · ${esc(name)}</option>`).join("");
    f.push(`<div class="field"><label for="f-dst">Target${a.port ? " and port" : ""}</label><div class="row">
      <select id="f-dst" name="dst_ip" data-name="dst_ip">${opts}</select>
      ${a.port ? `<input class="num" name="dst_port" type="number" min="1" max="65535" data-name="dst_port" value="${values.dst_port}" aria-label="Target port">` : ""}</div></div>`);
  }
  f.push(`<div class="field${a.options ? "" : " full"}"><label for="f-knob">${esc(k.label)}</label><div class="row">
    <input id="f-knob" name="${k.name}" type="range" min="${k.min}" max="${k.max}" value="${values[k.name]}" data-name="${k.name}">
    <input class="num" type="number" min="${k.min}" max="${k.max}" value="${values[k.name]}" data-name="${k.name}" aria-label="${esc(k.label)}"></div>
    <span id="f-hint" class="hint"></span></div>`);
  if (a.options) {
    f.push(`<div class="field"><label for="f-opt">${esc(a.options.label)}</label><select id="f-opt" name="${a.options.name}" data-name="${a.options.name}">
      ${a.options.choices.map(([v, l]) => `<option value="${v}">${esc(l)}</option>`).join("")}</select></div>`);
  }
  if (a.text) {
    f.push(`<div class="field full"><label for="f-text">${esc(a.text.label)}</label>
      <input id="f-text" name="${a.text.name}" type="text" translate="no" data-name="${a.text.name}" value="${esc(values[a.text.name])}" spellcheck="false"
        placeholder="${a.id === "dns_tunnel" ? "Leave empty for a random tunnelled name…" : "/path?query=…"}">
      <div class="presets">${a.text.presets.map(([l, v]) => `<button type="button" data-preset="${esc(v)}">${esc(l)}</button>`).join("")}</div></div>`);
  }
  $("fields").innerHTML = f.join("");
  hint();
  curl();
}

function hint() {
  const k = current.knob, v = Number(values[k.name]), el = $("f-hint");
  if (!el) return;
  if (!k.limit) { el.textContent = ""; return; }
  const over = v > k.limit;
  el.className = "hint" + (over ? " over" : "");
  el.textContent = over ? `Above the rule's limit of ${k.limit}: this should be detected.`
                        : `At or under the rule's limit of ${k.limit}: this should pass unnoticed.`;
}

function payload() {
  const out = {};
  for (const [k, v] of Object.entries(values)) if (v !== "" && v !== null && v !== undefined) out[k] = v;
  return out;
}

function curl() {
  const json = JSON.stringify(payload()).replace(/'/g, "'\\''");
  $("curl").textContent = `curl -s -X POST ${location.origin}/api/attack \\\n  -H 'Content-Type: application/json' \\\n  -d '${json}'`;
}

$("fields").addEventListener("input", (e) => {
  const name = e.target.dataset.name;
  if (!name) return;
  values[name] = e.target.type === "range" || e.target.type === "number" ? Number(e.target.value) : e.target.value;
  for (const twin of $("fields").querySelectorAll(`[data-name="${name}"]`)) if (twin !== e.target) twin.value = e.target.value;
  if (name === current.knob.name) hint();
  curl();
});
$("fields").addEventListener("click", (e) => {
  if (e.target.id === "f-rand") { values.src_ip = randomIp(); $("f-src").value = values.src_ip; curl(); }
  if (e.target.dataset.preset !== undefined) {
    values[current.text.name] = e.target.dataset.preset; $("f-text").value = e.target.dataset.preset; curl();
  }
});
$("copy").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText($("curl").textContent); $("copy").textContent = "Copied"; }
  catch { $("copy").textContent = "Select the text and copy it"; }
  setTimeout(() => ($("copy").textContent = "Copy command"), 1800);
});

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
function checkSource() {  // inline error next to the field; returns true when the address is usable
  const el = $("f-src"), v = el.value.trim(), ok = v === "" || IPV4.test(v);
  el.setAttribute("aria-invalid", String(!ok));
  $("f-src-err").textContent = ok ? "" : `"${v}" is not an IPv4 address. Use four numbers from 0 to 255, e.g. 203.0.113.9.`;
  return ok;
}
$("fields").addEventListener("focusout", (e) => { if (e.target.id === "f-src") checkSource(); });

$("form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("err").textContent = "";
  if (!checkSource()) { $("f-src").focus(); return; }
  $("go").disabled = true;
  $("go").textContent = "Sending…";
  sending = true;
  try {
    const r = await api("/api/attack", payload());
    knownRun = r.run_id;
    show("live");
    play(r);
    $("rp-title").focus({ preventScroll: true });
    refresh();
  } catch (err) {
    $("err").textContent = err.message;
  } finally {
    sending = false;
    $("go").disabled = false;
    $("go").textContent = "Launch and watch";
  }
});

// ------------------------------------------------------------ live detection replay
// One launch is played back in about 6 seconds: the run's 60 time slices drive the packet
// stream, the counters and the charts, and each alert appears at its own moment.

let anim = null;

function play(r) {
  if (anim) cancelAnimationFrame(anim.raf);
  lastRun = r;
  const span = Math.max(r.span_s || 0, 0.001);
  const buckets = r.timeline && r.timeline.length ? r.timeline : [{ a: r.protocols || {}, d: r.dropped || 0 }];
  const protos = Object.keys(r.protocols || {}).length ? Object.keys(r.protocols) : ["TCP"];
  const total = Math.max(1, r.packets);
  const perParticle = Math.max(1, total / 260);
  anim = { r, span, buckets, protos, start: performance.now(), dur: REDUCED ? 1 : Math.min(8000, Math.max(4200, span * 1500)),
           done: -1, parts: [], carry: {}, seen: 0, analysed: 0, dropped: 0, byProto: {}, shown: 0, risk: 0,
           blockedAt: r.already_blocked ? 0 : null, flash: 0, perParticle, raf: 0, bars: [] };
  $("rp-empty").hidden = true;
  $("rp-again").hidden = true;
  $("rp-skip").hidden = REDUCED;
  $("rp-live").textContent = `Playing ${attackName(r.type)} from ${r.src_ip}.`;
  $("result").hidden = true;
  $("rp-title").textContent = attackName(r.type);
  $("rp-sub").textContent = `${r.src_ip} → ${r.dst_ip}${r.dst_port ? ":" + r.dst_port : ""}`;
  $("rp-span").textContent = `${span.toFixed(1)} s of traffic`;
  setState("capturing", "run");
  for (const li of $("stages").children) li.className = "";
  $("rp-rules").innerHTML = catalog.attacks.filter((a) => a.id !== "normal").map((a) => `<span data-rule="${a.id}">${esc(a.name)}</span>`).join("");
  paintRisk(0);
  anim.raf = requestAnimationFrame(frame);
}

function setState(text, cls) { const el = $("rp-state"); el.textContent = text; el.className = "tag " + (cls || ""); }

function paintRisk(v) {
  const color = v >= 70 ? "var(--crit)" : v >= 35 ? "var(--arp)" : "var(--accent)";
  $("rp-risk").innerHTML = `<div class="risknum">${v}<small>of 100</small></div>
    <div class="gauge"><i style="width:${Math.min(100, v)}%;background:${color}"></i><span class="m a" style="left:35%"></span><span class="m b" style="left:70%"></span></div>`;
}

function frame(now) {
  const a = anim, r = a.r;
  const p = Math.min(1, (now - a.start) / a.dur), t = p * a.span;
  const upto = Math.min(a.buckets.length - 1, Math.floor(p * a.buckets.length));
  // consume the time slices reached since the last frame
  for (let i = a.done + 1; i <= upto; i++) {
    const b = a.buckets[i];
    let ana = 0;
    for (const [proto, n] of Object.entries(b.a || {})) {
      ana += n; a.byProto[proto] = (a.byProto[proto] || 0) + n;
    }
    a.analysed += ana; a.dropped += b.d || 0; a.seen += ana + (b.d || 0);
    a.bars.push([ana, b.d || 0]);
    emitCloudTopologyFlows(r, i, b, a);
    a.done = i;
  }
  // alerts whose moment has come
  while (a.shown < r.steps.length && r.steps[a.shown].t <= t + 1e-6) {
    const s = r.steps[a.shown++];
    a.risk = s.risk; a.flash = now;
    paintRisk(a.risk);
    const chip = $("rp-rules").querySelector(`[data-rule="${s.rule_id}"]`);
    if (chip) chip.className = "fired";
    if (s.rule_text) { a.blockedAt = s.t; setState("blocked", "blocked"); }
    else if (a.blockedAt === null) setState("alert raised", "alert");
    if (topo) topo.onAlert({ src_ip: r.src_ip, dst_ip: r.dst_ip, attack: s.attack });
    $("rp-live").textContent = `${s.attack} alert at ${s.t.toFixed(2)} seconds, risk ${s.risk}${s.rule_text ? ", attacker blocked" : ""}.`;
  }
  // stage strip and counters
  const st = $("stages").children;
  st[0].className = "on"; $("st-capture").textContent = `${num(a.seen)} packets`;
  st[1].className = a.seen ? "on" : ""; $("st-separate").textContent = Object.keys(a.byProto).join(", ") || "by protocol";
  st[2].className = a.shown ? "hit" : a.analysed ? "on" : ""; $("st-analyse").textContent = a.shown ? `${a.shown} alert${a.shown > 1 ? "s" : ""}` : `${num(a.analysed)} checked`;
  st[3].className = a.risk >= 70 ? "stop" : a.risk >= 35 ? "hit" : a.risk ? "on" : ""; $("st-score").textContent = `risk ${a.risk}`;
  st[4].className = a.blockedAt !== null ? "stop" : ""; $("st-respond").textContent = a.blockedAt !== null ? `blocked, ${num(a.dropped)} dropped` : "no action";
  paintProtos(a);
  paintTimeline(a, t);
  if (p < 1) { a.raf = requestAnimationFrame(frame); return; }
  if (topo) topo.onNodeStats({});
  finish(r);
}

function paintProtos(a) {
  const max = Math.max(1, ...Object.values(a.r.protocols || { x: 1 }));
  $("rp-protos").innerHTML = a.protos.map((p) => `<div class="hb" style="grid-template-columns:64px 1fr auto"><span class="lab mono">${p}</span>
    <span class="track"><i style="width:${100 * (a.byProto[p] || 0) / max}%;background:var(${PROTO[p] || "--oth"})"></i></span>
    <span class="val"><b>${num(a.byProto[p] || 0)}</b></span></div>`).join("") +
    (a.dropped ? `<div class="hb" style="grid-template-columns:64px 1fr auto"><span class="lab">dropped</span>
    <span class="track"><i class="c-missed" style="width:${100 * a.dropped / Math.max(max, a.dropped)}%"></i></span><span class="val"><b>${num(a.dropped)}</b></span></div>` : "");
}

function paintTimeline(a, t) {
  const W = 520, H = 150, pad = 26, n = a.buckets.length, bw = W / n;
  const max = Math.max(1, ...a.buckets.map((b) => Object.values(b.a || {}).reduce((x, y) => x + y, 0) + (b.d || 0)));
  let bars = "";
  a.bars.forEach(([ana, d], i) => {
    const h1 = (H - pad) * ana / max, h2 = (H - pad) * d / max, x = i * bw;
    if (ana) bars += `<rect x="${x.toFixed(1)}" y="${(H - pad - h1).toFixed(1)}" width="${Math.max(1.5, bw - 1).toFixed(1)}" height="${h1.toFixed(1)}" fill="var(--brand)"/>`;
    if (d) bars += `<rect x="${x.toFixed(1)}" y="${(H - pad - h1 - h2).toFixed(1)}" width="${Math.max(1.5, bw - 1).toFixed(1)}" height="${h2.toFixed(1)}" fill="var(--crit)" opacity=".75"/>`;
  });
  const marks = a.r.steps.slice(0, a.shown).map((s) => {
    const x = Math.min(W - 1, W * s.t / a.span);
    return `<line x1="${x}" x2="${x}" y1="0" y2="${H - pad}" stroke="${s.rule_text ? "var(--crit)" : "var(--high)"}" stroke-width="2" stroke-dasharray="${s.rule_text ? "" : "4 3"}"/>`;
  }).join("");
  $("rp-timeline").innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Packets analysed and dropped over the run">
    <line x1="0" x2="${W}" y1="${H - pad}" y2="${H - pad}" stroke="var(--line)"/>${bars}${marks}
    <text x="0" y="${H}">0 s</text><text x="${W}" y="${H}" text-anchor="end">${a.span.toFixed(1)} s</text></svg>
    <div class="legend"><span><i style="background:var(--brand)"></i>analysed</span><span><i style="background:var(--crit)"></i>dropped</span>
    <span><i style="background:var(--high)"></i>alert</span></div>`;
}

function finish(r) {
  setState(r.outcome === "clean" ? "no alert" : r.outcome, r.outcome);
  $("rp-again").hidden = false;
  $("rp-skip").hidden = true;
  const steps = r.steps.map((s) => `<li><span class="t">+${s.t.toFixed(2)} s</span><span class="sev ${s.severity}">${s.severity}</span>
    <span class="ev"><b>${esc(s.attack)}</b> · ${esc(s.evidence)}${s.rule_text ? `<code>${esc(s.rule_text)}</code>` : ""}${s.cisco_acl ? `<code>${esc(s.cisco_acl)}</code>` : ""}</span>
    <span class="act">risk ${s.risk} · ${esc(s.action.split(" (")[0])}</span></li>`).join("");
  const el = $("result");
  el.hidden = false;
  el.className = "result " + r.outcome;
  el.innerHTML = `<p class="verdict">${esc(r.verdict)}</p>
    <div class="facts"><span><b>${num(r.packets)}</b> packets</span><span><b>${num(r.analysed)}</b> analysed</span>
      <span><b>${num(r.dropped)}</b> dropped</span><span><b>${r.alerts}</b> alerts</span>
      ${r.detect_s != null ? `<span>first alert after <b>${Number(r.detect_s).toFixed(2)} s</b></span>` : ""}
      ${r.block_s != null ? `<span>blocked after <b>${Number(r.block_s).toFixed(2)} s</b></span>` : ""}
      ${r.took_ms != null ? `<span>computed in <b>${r.took_ms}</b> ms</span>` : ""}</div>
    ${steps ? `<ol class="steps">${steps}</ol>` : ""}
    ${r.sample && r.sample.length ? `<details class="sample"><summary>First packets, as the decoder describes them</summary><pre>${esc(r.sample.join("\n"))}</pre></details>` : ""}`;
}

$("rp-again").addEventListener("click", () => lastRun && play(lastRun));
$("rp-skip").addEventListener("click", () => {  // autoplaying motion must be stoppable
  if (!anim) return;
  anim.start = performance.now() - anim.dur; anim.parts = [];
  $("rp-again").focus({ preventScroll: true });
});
$("runs").addEventListener("click", async (e) => {
  const row = e.target.closest("[data-run]");
  if (!row) return;
  try { const r = await api("/api/run/" + row.dataset.run); show("live"); play(r); $("rp-title").focus({ preventScroll: true }); } catch (err) { toast(err.message); }
});

// ------------------------------------------------------------ live state (every 2 s)

function trafficChart(rows, now) {
  if (!rows.length) return `<div class="empty">No traffic in the last 5 minutes.</div>`;
  const W = 1000, H = 150, pad = 22, span = 300, start = Math.floor(now) - span;
  const bySec = new Map();
  for (const r of rows) {
    const p = PROTO[r.proto] ? r.proto : "OTHER";
    const o = bySec.get(Number(r.ts)) || {};
    o[p] = (o[p] || 0) + r.packets; bySec.set(Number(r.ts), o);
  }
  const max = Math.max(...[...bySec.values()].map((o) => Object.values(o).reduce((a, b) => a + b, 0)));
  const y = (v) => (H - pad) * Math.sqrt(v / max);  // square-root scale: a 5-packet attack stays visible beside a flood
  const bw = W / span, seen = new Set();
  let bars = "";
  for (const [ts, o] of bySec) {
    const x = (ts - start) * bw;
    if (x < 0 || x > W) continue;
    const sum = Object.values(o).reduce((a, b) => a + b, 0), full = y(sum);
    let base = H - pad;
    for (const p of Object.keys(PROTO)) {
      if (!o[p]) continue;
      seen.add(p);
      const h = full * (o[p] / sum);
      bars += `<rect x="${x.toFixed(1)}" y="${(base - h).toFixed(1)}" width="${Math.max(2.2, bw - 0.6).toFixed(1)}" height="${h.toFixed(1)}" fill="var(${PROTO[p]})"><title>${clock(ts)} · ${p} ${num(o[p])} packets</title></rect>`;
      base -= h;
    }
  }
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Packets per second by protocol">
    <line x1="0" x2="${W}" y1="${H - pad}" y2="${H - pad}" stroke="var(--line)"/>
    <text x="0" y="12">peak ${num(max)} packets/s</text>
    <text x="0" y="${H - 5}">5 min ago</text><text x="${W}" y="${H - 5}" text-anchor="end">now</text>${bars}</svg>
    <div class="legend">${[...seen].map((p) => `<span><i style="background:var(${PROTO[p]})"></i>${p}</span>`).join("")}</div>`;
}

function blockCard(b) {
  return `<div class="blk${b.active ? "" : " gone"}"><div class="head"><b class="mono">${esc(who(b.block_key))}</b>
    ${b.active ? `<span><span class="tag blocked">${countdown(b.expires_at)}</span><button class="ghost" data-unblock="${esc(b.block_key)}">Unblock</button></span>`
               : `<span class="tag">ended by ${esc(b.unblocked_by || "timer")}</span>`}</div>
    <div class="why">${esc(b.reason)}</div>${b.active ? `<code>${esc(b.rule_text)}</code>${b.cisco_acl ? `<code>${esc(b.cisco_acl)}</code>` : ""}` : ""}</div>`;
}

function render(s) {
  clockSkew = s.server_time - Date.now() / 1000;
  const t = s.totals, active = s.blocks.filter((b) => b.active);
  view.tiles = [["Launches", t.runs], ["Packets seen", t.packets], ["Alerts raised", t.alerts], ["Blocked now", t.active_blocks]]
    .map(([l, v]) => `<div class="tile"><b>${num(v)}</b><span>${l}</span></div>`).join("");
  $("blocked-count").hidden = !active.length; $("blocked-count").textContent = active.length;
  $("traffic").innerHTML = trafficChart(s.traffic, s.server_time);

  view.scores = s.scores.length ? s.scores.map((r) => `<div class="bar">
      <span class="who mono" title="${esc(who(r.key))}">${esc(who(r.key))}<small>${esc(r.last_attack)}</small></span>
      <span class="t"><span class="f ${r.blocked || r.score >= 70 ? "b" : r.score >= 35 ? "s" : ""}" style="width:${r.score}%"></span>
        <span class="m" style="left:35%"></span><span class="m" style="left:70%"></span></span>
      <span class="v">${r.score}</span></div>`).join("")
    : `<div class="empty">No attacker has a score. Scores fall by 5 points a minute.</div>`;

  const cards = active.map(blockCard).join("");
  view["blocks-mini"] = cards || `<div class="empty">Nothing is blocked.</div>`;
  view.blocks = cards || `<div class="empty">Nothing is blocked right now.</div>`;

  view.alerts = s.alerts.length ? `<div class="scroll"><table><thead><tr><th>Time</th><th>Attack</th><th>Severity</th>
      <th>Attacker</th><th>Target</th><th>Evidence</th><th>Risk</th><th>Action</th></tr></thead><tbody>${s.alerts.slice(0, 25).map((a) => `<tr>
      <td class="nw mono">${clock(a.ts)}</td><td class="nw">${esc(a.attack)}</td><td><span class="sev ${a.severity}">${a.severity}</span></td>
      <td class="mono">${esc(a.src_ip || a.src_mac || "many")}</td><td class="mono">${esc(a.dst_ip || "")}${a.dst_port ? ":" + a.dst_port : ""}</td>
      <td class="ev">${esc(a.evidence)}</td><td>${a.risk_score}</td><td class="nw">${esc(a.action.split(" (")[0])}</td></tr>`).join("")}</tbody></table></div>`
    : `<div class="empty">No alerts yet.</div>`;

  view.runs = s.runs.length ? s.runs.map((r) => `<button type="button" class="run" data-run="${esc(r.id)}">
      <span>${esc(attackName(r.kind))}<small class="mono">${esc(r.src_ip)} → ${esc(r.dst_ip)}${r.dst_port ? ":" + r.dst_port : ""} · ${num(r.packets)} packets · ${ago(r.ts)}</small></span>
      <span><span class="tag ${r.outcome}">${r.outcome === "clean" ? "no alert" : r.outcome}</span></span></button>`).join("")
    : `<div class="empty">No launches yet.</div>`;
  $("acl").textContent = s.acl;
  tickCountdowns();
  if (topo) {
    const bmap = new Map(active.map((b) => {
      const [kind, ...rest] = String(b.block_key || "").split(":");
      return [b.block_key, { key: b.block_key, kind, value: rest.join(":"), reason: b.reason, expires_at: b.expires_at }];
    }));
    topo.onBlocks(bmap);
    topo.onScores(s.scores || []);
  }

  // a launch made somewhere else (curl, another browser): play it
  const newest = s.runs[0] && s.runs[0].id;
  if (knownRun === null) knownRun = newest || "";
  else if (newest && newest !== knownRun && !sending) {
    knownRun = newest;
    api("/api/run/" + newest).then((r) => { play(r); if (tab !== "live") $("live-dot").hidden = false; }).catch(() => {});
  }
}

document.addEventListener("click", async (e) => {
  const key = e.target.dataset && e.target.dataset.unblock;
  if (!key) return;
  e.target.disabled = true;
  try { await adminApi("/api/unblock", { key }); toast(`${who(key)} unblocked.`); } catch (err) { toast(err.message); }
  refresh(); refreshAnalysis();
});
$("reset").addEventListener("click", async () => {
  if (!confirm("Empty the lab? This deletes every alert, block, score and launch.")) return;
  try { await adminApi("/api/reset", {}); toast("Lab emptied."); }
  catch (err) { toast(err.message); return; }
  knownRun = ""; $("result").hidden = true; $("rp-empty").hidden = false;
  if (topo) topo.onReset();
  refresh(); refreshAnalysis();
});

async function refresh() {
  try {
    render(await api("/api/state"));
    $("status").className = "status ok"; $("status").textContent = "Database connected";
  } catch (err) {
    $("status").className = "status bad"; $("status").textContent = "Database unreachable, retrying…";
  }
}

// ------------------------------------------------------------ analysis and blocked tabs

const hb = (label, sub, segs, value, max, mark) => `<div class="hb"><span class="lab" title="${esc(label)}">${esc(label)}${sub ? `<small>${esc(sub)}</small>` : ""}</span>
  <span class="track">${segs.map(([v, cls, title]) => v > 0 ? `<i class="${cls}" style="width:${100 * v / max}%" title="${esc(title)}"></i>` : "").join("")}
  ${mark != null ? `<span class="mark" style="left:${100 * mark / max}%"></span>` : ""}</span><span class="val">${value}</span></div>`;
const legend = (items) => `<div class="legend">${items.map(([cls, l]) => `<span><i class="${cls}"></i>${l}</span>`).join("")}</div>`;
const none = (text) => `<div class="empty">${text}</div>`;
const secs = (v) => v == null ? "–" : Number(v).toFixed(2) + " s";

function renderAnalysis(d) {
  const s = d.summary;
  view["an-tiles"] = [
    [s.detection_rate == null ? "–" : s.detection_rate + "%", `Detection rate (${s.caught} of ${s.over_limit} attacks over the limit)`],
    [secs(s.avg_detect_s), "Average time to first alert"],
    [secs(s.avg_block_s), "Average time to block"],
    [s.packets ? Math.round(100 * s.dropped / s.packets) + "%" : "–", `Packets dropped (${num(s.dropped)} of ${num(s.packets)})`],
    [`${s.false_alarms} / ${s.normal_launches}`, "False alarms on normal traffic"],
    [`${s.blocked_now} / ${s.attackers}`, "Attackers blocked now / seen"],
  ].map(([v, l]) => `<div class="tile"><b>${v}</b><span>${esc(l)}</span></div>`).join("");

  view["an-advice"] = d.advice.length ? d.advice.map((a) => `<div class="advice"><span class="lv ${a.level}">${
    { gap: "Gap", watch: "Improve", todo: "To do", info: "Note", good: "Good" }[a.level]}</span><b>${esc(a.title)}</b><p>${esc(a.detail)}</p></div>`).join("")
    : none("Launch a few attacks first.");

  const attacks = d.by_attack.filter((k) => k.kind !== "normal");
  const maxL = Math.max(1, ...attacks.map((k) => k.launches));
  view["an-attacks"] = attacks.length ? attacks.map((k) => {
    const alertOnly = k.detected - k.blocked;
    return hb(k.name, `${k.launches} launch${k.launches > 1 ? "es" : ""} · ${num(k.packets)} packets`,
      [[k.blocked, "c-blocked", `${k.blocked} detected and blocked`], [alertOnly, "c-alert", `${alertOnly} detected, not blocked`],
       [k.dropped_runs, "c-dropped", `${k.dropped_runs} dropped (source already blocked)`],
       [k.under_limit, "c-under", `${k.under_limit} under the limit, not detected`], [k.missed, "c-missed", `${k.missed} missed`]],
      `<b>${k.detected + k.dropped_runs}</b> of ${k.launches} stopped or flagged`, maxL);
  }).join("") + legend([["c-blocked", "detected and blocked"], ["c-alert", "detected, not blocked"], ["c-dropped", "dropped: source already blocked"],
                        ["c-under", "under the limit"], ["c-missed", "missed"]])
    : none("No attack launches stored yet.");

  const timed = attacks.filter((k) => k.avg_detect_s != null);
  const maxT = Math.max(2.5, ...timed.map((k) => k.avg_block_s || k.avg_detect_s));
  view["an-times"] = timed.length ? timed.map((k) => hb(k.name, "",
      [[k.avg_detect_s, "c-detect", `first alert after ${secs(k.avg_detect_s)}`],
       [k.avg_block_s != null ? k.avg_block_s - k.avg_detect_s : 0, "c-block", `blocked after ${secs(k.avg_block_s)}`]],
      `<b>${secs(k.avg_detect_s)}</b>${k.avg_block_s != null ? " / " + secs(k.avg_block_s) : ""}`, maxT, 2)).join("")
    + legend([["c-detect", "until first alert"], ["c-block", "until block"]]) + `<p class="note">The dark line marks the 2 s target.</p>`
    : none("No timed detections yet. Launch an attack to measure one.");

  const maxA = Math.max(1, ...d.alert_types.map((a) => a.alerts));
  view["an-types"] = d.alert_types.length ? d.alert_types.map((a) => hb(a.attack, a.layer, [[a.alerts, "c-plain", ""]],
      `<b>${a.alerts}</b> · peak risk ${a.peak_risk}`, maxA)).join("") : none("No alerts yet.");

  const maxP = Math.max(1, ...d.ports.map((p) => Number(p.packets)));
  view["an-ports"] = d.ports.length ? `<div class="scroll"><table><thead><tr><th>Port</th><th>Service</th><th>Target</th><th style="width:34%">Packets</th>
      <th>Dropped</th><th>Alerts</th><th>Attacks seen</th></tr></thead><tbody>${d.ports.map((p) => `<tr>
      <td class="mono nw">${p.port}/${esc(p.proto.toLowerCase())}</td><td>${esc(p.service || "–")}</td><td class="mono nw">${esc(p.dst_ip)}</td>
      <td><div class="hb" style="grid-template-columns:1fr auto;padding:0"><span class="track"><i class="c-blocked" style="width:${100 * (p.packets - p.dropped) / maxP}%"></i><i class="c-missed" style="width:${100 * p.dropped / maxP}%"></i></span><span class="val"><b>${num(p.packets)}</b></span></div></td>
      <td>${num(p.dropped)}</td><td>${p.alerts ? `<b>${p.alerts}</b>` : "0"}</td><td class="ev">${esc(p.attacks || "none")}</td></tr>`).join("")}</tbody></table></div>
      ${legend([["c-blocked", "reached the rules"], ["c-missed", "dropped by a block"]])}`
    : none("No port traffic stored yet.");

  const maxTg = Math.max(1, ...d.targets.map((t) => Number(t.packets)));
  view["an-targets"] = d.targets.length ? d.targets.map((t) => hb(t.dst_ip, `${t.name || "host"} · ${t.ports} port${t.ports > 1 ? "s" : ""} touched`,
      [[t.packets - t.dropped, "c-blocked", "reached the rules"], [t.dropped, "c-missed", "dropped"]], `<b>${t.alerts}</b> alerts`, maxTg)).join("")
    : none("No targets yet.");

  const order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"], sevC = { CRITICAL: "c-missed", HIGH: "c-alert", MEDIUM: "c-detect", LOW: "c-under" };
  const sev = Object.fromEntries(d.severity.map((x) => [x.severity, x.alerts])), maxS = Math.max(1, ...Object.values(sev));
  view["an-sev"] = d.severity.length ? order.map((k) => hb(k, { CRITICAL: "+70 points", HIGH: "+40 points", MEDIUM: "+25 points", LOW: "+10 points" }[k],
      [[sev[k] || 0, sevC[k], ""]], `<b>${sev[k] || 0}</b>`, maxS)).join("") : none("No alerts yet.");

  view["an-minutes"] = minuteChart(d.minutes, d.server_time);

  // blocked tab
  view.attackers = d.attackers.length ? `<div class="scroll"><table><thead><tr><th>Address</th><th>Status</th><th>Attacks used</th><th>Alerts</th>
      <th>Peak risk</th><th>Times blocked</th><th>Time blocked</th><th>Packets sent</th><th>Dropped</th><th>Last seen</th></tr></thead><tbody>${d.attackers.map((a) => `<tr>
      <td class="mono nw">${esc(a.address)}<small style="display:block;margin:0">${a.kind === "mac" ? "MAC" + (a.ip ? " of " + esc(a.ip) : "") : a.internal ? "internal" : "external"}</small></td>
      <td class="nw">${a.active ? `<span class="tag blocked">blocked · ${countdown(Math.round(d.server_time + a.remaining_s))}</span>` : a.times_blocked ? `<span class="tag">unblocked</span>` : `<span class="tag alert">watched</span>`}</td>
      <td class="ev">${esc(a.attacks)}</td><td>${a.alerts}</td><td>${a.peak_risk}</td><td>${a.times_blocked}</td>
      <td class="nw">${a.blocked_seconds ? left(a.blocked_seconds) + " min" : "–"}</td><td>${num(a.packets)}</td><td>${num(a.dropped)}</td><td class="nw">${ago(a.last_seen)}</td></tr>`).join("")}</tbody></table></div>`
    : none("No attacker has raised an alert yet.");
  view.history = d.block_history.length ? d.block_history.map((b) => `<div class="hist"><span class="mono">${esc(who(b.block_key))}
      <small style="font-family:var(--sans)">${esc(b.reason)} · ${clock(b.blocked_at)}</small></span>
      <span>${b.unblocked_at == null ? `<span class="tag blocked">active</span>` : `<span class="tag">ended by ${esc(b.unblocked_by)}</span>`}</span></div>`).join("")
    : none("No blocks yet.");
}

function minuteChart(rows, now) {
  if (!rows.length) return none("No alerts in the last hour.");
  const W = 1000, H = 130, pad = 20, start = Math.floor(now / 60) * 60 - 59 * 60, bw = W / 60;
  const colors = { LOW: "#b9c4bc", MEDIUM: "var(--arp)", HIGH: "var(--high)", CRITICAL: "var(--crit)" };
  const by = new Map();
  for (const r of rows) { const o = by.get(Number(r.minute)) || {}; o[r.severity] = r.alerts; by.set(Number(r.minute), o); }
  const max = Math.max(...[...by.values()].map((o) => Object.values(o).reduce((a, b) => a + b, 0)));
  let bars = "";
  for (const [m, o] of by) {
    const x = (m - start) / 60 * bw; let base = H - pad;
    for (const k of ["LOW", "MEDIUM", "HIGH", "CRITICAL"]) {
      if (!o[k]) continue;
      const h = (H - pad - 14) * o[k] / max;
      bars += `<rect x="${(x + 1).toFixed(1)}" y="${(base - h).toFixed(1)}" width="${(bw - 2).toFixed(1)}" height="${h.toFixed(1)}" rx="2" fill="${colors[k]}"><title>${clock(m)} · ${k} ${o[k]}</title></rect>`;
      base -= h;
    }
  }
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Alerts per minute by severity"><line x1="0" x2="${W}" y1="${H - pad}" y2="${H - pad}" stroke="var(--line)"/>
    <text x="0" y="12">peak ${max} alerts/min</text><text x="0" y="${H - 4}">60 min ago</text><text x="${W}" y="${H - 4}" text-anchor="end">now</text>${bars}</svg>
    <div class="legend">${Object.entries(colors).reverse().map(([k, c]) => `<span><i style="background:${c}"></i>${k}</span>`).join("")}</div>`;
}

async function refreshAnalysis() {
  try { renderAnalysis(await api("/api/analysis")); tickCountdowns(); } catch (err) { /* the status pill already reports database trouble */ }
}

// ------------------------------------------------------------ terminal commands

function renderCommands() {
  const post = (body) => `curl -s -X POST ${location.origin}/api/attack -H 'Content-Type: application/json' -d '${JSON.stringify(body).replace(/'/g, "'\\''")}'`;
  const get = (path) => `curl -s ${location.origin}${path}`;
  const row = ([label, cmd]) => `<div class="cmd"><span>${esc(label)}</span><pre tabindex="0">${esc(cmd)}</pre><button class="ghost" type="button" data-copy>Copy</button></div>`;
  const attacks = catalog.attacks.map((a, i) => {
    const body = { type: a.id };
    if (a.id !== "arp_spoof" && a.id !== "normal") body.src_ip = `203.0.113.${10 + i}`;
    return [a.name, post(body)];
  });
  const tuned = [
    ["Port scan under the limit", post({ type: "portscan", src_ip: "203.0.113.30", ports: 10 })],
    ["Stealth XMAS scan", post({ type: "portscan", src_ip: "203.0.113.31", scan: "X", ports: 200 })],
    ["Slow SYN flood (no alert)", post({ type: "synflood", src_ip: "203.0.113.32", rate: 50 })],
    ["Your own HTTP request", post({ type: "web_attack", src_ip: "203.0.113.33", request: "/item?id=1 UNION SELECT user,pass FROM users" })],
    ["Your own DNS name", post({ type: "dns_tunnel", src_ip: "203.0.113.34", qname: "www.netguard.lab" })],
    ["Attack another server and port", post({ type: "synflood", src_ip: "203.0.113.35", dst_ip: "172.16.0.67", dst_port: 21, rate: 800 })],
  ];
  const read = [
    ["Health check", get("/api/health")], ["Live state", get("/api/state")], ["Analysis", get("/api/analysis")],
    ["Unblock an address (admin)", `curl -s -X POST ${location.origin}/api/unblock -H 'Content-Type: application/json' -H "X-NetGuard-Admin-Token: $NETGUARD_LAB_ADMIN_TOKEN" -d '{"key":"ip:203.0.113.10"}'`],
    ["Empty the lab (admin)", `curl -s -X POST ${location.origin}/api/reset -H 'Content-Type: application/json' -H "X-NetGuard-Admin-Token: $NETGUARD_LAB_ADMIN_TOKEN" -d '{}'`],
  ];
  $("cmds").innerHTML = `<h3>One command per attack</h3>${attacks.map(row).join("")}<h3>Change the numbers</h3>${tuned.map(row).join("")}
    <h3>Read the results and control the lab</h3>${read.map(row).join("")}
    <p class="note">Add <code>| python3 -m json.tool</code> to a command to print the answer on separate lines. Every option of the form works as a JSON field.</p>`;
}
document.addEventListener("click", async (e) => {
  if (!e.target.matches("[data-copy]")) return;
  const text = e.target.previousElementSibling.textContent;
  try { await navigator.clipboard.writeText(text); e.target.textContent = "Copied"; } catch { e.target.textContent = "Select and copy"; }
  setTimeout(() => (e.target.textContent = "Copy"), 1600);
});

// ------------------------------------------------------------ start

(async function start() {
  try {
    catalog = await api("/api/catalog");
  } catch (err) {
    $("status").className = "status bad"; $("status").textContent = "API unreachable";
    return;
  }
  $("attacks").innerHTML = catalog.attacks.map((a) =>
    `<button type="button" data-id="${a.id}" aria-pressed="false">${esc(a.name)}<span class="layer">${a.layer}</span></button>`).join("");
  $("attacks").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) selectAttack(b.dataset.id); });
  $("rules").innerHTML = `<div class="scroll"><table><thead><tr><th>Attack</th><th>Layer</th><th>Lab tool</th><th>Rule</th></tr></thead><tbody>${
    catalog.attacks.filter((a) => a.id !== "normal").map((a) => `<tr><td class="nw">${esc(a.name)}</td><td>${a.layer}</td>
      <td class="mono nw">${esc(a.tool)}</td><td class="ev">${esc(a.rule)}</td></tr>`).join("")}</tbody></table></div>`;
  renderCommands();
  if (topo) {
    topo.mount({
      onUnblock: async (key) => {
        try { await adminApi("/api/unblock", { key }); toast(`${who(key)} unblocked.`); } catch (err) { toast(err.message); }
        refresh(); refreshAnalysis();
      },
    });
    topo.init({
      mode: "cloud",
      lab_mode: true,
      firewall: "dry-run",
      router: { id: "router", label: "Host Router + NetGuard", gateways: ["198.51.100.1", "172.16.0.1", "172.16.0.65"], interfaces: ["ng-inet", "ng-office", "ng-dmz"] },
      zones: {
        inet: { subnet: "198.51.100.0/24" },
        office: { subnet: "172.16.0.0/26" },
        dmz: { subnet: "172.16.0.64/28" },
      },
    });
  }
  selectAttack("portscan");
  show((location.hash || "#launch").slice(1), false);
  await refresh();
  setInterval(() => { if (!document.hidden) refresh(); }, 2000);
  setInterval(tickCountdowns, 1000);
  setInterval(() => { if (!document.hidden && (tab === "analysis" || tab === "blocked")) refreshAnalysis(); }, 5000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
  window.addEventListener("hashchange", () => show(location.hash.slice(1), false));
})();
