// NetGuard Clean Host-as-Router Live Network Topology (SVG + HTML5 Canvas overlay).
// Matches the NetGuard mint-paper design system with smooth Cubic Bezier packet paths,
// Cisco Packet Tracer-style animated packet pills, and a crimson Firewall Shield barrier.
// Security: every dynamic string uses textContent or Canvas fillText — never innerHTML.
"use strict";

(function () {
  const SVG_NS = "http://www.w3.org/2000/svg";
  const VB_W = 1120;
  const VB_H = 420;
  const MAX_PARTICLES = 160;
  const MAX_BURSTS = 28;
  const MAX_TRACE = 4;
  const VERDICT_RANK = { normal: 0, alert: 1, blocked: 2 };
  const REDUCED_MOTION = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // Match the NetGuard mint-paper palette
  const PROTO_COLOURS = {
    TCP: "#009a4d",
    UDP: "#0e7490",
    ICMP: "#7c3aed",
    ARP: "#d6810c",
    OTHER: "#646b66",
  };

  const KNOWN_LAB_IPS = new Set([
    "198.51.100.50", "172.16.0.10", "172.16.0.20",
    "172.16.0.66", "172.16.0.67", "172.16.0.68",
  ]);

  // Spacious 3-column layout inside 1120x420
  const ROUTER_POS = { x: 560, y: 210 };
  const SHIELD_X_LEFT = 468;   // Firewall barrier on incoming left edge of Host Router
  const SHIELD_X_RIGHT = 652;  // Firewall barrier on incoming right edge of Host Router

  const ROUTER_PORTS = {
    inet: { x: 486, y: 158 },
    office: { x: 486, y: 262 },
    dmz: { x: 634, y: 210 },
  };

  const NODE_POS = {
    "198.51.100.50": { x: 162, y: 84,  zone: "inet",   label: "Attacker PC", ip: "198.51.100.50", role: "attacker", sub: "External attacker" },
    "ext-other":     { x: 162, y: 146, zone: "inet",   label: "External IPs", ip: "Internet",      role: "external", sub: "Other sources", dynamic: true },
    "172.16.0.10":   { x: 96,  y: 330, zone: "office", label: "Client PC",    ip: "172.16.0.10",  role: "client",   sub: "Office user" },
    "172.16.0.20":   { x: 256, y: 330, zone: "office", label: "Insider PC",   ip: "172.16.0.20",  role: "insider",  sub: "LAN insider" },
    "office-other":  { x: 176, y: 252, zone: "office", label: "Office Host",  ip: "VLAN 10",      role: "client",   sub: "Other LAN host", dynamic: true },
    "172.16.0.66":   { x: 954, y: 92,  zone: "dmz",    label: "Web Server",   ip: "172.16.0.66",  role: "server",   sub: "HTTP :80" },
    "172.16.0.67":   { x: 954, y: 210, zone: "dmz",    label: "FTP / SSH",    ip: "172.16.0.67",  role: "server",   sub: "FTP :21 · SSH :22" },
    "172.16.0.68":   { x: 954, y: 328, zone: "dmz",    label: "DNS Server",   ip: "172.16.0.68",  role: "server",   sub: "DNS :53" },
    "dmz-other":     { x: 812, y: 374, zone: "dmz",    label: "DMZ Host",     ip: "VLAN 20",      role: "server",   sub: "Other DMZ host", dynamic: true },
    "router":        { x: 560, y: 210, zone: "router", label: "Your Machine · Router + NetGuard", ip: "Host Router", role: "router", sub: "Routing + IDPS" },
  };

  // Card dimensions: generous, crisp, zero text clipping
  const CARD_W = 148;
  const CARD_H = 54;

  function svgEl(tag, attrs, text) {
    const e = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
    }
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }

  function domEl(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }

  function dockerMacToIp(mac) {
    if (!mac) return null;
    const parts = String(mac).toLowerCase().split(":");
    if (parts.length !== 6 || parts[0] !== "02" || parts[1] !== "42") return null;
    const octets = parts.slice(2).map((b) => parseInt(b, 16));
    if (octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
    const ip = octets.join(".");
    return KNOWN_LAB_IPS.has(ip) ? ip : null;
  }

  function ipv4ToInt(ip) {
    const parts = String(ip || "").split(".");
    if (parts.length !== 4) return null;
    let out = 0;
    for (const p of parts) {
      const n = Number(p);
      if (!Number.isInteger(n) || n < 0 || n > 255) return null;
      out = (out << 8) | n;
    }
    return out >>> 0;
  }

  function inCidr(ip, cidr) {
    if (!ip || !cidr) return false;
    const [base, bitsStr] = String(cidr).split("/");
    const bits = Number(bitsStr);
    const a = ipv4ToInt(ip);
    const b = ipv4ToInt(base);
    if (a === null || b === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return ((a & mask) >>> 0) === ((b & mask) >>> 0);
  }

  function isPrivateIp(ip) {
    return inCidr(ip, "10.0.0.0/8") || inCidr(ip, "172.16.0.0/12") || inCidr(ip, "192.168.0.0/16");
  }

  // Smooth cubic Bezier sampling: returns {x, y} along curve [p0, c1, c2, p3]
  function evalCubic(c, t) {
    const u = 1 - t;
    const tt = t * t;
    const uu = u * u;
    const uuu = uu * u;
    const ttt = tt * t;
    return {
      x: uuu * c[0].x + 3 * uu * t * c[1].x + 3 * u * tt * c[2].x + ttt * c[3].x,
      y: uuu * c[0].y + 3 * uu * t * c[1].y + 3 * u * tt * c[2].y + ttt * c[3].y,
    };
  }

  // Edge anchor point on a host card facing the center router
  function cardAnchor(nodeId) {
    const n = NODE_POS[nodeId];
    if (!n || nodeId === "router") return ROUTER_POS;
    if (n.zone === "dmz") return { x: n.x - CARD_W / 2, y: n.y };
    if (nodeId === "172.16.0.10") return { x: n.x, y: n.y - CARD_H / 2 };
    if (nodeId === "172.16.0.20") return { x: n.x + CARD_W / 2, y: n.y };
    return { x: n.x + CARD_W / 2, y: n.y };
  }

  // Smooth cubic curve between a host node and the Host Router port
  function curveToRouter(nodeId) {
    const n = NODE_POS[nodeId];
    if (!n || nodeId === "router") return [ROUTER_POS, ROUTER_POS, ROUTER_POS, ROUTER_POS];
    const start = cardAnchor(nodeId);
    const port = ROUTER_PORTS[n.zone];
    if (n.zone === "dmz") {
      const dx = (start.x - port.x) * 0.45;
      return [start, { x: start.x - dx, y: start.y }, { x: port.x + dx, y: port.y }, port];
    }
    if (nodeId === "172.16.0.10") {
      return [start, { x: start.x, y: 262 }, { x: port.x - 95, y: port.y }, port];
    }
    const dx = (port.x - start.x) * 0.48;
    return [start, { x: start.x + dx, y: start.y }, { x: port.x - dx, y: port.y }, port];
  }

  function curveFromRouter(nodeId) {
    const c = curveToRouter(nodeId);
    return [c[3], c[2], c[1], c[0]];
  }

  function curveToShield(nodeId) {
    const c = curveToRouter(nodeId);
    const n = NODE_POS[nodeId];
    const stopX = n && n.zone === "dmz" ? SHIELD_X_RIGHT : SHIELD_X_LEFT;
    const pEnd = { x: stopX, y: c[3].y };
    const dx = Math.abs(pEnd.x - c[0].x) * 0.45;
    const sign = n && n.zone === "dmz" ? -1 : 1;
    if (nodeId === "172.16.0.10") {
      return [c[0], { x: c[0].x, y: 262 }, { x: pEnd.x - 85, y: pEnd.y }, pEnd];
    }
    return [c[0], { x: c[0].x + sign * dx, y: c[0].y }, { x: pEnd.x - sign * dx, y: pEnd.y }, pEnd];
  }

  function curveIntra(srcId, dstId) {
    const a = NODE_POS[srcId];
    const b = NODE_POS[dstId];
    if ((srcId === "172.16.0.10" && dstId === "172.16.0.20") || (srcId === "172.16.0.20" && dstId === "172.16.0.10")) {
      const x1 = srcId === "172.16.0.10" ? a.x + CARD_W / 2 : a.x - CARD_W / 2;
      const x2 = dstId === "172.16.0.10" ? b.x + CARD_W / 2 : b.x - CARD_W / 2;
      return [{ x: x1, y: a.y }, { x: (x1 + x2) / 2, y: a.y - 14 }, { x: (x1 + x2) / 2, y: b.y - 14 }, { x: x2, y: b.y }];
    }
    const midX = (a.x + b.x) / 2;
    const midY = (a.y + b.y) / 2 - 20;
    return [{ x: a.x, y: a.y }, { x: midX, y: midY }, { x: midX, y: midY }, { x: b.x, y: b.y }];
  }

  function svgCurveD(c) {
    return `M ${c[0].x} ${c[0].y} C ${c[1].x} ${c[1].y}, ${c[2].x} ${c[2].y}, ${c[3].x} ${c[3].y}`;
  }

  function buildPacketLegs(flow) {
    const src = NODE_POS[flow.src] ? flow.src : "ext-other";
    const dst = NODE_POS[flow.dst] ? flow.dst : "ext-other";
    if (flow.hop === "intra") {
      return [curveIntra(src, dst)];
    }
    if (flow.hop === "to-router") {
      return [flow.verdict === "blocked" ? curveToShield(src) : curveToRouter(src)];
    }
    if (flow.hop === "from-router") {
      return [curveFromRouter(dst)];
    }
    // 2-leg routed path: Source -> Router Port -> (through Router) -> Router Port -> Destination
    const leg1 = curveToRouter(src);
    const leg2 = curveFromRouter(dst);
    return [leg1, [leg1[3], ROUTER_POS, ROUTER_POS, leg2[0]], leg2];
  }

  function sampleLegs(legs, t) {
    if (legs.length === 1) return evalCubic(legs[0], Math.max(0, Math.min(1, t)));
    // 3 legs: incoming (0..0.44), router core (0.44..0.56), outgoing (0.56..1.0)
    if (t <= 0.44) return evalCubic(legs[0], t / 0.44);
    if (t <= 0.56) return evalCubic(legs[1], (t - 0.44) / 0.12);
    return evalCubic(legs[2], Math.min(1, (t - 0.56) / 0.44));
  }

  // ---- Main topology controller ---------------------------------------------------------------
  const controller = {
    meta: null,
    paused: false,
    expanded: false,
    selectedNode: null,
    hasTraffic: false,
    blocks: new Map(),
    scoresList: [],
    nodeStats: {},
    nodeActivity: new Map(),
    linkActivity: new Map(),
    particles: [],
    bursts: [],
    trace: [],
    routerPulseUntil: 0,
    routerDropUntil: 0,
    routerDropSide: "left",
    intraBlockedUntil: 0,
    lastSyncMs: 0,
    pausedAtMs: 0,
    rafId: 0,
    svgNodes: new Map(),
    svgLinks: new Map(),
    routerEls: null,
    intraBlockedBadge: null,
    callbacks: { onUnblock: null },

    _now() {
      return this.paused ? this.pausedAtMs : performance.now();
    },

    mount(callbacks = {}) {
      this.callbacks = { ...this.callbacks, ...callbacks };
      this.stage = document.getElementById("topo-stage");
      this.svg = document.getElementById("topo-svg");
      this.canvas = document.getElementById("topo-canvas");
      this.traceEl = document.getElementById("topo-trace");
      this.inspectorEl = document.getElementById("topo-inspector");
      this.emptyEl = document.getElementById("topo-empty-hint");
      this.pauseBtn = document.getElementById("topo-pause");
      this.expandBtn = document.getElementById("topo-expand");
      this.modeNoteEl = document.getElementById("topo-mode-note");
      if (!this.stage || !this.svg || !this.canvas) return;
      this.ctx = this.canvas.getContext("2d");

      this._buildSvg();
      this._bindControls();
      this._resizeCanvas();
      if (window.ResizeObserver) {
        this._ro = new ResizeObserver(() => this._resizeCanvas());
        this._ro.observe(this.stage);
      } else {
        window.addEventListener("resize", () => this._resizeCanvas());
      }
      if (!REDUCED_MOTION) {
        this._startLoop();
      }
    },

    _bindControls() {
      if (this.pauseBtn) {
        this.pauseBtn.onclick = () => {
          this.paused = !this.paused;
          if (this.paused) {
            this.pausedAtMs = performance.now();
          } else if (this.pausedAtMs) {
            const delta = performance.now() - this.pausedAtMs;
            for (const p of this.particles) p.startMs += delta;
            for (const b of this.bursts) b.startMs += delta;
            for (const act of this.nodeActivity.values()) act.until += delta;
            for (const la of this.linkActivity.values()) la.until += delta;
            if (this.routerPulseUntil) this.routerPulseUntil += delta;
            if (this.routerDropUntil) this.routerDropUntil += delta;
            if (this.intraBlockedUntil) this.intraBlockedUntil += delta;
            this.pausedAtMs = 0;
          }
          this.pauseBtn.textContent = this.paused ? "Resume" : "Pause";
          this.pauseBtn.setAttribute("aria-pressed", String(this.paused));
          this.pauseBtn.classList.toggle("active", this.paused);
        };
      }
      if (this.expandBtn) {
        this.expandBtn.onclick = () => {
          this.expanded = !this.expanded;
          this.expandBtn.textContent = this.expanded ? "Compact" : "Expand";
          this.expandBtn.setAttribute("aria-expanded", String(this.expanded));
          this.stage.classList.toggle("expanded", this.expanded);
          this._resizeCanvas();
        };
      }
    },

    _resizeCanvas() {
      if (!this.stage || !this.canvas) return;
      const rect = this.stage.getBoundingClientRect();
      if (rect.width < 10 || rect.height < 10) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = Math.max(1, Math.round(rect.width));
      const h = Math.max(1, Math.round(rect.height));
      this.canvas.width = Math.round(w * dpr);
      this.canvas.height = Math.round(h * dpr);
      this.viewW = w;
      this.viewH = h;
      this.dpr = dpr;
      this.scale = Math.min(w / VB_W, h / VB_H);
      this.offsetX = (w - VB_W * this.scale) / 2;
      this.offsetY = (h - VB_H * this.scale) / 2;
      this._drawCanvas(this._now());
    },

    refreshLayout() {
      this._resizeCanvas();
    },

    _toCanvas(pt) {
      return {
        x: pt.x * this.scale + this.offsetX,
        y: pt.y * this.scale + this.offsetY,
      };
    },

    _buildSvg() {
      this.svg.replaceChildren();
      this.svgNodes.clear();
      this.svgLinks.clear();

      // Subtle shadow filter for crisp device cards
      const defs = svgEl("defs");
      const filter = svgEl("filter", { id: "card-shadow", x: "-10%", y: "-12%", width: "120%", height: "130%" });
      filter.append(
        svgEl("feDropShadow", { dx: 0, dy: 4, stdDeviation: 6, "flood-color": "#062111", "flood-opacity": "0.07" }),
      );
      defs.append(filter);
      this.svg.append(defs);

      // 1) Clean Architectural Zone Backdrops
      const zonesGroup = svgEl("g", { id: "topo-zones" });
      const zones = [
        { x: 16,  y: 16,  w: 326, h: 166, fill: "#fef5f4", stroke: "#f7d4d2", tag: "INTERNET · EXTERNAL",   sub: "198.51.100.0/24", tagColor: "#b42318" },
        { x: 16,  y: 202, w: 326, h: 202, fill: "#f2f9fd", stroke: "#cde5f5", tag: "OFFICE LAN · VLAN 10",  sub: "172.16.0.0/26",   tagColor: "#0c5a78" },
        { x: 778, y: 16,  w: 326, h: 388, fill: "#eefaf1", stroke: "#c4e9ce", tag: "SERVER DMZ · VLAN 20",  sub: "172.16.0.64/28",  tagColor: "#007536" },
      ];
      for (const z of zones) {
        zonesGroup.append(
          svgEl("rect", { x: z.x, y: z.y, width: z.w, height: z.h, rx: 18, fill: z.fill, stroke: z.stroke, "stroke-width": 1.25 }),
          svgEl("text", { x: z.x + 16, y: z.y + 24, fill: z.tagColor, "font-size": 10.5, "font-weight": 700, "letter-spacing": "0.06em" }, z.tag),
          svgEl("text", { x: z.x + z.w - 16, y: z.y + 24, fill: "#646b66", "font-size": 10.5, "text-anchor": "end", "font-family": "var(--mono, ui-monospace, monospace)" }, z.sub),
        );
      }
      this.svg.append(zonesGroup);

      // 2) Smooth Cubic Bezier Wires
      const linksGroup = svgEl("g", { id: "topo-links", fill: "none" });
      const addCurve = (key, curve, dashed, hidden) => {
        const path = svgEl("path", {
          d: svgCurveD(curve),
          stroke: "#cfdcd2",
          "stroke-width": dashed ? 1.5 : 2.5,
          "stroke-linecap": "round",
          ...(dashed ? { "stroke-dasharray": "5 5" } : {}),
          ...(hidden ? { opacity: 0 } : {}),
        });
        linksGroup.append(path);
        this.svgLinks.set(key, path);
        return path;
      };

      for (const [id, pos] of Object.entries(NODE_POS)) {
        if (id === "router") continue;
        addCurve(`node:${id}`, curveToRouter(id), Boolean(pos.dynamic), Boolean(pos.dynamic));
      }

      // Direct VLAN 10 L2 Bridge link between Client PC and Insider PC + NetGuard sensor tap
      addCurve("intra:office", curveIntra("172.16.0.10", "172.16.0.20"), false, false);
      const tapPath = svgEl("path", {
        d: "M 176 318 L 176 210 L 486 210",
        stroke: "#cfdcd2", "stroke-width": 1.4, "stroke-dasharray": "4 5", "stroke-linecap": "round",
      });
      linksGroup.append(tapPath);
      this.svgLinks.set("sensor:office", tapPath);

      linksGroup.append(
        svgEl("text", { x: 176, y: 386, fill: "#646b66", "font-size": 10.5, "text-anchor": "middle" }, "VLAN 10 L2 Bridge · ng-office"),
      );

      // Intra-LAN MAC-blocked ARP pill
      const intraBadge = svgEl("g", { opacity: 0 });
      intraBadge.append(
        svgEl("rect", { x: 106, y: 368, width: 140, height: 22, rx: 11, fill: "#fdeceb", stroke: "#c5282c", "stroke-width": 1.2 }),
        svgEl("text", { x: 176, y: 382.5, fill: "#991b1b", "font-size": 10, "font-weight": 700, "text-anchor": "middle" }, "L3 blocked · L2 ARP"),
      );
      linksGroup.append(intraBadge);
      this.intraBlockedBadge = intraBadge;

      // Clean gateway IP micro-pills near router ports
      const gwPills = [
        { x: 438, y: 146, txt: "gw .1" },
        { x: 438, y: 278, txt: "gw .1" },
        { x: 684, y: 196, txt: "gw .65" },
      ];
      for (const gp of gwPills) {
        linksGroup.append(
          svgEl("rect", { x: gp.x - 24, y: gp.y - 9, width: 48, height: 18, rx: 9, fill: "#ffffff", stroke: "#dce6de", "stroke-width": 1 }),
          svgEl("text", { x: gp.x, y: gp.y + 3.5, fill: "#535a55", "font-size": 9.5, "font-weight": 500, "text-anchor": "middle", "font-family": "var(--mono, ui-monospace, monospace)" }, gp.txt),
        );
      }

      this.svg.append(linksGroup);

      // 3) Center Hub: Your Machine (Cisco-style Router + NetGuard Firewall Shield)
      this._buildRouterNode();

      // 4) Host Cards
      const nodesGroup = svgEl("g", { id: "topo-nodes" });
      for (const [id, pos] of Object.entries(NODE_POS)) {
        if (id === "router") continue;
        nodesGroup.append(this._buildHostNode(id, pos));
      }
      this.svg.append(nodesGroup);
    },

    _buildRouterNode() {
      const g = svgEl("g", { class: "topo-node", tabindex: 0, role: "button", "aria-label": "Inspect Your Machine Host Router and NetGuard Firewall" });

      // Soft ambient inspection halo
      const halo = svgEl("circle", { cx: 560, cy: 210, r: 84, fill: "#d0f9d9", opacity: 0.35 });
      const pulseRing = svgEl("circle", { cx: 560, cy: 210, r: 76, fill: "none", stroke: "#009a4d", "stroke-width": 2.5, opacity: 0.25 });

      // Incoming Firewall Barrier Walls (glow crimson when actively blocking!)
      const leftWall = svgEl("line", {
        x1: SHIELD_X_LEFT, y1: 128, x2: SHIELD_X_LEFT, y2: 292,
        stroke: "#c5282c", "stroke-width": 4.5, "stroke-linecap": "round", opacity: 0,
      });
      const rightWall = svgEl("line", {
        x1: SHIELD_X_RIGHT, y1: 140, x2: SHIELD_X_RIGHT, y2: 280,
        stroke: "#c5282c", "stroke-width": 4.5, "stroke-linecap": "round", opacity: 0,
      });

      // Main white circular router chassis (Cisco Packet Tracer silhouette!)
      const body = svgEl("circle", {
        cx: 560, cy: 210, r: 66, fill: "#ffffff", stroke: "#009a4d", "stroke-width": 2.5, filter: "url(#card-shadow)",
      });

      // Classic Cisco 4-way router arrows subtly etched inside circle
      const arrows = svgEl("g", { stroke: "#009a4d", "stroke-width": 2.2, "stroke-linecap": "round", "stroke-linejoin": "round", fill: "none", opacity: 0.32 });
      arrows.append(
        svgEl("path", { d: "M526 210 H544 M538 204 L544 210 L538 216" }),
        svgEl("path", { d: "M594 210 H576 M582 204 L576 210 L582 216" }),
        svgEl("path", { d: "M560 176 V194 M554 188 L560 194 L566 188" }),
        svgEl("path", { d: "M560 244 V226 M554 232 L560 226 L566 232" }),
      );

      // Center NetGuard Shield Emblem
      const shield = svgEl("path", {
        d: "M560 184 L538 192 V208 C538 221 547.5 232.5 560 237 C572.5 232.5 582 221 582 208 V192 Z",
        fill: "#0f1512",
      });
      const shieldInner = svgEl("path", {
        d: "M552 210 L557.5 215.5 L569 203.5",
        fill: "none", stroke: "#3ac570", "stroke-width": 3, "stroke-linecap": "round", "stroke-linejoin": "round",
      });

      // Clear title ABOVE and status pill BELOW (zero cramped text inside the circle!)
      const topTag = svgEl("text", {
        x: 560, y: 102, fill: "#0f1512", "font-size": 14, "font-weight": 600, "text-anchor": "middle",
      }, "Your Machine · Host Router");
      const subTag = svgEl("text", {
        x: 560, y: 120, fill: "#535a55", "font-size": 11.5, "text-anchor": "middle",
      }, "NetGuard IDPS + Firewall");

      const statusPill = svgEl("rect", { x: 472, y: 294, width: 176, height: 26, rx: 13, fill: "#d0f9d9", stroke: "#8de0ad", "stroke-width": 1 });
      const statusText = svgEl("text", { x: 560, y: 311, fill: "#007536", "font-size": 11, "font-weight": 600, "text-anchor": "middle" }, "ROUTING · 0 BLOCKED");

      const ifaceTag = svgEl("text", {
        x: 560, y: 336, fill: "#646b66", "font-size": 10, "text-anchor": "middle", "font-family": "var(--mono, ui-monospace, monospace)",
      }, "ng-inet · ng-office · ng-dmz");

      // Crisp interface port dots
      const portDots = [ROUTER_PORTS.inet, ROUTER_PORTS.office, ROUTER_PORTS.dmz].map((p) =>
        svgEl("circle", { cx: p.x, cy: p.y, r: 5, fill: "#009a4d", stroke: "#ffffff", "stroke-width": 2 })
      );

      g.append(halo, pulseRing, leftWall, rightWall, body, arrows, shield, shieldInner, topTag, subTag, statusPill, statusText, ifaceTag, ...portDots);
      g.addEventListener("click", () => this.selectNode("router"));
      g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); this.selectNode("router"); } });
      this.svg.append(g);
      this.routerEls = { g, halo, pulseRing, leftWall, rightWall, body, shield, shieldInner, topTag, subTag, statusPill, statusText, ifaceTag };
    },

    _buildHostNode(id, pos) {
      const halfW = CARD_W / 2;
      const halfH = CARD_H / 2;
      const g = svgEl("g", {
        class: "topo-node",
        tabindex: pos.dynamic ? -1 : 0,
        role: "button",
        "aria-label": `Inspect ${pos.label} (${pos.ip})`,
        ...(pos.dynamic ? { opacity: 0, "pointer-events": "none" } : {}),
      });

      const isServer = pos.role === "server";
      const isAttacker = pos.role === "attacker" || pos.role === "insider";
      const accent = isAttacker ? "#c5282c" : isServer ? "#009a4d" : "#0e7490";
      const softBg = isAttacker ? "#fdeceb" : isServer ? "#e6f9ec" : "#e5f5fa";

      const ring = svgEl("rect", {
        x: pos.x - halfW - 4, y: pos.y - halfH - 4, width: CARD_W + 8, height: CARD_H + 8, rx: 16,
        fill: "none", stroke: accent, "stroke-width": 2.5, opacity: 0,
      });

      const card = svgEl("rect", {
        x: pos.x - halfW, y: pos.y - halfH, width: CARD_W, height: CARD_H, rx: 13,
        fill: "#ffffff", stroke: "#dce6de", "stroke-width": 1.5, filter: "url(#card-shadow)",
      });

      const iconBg = svgEl("rect", {
        x: pos.x - halfW + 10, y: pos.y - 17, width: 34, height: 34, rx: 9, fill: softBg,
      });
      const icon = this._nodeIcon(pos.role, pos.x - halfW + 27, pos.y, accent);

      const textX = pos.x - halfW + 52;
      const nameText = svgEl("text", { x: textX, y: pos.y - 7, fill: "#262d28", "font-size": 12.2, "font-weight": 600 }, pos.label);
      const ipText = svgEl("text", { x: textX, y: pos.y + 7.5, fill: "#535a55", "font-size": 10.5, "font-family": "var(--mono, ui-monospace, monospace)" }, pos.ip);
      const subText = svgEl("text", { x: textX, y: pos.y + 20, fill: "#646b66", "font-size": 9.2 }, pos.sub);

      // Live PPS pill (top-right)
      const badge = svgEl("g", { opacity: 0 });
      const badgeRect = svgEl("rect", { x: pos.x + 14, y: pos.y - halfH - 11, width: 58, height: 18, rx: 9, fill: "#0f1512" });
      const badgeText = svgEl("text", {
        x: pos.x + 43, y: pos.y - halfH + 1, fill: "#ffffff", "font-size": 9.2, "font-weight": 600, "text-anchor": "middle", "font-family": "var(--mono, ui-monospace, monospace)",
      }, "0 pps");
      badge.append(badgeRect, badgeText);

      // BLOCKED pill (top-left)
      const blockedPill = svgEl("g", { opacity: 0, display: "none", "aria-hidden": "true" });
      blockedPill.append(
        svgEl("rect", { x: pos.x - halfW, y: pos.y - halfH - 20, width: 64, height: 18, rx: 9, fill: "#c5282c" }),
        svgEl("text", { x: pos.x - halfW + 32, y: pos.y - halfH - 8, fill: "#ffffff", "font-size": 8.8, "font-weight": 700, "text-anchor": "middle" }, "BLOCKED"),
      );

      g.append(ring, card, iconBg, icon, nameText, ipText, subText, badge, blockedPill);
      g.addEventListener("click", () => this.selectNode(id));
      g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); this.selectNode(id); } });
      this.svgNodes.set(id, { g, ring, card, badge, badgeRect, badgeText, blockedPill, subText, pos, dynamic: Boolean(pos.dynamic) });
      return g;
    },

    _nodeIcon(role, cx, cy, color) {
      const g = svgEl("g", { stroke: color, fill: "none", "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round" });
      if (role === "server") {
        g.append(
          svgEl("rect", { x: cx - 8.5, y: cy - 9, width: 17, height: 7.5, rx: 2 }),
          svgEl("rect", { x: cx - 8.5, y: cy + 1.5, width: 17, height: 7.5, rx: 2 }),
          svgEl("circle", { cx: cx - 4.5, cy: cy - 5.2, r: 1.1, fill: color }),
          svgEl("circle", { cx: cx - 4.5, cy: cy + 5.2, r: 1.1, fill: color }),
        );
      } else if (role === "attacker" || role === "insider") {
        g.append(
          svgEl("rect", { x: cx - 9, y: cy - 8, width: 18, height: 14, rx: 2.5 }),
          svgEl("path", { d: `M${cx - 5} ${cy - 2.5} L${cx - 1.5} ${cy + 0.5} L${cx - 5} ${cy + 3.5}` }),
          svgEl("line", { x1: cx + 1, y1: cy + 3.5, x2: cx + 5.5, y2: cy + 3.5 }),
        );
      } else if (role === "external") {
        g.append(
          svgEl("circle", { cx, cy, r: 8.5 }),
          svgEl("line", { x1: cx - 8.5, y1: cy, x2: cx + 8.5, y2: cy }),
          svgEl("ellipse", { cx, cy, rx: 4, ry: 8.5 }),
        );
      } else {
        g.append(
          svgEl("rect", { x: cx - 9, y: cy - 8, width: 18, height: 12, rx: 2 }),
          svgEl("line", { x1: cx - 4.5, y1: cy + 8.5, x2: cx + 4.5, y2: cy + 8.5 }),
          svgEl("line", { x1: cx, y1: cy + 4, x2: cx, y2: cy + 8.5 }),
        );
      }
      return g;
    },

    // ---- External API called by app.js --------------------------------------------------------
    init(topo) {
      this.meta = topo;
      if (topo.node_stats) this.nodeStats = topo.node_stats;
      if (this.routerEls) {
        if (!topo.lab_mode) {
          const iface = (topo.router && topo.router.interfaces && topo.router.interfaces[0]) || "local";
          this.routerEls.subTag.textContent = `Local sensor (${iface})`;
          this.routerEls.ifaceTag.textContent = "Docker lab offline";
          if (this.modeNoteEl) {
            this.modeNoteEl.textContent = `Local capture on ${iface}`;
            this.modeNoteEl.hidden = false;
          }
          for (const [, ui] of this.svgNodes.entries()) {
            if (!ui.dynamic) ui.g.setAttribute("opacity", "0.55");
          }
        } else {
          this.routerEls.subTag.textContent = "NetGuard IDPS + Firewall";
          this.routerEls.ifaceTag.textContent = "ng-inet · ng-office · ng-dmz";
          if (this.modeNoteEl) this.modeNoteEl.hidden = true;
          for (const [, ui] of this.svgNodes.entries()) {
            if (!ui.dynamic) ui.g.setAttribute("opacity", "1");
          }
        }
      }
      this._updateRouterBanner();
      this._syncNodes(this._now());
      this._renderInspector();
    },

    onFlows(data) {
      if (!data) return;
      if (data.nodes) this.nodeStats = data.nodes;
      const items = Array.isArray(data.items) ? data.items : [];
      if (items.length > 0 && !this.hasTraffic) {
        this.hasTraffic = true;
        if (this.emptyEl) this.emptyEl.hidden = true;
      }
      if (this.paused || items.length === 0) {
        this._syncNodes(this._now());
        this._renderInspector();
        return;
      }

      const nowMs = this._now();
      for (const flow of items) {
        this._recordFlowVisuals(flow, nowMs);
      }
      this._pushTrace(items);
      this._syncNodes(nowMs);
      this._renderInspector();
    },

    onNodeStats(nodes) {
      this.nodeStats = nodes && typeof nodes === "object" ? nodes : {};
      this._syncNodes(this._now());
      this._renderInspector();
    },

    onAlert(alert) {
      if (!alert || this.paused) return;
      const nowMs = this._now();
      const src = this._resolveEntityToNode(alert.src_ip, alert.src_mac);
      if (src && NODE_POS[src]) {
        this._setNodeActivity(src, nowMs + 2500, "alert", alert.attack, alert.src_ip, nowMs);
      }
      this._syncNodes(nowMs);
      this._renderInspector();
    },

    onScores(scores) {
      this.scoresList = Array.isArray(scores) ? scores : [];
      this._syncNodes(this._now());
      this._renderInspector();
    },

    onBlocks(blocksMap) {
      this.blocks = blocksMap instanceof Map ? new Map(blocksMap) : new Map();
      this._updateRouterBanner();
      this._syncNodes(this._now());
      this._renderInspector();
    },

    onStats(stats) {
      if (!stats) return;
      this.firewallMode = stats.firewall;
      this._updateRouterBanner();
    },

    onReset() {
      this.hasTraffic = false;
      this.particles = [];
      this.bursts = [];
      this.trace = [];
      this.nodeStats = {};
      this.nodeActivity.clear();
      this.linkActivity.clear();
      this.blocks.clear();
      this.scoresList = [];
      this.routerPulseUntil = 0;
      this.routerDropUntil = 0;
      this.intraBlockedUntil = 0;
      if (this.emptyEl) this.emptyEl.hidden = false;
      for (const [, ui] of this.svgNodes.entries()) {
        if (ui.dynamic) ui.subText.textContent = ui.pos.sub;
      }
      const refNow = this._now();
      this._updateRouterBanner();
      this._syncNodes(refNow);
      this._drawCanvas(refNow);
      this._renderTrace();
      this._renderInspector();
    },

    // ---- Resolution helpers -------------------------------------------------------------------
    _resolveEntityToNode(ip, mac, reason) {
      const labMode = !this.meta || this.meta.lab_mode !== false;
      if (ip) {
        if (labMode && KNOWN_LAB_IPS.has(ip)) return ip;
        if (labMode) {
          const zones = (this.meta && this.meta.zones) || {};
          const officeNet = (zones.office && zones.office.subnet) || "172.16.0.0/26";
          const dmzNet = (zones.dmz && zones.dmz.subnet) || "172.16.0.64/28";
          if (inCidr(ip, officeNet)) return "office-other";
          if (inCidr(ip, dmzNet)) return "dmz-other";
          return "ext-other";
        }
        return isPrivateIp(ip) ? "office-other" : "ext-other";
      }
      if (mac) {
        if (labMode) {
          const dip = dockerMacToIp(mac);
          if (dip) return dip;
          if (reason && String(reason).includes("172.16.0.20")) return "172.16.0.20";
          return "office-other";
        }
        return "office-other";
      }
      return null;
    },

    _blockForNode(nodeId) {
      if (this.blocks.has(`ip:${nodeId}`)) return this.blocks.get(`ip:${nodeId}`);
      for (const b of this.blocks.values()) {
        const mapped = this._resolveEntityToNode(
          b.kind === "ip" ? b.value : null,
          b.kind === "mac" ? b.value : null,
          b.reason,
        );
        if (mapped === nodeId) return b;
      }
      return null;
    },

    _scoreForNode(nodeId) {
      let best = null;
      for (const s of this.scoresList) {
        const key = String(s.key || "");
        const isMac = key.startsWith("mac:");
        const val = key.replace(/^(ip|mac):/, "");
        const mapped = this._resolveEntityToNode(isMac ? null : val, isMac ? val : null, s.last_attack);
        if (mapped === nodeId && (!best || s.score > best.score)) best = s;
      }
      return best;
    },

    _setNodeActivity(nodeId, until, verdict, attack, lastIp, nowMs) {
      const prev = this.nodeActivity.get(nodeId);
      const prevAlive = prev && nowMs < prev.until;
      const newRank = VERDICT_RANK[verdict] || 0;
      const prevRank = prevAlive ? (VERDICT_RANK[prev.verdict] || 0) : -1;
      if (prevAlive && prevRank > newRank) {
        if (lastIp) prev.lastIp = lastIp;
        return;
      }
      this.nodeActivity.set(nodeId, {
        until: Math.max(until, prevAlive ? prev.until : 0),
        verdict,
        attack: attack || (prevAlive ? prev.attack : null),
        lastIp: lastIp || (prevAlive ? prev.lastIp : null),
      });
    },

    _setLinkActivity(linkKey, until, colour, verdict, nowMs) {
      const prev = this.linkActivity.get(linkKey);
      const prevAlive = prev && nowMs < prev.until;
      const newRank = VERDICT_RANK[verdict] || 0;
      const prevRank = prevAlive ? (VERDICT_RANK[prev.verdict] || 0) : -1;
      if (prevAlive && prevRank > newRank) return;
      this.linkActivity.set(linkKey, {
        until: Math.max(until, prevAlive ? prev.until : 0),
        colour,
        verdict,
      });
    },

    _updateRouterBanner() {
      if (!this.routerEls) return;
      const count = this.blocks.size;
      const activeDrop = this._now() < this.routerDropUntil;
      if (activeDrop) {
        this.routerEls.statusText.textContent = `DROPPING · ${count} BLOCKED`;
        this.routerEls.statusPill.setAttribute("fill", "#fdeceb");
        this.routerEls.statusPill.setAttribute("stroke", "#f5b5b2");
        this.routerEls.statusText.setAttribute("fill", "#c5282c");
      } else if (count > 0) {
        this.routerEls.statusText.textContent = `PROTECTING · ${count} BLOCKED`;
        this.routerEls.statusPill.setAttribute("fill", "#fdf0e4");
        this.routerEls.statusPill.setAttribute("stroke", "#f4c99e");
        this.routerEls.statusText.setAttribute("fill", "#c2410c");
      } else {
        this.routerEls.statusText.textContent = "ROUTING · 0 BLOCKED";
        this.routerEls.statusPill.setAttribute("fill", "#d0f9d9");
        this.routerEls.statusPill.setAttribute("stroke", "#8de0ad");
        this.routerEls.statusText.setAttribute("fill", "#007536");
      }
    },

    _flowColour(flow) {
      if (flow.verdict === "blocked") return "#c5282c";
      if (flow.verdict === "alert") return "#c2410c";
      return PROTO_COLOURS[flow.proto] || PROTO_COLOURS.OTHER;
    },

    _recordFlowVisuals(flow, nowMs) {
      const colour = this._flowColour(flow);
      const ttl = flow.verdict === "normal" ? 1300 : 2000;

      if (NODE_POS[flow.src]) {
        this._setNodeActivity(flow.src, nowMs + ttl, flow.verdict, flow.attack, flow.src_ip, nowMs);
      }
      if (NODE_POS[flow.dst] && !(flow.hop === "to-router" && flow.verdict === "blocked")) {
        const dstVerdict = flow.verdict === "alert" ? "alert" : "normal";
        this._setNodeActivity(flow.dst, nowMs + ttl, dstVerdict, flow.attack, flow.dst_ip, nowMs);
      }

      const markLink = (k) => this._setLinkActivity(k, nowMs + ttl, colour, flow.verdict, nowMs);
      const srcPos = NODE_POS[flow.src];
      const dstPos = NODE_POS[flow.dst];
      if (flow.hop === "intra") {
        const isClientInsider =
          (flow.src === "172.16.0.10" && flow.dst === "172.16.0.20") ||
          (flow.src === "172.16.0.20" && flow.dst === "172.16.0.10");
        if (isClientInsider) {
          markLink("intra:office");
          markLink("sensor:office");
        } else {
          if (srcPos && srcPos.zone !== "router") markLink(`node:${flow.src}`);
          if (dstPos && dstPos.zone !== "router") markLink(`node:${flow.dst}`);
          if (srcPos && srcPos.zone === "office") markLink("sensor:office");
        }
        if (flow.verdict === "blocked" && srcPos && srcPos.zone === "office" && flow.proto === "ARP") {
          this.intraBlockedUntil = nowMs + 2400;
        }
      } else {
        if (srcPos && srcPos.zone !== "router") markLink(`node:${flow.src}`);
        if (flow.hop === "routed" || flow.hop === "from-router") {
          if (dstPos && dstPos.zone !== "router") markLink(`node:${flow.dst}`);
          this.routerPulseUntil = Math.max(this.routerPulseUntil, nowMs + 1000);
        }
        if (flow.hop === "to-router" && flow.verdict === "blocked") {
          this.routerDropUntil = Math.max(this.routerDropUntil, nowMs + 1400);
          this.routerDropSide = srcPos && srcPos.zone === "dmz" ? "right" : "left";
        }
      }

      if (REDUCED_MOTION) return;

      const legs = buildPacketLegs(flow);
      const count = Math.min(5, 1 + Math.floor(Math.log2(Math.max(1, flow.count || 1))));
      const duration = flow.hop === "routed" ? 960 : flow.verdict === "blocked" ? 440 : 560;
      const tag = flow.verdict === "blocked"
        ? "DROP"
        : (flow.proto === "UDP" && flow.dport === 53 ? "DNS" : flow.proto === "TCP" && flow.dport === 80 ? "HTTP" : flow.proto);

      for (let i = 0; i < count; i++) {
        if (this.particles.length >= MAX_PARTICLES) {
          const idx = this.particles.findIndex((p) => p.verdict === "normal");
          this.particles.splice(idx >= 0 ? idx : 0, 1);
        }
        this.particles.push({
          legs,
          startMs: nowMs + i * (220 / count),
          duration,
          colour,
          verdict: flow.verdict,
          hop: flow.hop,
          label: i === 0 ? tag : "",
          radius: flow.verdict === "normal" ? 5 : 6,
          burstDone: false,
        });
      }
    },

    _pushTrace(items) {
      for (const f of items.slice(0, 2).reverse()) {
        const srcLabel = (NODE_POS[f.src] && NODE_POS[f.src].label) || f.src;
        const dstLabel = (NODE_POS[f.dst] && NODE_POS[f.dst].label) || f.dst;
        let pathText;
        if (f.hop === "intra") {
          const zoneName = (NODE_POS[f.src] && NODE_POS[f.src].zone === "dmz") ? "DMZ" : "VLAN 10";
          const suffix = (f.verdict === "blocked" && f.proto === "ARP") ? " · L3 blocked" : "";
          pathText = `${f.src_ip || srcLabel} → ${f.dst_ip || dstLabel} (${zoneName}${suffix})`;
        } else if (f.hop === "to-router" && f.verdict === "blocked") {
          pathText = `${f.src_ip || srcLabel} → Host Router  ✕ DROPPED`;
        } else if (f.hop === "to-router") {
          pathText = `${f.src_ip || srcLabel} → Host Router`;
        } else if (f.hop === "from-router") {
          pathText = `Host Router → ${f.dst_ip || dstLabel}`;
        } else {
          pathText = `${f.src_ip || srcLabel} → Host Router → ${f.dst_ip || dstLabel}`;
        }
        this.trace.unshift({
          verdict: f.verdict,
          proto: f.proto,
          count: f.count,
          pathText,
          attack: f.attack,
        });
      }
      if (this.trace.length > MAX_TRACE) this.trace.length = MAX_TRACE;
      this._renderTrace();
    },

    _renderTrace() {
      if (!this.traceEl) return;
      this.traceEl.replaceChildren();
      if (this.trace.length === 0) {
        this.traceEl.append(domEl("div", "topo-trace-empty", "No live packets yet — launch an attack or run traffic in the Docker lab."));
        return;
      }
      for (const t of this.trace) {
        const row = domEl("div", "topo-trace-row");
        const pillCls = t.verdict === "blocked" ? "tag blocked" : t.verdict === "alert" ? "tag alert" : "tag clean";
        const pillLabel = t.verdict === "blocked" ? "DROPPED" : t.verdict === "alert" ? "ALERT" : "NORMAL";
        row.append(
          domEl("span", pillCls, pillLabel),
          domEl("span", "mono trace-proto", t.proto),
          domEl("span", "mono trace-path", t.pathText),
          domEl("span", "mono trace-cnt", `×${t.count}`),
        );
        if (t.attack) row.append(domEl("span", "trace-atk", `· ${t.attack}`));
        this.traceEl.append(row);
      }
    },

    selectNode(nodeId) {
      this.selectedNode = this.selectedNode === nodeId ? null : nodeId;
      this._syncNodes(this._now());
      this._renderInspector();
    },

    _renderInspector() {
      if (!this.inspectorEl) return;
      const id = this.selectedNode;
      if (!id || !NODE_POS[id]) {
        this.inspectorEl.hidden = true;
        this.inspectorEl.replaceChildren();
        return;
      }
      const pos = NODE_POS[id];
      const st = this.nodeStats[id] || { tx: 0, rx: 0, dropped: 0 };
      const scoreObj = this._scoreForNode(id);
      const blockRec = this._blockForNode(id);
      const act = this.nodeActivity.get(id);

      this.inspectorEl.hidden = false;
      this.inspectorEl.replaceChildren();

      const gwDisplay = (this.meta && this.meta.router && this.meta.router.gateways.length)
        ? this.meta.router.gateways.join(" · ")
        : (this.meta && !this.meta.lab_mode ? "local capture" : "198.51.100.1 · 172.16.0.1 · 172.16.0.65");

      const row = domEl("div", "topo-insp-row");
      row.append(
        domEl("strong", "", pos.label),
        domEl("span", "mono insp-ip", id === "router" ? gwDisplay : (act && act.lastIp && pos.dynamic ? act.lastIp : pos.ip)),
        domEl("span", "insp-stat", `TX ${st.tx}/s · RX ${st.rx}/s${st.dropped ? ` · Dropped ${st.dropped}/s` : ""}`),
      );
      if (scoreObj) {
        row.append(domEl("span", scoreObj.score >= 70 ? "tag blocked" : "tag alert", `Risk ${scoreObj.score} · ${scoreObj.last_attack}`));
      }
      if (blockRec) {
        row.append(domEl("span", "tag blocked", `Blocked: ${blockRec.reason}`));
        if (this.callbacks.onUnblock) {
          const btn = domEl("button", "ghost", "Unblock");
          btn.type = "button";
          btn.onclick = () => this.callbacks.onUnblock(blockRec.key);
          row.append(btn);
        }
      }
      const closeBtn = domEl("button", "ghost insp-close", "Close");
      closeBtn.type = "button";
      closeBtn.onclick = () => this.selectNode(null);
      row.append(closeBtn);
      this.inspectorEl.append(row);
    },

    _syncNodes(nowMs) {
      for (const [id, ui] of this.svgNodes.entries()) {
        const st = this.nodeStats[id] || { tx: 0, rx: 0, dropped: 0 };
        const totalPps = st.tx + st.rx;
        const act = this.nodeActivity.get(id);
        const active = Boolean(act && nowMs < act.until);
        const blocked = this._blockForNode(id) !== null;
        const scoreObj = this._scoreForNode(id);
        const suspicious = Boolean(scoreObj && scoreObj.score >= 35);
        const selected = this.selectedNode === id;

        if (ui.dynamic) {
          const visible = active || totalPps > 0 || blocked || suspicious || selected;
          ui.g.setAttribute("opacity", visible ? "1" : "0");
          ui.g.setAttribute("pointer-events", visible ? "auto" : "none");
          ui.g.setAttribute("tabindex", visible ? "0" : "-1");
          const spoke = this.svgLinks.get(`node:${id}`);
          if (spoke) spoke.setAttribute("opacity", visible ? "1" : "0");
          ui.subText.textContent = (act && act.lastIp && visible) ? act.lastIp : ui.pos.sub;
        }

        ui.blockedPill.setAttribute("opacity", blocked ? "1" : "0");
        ui.blockedPill.setAttribute("display", blocked ? "inline" : "none");
        ui.blockedPill.setAttribute("aria-hidden", blocked ? "false" : "true");
        ui.g.setAttribute("aria-label",
          `Inspect ${ui.pos.label} (${ui.pos.ip})${blocked ? ", blocked" : ""}`);
        if (totalPps > 0) {
          const label = `${totalPps} pps`;
          const bw = Math.max(54, label.length * 6.2 + 14);
          ui.badge.setAttribute("opacity", "1");
          ui.badgeText.textContent = label;
          ui.badgeRect.setAttribute("width", String(bw));
          ui.badgeRect.setAttribute("x", String(ui.pos.x + CARD_W / 2 - bw));
          ui.badgeText.setAttribute("x", String(ui.pos.x + CARD_W / 2 - bw / 2));
          ui.badgeRect.setAttribute("fill", blocked ? "#c5282c" : (active && act.verdict === "alert" ? "#c2410c" : "#0f1512"));
        } else {
          ui.badge.setAttribute("opacity", "0");
        }

        if (blocked) {
          ui.card.setAttribute("stroke", "#c5282c");
          ui.ring.setAttribute("stroke", "#c5282c");
          ui.ring.setAttribute("opacity", "0.85");
        } else if (selected) {
          ui.card.setAttribute("stroke", "#009a4d");
          ui.ring.setAttribute("stroke", "#009a4d");
          ui.ring.setAttribute("opacity", "0.9");
        } else if ((active && act.verdict === "alert") || suspicious) {
          ui.card.setAttribute("stroke", "#c2410c");
          ui.ring.setAttribute("stroke", "#c2410c");
          ui.ring.setAttribute("opacity", "0.7");
        } else if (active) {
          ui.card.setAttribute("stroke", "#009a4d");
          ui.ring.setAttribute("stroke", "#3ac570");
          ui.ring.setAttribute("opacity", "0.5");
        } else {
          ui.card.setAttribute("stroke", "#dce6de");
          ui.ring.setAttribute("opacity", "0");
        }
      }

      if (this.routerEls) {
        const dropping = nowMs < this.routerDropUntil;
        const pulsing = nowMs < this.routerPulseUntil;
        const selected = this.selectedNode === "router";
        const hasBlocks = this.blocks.size > 0;
        this.routerEls.leftWall.setAttribute("opacity", (dropping && this.routerDropSide === "left") ? "0.95" : (hasBlocks ? "0.45" : "0"));
        this.routerEls.rightWall.setAttribute("opacity", (dropping && this.routerDropSide === "right") ? "0.95" : "0");
        if (dropping) {
          this.routerEls.body.setAttribute("stroke", "#c5282c");
          this.routerEls.pulseRing.setAttribute("stroke", "#c5282c");
          this.routerEls.pulseRing.setAttribute("opacity", "0.85");
          this.routerEls.halo.setAttribute("fill", "#fdeceb");
        } else if (selected || pulsing) {
          this.routerEls.body.setAttribute("stroke", "#009a4d");
          this.routerEls.pulseRing.setAttribute("stroke", "#3ac570");
          this.routerEls.pulseRing.setAttribute("opacity", "0.85");
          this.routerEls.halo.setAttribute("fill", "#d0f9d9");
        } else {
          this.routerEls.body.setAttribute("stroke", "#009a4d");
          this.routerEls.pulseRing.setAttribute("stroke", "#009a4d");
          this.routerEls.pulseRing.setAttribute("opacity", "0.2");
          this.routerEls.halo.setAttribute("fill", "#d0f9d9");
        }
        this._updateRouterBanner();
      }

      if (this.intraBlockedBadge) {
        this.intraBlockedBadge.setAttribute("opacity", nowMs < this.intraBlockedUntil ? "1" : "0");
      }

      for (const [key, path] of this.svgLinks.entries()) {
        const la = this.linkActivity.get(key);
        if (la && nowMs < la.until) {
          path.setAttribute("stroke", la.colour);
          path.setAttribute("stroke-width", la.verdict === "normal" ? "3" : "3.6");
        } else {
          path.setAttribute("stroke", "#cfdcd2");
          path.setAttribute("stroke-width", key.startsWith("sensor:") ? "1.4" : "2.4");
        }
      }
    },

    _startLoop() {
      const tickFrame = (nowMs) => {
        this.rafId = requestAnimationFrame(tickFrame);
        if (this.paused) return;
        if (nowMs - this.lastSyncMs > 150) {
          this.lastSyncMs = nowMs;
          this._syncNodes(nowMs);
        }
        this._drawCanvas(nowMs);
      };
      this.rafId = requestAnimationFrame(tickFrame);
    },

    _drawCanvas(nowMs) {
      if (!this.ctx || !this.canvas) return;
      const ctx = this.ctx;
      ctx.save();
      ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
      ctx.clearRect(0, 0, this.viewW, this.viewH);
      if (REDUCED_MOTION) { ctx.restore(); return; }

      // 1) Smooth glowing Packet Tracer-style packet dots + protocol pills
      const alive = [];
      for (const p of this.particles) {
        if (nowMs < p.startMs) { alive.push(p); continue; }
        const progress = (nowMs - p.startMs) / p.duration;
        if (progress >= 1) {
          if (p.verdict === "blocked" && p.hop === "to-router" && !p.burstDone) {
            p.burstDone = true;
            const endPt = sampleLegs(p.legs, 1);
            if (this.bursts.length < MAX_BURSTS) {
              this.bursts.push({ x: endPt.x, y: endPt.y, startMs: nowMs, duration: 760 });
            }
          }
          continue;
        }
        alive.push(p);

        const pt = this._toCanvas(sampleLegs(p.legs, progress));
        const tailPt = this._toCanvas(sampleLegs(p.legs, Math.max(0, progress - 0.08)));
        const s = Math.max(0.75, Math.min(1.25, this.scale));
        const r = p.radius * s;

        // Soft glowing trail
        ctx.beginPath();
        ctx.moveTo(tailPt.x, tailPt.y);
        ctx.lineTo(pt.x, pt.y);
        ctx.strokeStyle = p.colour + "55";
        ctx.lineWidth = r * 1.25;
        ctx.lineCap = "round";
        ctx.stroke();

        // Outer halo
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, r * (p.verdict === "normal" ? 1.55 : 2.0), 0, Math.PI * 2);
        ctx.fillStyle = p.colour + "24";
        ctx.fill();

        // Core packet dot
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, r, 0, Math.PI * 2);
        ctx.fillStyle = p.colour;
        ctx.fill();
        ctx.lineWidth = 1.75;
        ctx.strokeStyle = "#ffffff";
        ctx.stroke();

        // Crisp protocol pill riding right above the lead packet
        if (p.label) {
          const fs = Math.max(9, Math.round(9.5 * s));
          ctx.font = `700 ${fs}px "Geist Mono", ui-monospace, monospace`;
          const tw = ctx.measureText(p.label).width;
          const pw = tw + 10;
          const ph = fs + 6;
          const px = pt.x - pw / 2;
          const py = pt.y - r - ph - 5;
          ctx.fillStyle = "#ffffff";
          ctx.strokeStyle = p.colour;
          ctx.lineWidth = 1.2;
          ctx.beginPath();
          if (ctx.roundRect) ctx.roundRect(px, py, pw, ph, ph / 2);
          else ctx.rect(px, py, pw, ph);
          ctx.fill();
          ctx.stroke();
          ctx.fillStyle = p.colour;
          ctx.textAlign = "center";
          ctx.textBaseline = "middle";
          ctx.fillText(p.label, pt.x, py + ph / 2 + 0.5);
        }
      }
      this.particles = alive;

      // 2) Crisp crimson "✕ DROPPED" barrier ripples
      const liveBursts = [];
      for (const b of this.bursts) {
        const t = (nowMs - b.startMs) / b.duration;
        if (t >= 1) continue;
        liveBursts.push(b);
        const c = this._toCanvas(b);
        const s = Math.max(0.75, Math.min(1.25, this.scale));
        const ringR = (10 + 24 * t) * s;

        ctx.save();
        ctx.globalAlpha = 1 - t;
        ctx.beginPath();
        ctx.arc(c.x, c.y, ringR, 0, Math.PI * 2);
        ctx.strokeStyle = "#c5282c";
        ctx.lineWidth = 2.4;
        ctx.stroke();

        const fs = Math.max(9.5, Math.round(10.5 * s));
        ctx.font = `700 ${fs}px "Geist Mono", ui-monospace, monospace`;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillStyle = "#c5282c";
        ctx.fillText("✕ DROPPED", c.x, c.y - 14 - 16 * t);
        ctx.restore();
      }
      this.bursts = liveBursts;

      ctx.restore();
    },
  };

  window.NetGuardTopology = controller;
})();
