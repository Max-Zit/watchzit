// WatchZit network map: a drawing of the network that is live monitoring.
// Devices are pictures (built-in drawings or uploaded ones) placed by drag
// and drop, mounted in racks, and linked port to port by cables of
// different kinds that can bend at 90° or 45°. Colours show their state,
// cable widths the traffic. Own SVG code (the CSP allows only scripts of
// this console): wheel and pinch zoom around the pointer, drag to pan,
// semantic zoom. The same code drives kiosk displays (read only, maps
// change by themselves).
(function () {
  "use strict";
  // the asset version this script was loaded with: built-in pictures and
  // their index carry it, so an update is seen at once despite the cache
  var assetV = (function () { var s = document.currentScript, m = s && /[?&]v=([^&]+)/.exec(s.src); return m ? m[1] : ""; })();
  var root = document.getElementById("mapview");
  if (!root) return;
  var kioskBase = root.getAttribute("data-kiosk");
  var kioskMaps = kioskBase ? (root.getAttribute("data-maps") || "").split(",").filter(Boolean) : [];
  var mapID = kioskBase ? kioskMaps[0] : root.getAttribute("data-map");
  var svg = root.querySelector("svg.mapsvg");
  var vp = svg.querySelector("g.viewport");
  var gBg = svg.querySelector("g.bg"), gRacks = svg.querySelector("g.racks"), gLinks = svg.querySelector("g.links");
  var gNodes = svg.querySelector("g.nodes"), gHandles = svg.querySelector("g.handles") || svg.querySelector("g.nodes");
  // cable labels (ports, traffic, VLANs) above all cables, so none hides them
  var gLabels = svg.querySelector("g.labels") || gLinks;
  var panel = root.querySelector("[data-panel]");
  var hint = root.querySelector("[data-hint]");
  var saveState = root.querySelector("[data-save]");
  var upload = root.querySelector("[data-upload]");
  var NS = "http://www.w3.org/2000/svg";

  var RACK_W = 240, UH = RACK_W * 44 / 482; // a 19" unit at the drawing's scale
  var meta = null;          // name, devices, maps, words, uploaded pictures
  var lib = {}, libList = []; // built-in pictures (static/devices/index.json)
  var layout = { nodes: [], links: [], background: null, ha: [] };
  var live = { devices: {}, ports: {}, maps: {} };
  var view = { x: 0, y: 0, k: 1 };
  var editing = !kioskBase && root.getAttribute("data-edit") === "1";
  var selected = null;      // {type: "node"|"link", id}
  var path = null;          // shown path: {nodes: {id: true}, links: {id: true}}
  var pathPick = null;      // picking the two ends of a path: {a}
  var connectFrom = null, connecting = false, moveBg = false;
  var nextTmp = -1;         // ids of nodes and links not saved yet
  // the highest saved ids this editor knows: what the map added by itself
  // later is not removed for good when this editor saves without it
  var seen = { link: 0, node: 0 };
  function markSeen() {
    seen.link = 0; seen.node = 0;
    layout.links.forEach(function (k) { if (k.id > seen.link) seen.link = k.id; });
    layout.nodes.forEach(function (n) { if (n.id > seen.node) seen.node = n.id; });
  }
  var saving = false, dirty = false;
  var rev;                  // the state of the map this editor started from

  function T(s) { return (meta && meta.text[s]) || s; }
  function el(name, attrs, parent) {
    var e = document.createElementNS(NS, name);
    for (var k in attrs) if (attrs[k] !== undefined && attrs[k] !== null) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  function h(tag, attrs, text) {
    var e = document.createElement(tag);
    for (var k in attrs || {}) e.setAttribute(k, attrs[k]);
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function clear(g) { while (g.firstChild) g.removeChild(g.firstChild); }
  function nodeByID(id) { for (var i = 0; i < layout.nodes.length; i++) if (layout.nodes[i].id === id) return layout.nodes[i]; return null; }
  function linkByID(id) { for (var i = 0; i < layout.links.length; i++) if (layout.links[i].id === id) return layout.links[i]; return null; }
  function bits(v) {
    if (v === null || v === undefined) return "—";
    var u = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"], i = 0;
    while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
    return (v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)) + " " + u[i];
  }
  function store(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* private mode */ } }
  function load(k) { try { return JSON.parse(localStorage.getItem(k) || "null"); } catch (e) { return null; } }
  function cap(s) { return s ? s.charAt(0).toUpperCase() + s.slice(1) : ""; }
  function url(kind, id) {
    if (kioskBase) return kioskBase + "/" + kind + "/" + id;
    if (kind === "assets") return "/assets/" + id;
    return "/maps/" + id + "/" + kind;
  }

  // ---- kind symbols (24×24, stroked) for nodes without a picture
  var icons = {
    router: "M4 15h16v4H4zM7.5 17h.01M11 17h.01M8.5 11.5a5 5 0 0 1 7 0M6 9a8.5 8.5 0 0 1 12 0",
    "switch": "M4 9h13l-3-3M20 15H7l3 3",
    firewall: "M3 5h18v14H3zM3 10h18M3 15h18M9 5v5M15 10v5M9 15v4",
    server: "M4 4h16v7H4zM4 13h16v7H4zM8 7.5h.01M8 16.5h.01",
    pc: "M3 4h18v12H3zM8 20h8M12 16v4",
    printer: "M6 9V3h12v6M6 18H4v-7h16v7h-2M6 14h12v7H6z",
    ups: "M3 7h16v10H3zM21 10v4M11 9l-2 4h4l-2 4",
    accesspoint: "M12 18h.01M8.5 14.5a5 5 0 0 1 7 0M5 11a10 10 0 0 1 14 0",
    camera: "M3 8h13v9H3zM16 11l5-3v9l-5-3",
    other: "M12 3a9 9 0 1 0 .01 0M12 8v5M12 16h.01",
    submap: "M9 4 3 6v14l6-2 6 2 6-2V4l-6 2-6-2ZM9 4v14M15 6v14"
  };

  // ---- view: world → screen is p·k + (x, y)
  function applyView() {
    vp.setAttribute("transform", "translate(" + view.x + " " + view.y + ") scale(" + view.k + ")");
    svg.classList.toggle("far", view.k < 0.6);
    svg.classList.toggle("very-far", view.k < 0.32);
    svg.classList.toggle("near", view.k > 1.6);
    svg.classList.toggle("close", view.k > 1.2); // port names on cables
    if (!kioskBase) store("wz-map-view-" + mapID, view);
  }
  function toWorld(px, py) { return { x: (px - view.x) / view.k, y: (py - view.y) / view.k }; }
  function pointer(ev) { var r = svg.getBoundingClientRect(); return { x: ev.clientX - r.left, y: ev.clientY - r.top }; }
  function zoomAt(px, py, factor) {
    var k = Math.min(8, Math.max(0.05, view.k * factor));
    factor = k / view.k;
    view.x = px - (px - view.x) * factor;
    view.y = py - (py - view.y) * factor;
    view.k = k;
    applyView();
  }
  function animateTo(target) {
    var from = { x: view.x, y: view.y, k: view.k }, t0 = performance.now();
    function step(t) {
      var p = Math.min(1, (t - t0) / 240), e = p * (2 - p);
      view.x = from.x + (target.x - from.x) * e;
      view.y = from.y + (target.y - from.y) * e;
      view.k = from.k + (target.k - from.k) * e;
      applyView();
      if (p < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
  }
  function bounds() {
    var x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    layout.nodes.forEach(function (n) {
      if (path && !path.nodes[n.id]) return; // showing a path: fit it
      var b = box(n);
      x0 = Math.min(x0, n.x - b.w / 2 - 20); y0 = Math.min(y0, n.y - b.h / 2 - 30);
      x1 = Math.max(x1, n.x + b.w / 2 + (rackOf(n) ? 110 : 20)); y1 = Math.max(y1, n.y + b.h / 2 + 50); // mounted: name on the right
    });
    var bg = layout.background;
    if (bg && bg.asset && !layout.nodes.length) { x0 = bg.x; y0 = bg.y; x1 = bg.x + bg.w; y1 = bg.y + bgHeight(); }
    return isFinite(x0) ? { x0: x0, y0: y0, x1: x1, y1: y1 } : null;
  }
  function fit(animate) {
    var r = svg.getBoundingClientRect(), b = bounds();
    var t;
    if (!b) t = { x: r.width / 2, y: r.height / 2, k: 1 };
    else {
      var k = Math.min(2, Math.max(0.05, Math.min(r.width / (b.x1 - b.x0), r.height / (b.y1 - b.y0))));
      t = { k: k, x: r.width / 2 - (b.x0 + b.x1) / 2 * k, y: r.height / 2 - (b.y0 + b.y1) / 2 * k };
    }
    if (animate) animateTo(t); else { view = t; applyView(); }
  }

  // ---- pictures and sizes
  function picOf(n) {
    if (!n.icon) return null;
    if (n.icon.indexOf("lib:") === 0) {
      // a built-in picture, or the version of it changed in the picture library
      var rid = replacement(n.icon.slice(4));
      return rid ? assetPic(rid) : lib[n.icon.slice(4)] || null;
    }
    if (n.icon.indexOf("asset:") === 0) return assetPic(n.icon.slice(6));
    return null;
  }
  // assetPic: an uploaded picture with what the picture library says about it
  function assetPic(id) {
    var a = meta && meta.assets[id], m = (a && a.meta) || {};
    return { url: url("assets", id), w: (a && a.w) || 100, h: (a && a.h) || 100, show: m.show || 80, ports: m.ports || [], u: m.u || 0, fiber: m.fiber || 0, label: a ? a.name : "" };
  }
  function replacement(name) {
    var as = (meta && meta.assets) || {};
    for (var id in as) if (as[id].meta && as[id].meta.replaces === name) return id;
    return "";
  }
  function picURL(p) { return p.url || "/static/devices/" + p.name + ".svg?v=" + assetV; }
  function unitsOf(n) { if (n.rack_h) return n.rack_h; var p = picOf(n); return p && p.u ? p.u : 1; }
  // things that are not built for a rack can take part of its width, side
  // by side on a shelf: rack_w parts, the rack_x-th of them (0 = left)
  function partsOf(n) { return n.rack_w > 1 ? n.rack_w : 1; }
  function partOf(n) { var w = partsOf(n), x = Math.min(n.rack_x || 0, w - 1); return [x / w, (x + 1) / w]; }
  function unmount(n) { n.parent = 0; n.u = 0; delete n.rack_h; delete n.rack_w; delete n.rack_x; }
  // box is the drawn size of a node in world units
  function box(n) {
    if (n.kind === "rack") return { w: RACK_W + 34, h: n.u * UH + 40 };
    if (n.kind === "host") {
      var c = guestsOf(n).length, cols = hostCols(c), rows = Math.max(1, Math.ceil(c / cols));
      return { w: Math.max(280, cols * HOST_TILE_W + 20), h: HOST_HEAD + rows * HOST_TILE_H + 12 };
    }
    var p = picOf(n);
    if (rackOf(n)) {
      // a rack picture fills its units when it has the whole width and its
      // own height; anything else stands on a shelf
      var pt = partOf(n), whole = partsOf(n) === 1, rp = p && p.u && whole && (!n.rack_h || n.rack_h === p.u) ? p : null;
      return { w: RACK_W * (pt[1] - pt[0]), h: unitsOf(n) * UH, pic: rp, shelf: !rp && !!p && (!whole || unitsOf(n) > 1) };
    }
    if (p && hostOf(n)) { var s0 = Math.min(90 / p.w, 70 / p.h); return { w: p.w * s0, h: p.h * s0, pic: p }; }
    if (n.kind === "label") return { w: Math.max(40, (n.label || "").length * 9), h: 20 };
    if (p) { var w = n.size || p.show || 80; return { w: w, h: w * p.h / p.w, pic: p }; }
    var s = n.size || 48;
    return { w: s, h: s };
  }
  function rackTop(r) { return r.y - r.u * UH / 2; }
  // hypervisor hosts: a box with the virtual machines (and devices) that
  // run on it laid out in a grid, in the order of their place (u)
  var HOST_TILE_W = 130, HOST_TILE_H = 115, HOST_HEAD = 56;
  function rackOf(n) { var r = n.parent && nodeByID(n.parent); return r && r.kind === "rack" ? r : null; }
  function hostOf(n) { var r = n.parent && nodeByID(n.parent); return r && r.kind === "host" ? r : null; }
  function guestsOf(h) {
    return layout.nodes.filter(function (c) { return c.parent === h.id; }).sort(function (a, b) { return (a.u || 0) - (b.u || 0) || a.id - b.id; });
  }
  function hostCols(n) { return n <= 1 ? 1 : n <= 4 ? 2 : n <= 9 ? 3 : 4; }
  // place puts mounted nodes into their rack slots and guests into their host
  function place() {
    layout.nodes.forEach(function (n) {
      if (!n.parent) return;
      var r = nodeByID(n.parent);
      if (!r) { n.parent = 0; return; }
      if (r.kind === "host") {
        var gs = guestsOf(r), i = gs.indexOf(n), cols = hostCols(gs.length), b = box(r);
        n.x = r.x - b.w / 2 + 10 + (i % cols) * HOST_TILE_W + HOST_TILE_W / 2;
        n.y = r.y - b.h / 2 + HOST_HEAD + Math.floor(i / cols) * HOST_TILE_H + 42;
        return;
      }
      var u = unitsOf(n), pt = partOf(n);
      n.x = r.x - RACK_W / 2 + RACK_W * (pt[0] + pt[1]) / 2;
      n.y = rackTop(r) + (r.u - (n.u + u - 1)) * UH + u * UH / 2;
    });
  }
  // anchor is where a cable ends: the port on the picture, else the centre
  function anchor(n, slot) {
    var b = box(n);
    if (b.pic && b.pic.ports && slot >= 1 && slot <= b.pic.ports.length) {
      var p = b.pic.ports[slot - 1], s = b.w / b.pic.w;
      return { x: n.x - b.w / 2 + p[0] * s, y: n.y - b.h / 2 + p[1] * s, port: true };
    }
    return { x: n.x, y: n.y };
  }
  function bgHeight() {
    var bg = layout.background, a = bg && meta && meta.assets[bg.asset];
    return a && a.w && a.h ? bg.w * a.h / a.w : bg ? bg.w * 0.66 : 0;
  }

  // ---- state of things
  var rank = { paused: 0, up: 1, unknown: 2, warning: 3, down: 4 };
  function worse(a, b) { return (rank[b] || 0) > (rank[a] || 0) ? b : a || b; }
  function nodeStatus(n) {
    if (n.kind === "device") { var d = live.devices[n.device]; return d ? d.status : "unknown"; }
    if (n.kind === "submap") return live.maps[n.submap] || "unknown";
    if (n.kind === "item") { var vm = vmOf(n); return vm ? vmStatus(vm) : ""; }
    if (n.kind === "rack" || n.kind === "host") {
      var w = "";
      layout.nodes.forEach(function (c) { if (c.parent === n.id && c.kind === "device") w = worse(w, nodeStatus(c)); });
      if (n.kind === "host") [n.host_device].concat(n.host_devices || []).forEach(function (id) { if (id) { var hd = live.devices[id]; w = worse(w, hd ? hd.status : "unknown"); } });
      return w;
    }
    return "";
  }
  function deviceMeta(id) { var ds = (meta && meta.devices) || []; for (var i = 0; i < ds.length; i++) if (ds[i].id === id) return ds[i]; return null; }
  function mapMeta(id) { var ms = (meta && meta.maps) || []; for (var i = 0; i < ms.length; i++) if (ms[i].id === id) return ms[i]; return null; }
  function nodeName(n) {
    if (n.kind === "device") { var d = live.devices[n.device] || deviceMeta(n.device); return n.label || (d ? d.name : "?"); }
    if (n.kind === "submap") { var m = mapMeta(n.submap); return n.label || (m ? m.name : "?"); }
    if (n.kind === "item" && !n.label) { var p = picOf(n); return p && p.label ? p.label : ""; }
    if (n.kind === "host" && !n.label) {
      var hd = n.host_device && (live.devices[n.host_device] || deviceMeta(n.host_device));
      if (hd) return hd.name;
      var hp = picOf(n);
      return hp && hp.label ? hp.label : T("Hypervisor");
    }
    return n.label || "";
  }
  function port(n, ifIndex) {
    if (!n || n.kind !== "device" || !ifIndex) return null;
    var ps = live.ports[n.device];
    return ps ? ps[ifIndex] || null : null;
  }
  function linkState(k) {
    var a = nodeByID(k.a), b = nodeByID(k.b);
    var pa = port(a, k.a_if), pb = port(b, k.b_if);
    var ab = null, ba = null, speed = 0, down = false, known = !!(pa || pb);
    if (pa) { ab = pa.out; ba = pa.in; speed = pa.speed || 0; if (pa.admin && !pa.up) down = true; }
    if (pb) { if (ab === null || ab === undefined) ab = pb.in; if (ba === null || ba === undefined) ba = pb.out; speed = speed || pb.speed || 0; if (pb.admin && !pb.up) down = true; }
    var util = speed > 0 ? Math.max(ab || 0, ba || 0) / speed : 0;
    if (!known && nodeStatus(a) === "down" && nodeStatus(b) === "down") down = true;
    // spanning tree blocks the cable: at either end, in every tree of the
    // port (dashed), or in some VLANs — with PVST+ / MSTP the two ends may
    // block different VLANs, so both count, and a cable blocked in each of
    // its VLANs (at one end or the other) carries none of them
    var stp = null, stpAll = !!((pa && pa.stp_all) || (pb && pb.stp_all));
    [pa, pb].forEach(function (p) { ((p && p.stp) || []).forEach(function (v) { stp = stp || []; if (stp.indexOf(v) < 0) stp.push(v); }); });
    if (stp && !stpAll && stp.indexOf(0) < 0) {
      var lv = linkVLANs(k, { a: pa, b: pb });
      if (lv.length && lv.every(function (v) { return stp.indexOf(v.id) >= 0; })) stpAll = true;
    }
    // off: an end is switched off (not an alarm, but no traffic passes)
    var off = !!((pa && !pa.admin) || (pb && !pb.admin));
    return { a: pa, b: pb, ab: ab, ba: ba, speed: speed, util: util, down: down, off: off, known: known, stp: stp, stpAll: stpAll };
  }
  // ---- spanning tree: the role of each port, the root bridge
  var STP_ROLE = { root: "Root port", designated: "Designated", alternate: "Alternate (blocked)", backup: "Backup (blocked)", disabled: "Disabled" };
  var STP_STATE = { forwarding: "Forwarding", discarding: "Discarding", blocking: "Blocking", listening: "Listening", learning: "Learning", broken: "Broken", disabled: "Disabled" };
  // stpRolesText: the role and state of a port; with several trees (PVST+,
  // MSTP) the VLANs of the same role together ("Designated · Forwarding: VLAN 1-9")
  function stpRolesText(roles) {
    if (!roles || !roles.length) return "";
    function one(r) { return T(STP_ROLE[r.role] || r.role) + (r.state ? " · " + T(STP_STATE[r.state] || r.state) : ""); }
    if (roles.length === 1 && !roles[0].vlan) return one(roles[0]);
    var groups = {}, order = [];
    roles.forEach(function (r) { var k = one(r); if (!groups[k]) { groups[k] = []; order.push(k); } groups[k].push(r.vlan); });
    return order.map(function (k) { return k + ": VLAN " + ranges(groups[k]); }).join("; ");
  }
  // stpRootText: the trees a device is the root bridge of ("" when none)
  function stpRootText(d) {
    if (!d || !d.stp_root || !d.stp_root.length) return "";
    if (d.stp_root.length === 1 && !d.stp_root[0]) return T("Root bridge");
    return T("Root bridge of VLAN") + " " + ranges(d.stp_root);
  }
  // stpRootTag: a crown and ROOT over the root bridge (with PVST+ its VLANs)
  function stpRootTag(g, n, x, y) {
    var d = n.kind === "device" ? live.devices[n.device] : null, t = stpRootText(d);
    if (!t) return;
    var tg = el("g", { "class": "stproot", transform: "translate(" + x + " " + y + ")" }, g);
    el("path", { "class": "crown", d: "M0 0 L1.5 -8 L5 -4 L7 -10 L9 -4 L12.5 -8 L14 0 Z" }, tg);
    var vl = d.stp_root.length === 1 && !d.stp_root[0] ? "" : " " + (d.stp_root.length <= 3 ? "VLAN " + ranges(d.stp_root) : "×" + d.stp_root.length);
    el("text", { x: 18, y: 0 }, tg).textContent = T("ROOT") + vl;
    el("title", {}, tg).textContent = t;
  }
  function hasSTP() {
    for (var id in live.devices || {}) if (live.devices[id].stp_trees) return true;
    return false;
  }
  function slotName(n, slot) {
    var p = box(n).pic;
    if (!p || !slot) return "";
    var copper = p.ports.length - (p.fiber || 0);
    // only fibre ports (a patch panel): plain numbers
    return slot > copper && copper > 0 ? "SFP" + (slot - copper) : String(slot);
  }
  // guessSlot finds the picture port of an interface name (ether3 → 3,
  // sfp1 → first SFP cage, eth0 → 1).
  function guessSlot(n, name) {
    var p = box(n).pic;
    if (!p || !p.ports || !p.ports.length || !name) return 0;
    var m = /(\d+)\D*$/.exec(name);
    if (!m) return 0;
    var num = parseInt(m[1], 10), copper = p.ports.length - (p.fiber || 0);
    if (/^eth\d/i.test(name)) num += 1;
    if (/sfp|xe-|te\d/i.test(name) && p.fiber) num = copper + num;
    return num >= 1 && num <= p.ports.length ? num : 0;
  }

  // slotOf is the picture port a cable ends in: the chosen one, else the one
  // its interface name points to (ether2 → port 2)
  function slotOf(k, side) {
    if (k[side + "_slot"]) return k[side + "_slot"];
    var n = nodeByID(k[side]), p = port(n, k[side + "_if"]);
    return p ? guessSlot(n, p.name) : 0;
  }

  // ---- cable geometry: corners for the route, sampled curves
  function routePoints(k) {
    var a = nodeByID(k.a), b = nodeByID(k.b);
    var pa = anchor(a, slotOf(k, "a")), pb = anchor(b, slotOf(k, "b"));
    var raw = [pa].concat((k.points || []).map(function (p) { return { x: p[0], y: p[1] }; })).concat([pb]);
    // without a port the cable stops at the edge of the picture
    if (!pa.port) raw[0] = edgePoint(a, raw[1]);
    if (!pb.port) raw[raw.length - 1] = edgePoint(b, raw[raw.length - 2]);
    var route = k.route || "straight";
    if (route === "straight") return raw;
    var out = [raw[0]];
    if (route === "curve") {
      if (raw.length === 2) {
        var mx = (pa.x + pb.x) / 2;
        for (var t = 1; t <= 24; t++) out.push(bezier(pa, { x: mx, y: pa.y }, { x: mx, y: pb.y }, pb, t / 24));
        return out;
      }
      for (var i = 0; i < raw.length - 1; i++) {
        var p0 = raw[Math.max(0, i - 1)], p1 = raw[i], p2 = raw[i + 1], p3 = raw[Math.min(raw.length - 1, i + 2)];
        for (var s = 1; s <= 16; s++) {
          var u = s / 16, u2 = u * u, u3 = u2 * u;
          out.push({
            x: 0.5 * (2 * p1.x + (-p0.x + p2.x) * u + (2 * p0.x - 5 * p1.x + 4 * p2.x - p3.x) * u2 + (-p0.x + 3 * p1.x - 3 * p2.x + p3.x) * u3),
            y: 0.5 * (2 * p1.y + (-p0.y + p2.y) * u + (2 * p0.y - 5 * p1.y + 4 * p2.y - p3.y) * u2 + (-p0.y + 3 * p1.y - 3 * p2.y + p3.y) * u3)
          });
        }
      }
      return out;
    }
    for (var j = 1; j < raw.length; j++) {
      var q = raw[j - 1], r = raw[j], dx = r.x - q.x, dy = r.y - q.y;
      if (route === "ortho") {
        if (raw.length === 2) {
          // Z shape through the middle, starting the way the gap is wider
          if (Math.abs(dx) >= Math.abs(dy)) { var x2 = q.x + dx / 2; out.push({ x: x2, y: q.y }, { x: x2, y: r.y }); }
          else { var y2 = q.y + dy / 2; out.push({ x: q.x, y: y2 }, { x: r.x, y: y2 }); }
        } else out.push({ x: r.x, y: q.y });
      } else { // diagonal: straight, then 45°
        var m2 = Math.min(Math.abs(dx), Math.abs(dy));
        if (Math.abs(dx) > Math.abs(dy)) out.push({ x: r.x - Math.sign(dx) * m2, y: q.y });
        else out.push({ x: q.x, y: r.y - Math.sign(dy) * m2 });
      }
      out.push(r);
    }
    return out;
  }
  function edgePoint(n, to) {
    var b = box(n), dx = to.x - n.x, dy = to.y - n.y;
    if (!dx && !dy) return { x: n.x, y: n.y };
    var hw = b.w / 2 + 6, hh = b.h / 2 + 6;
    var s = Math.min(dx ? hw / Math.abs(dx) : Infinity, dy ? hh / Math.abs(dy) : Infinity);
    if (s >= 1) return { x: n.x, y: n.y };
    return { x: n.x + dx * s, y: n.y + dy * s };
  }
  function bezier(a, b, c, d, t) {
    var u = 1 - t;
    return { x: u * u * u * a.x + 3 * u * u * t * b.x + 3 * u * t * t * c.x + t * t * t * d.x, y: u * u * u * a.y + 3 * u * u * t * b.y + 3 * u * t * t * c.y + t * t * t * d.y };
  }
  function pathD(pts) { return pts.map(function (p, i) { return (i ? "L" : "M") + p.x.toFixed(1) + " " + p.y.toFixed(1); }).join(""); }
  function lengthOf(pts) { var l = 0; for (var i = 1; i < pts.length; i++) l += Math.hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y); return l; }
  function pointAlong(pts, dist) {
    for (var i = 1; i < pts.length; i++) {
      var seg = Math.hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y);
      if (dist <= seg || i === pts.length - 1) {
        var t = seg ? Math.min(1, dist / seg) : 0;
        return { x: pts[i - 1].x + (pts[i].x - pts[i - 1].x) * t, y: pts[i - 1].y + (pts[i].y - pts[i - 1].y) * t };
      }
      dist -= seg;
    }
    return pts[0];
  }

  // ---- drawing
  function render() {
    place();
    [gBg, gRacks, gLinks, gNodes].forEach(clear);
    if (gLabels !== gLinks) clear(gLabels);
    if (gHandles !== gNodes) clear(gHandles);
    drawBackground();
    layout.nodes.forEach(function (n) { if (n.kind === "rack") drawRack(n); else if (n.kind === "host") drawHost(n); });
    layout.ha.forEach(drawHA);
    layout.links.forEach(drawLink);
    drawTunnels();
    drawHostLinks();
    layout.nodes.forEach(function (n) { if (n.kind !== "rack" && n.kind !== "host") drawNode(n); });
    drawHandles();
    svg.classList.toggle("pathmode", !!path);
    svg.classList.toggle("vlanmode", !!vlan);
    root.classList.toggle("editing", editing);
    var del = root.querySelector('[data-act="delete"]');
    if (del) del.disabled = !selected;
  }

  function drawBackground() {
    var bg = layout.background;
    if (!bg || !bg.asset) return;
    el("image", { href: url("assets", bg.asset), x: bg.x, y: bg.y, width: bg.w, height: bgHeight(), opacity: bg.opacity, preserveAspectRatio: "none", "class": "bgimg" + (moveBg && editing ? " movable" : "") }, gBg);
  }

  function drawRack(n) {
    var st = nodeStatus(n), b = box(n), top = rackTop(n);
    var sel = selected && selected.type === "node" && selected.id === n.id;
    var g = el("g", { "class": "rack" + (st ? " s-" + st : "") + (sel ? " sel" : "") + onPath("nodes", n.id), "data-node": n.id }, gRacks);
    el("rect", { "class": "cab", x: n.x - b.w / 2, y: top - 30, width: b.w, height: n.u * UH + 40, rx: 6 }, g);
    el("rect", { "class": "inner", x: n.x - RACK_W / 2, y: top, width: RACK_W, height: n.u * UH }, g);
    for (var u = 1; u <= n.u; u++) {
      var y = top + (n.u - u) * UH;
      el("line", { "class": "uline", x1: n.x - RACK_W / 2, y1: y, x2: n.x + RACK_W / 2, y2: y }, g);
      el("text", { "class": "unum", x: n.x - RACK_W / 2 - 4, y: y + UH / 2 + 3, "text-anchor": "end" }, g).textContent = u;
    }
    el("text", { "class": "rname", x: n.x, y: top - 12, "text-anchor": "middle" }, g).textContent = (n.label || T("Rack")) + " · " + n.u + "U";
  }

  // drawHost: a hypervisor host — its type and name on top, the virtual
  // machines inside (drawn as nodes of their own)
  function drawHost(n) {
    var st = nodeStatus(n), b = box(n), x0 = n.x - b.w / 2, y0 = n.y - b.h / 2;
    var sel = selected && selected.type === "node" && selected.id === n.id;
    var g = el("g", { "class": "host" + (st ? " s-" + st : "") + (sel ? " sel" : "") + onPath("nodes", n.id), "data-node": n.id }, gRacks);
    el("rect", { "class": "hostbox", x: x0, y: y0, width: b.w, height: b.h, rx: 10 }, g);
    var p = picOf(n);
    if (p) el("image", { href: picURL(p), x: x0 + 10, y: y0 + 8, width: 120, height: 32 }, g);
    el("text", { "class": "hname", x: x0 + (p ? 140 : 14), y: y0 + 29 }, g).textContent = nodeName(n);
    if (st) el("circle", { "class": "dot", cx: x0 + b.w - 14, cy: y0 + 24, r: 6 }, g);
    if (!guestsOf(n).length) el("text", { "class": "hhint", x: n.x, y: y0 + HOST_HEAD + 50, "text-anchor": "middle" }, g).textContent = editing ? T("Drag virtual machines here.") : T("No virtual machines yet.");
    el("title", {}, g).textContent = nodeName(n) + (st ? " — " + T(cap(st)) : "");
  }

  // haRole: ACTIVE or STANDBY over a device that reports its HA role (VRRP)
  function haRole(g, n, x, y, anchor) {
    var d = n.kind === "device" ? live.devices[n.device] : null;
    if (!d || !d.ha) return;
    el("text", { "class": "harole r-" + d.ha, x: x, y: y, "text-anchor": anchor }, g).textContent = d.ha === "master" ? T("ACTIVE") : T("STANDBY");
  }
  function drawNode(n) {
    var st = nodeStatus(n), b = box(n);
    var sel = selected && selected.type === "node" && selected.id === n.id;
    var g = el("g", { "class": "node n-" + n.kind + (st ? " s-" + st : "") + (sel ? " sel" : "") + (connectFrom === n.id ? " from" : "") + (rackOf(n) ? " mounted" : "") + (hostOf(n) ? " guest" : "") + (n.kind === "device" && live.devices[n.device] && live.devices[n.device].unreachable ? " unreach" : "") + (n.virtual ? " virtual" : "") + onPath("nodes", n.id) + (vlan && deviceInVLAN(n, vlan) ? " invlan" : ""),
      transform: "translate(" + n.x + " " + n.y + ")", "data-node": n.id }, gNodes);
    if (n.kind === "label") {
      el("text", { "class": "maplabel", y: 6, "text-anchor": "middle" }, g).textContent = n.label;
      return;
    }
    var p = picOf(n), name = nodeName(n);
    if (rackOf(n)) {
      // mounted: the front panel fills its units; a state stripe on the left
      var whole = partsOf(n) === 1, lastPart = (n.rack_x || 0) >= partsOf(n) - 1;
      if (b.pic) el("image", { href: picURL(b.pic), x: -b.w / 2, y: -b.h / 2, width: b.w, height: b.h, preserveAspectRatio: "none" }, g);
      else {
        el("rect", { "class": b.shelf ? "panel1u shelf" : "panel1u", x: -b.w / 2, y: -b.h / 2, width: b.w, height: b.h }, g);
        if (p && b.shelf) el("image", { href: picURL(p), x: -b.w / 2 + 3, y: -b.h / 2 + 2, width: b.w - 6, height: b.h - 4, preserveAspectRatio: "xMidYMax meet" }, g);
        else if (p) el("image", { href: picURL(p), x: -b.w / 2 + 4, y: -b.h / 2 + 1, width: b.h * 1.6, height: b.h - 2 }, g);
      }
      el("rect", { "class": "stripe", x: whole ? -b.w / 2 - 7 : -b.w / 2 + 1, y: -b.h / 2 + 1, width: whole ? 4 : 3, height: b.h - 2, rx: 2 }, g);
      el("rect", { "class": "ring", x: -b.w / 2 - 2, y: -b.h / 2 - 1, width: b.w + 4, height: b.h + 2, rx: 2 }, g);
      if (lastPart) el("text", { "class": "name side", x: b.w / 2 + 10, y: 4 }, g).textContent = name;
      else { // a neighbour stands to the right: the name goes on the shelf
        var max = Math.max(3, Math.floor(b.w / 6.2));
        el("text", { "class": "name inner", x: 0, y: -b.h / 2 + 10, "text-anchor": "middle" }, g).textContent = name.length > max ? name.slice(0, max - 1) + "…" : name;
        el("title", {}, g).textContent = name;
      }
      var hg = haOf(n);
      if (!hg || !haTight(hg)) haRole(g, n, b.w / 2 + 10, -10, "start"); // in a rack HA group the tag shows it
      stpRootTag(g, n, b.w / 2 + 10, 18);
    } else if (p) {
      if (st === "down") el("rect", { "class": "pulse", x: -b.w / 2 - 8, y: -b.h / 2 - 8, width: b.w + 16, height: b.h + 16, rx: 12 }, g);
      el("rect", { "class": "frame", x: -b.w / 2 - 5, y: -b.h / 2 - 5, width: b.w + 10, height: b.h + 10, rx: 8 }, g);
      el("image", { href: picURL(p), x: -b.w / 2, y: -b.h / 2, width: b.w, height: b.h }, g);
      if (st) el("circle", { "class": "dot", cx: b.w / 2 + 2, cy: -b.h / 2 - 2, r: 6 }, g);
      el("text", { "class": "name", y: b.h / 2 + 20, "text-anchor": "middle" }, g).textContent = name;
      haRole(g, n, b.w / 2 + 8, -b.h / 2 + 10, "start");
      stpRootTag(g, n, -b.w / 2 - 5, -b.h / 2 - 10);
    } else {
      if (st === "down") el("circle", { "class": "pulse", r: 34 }, g);
      el("rect", { "class": "ring", x: -30, y: -30, width: 60, height: 60, rx: 18 }, g);
      el("rect", { "class": "body", x: -24, y: -24, width: 48, height: 48, rx: 14 }, g);
      var kind = n.kind === "submap" ? "submap" : ((live.devices[n.device] || deviceMeta(n.device) || {}).kind || "other");
      el("path", { "class": "glyph", d: icons[kind] || icons.other, transform: "translate(-12 -12)" }, g);
      el("text", { "class": "name", y: 44, "text-anchor": "middle" }, g).textContent = name;
      stpRootTag(g, n, -30, -36);
    }
    var d = n.kind === "device" ? live.devices[n.device] || deviceMeta(n.device) : null;
    if (d && !rackOf(n)) {
      el("text", { "class": "addr", y: (p ? b.h / 2 + 35 : 60), "text-anchor": "middle" }, g).textContent = d.address + (d.down ? "  · " + d.down + " " + T("down") : "");
    }
    el("title", {}, g).textContent = name + (st ? " — " + T(cap(st)) : "");
  }

  function drawLink(k) {
    var a = nodeByID(k.a), b = nodeByID(k.b);
    if (!a || !b) return;
    var s = linkState(k), pts = routePoints(k);
    var cls = "link k-" + (k.kind || "ethernet") + (s.down ? " down" : "") + (selected && selected.type === "link" && selected.id === k.id ? " sel" : "");
    if (!s.down && s.known) cls += s.util > 0.8 ? " u3" : s.util > 0.5 ? " u2" : "";
    cls += onPath("links", k.id);
    if (vlan && vlanMatch(linkVLANs(k, s))) cls += " invlan";
    if (vlanMismatch(k, s)) cls += " vlanwarn";
    if (s.stpAll && !s.down) cls += " stpblock";
    if (path && path.standby && path.standby[k.id]) cls += " standby";
    var g = el("g", { "class": cls, "data-link": k.id }, gLinks);
    if (s.stpAll && !s.down) el("title", {}, g).textContent = T("Standby path, blocked by spanning tree");
    var gl = gLabels === gLinks ? g : el("g", { "class": cls + " labels" }, gLabels);
    var d = pathD(pts), w = 2.2 + Math.min(7, s.util * 9);
    if (k.kind === "fiber" || k.kind === "fiber-sm") w += 0.6;
    el("path", { "class": "hit", d: d }, g);
    if (k.kind === "dac") el("path", { "class": "casing", d: d, "stroke-width": (w + 2.5).toFixed(1) }, g);
    el("path", { "class": "wire", d: d, "stroke-width": w.toFixed(1) }, g);
    var len = lengthOf(pts);
    // port names exactly where the cable ends: on the port of the picture, or
    // where it leaves the picture; traffic in the middle (cables are drawn
    // over the pictures, like patch cords in front of a rack)
    var offA = anchor(a, slotOf(k, "a")).port ? 0 : Math.min(len * 0.4, edgeDist(a, pts[0], pts[1]));
    var offB = anchor(b, slotOf(k, "b")).port ? 0 : Math.min(len * 0.4, edgeDist(b, pts[pts.length - 1], pts[pts.length - 2]));
    var nameA = s.a ? s.a.name : k.a_slot ? slotName(a, k.a_slot) : "";
    var nameB = s.b ? s.b.name : k.b_slot ? slotName(b, k.b_slot) : "";
    // a short cord that does not end on a port of a picture: no room for names
    if (len < 70 && offA) nameA = "";
    if (len < 70 && offB) nameB = "";
    // longer names (SFP2, ether12) in a smaller font, to stay on their port
    if (nameA) { var pa = pointAlong(pts, offA); label(gl, "port" + (nameA.length > 2 ? " long" : ""), pa.x, pa.y, nameA); }
    if (nameB) { var pb = pointAlong(pts, len - offB); label(gl, "port" + (nameB.length > 2 ? " long" : ""), pb.x, pb.y, nameB); }
    var text = "";
    if (vlan) {
      var pv = findVLAN(linkVLANs(k, s), vlan);
      text = "VLAN " + vlan + (pv ? " · " + (pv.tagged ? T("tagged") : T("untagged")) : "");
    } else if (s.ab !== null && s.ab !== undefined && len > 190) text = "→ " + bits(s.ab) + "  ← " + bits(s.ba);
    var mid = pointAlong(pts, len / 2);
    if (text) label(gl, vlan ? "vlanpick" : "traffic", mid.x, mid.y, text);
    // the VLAN mode (access / trunk, native VLAN) and the VXLAN VNI
    var vt = vlan ? "" : modeText(linkMode(k, s), 30);
    if (k.vni) vt = (vt ? vt + " · " : "") + "VNI " + k.vni;
    // the cable's own label, small like the port numbers, then the VLAN mode
    var ly = mid.y + (text ? 8 : 0);
    if (k.label) { label(gl, "cname", mid.x, ly, k.label); ly += 5; }
    if (vt && len > 120) label(gl, "vlan", mid.x, ly, vt);
  }
  // VXLAN tunnels the devices report, between devices on the map (a cable
  // of kind VXLAN with the same VNI between them stands for it)
  function drawTunnels() {
    (live.tunnels || []).forEach(function (t) {
      var a = nodeOfDevice(t.a), b = nodeOfDevice(t.b);
      if (!a || !b) return;
      var drawn = layout.links.some(function (k) {
        var ka = nodeByID(k.a), kb = nodeByID(k.b);
        return k.kind === "vxlan" && (!k.vni || k.vni === t.vni) && ka && kb && ((ka.device === t.a && kb.device === t.b) || (ka.device === t.b && kb.device === t.a));
      });
      if (drawn) return;
      // an arc to the side, so a tunnel stays apart from the cables (and
      // visible between devices in the same rack)
      var pa = anchor(a), pb = anchor(b), dx = pb.x - pa.x, dy = pb.y - pa.y, d = Math.max(1, Math.hypot(dx, dy)), off = 40 + d * 0.15;
      var c = { x: (pa.x + pb.x) / 2 - dy / d * off, y: (pa.y + pb.y) / 2 + dx / d * off };
      if (rackOf(a) && a.parent === b.parent) { // the same rack: out of its right side
        var right = Math.max(a.x + box(a).w / 2, b.x + box(b).w / 2);
        pa = { x: a.x + box(a).w / 2, y: a.y };
        pb = { x: b.x + box(b).w / 2, y: b.y };
        c = { x: right + 150 + d * 0.3, y: (pa.y + pb.y) / 2 };
      }
      var g = el("g", { "class": "tunnel" }, gLinks);
      el("path", { "class": "wire", d: "M" + pa.x + " " + pa.y + "Q" + c.x + " " + c.y + " " + pb.x + " " + pb.y }, g);
      el("title", {}, g).textContent = "VXLAN VNI " + t.vni + (t.name ? " (" + t.name + ")" : "") + " — " + nodeName(a) + " ↔ " + nodeName(b);
      label(g, "vlan", (pa.x + 2 * c.x + pb.x) / 4, (pa.y + 2 * c.y + pb.y) / 4, "VXLAN " + t.vni);
    });
  }
  // drawHostLinks: a dashed line from each hypervisor box to the physical
  // server it runs on, edge to edge (not a cable; paths go along it)
  function drawHostLinks() {
    layout.nodes.forEach(function (h) {
      if (h.kind !== "host") return;
      hostServers(h).forEach(function (srv) {
        var a = edgePoint(h, srv), b = edgePoint(srv, h);
        var g = el("g", { "class": "hostlink" + (path && path.hostlinks && path.hostlinks[h.id + ":" + srv.id] ? " onpath" : "") }, gLinks);
        el("path", { "class": "wire", d: "M" + a.x + " " + a.y + "L" + b.x + " " + b.y }, g);
        el("title", {}, g).textContent = nodeName(h) + " — " + T("runs on") + " " + nodeName(srv);
      });
    });
  }
  // edgePoint: where the line from n towards o leaves the box of n
  function edgePoint(n, o) {
    var b = box(n), dx = o.x - n.x, dy = o.y - n.y;
    if (!dx && !dy) return { x: n.x, y: n.y };
    var t = Math.min(dx ? (b.w / 2 + 4) / Math.abs(dx) : Infinity, dy ? (b.h / 2 + 4) / Math.abs(dy) : Infinity, 1);
    return { x: n.x + dx * t, y: n.y + dy * t };
  }
  function nodeOfDevice(id) {
    for (var i = 0; i < layout.nodes.length; i++) if (layout.nodes[i].kind === "device" && layout.nodes[i].device === id) return layout.nodes[i];
    return null;
  }
  // edgeDist: how far along the segment p0→p1 (p0 the centre of n) the
  // cable leaves the picture of n
  function edgeDist(n, p0, p1) {
    var b = box(n), dx = p1.x - p0.x, dy = p1.y - p0.y, l = Math.hypot(dx, dy);
    if (!l) return 0;
    var t = Math.min(dx ? b.w / 2 / Math.abs(dx) : Infinity, dy ? b.h / 2 / Math.abs(dy) : Infinity);
    return Math.min(l, t * l);
  }
  function label(g, cls, x, y, text) {
    el("text", { "class": "lbl " + cls, x: x, y: cls === "traffic" ? y + 4 : y, "text-anchor": "middle", "dominant-baseline": cls === "traffic" ? "auto" : "central" }, g).textContent = text;
  }
  // bend handles of the selected cable (editing)
  function drawHandles() {
    if (!editing || !selected || selected.type !== "link") return;
    var k = linkByID(selected.id);
    if (!k) return;
    var a = nodeByID(k.a), b = nodeByID(k.b);
    var raw = [anchor(a, slotOf(k, "a"))].concat((k.points || []).map(function (p) { return { x: p[0], y: p[1] }; })).concat([anchor(b, slotOf(k, "b"))]);
    for (var i = 0; i < raw.length - 1; i++) {
      var m = { x: (raw[i].x + raw[i + 1].x) / 2, y: (raw[i].y + raw[i + 1].y) / 2 };
      var add = el("g", { "class": "addh", "data-add": i, transform: "translate(" + m.x + " " + m.y + ")" }, gHandles);
      el("circle", { r: 7 }, add);
      el("path", { d: "M-3.5 0h7M0 -3.5v7" }, add);
    }
    (k.points || []).forEach(function (p, j) { el("circle", { "class": "handle", cx: p[0], cy: p[1], r: 6, "data-handle": j }, gHandles); });
  }

  // ---- side panel
  function closePanel() { panel.hidden = true; panel.innerHTML = ""; }
  function openPanel(title, status) {
    panel.innerHTML = "";
    var head = h("div", { "class": "mp-head" });
    head.appendChild(h("b", {}, title));
    if (status) { var b = h("span", { "class": "badge " + badgeClass(status) }); b.appendChild(h("i")); b.appendChild(document.createTextNode(T(cap(status)))); head.appendChild(b); }
    var x = h("button", { type: "button", "class": "iconbtn mp-close", title: T("Close"), "aria-label": T("Close") }, "×");
    x.addEventListener("click", function () { selected = null; closePanel(); render(); });
    head.appendChild(x);
    panel.appendChild(head);
    panel.hidden = false;
    return panel;
  }
  function badgeClass(s) { return { up: "ok", down: "bad", warning: "warn", paused: "muted", unknown: "muted" }[s] || "muted"; }
  function row(dl, k, v) { dl.appendChild(h("dt", {}, k)); var dd = h("dd"); if (typeof v === "string") dd.textContent = v; else dd.appendChild(v); dl.appendChild(dd); }
  // fromMap marks links from the map, so the page offers a way back
  function fromMap() { return kioskBase ? "" : "?map=" + mapID; }
  function btn(text, href, cls) { return h("a", { "class": "btn " + (cls || "secondary") + " sm", href: href }, text); }
  function button(text, cls, fn) { var b = h("button", { type: "button", "class": "btn " + (cls || "secondary") + " sm" }, text); b.addEventListener("click", fn); return b; }
  function field(p, text, input) { var l = h("label", {}, text); l.appendChild(input); p.appendChild(l); return input; }
  function select(options, value, fn) {
    var s = h("select");
    options.forEach(function (o) { var op = h("option", { value: o[0] }, o[1]); if (String(o[0]) === String(value)) op.selected = true; s.appendChild(op); });
    s.addEventListener("change", function () { fn(s.value); });
    return s;
  }
  function range(min, max, step, value, fn) {
    var r = h("input", { type: "range", min: min, max: max, step: step });
    r.value = value;
    r.addEventListener("input", function () { fn(parseFloat(r.value)); });
    return r;
  }

  function showNode(n) {
    var st = nodeStatus(n);
    if (n.kind === "label") {
      if (!editing) { closePanel(); return; }
      var p0 = openPanel(T("Text"));
      var inp = h("input", { value: n.label, maxlength: "200", "aria-label": T("Text") });
      inp.addEventListener("input", function () { n.label = inp.value; render(); changed(); });
      p0.appendChild(inp);
      return;
    }
    if (n.kind === "rack") { showRack(n); return; }
    if (n.kind === "host") { showHost(n); return; }
    var p = openPanel(nodeName(n) || T("Item"), st);
    var dl = h("dl", { "class": "facts" });
    var vmi = vmOf(n);
    if (vmi) vmFacts(dl, vmi);
    if (n.virtual && editing) {
      p.appendChild(dl);
      p.appendChild(h("p", { "class": "muted small" }, T("Shown by itself because its hypervisor runs it. Place it to change it or connect it.")));
      p.appendChild(button(T("Place on the map"), "primary", function () { pin(nodeByID(n.id)); render(); showSelection(); }));
      return;
    }
    if (n.kind === "device") {
      var d = live.devices[n.device] || deviceMeta(n.device) || {};
      row(dl, T("Address"), d.address || "");
      if (d.unreachable) p.appendChild(h("p", { "class": "muted small" }, T("Down because a device it depends on is down: the problem is there.")));
      row(dl, T("Kind"), T("kind:" + (d.kind || "other")));
      if (d.vendor) row(dl, T("Vendor"), d.vendor);
      if (d.checks !== undefined) row(dl, T("Checks"), d.checks + (d.down ? " · " + d.down + " " + T("down") : ""));
      var srt = stpRootText(d);
      if (srt || d.stp_trees) row(dl, T("Spanning tree"), srt || T("Not the root bridge"));
      p.appendChild(dl);
      var ps = live.ports[n.device];
      if (ps) {
        var list = h("ul", { "class": "mp-ports" });
        Object.keys(ps).sort(function (x, y) { return x - y; }).forEach(function (idx) {
          var pp = ps[idx];
          var li = h("li", { "class": !pp.admin ? "off" : pp.up ? "up" : "down" });
          li.appendChild(h("b", {}, pp.name));
          li.appendChild(h("span", {}, pp.in !== undefined && pp.in !== null ? "↓ " + bits(pp.in) + "  ↑ " + bits(pp.out) : !pp.admin ? T("Disabled") : pp.up ? T("Up") : T("No link")));
          list.appendChild(li);
        });
        p.appendChild(h("h3", {}, T("Ports")));
        p.appendChild(list);
      }
      if (!kioskBase) {
        // a line, Metrics, a line, the ways to connect, a line, and Edit device at the foot
        p.appendChild(h("hr", { "class": "panel-sep" }));
        var acts = h("div", { "class": "row" });
        acts.appendChild(btn(T("Metrics"), "/devices/" + n.device + fromMap(), "primary"));
        p.appendChild(acts);
        var conn = h("div", { "class": "row" });
        if (d.web) { var wa = btn(d.web_name || T("Open web interface"), d.web); wa.target = "_blank"; wa.rel = "noopener noreferrer"; conn.appendChild(wa); }
        (d.links || []).forEach(function (l) { var la = btn(l.name, l.url); la.target = "_blank"; la.rel = "noopener noreferrer"; conn.appendChild(la); });
        (d.tools || []).forEach(function (t) {
          var ta = btn(t.name, "/devices/" + n.device + "/open/" + t.id);
          // PassZit may open it signed in (see openWith in app.js)
          ta.setAttribute("data-open-tool", t.kind); ta.setAttribute("data-open-host", d.address || ""); ta.setAttribute("data-open-port", String(t.port || 0));
          ta.setAttribute("data-open-user", t.user || ""); ta.setAttribute("data-open-device", d.name || "");
          conn.appendChild(ta);
        });
        if (d.tools && d.tools.length) conn.appendChild(h("span", { "class": "pz-badge", "data-pz-badge": "" }));
        if (conn.children.length) {
          p.appendChild(h("hr", { "class": "panel-sep" }));
          p.appendChild(conn);
        }
        if (d.tools && d.tools.length && window.WatchZitPassZit) window.WatchZitPassZit.refresh();
        if (d.tools && d.tools.length) {
          // the tools need the Launcher paired with this console
          var lp = h("p", { "class": "muted small" }, T("SSH, Remote Desktop and the other tools open through the MaxZit Launcher.") + " ");
          lp.appendChild(h("a", { href: "/launcher" + fromMap() }, T("Set it up")));
          p.appendChild(lp);
        }
        if (conn.children.length) p.appendChild(h("hr", { "class": "panel-sep" }));
        if (meta && meta.can_edit) {
          var foot = h("div", { "class": "panel-foot" });
          foot.appendChild(btn(T("Edit device"), "/devices/" + n.device + "/edit" + fromMap(), "secondary"));
          p.appendChild(foot);
        }
      }
    } else if (n.kind === "submap" && !kioskBase) {
      var acts2 = h("div", { "class": "row mt" });
      acts2.appendChild(btn(T("Open map"), "/maps/" + n.submap, "primary"));
      p.appendChild(acts2);
    }
    if (!editing) return;
    // an item becomes a monitored device (picture, place and cables kept),
    // and a device can go back to being a plain item
    if (n.kind === "item" || n.kind === "device") {
      var on = {};
      layout.nodes.forEach(function (x) { if (x.kind === "device" && x !== n) on[x.device] = true; });
      var devs = (meta.devices || []).filter(function (d) { return !on[d.id]; }).sort(function (a, b) { return a.name.localeCompare(b.name); });
      field(p, T("Monitored device"), select([["0", T("None (picture only)")]].concat(devs.map(function (d) { return [String(d.id), d.name + " · " + d.address]; })), n.kind === "device" ? n.device : 0, function (v) {
        var id = +v;
        if (id) { n.kind = "device"; n.device = id; }
        else { n.kind = "item"; delete n.device; }
        render(); changed(); showSelection();
      }));
    }
    var lab = field(p, T("Label"), h("input", { value: n.label || "", maxlength: "200", placeholder: nodeName(n) }));
    lab.addEventListener("input", function () { n.label = lab.value; render(); changed(); });
    // picture
    p.appendChild(h("h3", {}, T("Picture")));
    var pic = picOf(n), prow = h("div", { "class": "mp-pic" });
    if (pic) prow.appendChild(h("img", { src: picURL(pic), alt: "" }));
    prow.appendChild(button(T("Change picture"), "secondary", function () {
      var id = n.id;
      pickPicture(function (icon) { var x = nodeByID(id); x.icon = icon; x.size = 0; fixMount(x); selected = { type: "node", id: id }; render(); changed(); showSelection(); }, n.kind !== "item", pictureVendor(n));
    }));
    p.appendChild(prow);
    if (!n.parent) field(p, T("Size"), range(20, 600, 2, box(n).w, function (v) { n.size = v; render(); changed(); }));
    if (n.kind === "device" || n.kind === "item") haField(p, n);
    // the hypervisor host it runs on (virtual machines and devices)
    var hosts = layout.nodes.filter(function (x) { return x.kind === "host"; });
    if (hosts.length && (n.kind === "device" || n.kind === "item")) {
      var hopts = [["0", T("None")]].concat(hosts.map(function (x) { return [String(x.id), nodeName(x)]; }));
      field(p, T("Runs on hypervisor"), select(hopts, hostOf(n) ? n.parent : 0, function (v) {
        var id = +v, was = hostOf(n);
        if (!id) { n.parent = 0; n.u = 0; if (was) { var wb = box(was); n.x = was.x + wb.w / 2 + 80; } }
        else { n.parent = id; n.u = guestsOf(nodeByID(id)).length + 1; }
        render(); changed(); showSelection();
      }));
    }
    // rack mounting
    var racks = layout.nodes.filter(function (r) { return r.kind === "rack"; });
    if (racks.length && !hostOf(n)) {
      p.appendChild(h("h3", {}, T("Rack")));
      var opts = [["0", T("Not in a rack")]].concat(racks.map(function (r) { return [String(r.id), (r.label || T("Rack")) + " · " + r.u + "U"]; }));
      field(p, T("Rack"), select(opts, n.parent || 0, function (v) {
        var id = +v;
        if (!id) { unmount(n); n.x += RACK_W + 60; }
        else { n.parent = id; if (!freeSpot(nodeByID(id), n, 0, n.rack_x)) n.u = 1; }
        render(); changed(); showSelection();
      }));
      if (rackOf(n)) {
        var r0 = nodeByID(n.parent);
        var us = h("input", { type: "number", min: "1", max: String(r0.u - unitsOf(n) + 1), value: String(n.u) });
        us.addEventListener("change", function () { n.u = Math.max(1, Math.min(r0.u - unitsOf(n) + 1, +us.value || 1)); render(); changed(); });
        field(p, T("Mounted at unit"), us);
        // height and width: things not built for a rack stand side by side
        var pic = picOf(n), hs = [["0", T("Like the picture") + " (" + (pic && pic.u ? pic.u : 1) + "U)"]];
        [1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20].forEach(function (k) { hs.push([String(k), k + "U"]); });
        var refit = function () { // keep it in the rack and off its neighbours
          if (n.u + unitsOf(n) - 1 > r0.u) n.u = Math.max(1, r0.u - unitsOf(n) + 1);
          if (!unitFree(r0, n.u, unitsOf(n), n)) freeSpot(r0, n, n.u, n.rack_x);
          render(); changed(); showSelection();
        };
        field(p, T("Height"), select(hs, String(n.rack_h || 0), function (v) { if (+v) n.rack_h = +v; else delete n.rack_h; refit(); }));
        field(p, T("Width"), select([["1", T("Whole width")], ["2", "1/2"], ["3", "1/3"], ["4", "1/4"]], String(partsOf(n)), function (v) {
          if (+v > 1) { n.rack_w = +v; n.rack_x = Math.min(n.rack_x || 0, +v - 1); } else { delete n.rack_w; delete n.rack_x; }
          refit();
        }));
        if (partsOf(n) > 1) {
          var xs = [];
          for (var k = 0; k < partsOf(n); k++) xs.push([String(k), k === 0 ? T("Left") : k === partsOf(n) - 1 ? T("Right") : String(k + 1)]);
          field(p, T("Position"), select(xs, String(n.rack_x || 0), function (v) { n.rack_x = +v; refit(); }));
        }
        p.appendChild(h("p", { "class": "muted small" }, T("Things not built for a rack (a NAS, a small switch, a mini PC) can take several units and part of the width, side by side on a shelf.")));
      }
    }
  }
  function fixMount(n) {
    if (!rackOf(n)) return;
    var r = nodeByID(n.parent);
    if (r && n.u + unitsOf(n) - 1 > r.u) n.u = Math.max(1, r.u - unitsOf(n) + 1);
  }
  // freeUnit finds the highest free position for hgt units in a rack (in
  // the part of the width self takes)
  function freeUnit(r, hgt, self) {
    for (var u = r.u - hgt + 1; u >= 1; u--) if (unitFree(r, u, hgt, self)) return u;
    return 0;
  }
  // unitFree: nothing else in units u…u+hgt-1 overlaps self's part of the width
  function unitFree(r, u, hgt, self) {
    var pt = self ? partOf(self) : [0, 1];
    for (var i = 0; i < layout.nodes.length; i++) {
      var c = layout.nodes[i];
      if (c.parent !== r.id || c === self) continue;
      var cp = partOf(c);
      if (c.u <= u + hgt - 1 && u <= c.u + unitsOf(c) - 1 && cp[0] < pt[1] - 1e-9 && pt[0] < cp[1] - 1e-9) return false;
    }
    return true;
  }
  // freeSpot puts n at the highest free place of a rack, trying every part
  // of the width it may take (the wanted unit and part first)
  function freeSpot(r, n, wantU, wantX) {
    var hgt = unitsOf(n), w = partsOf(n), us = [];
    if (wantU) us.push(wantU);
    for (var u = r.u - hgt + 1; u >= 1; u--) if (u !== wantU) us.push(u);
    for (var i = 0; i < us.length; i++) {
      for (var k = 0; k < w; k++) {
        n.rack_x = ((wantX || 0) + k) % w;
        if (us[i] >= 1 && us[i] + hgt - 1 <= r.u && unitFree(r, us[i], hgt, n)) { n.u = us[i]; return true; }
      }
    }
    n.rack_x = wantX || 0;
    return false;
  }

  var rackSizes = [4, 6, 9, 12, 15, 18, 22, 24, 27, 32, 36, 42, 45, 47, 48];
  function showRack(n) {
    var p = openPanel((n.label || T("Rack")) + " · " + n.u + "U", nodeStatus(n));
    var inside = layout.nodes.filter(function (c) { return c.parent === n.id; }).sort(function (a, b) { return b.u - a.u; });
    var list = h("ul", { "class": "mp-ports" });
    inside.forEach(function (c) {
      var st = nodeStatus(c);
      var li = h("li", { "class": st === "down" ? "down" : st === "up" ? "up" : "" });
      li.appendChild(h("b", {}, nodeName(c) || "—"));
      li.appendChild(h("span", {}, "U" + c.u + (unitsOf(c) > 1 ? "–" + (c.u + unitsOf(c) - 1) : "") + (partsOf(c) > 1 ? " · " + ((c.rack_x || 0) + 1) + "/" + partsOf(c) : "")));
      list.appendChild(li);
    });
    p.appendChild(h("h3", {}, T("Devices in rack")));
    p.appendChild(inside.length ? list : h("p", { "class": "muted small" }, "—"));
    if (!editing) return;
    var nm = field(p, T("Rack name"), h("input", { value: n.label || "", maxlength: "200" }));
    nm.addEventListener("input", function () { n.label = nm.value; render(); changed(); });
    var used = 0;
    inside.forEach(function (c) { used = Math.max(used, c.u + unitsOf(c) - 1); });
    field(p, T("Units"), select(rackSizes.filter(function (u) { return u >= used; }).map(function (u) { return [u, u + "U"]; }), n.u, function (v) { n.u = +v; render(); changed(); }));
    p.appendChild(h("p", { "class": "muted small" }, T("Drag devices into the rack; they snap to the units.")));
  }

  // ---- arranging a whole map by its links
  // The most connected thing goes on top, what hangs on it in the row below,
  // and so on (breadth first); every row is centred. Racks and hypervisor
  // boxes move as one with what is in them; things without a cable go into
  // a grid underneath. Texts stay where they are. Cancel undoes it.
  function arrange() {
    var top = layout.nodes.filter(function (n) { return !n.parent && n.kind !== "label"; });
    if (top.length < 2) return;
    var owner = function (id) {
      var n = nodeByID(id), seen = 0;
      while (n && n.parent && seen++ < 10) n = nodeByID(n.parent) || n;
      return n;
    };
    var adj = {};
    top.forEach(function (n) { adj[n.id] = {}; });
    layout.links.forEach(function (k) {
      var a = owner(k.a), b = owner(k.b);
      if (a && b && a !== b && adj[a.id] && adj[b.id]) { adj[a.id][b.id] = true; adj[b.id][a.id] = true; }
    });
    var degree = function (n) { return Object.keys(adj[n.id]).length; };
    var rank = { firewall: 0, router: 1, switch: 2 };
    var kindOf = function (n) { return n.kind === "device" ? ((live.devices[n.device] || deviceMeta(n.device) || {}).kind || "") : ""; };
    var order = top.slice().sort(function (a, b) {
      return degree(b) - degree(a) || ((rank[kindOf(a)] === undefined ? 9 : rank[kindOf(a)]) - (rank[kindOf(b)] === undefined ? 9 : rank[kindOf(b)])) || a.id - b.id;
    });
    var level = {}, rows = [];
    order.forEach(function (start) {
      if (level[start.id] !== undefined || degree(start) === 0) return;
      var base = rows.length, queue = [start];
      level[start.id] = base;
      while (queue.length) {
        var n = queue.shift(), lv = level[n.id];
        (rows[lv] = rows[lv] || []).push(n);
        Object.keys(adj[n.id]).map(function (id) { return nodeByID(+id); }).sort(function (a, b) { return degree(b) - degree(a) || a.id - b.id; }).forEach(function (m) {
          if (m && level[m.id] === undefined) { level[m.id] = lv + 1; queue.push(m); }
        });
      }
    });
    var loose = order.filter(function (n) { return level[n.id] === undefined; });
    var GAP_X = 70, GAP_Y = 110, y = 0;
    rows.forEach(function (row) {
      var widths = row.map(function (n) { return box(n).w; }), total = widths.reduce(function (s, w) { return s + w; }, 0) + GAP_X * (row.length - 1);
      var h0 = Math.max.apply(null, row.map(function (n) { return box(n).h; }));
      var x = -total / 2;
      row.forEach(function (n, i) { n.x = x + widths[i] / 2; n.y = y + h0 / 2; x += widths[i] + GAP_X; });
      y += h0 + GAP_Y;
    });
    if (loose.length) {
      var cols = Math.ceil(Math.sqrt(loose.length * 2)), cw = 0, ch = 0;
      loose.forEach(function (n) { var b = box(n); cw = Math.max(cw, b.w); ch = Math.max(ch, b.h); });
      loose.forEach(function (n, i) {
        n.x = (i % cols - (cols - 1) / 2) * (cw + GAP_X);
        n.y = y + Math.floor(i / cols) * (ch + GAP_Y / 2) + ch / 2;
      });
    }
    // bends drawn for the old places would lead the cables astray
    layout.links.forEach(function (k) { if (k.points && k.points.length) delete k.points; });
    place();
    render(); changed(); fit(true);
  }

  // ---- hypervisor hosts
  function hvList() {
    return libList.filter(function (i) { return i.type === "hypervisor"; }).map(function (i) { return ["lib:" + i.name, i.label]; });
  }
  function hostFields(p, n) {
    field(p, T("Hypervisor"), select(hvList(), n.icon || "lib:hv-esxi", function (v) { n.icon = v; render(); changed(); }));
    var ds = ((meta && meta.devices) || []).slice().sort(function (a, b) { return a.name.localeCompare(b.name); });
    field(p, T("Physical server"), select([["0", T("Choose the server")]].concat(ds.map(function (d) { return [String(d.id), d.name + " · " + d.address]; })), n.host_device || 0, function (v) {
      n.host_device = +v || 0; render(); changed();
    }));
  }
  function showHost(n) {
    var p = openPanel(nodeName(n), nodeStatus(n));
    var hp = picOf(n), dl = h("dl", { "class": "facts" });
    if (hp) row(dl, T("Hypervisor"), hp.label);
    var hd = n.host_device && (live.devices[n.host_device] || deviceMeta(n.host_device));
    if (hd) row(dl, T("Physical server"), hd.name + " · " + hd.address);
    var vms = vmsOf(n);
    if (vms.length) row(dl, T("Machines running"), vms.filter(function (v) { return v.state === "running"; }).length + " / " + vms.length);
    p.appendChild(dl);
    var inside = guestsOf(n), list = h("ul", { "class": "mp-ports" });
    inside.forEach(function (c) {
      var st = nodeStatus(c);
      var li = h("li", { "class": st === "down" ? "down" : st === "up" ? "up" : "" });
      li.appendChild(h("b", {}, nodeName(c) || "—"));
      var cp = picOf(c);
      li.appendChild(h("span", {}, cp && cp.label ? cp.label.replace(/ \(VM\)$/, "") : ""));
      list.appendChild(li);
    });
    p.appendChild(h("h3", {}, T("Virtual machines")));
    p.appendChild(inside.length ? list : h("p", { "class": "muted small" }, "—"));
    if (hd && !kioskBase) {
      var acts = h("div", { "class": "row mt" });
      acts.appendChild(btn(T("Metrics") + " · " + hd.name, "/devices/" + n.host_device + fromMap(), "secondary"));
      p.appendChild(acts);
    }
    if (!editing) return;
    var nm = field(p, T("Name"), h("input", { value: n.label || "", maxlength: "200", placeholder: nodeName(n) }));
    nm.addEventListener("input", function () { n.label = nm.value; render(); changed(); });
    hostFields(p, n);
    clusterFields(p, n);
    haField(p, n);
    var av = h("input", { type: "checkbox" });
    av.checked = !!n.auto_vms;
    av.addEventListener("change", function () { n.auto_vms = av.checked; syncVMs(); render(); changed(); });
    var avl = h("label", { "class": "check" });
    avl.appendChild(av);
    avl.appendChild(document.createTextNode(T("Show the machines of the hypervisor by themselves")));
    p.appendChild(avl);
    if (vms.length) p.appendChild(button(T("Place the machines on the map"), "secondary", function () { placeVMs(n); showSelection(); }));
    p.appendChild(h("p", { "class": "muted small" }, T("The machines come from a hypervisor check (vSphere, Proxmox VE) or the agent on the physical server (Hyper-V, Docker), or from vCenter for its hosts.")));
    p.appendChild(h("p", { "class": "muted small" }, T("Drag virtual machines and devices into the box; drag them within it to change the order. Add a VM as a device of the console to see its state, or as an item with a picture of its system.")));
  }
  function addHost() {
    var p = openPanel(T("Add hypervisor"));
    var n = { kind: "host", label: "", icon: "lib:hv-esxi", host_device: 0, auto_vms: true };
    var nm = field(p, T("Name"), h("input", { maxlength: "200", placeholder: "esx01" }));
    hostFields(p, n);
    var err = h("p", { "class": "small warntext", hidden: "" }, T("Choose the physical server the hypervisor runs on."));
    p.appendChild(err);
    p.appendChild(button(T("Add"), "primary", function () {
      if (!n.host_device) { err.hidden = false; return; }
      n.label = nm.value; addNode(n);
    }));
  }
  // hostServers: the nodes of the physical servers a hypervisor (cluster)
  // runs on, those that are on the map
  function hostServers(h) {
    var ids = [h.host_device].concat(h.host_devices || []), out = [];
    layout.nodes.forEach(function (o) { if (o.kind === "device" && ids.indexOf(o.device) >= 0) out.push(o); });
    return out;
  }
  // clusterFields: more physical servers of a hypervisor cluster
  function clusterFields(p, n) {
    var ds = (meta && meta.devices) || [], wrap = h("div", { "class": "stack" });
    p.appendChild(h("h3", {}, T("Cluster")));
    p.appendChild(wrap);
    function fill() {
      wrap.innerHTML = "";
      (n.host_devices || []).forEach(function (id) {
        var d = deviceMeta(id), li = h("div", { "class": "row" });
        li.appendChild(h("span", {}, d ? d.name + " · " + d.address : "#" + id));
        li.appendChild(button("×", "ghost", function () { n.host_devices = n.host_devices.filter(function (x) { return x !== id; }); render(); changed(); fill(); }));
        wrap.appendChild(li);
      });
      var taken = [n.host_device].concat(n.host_devices || []);
      var free = ds.filter(function (d) { return taken.indexOf(d.id) < 0; }).sort(function (a, b) { return a.name.localeCompare(b.name); });
      if (free.length) wrap.appendChild(select([["0", T("Add a server of the cluster")]].concat(free.map(function (d) { return [String(d.id), d.name + " · " + d.address]; })), 0, function (v) {
        if (+v) { n.host_devices = (n.host_devices || []).concat([+v]); render(); changed(); fill(); }
      }));
    }
    fill();
  }

  // ---- machines the hypervisors run (live.vms per host node): hosts with
  // auto_vms show those not placed by hand as virtual nodes, which are not
  // saved until they are moved, connected or placed
  var virtIDs = {}, nextVirt = -1000000;
  function vmsOf(hn) { return (live.vms && live.vms[hn.id]) || []; }
  function vmMatch(v, n) {
    if (n.kind === "device") return !!v.device && v.device === n.device;
    return n.kind === "item" && (nodeName(n) || "").toLowerCase() === v.name.toLowerCase();
  }
  function vmOf(n) {
    var hn = hostOf(n), vs = hn ? vmsOf(hn) : [];
    for (var i = 0; i < vs.length; i++) if (vmMatch(vs[i], n)) return vs[i];
    return null;
  }
  function vmStatus(v) { return v.state === "running" ? "up" : v.state === "suspended" ? "warning" : "paused"; }
  function syncVMs() {
    // the same objects stay (open panels and drags hold them)
    var was = {};
    layout.nodes.forEach(function (n) { if (n.virtual) was[n.id] = n; });
    layout.nodes = layout.nodes.filter(function (n) { return !n.virtual; });
    var onMap = {};
    layout.nodes.forEach(function (n) { if (n.kind === "device") onMap[n.device] = true; });
    layout.nodes.filter(function (n) { return n.kind === "host" && n.auto_vms; }).forEach(function (hn) {
      var gs = guestsOf(hn), u = 0;
      gs.forEach(function (g) { u = Math.max(u, g.u || 0); });
      vmsOf(hn).forEach(function (v) {
        if (gs.some(function (g) { return vmMatch(v, g); }) || (v.device && onMap[v.device])) return;
        var key = hn.id + "/" + v.name;
        if (!virtIDs[key]) virtIDs[key] = nextVirt--;
        var n = was[virtIDs[key]] || { id: virtIDs[key], virtual: true, x: hn.x, y: hn.y };
        n.kind = "item"; n.parent = hn.id; n.u = ++u; n.label = v.name; n.icon = "lib:" + v.pic; delete n.device;
        if (v.device) { n.kind = "device"; n.device = v.device; n.label = ""; onMap[v.device] = true; }
        layout.nodes.push(n);
      });
    });
  }
  function placeVMs(hn) {
    var was = hn.auto_vms;
    hn.auto_vms = true; syncVMs(); hn.auto_vms = was;
    layout.nodes.forEach(function (c) { if (c.parent === hn.id) pin(c); });
    render(); changed();
  }
  // pin makes a virtual node part of the map (saved with it)
  function pin(n) { if (n && n.virtual) { delete n.virtual; changed(); } }
  function vmFacts(dl, v) {
    row(dl, T("Status"), v.state === "running" ? T("running") : v.state === "suspended" ? T("suspended") : T("stopped"));
    if (v.state === "running") row(dl, T("CPU · memory"), Math.round(v.cpu_pct) + " % · " + Math.round(v.mem_pct) + " %");
    if (v.ip) row(dl, T("Address"), v.ip);
    if (v.host) row(dl, T("Host"), v.host);
  }

  // ---- HA groups: devices that stand in for each other
  var HA_KINDS = [["firewall", "Firewall HA"], ["router", "Routers (VRRP / HSRP)"], ["switch", "Switch stack / MLAG / vPC"], ["server", "Server cluster"], ["storage", "Storage HA"], ["other", "Other"]];
  var nextHA = -1;
  function haOf(n) {
    for (var i = 0; i < layout.ha.length; i++) if (layout.ha[i].nodes.indexOf(n.id) >= 0) return layout.ha[i];
    return null;
  }
  function haByID(id) { for (var i = 0; i < layout.ha.length; i++) if (layout.ha[i].id === id) return layout.ha[i]; return null; }
  function haMembers(g) { return g.nodes.map(nodeByID).filter(Boolean); }
  function haName(g) { return g.name || haMembers(g).map(nodeName).join(" / ") || T("HA group"); }
  // haStatus: all members up — up; some down — warning (redundancy lost);
  // all down — down
  function haStatus(g) {
    var up = 0, down = 0;
    haMembers(g).forEach(function (n) {
      var st = nodeStatus(n);
      if (st === "down") down++; else if (st === "up" || st === "warning") up++;
    });
    if (down && !up) return "down";
    if (down) return "warning";
    return up ? "up" : "";
  }
  function haKindName(k) { for (var i = 0; i < HA_KINDS.length; i++) if (HA_KINDS[i][0] === k) return T(HA_KINDS[i][1]); return k; }
  // haTight: every member is mounted in a rack (drawn as a small tag)
  function haTight(g) {
    var ms = haMembers(g);
    return ms.length > 0 && ms.every(function (n) { return rackOf(n); });
  }
  // drawHA: a dashed frame around the members, its name on top
  function drawHA(g) {
    var ms = haMembers(g);
    if (!ms.length) return;
    var x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    ms.forEach(function (n) {
      var b = box(n);
      x0 = Math.min(x0, n.x - b.w / 2); y0 = Math.min(y0, n.y - b.h / 2);
      x1 = Math.max(x1, n.x + b.w / 2); y1 = Math.max(y1, n.y + b.h / 2 + (rackOf(n) ? 0 : 26));
    });
    var st = haStatus(g), sel = selected && selected.type === "ha" && selected.id === g.id;
    var on = path && ms.some(function (n) { return path.nodes[n.id]; });
    var title = haKindName(g.kind) + ": " + haName(g) + (st === "warning" ? " — " + T("redundancy lost") : "");
    if (haTight(g)) {
      // in a rack: a tight outline over the members and a small ⇅ HA tag
      // where one meets the next, so the units around stay clear
      var gt = el("g", { "class": "hagroup tight" + (st ? " s-" + st : "") + (sel ? " sel" : "") + (on ? " onpath" : ""), "data-ha": g.id }, gLabels);
      el("rect", { "class": "haframe", x: x0 - 1, y: y0 - 1, width: x1 - x0 + 2, height: y1 - y0 + 2, rx: 3 }, gt);
      var byY = ms.slice().sort(function (a, b) { return a.y - b.y; });
      var tag = function (y) {
        var t = el("g", { "class": "hatag", transform: "translate(" + (x1 - 30) + " " + y + ")" }, gt);
        el("rect", { x: -22, y: -8, width: 44, height: 16, rx: 8 }, t);
        el("text", { y: 4, "text-anchor": "middle" }, t).textContent = st === "warning" || st === "down" ? "⇅ HA !" : "⇅ HA";
      };
      // the VRRP role of each member, small beside the tag: on its own side
      var role = function (n, y) {
        var d = n.kind === "device" ? live.devices[n.device] : null;
        if (!d || !d.ha) return;
        el("text", { "class": "harole mini r-" + d.ha, x: x1 - 56, y: y, "text-anchor": "end" }, gt).textContent = d.ha === "master" ? T("ACTIVE") : T("STANDBY");
      };
      if (byY.length < 2) { tag(y0); role(byY[0], y0 + 7); }
      for (var j = 1; j < byY.length; j++) {
        var top = byY[j - 1], bot = byY[j], mid = ((top.y + box(top).h / 2) + (bot.y - box(bot).h / 2)) / 2;
        if (j === 1) role(top, mid - 2.5);
        role(bot, mid + 6.5);
      }
      for (var i = 1; i < byY.length; i++) {
        var a = byY[i - 1], c = byY[i];
        tag(((a.y + box(a).h / 2) + (c.y - box(c).h / 2)) / 2);
      }
      el("title", {}, gt).textContent = title;
      return;
    }
    var gr = el("g", { "class": "hagroup" + (st ? " s-" + st : "") + (sel ? " sel" : "") + (on ? " onpath" : ""), "data-ha": g.id }, gRacks);
    el("rect", { "class": "haframe", x: x0 - 14, y: y0 - 26, width: x1 - x0 + 28, height: y1 - y0 + 40, rx: 12 }, gr);
    el("text", { "class": "haname", x: x0 - 6, y: y0 - 10 }, gr).textContent = "HA · " + haName(g) + (st === "warning" ? "  — " + T("redundancy lost") : "");
    el("title", {}, gr).textContent = haKindName(g.kind) + ": " + haName(g);
  }
  function showHA(g) {
    var p = openPanel("HA · " + haName(g), haStatus(g));
    var dl = h("dl", { "class": "facts" });
    row(dl, T("Kind"), haKindName(g.kind));
    var st = haStatus(g);
    row(dl, T("Redundancy"), st === "warning" ? T("lost: some members are down") : st === "down" ? T("all members are down") : st === "up" ? T("all members are up") : "—");
    p.appendChild(dl);
    var list = h("ul", { "class": "mp-ports" });
    haMembers(g).forEach(function (n) {
      var s2 = nodeStatus(n), li = h("li", { "class": s2 === "down" ? "down" : s2 === "up" ? "up" : "" });
      li.appendChild(h("b", {}, nodeName(n) || "—"));
      var hd2 = n.kind === "device" ? live.devices[n.device] : null;
      li.appendChild(h("span", {}, T(cap(s2 || "unknown")) + (hd2 && hd2.ha ? " · " + (hd2.ha === "master" ? T("active") : T("standby")) + (hd2.ha_since ? " " + T("since") + " " + new Date(hd2.ha_since).toLocaleString() : "") : "")));
      list.appendChild(li);
    });
    p.appendChild(h("h3", {}, T("Members")));
    p.appendChild(list);
    if (g.nodes.length < 2) p.appendChild(h("p", { "class": "small warntext" }, T("Add a second member: open another device and choose this group under HA group.")));
    if (!editing) return;
    var nm = field(p, T("Name"), h("input", { value: g.name || "", maxlength: "100", placeholder: "fw-ha" }));
    nm.addEventListener("input", function () { g.name = nm.value; render(); changed(); });
    field(p, T("Kind"), select(HA_KINDS.map(function (k) { return [k[0], T(k[1])]; }), g.kind, function (v) { g.kind = v; render(); changed(); }));
    p.appendChild(h("p", { "class": "muted small" }, T("Paths go through every member of the group. Mark the cable between the members (heartbeat, sync, stack, peer link) as an HA link; it is not a way for traffic.")));
    p.appendChild(button(T("Delete group"), "ghost", function () { layout.ha = layout.ha.filter(function (x) { return x !== g; }); selected = null; closePanel(); render(); changed(); }));
  }
  // haField: the HA group of a node, in its panel
  function haField(p, n) {
    var g = haOf(n);
    var opts = [["0", T("None")]].concat(layout.ha.map(function (x) { return [String(x.id), haName(x) + " (" + x.nodes.length + ")"]; })).concat([["new", T("New HA group")]]);
    field(p, T("HA group"), select(opts, g ? g.id : 0, function (v) {
      if (g) g.nodes = g.nodes.filter(function (id) { return id !== n.id; });
      layout.ha = layout.ha.filter(function (x) { return x.nodes.length; });
      if (v === "new") {
        var kind = { firewall: "firewall", router: "router", "switch": "switch", server: "server" }[(live.devices[n.device] || deviceMeta(n.device) || {}).kind] || (n.kind === "host" ? "server" : "other");
        var ng = { id: nextHA--, name: "", kind: kind, nodes: [n.id] };
        layout.ha.push(ng);
        selected = { type: "ha", id: ng.id };
      } else if (+v) {
        var t = haByID(+v);
        if (t) t.nodes.push(n.id);
      }
      render(); changed(); showSelection();
    }));
  }

  // usedPorts: the interfaces and picture ports of a node that other cables
  // than k already use, with the node at their other end
  function usedPorts(n, k) {
    var res = { ifs: {}, slots: {} };
    layout.links.forEach(function (l) {
      if (l === k) return;
      [["a", "b"], ["b", "a"]].forEach(function (s) {
        if (l[s[0]] !== n.id) return;
        var other = nodeName(nodeByID(l[s[1]])) || T("Item");
        if (l[s[0] + "_if"]) res.ifs[l[s[0] + "_if"]] = other;
        var sl = slotOf(l, s[0]);
        if (sl) res.slots[sl] = other;
      });
    });
    return res;
  }
  // markUsed disables the options in use and says where their cable goes
  function markUsed(s, used, value) {
    Array.prototype.forEach.call(s.options, function (o) {
      if (o.value !== "0" && used[o.value] !== undefined && String(value) !== o.value) {
        o.disabled = true;
        o.textContent += " — " + T("connected to") + " " + used[o.value];
      }
    });
  }
  function interfaceSelect(n, value, k, onChange) {
    var ps = n && n.kind === "device" ? live.ports[n.device] || {} : {};
    var opts = [["0", T("Not set")]];
    Object.keys(ps).sort(function (x, y) { return x - y; }).forEach(function (idx) { opts.push([idx, ps[idx].name + (ps[idx].alias ? " · " + ps[idx].alias : "")]); });
    var s = select(opts, value || 0, function (v) { onChange(+v, ps[v] ? ps[v].name : ""); });
    markUsed(s, usedPorts(n, k).ifs, value || 0);
    s.disabled = !editing;
    return s;
  }
  function slotSelect(n, value, k, onChange) {
    var p = box(n).pic, opts = [["0", T("Automatic")]];
    for (var i = 1; p && i <= p.ports.length; i++) opts.push([i, T("Port") + " " + slotName(n, i)]);
    var s = select(opts, value || 0, function (v) { onChange(+v); });
    markUsed(s, usedPorts(n, k).slots, value || 0);
    s.disabled = !editing;
    return s;
  }
  function showLink(k) {
    var a = nodeByID(k.a), b = nodeByID(k.b), s = linkState(k);
    var p = openPanel(T("cable:" + (k.kind || "ethernet")), s.down ? "down" : s.known ? "up" : "");
    [[a, "a"], [b, "b"]].forEach(function (end) {
      var n = end[0], side = end[1];
      p.appendChild(h("h3", {}, nodeName(n) || T("Item")));
      var dl = h("dl", { "class": "facts" });
      if (n.kind === "device") row(dl, T("Interface"), interfaceSelect(n, k[side + "_if"], k, function (v, name) {
        k[side + "_if"] = v;
        if (!k[side + "_slot"]) k[side + "_slot"] = guessSlot(n, name);
        render(); changed(); showSelection();
      }));
      if (box(n).pic && box(n).pic.ports && box(n).pic.ports.length) row(dl, T("Port on picture"), slotSelect(n, k[side + "_slot"], k, function (v) { k[side + "_slot"] = v; render(); changed(); }));
      var ep = side === "a" ? s.a : s.b, rt = n.kind === "device" ? stpRootText(live.devices[n.device]) : "";
      if (ep && ep.stp_roles) row(dl, T("Spanning tree"), stpRolesText(ep.stp_roles) + (rt ? " · " + rt : ""));
      p.appendChild(dl);
    });
    var dl2 = h("dl", { "class": "facts" });
    if (s.ab !== null && s.ab !== undefined) {
      row(dl2, nodeName(a) + " → " + nodeName(b), bits(s.ab));
      row(dl2, nodeName(b) + " → " + nodeName(a), bits(s.ba));
    }
    if (s.speed) row(dl2, T("Speed"), bits(s.speed));
    var lm = linkMode(k, s);
    if (lm) row(dl2, T("VLAN mode"), modeText(lm) + (k.vlans && k.vlans.length ? "" : " · " + T("detected")));
    var vl = vlanText(linkVLANs(k, s));
    if (vl) row(dl2, T("VLANs"), vl);
    if (k.vni) row(dl2, "VXLAN VNI", String(k.vni));
    if (s.stp) row(dl2, T("Spanning tree"), s.stp.length === 1 && s.stp[0] === 0 ? T("blocked (standby path)") : T("blocked in VLAN") + " " + s.stp.join(", ") + (s.stpAll ? "" : " · " + T("forwarding in the others")));
    var warn = vlanMismatch(k, s);
    if (warn) row(dl2, T("Warning"), h("span", { "class": "warntext" }, warn));
    p.appendChild(dl2);
    if (!kioskBase && !editing) linkHistory(p, s, a, b);
    if (editing) {
      field(p, T("Cable"), select(["ethernet", "fiber", "fiber-sm", "dac", "wireless", "vpn", "vxlan", "ha", "wan", "serial", "power"].map(function (x) { return [x, T("cable:" + x)]; }), k.kind || "ethernet", function (v) { k.kind = v; render(); changed(); showSelection(); }));
      field(p, T("Route"), select([["straight", T("Straight")], ["ortho", T("90° bends")], ["diagonal", T("45° bends")], ["curve", T("Curved")]], k.route || "straight", function (v) { k.route = v; render(); changed(); }));
      p.appendChild(h("p", { "class": "muted small" }, T("Drag the + points to bend the cable; drag the round points to move a bend; double-click a point to remove it.")));
      var ll = field(p, T("Label"), h("input", { value: k.label || "", maxlength: "100" }));
      ll.addEventListener("input", function () { k.label = ll.value; render(); changed(); });
      vlanFields(p, k, s);
    }
    if (!kioskBase) {
      var acts = h("div", { "class": "row mt" });
      // the port graphs of each end on its device page
      if (s.a && s.a.check) acts.appendChild(btn(T("Graphs") + " · " + nodeName(a), "/devices/" + a.device + fromMap() + "#graph-" + s.a.check, "secondary"));
      if (s.b && s.b.check) acts.appendChild(btn(T("Graphs") + " · " + nodeName(b), "/devices/" + b.device + fromMap() + "#graph-" + s.b.check, "secondary"));
      p.appendChild(acts);
    }
  }

  // linkHistory draws the traffic of a link over time in the side panel,
  // from the interface check of either end (A → B is what A sends).
  var histRange = "24h", histCache = null; // the panel is redrawn every refresh: reuse the last minute's data
  function linkHistory(p, s, a, b) {
    var abID = (s.a && s.a.sout) || (s.b && s.b.sin) || 0, baID = (s.a && s.a.sin) || (s.b && s.b.sout) || 0;
    if (!abID && !baID) return;
    var wrap = h("div", { "class": "linkhist" });
    wrap.appendChild(h("h3", {}, T("Traffic history")));
    var bar = h("div", { "class": "seg" }), graph = h("div", { "class": "linkhist-graph" }), legend = h("dl", { "class": "facts" });
    ["1h", "24h", "7d", "30d"].forEach(function (r) {
      var bt = h("button", { type: "button", "class": r === histRange ? "on" : "" }, r);
      bt.addEventListener("click", function () {
        histRange = r;
        Array.prototype.forEach.call(bar.children, function (x) { x.className = x === bt ? "on" : ""; });
        load();
      });
      bar.appendChild(bt);
    });
    wrap.appendChild(bar);
    wrap.appendChild(graph);
    wrap.appendChild(legend);
    p.appendChild(wrap);
    function get(id) {
      if (!id) return Promise.resolve(null);
      return fetch("/series/" + id + "?range=" + histRange + "&points=150", { credentials: "same-origin", headers: { "Accept": "application/json" } })
        .then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; });
    }
    function load() {
      var key = abID + "|" + baID + "|" + histRange;
      if (histCache && histCache.key === key) {
        draw(histCache.ab, histCache.ba);
        if (Date.now() - histCache.at < 60000) return;
      }
      Promise.all([get(abID), get(baID)]).then(function (res) {
        histCache = { key: key, at: Date.now(), ab: res[0], ba: res[1] };
        if (wrap.isConnected) draw(res[0], res[1]);
      });
    }
    function draw(ab, ba) {
      clear(graph); clear(legend);
      var W = 300, H = 110, from = 0, to = 0, max = 0;
      [ab, ba].forEach(function (d) {
        if (!d) return;
        from = from ? Math.min(from, d.from) : d.from; to = Math.max(to, d.to);
        d.avg.forEach(function (v) { if (v !== null && v > max) max = v; });
      });
      if (!from || !max) { graph.appendChild(h("p", { "class": "muted small" }, T("No data yet."))); return; }
      var svg = el("svg", { viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "none", "class": "linkhist-svg", role: "img", "aria-label": T("Traffic history") });
      el("line", { x1: 0, y1: H - 0.5, x2: W, y2: H - 0.5, "class": "lh-axis" }, svg);
      el("line", { x1: 0, y1: 0.5, x2: W, y2: 0.5, "class": "lh-grid" }, svg);
      [[ab, "lh-ab"], [ba, "lh-ba"]].forEach(function (x) {
        var d = x[0];
        if (!d) return;
        var path = "", pen = false;
        for (var i = 0; i < d.t.length; i++) {
          var v = d.avg[i];
          if (v === null) { pen = false; continue; }
          var px = (d.t[i] - from) / (to - from) * W, py = H - 2 - v / max * (H - 6);
          path += (pen ? "L" : "M") + px.toFixed(1) + " " + py.toFixed(1);
          pen = true;
        }
        if (path) el("path", { d: path, "class": x[1] }, svg);
      });
      graph.appendChild(svg);
      graph.appendChild(h("div", { "class": "lh-scale small muted" }, bits(max)));
      function stats(d) {
        if (!d) return "—";
        var last = null, peak = 0, sum = 0, n = 0;
        d.avg.forEach(function (v) { if (v === null) return; last = v; sum += v; n++; if (v > peak) peak = v; });
        return n ? bits(last) + " · " + T("avg") + " " + bits(sum / n) + " · " + T("max") + " " + bits(peak) : "—";
      }
      [[ab, "lh-ab", nodeName(a) + " → " + nodeName(b)], [ba, "lh-ba", nodeName(b) + " → " + nodeName(a)]].forEach(function (x) {
        var dt = h("dt");
        dt.appendChild(h("span", { "class": "lh-key " + x[1] }, x[2]));
        legend.appendChild(dt);
        legend.appendChild(h("dd", {}, stats(x[0])));
      });
    }
    load();
  }

  function showSelection() {
    if (!selected) { closePanel(); return; }
    if (selected.type === "node") { var n = nodeByID(selected.id); if (n) showNode(n); else closePanel(); }
    else if (selected.type === "ha") { var g = haByID(selected.id); if (g) showHA(g); else closePanel(); }
    else { var k = linkByID(selected.id); if (k) showLink(k); else closePanel(); }
  }

  // ---- pictures: built-in library and uploads
  // picture types: device kinds, storage, and the categories of the rest
  var picTypes = [["", "All types"], ["switch", "Switch"], ["router", "Router"], ["firewall", "Firewall"], ["server", "Server"], ["storage", "Storage / NAS"], ["hypervisor", "Hypervisor"], ["vm", "Virtual machine"],
    ["accesspoint", "Access point"], ["ups", "UPS"], ["power", "Power"], ["camera", "Camera"], ["pc", "Computer"], ["printer", "Printer"],
    ["rack", "Rack"], ["logical", "Logical"], ["other", "Other"], ["uploaded", "Uploaded"]];
  function picType(i) {
    if (i.type) return i.type;
    if (i.kind && i.kind !== "other") return i.kind;
    return ["rack", "logical", "power", "uploaded"].indexOf(i.cat) >= 0 ? i.cat : "other";
  }
  // pickPicture shows the pictures; vendor preselects a manufacturer
  function pickPicture(onPick, allowNone, vendor) {
    var p = openPanel(T("Picture"));
    var q = h("input", { type: "search", placeholder: T("Search, e.g. DL380 or CRS326"), "aria-label": T("Search") });
    var grid = h("div", { "class": "mp-grid" });
    // vendor: "" = the generic pictures, "*" = all; a search looks through all
    var vendors = [];
    libList.forEach(function (i) { if (i.vendor && vendors.indexOf(i.vendor) < 0) vendors.push(i.vendor); });
    Object.keys(meta.assets || {}).forEach(function (id) { var m = meta.assets[id].meta || {}; if (m.vendor && vendors.indexOf(m.vendor) < 0) vendors.push(m.vendor); });
    vendors.sort();
    var vend = select([["", T("Generic pictures")], ["*", T("All manufacturers")]].concat(vendors.map(function (v) { return [v, v]; })), vendor || "", function () { fill(); });
    vend.setAttribute("aria-label", T("Manufacturer"));
    var kind = select(picTypes.map(function (t) { return [t[0], T(t[1])]; }), "", function () { fill(); });
    kind.setAttribute("aria-label", T("Type"));
    function fill() {
      grid.innerHTML = "";
      var f = q.value.toLowerCase().trim();
      // a search or a type with "Generic pictures" looks through all manufacturers
      var all = vend.value === "*" || (!vend.value && (f || kind.value));
      var items = libList.filter(function (i) { return all || (f && !vend.value) || (i.vendor || "") === vend.value; })
        .map(function (i) { return { icon: "lib:" + i.name, src: "/static/devices/" + i.name + ".svg?v=" + assetV, label: i.label, type: picType(i) }; });
      Object.keys(meta.assets || {}).forEach(function (id) {
        var a = meta.assets[id];
        var am = a.meta || {};
        if (a.kind === "icon" && (!vend.value || all || am.vendor === vend.value)) items.push({ icon: "asset:" + id, src: url("assets", id), label: a.name, type: am.type || "uploaded" });
      });
      var shown = 0, more = false;
      items.forEach(function (it) {
        if (kind.value && it.type !== kind.value) return;
        if (f && f.split(/\s+/).some(function (w) { return it.label.toLowerCase().indexOf(w) < 0; })) return;
        if (++shown > 300) { more = true; return; }
        var b = h("button", { type: "button", title: it.label });
        b.appendChild(h("img", { src: it.src, alt: "", loading: "lazy" }));
        b.appendChild(h("small", {}, vend.value && it.label.indexOf(vend.value + " ") === 0 ? it.label.slice(vend.value.length + 1) : it.label));
        b.addEventListener("click", function () { onPick(it.icon); });
        grid.appendChild(b);
      });
      if (!grid.firstChild) grid.appendChild(h("p", { "class": "muted small" }, T("No pictures match.")));
      if (more) grid.appendChild(h("p", { "class": "muted small" }, T("Showing the first 300; search or choose a manufacturer to see the others.")));
    }
    q.addEventListener("input", fill);
    var acts = h("div", { "class": "row" });
    acts.appendChild(button(T("Upload picture"), "secondary", function () { uploadPicture("icon", function (a) { onPick("asset:" + a.id); }); }));
    acts.appendChild(h("a", { href: "/pictures", target: "_blank", rel: "noopener", "class": "btn ghost sm" }, T("Picture library")));
    if (allowNone) acts.appendChild(button(T("Symbol (no picture)"), "ghost", function () { onPick(""); }));
    p.appendChild(acts);
    p.appendChild(q);
    var filters = h("div", { "class": "mp-filters" });
    filters.appendChild(vend);
    filters.appendChild(kind);
    p.appendChild(filters);
    p.appendChild(grid);
    fill();
  }
  function uploadPicture(kind, done) {
    upload.value = "";
    upload.onchange = function () {
      var f = upload.files && upload.files[0];
      if (!f) return;
      var fd = new FormData();
      fd.append("kind", kind);
      fd.append("file", f);
      setSave(T("Uploading…"));
      fetch("/assets", { method: "POST", credentials: "same-origin", body: fd })
        .then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || r.status); return j; }); })
        .then(function (a) { meta.assets[a.id] = a; setSave(dirty ? T("Unsaved changes") : ""); done(a); })
        .catch(function (e) { setSave(T("The picture could not be uploaded.") + " " + (e.message || "")); });
    };
    upload.click();
  }

  function showBackground() {
    var p = openPanel(T("Background"));
    var bg = layout.background || (layout.background = { asset: 0, x: 0, y: 0, w: 1000, opacity: 1 });
    var acts = h("div", { "class": "row" });
    acts.appendChild(button(T("Upload picture"), "secondary", function () { uploadPicture("background", function (a) { setBackground(a.id); }); }));
    if (bg.asset) acts.appendChild(button(T("Remove background"), "ghost", function () { bg.asset = 0; moveBg = false; render(); changed(); showBackground(); }));
    p.appendChild(acts);
    var mine = Object.keys(meta.assets || {}).filter(function (id) { return meta.assets[id].kind === "background"; });
    if (mine.length) {
      var grid = h("div", { "class": "mp-grid wide" });
      mine.forEach(function (id) {
        var b = h("button", { type: "button", "class": +id === bg.asset ? "on" : "" });
        b.appendChild(h("img", { src: url("assets", id), alt: "" }));
        b.appendChild(h("small", {}, meta.assets[id].name));
        b.addEventListener("click", function () { setBackground(+id); });
        grid.appendChild(b);
      });
      p.appendChild(grid);
    }
    if (!bg.asset) { p.appendChild(h("p", { "class": "muted small" }, T("Without a picture the map shows the dotted grid."))); return; }
    // the width on a log scale: from a small plan to a whole campus
    field(p, T("Size"), range(0, 1000, 1, Math.round(Math.log(bg.w / 100) / Math.log(400) * 1000), function (v) {
      var cx = bg.x + bg.w / 2, cy = bg.y + bgHeight() / 2;
      bg.w = Math.round(100 * Math.pow(400, v / 1000));
      bg.x = Math.round(cx - bg.w / 2); bg.y = Math.round(cy - bgHeight() / 2);
      render(); changed();
    }));
    field(p, T("Opacity"), range(0.1, 1, 0.05, bg.opacity || 1, function (v) { bg.opacity = v; render(); changed(); }));
    var mv = h("label", { "class": "check" });
    var cb = h("input", { type: "checkbox" });
    cb.checked = moveBg;
    cb.addEventListener("change", function () { moveBg = cb.checked; render(); });
    mv.appendChild(cb);
    mv.appendChild(document.createTextNode(T("Move background (drag it)")));
    p.appendChild(mv);
  }
  function setBackground(id) {
    var bg = layout.background || (layout.background = { asset: 0, x: 0, y: 0, w: 1000, opacity: 1 });
    var first = !bg.asset;
    bg.asset = id;
    if (first) {
      var r = svg.getBoundingClientRect(), c = toWorld(r.width / 2, r.height / 2);
      bg.w = Math.round(r.width / view.k * 0.9);
      bg.x = Math.round(c.x - bg.w / 2); bg.y = Math.round(c.y - bgHeight() / 2);
      bg.opacity = bg.opacity || 1;
    }
    render(); changed(); showBackground();
  }

  // ---- editing
  function freeSpot(w) {
    var r = svg.getBoundingClientRect(), c = toWorld(r.width / 2, r.height / 2), step = Math.max(110, (w || 80) + 40);
    for (var ring = 0; ring < 40; ring++) {
      for (var i = 0; i < Math.max(1, ring * 6); i++) {
        var a = i / Math.max(1, ring * 6) * Math.PI * 2;
        var x = Math.round((c.x + Math.cos(a) * ring * step) / 10) * 10, y = Math.round((c.y + Math.sin(a) * ring * step) / 10) * 10;
        var free = layout.nodes.every(function (n) { var b = box(n); return Math.abs(n.x - x) > (b.w + step) / 2 || Math.abs(n.y - y) > (b.h + 100) / 2; });
        if (free) return { x: x, y: y };
      }
    }
    return { x: Math.round(c.x), y: Math.round(c.y) };
  }
  function addNode(n, keepPanel) {
    n.id = nextTmp--;
    var p = freeSpot(box(n).w);
    n.x = p.x; n.y = p.y;
    layout.nodes.push(n);
    showHint("");
    if (!keepPanel) { selected = { type: "node", id: n.id }; render(); showSelection(); } else render();
    changed();
  }
  function removeSelected() {
    if (!editing || !selected) return;
    if (selected.type === "node") {
      var id = selected.id;
      layout.nodes.forEach(function (n) { if (n.parent === id) { unmount(n); n.x += RACK_W + 60; } });
      layout.nodes = layout.nodes.filter(function (n) { return n.id !== id; });
      layout.links = layout.links.filter(function (k) { return k.a !== id && k.b !== id; });
      layout.ha.forEach(function (g) { g.nodes = g.nodes.filter(function (x) { return x !== id; }); });
      layout.ha = layout.ha.filter(function (g) { return g.nodes.length; });
    } else if (selected.type === "ha") {
      var hid = selected.id;
      layout.ha = layout.ha.filter(function (g) { return g.id !== hid; });
    } else {
      var lid = selected.id;
      layout.links = layout.links.filter(function (k) { return k.id !== lid; });
    }
    selected = null;
    closePanel(); render(); changed();
  }
  function pickList(title, items, empty, onPick) {
    var old = panel.querySelector(".mp-search"), keep = old ? old.value : "";
    var p = openPanel(title);
    var q = h("input", { type: "search", placeholder: T("Search"), "aria-label": T("Search") });
    q.value = keep;
    q.className = "mp-search";
    var ul = h("ul", { "class": "mp-pick" });
    function fill() {
      ul.innerHTML = "";
      var f = q.value.toLowerCase(), n = 0;
      items.forEach(function (it) {
        if (f && (it.name + " " + (it.sub || "")).toLowerCase().indexOf(f) < 0) return;
        var b = h("button", { type: "button" });
        b.appendChild(h("b", {}, it.name));
        if (it.sub) b.appendChild(h("small", {}, it.sub));
        b.addEventListener("click", function () { onPick(it); });
        var li = h("li"); li.appendChild(b); ul.appendChild(li);
        n++;
      });
      if (!n) ul.appendChild(h("li", { "class": "muted small" }, empty));
    }
    q.addEventListener("input", fill);
    p.appendChild(q); p.appendChild(ul);
    fill();
    q.focus();
  }
  // modelPicture finds the model picture whose model the device names in
  // its SNMP description ("RouterOS RB5009UG+S+IN"), the longest match
  function modelPicture(d) {
    if (!d || !d.descr) return "";
    var norm = function (s) { return s.toLowerCase().replace(/[^a-z0-9+]/g, ""); };
    var descr = norm(d.descr), best = "", bestLen = 0;
    libList.forEach(function (i) {
      if (!i.vendor) return;
      var key = norm(i.label.slice(i.vendor.length));
      if (key.length >= 5 && key.length > bestLen && descr.indexOf(key) >= 0) { best = i.name; bestLen = key.length; }
    });
    return best;
  }
  // libVendor: the picture library's manufacturer for a vendor SNMP names
  function libVendor(v) {
    if (!v) return "";
    v = v.toLowerCase();
    var best = "";
    libList.forEach(function (i) {
      var x = (i.vendor || "").toLowerCase();
      if (x && (x === v || x.indexOf(v) === 0 || v.indexOf(x) === 0) && (!best || i.vendor.length < best.length)) best = i.vendor;
    });
    return best;
  }
  // pictureVendor: the manufacturer the picture panel opens with — that of
  // the current model picture, or the vendor SNMP reports for the device
  function pictureVendor(n) {
    var cur = n.icon && n.icon.indexOf("lib:") === 0 ? lib[n.icon.slice(4)] : null;
    if (cur && cur.vendor) return cur.vendor;
    if (n.kind !== "device") return "";
    var d = live.devices[n.device] || deviceMeta(n.device) || {};
    return libVendor(d.vendor || (deviceMeta(n.device) || {}).vendor);
  }
  // a device gets a built-in picture fitting its kind when added
  var kindPicture = { router: "router-box", "switch": "switch-24", firewall: "firewall-box", server: "server-tower", pc: "pc-tower", printer: "printer", ups: "ups-tower", accesspoint: "ap-ceiling", camera: "camera-bullet" };
  function pickDevice() {
    var on = {};
    layout.nodes.forEach(function (n) { if (n.kind === "device") on[n.device] = true; });
    var items = (meta.devices || []).filter(function (d) { return !on[d.id]; }).map(function (d) { return { id: d.id, kind: d.kind, name: d.name, sub: d.address + " · " + T("kind:" + d.kind) }; });
    pickList(T("Add device"), items, T("All devices are on this map."), function (it) {
      var pic = modelPicture(deviceMeta(it.id)) || kindPicture[it.kind];
      addNode({ kind: "device", device: it.id, label: "", icon: pic && lib[pic] ? "lib:" + pic : "" }, true);
      pickDevice();
    });
  }
  function pickSubmap() {
    var items = (meta.maps || []).filter(function (m) { return String(m.id) !== String(mapID); }).map(function (m) { return { id: m.id, name: m.name }; });
    pickList(T("Add submap"), items, T("No other maps yet."), function (it) { addNode({ kind: "submap", submap: it.id, label: "" }); });
  }
  function addRack() {
    var p = openPanel(T("Add rack"));
    var nm = field(p, T("Rack name"), h("input", { value: T("Rack") + " " + (layout.nodes.filter(function (n) { return n.kind === "rack"; }).length + 1), maxlength: "200" }));
    var size = 42;
    field(p, T("Units"), select(rackSizes.map(function (u) { return [u, u + "U"]; }), size, function (v) { size = +v; }));
    p.appendChild(button(T("Add"), "primary", function () { addNode({ kind: "rack", label: nm.value, u: size }); }));
  }
  function showHint(text) { if (!hint) return; hint.textContent = text || ""; hint.hidden = !text; }
  function setConnect(on) {
    connecting = on; connectFrom = null;
    var b = root.querySelector('[data-act="connect"]');
    if (b) b.classList.toggle("on", on);
    showHint(on ? T("Click the first device, then the second.") : editing && !layout.nodes.length ? T("Drag devices to place them. Use Connect to draw a link and choose the ports.") : "");
    render();
  }
  function connectClick(n) {
    if (n.kind === "label" || n.kind === "rack") return;
    if (connectFrom === null) { connectFrom = n.id; render(); return; }
    if (connectFrom === n.id) { connectFrom = null; render(); return; }
    var k = { id: nextTmp--, a: connectFrom, b: n.id, a_if: 0, b_if: 0, a_slot: 0, b_slot: 0, kind: "ethernet", route: "straight", points: [], label: "" };
    layout.links.push(k);
    setConnect(false);
    selected = { type: "link", id: k.id };
    render(); showSelection(); changed();
  }

  // ---- path: only the devices and cables between two devices
  function onPath(set, id) { return path && path[set][id] ? " onpath" : ""; }
  function setPath(on) {
    var had = !!path;
    pathPick = on ? {} : null;
    path = null;
    connectFrom = null;
    var b = root.querySelector('[data-act="path"]');
    if (b) b.classList.toggle("on", on);
    showHint(on ? T("Click the first device, then the second; the map then shows only how they are connected.") : "");
    render();
    if (had) fit(true);
  }
  function pathClick(n) {
    if (n.kind === "label" || n.kind === "rack") return;
    if (pathPick.a === undefined) { pathPick.a = n.id; connectFrom = n.id; render(); return; }
    if (pathPick.a === n.id) return;
    var a = nodeByID(pathPick.a), found = findPath(pathPick.a, n.id);
    setPath(false);
    var b = root.querySelector('[data-act="path"]');
    if (!found) { showHint(T("These two are not connected on this map.")); return; }
    path = found;
    if (b) b.classList.add("on");
    var stpNote = found.onlyBlocked ? " " + T(found.downOnWay ? "Only cables that are down or blocked by spanning tree join them: no traffic passes there now." : "Only cables that spanning tree blocks join them: no traffic passes there now.")
      : Object.keys(found.standby).length ? " " + T(found.downOnWay ? "Greyed: cables that are down or blocked by spanning tree." : "Greyed: the standby path, blocked by spanning tree.") : "";
    if (found.stpVLANs.length) stpNote += " " + T("Spanning tree blocks a cable on the way in VLAN") + " " + ranges(found.stpVLANs) + "; " + T("choose the VLAN to see its way.");
    showHint(nodeName(a) + " → " + nodeName(n) + ": " + found.hops + " " + (found.hops === 1 ? T("cable") : T("cables")) + (found.routes > 1 && !found.onlyBlocked ? ", " + found.routes + " " + T("equal routes") : "") + "." + stpNote + " " + T("Click Path or press Esc to show the whole map."));
    selected = null; closePanel();
    render(); fit(true);
  }
  // Paths work on places: a HA group is one place, so the way goes through
  // every member; cables between members of a group (and HA links) are no
  // way. Besides cables, a virtual machine reaches its hypervisor and the
  // hypervisor its physical servers.
  function placeOf(id) { var n = nodeByID(id), g = n && haOf(n); return g ? "g" + g.id : "n" + id; }
  function pathEdges() {
    var out = [];
    layout.links.forEach(function (k) {
      if (k.kind === "ha") return;
      var s = linkState(k);
      out.push({ a: k.a, b: k.b, k: k.id, stp: stpOnWay(k), down: s.down || s.off });
    });
    layout.nodes.forEach(function (n) {
      var h = hostOf(n);
      if (h) out.push({ a: n.id, b: h.id });
      if (n.kind === "host") hostServers(n).forEach(function (s) { out.push({ a: n.id, b: s.id, s: n.id + ":" + s.id }); });
    });
    return out;
  }
  // stpOnWay: whether spanning tree keeps traffic off a cable — "block"
  // (blocked in every tree, or in the VLAN shown), "some" (blocked only in
  // some VLANs and no VLAN is shown) or ""
  function stpOnWay(k) {
    var s = linkState(k);
    if (!s.stp || s.down) return "";
    if (s.stpAll || (vlan && s.stp.indexOf(vlan) >= 0)) return "block";
    return vlan ? "" : "some";
  }
  // findPath: the way traffic takes between two nodes — over the cables
  // that are up and that spanning tree lets through; the standby way over blocked cables is kept
  // apart (standby: shown greyed), and when only blocked cables join the
  // two, that way is shown with onlyBlocked
  function findPath(from, to) {
    var all = pathEdges(), active = all.filter(function (e) { return e.stp !== "block" && !e.down; });
    var res = pathOver(from, to, active), wide = active.length < all.length ? pathOver(from, to, all) : null;
    if (!res && !wide) return null;
    if (!res) { res = wide; res.onlyBlocked = true; }
    res.standby = {}; res.downOnWay = false;
    if (wide) {
      all.forEach(function (e) {
        if (e.k === undefined || !wide.links[e.k]) return;
        if (res.onlyBlocked ? e.stp !== "block" && !e.down : res.links[e.k]) return;
        res.standby[e.k] = res.links[e.k] = true;
        if (e.down) res.downOnWay = true;
      });
      Object.keys(wide.nodes).forEach(function (id) { res.nodes[id] = true; });
      Object.keys(wide.hostlinks).forEach(function (id) { res.hostlinks[id] = true; });
    }
    // PVST+: blocked only in some VLANs on the way (a VLAN chosen shows its own way)
    var some = [];
    all.forEach(function (e) {
      if (e.stp !== "some" || !res.links[e.k] || res.standby[e.k]) return;
      var k = null;
      layout.links.forEach(function (x) { if (x.id === e.k) k = x; });
      (linkState(k).stp || []).forEach(function (v) { if (some.indexOf(v) < 0) some.push(v); });
    });
    res.stpVLANs = some;
    return res;
  }
  // pathOver: every shortest way between two nodes over the edges E
  // (breadth first from both ends: a step lies on a shortest way when it
  // joins two places one step apart on it), with the racks, hosts and HA
  // groups along it
  function pathOver(from, to, E) {
    var adj = {};
    E.forEach(function (e) {
      e.pa = placeOf(e.a); e.pb = placeOf(e.b);
      if (e.pa === e.pb) return;
      (adj[e.pa] = adj[e.pa] || []).push({ p: e.pb, e: e });
      (adj[e.pb] = adj[e.pb] || []).push({ p: e.pa, e: e });
    });
    function bfs(src) {
      var d = {}, q = [src];
      d[src] = 0;
      while (q.length) {
        var x = q.shift();
        (adj[x] || []).forEach(function (o) { if (!(o.p in d)) { d[o.p] = d[x] + 1; q.push(o.p); } });
      }
      return d;
    }
    var A = placeOf(from), B = placeOf(to), res = { nodes: {}, links: {}, hostlinks: {}, hops: 0, routes: 1 };
    res.nodes[from] = res.nodes[to] = true;
    if (A !== B) {
      var da = bfs(A), db = bfs(B);
      if (!(B in da)) return null;
      var D = da[B], on = {}, cnt = {};
      E.forEach(function (e) {
        if (e.pa === e.pb) return;
        var fwd = da[e.pa] + 1 + db[e.pb] === D, back = da[e.pb] + 1 + db[e.pa] === D;
        if (!fwd && !back) return;
        e.from = fwd ? e.pa : e.pb; e.to = fwd ? e.pb : e.pa;
        res.nodes[e.a] = res.nodes[e.b] = true;
        if (e.k !== undefined) res.links[e.k] = true;
        if (e.s) res.hostlinks[e.s] = true;
        on[e.pa] = on[e.pb] = true;
        (cnt[e.from] = cnt[e.from] || []).push(e);
      });
      // routes: the number of shortest ways from device to device — the way
      // leaves a group through the member it came in by; cables: along one
      var ways = {}, order = Object.keys(on).sort(function (x, y) { return da[x] - da[y]; });
      ways[from] = 1;
      order.forEach(function (p) {
        (cnt[p] || []).forEach(function (e) {
          var a = e.pa === p ? e.a : e.b, b = e.pa === p ? e.b : e.a;
          if (ways[a]) ways[b] = (ways[b] || 0) + ways[a];
        });
      });
      var total = 0;
      Object.keys(ways).forEach(function (id) { if (placeOf(+id) === B) total += ways[id]; });
      res.routes = total || 1;
      for (var p = A; p !== B;) {
        var e = cnt[p][0];
        if (e.k !== undefined) res.hops++;
        p = e.to;
      }
      // every member of a HA group on the way
      layout.ha.forEach(function (g) { if (on["g" + g.id]) g.nodes.forEach(function (id) { res.nodes[id] = true; }); });
    }
    layout.nodes.forEach(function (n) { if (res.nodes[n.id] && n.parent) res.nodes[n.parent] = true; });
    return res;
  }

  // ---- VLANs: from the switches' and routers' ports; one can be shown alone
  var vlan = 0, vlanSel = root.querySelector("[data-vlan]"), vlanKey = "";
  function portVLAN(p, id) {
    if (!p || !p.vlans) return null;
    for (var i = 0; i < p.vlans.length; i++) if (p.vlans[i].id === id) return p.vlans[i];
    return null;
  }
  function findVLAN(list, id) {
    for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i];
    return null;
  }
  // linkVLANs: the VLANs set by hand on a cable, or else those its ports report
  function linkVLANs(k, s) {
    if (k.vlans && k.vlans.length) return k.vlans;
    var out = [];
    [s.a, s.b].forEach(function (p) { ((p && p.vlans) || []).forEach(function (v) { if (!findVLAN(out, v.id)) out.push(v); }); });
    return out.sort(function (x, y) { return x.id - y.id; });
  }
  function vlanText(list) {
    if (!list.length) return "";
    return list.map(function (v) { return v.id + (v.tagged ? " (T)" : " (U)"); }).join(", ");
  }
  // vlanMatch: the shown VLAN is in the list, tagged or untagged as chosen
  function vlanMatch(list) {
    var v = findVLAN(list || [], vlan);
    return !!v && (!vlanHow || (vlanHow === "t") === !!v.tagged);
  }
  function deviceInVLAN(n) {
    var ports = n.kind === "device" && live.ports ? live.ports[n.device] : null;
    for (var k in ports || {}) if (vlanMatch(ports[k].vlans)) return true;
    return layout.links.some(function (l) { return (l.a === n.id || l.b === n.id) && vlanMatch(l.vlans); });
  }
  // modeOf: access (one untagged VLAN), trunk (tagged VLANs; the untagged
  // one is the native VLAN) or hybrid (several untagged)
  function modeOf(list) {
    var t = [], u = [];
    (list || []).forEach(function (v) { (v.tagged ? t : u).push(v.id); });
    if (u.length > 1) return { mode: "hybrid", native: 0, tagged: t, untagged: u };
    if (t.length) return { mode: "trunk", native: u[0] || 0, tagged: t };
    if (u.length === 1) return { mode: "access", native: u[0], tagged: [] };
    return null;
  }
  // linkMode: the mode set by hand on a cable, or else that of a port
  function linkMode(k, s) {
    if (k.vlans && k.vlans.length) return modeOf(k.vlans);
    return modeOf(s.a && s.a.vlans && s.a.vlans.length ? s.a.vlans : s.b && s.b.vlans);
  }
  // ranges writes VLAN numbers compactly: "1-4, 10, 20-22"
  function ranges(ids) {
    ids = ids.slice().sort(function (a, b) { return a - b; });
    var out = [];
    for (var i = 0; i < ids.length;) {
      var j = i;
      while (j + 1 < ids.length && ids[j + 1] === ids[j] + 1) j++;
      out.push(j > i ? ids[i] + "-" + ids[j] : String(ids[i]));
      i = j + 1;
    }
    return out.join(", ");
  }
  function modeText(m, max) {
    if (!m) return "";
    var t = ranges(m.tagged);
    if (max && t.length > max) t = t.slice(0, t.lastIndexOf(",", max)) + " …";
    if (m.mode === "access") return T("Access") + " " + m.native;
    if (m.mode === "hybrid") return T("Hybrid") + " · U " + ranges(m.untagged) + (t ? " · T " + t : "");
    return T("Trunk") + (m.native ? " · " + T("native") + " " + m.native : "") + " · " + t;
  }
  // vlanMismatch: the two ends of a cable disagree (access against trunk, or
  // another native VLAN); a cable set by hand is taken as it is
  function vlanMismatch(k, s) {
    if (k.vlans && k.vlans.length) return "";
    var a = modeOf(s.a && s.a.vlans), b = modeOf(s.b && s.b.vlans);
    if (!a || !b) return "";
    var na = nodeName(nodeByID(k.a)), nb = nodeName(nodeByID(k.b));
    if ((a.mode === "access") !== (b.mode === "access"))
      return T("One end is an access port, the other a trunk:") + " " + na + " " + modeText(a, 20) + ", " + nb + " " + modeText(b, 20);
    if (a.native && b.native && a.native !== b.native)
      return T("The native VLAN differs:") + " " + na + " " + a.native + ", " + nb + " " + b.native;
    return "";
  }
  // syncVLANs fills the VLAN list when the VLANs on the map change
  function syncVLANs() {
    if (!vlanSel) return;
    var names = live.vlans || {}, seen = {};
    Object.keys(names).forEach(function (id) { seen[id] = true; });
    layout.links.forEach(function (k) { (k.vlans || []).forEach(function (v) { seen[v.id] = true; }); });
    var ids = Object.keys(seen).map(Number).sort(function (a, b) { return a - b; });
    var key = ids.map(function (id) { return id + ":" + (names[id] || ""); }).join(",");
    vlanSel.hidden = !ids.length;
    if (key === vlanKey) return;
    vlanKey = key;
    vlanSel.innerHTML = "";
    vlanSel.appendChild(h("option", { value: "0" }, T("All VLANs")));
    ids.forEach(function (id) { vlanSel.appendChild(h("option", { value: String(id) }, "VLAN " + id + (names[id] ? " · " + names[id] : ""))); });
    if (vlan && ids.indexOf(vlan) < 0) vlan = 0;
    vlanSel.value = String(vlan);
  }
  // parseVLANs reads "10, 20-25" (VLANs 1–4094)
  function parseVLANs(s) {
    var out = [];
    s.split(/[^0-9-]+/).forEach(function (part) {
      var r = part.split("-"), a = +r[0], b = r.length > 1 && r[1] !== "" ? +r[1] : a;
      if (!(a >= 1 && b <= 4094 && a <= b)) return;
      for (var id = a; id <= b; id++) if (out.indexOf(id) < 0) out.push(id);
    });
    return out;
  }
  // vlanFields: the VLAN mode of a cable set by hand (access VLAN, or a
  // trunk with its native and tagged VLANs) and the VXLAN VNI
  function vlanFields(p, k, s) {
    var m = modeOf(k.vlans) || { mode: "", native: 0, tagged: [] };
    var auto = modeOf(linkVLANs({}, s));
    var wrap = h("div"), acc = h("div"), trk = h("div");
    var mode = field(p, T("VLAN mode"), select([["", T("Automatic") + (auto ? " (" + modeText(auto, 24) + ")" : "")], ["access", T("Access")], ["trunk", T("Trunk")]], m.mode === "hybrid" ? "trunk" : m.mode, function () { show(); update(); }));
    p.appendChild(wrap);
    wrap.appendChild(acc);
    wrap.appendChild(trk);
    var accVLAN = field(acc, T("Access VLAN"), h("input", { value: m.mode === "access" ? String(m.native) : "", placeholder: "10", inputmode: "numeric" }));
    var native = field(trk, T("Native VLAN (untagged)"), h("input", { value: m.mode === "trunk" && m.native ? String(m.native) : "", placeholder: "1", inputmode: "numeric" }));
    var tagged = field(trk, T("Allowed VLANs (tagged)"), h("input", { value: ranges(m.tagged), placeholder: "10, 20-25" }));
    var vni = field(p, "VXLAN VNI", h("input", { value: k.vni ? String(k.vni) : "", placeholder: "10010", inputmode: "numeric" }));
    p.appendChild(h("p", { "class": "muted small" }, T("Automatic uses the VLANs the ports report.")));
    function show() { acc.hidden = mode.value !== "access"; trk.hidden = mode.value !== "trunk"; }
    function update() {
      var out = [];
      if (mode.value === "access") {
        var a = parseVLANs(accVLAN.value)[0];
        if (a) out.push({ id: a });
      } else if (mode.value === "trunk") {
        parseVLANs(tagged.value).forEach(function (id) { out.push({ id: id, tagged: true }); });
        var n = parseVLANs(native.value)[0];
        if (n) { out = out.filter(function (v) { return v.id !== n; }); out.push({ id: n }); }
      }
      k.vlans = out.sort(function (x, y) { return x.id - y.id; });
      var v = +vni.value.replace(/[^0-9]/g, "");
      k.vni = v >= 1 && v <= 16777215 ? v : 0;
      syncVLANs(); render(); changed();
    }
    show();
    [accVLAN, native, tagged, vni].forEach(function (x) { x.addEventListener("change", update); });
  }
  // the VLAN filter: one VLAN, tagged and untagged or only one of them
  var vlanHow = "", howSel = null;
  if (vlanSel) {
    howSel = h("select", { "class": "mapvlan", hidden: "", "aria-label": T("Tagged or untagged") });
    [["", T("Tagged and untagged")], ["t", T("Only tagged")], ["u", T("Only untagged")]].forEach(function (o) { howSel.appendChild(h("option", { value: o[0] }, o[1])); });
    vlanSel.parentNode.insertBefore(howSel, vlanSel.nextSibling);
    vlanSel.addEventListener("change", function () { vlan = +vlanSel.value; howSel.hidden = !vlan; render(); });
    howSel.addEventListener("change", function () { vlanHow = howSel.value; render(); });
  }

  // ---- layers: what the map shows (kept per browser)
  var LAYERS = [["devices", "Devices"], ["racks", "Racks"], ["hosts", "Hypervisors"], ["ha", "HA groups"], ["items", "Items"], ["submaps", "Submaps"], ["cables", "Cables"],
    ["ports", "Port names"], ["traffic", "Traffic"], ["vlans", "VLAN labels"], ["tunnels", "VXLAN tunnels"], ["stp", "Spanning tree"], ["names", "Names and addresses"], ["text", "Text"], ["background", "Background"]];
  var hidden = load("wz-map-layers") || {};
  var layersBox = root.querySelector("[data-layers]");
  function applyLayers() {
    LAYERS.forEach(function (l) { svg.classList.toggle("hide-" + l[0], !!hidden[l[0]]); });
    var b = root.querySelector('[data-act="layers"]');
    if (b) b.classList.toggle("on", LAYERS.some(function (l) { return hidden[l[0]]; }));
  }
  function toggleLayers() {
    if (!layersBox) return;
    var open = layersBox.hidden;
    layersBox.hidden = !open;
    var b = root.querySelector('[data-act="layers"]');
    if (b) b.setAttribute("aria-expanded", open ? "true" : "false");
    if (!open) return;
    layersBox.innerHTML = "";
    layersBox.appendChild(h("p", { "class": "small muted" }, T("Show on the map")));
    LAYERS.forEach(function (l) {
      var cb = h("input", { type: "checkbox" });
      cb.checked = !hidden[l[0]];
      cb.addEventListener("change", function () {
        if (cb.checked) delete hidden[l[0]]; else hidden[l[0]] = true;
        store("wz-map-layers", hidden); applyLayers();
      });
      var lb = h("label", { "class": "check" });
      lb.appendChild(cb);
      lb.appendChild(document.createTextNode(" " + T(l[1])));
      layersBox.appendChild(lb);
    });
    // what the spanning tree marks mean, when the map has switches that run it
    if (hasSTP()) {
      var lg = h("div", { "class": "stplegend small" });
      var s1 = el("svg", { width: 34, height: 14, viewBox: "0 0 34 14", "class": "stproot" });
      el("path", { "class": "crown", d: "M2 12 L3.5 4 L7 8 L9 2 L11 8 L14.5 4 L16 12 Z" }, s1);
      var l1 = h("div"); l1.appendChild(s1); l1.appendChild(document.createTextNode(" " + T("Root bridge")));
      var s2 = el("svg", { width: 34, height: 14, viewBox: "0 0 34 14", "class": "stpline" });
      el("line", { x1: 1, y1: 7, x2: 33, y2: 7 }, s2);
      var l2 = h("div"); l2.appendChild(s2); l2.appendChild(document.createTextNode(" " + T("Standby path, blocked by spanning tree")));
      lg.appendChild(l1); lg.appendChild(l2);
      layersBox.appendChild(lg);
    }
    layersBox.appendChild(button(T("Show all"), "secondary", function () {
      hidden = {}; store("wz-map-layers", hidden); applyLayers(); toggleLayers(); toggleLayers();
    }));
  }
  applyLayers();
  document.addEventListener("click", function (ev) {
    if (layersBox && !layersBox.hidden && !layersBox.contains(ev.target) && !ev.target.closest('[data-act="layers"]')) toggleLayers();
  });
  // ---- links found on the devices (neighbour tables, MAC address tables,
  // port descriptions, configurations); a map can also add them by itself
  function spotNear(n) {
    var c = hostOf(n) || rackOf(n) || n, b = box(c);
    for (var r = 170; r < 3000; r += 120) {
      for (var i = 0; i < 12; i++) {
        var a = i * Math.PI / 6, x = Math.round(c.x + (b.w / 2 + r) * Math.cos(a)), y = Math.round(c.y + (b.h / 2 + r) * Math.sin(a));
        if (layout.nodes.every(function (o) { return Math.abs(o.x - x) > 110 || Math.abs(o.y - y) > 110; })) return { x: x, y: y };
      }
    }
    return { x: c.x + 200, y: c.y + 200 };
  }
  function viaText(v) {
    return String(v || "").split(", ").map(function (x) { return x.indexOf("Configuration ") === 0 ? T("Configuration") + x.slice(13) : T(x); }).join(", ");
  }
  function addFoundLink(na, nb, sg) {
    layout.links.push({ id: nextTmp--, a: na.id, b: nb.id, a_if: sg.a_if || 0, b_if: sg.b_if || 0, a_slot: guessSlot(na, sg.a_name), b_slot: guessSlot(nb, sg.b_name), kind: "ethernet", route: "straight", points: [], label: "" });
  }
  function suggestions(refresh) {
    var p = openPanel(T("Suggested links"));
    p.appendChild(h("p", { "class": "muted small" }, T("Found on the devices: neighbour tables (LLDP, CDP, MikroTik), the MAC address tables of switches, port descriptions and saved configurations.")));
    var info = h("p", { "class": "muted small" }, refresh ? T("Reading the devices…") : "");
    p.appendChild(info);
    var box1 = h("div"), box2 = h("div"), boxAuto = h("div", { "class": "stack mt" });
    p.appendChild(box1); p.appendChild(box2); p.appendChild(boxAuto);
    fetch("/maps/" + mapID + "/suggest" + (refresh ? "?refresh=1" : ""), { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (ans) {
      info.textContent = ans.read ? T("Read") + ": " + new Date(ans.read).toLocaleString() : T("The devices were not read yet.");
      var again = button(T("Read the devices again"), "ghost", function () { suggestions(true); });
      info.appendChild(document.createTextNode(" ")); info.appendChild(again);
      // links between devices of the map
      var links = [];
      (ans.links || []).forEach(function (sg) {
        var na = nodeOfDevice(sg.a), nb = nodeOfDevice(sg.b);
        if (!na || !nb) return;
        var exists = layout.links.some(function (k) { return (k.a === na.id && k.b === nb.id) || (k.a === nb.id && k.b === na.id); });
        if (!exists) links.push({ sg: sg, na: na, nb: nb });
      });
      box1.appendChild(h("h3", {}, T("Links between devices of the map")));
      var ul = h("ul", { "class": "mp-pick" });
      links.forEach(function (x) {
        var b = h("button", { type: "button" });
        b.appendChild(h("b", {}, nodeName(x.na) + " " + (x.sg.a_name || "") + "  ↔  " + nodeName(x.nb) + " " + (x.sg.b_name || "")));
        b.appendChild(h("small", {}, viaText(x.sg.via)));
        b.addEventListener("click", function () { addFoundLink(x.na, x.nb, x.sg); x.done = true; b.parentNode.removeChild(b); render(); changed(); });
        var li = h("li"); li.appendChild(b); ul.appendChild(li);
      });
      if (!links.length) ul.appendChild(h("li", { "class": "muted small" }, T("No suggestions.")));
      box1.appendChild(ul);
      if (links.length > 1) box1.appendChild(button(T("Add all"), "secondary", function () {
        links.forEach(function (x) { if (!x.done) addFoundLink(x.na, x.nb, x.sg); });
        render(); changed(); suggestions(false);
      }));
      // devices linked to the map that are not on it
      var devs = (ans.devices || []).filter(function (d) { return !nodeOfDevice(d.id) && nodeOfDevice(d.near); });
      if (devs.length) {
        box2.appendChild(h("h3", {}, T("Devices connected to this map")));
        var ul2 = h("ul", { "class": "mp-pick" });
        var addDev = function (d) {
          var near = nodeOfDevice(d.near), at = spotNear(near);
          var n = { id: nextTmp--, kind: "device", device: d.id, label: "", x: at.x, y: at.y, icon: "" };
          layout.nodes.push(n);
          var sg = d.link, a = nodeOfDevice(sg.a), b = nodeOfDevice(sg.b);
          if (a && b) addFoundLink(a, b, sg);
        };
        devs.forEach(function (d) {
          var b = h("button", { type: "button" });
          b.appendChild(h("b", {}, d.name + " · " + d.address));
          b.appendChild(h("small", {}, T("at") + " " + nodeName(nodeOfDevice(d.near)) + " " + ((d.link.a === d.near ? d.link.a_name : d.link.b_name) || "") + " · " + viaText(d.via)));
          b.addEventListener("click", function () { addDev(d); d.done = true; b.parentNode.removeChild(b); render(); changed(); });
          var li = h("li"); li.appendChild(b); ul2.appendChild(li);
        });
        box2.appendChild(ul2);
        if (devs.length > 1) box2.appendChild(button(T("Add all"), "secondary", function () {
          devs.forEach(function (d) { if (!d.done && !nodeOfDevice(d.id)) addDev(d); });
          render(); changed(); suggestions(false);
        }));
      }
      // by itself
      boxAuto.appendChild(h("h3", {}, T("Draw by itself")));
      var cbL = h("input", { type: "checkbox" }), cbD = h("input", { type: "checkbox" });
      cbL.checked = !!(ans.auto && ans.auto.auto_links); cbD.checked = !!(ans.auto && ans.auto.auto_devices); cbD.disabled = !cbL.checked;
      var l1 = h("label", { "class": "check" }); l1.appendChild(cbL); l1.appendChild(document.createTextNode(T("Add the links found to this map by itself (every 15 minutes)")));
      var l2 = h("label", { "class": "check" }); l2.appendChild(cbD); l2.appendChild(document.createTextNode(T("Also add the devices they lead to")));
      boxAuto.appendChild(l1); boxAuto.appendChild(l2);
      boxAuto.appendChild(h("p", { "class": "muted small" }, T("Links and devices you remove from the map stay removed. Save your changes first: the map is saved with what it adds.")));
      var setAuto = function () {
        cbD.disabled = !cbL.checked;
        if (!cbL.checked) cbD.checked = false;
        if (dirty) { cbL.checked = !!(ans.auto && ans.auto.auto_links); cbD.checked = !!(ans.auto && ans.auto.auto_devices); showHint(T("Save your changes first.")); return; }
        fetch("/maps/" + mapID + "/auto", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ auto_links: cbL.checked, auto_devices: cbD.checked }) })
          .then(function (r) { return r.json(); }).then(function (res) {
            ans.auto = { auto_links: cbL.checked, auto_devices: cbD.checked };
            if (res.added) loadMap(mapID, true).then(function () { setEditing(true); suggestions(false); });
          });
      };
      cbL.addEventListener("change", setAuto); cbD.addEventListener("change", setAuto);
    }).catch(function () { info.textContent = T("No suggestions."); });
  }

  // ---- saving: only on Save; temporary ids are replaced by the server's
  var changeGen = 0;
  function changed() {
    if (kioskBase) return;
    dirty = true;
    changeGen++;
    setSave(T("Unsaved changes"));
    syncSaveButtons();
  }
  function setSave(t) { if (!saveState) return; saveState.textContent = t; saveState.hidden = !t; }
  // While there are unsaved changes, Save and Cancel replace Done.
  function syncSaveButtons() {
    var s = root.querySelector('[data-act="save"]'), c = root.querySelector('[data-act="discard"]'), e = root.querySelector('[data-act="edit"]');
    if (s) { s.hidden = !editing; s.disabled = !dirty || saving; }
    if (c) c.hidden = !editing || !dirty;
    if (e) e.hidden = editing && dirty;
  }
  function discard() {
    if (dirty && window.confirm(T("Discard the changes made since the last save?"))) loadAgain();
  }
  function loadAgain() {
    var v = { x: view.x, y: view.y, k: view.k };
    dirty = false;
    setSave("");
    loadMap(mapID, false).then(function () { view = v; applyView(); syncSaveButtons(); });
  }
  window.addEventListener("beforeunload", function (ev) {
    if (dirty || saving) { ev.preventDefault(); ev.returnValue = ""; }
  });
  function save() {
    if (saving || !dirty) return;
    saving = true;
    var gen = changeGen;
    setSave(T("Saving…"));
    syncSaveButtons();
    // machines shown by themselves are saved only once something joins them
    var used = {};
    layout.links.forEach(function (k) { used[k.a] = used[k.b] = true; });
    layout.ha.forEach(function (g) { g.nodes.forEach(function (id) { used[id] = true; }); });
    layout.nodes.forEach(function (n) { if (n.virtual && used[n.id]) delete n.virtual; });
    layout.nodes = layout.nodes.filter(function (n) { return n.kind !== "label" || (n.label && n.label.trim()); });
    var sent = JSON.parse(JSON.stringify(layout));
    sent.seen_link = seen.link; sent.seen_node = seen.node;
    sent.rev = rev;
    sent.nodes = sent.nodes.filter(function (n) { return !n.virtual; });
    sent.ha = (sent.ha || []).filter(function (g) { return g.nodes.length >= 2; }); // a group being made waits for its second member
    fetch("/maps/" + mapID + "/layout", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "Accept": "application/json" }, body: JSON.stringify(sent) })
      .then(function (r) { return r.json().then(function (j) { if (!r.ok) { var e = new Error(j.error || r.status); if (r.status === 409) e.rev = j.rev; throw e; } return j; }); })
      .then(function (out) {
        rev = out.rev;
        var ids = {}, lids = {};
        sent.nodes.forEach(function (n, i) { if (out.nodes[i]) ids[n.id] = out.nodes[i].id; });
        sent.links.forEach(function (k, i) { if (out.links[i]) lids[k.id] = out.links[i].id; });
        var hids = {};
        sent.ha.forEach(function (g, i) { if (out.ha && out.ha[i]) hids[g.id] = out.ha[i].id; });
        layout.ha.forEach(function (g) {
          g.nodes = g.nodes.map(function (id) { return ids[id] !== undefined ? ids[id] : id; });
          if (hids[g.id] !== undefined) g.id = hids[g.id];
        });
        layout.nodes.forEach(function (n) { if (ids[n.id] !== undefined) n.id = ids[n.id]; if (n.parent && ids[n.parent] !== undefined) n.parent = ids[n.parent]; });
        layout.links.forEach(function (k) {
          if (ids[k.a] !== undefined) k.a = ids[k.a];
          if (ids[k.b] !== undefined) k.b = ids[k.b];
          if (lids[k.id] !== undefined) k.id = lids[k.id];
        });
        markSeen();
        if (selected) { var m = selected.type === "node" ? ids : selected.type === "ha" ? hids : lids; if (m[selected.id] !== undefined) selected.id = m[selected.id]; }
        if (connectFrom !== null && ids[connectFrom] !== undefined) connectFrom = ids[connectFrom];
        saving = false;
        if (changeGen === gen) { dirty = false; setSave(T("Saved")); } else setSave(T("Unsaved changes"));
        syncSaveButtons();
        render();
        refresh();
      })
      .catch(function (e) {
        saving = false; syncSaveButtons();
        if (e.rev !== undefined) { showConflict(e.rev); return; }
        setSave(T("Could not save.") + " " + (e.message || ""));
      });
  }
  // showConflict: another person saved the map since it was loaded here; the
  // one who saves second decides which version stays
  function showConflict(theirs) {
    setSave(T("Not saved"));
    selected = null; render();
    var p = openPanel(cap(T("somebody else saved this map in the meantime")));
    p.appendChild(h("p", { "class": "small" }, T("Your changes are not saved. Only one of the two versions can stay:")));
    p.appendChild(button(T("Load the other version"), "secondary", loadAgain));
    p.appendChild(h("p", { "class": "muted small" }, T("Your changes since your last save are lost.")));
    p.appendChild(button(T("Save mine anyway"), "danger", function () { rev = theirs; closePanel(); save(); }));
    p.appendChild(h("p", { "class": "muted small" }, T("What the other person changed is lost.")));
  }

  // ---- pointer handling: drag nodes, racks, bends, background; pan; pinch
  var pointers = {}, drag = null, pinch = null, moved = false, lastTap = null;
  // hostAt finds the hypervisor host box under a point
  function hostAt(x, y, self) {
    for (var i = 0; i < layout.nodes.length; i++) {
      var r = layout.nodes[i];
      if (r.kind !== "host" || r === self) continue;
      var b = box(r);
      if (Math.abs(x - r.x) <= b.w / 2 && Math.abs(y - r.y) <= b.h / 2) return r;
    }
    return null;
  }
  function rackAt(x, y, self) {
    for (var i = 0; i < layout.nodes.length; i++) {
      var r = layout.nodes[i];
      if (r.kind !== "rack" || r === self) continue;
      var top = rackTop(r);
      if (Math.abs(x - r.x) <= RACK_W / 2 && y >= top - 10 && y <= top + r.u * UH + 10) return r;
    }
    return null;
  }
  svg.addEventListener("pointerdown", function (ev) {
    if (ev.button !== undefined && ev.button !== 0 && ev.pointerType === "mouse") return;
    pointers[ev.pointerId] = pointer(ev);
    svg.setPointerCapture(ev.pointerId);
    moved = false;
    var ids = Object.keys(pointers);
    if (ids.length === 2) {
      var p0 = pointers[ids[0]], p1 = pointers[ids[1]];
      pinch = { d: Math.hypot(p1.x - p0.x, p1.y - p0.y), k: view.k, cx: (p0.x + p1.x) / 2, cy: (p0.y + p1.y) / 2, vx: view.x, vy: view.y };
      drag = null;
      return;
    }
    var t = ev.target, p = pointer(ev), w = toWorld(p.x, p.y);
    var handle = t.closest ? t.closest("[data-handle]") : null;
    var addh = t.closest ? t.closest("[data-add]") : null;
    var nodeEl = t.closest ? t.closest("[data-node]") : null;
    var linkEl = t.closest ? t.closest("[data-link]") : null;
    // Double clicks and taps are recognised here: the pointer capture makes
    // the browser's dblclick land on the whole drawing, not on what was hit.
    var key = handle ? "h" + handle.getAttribute("data-handle") : addh ? "a" : nodeEl ? "n" + nodeEl.getAttribute("data-node") : linkEl ? "l" : "bg";
    var now = Date.now(), dbl = lastTap && lastTap.key === key && now - lastTap.t < 500 && Math.abs(p.x - lastTap.x) + Math.abs(p.y - lastTap.y) < 12;
    lastTap = dbl ? null : { key: key, t: now, x: p.x, y: p.y };
    if (dbl && doubleTap(handle, nodeEl, linkEl || addh, p)) { drag = null; return; }
    if (editing && handle && selected) {
      drag = { type: "bend", k: linkByID(selected.id), i: +handle.getAttribute("data-handle"), sx: p.x, sy: p.y };
    } else if (editing && addh && selected) {
      var k = linkByID(selected.id), i = +addh.getAttribute("data-add");
      k.points = k.points || [];
      k.points.splice(i, 0, [Math.round(w.x / 5) * 5, Math.round(w.y / 5) * 5]);
      drag = { type: "bend", k: k, i: i, sx: p.x, sy: p.y, added: true };
      render();
    } else if (nodeEl) {
      var n = nodeByID(+nodeEl.getAttribute("data-node"));
      drag = { type: "node", n: n, dx: n.x - w.x, dy: n.y - w.y, sx: p.x, sy: p.y, vx: view.x, vy: view.y };
    } else if (linkEl) {
      drag = { type: "link", id: +linkEl.getAttribute("data-link"), sx: p.x, sy: p.y };
    } else if (t.closest && t.closest("[data-ha]")) {
      drag = { type: "ha", id: +t.closest("[data-ha]").getAttribute("data-ha"), sx: p.x, sy: p.y, vx: view.x, vy: view.y };
    } else if (editing && moveBg && t.classList && t.classList.contains("bgimg")) {
      drag = { type: "bg", dx: layout.background.x - w.x, dy: layout.background.y - w.y, sx: p.x, sy: p.y };
    } else {
      drag = { type: "pan", sx: p.x, sy: p.y, vx: view.x, vy: view.y };
    }
  });
  svg.addEventListener("pointermove", function (ev) {
    if (!pointers[ev.pointerId]) return;
    var p = pointer(ev);
    pointers[ev.pointerId] = p;
    if (pinch) {
      var ids = Object.keys(pointers);
      if (ids.length < 2) return;
      var p0 = pointers[ids[0]], p1 = pointers[ids[1]];
      var d = Math.hypot(p1.x - p0.x, p1.y - p0.y), cx = (p0.x + p1.x) / 2, cy = (p0.y + p1.y) / 2;
      var k = Math.min(8, Math.max(0.05, pinch.k * d / pinch.d));
      view.k = k;
      view.x = cx - (pinch.cx - pinch.vx) / pinch.k * k;
      view.y = cy - (pinch.cy - pinch.vy) / pinch.k * k;
      applyView();
      moved = true;
      return;
    }
    if (!drag) return;
    if (Math.abs(p.x - drag.sx) + Math.abs(p.y - drag.sy) > 4) moved = true;
    if (!moved) return;
    var w = toWorld(p.x, p.y);
    if (drag.type === "pan" || (drag.type === "node" && (!editing || connecting))) {
      view.x = drag.vx + p.x - drag.sx;
      view.y = drag.vy + p.y - drag.sy;
      applyView();
    } else if (drag.type === "node") {
      var n = drag.n;
      if (n.parent) n.parent = 0; // lifted out of its rack; dropped below
      n.x = Math.round((w.x + drag.dx) / 10) * 10;
      n.y = Math.round((w.y + drag.dy) / 10) * 10;
      drag.changed = true;
      render();
    } else if (drag.type === "bend") {
      drag.k.points[drag.i] = [Math.round(w.x / 5) * 5, Math.round(w.y / 5) * 5];
      drag.changed = true;
      render();
    } else if (drag.type === "bg") {
      layout.background.x = Math.round(w.x + drag.dx);
      layout.background.y = Math.round(w.y + drag.dy);
      drag.changed = true;
      render();
    }
  });
  function endPointer(ev) {
    delete pointers[ev.pointerId];
    if (pinch) { if (Object.keys(pointers).length < 2) pinch = null; drag = null; return; }
    var d = drag;
    drag = null;
    if (!d) return;
    if (d.type === "node" && d.changed) {
      pin(d.n);
      // dropped on a rack: mounted on the units under it (or the nearest free)
      var n = d.n, guest = n.kind === "device" || n.kind === "item", r = n.kind !== "rack" && n.kind !== "label" && n.kind !== "host" ? rackAt(n.x, n.y, n) : null;
      var hv = guest && !r ? hostAt(n.x, n.y, n) : null;
      if (hv) {
        // dropped on a hypervisor host: runs on it, at the place it was dropped
        var gs = guestsOf(hv).filter(function (c) { return c !== n; });
        n.parent = hv.id; n.u = 1e6; // counted while measuring the box
        var cols = hostCols(gs.length + 1), hb = box(hv), best = gs.length, bestD = Infinity;
        for (var k = 0; k <= gs.length; k++) { // the nearest place
          var sx = hv.x - hb.w / 2 + 10 + (k % cols) * HOST_TILE_W + HOST_TILE_W / 2, sy = hv.y - hb.h / 2 + HOST_HEAD + Math.floor(k / cols) * HOST_TILE_H + 42;
          var dd = Math.hypot(n.x - sx, n.y - sy);
          if (dd < bestD) { bestD = dd; best = k; }
        }
        gs.splice(best, 0, n);
        n.parent = hv.id;
        gs.forEach(function (c, i) { c.u = i + 1; });
      } else if (r) {
        var hgt = unitsOf(n), top = rackTop(r), w = partsOf(n);
        var want = Math.max(1, Math.min(r.u - hgt + 1, Math.round(r.u - (n.y - top) / UH - hgt / 2 + 1)));
        var wantX = Math.max(0, Math.min(w - 1, Math.floor((n.x - (r.x - RACK_W / 2)) / (RACK_W / w))));
        n.parent = r.id;
        if (!freeSpot(r, n, want, wantX)) { n.u = want; n.rack_x = wantX; }
      } else if (n.kind !== "rack") {
        if (n.parent) unmount(n);
        n.u = 0;
      }
      render(); changed();
      if (selected && selected.type === "node" && selected.id === n.id) showSelection();
      return;
    }
    if ((d.type === "bend" || d.type === "bg") && (d.changed || d.added)) { changed(); return; }
    if (moved || d.type === "bend") return; // a click on a bend keeps the cable selected
    if (d.type === "node") {
      if (pathPick) { pathClick(d.n); return; }
      if (connecting) { connectClick(d.n); return; }
      selected = { type: "node", id: d.n.id };
    } else if (d.type === "link") {
      selected = { type: "link", id: d.id };
    } else if (d.type === "ha") {
      selected = { type: "ha", id: d.id };
    } else {
      selected = null;
    }
    render(); showSelection();
  }
  svg.addEventListener("pointerup", endPointer);
  svg.addEventListener("pointercancel", endPointer);
  svg.addEventListener("wheel", function (ev) {
    ev.preventDefault();
    var p = pointer(ev);
    var dy = ev.deltaMode === 1 ? ev.deltaY * 16 : ev.deltaY;
    zoomAt(p.x, p.y, Math.pow(1.0012, -dy));
  }, { passive: false });
  // doubleTap: a bend point is removed, a device or submap opens (not while
  // editing), the empty drawing zooms in. Reports whether it acted.
  function doubleTap(handle, nodeEl, linkEl, p) {
    if (handle) {
      if (!editing || !selected || selected.type !== "link") return false;
      linkByID(selected.id).points.splice(+handle.getAttribute("data-handle"), 1);
      render(); changed();
      return true;
    }
    if (nodeEl) {
      if (kioskBase) return false;
      var n = nodeByID(+nodeEl.getAttribute("data-node"));
      var to = n && n.kind === "device" ? "/devices/" + n.device + fromMap() : n && n.kind === "submap" ? "/maps/" + n.submap : "";
      if (!to || (editing && n.kind === "submap")) return false;
      // while editing: in a new tab, so the unsaved drawing stays
      if (editing) window.open(to, "_blank", "noopener"); else location.href = to;
      return true;
    }
    if (linkEl) return false;
    zoomAt(p.x, p.y, 1.6);
    return true;
  }
  svg.addEventListener("dblclick", function (ev) { ev.preventDefault(); });
  document.addEventListener("keydown", function (ev) {
    if ((ev.ctrlKey || ev.metaKey) && (ev.key === "s" || ev.key === "S") && editing) { ev.preventDefault(); save(); return; }
    if (ev.target && /INPUT|SELECT|TEXTAREA/.test(ev.target.tagName)) return;
    if ((ev.key === "Delete" || ev.key === "Backspace") && editing && selected) { ev.preventDefault(); removeSelected(); }
    if (ev.key === "Escape") { if (pathPick || path) setPath(false); else if (connecting) setConnect(false); else { selected = null; closePanel(); render(); } }
    var r = svg.getBoundingClientRect();
    if (ev.key === "+" || ev.key === "=") zoomAt(r.width / 2, r.height / 2, 1.25);
    if (ev.key === "-") zoomAt(r.width / 2, r.height / 2, 0.8);
  });

  // ---- toolbar
  root.addEventListener("click", function (ev) {
    var b = ev.target.closest("[data-act]");
    if (!b) return;
    var act = b.getAttribute("data-act"), r = svg.getBoundingClientRect();
    function zoomBy(f) { var k = Math.min(8, Math.max(0.05, view.k * f)); animateTo({ k: k, x: r.width / 2 - (r.width / 2 - view.x) * k / view.k, y: r.height / 2 - (r.height / 2 - view.y) * k / view.k }); }
    if (act === "zoom-in") zoomBy(1.4);
    else if (act === "zoom-out") zoomBy(1 / 1.4);
    else if (act === "fit") fit(true);
    else if (act === "fullscreen") fullscreen();
    else if (act === "edit") { if (editing) setEditing(false); else startEditing(); }
    else if (act === "save") save();
    else if (act === "discard") discard();
    else if (act === "add-device") { setConnect(false); pickDevice(); }
    else if (act === "add-item") { setConnect(false); pickPicture(function (icon) { var p = picOf({ icon: icon }); addNode({ kind: "item", icon: icon, label: p && p.label ? p.label : "" }); }, false); }
    else if (act === "add-rack") { setConnect(false); addRack(); }
    else if (act === "add-host") { setConnect(false); addHost(); }
    else if (act === "add-submap") { setConnect(false); pickSubmap(); }
    else if (act === "add-text") { setConnect(false); addNode({ kind: "label", label: T("Text") }); }
    else if (act === "background") { setConnect(false); selected = null; render(); showBackground(); }
    else if (act === "path") { setConnect(false); setPath(!(pathPick || path)); }
    else if (act === "layers") toggleLayers();
    else if (act === "connect") { setPath(false); setConnect(!connecting); }
    else if (act === "suggest") { setConnect(false); suggestions(); }
    else if (act === "arrange") { setConnect(false); arrange(); }
    else if (act === "delete") removeSelected();
  });
  function fullscreen() {
    if (document.fullscreenElement) { document.exitFullscreen(); return; }
    if (root.requestFullscreen) root.requestFullscreen().catch(function () { /* not allowed */ });
  }
  document.addEventListener("fullscreenchange", function () { setTimeout(function () { size(); fit(true); }, 150); });
  // startEditing reads the map again first: this page may be open for hours
  // and others have changed it
  function startEditing() {
    var was = selected;
    function go() {
      if (was && (was.type === "node" ? nodeByID(was.id) : was.type === "ha" ? haByID(was.id) : linkByID(was.id))) selected = was;
      setEditing(true);
    }
    loadMap(mapID, true).then(go, go);
  }
  function setEditing(on) {
    editing = !!(on && meta && meta.can_edit && !kioskBase);
    Array.prototype.forEach.call(root.querySelectorAll("[data-edit-only]"), function (e) { e.hidden = !editing; });
    var l = root.querySelector("[data-edit-label]");
    if (l) l.textContent = editing ? T("Done") : T("Edit");
    syncSaveButtons();
    if (!editing) { moveBg = false; setConnect(false); }
    else showHint(!layout.nodes.length ? T("Drag devices to place them. Use Connect to draw a link and choose the ports.") : "");
    if (!kioskBase) try { history.replaceState(null, "", location.pathname + (editing ? "?edit=1" : "")); } catch (e) { /* ignore */ }
    render(); showSelection();
  }

  // ---- data
  function refresh() {
    return fetch(url("live", mapID), { credentials: "same-origin", headers: { "Accept": "application/json" } })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function (d) { live = d; syncVLANs(); if (!drag) syncVMs(); if (!drag) { render(); if (selected && !editing && !panel.contains(document.activeElement)) showSelection(); } })
      .catch(function () { /* next round */ });
  }
  function loadMap(id, restoreView) {
    mapID = id;
    return fetch(url("layout", id), { credentials: "same-origin", headers: { "Accept": "application/json" } })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function (d) {
        meta = d;
        meta.assets = meta.assets || {};
        layout = d.layout || { nodes: [], links: [] };
        layout.ha = layout.ha || [];
        rev = d.rev;
        markSeen();
        layout.links.forEach(function (k) { k.points = k.points || []; });
        selected = null; closePanel();
        var saved = restoreView ? load("wz-map-view-" + mapID) : null;
        place();
        if (saved && isFinite(saved.k)) { view = saved; applyView(); } else fit(false);
        if (kioskBase) kioskTitle(d.name);
        else setEditing(editing);
        return refresh();
      });
  }

  // ---- kiosk: full window, maps change by themselves, a clock
  var kioskIndex = 0;
  function kioskTitle(name) {
    var t = root.querySelector("[data-kiosk-title]");
    if (t) t.textContent = name;
    var dots = root.querySelector("[data-kiosk-dots]");
    if (dots) {
      dots.innerHTML = "";
      if (kioskMaps.length > 1) kioskMaps.forEach(function (_, i) { dots.appendChild(h("i", { "class": i === kioskIndex ? "on" : "" })); });
    }
  }
  function kioskClock() {
    var c = root.querySelector("[data-kiosk-clock]");
    if (!c) return;
    var d = new Date();
    c.textContent = d.toLocaleDateString() + "  " + d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  }

  // the map fills the window below the toolbar (banners above vary)
  function size() { root.style.height = Math.max(380, window.innerHeight - root.getBoundingClientRect().top - (kioskBase || document.fullscreenElement ? 0 : 14)) + "px"; }
  size();
  window.addEventListener("resize", function () { size(); applyView(); });

  fetch("/static/devices/index.json?v=" + assetV, { credentials: "same-origin" })
    .then(function (r) { return r.json(); })
    .catch(function () { return []; })
    .then(function (list) {
      libList = list || [];
      libList.forEach(function (i) { lib[i.name] = i; });
      if (kioskBase) {
        var th = root.getAttribute("data-theme");
        if (th) document.documentElement.setAttribute("data-theme", th);
        kioskClock();
        setInterval(kioskClock, 10000);
        var rot = Math.max(5, parseInt(root.getAttribute("data-rotate"), 10) || 30) * 1000;
        if (kioskMaps.length > 1) setInterval(function () {
          kioskIndex = (kioskIndex + 1) % kioskMaps.length;
          loadMap(kioskMaps[kioskIndex], false);
        }, rot);
        // a display runs for weeks: reload now and then to pick up new code
        setTimeout(function () { location.reload(); }, 6 * 3600 * 1000);
        return loadMap(mapID, false);
      }
      return loadMap(mapID, true);
    });
  setInterval(function () { if (!document.hidden && !saving) refresh(); }, 10000);
})();
