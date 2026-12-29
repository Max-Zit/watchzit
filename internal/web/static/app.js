// WatchZit console: small progressive enhancements (the console works
// without JavaScript). No inline scripts: the CSP allows only this file.
(function () {
  "use strict";
  var root = document.documentElement;

  function storedTheme() {
    try { return localStorage.getItem("wz-theme"); } catch (e) { return null; }
  }
  var t = storedTheme();
  if (t === "light" || t === "dark") root.setAttribute("data-theme", t);

  function currentTheme() {
    var a = root.getAttribute("data-theme");
    if (a) return a;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  // Rows of a form: data-add-row clones a template into its rows (__KEY__
  // becomes a new key), data-remove-row removes the row it is in.
  var rowSeq = 0;
  document.addEventListener("click", function (ev) {
    var add = ev.target.closest("[data-add-row]");
    if (add) {
      var tpl = document.getElementById(add.getAttribute("data-add-row"));
      var rows = document.getElementById(add.getAttribute("data-rows"));
      if (!tpl || !rows) return;
      var node = tpl.content.cloneNode(true);
      var key = "n" + Date.now().toString(36) + (rowSeq++);
      Array.prototype.forEach.call(node.querySelectorAll("[name],[value]"), function (el) {
        if (el.value && el.value.indexOf("__KEY__") >= 0) el.value = el.value.replace("__KEY__", key);
      });
      rows.appendChild(node);
      return;
    }
    var rm = ev.target.closest("[data-remove-row]");
    if (rm) {
      var row = rm.closest("[data-row]");
      if (row) row.remove();
    }
  });

  // A select with data-switch=NAME shows the parts marked data-show=NAME
  // whose data-when lists its value (and disables the hidden inputs).
  Array.prototype.forEach.call(document.querySelectorAll("select[data-switch]"), function (sel) {
    var name = sel.getAttribute("data-switch");
    var parts = document.querySelectorAll("[data-show=\"" + name + "\"]");
    function sync() {
      Array.prototype.forEach.call(parts, function (p) {
        var on = (" " + p.getAttribute("data-when") + " ").indexOf(" " + sel.value + " ") >= 0;
        p.hidden = !on;
        Array.prototype.forEach.call(p.querySelectorAll("input,select,textarea"), function (el) { el.disabled = !on; });
      });
    }
    sel.addEventListener("change", sync);
    sync();
  });

  // Device form: the tool ticks follow the chosen type until changed by hand
  // (tools set up for other kinds of devices are unticked).
  Array.prototype.forEach.call(document.querySelectorAll("form select[name=kind]"), function (kind) {
    var ticks = kind.form.querySelectorAll("input[data-tool-kinds]");
    Array.prototype.forEach.call(ticks, function (cb) { cb.addEventListener("change", function () { cb.setAttribute("data-touched", "1"); }); });
    kind.addEventListener("change", function () {
      Array.prototype.forEach.call(ticks, function (cb) {
        if (cb.hasAttribute("data-touched")) return;
        var ks = cb.getAttribute("data-tool-kinds").split(" ").filter(Boolean);
        cb.checked = !ks.length || ks.indexOf(kind.value) >= 0;
      });
    });
  });

  // A search field with data-filter=SELECTOR hides the [data-text] items in
  // it that do not contain the typed text.
  Array.prototype.forEach.call(document.querySelectorAll("input[data-filter]"), function (q) {
    var box = document.querySelector(q.getAttribute("data-filter"));
    if (!box) return;
    q.addEventListener("input", function () {
      var f = q.value.toLowerCase();
      Array.prototype.forEach.call(box.querySelectorAll("[data-text]"), function (el) {
        el.hidden = f && el.getAttribute("data-text").toLowerCase().indexOf(f) < 0;
      });
    });
  });

  // A checkbox with data-part shows the part of a form it switches on.
  Array.prototype.forEach.call(document.querySelectorAll("input[data-part]"), function (cb) {
    var part = document.getElementById(cb.getAttribute("data-part"));
    function sync() { if (part) part.hidden = !cb.checked; }
    cb.addEventListener("change", sync);
    sync();
  });

  document.addEventListener("click", function (ev) {
    var el = ev.target.closest("[data-theme-toggle],[data-toggle],[data-close],[data-copy]");
    if (!el) return;
    if (el.hasAttribute("data-theme-toggle")) {
      var next = currentTheme() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("wz-theme", next); } catch (e) { /* private mode */ }
    } else if (el.hasAttribute("data-toggle")) {
      var target = document.querySelector(el.getAttribute("data-toggle"));
      if (target) target.classList.toggle("open");
    } else if (el.hasAttribute("data-close")) {
      var c = document.querySelector(el.getAttribute("data-close"));
      if (c) c.classList.remove("open");
    } else if (el.hasAttribute("data-copy")) {
      var src = document.querySelector(el.getAttribute("data-copy"));
      if (!src || !navigator.clipboard) return;
      var text = src.tagName === "UL"
        ? Array.prototype.map.call(src.querySelectorAll("li"), function (li) { return li.textContent.trim(); }).join("\n")
        : src.textContent.trim();
      navigator.clipboard.writeText(text).then(function () {
        el.classList.add("done");
        setTimeout(function () { el.classList.remove("done"); }, 1500);
      });
    }
  });

  // Repeated form rows (web links): + adds a row from the <template> next to
  // the rows, × removes one; data-max limits the number of rows.
  document.addEventListener("click", function (ev) {
    var add = ev.target.closest("[data-add-row]");
    if (add) {
      var box = add.parentElement, rows = box.querySelector("[data-rows]"), tpl = box.querySelector("template[data-row-template]");
      if (!rows || !tpl) return;
      if (rows.children.length < (+add.getAttribute("data-max") || 20)) {
        rows.appendChild(tpl.content.cloneNode(true));
        var inputs = rows.lastElementChild.querySelectorAll("input");
        if (inputs.length) inputs[0].focus();
      }
      add.hidden = rows.children.length >= (+add.getAttribute("data-max") || 20);
      return;
    }
    var rm = ev.target.closest("[data-remove-row]");
    if (rm) {
      var box2 = rm.closest("fieldset"), b = box2 && box2.querySelector("[data-add-row]");
      rm.parentElement.remove();
      if (b) b.hidden = false;
    }
  });

  document.addEventListener("change", function (ev) {
    if (ev.target.matches("select[data-autosubmit],input[data-autosubmit]")) ev.target.form.submit();
  });

  document.addEventListener("submit", function (ev) {
    var b = ev.submitter;
    var msg = (b && b.getAttribute("data-confirm")) || ev.target.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) ev.preventDefault();
  });
})();

// Sidebar clock: the server's time, ticking every second from the value at
// page load (data-ms: Unix ms, data-off: zone offset in seconds).
document.addEventListener("DOMContentLoaded", function () {
  "use strict";
  var el = document.getElementById("clock");
  if (!el) return;
  var delta = Number(el.getAttribute("data-ms")) - Date.now();
  var off = Number(el.getAttribute("data-off")) * 1000;
  var pad = function (n) { return (n < 10 ? "0" : "") + n; };
  setInterval(function () {
    var d = new Date(Date.now() + delta + off); // read in UTC = server zone
    el.textContent = d.getUTCFullYear() + "-" + pad(d.getUTCMonth() + 1) + "-" + pad(d.getUTCDate()) + " " +
      pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()) + ":" + pad(d.getUTCSeconds());
  }, 1000);
});

// Only one action menu open at a time.
document.addEventListener("toggle", function (ev) {
  "use strict";
  var d = ev.target;
  if (!(d instanceof HTMLDetailsElement) || !d.open || !d.classList.contains("pop")) return;
  document.querySelectorAll("details.pop[open]").forEach(function (o) { if (o !== d) o.open = false; });
}, true);

// Settings on a narrow screen: the side tabs scroll sideways; show the current one.
document.addEventListener("DOMContentLoaded", function () {
  "use strict";
  var on = document.querySelector(".sidetabs a.on");
  if (on && on.parentElement.scrollWidth > on.parentElement.clientWidth) {
    on.parentElement.scrollLeft = on.offsetLeft - 10;
  }
});

// A menu longer than the window: the entry of this page is in view.
document.addEventListener("DOMContentLoaded", function () {
  "use strict";
  var side = document.getElementById("side"), on = side && side.querySelector("nav a.on");
  if (on && on.offsetTop + on.offsetHeight > side.clientHeight) {
    side.scrollTop = on.offsetTop + on.offsetHeight - side.clientHeight + 40;
  }
});

// Forms that wait for a long answer (scripts): show that the page is working.
document.addEventListener("submit", function (ev) {
  "use strict";
  var f = ev.target;
  if (ev.defaultPrevented || !f.hasAttribute("data-busy") || f.classList.contains("busy")) return;
  f.classList.add("busy");
  var p = document.createElement("p");
  p.className = "muted small busy-note";
  p.setAttribute("role", "status");
  p.textContent = f.getAttribute("data-busy");
  f.appendChild(p);
});

// "Select all" checkboxes (data-check-all="field name") and pages that wait
// for an agent (data-autorefresh: reload every 15 s while it is shown).
document.addEventListener("change", function (ev) {
  "use strict";
  var name = ev.target.getAttribute && ev.target.getAttribute("data-check-all");
  if (!name) return;
  ev.target.form.querySelectorAll('input[type=checkbox][name="' + name + '"]').forEach(function (c) { c.checked = ev.target.checked; });
});
document.addEventListener("DOMContentLoaded", function () {
  "use strict";
  if (document.querySelector("[data-autorefresh]")) {
    setTimeout(function () { window.location.reload(); }, 15000);
  }
});

// Report page: print (the browser can save it as PDF).
document.addEventListener("click", function (ev) {
  "use strict";
  if (ev.target.closest && ev.target.closest("[data-print]")) window.print();
});

// Remote desktop in its own window (only the remote screen, like a desktop
// app); if the browser blocks the window, the link opens in this page.
document.addEventListener("click", function (ev) {
  "use strict";
  var a = ev.target.closest && ev.target.closest("a[data-rdwin]");
  if (a) {
    var w = Math.min(screen.availWidth, 1600), h = Math.min(screen.availHeight, 960);
    var url = a.getAttribute("href").split("?")[0] + "?w=1";
    var name = (a.getAttribute("data-winname") || "czrd") + a.getAttribute("data-rdwin");
    var win = window.open(url, name, "popup=yes,width=" + w + ",height=" + h);
    if (win) {
      ev.preventDefault();
      win.focus();
      // A viewer in this page would be a second session: go back to the device.
      if (document.getElementById("rd") || document.getElementById("term")) window.location.href = url.replace(/\/(rd|terminal)\?w=1$/, "");
    }
    return;
  }
  if (ev.target.closest && ev.target.closest("[data-closewin]")) window.close();
});

// Open with: the PassZit extension may take the connection and open it
// signed in with a login from the vault (through the MaxZit Launcher).
// The page asks it with a message — never a password — and waits briefly
// for its answer; without one the watchzit:// link opens as always.
(function () {
  "use strict";
  var tools = { rdp: 1, ssh: 1, winbox: 1, vnc: 1, telnet: 1, winscp: 1 };
  document.addEventListener("click", function (ev) {
    var a = ev.target.closest && ev.target.closest("a[data-open-tool]");
    if (!a || ev.defaultPrevented || ev.button !== 0 || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return;
    ev.preventDefault();
    var href = a.getAttribute("href"), tool = a.getAttribute("data-open-tool");
    var nonce = "";
    var rnd = new Uint8Array(16);
    window.crypto.getRandomValues(rnd);
    for (var i = 0; i < rnd.length; i++) nonce += ("0" + rnd[i].toString(16)).slice(-2);
    var done = false;
    function finish(taken) {
      if (done) return;
      done = true;
      window.removeEventListener("message", onMessage);
      if (!taken) window.location.href = href;
    }
    function onMessage(e) {
      var d = e.data;
      if (e.source === window && e.origin === window.location.origin && d && d.type === "maxzit-open-taken" && d.nonce === nonce) finish(true);
    }
    window.addEventListener("message", onMessage);
    window.postMessage({
      type: "maxzit-open", nonce: nonce, tool: tools[tool] ? tool : "custom",
      host: a.getAttribute("data-open-host") || "", port: parseInt(a.getAttribute("data-open-port"), 10) || 0,
      user: a.getAttribute("data-open-user") || "", device: a.getAttribute("data-open-device") || ""
    }, window.location.origin);
    setTimeout(function () { finish(false); }, 400);
  });
})();

// The PassZit badge next to Open with: the PassZit extension (on consoles
// the user allowed in it) tells the page whether it is there and unlocked
// — {type: "maxzit-passzit", state: "ready" | "locked"}, nothing else —
// and answers again when asked. Without an answer a dismissible hint
// explains how to use it.
(function () {
  "use strict";
  var texts = document.getElementById("pz-texts");
  if (!texts) return;
  var state = "", answered = false, HINT_OFF = "wz-pz-hint-off";
  function t(k) { return texts.getAttribute("data-" + k) || ""; }
  function hintOff() { try { return window.localStorage.getItem(HINT_OFF) === "1"; } catch (e) { return false; } }
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text) e.textContent = text; return e; }
  var KEY = '<svg class="ic" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"/><path d="m10.8 12.2 9.2-9.2M17 6l3 3M14 9l2 2"/></svg>';
  function paint(b) {
    b.textContent = "";
    b.className = "pz-badge";
    if (state === "ready" || state === "locked") {
      var s = el("span", "badge " + (state === "ready" ? "ok" : "muted"));
      s.innerHTML = KEY; // a fixed icon, no data
      s.appendChild(document.createTextNode(t(state)));
      s.title = t(state + "-tip");
      b.appendChild(s);
      return;
    }
    if (!answered || hintOff()) return;
    var d = el("details", "pz-hint");
    d.appendChild(el("summary", "small muted", t("hint")));
    var p = el("div", "pz-help small");
    p.appendChild(el("p", "", t("help")));
    var off = el("button", "ghost sm", t("dismiss"));
    off.type = "button";
    off.addEventListener("click", function () {
      try { window.localStorage.setItem(HINT_OFF, "1"); } catch (e) { /* private mode */ }
      paintAll();
    });
    p.appendChild(off);
    d.appendChild(p);
    b.appendChild(d);
  }
  function paintAll() { Array.prototype.forEach.call(document.querySelectorAll("[data-pz-badge]"), paint); }
  var timer = 0;
  function ask() {
    window.postMessage({ type: "maxzit-passzit-ask" }, window.location.origin);
    clearTimeout(timer);
    timer = setTimeout(function () { answered = true; paintAll(); }, 300); // no answer: not installed or not allowed here
  }
  window.addEventListener("message", function (e) {
    var d = e.data;
    if (e.source !== window || e.origin !== window.location.origin || !d || d.type !== "maxzit-passzit") return;
    if (d.state !== "ready" && d.state !== "locked") return;
    clearTimeout(timer);
    state = d.state; answered = true;
    paintAll();
  });
  window.addEventListener("focus", ask);
  // the map's side panel adds badges when a device opens
  window.WatchZitPassZit = { refresh: function () { paintAll(); ask(); } };
  if (document.querySelector("[data-pz-badge]") || document.querySelector(".mapview, #map")) ask();
})();

// Device list: tick all, and ask before the bulk delete.
(function () {
  "use strict";
  document.addEventListener("change", function (ev) {
    var all = ev.target.closest && ev.target.closest("input[data-checkall]");
    if (!all) return;
    var form = all.form || document;
    Array.prototype.forEach.call(form.querySelectorAll('input[type=checkbox][name="' + all.getAttribute("data-checkall") + '"]'), function (c) { c.checked = all.checked; });
  });
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest && ev.target.closest("button[data-confirm-when]");
    if (!b || !b.form) return;
    var sel = b.form.querySelector("select[name=action]");
    if (sel && sel.value === b.getAttribute("data-confirm-when") && !window.confirm(b.getAttribute("data-confirm-text"))) ev.preventDefault();
  });
})();

// Tick boxes in tables: a "select all" box shows all / some / none of its
// rows (indeterminate when only some), and a click anywhere in a cell that
// holds only a tick box toggles it.
(function () {
  "use strict";
  var ALL = "input[type=checkbox][data-checkall], input[type=checkbox][data-check-all]";
  function nameOf(all) { return all.getAttribute("data-checkall") || all.getAttribute("data-check-all"); }
  function sync(all) {
    var rows = (all.form || document).querySelectorAll('input[type=checkbox][name="' + nameOf(all) + '"]');
    var on = 0;
    Array.prototype.forEach.call(rows, function (c) { if (c.checked) on++; });
    all.checked = rows.length > 0 && on === rows.length;
    all.indeterminate = on > 0 && on < rows.length;
  }
  document.addEventListener("change", function (ev) {
    var t = ev.target;
    if (!t || t.type !== "checkbox") return;
    if (t.matches(ALL)) { t.indeterminate = false; return; }
    if (!t.name) return;
    Array.prototype.forEach.call((t.form || document).querySelectorAll(ALL), function (all) {
      if (nameOf(all) === t.name) sync(all);
    });
  });
  document.addEventListener("DOMContentLoaded", function () {
    Array.prototype.forEach.call(document.querySelectorAll(ALL), sync);
  });
  document.addEventListener("click", function (ev) {
    var cell = ev.target;
    if (!cell || (cell.tagName !== "TD" && cell.tagName !== "TH")) return;
    var inner = cell.querySelectorAll("input, button, a, select, textarea, label");
    if (inner.length !== 1 || inner[0].type !== "checkbox" || inner[0].disabled) return;
    inner[0].click();
  });
})();

// Security keys and passkeys (WebAuthn). The page holds the challenge; the
// answer of the key goes into a hidden field of the form, and the server
// checks it. Browsers use keys only over HTTPS and for a host name.
(function () {
  "use strict";
  var usable = !!(window.PublicKeyCredential && window.isSecureContext && navigator.credentials) && !/^[\d.]+$|^\[/.test(window.location.hostname);
  function bytes(s) {
    var b = window.atob(s.replace(/-/g, "+").replace(/_/g, "/")), a = new Uint8Array(b.length);
    for (var i = 0; i < b.length; i++) a[i] = b.charCodeAt(i);
    return a;
  }
  function text(buf) {
    var a = new Uint8Array(buf), s = "";
    for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
    return window.btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function creds(f) {
    return (f.getAttribute("data-ids") || "").split(" ").filter(Boolean).map(function (id) { return { type: "public-key", id: bytes(id) }; });
  }
  function failed(f) {
    var e = f.querySelector("[data-key-error]");
    if (e) { e.textContent = f.getAttribute("data-failed"); e.hidden = false; }
  }
  Array.prototype.forEach.call(document.querySelectorAll("[data-needs-keys]"), function (e) { e.hidden = !usable; });
  Array.prototype.forEach.call(document.querySelectorAll("[data-no-keys]"), function (e) { e.hidden = usable; });

  Array.prototype.forEach.call(document.querySelectorAll("form[data-key-get]"), function (f) {
    var b = f.querySelector("[data-use-key]");
    if (!b || !usable) return;
    b.hidden = false;
    b.addEventListener("click", function () {
      var pw = f.querySelector("input[type=password]");
      if (pw && !pw.reportValidity()) return;
      b.disabled = true;
      navigator.credentials.get({ publicKey: { challenge: bytes(f.getAttribute("data-challenge")), rpId: f.getAttribute("data-rp"), allowCredentials: creds(f),
        userVerification: "preferred", timeout: 120000 } }).then(function (c) {
        f.querySelector("input[name=key]").value = JSON.stringify({ id: text(c.rawId), client_data: text(c.response.clientDataJSON),
          authenticator_data: text(c.response.authenticatorData), signature: text(c.response.signature) });
        f.submit(); // (without the checks of the empty code field)
      }).catch(function () { b.disabled = false; failed(f); });
    });
  });

  var make = document.querySelector("form[data-key-create]");
  if (make) make.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var b = make.querySelector("button");
    b.disabled = true;
    navigator.credentials.create({ publicKey: { challenge: bytes(make.getAttribute("data-challenge")), rp: { id: make.getAttribute("data-rp"), name: "WatchZit" },
      user: { id: bytes(make.getAttribute("data-user-id")), name: make.getAttribute("data-user"), displayName: make.getAttribute("data-user") },
      pubKeyCredParams: make.getAttribute("data-algs").split(" ").map(function (a) { return { type: "public-key", alg: Number(a) }; }),
      excludeCredentials: creds(make), authenticatorSelection: { userVerification: "preferred", residentKey: "discouraged" }, attestation: "none", timeout: 120000 } }).then(function (c) {
      make.querySelector("input[name=registration]").value = JSON.stringify({ id: text(c.rawId), client_data: text(c.response.clientDataJSON), attestation: text(c.response.attestationObject) });
      make.submit();
    }).catch(function () { b.disabled = false; failed(make); });
  });
})();
