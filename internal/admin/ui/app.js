// WebDAV Turbo settings app. Plain DOM, no dependencies. All user data is
// inserted with textContent / value, never as HTML.
"use strict";

const S = { state: null, cfg: null, orig: "", passwords: {}, tab: "overview" };

// ---------- helpers ----------
function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "value") e.value = v;
    else if (k === "checked") e.checked = !!v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat()) {
    if (k === null || k === undefined || k === false) continue;
    e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return e;
}
const $ = (s) => document.querySelector(s);

function get(obj, path, def) {
  let o = obj;
  for (const p of path) {
    if (o === null || o === undefined || typeof o !== "object") return def;
    o = o[p];
  }
  return o === undefined || o === null ? def : o;
}
function set(obj, path, val) {
  let o = obj;
  for (let i = 0; i < path.length - 1; i++) {
    if (typeof o[path[i]] !== "object" || o[path[i]] === null) o[path[i]] = typeof path[i + 1] === "number" ? [] : {};
    o = o[path[i]];
  }
  const last = path[path.length - 1];
  if (val === undefined || val === "" || (Array.isArray(val) && val.length === 0 && last !== "checksums")) delete o[last];
  else o[last] = val;
  changed();
}

function changed() {
  const dirty = JSON.stringify(S.cfg) !== S.orig || Object.values(S.passwords).some((p) => p);
  $("#dirty").hidden = !dirty;
  $("#save").disabled = !dirty;
  $("#revert").disabled = !dirty;
}

function banner(msg, kind) {
  const b = $("#banner");
  b.hidden = !msg;
  b.className = "banner " + (kind || "");
  b.textContent = msg || "";
  if (msg) window.scrollTo({ top: 0, behavior: "smooth" });
}

// DSM 7 wants the session's SynoToken (its CSRF token) along with the
// session cookie. Take it from the DSM desktop that opened this page, or ask
// DSM for it; the browser sends the session cookie either way.
async function synoToken() {
  for (const w of [window.opener, window.parent, window.top]) {
    try {
      const t = w && w !== window && w.SYNO && w.SYNO.SDS && w.SYNO.SDS.Session && w.SYNO.SDS.Session.SynoToken;
      if (t) return t;
    } catch (e) { /* other origin */ }
  }
  try {
    const res = await fetch("/webman/login.cgi", { credentials: "same-origin", cache: "no-store" });
    const data = await res.json();
    if (data && data.SynoToken) return data.SynoToken;
  } catch (e) { /* not reachable */ }
  return "";
}

class AuthFailed extends Error {
  constructor(msg, details) { super(msg); this.details = details || []; }
}

async function api(name, body) {
  if (S.token === undefined) S.token = await synoToken();
  const opts = { headers: {} };
  if (S.token) opts.headers["X-Syno-Token"] = S.token;
  if (body !== undefined) {
    opts.method = "POST";
    opts.headers["Content-Type"] = "application/json";
    opts.headers["X-WebDAVTurbo-CSRF"] = S.state ? S.state.csrf : "";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch("?api=" + name, Object.assign({ credentials: "same-origin" }, opts));
  let data = {};
  try { data = await res.json(); } catch (e) { /* non-JSON error */ }
  if (res.status === 401) throw new AuthFailed(data.error || "Not signed in to DSM.", data.details);
  if (!res.ok) throw new Error(data.error || "request failed (" + res.status + ")");
  return data;
}

// ---------- form controls ----------
function field(label, control, help) {
  return [el("label", { text: label }), control, help ? el("div", { class: "help", text: help }) : null];
}
function textInput(path, opts = {}) {
  return el("input", {
    type: opts.type || "text", value: get(S.cfg, path, ""), placeholder: opts.placeholder,
    oninput: (e) => set(S.cfg, path, opts.number ? (e.target.value === "" ? undefined : Number(e.target.value)) : e.target.value.trim()),
    min: opts.min, max: opts.max,
  });
}
function numInput(path, opts = {}) { return textInput(path, Object.assign({ type: "number", number: true }, opts)); }
function checkbox(path, label, def) {
  const cur = get(S.cfg, path, def);
  return el("label", { class: "row" },
    el("input", { type: "checkbox", checked: cur, onchange: (e) => set(S.cfg, path, e.target.checked === def ? undefined : e.target.checked) }),
    label);
}
function select(path, options, def) {
  const cur = get(S.cfg, path, def);
  return el("select", { onchange: (e) => set(S.cfg, path, e.target.value === def ? undefined : e.target.value) },
    options.map(([v, t]) => el("option", { value: v, selected: v === cur ? "selected" : undefined, text: t })));
}

// chipList edits an array of strings at path. suggest returns datalist values.
function chipList(path, suggest, placeholder, validate) {
  const wrap = el("div", { class: "chips" });
  const listId = "dl" + Math.random().toString(36).slice(2);
  function render() {
    wrap.replaceChildren();
    const items = get(S.cfg, path, []);
    items.forEach((v, i) => {
      wrap.append(el("span", { class: "chip" + (String(v).startsWith("@") ? " group" : "") },
        v === "*" ? "everyone" : v,
        el("button", { title: "Remove", "aria-label": "Remove " + v, onclick: () => { const a = get(S.cfg, path, []).slice(); a.splice(i, 1); set(S.cfg, path, a); render(); } }, "×")));
    });
    const input = el("input", { type: "text", placeholder: placeholder, list: listId });
    const add = () => {
      const v = input.value.trim();
      if (!v) return;
      if (validate && !validate(v)) { input.classList.add("invalid"); return; }
      const a = get(S.cfg, path, []).slice();
      if (!a.includes(v)) a.push(v);
      set(S.cfg, path, a);
      render();
    };
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); add(); } });
    input.addEventListener("input", () => input.classList.remove("invalid"));
    wrap.append(el("span", { class: "chip-add" }, input, el("button", { class: "secondary", onclick: add }, "Add")),
      el("datalist", { id: listId }, (suggest ? suggest() : []).map((s) => el("option", { value: s }))));
  }
  render();
  return wrap;
}

const principalSuggestions = () => [...S.state.users, ...S.state.groups.map((g) => "@" + g), "*"];
const cidrOK = (v) => /^[0-9a-fA-F:.]+\/\d{1,3}$/.test(v);
const ipOrCidrOK = (v) => /^[0-9a-fA-F:.]+(\/\d{1,3})?$/.test(v);

// ---------- panels ----------
function panelOverview() {
  const st = S.state.status || {};
  const c = S.cfg;
  const host = location.hostname || "your-nas";
  const httpPort = get(c, ["listen", "http_port"], (get(c, ["listen", "https_port"], 0) ? 0 : 5015));
  const httpsPort = get(c, ["listen", "https_port"], 0);
  const urls = [];
  if (httpsPort) urls.push("https://" + host + ":" + httpsPort + "/");
  if (httpPort) urls.push("http://" + host + ":" + httpPort + "/");
  const shares = get(c, ["shares"], []);
  return [
    el("div", { class: "card" },
      el("h2", { text: "Server" }),
      el("dl", { class: "kv" },
        el("dt", { text: "Status" }), el("dd", { text: st.running ? "Running (version " + (st.version || "?") + ")" : (S.state.configError ? "Configuration error" : "Not reachable") }),
        el("dt", { text: "Addresses" }), el("dd", {}, urls.length ? urls.map((u) => el("div", {}, el("code", { text: u }))) : "No port enabled"),
        el("dt", { text: "Shared folders" }), el("dd", { text: shares.length ? shares.map((s) => s.name).join(", ") : "none" }),
        el("dt", { text: "Configuration file" }), el("dd", {}, el("code", { text: S.state.configPath })),
      ),
      S.state.configError ? el("p", { class: "warnline", text: S.state.configError }) : null,
    ),
    el("div", { class: "card" },
      el("h2", { text: "Connecting" }),
      el("p", { class: "help", text: "Use these addresses in your WebDAV app. Sign in with a DSM account or an app password." }),
      el("dl", { class: "kv" },
        el("dt", { text: "Any WebDAV app" }), el("dd", {}, el("code", { text: (urls[0] || "http://" + host + ":5015/") + (shares[0] ? shares[0].name + "/" : "") })),
        el("dt", { text: "Nextcloud/ownCloud apps, rclone" }), el("dd", {}, el("code", { text: (urls[0] || "") + "remote.php/dav/files/" + S.state.user + "/" })),
        el("dt", { text: "rclone" }), el("dd", {}, el("code", { text: "vendor = nextcloud  (chunked uploads, checksums, mtimes)" })),
        el("dt", { text: "Whole-tree listing" }), el("dd", {}, el("code", { text: (urls[0] || "") + ".dav/tree/" + (shares[0] ? shares[0].name : "share") + "/" })),
      ),
    ),
  ];
}

function folderSelect(share, i) {
  const folders = S.state.folders || [];
  const cur = share.path || "";
  const known = folders.some((f) => f.path === cur);
  const sel = el("select", {
    onchange: (e) => {
      if (e.target.value === "__custom") { custom.hidden = false; custom.focus(); return; }
      custom.hidden = true;
      set(S.cfg, ["shares", i, "path"], e.target.value);
      if (e.target.value && !get(S.cfg, ["shares", i, "name"], "")) set(S.cfg, ["shares", i, "name"], e.target.value.split("/").pop());
      renderPanel("shares");
    },
  },
  el("option", { value: "", text: "All shared folders WebDAV Turbo can access", selected: cur === "" ? "selected" : undefined }),
  folders.map((f) => el("option", { value: f.path, selected: f.path === cur ? "selected" : undefined, text: f.path + (f.accessible ? "" : "  (no access)") })),
  el("option", { value: "__custom", selected: cur && !known ? "selected" : undefined, text: "Other path…" }));
  const custom = el("input", { type: "text", value: cur, placeholder: "/volume1/folder/subfolder", hidden: known || !cur ? true : undefined,
    oninput: (e) => set(S.cfg, ["shares", i, "path"], e.target.value.trim()) });
  const f = folders.find((x) => x.path === cur);
  const auto = cur === "" ? el("div", { class: "help", text: "Every shared folder on your volumes that sc-webdavturbo can read is published under its own name, with the settings below. New shared folders appear within 30 seconds. Folders listed in other entries keep their own settings." }) : null;
  const warn = f && !f.writable ? el("div", { class: "warnline", text: "WebDAV Turbo cannot write here. In Control Panel > Shared Folder > Edit > Permissions > System internal user, give sc-webdavturbo Read/Write." }) : null;
  return el("div", {}, el("div", { class: "row" }, sel, custom), auto, warn);
}

function panelShares() {
  const shares = get(S.cfg, ["shares"], []);
  const card = el("div", { class: "card" },
    el("h2", { text: "Shared folders" }),
    el("p", { class: "help", text: "Each entry is published at /<name>/. Permissions accept DSM users, DSM groups (@group) and everyone (*). Users not listed cannot see the folder." }));
  shares.forEach((s, i) => {
    const p = (k) => ["shares", i, k];
    card.append(el("div", { class: "share" },
      el("div", { class: "share-head" },
        el("h3", { text: !s.path ? "All shared folders" : (s.name || "(new folder)") }), el("span", { class: "spacer" }),
        el("button", { class: "danger", onclick: () => { const a = shares.slice(); a.splice(i, 1); set(S.cfg, ["shares"], a); renderPanel("shares"); } }, "Remove")),
      el("div", { class: "grid" },
        s.path ? field("Name in URL", textInput(p("name"), { placeholder: "photos" })) : null,
        field("Folder", folderSelect(s, i)),
        field("Read/write", chipList(["shares", i, "access", "rw"], principalSuggestions, "user or @group")),
        field("Read-only", chipList(["shares", i, "access", "ro"], principalSuggestions, "user or @group")),
        field("Options", el("div", {},
          checkbox(p("read_only"), "Read-only for everyone", false),
          checkbox(p("anonymous"), "Allow anonymous read-only access (no sign-in)", false),
          checkbox(p("recycle_bin"), "Deleted files go to the #recycle folder", true),
          checkbox(p("depth_infinity"), "Allow whole-tree listings (Depth: infinity, tree endpoint, sync)", true))),
        field("Upload durability", select(p("durability"), [["", "Use the server setting"], ["batch", "Batched flush (fast)"], ["strict", "Flush every file (safest)"], ["none", "Leave to the system (fastest)"]], "")),
        field("macOS ._ and .DS_Store files", select(p("junk_files"), [["", "Use the server setting"], ["allow", "Store them"], ["hide", "Hide them"]], "")),
        field("Speed limit (upload)", textInput(["shares", i, "rate_limit", "upload"], { placeholder: "unlimited, e.g. 50MB" }), "Bytes per second for the whole folder, e.g. 20MB or 1GiB."),
        field("Speed limit (download)", textInput(["shares", i, "rate_limit", "download"], { placeholder: "unlimited" })),
      )));
  });
  card.append(el("div", { class: "row" }, el("button", {
    class: "secondary", onclick: () => {
      const a = shares.slice();
      a.push({ name: "", path: "", access: { rw: ["@administrators"] } });
      set(S.cfg, ["shares"], a);
      renderPanel("shares");
    },
  }, "Add shared folder")));
  return [card];
}

function panelAccounts() {
  const users = get(S.cfg, ["users"], []);
  const shareNames = () => get(S.cfg, ["shares"], []).map((s) => s.name).filter(Boolean);
  const rows = users.map((u, i) => {
    const pwInput = el("input", { type: "password", placeholder: u.password_hash ? "unchanged" : "at least 8 characters", autocomplete: "new-password",
      oninput: (e) => { S.passwords[u.name] = e.target.value; changed(); } });
    return el("tr", {},
      el("td", {}, el("input", { type: "text", value: u.name || "", oninput: (e) => {
        const old = u.name; const pw = S.passwords[old]; delete S.passwords[old];
        set(S.cfg, ["users", i, "name"], e.target.value.trim()); if (pw) S.passwords[e.target.value.trim()] = pw;
      } })),
      el("td", {}, pwInput),
      el("td", {}, checkbox(["users", i, "read_only"], "read-only", false)),
      el("td", {}, chipList(["users", i, "shares"], shareNames, "all folders")),
      el("td", {}, el("button", { class: "danger", onclick: () => { const a = users.slice(); a.splice(i, 1); delete S.passwords[u.name]; set(S.cfg, ["users"], a); renderPanel("accounts"); } }, "Remove")));
  });
  return [
    el("div", { class: "card" },
      el("h2", { text: "DSM accounts" }),
      el("div", { class: "grid" },
        field("DSM sign-in", checkbox(["auth", "dsm"], "Accept DSM user names and passwords", false),
          "Accounts with 2-step verification cannot use WebDAV directly; give them an app password below."),
        field("DSM address", textInput(["auth", "dsm_url"], { placeholder: "http://127.0.0.1:5000" }), "Used to check DSM passwords. HTTPS redirects and changed DSM ports are detected automatically."),
      )),
    el("div", { class: "card" },
      el("h2", { text: "App passwords" }),
      el("p", { class: "help", text: "Per-device passwords. The name is the user name the app signs in with; use a DSM user name to get that user's folder permissions." }),
      el("table", {}, el("thead", {}, el("tr", {}, ["Name", "New password", "", "Limit to folders", ""].map((t) => el("th", { text: t })))), el("tbody", {}, rows)),
      el("div", { class: "row" }, el("button", { class: "secondary", onclick: () => { const a = users.slice(); a.push({ name: "" }); set(S.cfg, ["users"], a); renderPanel("accounts"); } }, "Add app password"))),
    el("div", { class: "card" },
      el("h2", { text: "Password safety" }),
      el("div", { class: "grid" },
        field("Passwords over plain HTTP", select(["auth", "insecure_basic"], [["lan", "Only from local networks and VPNs"], ["never", "Never (HTTPS only)"], ["always", "Always (not recommended)"]], "lan")),
        field("Extra trusted networks", chipList(["auth", "lan_networks"], null, "10.8.0.0/24", cidrOK),
          "Private ranges (192.168.x, 10.x, 172.16-31.x, 100.64/10, fd00::/8) are already trusted. Add a WireGuard subnet here if it uses other addresses."),
        field("Failed sign-ins before lockout", numInput(["auth", "max_failures"], { min: 1, placeholder: "10" })),
        field("Lockout duration", textInput(["auth", "lockout_duration"], { placeholder: "15m" })),
      )),
  ];
}

function panelNetwork() {
  return [el("div", { class: "card" },
    el("h2", { text: "Ports and addresses" }),
    el("p", { class: "help", text: "Changes apply a few seconds after saving. If the DSM firewall is on, allow the new ports there too." }),
    el("div", { class: "grid" },
      field("HTTP port", numInput(["listen", "http_port"], { min: 0, max: 65535, placeholder: "5015" }), "0 turns plain HTTP off."),
      field("HTTPS port", numInput(["listen", "https_port"], { min: 0, max: 65535, placeholder: "0 = off" })),
      field("TLS certificate", textInput(["listen", "tls_cert"], { placeholder: "auto" }), "\"auto\" creates a self-signed certificate. Or give the path of a PEM certificate, e.g. one exported from DSM."),
      field("TLS key", textInput(["listen", "tls_key"], { placeholder: "path to the PEM key" })),
      field("Listen address", textInput(["listen", "address"], { placeholder: "all addresses" })),
      field("Trusted reverse proxies", chipList(["listen", "trusted_proxies"], null, "127.0.0.1", ipOrCidrOK),
        "Only needed behind DSM's reverse proxy: their X-Forwarded-For headers are believed."),
    ))];
}

function panelPerformance() {
  const sums = get(S.cfg, ["checksums"], ["sha1", "md5"]);
  const toggleSum = (a, on) => { const s = new Set(get(S.cfg, ["checksums"], ["sha1", "md5"])); on ? s.add(a) : s.delete(a); set(S.cfg, ["checksums"], ["sha1", "md5"].filter((x) => s.has(x))); };
  const gl = get(S.cfg, ["limits", "group_rate_limits"], {});
  const rows = Object.keys(gl).map((g) => el("tr", {},
    el("td", { text: "@" + g }),
    el("td", {}, textInput(["limits", "group_rate_limits", g, "upload"], { placeholder: "unlimited" })),
    el("td", {}, textInput(["limits", "group_rate_limits", g, "download"], { placeholder: "unlimited" })),
    el("td", {}, el("button", { class: "danger", onclick: () => { const o = Object.assign({}, gl); delete o[g]; set(S.cfg, ["limits", "group_rate_limits"], Object.keys(o).length ? o : undefined); renderPanel("performance"); } }, "Remove"))));
  const newGroup = el("select", {}, el("option", { value: "", text: "Add a group limit…" }), S.state.groups.filter((g) => !gl[g]).map((g) => el("option", { value: g, text: "@" + g })));
  newGroup.addEventListener("change", () => { if (!newGroup.value) return; set(S.cfg, ["limits", "group_rate_limits", newGroup.value], { upload: "0" }); renderPanel("performance"); });
  return [
    el("div", { class: "card" },
      el("h2", { text: "Uploads" }),
      el("div", { class: "grid" },
        field("Durability", select(["durability", "mode"], [["batch", "Batched flush: fast, a power cut can lose the last fraction of a second"], ["strict", "Flush every file: safest, slower for many small files"], ["none", "Leave to the system: fastest"]], "batch")),
        field("Batch interval", textInput(["durability", "batch_interval"], { placeholder: "50ms" })),
        field("Checksums while uploading", el("div", {},
          el("label", { class: "row" }, el("input", { type: "checkbox", checked: sums.includes("sha1"), onchange: (e) => toggleSum("sha1", e.target.checked) }), "SHA-1"),
          el("label", { class: "row" }, el("input", { type: "checkbox", checked: sums.includes("md5"), onchange: (e) => toggleSum("md5", e.target.checked) }), "MD5")),
          "Lets sync clients such as rclone verify files without downloading them."),
      )),
    el("div", { class: "card" },
      el("h2", { text: "Listings" }),
      el("div", { class: "grid" },
        field("Compression", checkbox(["compression", "enabled"], "Compress large listings (zstd/gzip), helps on VPN links", true)),
        field("Parallel directory readers", numInput(["limits", "walk_workers"], { min: 0, max: 256, placeholder: "0 = automatic" })),
        field("Max entries per PROPFIND", numInput(["limits", "propfind_max_entries"], { min: 1, placeholder: "1000000" })),
        field("Max tree listings per user", numInput(["limits", "max_tree_streams_per_user"], { min: 1, placeholder: "4" })),
      )),
    el("div", { class: "card" },
      el("h2", { text: "Speed limits by group" }),
      el("p", { class: "help", text: "Bytes per second per user, e.g. 20MB. When a user is in several groups, the most generous limit applies. 0 or empty means unlimited." }),
      el("table", {}, el("thead", {}, el("tr", {}, ["Group", "Upload", "Download", ""].map((t) => el("th", { text: t })))), el("tbody", {}, rows)),
      newGroup),
  ];
}

function panelLogging() {
  return [el("div", { class: "card" },
    el("h2", { text: "Logging" }),
    el("div", { class: "grid" },
      field("Log level", select(["logging", "level"], [["info", "Info"], ["warn", "Warnings"], ["error", "Errors"], ["debug", "Debug (every request)"]], "info")),
      field("Transfer log", textInput(["logging", "transfer_log"], { placeholder: "off, e.g. /var/packages/webdavturbo/var/transfers.log" }), "One JSON line per upload, delete, move and copy."),
      field("", checkbox(["logging", "transfer_log_reads"], "Also log downloads", false)),
    ))];
}

const panels = { overview: panelOverview, shares: panelShares, accounts: panelAccounts, network: panelNetwork, performance: panelPerformance, logging: panelLogging };

function renderPanel(name) {
  const sec = document.querySelector(`[data-panel="${name}"]`);
  sec.replaceChildren(...panels[name]());
}
function renderAll() { Object.keys(panels).forEach(renderPanel); }

function showTab(name) {
  S.tab = name;
  document.querySelectorAll("[role=tab]").forEach((b) => b.setAttribute("aria-selected", b.dataset.tab === name ? "true" : "false"));
  document.querySelectorAll("[data-panel]").forEach((p) => { p.hidden = p.dataset.panel !== name; });
}

function renderStatus() {
  const st = S.state.status || {};
  const pill = $("#status");
  if (S.state.configError) { pill.textContent = "Configuration error"; pill.className = "pill bad"; }
  else if (st.running) { pill.textContent = "Running"; pill.className = "pill ok"; }
  else { pill.textContent = "Not running"; pill.className = "pill bad"; }
}

async function load() {
  S.state = await api("state");
  S.cfg = S.state.config || {};
  S.orig = JSON.stringify(S.cfg);
  S.passwords = {};
  renderStatus();
  renderAll();
  changed();
}

async function save() {
  $("#save").disabled = true;
  banner("Saving…");
  const before = (S.state.status || {}).started;
  try {
    await api("save", { config: S.cfg, passwords: S.passwords });
  } catch (e) {
    banner(e.message, "error");
    changed();
    return;
  }
  banner("Saved. WebDAV Turbo is restarting with the new settings…", "ok");
  for (let i = 0; i < 12; i++) {
    await new Promise((r) => setTimeout(r, 1500));
    try {
      const st = await api("state");
      if (st.status && st.status.running && st.status.started !== before) {
        await load();
        banner("Saved and applied.", "ok");
        return;
      }
    } catch (e) { /* keep waiting */ }
  }
  await load().catch(() => {});
  banner("Saved, but WebDAV Turbo is not answering yet. Check the log in /var/packages/webdavturbo/var/webdavturbo.log.", "error");
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[role=tab]").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));
  $("#save").addEventListener("click", save);
  $("#revert").addEventListener("click", () => { S.cfg = JSON.parse(S.orig); S.passwords = {}; renderAll(); changed(); banner(""); });
  window.addEventListener("beforeunload", (e) => { if (!$("#save").disabled) { e.preventDefault(); } });
  load().catch((e) => {
    $("#status").textContent = "Error";
    if (e instanceof AuthFailed) {
      document.querySelector(".tabs").hidden = true;
      $("#main").replaceChildren(el("div", { class: "notice" },
        el("h2", { text: "Not signed in" }),
        el("p", { text: e.message }),
        e.details.length ? el("details", {}, el("summary", { text: "Technical details" }),
          el("pre", { text: e.details.join("\n") })) : null));
      return;
    }
    banner(e.message, "error");
  });
});
