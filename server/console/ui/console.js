// Latticeway Gateway Console front end.
import { call, pickFile, saveFile, listen } from "./kit/api.js";
import {
  h, ico, mount, clear, pill, chip, meter, empty, banner, field, toast, modal, busy,
  fmtTime, fmtAgo, fmtDate, fmtNum, fmtBytes, shortId, groupId, strengthMeter,
} from "./kit/dom.js";

const root = document.getElementById("root");
const S = {
  ctx: null,
  page: "overview",
  status: null,
  clients: [],
  names: new Map(),
  clientFilter: "all",
  clientSearch: "",
  audit: { which: "gateway", rows: [], filter: "", verify: null },
  enroll: { path: null, info: null, services: new Set(["ztop", "messages"]), result: null },
  poll: null,
  modalOpen: false,
};

const PAGES = [
  { section: "Monitor" },
  { id: "overview", label: "Overview", icon: "gauge" },
  { id: "sessions", label: "Live sessions", icon: "activity" },
  { section: "Manage" },
  { id: "clients", label: "Clients", icon: "users" },
  { id: "enroll", label: "Enrollment", icon: "userPlus" },
  { id: "signups", label: "Sign-ups", icon: "inbox" },
  { id: "notices", label: "Notices", icon: "bell" },
  { section: "Govern" },
  { id: "audit", label: "Audit log", icon: "fileText" },
  { id: "service", label: "Gateway service", icon: "server" },
  { id: "settings", label: "Configuration", icon: "settings" },
  { id: "maintenance", label: "Maintenance", icon: "shieldCheck" },
];

const TITLES = {
  overview: ["Overview", "Gateway health and recent activity"],
  sessions: ["Live sessions", "Clients connected right now"],
  clients: ["Clients", "Enrolled devices and their access"],
  enroll: ["Enrollment", "Approve a device and issue its capsule"],
  signups: ["Sign-ups", "People who requested access on the enrolment website"],
  notices: ["Notices", "Signed messages from the organisation to devices"],
  audit: ["Audit log", "Tamper-evident record of every security event"],
  service: ["Gateway service", "Run the gateway as a Windows service or from this console"],
  settings: ["Configuration", "Effective settings loaded from server.toml"],
  maintenance: ["Maintenance", "Health checks, backups, support bundles and upgrades"],
};

// ---------------------------------------------------------------------------
// Boot and routing
// ---------------------------------------------------------------------------

async function boot() {
  await listen("confirm-close", async () => {
    const ok = await modal({
      title: "Stop the gateway and close?",
      text: "The gateway is running inside this console. Closing the window stops it and disconnects every client. For continuous service, run the gateway as a Windows service.",
      iconName: "alert",
      tone: "warning",
      actions: [{ label: "Keep running" }, { label: "Stop gateway and close", kind: "danger solid", busyLabel: "Stopping…", onClick: async () => { await call("stop_and_close"); return true; } }],
    });
    return ok;
  }).catch(() => {});
  try {
    S.ctx = await call("get_context");
  } catch (e) {
    mount(root, h("div", { class: "screen-main" }, banner("danger", "The console could not start", String(e.message || e))));
    return;
  }
  route();
}

function route() {
  stopPolling();
  if (!S.ctx.config_path) return welcomeScreen();
  if (!S.ctx.unlocked) return lockScreen();
  shell();
}

function sidePanel(title, lead) {
  const features = [
    ["shieldCheck", "Post-quantum by default", "Hybrid ML-KEM-1024 and ML-DSA-87 on every connection."],
    ["activity", "Continuous verification", "Trust is re-evaluated on every stream and heartbeat."],
    ["fileText", "Tamper-evident audit", "Every security event is chained with HMAC-SHA-384."],
  ];
  return h(
    "aside",
    { class: "screen-side" },
    brand(),
    h("h2", {}, title),
    h("p", { class: "lead" }, lead),
    ...features.map(([i, t, d]) => h("div", { class: "feature" }, h("div", { class: "fi" }, ico(i)), h("div", {}, h("div", { class: "ft" }, t), h("div", { class: "fd" }, d)))),
    h("div", { class: "foot" }, "Latticeway Gateway Console", h("br"), "Administrative changes are recorded in the audit log."),
  );
}

function brand(sub = "Gateway Console") {
  return h("div", { class: "brand" }, h("div", { class: "brand-mark" }, ico("shieldCheck")), h("div", {}, h("div", { class: "brand-name" }, "Latticeway"), h("div", { class: "brand-sub" }, sub)));
}

// ---------------------------------------------------------------------------
// Welcome: open or create a gateway
// ---------------------------------------------------------------------------

function welcomeScreen() {
  const main = h("main", { class: "screen-main" });
  mount(root, h("div", { class: "screen" }, sidePanel("Administer your zero-trust gateway", "Open the configuration of an existing gateway, or create a new one on this server."), main));
  renderWelcome(main);
}

function renderWelcome(main) {
  const choices = [];
  if (S.ctx.last_config) {
    choices.push(choice("refresh", "Reopen last gateway", S.ctx.last_config, () => openGateway(S.ctx.last_config)));
  }
  choices.push(
    choice("folderOpen", "Open an existing gateway", "Select the gateway's server.toml configuration file.", async () => {
      const p = await pickFile({ title: "Select server.toml", filters: [{ name: "Gateway configuration", extensions: ["toml"] }] });
      if (p) openGateway(p);
    }),
  );
  mount(
    main,
    h(
      "div",
      { class: "panel" },
      h("div", {}, h("h1", {}, "Welcome"), h("p", { class: "lead" }, "Choose the gateway you want to administer.")),
      ...choices,
      h("div", { class: "divider" }, "or"),
      choice("plus", "Create a new gateway", "Generate a post-quantum identity, TLS certificate and configuration.", () => renderCreate(main)),
    ),
  );
}

function choice(iconName, title, desc, onClick) {
  return h("button", { class: "choice", onclick: onClick }, h("div", { class: "ci" }, ico(iconName, "lg")), h("div", { class: "txt" }, h("div", { class: "ct" }, title), h("div", { class: "cd" }, desc)), ico("chevronRight"));
}

async function openGateway(path) {
  try {
    S.ctx = await call("open_gateway", { path });
    route();
  } catch (e) {
    toast("Cannot open gateway", e.message, "error", 8000);
  }
}

function renderCreate(main) {
  const dir = h("input", { class: "input", placeholder: "C:\\Latticeway\\gateway" });
  const name = h("input", { class: "input", placeholder: "gw-1.example.internal" });
  const listen = h("input", { class: "input", value: "0.0.0.0:7443" });
  const pub = h("input", { class: "input", placeholder: "gw-1.example.internal:7443" });
  const pw = h("input", { class: "input", type: "password", autocomplete: "new-password" });
  const pw2 = h("input", { class: "input", type: "password", autocomplete: "new-password" });
  const sm = strengthMeter();
  pw.addEventListener("input", () => sm.update(pw.value));
  const browse = h("button", { class: "btn", icon: "folder" }, "Browse");
  browse.addEventListener("click", async () => {
    const p = await pickFile({ title: "Choose an empty folder for the gateway", directory: true });
    if (p) dir.value = p;
  });
  name.addEventListener("input", () => {
    if (!pub.dataset.touched) pub.value = name.value ? `${name.value}:${(listen.value.split(":").pop() || "7443")}` : "";
  });
  pub.addEventListener("input", () => (pub.dataset.touched = "1"));
  const create = h("button", { class: "btn primary lg", icon: "shieldCheck" }, "Create gateway");
  create.addEventListener("click", async () => {
    const problems = [];
    if (!dir.value.trim()) problems.push("Choose a folder.");
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/i.test(name.value.trim())) problems.push("Gateway name must be a DNS-style name such as gw-1.example.internal.");
    if (!/:\d+$/.test(listen.value.trim())) problems.push("Listen address must look like 0.0.0.0:7443.");
    if (!/:\d+$/.test(pub.value.trim())) problems.push("Public address must be host:port.");
    if (pw.value.length < 12) problems.push("The passphrase must be at least 12 characters.");
    if (pw.value !== pw2.value) problems.push("The passphrases do not match.");
    if (problems.length) return toast("Please check the form", problems.join(" "), "error", 8000);
    busy(create, true, "Generating keys…");
    try {
      S.ctx = await call("create_gateway", { dir: dir.value.trim(), name: name.value.trim(), listen: listen.value.trim(), publicAddr: pub.value.trim(), passphrase: pw.value });
      pw.value = pw2.value = "";
      toast("Gateway created", "Identity, certificate and configuration were generated.", "success");
      route();
    } catch (e) {
      toast("Gateway could not be created", e.message, "error", 9000);
    } finally {
      busy(create, false);
    }
  });
  mount(
    main,
    h(
      "div",
      { class: "panel wide" },
      h("div", {}, h("a", { onclick: () => renderWelcome(main) }, "← Back"), h("h1", { style: "margin-top:10px" }, "Create a new gateway"), h("p", { class: "lead" }, "Keys are generated on this machine and encrypted with your passphrase. Nothing leaves this server.")),
      h(
        "div",
        { class: "card" },
        h(
          "div",
          { class: "card-body" },
          h(
            "div",
            { class: "form-grid" },
            h("div", { class: "field full" }, h("label", {}, "Gateway folder"), h("div", { class: "row" }, dir, browse), h("div", { class: "help" }, "An empty folder. It will hold the configuration, keys, client registry and audit logs.")),
            field("Gateway name", name, "Also used as the TLS server name."),
            field("Public address", pub, "host:port that clients dial."),
            field("Listen address", listen, "Local UDP address and port."),
            h("div"),
            h("div", { class: "field" }, h("label", {}, "Identity passphrase"), pw, sm.el, h("div", { class: "help" }, "At least 12 characters. Store it in your secrets vault.")),
            field("Confirm passphrase", pw2),
          ),
        ),
        h("div", { class: "card-footer" }, h("span", { class: "muted small" }, "Generates ML-DSA-87 + Ed25519 identity and an ECDSA P-384 TLS certificate."), h("span", { class: "spacer", style: "flex:1" }), create),
      ),
    ),
  );
  name.focus();
}

// ---------------------------------------------------------------------------
// Lock screen
// ---------------------------------------------------------------------------

function lockScreen() {
  const gw = S.ctx.gateway || {};
  const pw = h("input", { class: "input", type: "password", placeholder: "Gateway identity passphrase", autocomplete: "current-password" });
  const unlock = h("button", { class: "btn primary lg block", icon: "unlock" }, "Unlock console");
  const doUnlock = async () => {
    if (!pw.value) return pw.focus();
    busy(unlock, true, "Verifying…");
    try {
      S.ctx = await call("unlock", { passphrase: pw.value });
      pw.value = "";
      route();
    } catch (e) {
      pw.classList.add("invalid");
      pw.select();
      toast("Unlock failed", e.message, "error");
    } finally {
      busy(unlock, false);
    }
  };
  unlock.addEventListener("click", doUnlock);
  pw.addEventListener("keydown", (e) => {
    pw.classList.remove("invalid");
    if (e.key === "Enter") doUnlock();
  });
  const main = h(
    "main",
    { class: "screen-main" },
    h(
      "div",
      { class: "panel" },
      h("div", {}, h("h1", {}, "Unlock the console"), h("p", { class: "lead" }, "Administrative actions are signed with the gateway identity. Enter its passphrase to continue.")),
      h(
        "div",
        { class: "card" },
        h("div", { class: "gw-head" }, h("div", { class: "gw-ico" }, ico("server", "lg")), h("div", { class: "txt" }, h("div", { class: "gw-name" }, gw.name || "Gateway"), h("div", { class: "gw-sub mono" }, S.ctx.config_path))),
        h("div", { class: "card-body stack", style: "border-top:1px solid var(--border)" }, h("div", { class: "field" }, h("label", {}, "Passphrase"), h("div", { class: "input-icon" }, ico("key"), pw)), unlock),
      ),
      h("div", { class: "row", style: "justify-content:center" }, h("a", { onclick: () => { S.ctx.config_path = null; welcomeScreen(); } }, "Open a different gateway")),
    ),
  );
  mount(root, h("div", { class: "screen" }, sidePanel("Gateway administration", "Monitor sessions, enroll devices, revoke access and review the audit trail."), main));
  pw.focus();
}

// ---------------------------------------------------------------------------
// Shell
// ---------------------------------------------------------------------------

let els = {};

function shell() {
  const nav = h("nav", { class: "nav" });
  for (const p of PAGES) {
    if (p.section) {
      nav.append(h("div", { class: "nav-section" }, p.section));
      continue;
    }
    const b = h("button", { class: `nav-item ${S.page === p.id ? "active" : ""}`, "data-page": p.id }, ico(p.icon), h("span", {}, p.label));
    if (p.id === "sessions") b.append(h("span", { class: "badge hidden", id: "sess-badge" }, "0"));
    b.addEventListener("click", () => go(p.id));
    nav.append(b);
  }
  const gw = S.ctx.gateway || {};
  const foot = h(
    "div",
    { class: "sidebar-foot" },
    h("div", { class: "who" }, gw.name || "Gateway"),
    h("div", { class: "mono", style: "font-size:11px;color:#8ea0bb" }, shortId(gw.peer_id)),
    h("div", { class: "pq-badge" }, ico("shieldCheck"), "ML-KEM-1024 · ML-DSA-87"),
  );
  const status = h("span", { id: "top-status" });
  const lockBtn = h("button", { class: "btn", icon: "lock", title: "Lock the console" }, "Lock");
  lockBtn.addEventListener("click", async () => {
    S.ctx = await call("lock");
    route();
  });
  const title = h("div", { class: "title" }, h("h1", { id: "page-title" }), h("div", { class: "crumb", id: "page-crumb" }));
  const content = h("div", { class: "content-inner" });
  els = { nav, status, content, title };
  mount(
    root,
    h(
      "div",
      { class: "app" },
      h("aside", { class: "sidebar" }, brand(), nav, foot),
      h("div", { class: "main" }, h("header", { class: "topbar" }, title, h("div", { class: "spacer" }), status, lockBtn), h("main", { class: "content" }, content)),
    ),
  );
  render();
  startPolling();
}

function go(page) {
  S.page = page;
  for (const b of els.nav.querySelectorAll(".nav-item")) b.classList.toggle("active", b.dataset.page === page);
  render();
}

async function render() {
  const [t, c] = TITLES[S.page];
  document.getElementById("page-title").textContent = t;
  document.getElementById("page-crumb").textContent = c;
  const page = S.page;
  try {
    const view = await PAGE_RENDER[page]();
    if (page === S.page) mount(els.content, view);
  } catch (e) {
    mount(els.content, banner("danger", "This page could not be loaded", e.message));
  }
}

function startPolling() {
  const tick = async () => {
    try {
      S.status = await call("gateway_status");
    } catch {
      S.status = null;
    }
    paintStatus();
    if (["overview", "sessions", "service"].includes(S.page) && !document.querySelector(".modal-backdrop")) {
      const page = S.page;
      try {
        const view = await PAGE_RENDER[page]();
        if (page === S.page && !document.querySelector(".modal-backdrop")) {
          const y = els.content.parentElement.scrollTop;
          mount(els.content, view);
          els.content.parentElement.scrollTop = y;
        }
      } catch {
        /* keep the last good view */
      }
    }
  };
  tick();
  S.poll = setInterval(tick, 2000);
}

function stopPolling() {
  if (S.poll) clearInterval(S.poll);
  S.poll = null;
}

function liveState() {
  const st = S.status;
  if (!st) return { text: "Checking…", kind: "" };
  if (st.live) return { text: st.local_running ? "Online · this console" : st.service === "running" ? "Online · Windows service" : "Online", kind: "success live" };
  if (st.local_running) return { text: "Starting…", kind: "warning" };
  return { text: "Offline", kind: "" };
}

function paintStatus() {
  const s = liveState();
  mount(els.status, pill(s.text, s.kind));
  const n = S.status?.live ? S.status.status?.sessions?.length || 0 : 0;
  const badge = document.getElementById("sess-badge");
  if (badge) {
    badge.textContent = n;
    badge.classList.toggle("hidden", n === 0);
  }
}

async function loadClients() {
  S.clients = await call("list_clients");
  S.names = new Map(S.clients.map((c) => [c.peer_id, c.name]));
  return S.clients;
}

const nameOf = (peer) => S.names.get(peer) || shortId(peer);

// ---------------------------------------------------------------------------
// Audit event presentation
// ---------------------------------------------------------------------------

function describe(ev) {
  const d = ev.data || {};
  const who = d.peer_id ? nameOf(d.peer_id) : d.name || "unknown client";
  switch (ev.event) {
    case "server_start": return { t: "Gateway started", s: `Listening on ${d.listen || "—"}`, tone: "info", i: "power" };
    case "server_stop": return { t: "Gateway stopped", s: "Clean shutdown", tone: "", i: "power" };
    case "session_open": return { t: `${who} connected`, s: `From ${d.remote || "—"}`, tone: "success", i: "link" };
    case "session_close": return { t: `${who} disconnected`, s: String(d.reason || "").replace(/^.*?:\s*/, "") || "Session ended", tone: "", i: "logOut" };
    case "handshake_failed": return { t: "Connection rejected", s: `${d.remote || ""} · ${d.reason || ""}`, tone: "danger", i: "shieldAlert" };
    case "trust_event": return { t: `Trust lowered for ${who}`, s: `${d.event || ""} · score ${Number(d.trust || 0).toFixed(0)}`, tone: "warning", i: "gauge" };
    case "service_refused": return { t: `Service refused to ${who}`, s: d.reason || "", tone: "warning", i: "ban" };
    case "file_transfer":
      return d.rejected
        ? { t: `File rejected from ${who}`, s: `${d.name || ""} · ${d.rejected}`, tone: "danger", i: "fileX" }
        : { t: `File received from ${who}`, s: `${d.name || ""} · ${fmtBytes(d.size)}`, tone: "success", i: "fileCheck" };
    case "file_transfer_failed": return { t: `File transfer failed from ${who}`, s: d.reason || "", tone: "danger", i: "fileX" };
    // recorded by versions that still had the (now removed) tunnel service
    case "tunnel": return { t: `Tunnel ${d.failure ? "denied for" : "used by"} ${who} (retired service)`, s: `${d.host}:${d.port}`, tone: "", i: "tunnel" };
    case "peer_transfer": return { t: `${d.from_name || who} sent a file to ${d.to_name || nameOf(d.to_peer)}`, s: `${d.name} · ${fmtBytes(d.size)} · end-to-end encrypted`, tone: "success", i: "fileCheck" };
    case "peer_transfer_declined": return { t: `${nameOf(d.to_peer)} declined a file from ${who}`, s: `${d.name} · ${d.reason || ""}`, tone: "", i: "fileX" };
    case "peer_transfer_refused": return { t: `Device-to-device transfer refused for ${who}`, s: `${d.name || ""} · ${d.reason || ""}`, tone: "warning", i: "ban" };
    case "network_changed": return { t: `${who} changed network`, s: `${d.from} → ${d.to}`, tone: "warning", i: "wifi" };
    case "session_terminated": return { t: `Session of ${who} terminated`, s: d.reason || "", tone: "danger", i: "ban" };
    case "client_approved": return { t: `${d.name || who} approved`, s: `Services: ${(d.services || []).join(", ")}`, tone: "success", i: "userPlus" };
    case "client_revoked": return { t: `${who} revoked`, s: d.reason || "", tone: "danger", i: "ban" };
    case "voquic_join": return { t: `${d.device || who} ${d.resumed ? "resumed a seat in" : "joined"} room ${d.room}`, s: d.members ? `${d.members} member(s) in the room` : "Same seat after a reconnect", tone: "info", i: "users" };
    case "voquic_leave": return { t: `${d.device || who} left room ${d.room}`, s: d.reason || "", tone: d.reason === "client revoked" || d.reason === "trust revoked" ? "danger" : "", i: "logOut" };
    case "voquic_call": return { t: d.on ? `${who} joined a ${d.kind} call` : `${who} left a call`, s: `Room ${d.room}`, tone: "info", i: "phone" };
    case "voquic_pipe": return { t: `File shared between ${nameOf(d.from_peer)} and ${nameOf(d.to_peer)}`, s: `${fmtBytes(d.bytes)} relayed end-to-end encrypted · ${d.outcome}`, tone: d.outcome === "complete" ? "success" : "warning", i: "fileText" };
    case "voquic_denied": return { t: `Room access refused to ${who}`, s: `${d.room || ""} · ${d.reason || ""}`, tone: "warning", i: "ban" };
    case "voquic_pipe_violation": return { t: `Protocol violation by ${who}`, s: `Unexpected ${d.opcode} on a file pipe`, tone: "danger", i: "shieldAlert" };
    case "device_verified": return { t: `${who} proved its ${d.device_key === "tpm" ? "TPM" : d.device_key} device key`, s: `Key ${String(d.device_sha256 || "").slice(0, 16)}…`, tone: "success", i: "chip" };
    case "device_proof_failed": return { t: `Device key check failed for ${who}`, s: d.reason || "", tone: "danger", i: "shieldAlert" };
    case "message_sent": return { t: `${d.from_name || who} sent a message to ${nameOf(d.to_peer)}`, s: `End-to-end encrypted · ${d.recipient_online ? "delivered now" : "waiting for the device"}`, tone: "info", i: "message" };
    case "message_delivered": return { t: `Message delivered to ${nameOf(d.to_peer)}`, s: "", tone: "", i: "message" };
    case "message_read": return { t: `${nameOf(d.by_peer)} read a message`, s: "Signed read receipt", tone: "", i: "message" };
    case "message_refused": return { t: `Message refused for ${nameOf(d.from_peer)}`, s: d.reason || "", tone: "warning", i: "ban" };
    case "notice_created": return { t: `Notice sent: ${d.title}`, s: `${d.severity} · ${d.devices} device(s)${d.require_ack ? " · confirmation required" : ""}`, tone: "info", i: "bell" };
    case "notice_delivered": return { t: `Notice delivered to ${who}`, s: "", tone: "", i: "bell" };
    case "notice_acknowledged": return { t: `${d.name || who} confirmed a notice`, s: "", tone: "success", i: "bell" };
    case "portal_signup": return { t: `${d.name} requested access`, s: `${d.email}${d.department ? " · " + d.department : ""} · from ${d.remote}`, tone: "info", i: "inbox" };
    case "portal_verified": return { t: `${d.name} confirmed their email`, s: d.email, tone: "info", i: "inbox" };
    case "portal_code_failed": return { t: `Wrong verification code for ${d.email}`, s: `Attempt ${d.attempts} · from ${d.remote}`, tone: "warning", i: "shieldAlert" };
    case "portal_approved": return { t: `${d.name} approved on the enrolment website`, s: `${(d.services || []).join(", ")} · by ${d.by}`, tone: "success", i: "userPlus" };
    case "portal_rejected": return { t: `Sign-up of ${d.email} rejected`, s: d.reason || "", tone: "", i: "ban" };
    case "portal_download": return { t: `${d.email} downloaded the client`, s: `from ${d.remote}`, tone: "", i: "download" };
    case "portal_enrolled": return { t: `${d.email} enrolled a computer`, s: `${d.device_key === "tpm" ? "TPM-bound" : d.device_key} · ${shortId(d.peer_id)}`, tone: "success", i: "chip" };
    case "portal_enrol_refused": return { t: `Enrolment refused for ${d.email}`, s: d.reason || "", tone: "danger", i: "ban" };
    default: return { t: ev.event, s: "", tone: "", i: "info" };
  }
}

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------

const PAGE_RENDER = { overview, sessions, clients, enroll, signups, notices, audit, service, settings, maintenance };

async function overview() {
  const [clientsList, recent] = await Promise.all([loadClients(), call("read_audit", { which: "gateway", limit: 9 })]);
  const st = S.status || {};
  const snap = st.status || {};
  const m = (st.live && snap.metrics) || {};
  const gw = S.ctx.gateway || {};
  const live = liveState();
  const active = clientsList.filter((c) => c.status === "active").length;
  const mode = st.live ? (st.local_running ? "This console" : st.service === "running" ? "Windows service" : "External process") : "Not running";

  const head = h(
    "div",
    { class: "card" },
    h(
      "div",
      { class: "gw-head" },
      h("div", { class: "gw-ico" }, ico("server", "lg")),
      h("div", {}, h("div", { class: "row" }, h("div", { class: "gw-name" }, gw.name), pill(live.text, live.kind)), h("div", { class: "gw-sub" }, `Public address ${gw.public_addr} · listening on ${snap.listen || gw.listen}`)),
      h(
        "div",
        { class: "gw-meta" },
        h("div", { class: "k" }, "Uptime"), h("div", { class: "k" }, "Running as"), h("div", { class: "k" }, "Gateway peer ID"),
        h("div", { class: "v" }, st.live ? fmtAgo(snap.started_ms) : "—"), h("div", { class: "v" }, mode), h("div", {}, chip(gw.peer_id, shortId(gw.peer_id))),
      ),
    ),
  );

  const kpi = (label, i, value, hint, alert) => h("div", { class: `kpi ${alert ? "alert" : ""}` }, h("div", { class: "label" }, ico(i), label), h("div", { class: "value" }, value), h("div", { class: "hint" }, hint));
  const kpis = h(
    "div",
    { class: "kpis" },
    kpi("Active sessions", "activity", st.live ? fmtNum(m.connections_active || 0) : "—", st.live ? `${fmtNum(m.connections_total || 0)} since start` : "Gateway offline"),
    kpi("Enrolled clients", "users", fmtNum(active), `${clientsList.length - active} revoked or expired`),
    kpi("Files received", "fileCheck", st.live ? fmtNum(m.files_received || 0) : "—", "Verified and stored"),
    kpi("Files between devices", "users", st.live ? fmtNum(m.peer_transfers || 0) : "—", "End-to-end, policy-checked"),
    kpi("Calls & rooms", "phone", st.live ? fmtNum(snap.voquic?.rooms || 0) : "—", st.live ? `${fmtNum(snap.voquic?.online || 0)} online · ${fmtNum(snap.voquic?.in_call || 0)} in a call` : "Gateway offline"),
    kpi("Rejected handshakes", "shieldAlert", st.live ? fmtNum(m.handshakes_failed || 0) : "—", "Unknown or revoked peers", st.live && m.handshakes_failed > 0),
  );

  const activity = h(
    "div",
    { class: "card" },
    h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Recent activity"), h("div", { class: "sub" }, "Latest gateway audit events")), h("div", { class: "actions" }, h("button", { class: "btn sm ghost", onclick: () => go("audit") }, "View audit log", ico("chevronRight", "sm")))),
    recent.length
      ? h("div", { class: "list" }, recent.map((ev) => {
          const d = describe(ev);
          return h("div", { class: "list-item" }, h("div", { class: `ico ${d.tone}` }, ico(d.i)), h("div", { class: "txt" }, h("div", { class: "main-t" }, d.t), h("div", { class: "sub-t" }, d.s)), h("div", { class: "meta" }, fmtAgo(ev.time_ms), " ago"));
        }))
      : empty("inbox", "No activity yet", "Events appear here once the gateway starts."),
  );

  const crypto = [
    ["Transport", "QUIC · TLS 1.3 only", gw.require_pq_tls ? "X25519MLKEM768 required, no 0-RTT" : "X25519MLKEM768 preferred"],
    ["Handshake key exchange", "X25519 + ML-KEM-1024", "Hybrid, bound to the QUIC session"],
    ["Signatures", "Ed25519 + ML-DSA-87", "Both must verify"],
    ["Message protection", "AES-256-GCM", "Per-stream keys, forward-secure ratchet"],
    ["Integrity and audit", "HMAC-SHA-384 chains", "State chain and audit log"],
  ];
  const profile = h(
    "div",
    { class: "card" },
    h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Cryptographic profile"), h("div", { class: "sub" }, "NIST category 5, CNSA 2.0 aligned"))),
    h("div", {}, crypto.map(([k, v, n]) => h("div", { class: "crypto-row" }, h("div", { class: "ico" }, ico("check")), h("div", {}, h("div", { class: "k" }, k), h("div", { class: "v" }, v), h("div", { class: "n" }, n))))),
  );

  const notice = !st.live ? banner("warning", "The gateway is not running", "Start it from the Gateway service page, or as a Windows service.") : null;
  return [notice, head, kpis, h("div", { class: "grid cols-main" }, activity, profile)];
}

async function sessions() {
  if (!S.names.size) await loadClients().catch(() => {});
  const st = S.status || {};
  const list = (st.live && st.status?.sessions) || [];
  const now = st.now_ms || Date.now();
  const card = h(
    "div",
    { class: "card" },
    h("div", { class: "card-header" }, h("div", {}, h("h3", {}, `${list.length} active session${list.length === 1 ? "" : "s"}`), h("div", { class: "sub" }, "Live, refreshed every 2 seconds"))),
  );
  if (!st.live) {
    card.append(empty("wifiOff", "Gateway offline", "Sessions are shown while the gateway is running."));
    return card;
  }
  if (!list.length) {
    card.append(empty("activity", "No clients connected", "Connected devices appear here with their trust score."));
    return card;
  }
  const rows = list.map((s) => {
    const dec = { allow: ["Trusted", "success"], degraded: ["Degraded", "warning"], revoke: ["Revoking", "danger"] }[s.decision] || [s.decision, ""];
    const revokeBtn = h("button", { class: "btn sm danger", icon: "ban", iconClass: "sm" }, "Revoke");
    revokeBtn.addEventListener("click", () => confirmRevoke(s.peer_id, s.name));
    return h(
      "tr",
      {},
      h("td", {}, h("div", { class: "cell-main" }, s.name), h("div", { class: "cell-sub mono" }, shortId(s.peer_id))),
      h("td", {}, h("div", { class: "mono" }, s.remote), h("div", { class: "cell-sub" }, networkOf(s.remote))),
      h("td", {}, devicePill(s.device)),
      h("td", {}, fmtAgo(s.since_ms, now)),
      h("td", { class: "num" }, fmtNum(s.streams)),
      h("td", {}, meter(s.trust)),
      h("td", {}, pill(dec[0], dec[1])),
      h("td", { class: "actions" }, revokeBtn),
    );
  });
  card.append(
    h("div", { class: "table-wrap" }, h("table", { class: "table" }, h("thead", {}, h("tr", {}, ["Client", "Address", "Device key", "Connected", "Streams", "Trust score", "Status", ""].map((t, i) => h("th", { class: i === 4 ? "num" : "" }, t)))), h("tbody", {}, rows))),
  );
  return card;
}

async function confirmRevoke(peerId, name) {
  const reason = h("textarea", { class: "input", placeholder: "For example: device reported lost" });
  const r = await modal({
    title: `Revoke ${name}?`,
    text: "The device loses access immediately. Open sessions are closed on their next request, and the device must be enrolled again to reconnect.",
    iconName: "ban",
    tone: "danger",
    body: [field("Reason (recorded in the audit log)", reason), h("div", { class: "muted small mono" }, peerId)],
    actions: [
      { label: "Cancel" },
      { label: "Revoke access", kind: "danger solid", busyLabel: "Revoking…", onClick: async () => { await call("revoke", { peerId, reason: reason.value }); return true; } },
    ],
  });
  if (r) {
    toast(`${name} revoked`, "Access has been withdrawn.", "success");
    await loadClients();
    render();
  }
}

async function clients() {
  const list = await loadClients();
  const now = Date.now();
  const search = h("input", { class: "input", placeholder: "Search by name or peer ID", value: S.clientSearch });
  const seg = h("div", { class: "segmented" });
  const counts = { all: list.length, active: 0, revoked: 0, expired: 0 };
  for (const c of list) counts[c.status]++;
  for (const k of ["all", "active", "revoked", "expired"]) {
    const b = h("button", { class: S.clientFilter === k ? "active" : "" }, `${k[0].toUpperCase()}${k.slice(1)} (${counts[k]})`);
    b.addEventListener("click", () => { S.clientFilter = k; render(); });
    seg.append(b);
  }
  const tbody = h("tbody");
  const paint = () => {
    const q = search.value.trim().toLowerCase();
    S.clientSearch = search.value;
    const rows = list.filter((c) => (S.clientFilter === "all" || c.status === S.clientFilter) && (!q || c.name.toLowerCase().includes(q) || c.peer_id.includes(q)));
    clear(tbody);
    if (!rows.length) {
      tbody.append(h("tr", {}, h("td", { colspan: 8 }, empty("users", list.length ? "No matching clients" : "No clients enrolled yet", list.length ? "Try a different search or filter." : "Approve an enrollment request to give a device access."))));
      return;
    }
    for (const c of rows) {
      const soon = c.status === "active" && c.expires_ms - now < 7 * 86400000;
      const statusPill = { active: pill("Active", "success"), revoked: pill("Revoked", "danger"), expired: pill("Expired", "warning") }[c.status];
      const actions = h("td", { class: "actions" });
      if (c.status === "active") {
        const b = h("button", { class: "btn sm danger", icon: "ban", iconClass: "sm" }, "Revoke");
        b.addEventListener("click", () => confirmRevoke(c.peer_id, c.name));
        actions.append(b);
      }
      tbody.append(
        h(
          "tr",
          {},
          h("td", {}, h("div", { class: "cell-main" }, c.name), c.reason ? h("div", { class: "cell-sub" }, c.reason) : null),
          h("td", {}, chip(c.peer_id, shortId(c.peer_id))),
          h("td", {}, c.services.map((s) => h("span", { class: "tag" }, SVC_LABEL[s] || s))),
          h("td", { title: c.device_sha256 ? `Device key SHA-256 ${c.device_sha256}` : "Enrolled before hardware binding; enrol again" }, devicePill(c.device)),
          h("td", {}, fmtDate(c.enrolled_ms)),
          h("td", {}, h("span", { style: soon ? "color:var(--warning);font-weight:600" : "" }, fmtDate(c.expires_ms)), soon ? h("div", { class: "cell-sub" }, "Expires soon") : null),
          h("td", {}, statusPill),
          actions,
        ),
      );
    }
  };
  search.addEventListener("input", paint);
  paint();
  const approve = h("button", { class: "btn primary", icon: "userPlus", onclick: () => go("enroll") }, "Approve request");
  return h(
    "div",
    { class: "card" },
    h("div", { class: "toolbar" }, h("div", { class: "input-icon search" }, ico("search"), search), seg, h("div", { class: "grow" }), approve),
    h("div", { class: "table-wrap" }, h("table", { class: "table" }, h("thead", {}, h("tr", {}, ["Name", "Peer ID", "Services", "Device key", "Enrolled", "Expires", "Status", ""].map((t) => h("th", {}, t)))), tbody)),
  );
}

async function enroll() {
  const E = S.enroll;
  const step = E.result ? 3 : E.info ? 2 : 1;
  const stepEl = (n, label) => h("div", { class: `step ${step === n ? "active" : step > n ? "done" : ""}` }, h("div", { class: "n" }, step > n ? ico("check") : String(n)), label);
  const steps = h("div", { class: "steps" }, stepEl(1, "Select request"), h("div", { class: `step-line ${step > 1 ? "done" : ""}` }), stepEl(2, "Grant access"), h("div", { class: `step-line ${step > 2 ? "done" : ""}` }), stepEl(3, "Deliver capsule"));

  const body = h("div", { class: "card-body stack" });
  if (step === 1) {
    const pick = h("button", { class: "btn primary lg", icon: "folderOpen" }, "Select enrollment request…");
    pick.addEventListener("click", async () => {
      const p = await pickFile({ title: "Select enrollment request", filters: [{ name: "Enrollment request", extensions: ["json"] }] });
      if (!p) return;
      try {
        E.info = await call("inspect_request", { path: p });
        E.path = p;
        render();
      } catch (e) {
        toast("This request cannot be used", e.message, "error", 9000);
      }
    });
    body.append(
      empty("inbox", "No request selected", "The device user runs the Latticeway Client setup and sends you their enrollment-request.json file.", pick),
    );
  } else if (step === 2) {
    const info = E.info;
    const svc = (id, title, desc) => {
      const on = E.services.has(id);
      const b = h("button", { class: `check-card ${on ? "on" : ""}` }, h("div", { class: "box" }, ico("check")), h("div", {}, h("div", { class: "t" }, title), h("div", { class: "d" }, desc)));
      b.addEventListener("click", () => { on ? E.services.delete(id) : E.services.add(id); render(); });
      return b;
    };
    const approveBtn = h("button", { class: "btn primary lg", icon: "shieldCheck", disabled: E.services.size === 0 || !!info.policy_error }, "Approve and save capsule…");
    approveBtn.addEventListener("click", async () => {
      const safe = info.name.replace(/[^A-Za-z0-9._-]+/g, "-");
      const out = await saveFile({ title: "Save capsule for the device", defaultPath: `${safe}-capsule.json`, filters: [{ name: "Capsule", extensions: ["json"] }] });
      if (!out) return;
      busy(approveBtn, true, "Signing capsule…");
      try {
        await call("approve", { request: E.path, services: [...E.services], out });
        E.result = { out };
        toast(`${info.name} approved`, "The capsule was signed and saved.", "success");
        render();
      } catch (e) {
        toast("Approval failed", e.message, "error", 9000);
      } finally {
        busy(approveBtn, false);
      }
    });
    body.append(
      h(
        "div",
        { class: "request-card" },
        h("div", { class: "row" }, h("h3", {}, info.name), pill("Signature verified", "success"), info.existing ? pill(info.existing === "revoked" ? "Previously revoked" : "Already enrolled — renewal", "warning") : null),
        h("dl", { class: "dl" }, h("dt", {}, "Requested"), h("dd", {}, fmtTime(info.created_ms)), h("dt", {}, "Device key"), h("dd", {}, devicePill(info.device), info.device_sha256 ? h("span", { class: "mono small muted", style: "margin-left:8px" }, info.device_sha256.slice(0, 16) + "…") : null), h("dt", {}, "File"), h("dd", { class: "mono" }, E.path)),
        info.policy_error ? banner("danger", "This request cannot be approved", info.policy_error) : null,
        h("div", {}, h("div", { class: "small muted", style: "margin-bottom:6px;font-weight:600" }, "Device peer ID: confirm with the user by phone before approving"), h("div", { class: "fingerprint" }, groupId(info.peer_id))),
      ),
      h("h3", { style: "margin-top:6px" }, "Services to grant"),
      h("div", { class: "grid cols-3" }, SVC_INFO.map(([id, t, d]) => svc(id, t, d))),
      h("div", { class: "row", style: "justify-content:space-between;margin-top:6px" }, h("button", { class: "btn ghost", onclick: () => { S.enroll = { path: null, info: null, services: new Set(["ztop", "messages"]), result: null }; render(); } }, "Choose another request"), approveBtn),
    );
  } else {
    const reveal = h("button", { class: "btn", icon: "folder" }, "Show in folder");
    reveal.addEventListener("click", () => call("reveal", { path: E.result.out }));
    const next = h("button", { class: "btn primary", icon: "userPlus" }, "Approve another device");
    next.addEventListener("click", () => { S.enroll = { path: null, info: null, services: new Set(["ztop", "messages"]), result: null }; render(); });
    body.append(
      banner("success", `${E.info.name} is enrolled`, "The capsule is signed by this gateway and pins its identity and TLS certificate."),
      h("dl", { class: "dl" }, h("dt", {}, "Capsule"), h("dd", { class: "mono" }, E.result.out), h("dt", {}, "Services"), h("dd", {}, [...E.services].map((s) => h("span", { class: "tag" }, SVC_LABEL[s] || s))), h("dt", {}, "Gateway peer ID"), h("dd", {}, chip(S.ctx.gateway.peer_id, groupId(S.ctx.gateway.peer_id)))),
      h("div", { class: "row" }, reveal, h("div", { class: "grow", style: "flex:1" }), next),
    );
  }
  const help = h(
    "div",
    { class: "card" },
    h("div", { class: "card-header" }, h("h3", {}, "How enrollment works")),
    h(
      "div",
      { class: "help-list" },
      [
        ["Device creates its identity", "Keys are generated on the device and never leave it."],
        ["You verify and approve", "Confirm the device peer ID with the user over a second channel."],
        ["Deliver the capsule", "Send the capsule file to the user; it contains only public information."],
        ["User confirms the gateway", "The client shows this gateway's peer ID for the user to check."],
      ].map(([t, d], i) => h("div", { class: "hi" }, h("div", { class: "n" }, String(i + 1)), h("div", {}, h("div", { class: "t" }, t), h("div", { class: "d" }, d)))),
    ),
  );
  return h("div", { class: "enroll-grid" }, h("div", { class: "card" }, h("div", { class: "card-header" }, steps), body), help);
}

async function audit() {
  const A = S.audit;
  if (!S.names.size) await loadClients().catch(() => {});
  A.rows = await call("read_audit", { which: A.which, limit: 500 });
  const tabs = h("div", { class: "tabs" });
  for (const [k, label] of [["gateway", "Gateway events"], ["admin", "Administrative actions"]]) {
    const b = h("button", { class: `tab ${A.which === k ? "active" : ""}` }, label);
    b.addEventListener("click", () => { A.which = k; render(); });
    tabs.append(b);
  }
  const search = h("input", { class: "input", placeholder: "Filter events", value: A.filter });
  const verify = h("button", { class: "btn", icon: "shieldCheck" }, "Verify integrity");
  const refresh = h("button", { class: "btn ghost icon-only", icon: "refresh", title: "Refresh" });
  refresh.addEventListener("click", render);
  const verifyHost = h("div");
  const showVerify = () => {
    const v = A.verify;
    verifyHost.classList.toggle("hidden", !v);
    if (!v) return clear(verifyHost);
    const bad = ["gateway", "admin"].filter((k) => v[k].present && !v[k].ok);
    mount(
      verifyHost,
      bad.length
        ? banner("danger", "Integrity check failed", bad.map((k) => `${k === "gateway" ? "Gateway log" : "Administrative log"}: ${v[k].error}`).join(" "))
        : banner("success", "Audit logs are intact", `Gateway log: ${fmtNum(v.gateway.records || 0)} records. Administrative log: ${fmtNum(v.admin.records || 0)} records. Every record's HMAC chain verified.`),
    );
  };
  verify.addEventListener("click", async () => {
    busy(verify, true, "Verifying…");
    try {
      A.verify = await call("verify_audit");
      showVerify();
    } catch (e) {
      toast("Verification failed", e.message, "error");
    } finally {
      busy(verify, false);
    }
  });
  showVerify();
  const tbody = h("tbody");
  const paint = () => {
    A.filter = search.value;
    const q = search.value.trim().toLowerCase();
    clear(tbody);
    const rows = A.rows.filter((ev) => !q || JSON.stringify(ev).toLowerCase().includes(q) || describe(ev).t.toLowerCase().includes(q));
    if (!rows.length) {
      tbody.append(h("tr", {}, h("td", { colspan: 4 }, empty("fileText", "No events", q ? "Nothing matches this filter." : "No events have been recorded yet."))));
      return;
    }
    for (const ev of rows.slice(0, 500)) {
      const d = describe(ev);
      const extras = Object.entries(ev.data || {}).filter(([k, v]) => v !== null && v !== "" && typeof v !== "object" && !["name"].includes(k)).slice(0, 6);
      tbody.append(
        h(
          "tr",
          {},
          h("td", { class: "time" }, fmtTime(ev.time_ms)),
          h("td", {}, h("div", { class: "ev-title" }, h("span", { class: `ev-dot ${d.tone}` }, ico(d.i)), d.t)),
          h("td", {}, h("div", {}, d.s), h("div", { class: "kv", style: "margin-top:4px" }, extras.map(([k, v]) => h("span", {}, h("b", {}, k), String(v).length > 60 ? `${String(v).slice(0, 60)}…` : String(v))))),
          h("td", { class: "num muted small" }, `#${ev.seq}`),
        ),
      );
    }
  };
  search.addEventListener("input", paint);
  paint();
  return [
    verifyHost,
    h(
      "div",
      { class: "card" },
      tabs,
      h("div", { class: "toolbar" }, h("div", { class: "input-icon search" }, ico("search"), search), h("div", { class: "grow" }), h("span", { class: "muted small" }, `Showing latest ${Math.min(A.rows.length, 500)} records`), refresh, verify),
      h("div", { class: "table-wrap" }, h("table", { class: "table audit-table" }, h("thead", {}, h("tr", {}, h("th", {}, "Time"), h("th", {}, "Event"), h("th", {}, "Details"), h("th", { class: "num" }, "Record"))), tbody)),
    ),
  ];
}

async function service() {
  const st = S.status || {};
  const svc = st.service || "unknown";
  const svcLabel = { running: ["Running", "success live"], stopped: ["Stopped", ""], "not installed": ["Not installed", ""], starting: ["Starting", "warning"], stopping: ["Stopping", "warning"], paused: ["Paused", "warning"], unavailable: ["Unavailable", ""], unknown: ["Unknown", ""] }[svc] || [svc, ""];
  const act = (action, label, kind, iconName) => {
    const b = h("button", { class: `btn ${kind}`, icon: iconName }, label);
    b.addEventListener("click", async () => {
      let passphrase = null;
      if (action === "install") {
        const pw = h("input", { class: "input", type: "password", placeholder: "Gateway identity passphrase" });
        const ok = await modal({
          title: "Install the Windows service",
          text: "The gateway will start automatically with Windows and restart after failures. The passphrase is sealed with Windows DPAPI on this machine so the service can start unattended.",
          iconName: "server",
          body: [field("Passphrase", pw, "Required to seal it for the service.")],
          actions: [{ label: "Cancel" }, { label: "Install service", kind: "primary", onClick: () => { if (!pw.value) return false; passphrase = pw.value; return true; } }],
        });
        if (!ok) return;
      }
      if (action === "uninstall") {
        const ok = await modal({ title: "Remove the Windows service?", text: "The gateway stops and will no longer start with Windows. Configuration, keys and logs are kept.", iconName: "alert", tone: "warning", actions: [{ label: "Cancel" }, { label: "Remove service", kind: "danger solid", value: true }] });
        if (!ok) return;
      }
      busy(b, true);
      try {
        const state = await call("service_action", { action, passphrase });
        toast("Windows service", `Service is now ${state}.`, "success");
      } catch (e) {
        toast("Service action failed", e.message, "error", 9000);
      } finally {
        busy(b, false);
        S.status = await call("gateway_status").catch(() => S.status);
        render();
      }
    });
    return b;
  };
  const svcButtons = h("div", { class: "row wrap" });
  if (svc === "not installed") svcButtons.append(act("install", "Install service", "primary", "download"));
  if (svc === "stopped") svcButtons.append(act("start", "Start", "primary", "play"), act("uninstall", "Uninstall", "danger", "x"));
  if (svc === "running") svcButtons.append(act("stop", "Stop", "", "stop"));
  const svcCard = h(
    "div",
    { class: "card" },
    h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Windows service"), h("div", { class: "sub" }, "Recommended for production"))),
    h("div", { class: "svc-state" }, h("div", { class: `big ${svc === "running" ? "on" : svc === "not installed" ? "off" : "warn"}` }, ico("server", "lg")), h("div", {}, h("div", { class: "row" }, h("h3", {}, "Latticeway Gateway"), pill(svcLabel[0], svcLabel[1])), h("div", { class: "muted small" }, "Service name LatticewayGateway"))),
    h("div", { class: "card-body stack" }, h("dl", { class: "dl" }, h("dt", {}, "Startup"), h("dd", {}, "Automatic, with Windows"), h("dt", {}, "Recovery"), h("dd", {}, "Restart after 5 s, 30 s, then 2 min"), h("dt", {}, "Passphrase"), h("dd", {}, "Sealed with DPAPI on this machine"), h("dt", {}, "Logs"), h("dd", { class: "mono" }, "gateway.log next to server.toml")), banner("info", null, "Installing, starting and stopping services requires running this console as Administrator.")),
    h("div", { class: "card-footer" }, svcButtons),
  );

  const local = st.local_running;
  const localBtn = h("button", { class: `btn ${local ? "" : "primary"}`, icon: local ? "stop" : "play" }, local ? "Stop gateway" : "Start gateway here");
  localBtn.addEventListener("click", async () => {
    busy(localBtn, true, local ? "Stopping…" : "Starting…");
    try {
      await call(local ? "stop_local" : "start_local");
      toast(local ? "Gateway stopped" : "Gateway started", local ? "Sessions were closed cleanly." : "The gateway is running inside this console.", "success");
    } catch (e) {
      toast(local ? "Could not stop the gateway" : "Could not start the gateway", e.message, "error", 9000);
    } finally {
      busy(localBtn, false);
      S.status = await call("gateway_status").catch(() => S.status);
      render();
    }
  });
  const conflict = !local && st.live;
  if (conflict) localBtn.disabled = true;
  const localCard = h(
    "div",
    { class: "card" },
    h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Run in this console"), h("div", { class: "sub" }, "For testing, standby or maintenance"))),
    h("div", { class: "svc-state" }, h("div", { class: `big ${local ? "on" : "off"}` }, ico("cpu", "lg")), h("div", {}, h("div", { class: "row" }, h("h3", {}, "Console-hosted gateway"), pill(local ? "Running" : "Stopped", local ? "success live" : "")), h("div", { class: "muted small" }, local ? `Listening on ${st.status?.listen || "…"}` : "Uses the unlocked identity of this console"))),
    h(
      "div",
      { class: "card-body stack" },
      st.local_error ? banner("danger", "The gateway stopped", st.local_error) : null,
      conflict ? banner("info", "Another gateway process is running", "Stop the Windows service before starting the gateway here.") : null,
      banner("warning", null, "A gateway started here runs only while this console window is open. Use the Windows service for production."),
    ),
    h("div", { class: "card-footer" }, localBtn),
  );
  return h("div", { class: "grid cols-2" }, svcCard, localCard);
}

const SVC_LABEL = { ztop: "File transfer", voquic: "Calls", messages: "Messages", queue: "Queues", zeropath: "Tunnel (retired)" };
const SVC_INFO = [
  ["ztop", "Secure file transfer", "Files to the gateway with signed receipts, and between colleagues' devices end to end (ZTOP, ZTOP Direct)."],
  ["voquic", "Calls", "Voice calls, chat and file sharing with other enrolled devices, end-to-end encrypted (VoQUIC)."],
  ["messages", "Secure messages", "End-to-end encrypted messages between people, delivered to their devices even when offline. Notices reach every device regardless."],
  ["queue", "Application queues", "Persistent, acknowledged message queues between applications on the device and systems behind the gateway (payments, requests and responses)."],
];

const DEVICE_PILL = {
  tpm: () => pill("TPM", "success"),
  software: () => pill("Software (lab)", "warning"),
  none: () => pill("No hardware key", "danger"),
  pending: () => pill("Checking…", ""),
};
const devicePill = (k) => (DEVICE_PILL[k] || DEVICE_PILL.none)();

/// "LAN" for private and loopback addresses, otherwise "Internet".
function networkOf(remote) {
  const ip = String(remote || "").replace(/^\[/, "").replace(/\]?:\d+$/, "");
  const private4 = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(ip);
  const private6 = /^(::1$|f[cd]|fe80)/i.test(ip);
  return private4 || private6 ? "LAN" : "Internet";
}

async function settings() {
  const c = await call("config_view");
  const yes = (b) => (b ? pill("Enabled", "success") : pill("Disabled", ""));
  const section = (title, sub, rows) => h("div", { class: "card settings-section" }, h("div", { class: "card-header" }, h("div", {}, h("h3", {}, title), sub ? h("div", { class: "sub" }, sub) : null)), h("div", { class: "card-body" }, h("dl", { class: "dl" }, rows.flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]))));
  const open = h("button", { class: "btn", icon: "folderOpen" }, "Open configuration folder");
  open.addEventListener("click", () => call("reveal", { path: c._path }));
  const A = await call("addresses_get");
  const lan = h("textarea", { class: "input mono", rows: 3, placeholder: "10.20.0.15:7443" }, (A.local || []).join("\n"));
  const pub = h("input", { class: "input mono", value: A.public });
  const save = h("button", { class: "btn primary", icon: "check" }, "Save addresses");
  save.addEventListener("click", async () => {
    busy(save, true, "Saving…");
    try {
      const r = await call("addresses_set", { local: lan.value.split(/[\s,]+/).filter(Boolean), public: pub.value.trim() });
      toast("Addresses saved", `Devices will try: ${r.all.join(", ")}. New capsules carry them; devices enrolled earlier keep theirs until approved again.`, "success", 8000);
    } catch (e) {
      toast("Addresses not saved", e.message, "error", 9000);
    } finally {
      busy(save, false);
    }
  });
  const addrCard = h(
    "div",
    { class: "card" },
    h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Addresses devices use"), h("div", { class: "sub" }, `Devices try the LAN addresses first and the internet address in parallel; whichever answers first is used. The gateway listens on UDP ${A.listen}.`))),
    h("div", { class: "card-body grid cols-2" }, field("LAN addresses (inside the organisation)", lan, "host:port, one per line. Optional."), h("div", { class: "stack" }, field("Internet address", pub, "Public DNS name or IP with port; forward UDP to this gateway."), h("div", { class: "row" }, save))),
  );
  return [
    addrCard,
    h("div", { class: "row" }, banner("info", null, "Settings are read from server.toml. Edit the file and restart the gateway to apply changes; registry changes apply immediately."), h("div", { style: "flex:1" }), open),
    h(
      "div",
      { class: "grid cols-2" },
      section("Gateway", c._path, [
        ["Name", c.server.name],
        ["Public address", c.server.public_addr],
        ["Listen address", c.server.listen],
        ["Capsule validity", `${c.server.capsule_validity_days} days`],
      ]),
      section("Security", "Applies to every connection", [
        ["Post-quantum TLS", c.security.require_pq_tls ? pill("Required", "success") : pill("Preferred", "warning")],
        ["Clock tolerance", `${c.security.clock_skew_secs} s`],
        ["Heartbeat", `every ${c.security.heartbeat_interval_secs} s, ${c.security.heartbeat_max_missed} may be missed`],
        ["Key ratchet", `after ${fmtNum(c.security.rekey_after_frames)} frames or ${c.security.rekey_after_secs} s`],
        ["Key file KDF", `PBKDF2-SHA-384, ${fmtNum(c.security.kdf_iterations)} iterations`],
      ]),
      section("Trust policy", "Scores from 0 to 100", [
        ["Starting score", c.trust.initial_score],
        ["Healthy at or above", c.trust.healthy_threshold],
        ["Revoked below", c.trust.revoke_threshold],
        ["Penalties", h("div", { class: "kv" }, h("span", {}, h("b", {}, "missed heartbeat"), c.trust.missed_heartbeat_penalty), h("span", {}, h("b", {}, "posture"), c.trust.posture_failure_penalty), h("span", {}, h("b", {}, "network change"), c.trust.network_change_penalty), h("span", {}, h("b", {}, "policy"), c.trust.policy_violation_penalty))],
      ]),
      section("Limits", "Resource protection", [
        ["Connections", fmtNum(c.limits.max_connections)],
        ["Concurrent handshakes", fmtNum(c.limits.max_concurrent_handshakes)],
        ["Streams per connection", fmtNum(c.limits.max_streams_per_connection)],
        ["Largest frame", fmtBytes(c.limits.max_frame_payload)],
      ]),
      section("File transfer", "ZTOP", [
        ["Service", yes(c.ztop.enabled)],
        ["Storage folder", h("span", { class: "mono" }, c.ztop.incoming_dir)],
        ["Largest file", fmtBytes(c.ztop.max_file_size)],
        ["Between devices", c.ztop.peer_transfers ? h("span", {}, pill("Allowed", "success"), ` · offer expires after ${c.ztop.offer_timeout_secs} s`) : pill("Disabled", "")],
        ["Executable content", c.ztop.block_executables ? pill("Blocked", "success") : pill("Allowed", "warning")],
        ["Blocked extensions", h("div", { class: "ext-list" }, c.ztop.denied_extensions.map((e) => h("span", { class: "tag" }, `.${e}`)))],
      ]),
      section("Calls", "VoQUIC: end-to-end encrypted voice, chat and files", [
        ["Service", yes(c.voquic.enabled)],
        ["Rooms", `up to ${fmtNum(c.voquic.max_rooms)}, ${c.voquic.max_members} members each`],
        ["Seat kept after a drop", `${c.voquic.seat_grace_secs} s`],
        ["Voice rate limit", `${fmtNum(c.voquic.max_datagrams_per_sec)} packets/s per member`],
        ["Largest control message", fmtBytes(c.voquic.max_control_bytes)],
        ["Network lab", c.voquic.lab ? pill("Enabled (testing)", "warning") : pill("Disabled", "success")],
      ]),
    ),
  ];
}

// ---------------------------------------------------------------------------
// Sign-ups (enrolment website)
// ---------------------------------------------------------------------------

const SIGNUP_STATE = {
  verifying: ["Confirming email", ""],
  unverified: ["Email not confirmed", ""],
  pending: ["Waiting for approval", "warning"],
  approved: ["Approved", "success"],
  "link expired": ["Approval expired", "warning"],
  rejected: ["Rejected", "danger"],
  enrolled: ["Enrolled", "success"],
};

function serviceChooser(initial) {
  const chosen = new Set(initial);
  const wrap = h("div", { class: "stack" });
  for (const [id, t, d] of SVC_INFO) {
    const b = h("button", { class: `check-card ${chosen.has(id) ? "on" : ""}`, type: "button" }, h("div", { class: "box" }, ico("check")), h("div", {}, h("div", { class: "t" }, t), h("div", { class: "d" }, d)));
    b.addEventListener("click", () => { chosen.has(id) ? chosen.delete(id) : chosen.add(id); b.classList.toggle("on", chosen.has(id)); });
    wrap.append(b);
  }
  return { el: wrap, chosen };
}

async function signupApprove(row, info) {
  const sc = serviceChooser(info.default_services || ["ztop", "messages"]);
  const ok = await modal({
    title: `Approve ${row.name}?`,
    text: `${row.email}${row.department ? " · " + row.department : ""}. They can then download the client and enrol one computer within ${info.link_validity_hours} hours. Its hardware key is checked at enrolment.`,
    iconName: "userPlus",
    body: [h("h4", { style: "margin:4px 0" }, "Access to grant"), sc.el],
    actions: [
      { label: "Cancel" },
      { label: "Approve", kind: "primary", busyLabel: "Approving…", onClick: async () => { if (!sc.chosen.size) throw new Error("Choose at least one service."); await call("portal_approve", { id: row.id, services: [...sc.chosen] }); return true; } },
    ],
  });
  if (ok) {
    toast(`${row.name} approved`, info.mail_mode === "smtp" ? "An email with their personal link is on its way." : "Email is in lab mode: give them their sign-up link yourself.", "success", 7000);
    render();
  }
}

async function signupReject(row) {
  const reason = h("textarea", { class: "input", placeholder: "Optional; shown to the person" });
  const ok = await modal({
    title: `Reject ${row.name}?`,
    text: row.email,
    iconName: "ban",
    tone: "danger",
    body: [field("Reason", reason)],
    actions: [{ label: "Cancel" }, { label: "Reject", kind: "danger solid", busyLabel: "Rejecting…", onClick: async () => { await call("portal_reject", { id: row.id, reason: reason.value }); return true; } }],
  });
  if (ok) {
    toast(`${row.name} rejected`, "", "success");
    render();
  }
}

async function signups() {
  const [info, list] = await Promise.all([call("portal_info"), call("portal_list")]);
  const out = [];
  if (!info.enabled) {
    out.push(
      banner(
        "info",
        "The enrolment website is turned off",
        "Turn it on in server.toml under [portal]: enabled = true, listen (for example 0.0.0.0:8443), public_url, allowed_email_domains, and a TLS certificate (portal.tls_cert / tls_key, or `lwgateway portal init-cert` for a lab). Restart the gateway afterwards.",
      ),
    );
  } else {
    out.push(
      h(
        "div",
        { class: "card" },
        h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Enrolment website"), h("div", { class: "sub" }, info.organisation || "Organisation name not set"))),
        h(
          "div",
          { class: "card-body" },
          h(
            "dl",
            { class: "dl" },
            h("dt", {}, "Address"), h("dd", { class: "mono" }, info.public_url || `https://${info.listen}`),
            h("dt", {}, "Work email domains"), h("dd", {}, (info.domains || []).map((d) => h("span", { class: "tag" }, d))),
            h("dt", {}, "Certificate SHA-256"), h("dd", {}, info.fingerprint ? h("span", { class: "mono small" }, groupId(info.fingerprint)) : pill("Missing", "danger")),
            h("dt", {}, "Client installer"), h("dd", {}, info.installer ? pill("Available", "success") : h("span", {}, pill("Missing", "warning"), h("span", { class: "small muted mono", style: "margin-left:8px" }, info.installer_path))),
            h("dt", {}, "Verification email"), h("dd", {}, info.mail_mode === "smtp" ? pill("Sent by SMTP", "success") : h("span", {}, pill("Lab mode", "warning"), h("span", { class: "small muted", style: "margin-left:8px" }, `written to ${info.outbox}`))),
          ),
        ),
      ),
    );
  }
  const waiting = list.filter((r) => r.state === "pending");
  const seg = h("div", { class: "segmented" });
  S.signupFilter = S.signupFilter || "pending";
  for (const [k, label] of [["pending", `Waiting (${waiting.length})`], ["all", `All (${list.length})`]]) {
    const b = h("button", { class: S.signupFilter === k ? "active" : "" }, label);
    b.addEventListener("click", () => { S.signupFilter = k; render(); });
    seg.append(b);
  }
  const rows = (S.signupFilter === "pending" ? waiting : list).map((r) => {
    const [label, tone] = SIGNUP_STATE[r.state] || [r.state, ""];
    const actions = h("td", { class: "actions" });
    if (["pending", "rejected", "link expired"].includes(r.state)) {
      const a = h("button", { class: "btn sm primary", icon: "check", iconClass: "sm" }, r.state === "pending" ? "Approve" : "Approve again");
      a.addEventListener("click", () => signupApprove(r, info));
      actions.append(a);
    }
    if (["pending", "approved", "link expired"].includes(r.state)) {
      const x = h("button", { class: "btn sm danger", icon: "ban", iconClass: "sm" }, "Reject");
      x.addEventListener("click", () => signupReject(r));
      actions.append(x);
    }
    const detail =
      r.state === "enrolled" ? `Computer ${shortId(r.peer_id)} · ${fmtTime(r.enrolled_ms)}`
      : r.state === "approved" ? `by ${r.decided_by} · valid until ${fmtTime(r.link_expires_ms)} · ${r.downloads} download(s)`
      : r.state === "rejected" ? `${r.reject_reason || "no reason given"} · by ${r.decided_by}`
      : r.verified_ms ? `Email confirmed ${fmtAgo(r.verified_ms)}` : "";
    return h(
      "tr",
      {},
      h("td", {}, h("div", { class: "cell-main" }, r.name), h("div", { class: "cell-sub" }, r.email)),
      h("td", {}, r.department || h("span", { class: "muted" }, "—")),
      h("td", {}, fmtAgo(r.created_ms), h("div", { class: "cell-sub mono" }, r.ip)),
      h("td", {}, pill(label, tone), detail ? h("div", { class: "cell-sub" }, detail) : null),
      actions,
    );
  });
  out.push(
    h(
      "div",
      { class: "card" },
      h("div", { class: "toolbar" }, h("h3", {}, "Requests"), h("div", { class: "grow" }), seg),
      rows.length
        ? h("div", { class: "table-wrap" }, h("table", { class: "table" }, h("thead", {}, h("tr", {}, ["Person", "Department", "Requested", "State", ""].map((t) => h("th", {}, t)))), h("tbody", {}, rows)))
        : empty("inbox", S.signupFilter === "pending" ? "Nobody is waiting for approval" : "No sign-ups yet", "People sign up on the enrolment website with their work email; confirmed requests appear here."),
    ),
  );
  return out;
}

// ---------------------------------------------------------------------------
// Notices (organisation -> devices)
// ---------------------------------------------------------------------------

async function notices() {
  const [st, list] = await Promise.all([call("messages_status"), loadClients()]);
  const active = list.filter((c) => c.status === "active");
  const title = h("input", { class: "input", maxlength: 200, placeholder: "For example: Planned maintenance tonight" });
  const body = h("textarea", { class: "input", rows: 4, placeholder: "What people need to know or do" });
  const from = h("input", { class: "input", value: "IT department", maxlength: 100 });
  let severity = "info";
  const sev = h("div", { class: "segmented" });
  for (const k of ["info", "warning", "critical"]) {
    const b = h("button", { class: k === severity ? "active" : "", type: "button" }, k[0].toUpperCase() + k.slice(1));
    b.addEventListener("click", () => { severity = k; for (const x of sev.children) x.classList.toggle("active", x === b); });
    sev.append(b);
  }
  const ack = h("input", { type: "checkbox" });
  const picked = new Set();
  let everyone = true;
  const pickList = h("div", { class: "pick-list", hidden: true });
  for (const c of active) {
    const cb = h("input", { type: "checkbox" });
    cb.addEventListener("change", () => (cb.checked ? picked.add(c.peer_id) : picked.delete(c.peer_id)));
    pickList.append(h("label", { class: "row small" }, cb, h("span", {}, c.name), h("span", { class: "muted mono" }, shortId(c.peer_id))));
  }
  const aud = h("div", { class: "segmented" });
  for (const [k, label] of [[true, `All active devices (${active.length})`], [false, "Selected devices"]]) {
    const b = h("button", { class: k === everyone ? "active" : "", type: "button" }, label);
    b.addEventListener("click", () => { everyone = k; pickList.hidden = k; for (const x of aud.children) x.classList.toggle("active", x === b); });
    aud.append(b);
  }
  const send = h("button", { class: "btn primary", icon: "send" }, "Sign and send");
  send.addEventListener("click", async () => {
    if (!title.value.trim()) return toast("Add a title", "", "error");
    if (!everyone && !picked.size) return toast("Choose at least one device", "", "error");
    busy(send, true, "Signing…");
    try {
      const r = await call("notice_send", { title: title.value, body: body.value, severity, requireAck: ack.checked, to: everyone ? [] : [...picked], from: from.value });
      toast("Notice sent", `Signed by the gateway and queued for ${r.devices} device(s). Connected devices get it within seconds; others when they connect.`, "success", 7000);
      render();
    } catch (e) {
      toast("Notice not sent", e.message, "error", 9000);
    } finally {
      busy(send, false);
    }
  });
  const compose = h(
    "div",
    { class: "card" },
    h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "New notice"), h("div", { class: "sub" }, "Signed with the gateway identity; devices show it only if the signature verifies."))),
    h(
      "div",
      { class: "card-body stack" },
      field("Title", title),
      field("Message", body),
      h("div", { class: "grid cols-2" }, field("Severity", sev), field("Shown as from", from)),
      h("label", { class: "row small" }, ack, h("span", {}, "People must confirm they have read it (confirmations are recorded)")),
      field("Send to", h("div", { class: "stack" }, aud, pickList)),
      h("div", { class: "row" }, h("div", { class: "grow", style: "flex:1" }), send),
    ),
  );
  const kpi = (label, i, value, hint) => h("div", { class: "kpi" }, h("div", { class: "label" }, ico(i), label), h("div", { class: "value" }, fmtNum(value || 0)), h("div", { class: "hint" }, hint));
  const stats = h(
    "div",
    { class: "kpis" },
    kpi("Messages waiting", "message", st.user_messages_waiting, "End-to-end encrypted, for offline devices"),
    kpi("Messages in 24 h", "send", st.user_messages_24h, st.user_messages ? "Between people with the messages service" : "User messages are turned off"),
    kpi("Devices reachable", "device", st.mailboxes, "Have published a mailbox key"),
  );
  const sevTone = { info: "", warning: "warning", critical: "danger" };
  const items = (st.notices || []).map((n) =>
    h(
      "details",
      { class: "notice-item" },
      h(
        "summary",
        {},
        h("div", { class: "cell-main" }, n.title),
        pill(n.severity, sevTone[n.severity]),
        h("span", { class: "muted small" }, fmtAgo(n.created_ms)),
        h("span", { class: "small" }, `Delivered ${n.delivered}/${n.devices}`),
        n.require_ack ? h("span", { class: "small" }, `Confirmed ${n.acknowledged}/${n.devices}`) : null,
      ),
      h("p", { class: "small", style: "white-space:pre-wrap" }, n.body),
      h(
        "div",
        { class: "table-wrap" },
        h(
          "table",
          { class: "table" },
          h("thead", {}, h("tr", {}, ["Device", "Delivered", n.require_ack ? "Confirmed" : ""].map((t) => h("th", {}, t)))),
          h("tbody", {}, n.targets.map((t) => h("tr", {}, h("td", {}, t.name), h("td", {}, t.delivered_ms ? fmtTime(t.delivered_ms) : pill("Waiting", "")), h("td", {}, n.require_ack ? (t.acknowledged_ms ? fmtTime(t.acknowledged_ms) : pill("Not yet", "warning")) : "")))),
        ),
      ),
    ),
  );
  return [
    (st.pending_import || []).length ? banner("warning", "Notices waiting for the gateway", "They are delivered as soon as the gateway is running.") : null,
    stats,
    h("div", { class: "grid cols-2" }, compose, h("div", { class: "card" }, h("div", { class: "card-header" }, h("h3", {}, "Sent notices")), h("div", { class: "card-body stack" }, items.length ? items : empty("bell", "No notices yet", "Notices you send appear here with their delivery and confirmations.")))),
  ].filter(Boolean);
}

// ---------------------------------------------------------------------------
// Maintenance
// ---------------------------------------------------------------------------

function passphraseBody(confirmIt, extra) {
  const pw = h("input", { class: "input", type: "password", autocomplete: "new-password", placeholder: "at least 12 characters" });
  const pw2 = confirmIt ? h("input", { class: "input", type: "password", autocomplete: "new-password" }) : null;
  const body = h("div", { class: "stack" }, field("Backup passphrase", pw, confirmIt ? "Store it apart from the backup file. Without it the backup cannot be restored." : null), pw2 ? field("Repeat it", pw2) : null, extra || null);
  return { body, pw, pw2 };
}

async function maintenance() {
  const H = await call("ops_health");
  const tone = { ok: "success", warning: "warning", critical: "danger" };
  const label = { ok: "Healthy", warning: "Needs attention", critical: "Critical" };
  const health = h("div", { class: "card" },
    h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Health"), h("div", { class: "sub" }, `Latticeway Gateway ${H.version} · same checks as  lwgateway health`)), h("div", { class: "actions" }, pill(label[H.status], tone[H.status]))),
    h("div", { class: "list" }, H.checks.map((c) => h("div", { class: "list-item" }, h("div", { class: `ico ${tone[c.level]}` }, ico(c.level === "ok" ? "check" : c.level === "warning" ? "alert" : "shieldAlert")), h("div", { class: "txt" }, h("div", { class: "main-t" }, c.name), h("div", { class: "sub-t" }, c.detail))))));

  const backupBtn = h("button", { class: "btn primary", icon: "download" }, "Back up now…");
  backupBtn.addEventListener("click", async () => {
    const inc = h("input", { type: "checkbox" });
    const { body, pw, pw2 } = passphraseBody(true, h("label", { class: "row small" }, inc, "Also include files received from devices (can be large)"));
    const ok = await modal({ title: "Encrypted backup", text: "Keys, certificate, device registry, audit logs and configuration, encrypted with AES-256-GCM under your passphrase.", iconName: "key", body, actions: [{ label: "Cancel", kind: "ghost" }, { label: "Continue", kind: "primary", value: true, onClick: () => {
      if (pw.value.length < 12) { toast("Passphrase too short", "Use at least 12 characters.", "error"); return false; }
      if (pw.value !== pw2.value) { toast("Passphrases differ", "", "error"); return false; }
      return true;
    } }] });
    if (!ok) return;
    const stamp = new Date().toISOString().slice(0, 10);
    const out = await saveFile({ title: "Save the backup", defaultPath: `gateway-${stamp}.lwbackup`, filters: [{ name: "Latticeway backup", extensions: ["lwbackup", "ztbackup"] }] });
    if (!out) return;
    busy(backupBtn, true, "Backing up…");
    try {
      const r = await call("ops_backup", { out, passphrase: pw.value, includeIncoming: inc.checked });
      toast("Backup written", `${r.files} files, ${fmtBytes(r.bytes)} · ${r.path}`, "success", 8000);
    } catch (e) { toast("Backup failed", e.message, "error", 9000); }
    finally { busy(backupBtn, false); pw.value = pw2.value = ""; }
  });

  const restoreBtn = h("button", { class: "btn", icon: "upload" }, "Restore a backup…");
  restoreBtn.addEventListener("click", async () => {
    const from = await pickFile({ title: "Choose a backup", filters: [{ name: "Latticeway backup", extensions: ["lwbackup", "ztbackup"] }] });
    if (!from) return;
    const dir = await pickFile({ title: "Choose an EMPTY folder to restore into", directory: true });
    if (!dir) return;
    const { body, pw } = passphraseBody(false);
    let result = null;
    await modal({ title: "Restore backup", text: "Every file is checked against the backup's manifest before anything is used.", iconName: "upload", body, actions: [{ label: "Cancel", kind: "ghost" }, { label: "Restore", kind: "primary", busyLabel: "Restoring…", onClick: async () => {
      result = await call("ops_restore", { from: Array.isArray(from) ? from[0] : from, dir, passphrase: pw.value });
      return true;
    } }] });
    if (!result) return;
    await modal({ title: "Backup restored", text: `Gateway ${result.gateway}, ${result.files} files, into ${result.dir}.`, iconName: "check", tone: "success",
      body: h("div", { class: "stack small" }, result.peer_id ? h("div", {}, "Gateway peer ID (devices are pinned to it): ", h("span", { class: "mono" }, groupId(result.peer_id))) : null, h("div", {}, "Open it from the start screen (Open an existing gateway), then install the service again on this machine.")),
      actions: [{ label: "Done", kind: "primary" }] });
  });

  const bundleBtn = h("button", { class: "btn", icon: "fileText" }, "Create support bundle…");
  bundleBtn.addEventListener("click", async () => {
    const out = await saveFile({ title: "Save the support bundle", defaultPath: `gateway-support-${new Date().toISOString().slice(0, 10)}.zip`, filters: [{ name: "Zip", extensions: ["zip"] }] });
    if (!out) return;
    busy(bundleBtn, true, "Collecting…");
    try {
      const n = await call("ops_support_bundle", { out });
      toast("Support bundle written", `${n} entries; no keys, identities or audit contents.`, "success", 7000);
    } catch (e) { toast("Could not create the bundle", e.message, "error"); }
    finally { busy(bundleBtn, false); }
  });

  const migrate = H.retired.length
    ? (() => {
        const b = h("button", { class: "btn primary", icon: "refresh" }, "Update configuration");
        b.addEventListener("click", async () => {
          try {
            const r = await call("ops_migrate_config");
            toast("Configuration updated", `Removed: ${r.removed.join(", ") || "nothing"}. Original kept as ${r.backup}.`, "success", 9000);
            render();
          } catch (e) { toast("Update failed", e.message, "error"); }
        });
        return h("div", { class: "stack" }, banner("warning", "Settings from an earlier version", `server.toml still contains: ${H.retired.join(", ")}. They are ignored. Update the file to the current format (the original is kept).`), h("div", {}, b));
      })()
    : null;

  const openLog = h("button", { class: "btn sm ghost", icon: "folderOpen", iconClass: "sm" }, "Show log");
  openLog.addEventListener("click", () => call("reveal", { path: H.log_file }).catch((e) => toast("Cannot open", e.message, "error")));
  const ops = h("div", { class: "card" },
    h("div", { class: "card-header" }, h("h3", {}, "Logging and monitoring")),
    h("div", { class: "card-body" }, h("dl", { class: "dl" },
      h("dt", {}, "Gateway log"), h("dd", { class: "row" }, h("span", { class: "mono small" }, H.log_file), openLog),
      h("dt", {}, "Rotation"), h("dd", {}, `at ${H.log_max_mb} MiB, keeping ${H.log_keep} older files`),
      h("dt", {}, "Health and metrics"), h("dd", {}, H.metrics_listen ? h("span", { class: "mono" }, `http://${H.metrics_listen}/healthz · /metrics (Prometheus)`) : h("span", { class: "muted" }, "off: set [ops] metrics_listen = \"127.0.0.1:9478\" to enable")),
      h("dt", {}, "Monitoring agents"), h("dd", { class: "mono small" }, "lwgateway health -c server.toml  (exit 0 ok, 1 warning, 2 critical)"))));

  return [
    migrate,
    h("div", { class: "grid cols-2" }, health, h("div", { class: "stack" },
      h("div", { class: "card" }, h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Backup and restore"), h("div", { class: "sub" }, "Encrypted; restore always goes into a new folder"))), h("div", { class: "card-body row" }, backupBtn, restoreBtn)),
      h("div", { class: "card" }, h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Support"), h("div", { class: "sub" }, "For your vendor or internal support team"))), h("div", { class: "card-body row" }, bundleBtn)),
      ops)),
  ];
}

boot();
