// Latticeway Client front end.
import { call, pickFile, saveFile, listen, onFileDrop } from "./kit/api.js";
import {
  h, ico, mount, clear, pill, chip, meter, empty, banner, field, toast, modal, busy,
  fmtTime, fmtClock, fmtAgo, fmtDate, fmtBytes, shortId, groupId, strengthMeter,
} from "./kit/dom.js";

const root = document.getElementById("root");
const S = {
  app: null,
  page: "home",
  status: null,
  rtts: [],
  transfers: new Map(),
  activity: [],
  dragOver: false,
  sendTo: "gateway",      // "gateway" (to the organisation) or "device" (to a colleague, end to end)
  peers: null,            // directory of devices that can receive files
  recipient: null,        // { peer, name } when sending to a device
  unread: 0,              // notices and messages not yet opened
  msgFilter: "all",
  msgTo: "",              // recipient peer id chosen in the composer
};

const PAGES = [
  { id: "home", label: "Home", icon: "home" },
  { id: "files", label: "Files", icon: "upload" },
  { id: "messages", label: "Messages", icon: "message" },
  { id: "calls", label: "Calls", icon: "phone" },
  { id: "activity", label: "Activity", icon: "list" },
  { id: "device", label: "This device", icon: "device" },
];
const TITLES = {
  home: ["Home", "Your secure connection to your organisation"],
  files: ["Files", "To your organisation or to a colleague's device: signed, encrypted, receipted"],
  messages: ["Messages", "Notices from your organisation and end-to-end encrypted messages"],
  calls: ["Calls", "Voice, chat and files with colleagues, end-to-end encrypted"],
  activity: ["Activity", "What happened on this device"],
  device: ["This device", "Identity and enrollment details"],
};

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------

async function boot() {
  await listen("status", (s) => onStatus(s));
  await listen("transfer", (t) => {
    if (!t) return;
    S.transfers.set(t.id, t);
    if (S.page === "files") paintTransfers();
    else paintStatus();
  });
  await listen("activity", (a) => { S.activity.unshift(a); if (S.page === "activity") render(); });
  await listen("direct_offer", (o) => onOffer(o));
  await listen("message", (ev) => onMessageEvent(ev));
  await onFileDrop((e) => onDrop(e));
  await refreshApp();
}

async function refreshApp() {
  try {
    S.app = await call("app_state");
  } catch (e) {
    mount(root, h("div", { class: "screen-main" }, banner("danger", "The client could not start", e.message)));
    return;
  }
  route();
}

async function route() {
  const st = S.app.stage;
  if (st === "unlocked" && !S.status) {
    S.status = await call("status").catch(() => null);
  }
  if (st === "setup") return setupScreen();
  if (st === "enroll") return enrollScreen();
  if (st === "locked") return lockScreen();
  shell();
}

function brand() {
  return h("div", { class: "brand" }, h("div", { class: "brand-mark" }, ico("shieldCheck")), h("div", {}, h("div", { class: "brand-name" }, "Latticeway"), h("div", { class: "brand-sub" }, "Secure Client")));
}

function side(title, lead) {
  const features = [
    ["shieldCheck", "Post-quantum protection", "Encryption designed to resist future quantum computers."],
    ["key", "Your keys stay here", "This device's identity never leaves it."],
    ["fingerprint", "Verified both ways", "You and the gateway confirm each other on every connection."],
  ];
  return h(
    "aside",
    { class: "screen-side" },
    brand(),
    h("h2", {}, title),
    h("p", { class: "lead" }, lead),
    ...features.map(([i, t, d]) => h("div", { class: "feature" }, h("div", { class: "fi" }, ico(i)), h("div", {}, h("div", { class: "ft" }, t), h("div", { class: "fd" }, d)))),
    h("div", { class: "foot" }, "For use by authorised staff only.", h("br"), "Activity is recorded by your organisation's security systems."),
  );
}

function wizardSteps(step) {
  const s = (n, label) => h("div", { class: `step ${step === n ? "active" : step > n ? "done" : ""}` }, h("div", { class: "n" }, step > n ? ico("check") : String(n)), label);
  return h("div", { class: "steps" }, s(1, "Create identity"), h("div", { class: `step-line ${step > 1 ? "done" : ""}` }), s(2, "Request access"), h("div", { class: `step-line ${step > 2 ? "done" : ""}` }), s(3, "Activate"));
}

// ---------------------------------------------------------------------------
// Step 1: create identity
// ---------------------------------------------------------------------------

function setupScreen() {
  const name = h("input", { class: "input", placeholder: "For example: teller-014-01" });
  const pw = h("input", { class: "input", type: "password", autocomplete: "new-password" });
  const pw2 = h("input", { class: "input", type: "password", autocomplete: "new-password" });
  const sm = strengthMeter();
  pw.addEventListener("input", () => sm.update(pw.value));
  const go = h("button", { class: "btn primary lg", icon: "key" }, "Create secure identity");
  go.addEventListener("click", async () => {
    const problems = [];
    if (!name.value.trim()) problems.push("Enter a device name.");
    if (pw.value.length < 12) problems.push("The passphrase must be at least 12 characters.");
    if (pw.value !== pw2.value) problems.push("The passphrases do not match.");
    if (problems.length) return toast("Please check the form", problems.join(" "), "error", 7000);
    busy(go, true, "Generating post-quantum keys…");
    try {
      await call("create_identity", { name: name.value.trim(), passphrase: pw.value });
      pw.value = pw2.value = "";
      await refreshApp();
    } catch (e) {
      toast("Identity could not be created", e.message, "error", 9000);
    } finally {
      busy(go, false);
    }
  });
  const tpmNote = h("div");
  call("device_info").then((d) => {
    if (d.tpm_ok) mount(tpmNote, banner("success", null, "This computer has a TPM 2.0 security chip. Your device key is created inside it and can never be copied to another computer."));
    else {
      mount(tpmNote, banner("danger", "This computer cannot be enrolled", `Latticeway needs TPM 2.0 for its hardware-bound device key. ${d.tpm_error || ""} Turn on TPM (also called PTT or fTPM) in the firmware settings, or ask IT.`));
      go.disabled = true;
    }
  }).catch(() => {});
  const main = h(
    "main",
    { class: "screen-main" },
    h(
      "div",
      { class: "wizard" },
      wizardSteps(1),
      tpmNote,
      h("div", {}, h("h1", {}, "Set up this device"), h("p", { class: "lead muted", style: "margin-top:6px" }, "Create the identity this device uses to prove who it is. Your passphrase protects it; IT never sees it.")),
      h(
        "div",
        { class: "card" },
        h(
          "div",
          { class: "card-body" },
          field("Device name", name, "Use the name your IT team gave you, or your workstation name."),
          h("div", { class: "form-grid" }, h("div", { class: "field" }, h("label", {}, "Passphrase"), pw, sm.el, h("div", { class: "help" }, "At least 12 characters.")), field("Confirm passphrase", pw2)),
          banner("info", null, "If you forget this passphrase the device must be enrolled again. It cannot be recovered."),
        ),
        h("div", { class: "card-footer" }, h("span", { class: "muted small" }, `Stored in ${S.app.profile}`), h("span", { style: "flex:1" }), go),
      ),
    ),
  );
  mount(root, h("div", { class: "screen" }, side("Secure access to your organisation", "Set up this device once. After that, connecting takes a single passphrase."), main));
  name.focus();
}

// ---------------------------------------------------------------------------
// Step 2 and 3: request access, import capsule
// ---------------------------------------------------------------------------

function enrollScreen() {
  const app = S.app;
  const save = h("button", { class: "btn", icon: "download" }, "Save request file…");
  save.addEventListener("click", async () => {
    const dest = await saveFile({ title: "Save enrollment request", defaultPath: `${app.name}-enrollment-request.json`, filters: [{ name: "Enrollment request", extensions: ["json"] }] });
    if (!dest) return;
    try {
      await call("export_request", { dest });
      toast("Request saved", "Send this file to your IT administrator.", "success");
    } catch (e) {
      toast("Could not save", e.message, "error");
    }
  });
  const importBtn = h("button", { class: "btn", icon: "shieldCheck" }, "Import capsule…");
  importBtn.addEventListener("click", importCapsuleFlow);
  const keyInput = h("textarea", { class: "input mono", rows: 3, placeholder: "ztenrol1:…", spellcheck: "false" });
  const keyBtn = h("button", { class: "btn primary lg", icon: "key" }, "Enrol this computer");
  keyBtn.addEventListener("click", async () => {
    const key = keyInput.value.trim();
    if (!key.startsWith("ztenrol1:")) return toast("Paste your enrolment key", "Copy it from your sign-up page; it starts with ztenrol1:", "error", 7000);
    busy(keyBtn, true, "Enrolling…");
    try {
      const cap = await call("enrol_with_key", { key });
      toast("Device enrolled", `Gateway ${cap.gateway}. Unlock with your passphrase to connect.`, "success", 7000);
      await refreshApp();
    } catch (e) {
      toast("Enrolment failed", e.message, "error", 10000);
    } finally {
      busy(keyBtn, false);
    }
  });
  const main = h(
    "main",
    { class: "screen-main" },
    h(
      "div",
      { class: "wizard" },
      wizardSteps(2),
      h("div", {}, h("h1", {}, "Enrol this computer"), h("p", { class: "lead muted", style: "margin-top:6px" }, "Use the enrolment key from your organisation's sign-up page, or exchange files with your IT administrator.")),
      h(
        "div",
        { class: "card" },
        h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Enrol with a key"), h("div", { class: "sub" }, "After IT approves your sign-up, your sign-up page shows a one-time key."))),
        h("div", { class: "card-body stack" }, field("Enrolment key", keyInput, "It works once, on one computer. The connection to the sign-up site is checked against the certificate in the key."), h("div", { class: "row" }, keyBtn)),
      ),
      h("div", { class: "or-line" }, h("span", {}, "or, through your IT administrator")),
      h(
        "div",
        { class: "card" },
        h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "1. Send your request"), h("div", { class: "sub" }, "The file contains only public information."))),
        h(
          "div",
          { class: "card-body" },
          h("div", {}, h("div", { class: "small muted", style: "font-weight:600;margin-bottom:6px" }, `Device peer ID for ${app.name}. IT may read this back to you to confirm.`), h("div", { class: "fingerprint" }, groupId(app.peer_id))),
          h("div", { class: "row" }, save, chip(app.peer_id, "Copy peer ID")),
        ),
      ),
      h(
        "div",
        { class: "card" },
        h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "2. Activate with your capsule"), h("div", { class: "sub" }, "Import the capsule file IT sent you."))),
        h("div", { class: "card-body" }, h("div", { class: "row" }, importBtn, h("span", { class: "muted small" }, "You will be asked to confirm the gateway's identity."))),
      ),
    ),
  );
  mount(root, h("div", { class: "screen" }, side("Almost there", "Your identity is ready. IT now needs to approve this device."), main));
}

async function importCapsuleFlow() {
  const p = await pickFile({ title: "Select the capsule from IT", filters: [{ name: "Capsule", extensions: ["json"] }] });
  if (!p) return;
  let info;
  try {
    info = await call("inspect_capsule", { path: p });
  } catch (e) {
    return toast("This capsule cannot be used", e.message, "error", 9000);
  }
  const ok = await modal({
    title: "Confirm the gateway",
    text: "Check that this gateway peer ID matches the one your IT administrator gave you. If it does not, do not continue and contact IT.",
    iconName: "fingerprint",
    body: [
      h("dl", { class: "dl" }, h("dt", {}, "Gateway"), h("dd", {}, info.gateway), h("dt", {}, "Address"), h("dd", { class: "mono" }, info.address), h("dt", {}, "Access"), h("dd", {}, info.services.map((s) => h("span", { class: "tag" }, SVC_LABEL[s] || s))), h("dt", {}, "Valid until"), h("dd", {}, fmtDate(info.expires_ms))),
      h("div", { class: "fingerprint" }, groupId(info.gateway_peer_id)),
    ],
    actions: [{ label: "Cancel" }, { label: "It matches, activate", kind: "primary", busyLabel: "Activating…", onClick: async () => { await call("import_capsule", { path: p }); return true; } }],
  });
  if (ok) {
    toast("Device activated", `You can now connect to ${info.gateway}.`, "success");
    await refreshApp();
  }
}

// ---------------------------------------------------------------------------
// Unlock
// ---------------------------------------------------------------------------

function lockScreen() {
  const app = S.app;
  const cap = app.capsule || {};
  const pw = h("input", { class: "input", type: "password", placeholder: "Your passphrase", autocomplete: "current-password" });
  const btn = h("button", { class: "btn primary lg block", icon: "unlock" }, "Connect securely");
  const go = async () => {
    if (!pw.value) return pw.focus();
    busy(btn, true, "Unlocking…");
    try {
      S.status = await call("unlock", { passphrase: pw.value });
      pw.value = "";
      S.app.stage = "unlocked";
      S.rtts = [];
      route();
    } catch (e) {
      pw.classList.add("invalid");
      pw.select();
      toast("Could not unlock", e.message, "error");
    } finally {
      busy(btn, false);
    }
  };
  btn.addEventListener("click", go);
  pw.addEventListener("keydown", (e) => { pw.classList.remove("invalid"); if (e.key === "Enter") go(); });
  const expiresSoon = cap.expires_ms && cap.expires_ms - Date.now() < 7 * 864e5;
  const main = h(
    "main",
    { class: "screen-main" },
    h(
      "div",
      { class: "panel" },
      h("div", {}, h("h1", {}, `Welcome back`), h("p", { class: "lead" }, "Enter your passphrase to connect to your organisation.")),
      expiresSoon ? banner("warning", "Enrollment expires soon", `This device's access expires on ${fmtDate(cap.expires_ms)}. Ask IT to renew it.`) : null,
      h(
        "div",
        { class: "card" },
        h("div", { class: "card-body stack" },
          h("dl", { class: "dl" }, h("dt", {}, "Device"), h("dd", {}, app.name), h("dt", {}, "Gateway"), h("dd", {}, cap.gateway || "—"), h("dt", {}, "Address"), h("dd", { class: "mono" }, cap.address || "—")),
        ),
        h("div", { class: "card-body stack", style: "border-top:1px solid var(--border)" }, h("div", { class: "field" }, h("label", {}, "Passphrase"), h("div", { class: "input-icon" }, ico("key"), pw)), btn),
      ),
    ),
  );
  mount(root, h("div", { class: "screen" }, side("Secure access to your organisation", "Every connection is mutually verified and protected with post-quantum encryption."), main));
  pw.focus();
}

// ---------------------------------------------------------------------------
// Shell
// ---------------------------------------------------------------------------

let els = {};

function shell() {
  const nav = h("nav", { class: "nav" });
  for (const p of PAGES) {
    const b = h("button", { class: `nav-item ${S.page === p.id ? "active" : ""}`, "data-page": p.id }, ico(p.icon), h("span", {}, p.label));
    if (p.id === "files") b.append(h("span", { class: "badge hidden", id: "xfer-badge" }, "0"));
    if (p.id === "messages") b.append(h("span", { class: "badge hidden", id: "msg-badge" }, "0"));
    b.addEventListener("click", () => go(p.id));
    nav.append(b);
  }
  const cap = S.app.capsule || {};
  const foot = h("div", { class: "sidebar-foot" }, h("div", { class: "who" }, S.app.name), h("div", {}, cap.gateway || ""), h("div", { class: "pq-badge" }, ico("shieldCheck"), "Post-quantum protected"));
  const status = h("span", { id: "top-status" });
  const lockBtn = h("button", { class: "btn", icon: "lock", title: "Disconnect and lock" }, "Lock");
  lockBtn.addEventListener("click", lockNow);
  const content = h("div", { class: "content-inner" });
  els = { nav, status, content };
  mount(
    root,
    h(
      "div",
      { class: "app" },
      h("aside", { class: "sidebar" }, brand(), nav, foot),
      h("div", { class: "main" }, h("header", { class: "topbar" }, h("div", { class: "title" }, h("h1", { id: "page-title" }), h("div", { class: "crumb", id: "page-crumb" })), h("div", { class: "spacer" }), status, lockBtn), h("main", { class: "content" }, content)),
    ),
  );
  paintStatus();
  render();
  refreshUnread();
}

async function refreshUnread() {
  try {
    const r = await call("messages_list");
    S.unread = r.unread;
  } catch (_) {
    S.unread = 0;
  }
  paintBadges();
}

function paintBadges() {
  const b = document.getElementById("msg-badge");
  if (b) {
    b.textContent = S.unread;
    b.classList.toggle("hidden", !S.unread);
  }
}

function onMessageEvent(ev) {
  if (!ev || S.app?.stage !== "unlocked") return;
  const i = ev.item;
  if (ev.event === "notice") toast(`Notice from ${i.name}`, i.title, i.severity === "critical" ? "error" : "info", 9000);
  if (ev.event === "message") toast(`Message from ${i.name}`, i.text.length > 120 ? i.text.slice(0, 117) + "…" : i.text, "info", 7000);
  if (S.page === "messages" && !document.querySelector(".modal-backdrop")) render();
  else refreshUnread();
}

async function lockNow() {
  await call("lock");
  S.status = null;
  S.app.stage = "locked";
  route();
}

function go(page) {
  S.page = page;
  for (const b of els.nav.querySelectorAll(".nav-item")) b.classList.toggle("active", b.dataset.page === page);
  render();
}

async function render() {
  if (!els.content) return;
  const [t, c] = TITLES[S.page];
  document.getElementById("page-title").textContent = t;
  document.getElementById("page-crumb").textContent = c;
  try {
    mount(els.content, await PAGE_RENDER[S.page]());
  } catch (e) {
    mount(els.content, banner("danger", "This page could not be loaded", e.message));
  }
}

function onStatus(s) {
  const prev = S.status;
  S.status = s;
  if (s && s.state === "connected" && typeof s.rtt_ms === "number" && s.rtt_ms !== prev?.rtt_ms) {
    S.rtts.push(s.rtt_ms);
    if (S.rtts.length > 60) S.rtts.shift();
  }
  if (S.app?.stage !== "unlocked") return;
  paintStatus();
  if (S.page === "home" && !document.querySelector(".modal-backdrop")) render();
}

function connInfo() {
  const s = S.status;
  if (!s) return { text: "Starting…", kind: "warning", tone: "wait", icon: "refresh" };
  switch (s.state) {
    case "connected": return { text: "Protected", kind: "success live", tone: "ok", icon: "shieldCheck" };
    case "connecting": return { text: "Connecting…", kind: "warning", tone: "wait", icon: "refresh" };
    case "reconnecting": return { text: "Reconnecting…", kind: "warning", tone: "wait", icon: "wifiOff" };
    default: return { text: "Disconnected", kind: "", tone: "off", icon: "wifiOff" };
  }
}

function paintStatus() {
  if (!els.status) return;
  const c = connInfo();
  mount(els.status, pill(c.text, c.kind));
  const active = [...S.transfers.values()].filter((t) => t.state === "sending" || t.state === "queued").length;
  const b = document.getElementById("xfer-badge");
  if (b) {
    b.textContent = active;
    b.classList.toggle("hidden", active === 0);
  }
}

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------

const PAGE_RENDER = { home, files, messages, calls, activity, device };
// "zeropath" (the retired tunnel) may still appear in older capsules; it grants nothing and is not shown.
const SVC_LABEL = { ztop: "File transfer", voquic: "Calls", messages: "Messages" };
const hasService = (svc) => (S.app.capsule?.services || []).includes(svc);

function sparkline(values) {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("class", "spark");
  svg.setAttribute("viewBox", "0 0 100 30");
  svg.setAttribute("preserveAspectRatio", "none");
  if (values.length < 2) return svg;
  const max = Math.max(...values) * 1.15 || 1;
  const pts = values.map((v, i) => `${((i / (values.length - 1)) * 100).toFixed(2)},${(30 - (v / max) * 28).toFixed(2)}`);
  const area = document.createElementNS(NS, "polygon");
  area.setAttribute("points", `0,30 ${pts.join(" ")} 100,30`);
  const line = document.createElementNS(NS, "polyline");
  line.setAttribute("points", pts.join(" "));
  svg.append(area, line);
  return svg;
}

function home() {
  const s = S.status || {};
  const c = connInfo();
  const cap = S.app.capsule || {};
  const title = { ok: "Your connection is protected", wait: s.state === "reconnecting" ? "Reconnecting to the gateway" : "Connecting to the gateway", off: "Not connected" }[c.tone];
  const sub = s.state === "connected" ? `${s.gateway} · ${s.address}` : s.retry_in_secs ? `Attempt ${s.attempt}. Next try in ${s.retry_in_secs} s.` : cap.gateway ? `${cap.gateway} · ${cap.address}` : "";
  const avg = S.rtts.length ? S.rtts.reduce((a, b) => a + b, 0) / S.rtts.length : null;
  const hero = h(
    "div",
    { class: "card" },
    h(
      "div",
      { class: "hero" },
      h("div", { class: `hero-ico ${c.tone}` }, c.tone === "wait" ? h("span", { class: "spinner", style: "width:28px;height:28px" }) : ico(c.icon)),
      h("div", {}, h("h2", {}, title), h("div", { class: "sub" }, sub), s.state !== "connected" && s.error ? h("div", { class: "err" }, s.error) : null),
      s.state === "connected" ? chip(s.session, `Session ${s.session.slice(0, 8)}`) : null,
    ),
    h(
      "div",
      { class: "metrics" },
      h("div", { class: "metric" }, h("div", { class: "k" }, "Round trip"), h("div", { class: "v" }, s.rtt_ms != null ? s.rtt_ms.toFixed(2) : "—", h("small", {}, "ms")), sparkline(S.rtts)),
      h("div", { class: "metric" }, h("div", { class: "k" }, "Average"), h("div", { class: "v" }, avg != null ? avg.toFixed(2) : "—", h("small", {}, "ms")), h("div", { class: "small muted", style: "margin-top:6px" }, `${S.rtts.length} heartbeat${S.rtts.length === 1 ? "" : "s"}`)),
      h("div", { class: "metric" }, h("div", { class: "k" }, "Trust score"), h("div", { style: "margin-top:8px" }, s.state === "connected" && s.trust != null ? meter(s.trust) : h("div", { class: "v" }, "—")), h("div", { class: "small muted", style: "margin-top:6px" }, "Set by the gateway")),
      h("div", { class: "metric" }, h("div", { class: "k" }, "Connected for"), h("div", { class: "v" }, s.connected_since_ms ? fmtAgo(s.connected_since_ms) : "—"), h("div", { class: "small muted", style: "margin-top:6px" }, "Reconnects automatically")),
    ),
  );

  const sendBtn = h("button", { class: "btn primary", icon: "upload", disabled: !hasService("ztop") }, "Send files");
  sendBtn.addEventListener("click", () => go("files"));
  const callBtn = h("button", { class: "btn", icon: "phone", disabled: !hasService("voquic") }, "Open calls");
  callBtn.addEventListener("click", () => go("calls"));
  const msgBtn = h("button", { class: "btn", icon: "message" }, S.unread ? `Open (${S.unread} new)` : "Open messages");
  msgBtn.addEventListener("click", () => go("messages"));
  const actions = h(
    "div",
    { class: "card" },
    h("div", { class: "card-header" }, h("h3", {}, "Quick actions")),
    h("div", { class: "action-tile" }, h("div", { class: "ai" }, ico("upload")), h("div", {}, h("div", { class: "t" }, "Send files securely"), h("div", { class: "d" }, hasService("ztop") ? "To the gateway or a colleague's device: encrypted, verified, receipted." : "Not enabled for this device.")), h("div", { class: "end" }, sendBtn)),
    h("div", { class: "action-tile" }, h("div", { class: "ai" }, ico("phone")), h("div", {}, h("div", { class: "t" }, "Calls and chat"), h("div", { class: "d" }, hasService("voquic") ? "End-to-end encrypted rooms with colleagues' devices." : "Not enabled for this device.")), h("div", { class: "end" }, callBtn)),
    h("div", { class: "action-tile" }, h("div", { class: "ai" }, ico("message")), h("div", {}, h("div", { class: "t" }, "Messages and notices"), h("div", { class: "d" }, hasService("messages") ? "Notices from your organisation, and encrypted messages with colleagues." : "Notices from your organisation.")), h("div", { class: "end" }, msgBtn)),
  );
  const crypto = [
    ["Key exchange", "ML-KEM-1024 + X25519"],
    ["Signatures", "ML-DSA-87 + Ed25519"],
    ["Encryption", "AES-256-GCM"],
    ["Transport", "QUIC · TLS 1.3 · X25519MLKEM768"],
    ["This computer", s.device_key === "tpm" ? "Hardware key in the TPM, proven on every connection" : s.device_key === "software" ? "Software key (lab mode)" : s.state === "connected" ? "No hardware key (enrolled with an older version)" : "Hardware key in the TPM"],
  ];
  const sec = h(
    "div",
    { class: "card" },
    h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Protection in use"), h("div", { class: "sub" }, "Verified on every connection"))),
    h("div", { class: "list" }, crypto.map(([k, v]) => h("div", { class: "list-item" }, h("div", { class: "ico success" }, ico("check")), h("div", { class: "txt" }, h("div", { class: "sub-t" }, k), h("div", { class: "main-t" }, v))))),
  );
  return [hero, h("div", { class: "grid cols-2" }, actions, sec)];
}

// ----- Files -----

let transferBody;

async function loadPeers() {
  try {
    S.peers = await call("direct_peers");
  } catch (e) {
    S.peers = [];
    toast("Could not load the device list", e.message, "error");
  }
  if (S.recipient && !S.peers.some((p) => p.peer === S.recipient.peer)) S.recipient = null;
}

async function files() {
  for (const t of await call("transfers")) S.transfers.set(t.id, t);
  if (!hasService("ztop")) return banner("warning", "File transfer is not enabled", "Ask IT to grant the Secure file transfer service to this device.");
  const connected = S.status?.state === "connected";
  const toDevice = S.sendTo === "device";
  if (toDevice && S.peers === null && connected) await loadPeers();

  const seg = h("div", { class: "segmented" });
  for (const [v, label] of [["gateway", "To the organisation (gateway)"], ["device", "To a colleague's device"]]) {
    const b = h("button", { class: S.sendTo === v ? "active" : "" }, label);
    b.addEventListener("click", () => { S.sendTo = v; render(); });
    seg.append(b);
  }

  const ready = connected && (!toDevice || S.recipient);
  const choose = h("button", { class: "btn primary", icon: "folderOpen", disabled: !ready }, "Choose files…");
  choose.addEventListener("click", async () => {
    const picked = await pickFile({ title: toDevice ? `Choose files for ${S.recipient.name}` : "Choose files to send", multiple: true });
    if (picked && picked.length) sendPaths(Array.isArray(picked) ? picked : [picked]);
  });
  const zone = h(
    "div",
    { class: `dropzone ${S.dragOver ? "over" : ""}`, id: "dropzone" },
    h("div", { class: "di" }, ico("upload")),
    h("h3", {}, !connected ? "Waiting for a protected connection" : toDevice && !S.recipient ? "Choose a colleague first" : toDevice ? `Drag files here to send them to ${S.recipient.name}` : "Drag files here to send them to your organisation"),
    h("div", { class: "note" }, toDevice
      ? "End to end: your device and theirs run their own post-quantum handshake through the gateway. The gateway checks policy and records the transfer, but cannot read the file. They must accept it, and their device signs the receipt."
      : "Each file is signed, encrypted, verified by the gateway, and acknowledged with a signed receipt."),
    choose,
    h("div", { class: "note" }, "Programs and scripts are blocked by policy."),
  );

  let recipientCard = null;
  if (toDevice) {
    const refresh = h("button", { class: "btn sm ghost", icon: "refresh", iconClass: "sm" }, "Refresh");
    refresh.addEventListener("click", async () => { await loadPeers(); render(); });
    const list = h("div", { class: "list" });
    const peers = S.peers || [];
    if (!peers.length) list.append(empty("users", "No colleagues found", connected ? "No other device is enrolled for file transfer yet." : "Connect first to load the device list."));
    for (const p of peers) {
      const sel = S.recipient?.peer === p.peer;
      const row = h("button", { class: `list-item pick ${sel ? "selected" : ""}`, disabled: !p.online, title: p.online ? p.peer : "Offline: they must be connected to receive" },
        h("div", { class: `ico ${p.online ? "success" : ""}` }, ico(sel ? "check" : "device")),
        h("div", { class: "txt" }, h("div", { class: "main-t" }, p.name), h("div", { class: "sub-t mono" }, shortId(p.peer))),
        h("div", { class: "meta" }, p.online ? pill("Online", "success") : pill("Offline", "")));
      row.addEventListener("click", () => { S.recipient = { peer: p.peer, name: p.name }; render(); });
      list.append(row);
    }
    recipientCard = h("div", { class: "card" },
      h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Recipient"), h("div", { class: "sub" }, "Enrolled devices allowed to receive files")), h("div", { class: "actions" }, refresh)),
      list);
  }

  const rdir = h("span", { class: "mono small" }, S.app.receive_dir || "");
  const change = h("button", { class: "btn sm", icon: "folder", iconClass: "sm" }, "Change…");
  change.addEventListener("click", async () => {
    const d = await pickFile({ title: "Folder for files from colleagues", directory: true });
    if (!d) return;
    S.app.receive_dir = await call("set_receive_dir", { dir: d });
    rdir.textContent = S.app.receive_dir;
  });
  const openDir = h("button", { class: "btn sm ghost", icon: "folderOpen", iconClass: "sm" }, "Open");
  openDir.addEventListener("click", () => call("reveal", { path: S.app.receive_dir }).catch((e) => toast("Cannot open the folder", e.message, "error")));
  const inbox = h("div", { class: "card" },
    h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Receiving from colleagues"), h("div", { class: "sub" }, "You are asked before anything is accepted. Each sender gets its own subfolder."))),
    h("div", { class: "card-body row" }, ico("download"), rdir, h("span", { style: "flex:1" }), openDir, change));

  const clearBtn = h("button", { class: "btn sm ghost", icon: "x", iconClass: "sm" }, "Clear finished");
  clearBtn.addEventListener("click", async () => {
    await call("clear_transfers");
    for (const [id, t] of S.transfers) if (!["queued", "sending", "waiting", "offered", "receiving"].includes(t.state)) S.transfers.delete(id);
    paintTransfers();
  });
  transferBody = h("tbody");
  paintTransfers();
  return [
    h("div", { class: "row" }, seg),
    toDevice ? h("div", { class: "grid cols-2" }, recipientCard, zone) : zone,
    inbox,
    h(
      "div",
      { class: "card" },
      h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Transfers"), h("div", { class: "sub" }, "This session")), h("div", { class: "actions" }, clearBtn)),
      h("div", { class: "table-wrap" }, h("table", { class: "table" }, h("thead", {}, h("tr", {}, h("th", {}, "File"), h("th", {}, "With"), h("th", {}, "Progress"), h("th", {}, "Status"), h("th", {}, "Time"))), transferBody)),
    ),
  ];
}

const DONE_OK = ["stored", "received"];
const DONE_BAD = ["rejected", "failed", "refused", "declined"];

function paintTransfers() {
  paintStatus();
  if (!transferBody) return;
  clear(transferBody);
  const list = [...S.transfers.values()].sort((a, b) => b.id - a.id);
  if (!list.length) {
    transferBody.append(h("tr", {}, h("td", { colspan: 5 }, empty("inbox", "No transfers yet", "Files you send or receive appear here with their receipt status."))));
    return;
  }
  for (const t of list) {
    const pct = t.size ? Math.round((t.done / t.size) * 100) : DONE_OK.includes(t.state) ? 100 : 0;
    const tone = DONE_OK.includes(t.state) ? "success" : DONE_BAD.includes(t.state) ? "danger" : "";
    const bar = h("div", { class: `bar ${tone}` });
    bar.style.width = `${DONE_BAD.includes(t.state) ? 100 : pct}%`;
    const statusPill = {
      queued: pill("Queued", ""),
      waiting: pill("Awaiting acceptance", "warning live"),
      sending: pill("Sending", "info live"),
      stored: pill("Delivered", "success"),
      rejected: pill("Rejected", "danger"),
      failed: pill("Failed", "danger"),
      offered: pill("Needs your answer", "warning live"),
      receiving: pill("Receiving", "info live"),
      received: pill("Received", "success"),
      refused: pill("Refused", "danger"),
      declined: pill("Declined", ""),
    }[t.state] || pill(t.state, "");
    let status = statusPill;
    if (t.state === "offered") {
      const yes = h("button", { class: "btn sm primary" }, "Accept");
      yes.addEventListener("click", () => answerOffer(t.id, true));
      const no = h("button", { class: "btn sm ghost" }, "Decline");
      no.addEventListener("click", () => answerOffer(t.id, false));
      status = h("div", { class: "row" }, yes, no);
    } else if (t.state === "received" && t.path) {
      const show = h("button", { class: "btn sm ghost", icon: "folderOpen", iconClass: "sm" }, "Show");
      show.addEventListener("click", () => call("reveal", { path: t.path }).catch(() => {}));
      status = h("div", { class: "row" }, statusPill, show);
    }
    const arrow = t.direction === "in" ? "download" : "upload";
    transferBody.append(
      h(
        "tr",
        {},
        h("td", {}, h("div", { class: "file-cell" }, h("div", { class: `fi ${tone}` }, ico(tone === "success" ? "fileCheck" : tone === "danger" ? "fileX" : "fileText")), h("div", { class: "txt" }, h("div", { class: "nm", title: t.path }, t.name), h("div", { class: "cell-sub" }, fmtBytes(t.size))))),
        h("td", {}, h("div", { class: "row small" }, ico(arrow, "sm"), h("span", { title: t.peer_id || "" }, t.peer || "—"), h("span", { class: "tag" }, t.kind === "device" ? "end-to-end" : "gateway"))),
        h("td", { class: "prog-cell" }, h("div", { class: "pt" }, h("span", {}, t.state === "stored" && t.kind === "gateway" ? `Stored as ${t.stored_name}` : t.message), h("span", {}, `${pct}%`)), h("div", { class: "progress" }, bar)),
        h("td", {}, status),
        h("td", { class: "muted small" }, fmtClock(t.finished_ms || t.started_ms)),
      ),
    );
  }
}

async function answerOffer(id, accept, dir) {
  try {
    await call("answer_offer", { id, accept, dir: dir || null });
  } catch (e) {
    toast("Could not answer", e.message, "error");
  }
}

async function onOffer(o) {
  toast(`${o.from_name} wants to send you a file`, `${o.name} · ${fmtBytes(o.size)}`, "info", 8000);
  const choice = await modal({
    title: `${o.from_name} wants to send you a file`,
    text: `${o.name} (${fmtBytes(o.size)})`,
    iconName: "download",
    tone: "info",
    body: h("div", { class: "stack small" },
      h("dl", { class: "dl" }, h("dt", {}, "From device"), h("dd", {}, o.from_name), h("dt", {}, "Device peer ID"), h("dd", { class: "mono" }, groupId(o.from_peer)), h("dt", {}, "Saved to"), h("dd", { class: "mono" }, `${S.app.receive_dir}\\${o.from_peer}`)),
      h("div", { class: "muted" }, "The file travels end to end encrypted between your devices. Its signature and integrity are checked before it is saved, and programs are refused.")),
    actions: [
      { label: "Decline", kind: "ghost", value: "no" },
      { label: "Save to…", value: "pick" },
      { label: "Accept", kind: "primary", value: "yes" },
    ],
  });
  if (choice === "yes") answerOffer(o.id, true);
  else if (choice === "pick") {
    const d = await pickFile({ title: "Save the file in…", directory: true });
    if (d) answerOffer(o.id, true, d);
    else answerOffer(o.id, false);
  } else if (choice === "no") answerOffer(o.id, false);
  // closed without choosing: the offer stays in Files until answered or it expires
}

async function sendPaths(paths) {
  try {
    const ids = S.sendTo === "device"
      ? await call("send_to_device", { peer: S.recipient.peer, name: S.recipient.name, paths })
      : await call("send_files", { paths });
    toast(`Sending ${ids.length} file${ids.length === 1 ? "" : "s"}`, "You can keep working; progress is shown below.", "info");
  } catch (e) {
    toast("Nothing was sent", e.message, "error", 7000);
  }
}

function onDrop(e) {
  if (S.app?.stage !== "unlocked") return;
  const zone = document.getElementById("dropzone");
  if (e.type === "enter" || e.type === "over") {
    S.dragOver = true;
    zone?.classList.add("over");
  } else if (e.type === "leave") {
    S.dragOver = false;
    zone?.classList.remove("over");
  } else if (e.type === "drop") {
    S.dragOver = false;
    zone?.classList.remove("over");
    if (!hasService("ztop")) return toast("File transfer is not enabled", "Ask IT to grant the service.", "error");
    if (S.status?.state !== "connected") return toast("Not connected", "Files can be sent once the connection is protected.", "error");
    if (S.page !== "files") go("files");
    if (S.sendTo === "device" && !S.recipient) return toast("Choose a colleague first", "Pick the recipient device, then drop the files again.", "error");
    sendPaths(e.paths || []);
  }
}

// ----- Calls (VoQUIC) -----

const ROOM_ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789";
const b64url = (b) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const ROOM_CODE = /^([a-z0-9]{6,64})\.([A-Za-z0-9_-]{16,64})$/;

function newRoomCode() {
  const id = [...crypto.getRandomValues(new Uint8Array(10))].map((x) => ROOM_ALPHABET[x % ROOM_ALPHABET.length]).join("");
  return `${id}.${b64url(crypto.getRandomValues(new Uint8Array(32)))}`;
}
function recentRooms() {
  try { return JSON.parse(localStorage.getItem("zt:rooms") || "[]"); } catch { return []; }
}
function rememberRoom(code, mode, title) {
  const id = code.split(".")[0];
  const list = recentRooms().filter((r) => r.id !== id);
  const prev = recentRooms().find((r) => r.id === id);
  list.unshift({ id, code, mode, title: title || prev?.title || (mode === "call" ? "Call" : "Room"), at: Date.now() });
  localStorage.setItem("zt:rooms", JSON.stringify(list.slice(0, 12)));
}
function forgetRoom(id) {
  localStorage.setItem("zt:rooms", JSON.stringify(recentRooms().filter((r) => r.id !== id)));
  localStorage.removeItem(`vq:${id}`);
}
async function openRoom(code, mode, title) {
  try {
    await call("voq_open_window", { link: code, mode });
    rememberRoom(code, mode, title);
  } catch (e) {
    toast("Could not open the room", e.message, "danger");
  }
}
async function copyCode(code) {
  try { await navigator.clipboard.writeText(code); toast("Room code copied", "Share it over a channel you trust.", "success"); }
  catch { toast("Copy failed", code, "warning", 9000); }
}

function calls() {
  if (!hasService("voquic")) return banner("warning", "Calls are not enabled for this device", "Ask IT to grant the Calls (voquic) service to this device.");
  const s = S.status || {};
  const offline = s.state !== "connected";
  const start = (mode) => async () => {
    const code = newRoomCode();
    await openRoom(code, mode, mode === "call" ? "Call" : "Room");
    copyCode(code);
  };
  const newRoom = h("button", { class: "btn primary", icon: "users" }, "New room");
  newRoom.addEventListener("click", start("room"));
  const newCall = h("button", { class: "btn", icon: "phone" }, "Start a call");
  newCall.addEventListener("click", start("call"));

  const input = h("input", { class: "input mono", placeholder: "room code, e.g. k3x9…f2.Qm…", spellcheck: "false", autocomplete: "off" });
  const asCall = h("input", { type: "checkbox" });
  const joinBtn = h("button", { class: "btn primary", icon: "link" }, "Join");
  const doJoin = () => {
    const code = input.value.trim().replace(/^.*#/, "");
    if (!ROOM_CODE.test(code)) { toast("That is not a room code", "A room code looks like abcd1234.SECRET", "warning"); return; }
    openRoom(code, asCall.checked ? "call" : "room");
    input.value = "";
  };
  joinBtn.addEventListener("click", doJoin);
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") doJoin(); });

  const recents = recentRooms();
  const recentCard = h("div", { class: "card" }, h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Recent rooms"), h("div", { class: "sub" }, "Chat history stays on this device until you leave a room"))));
  if (!recents.length) recentCard.append(empty("phone", "No rooms yet", "Create a room or join one with a code from a colleague."));
  else recentCard.append(h("div", { class: "list" }, recents.map((r) => {
    const open = h("button", { class: "btn sm", icon: r.mode === "call" ? "phone" : "users" }, "Open");
    open.addEventListener("click", () => openRoom(r.code, r.mode));
    const cp = h("button", { class: "btn sm", icon: "copy", title: "Copy room code" });
    cp.addEventListener("click", () => copyCode(r.code));
    const del = h("button", { class: "btn sm", icon: "x", title: "Forget this room on this device" });
    del.addEventListener("click", () => { forgetRoom(r.id); render(); });
    return h("div", { class: "list-item" }, h("div", { class: "ico info" }, ico(r.mode === "call" ? "phone" : "users")), h("div", { class: "txt" }, h("div", { class: "main-t" }, `${r.title} · ${r.id}`), h("div", { class: "sub-t" }, `Last opened ${fmtAgo(r.at)}`)), h("div", { class: "meta row" }, open, cp, del));
  })));

  return [
    offline ? banner("info", "Waiting for the gateway connection", "Rooms open now and connect as soon as the client is online.") : null,
    h("div", { class: "grid cols-2" },
      h("div", { class: "card" },
        h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Start"), h("div", { class: "sub" }, "A new private room with its own secret code"))),
        h("div", { class: "card-body stack" },
          h("div", { class: "row" }, newRoom, newCall),
          h("div", { class: "small muted" }, "The room code is copied for you. Send it to colleagues over a channel you trust; only enrolled devices that have it can join."))),
      h("div", { class: "card" },
        h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Join with a code"), h("div", { class: "sub" }, "Paste the room code a colleague sent you"))),
        h("div", { class: "card-body stack" },
          h("div", { class: "row" }, input, joinBtn),
          h("label", { class: "row small muted" }, asCall, "Open as a call only (no chat or files on screen)")))),
    recentCard,
    h("div", { class: "card" },
      h("div", { class: "card-header" }, h("h3", {}, "How calls are protected")),
      h("div", { class: "card-body" }, h("ul", { class: "steps-list" },
        h("li", {}, "Voice, chat and files are end-to-end encrypted (AES-256-GCM). The gateway relays them without being able to read them."),
        h("li", {}, "Every member is an enrolled device. Names come from the device identity the gateway verified, and every message is signed with ML-DSA-87 + Ed25519."),
        h("li", {}, "Private messages, 1:1 calls and files use a key agreed with ML-KEM-1024 + X25519 between the two devices only."),
        h("li", {}, "Voice travels as QUIC datagrams inside your post-quantum session, with forward error correction and congestion control built for weak networks."),
        h("li", {}, "If a device is revoked it leaves every room at once, and the others delete its keys and messages.")))),
  ];
}

// ----- Activity -----

// ----- Messages -----

async function messages() {
  let r;
  try {
    r = await call("messages_list");
  } catch (e) {
    return banner("danger", "Messages are not available", e.message);
  }
  S.unread = r.unread;
  paintBadges();
  const items = r.items.filter((i) => S.msgFilter === "all" || (S.msgFilter === "notices" ? i.kind === "notice" : i.kind !== "notice"));
  const seg = h("div", { class: "segmented" });
  for (const [k, label] of [["all", "All"], ["notices", "Notices"], ["messages", "Messages"]]) {
    const b = h("button", { class: S.msgFilter === k ? "active" : "" }, label);
    b.addEventListener("click", () => { S.msgFilter = k; render(); });
    seg.append(b);
  }
  const sevTone = { info: "", warning: "warning", critical: "danger" };
  const statusPill = { sent: pill("Sent", ""), delivered: pill("Delivered", "success"), read: pill("Read", "success") };
  const unseen = [];
  const rows = items.map((i) => {
    const isNew = i.kind !== "out" && !i.read;
    if (isNew) unseen.push(i.id);
    if (i.kind === "notice") {
      const ackBtn = i.require_ack && !i.acknowledged ? h("button", { class: "btn sm primary", icon: "check", iconClass: "sm" }, "Confirm I have read this") : null;
      ackBtn?.addEventListener("click", async () => {
        busy(ackBtn, true, "Confirming…");
        try {
          await call("notice_ack", { id: i.id });
          toast("Confirmed", "Your organisation can see that you read this notice.", "success");
          render();
        } catch (e) {
          toast("Not confirmed", e.message, "error");
          busy(ackBtn, false);
        }
      });
      return h(
        "div",
        { class: `msg notice ${i.severity}` },
        h("div", { class: "msg-head" }, ico("bell"), h("b", {}, i.title), pill(i.severity, sevTone[i.severity]), isNew ? pill("New", "info") : null, h("span", { class: "grow" }), h("span", { class: "muted small" }, `${i.name} · ${fmtTime(i.at_ms)}`)),
        h("div", { class: "msg-body" }, i.text),
        h("div", { class: "msg-foot" }, h("span", { class: "small muted" }, "Signed by your organisation's gateway; signature verified"), h("span", { class: "grow" }), i.require_ack ? (i.acknowledged ? pill("Confirmed", "success") : ackBtn) : null),
      );
    }
    const out = i.kind === "out";
    const reply = out ? null : h("button", { class: "btn sm ghost", icon: "message", iconClass: "sm" }, "Reply");
    reply?.addEventListener("click", () => { S.msgTo = i.peer; render(); });
    return h(
      "div",
      { class: `msg ${out ? "out" : "in"}` },
      h("div", { class: "msg-head" }, ico(out ? "send" : "message"), h("b", {}, out ? `To ${i.name}` : i.name), isNew ? pill("New", "info") : null, h("span", { class: "grow" }), h("span", { class: "muted small" }, fmtTime(i.at_ms))),
      h("div", { class: "msg-body" }, i.text),
      h("div", { class: "msg-foot" }, h("span", { class: "small muted" }, out ? "Encrypted on this computer for the recipient's device only" : "Sender's signature verified; decrypted on this computer"), h("span", { class: "grow" }), out ? statusPill[i.status] || null : reply),
    );
  });
  const list = h(
    "div",
    { class: "card" },
    h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Inbox"), h("div", { class: "sub" }, `${r.unread} unread`)), seg),
    h("div", { class: "card-body stack" }, rows.length ? rows : empty("message", "Nothing here yet", "Notices from your organisation and messages from colleagues appear here.")),
  );
  // Opening the page reads what it shows (senders get a signed read receipt).
  if (unseen.length) {
    setTimeout(() => Promise.all(unseen.map((id) => call("message_read", { id }).catch(() => {}))).then(refreshUnread), 1500);
  }
  return h("div", { class: "msg-grid" }, list, await composer(r));
}

async function composer(r) {
  const card = h("div", { class: "card" }, h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "New message"), h("div", { class: "sub" }, "End-to-end encrypted: only the recipient's computer can read it"))));
  if (!r.online) return (card.append(h("div", { class: "card-body" }, banner("info", null, "Not connected. You can read your messages; sending needs the connection."))), card);
  if (!r.can_message) return (card.append(h("div", { class: "card-body" }, banner("info", null, "Messages between people are not enabled for this device. You still receive notices from your organisation."))), card);
  let people = [];
  try {
    people = await call("message_people");
  } catch (e) {
    card.append(h("div", { class: "card-body" }, banner("danger", null, e.message)));
    return card;
  }
  const sel = h("select", { class: "input" }, h("option", { value: "" }, people.length ? "Choose a colleague" : "Nobody else can receive messages yet"), people.map((p) => h("option", { value: p.peer, disabled: !p.reachable, selected: p.peer === S.msgTo }, `${p.name}${p.online ? " (online)" : ""}${p.reachable ? "" : " (not set up yet)"}`)));
  sel.addEventListener("change", () => (S.msgTo = sel.value));
  const text = h("textarea", { class: "input", rows: 6, maxlength: 20000, placeholder: "Write your message" });
  const send = h("button", { class: "btn primary", icon: "send" }, "Encrypt and send");
  send.addEventListener("click", async () => {
    if (!sel.value) return toast("Choose a recipient", "", "error");
    if (!text.value.trim()) return toast("Write a message", "", "error");
    busy(send, true, "Encrypting…");
    try {
      const item = await call("message_send", { to: sel.value, text: text.value });
      text.value = "";
      toast(`Sent to ${item.name}`, "They receive it now if they are online, otherwise when they connect.", "success");
      render();
    } catch (e) {
      toast("Not sent", e.message, "error", 9000);
    } finally {
      busy(send, false);
    }
  });
  card.append(h("div", { class: "card-body stack" }, field("To", sel), field("Message", text), h("div", { class: "row" }, h("span", { class: "small muted" }, "ML-KEM-1024 + X25519 · AES-256-GCM · signed with your identity"), h("span", { style: "flex:1" }), send)));
  return card;
}

async function activity() {
  S.activity = await call("activity");
  const card = h("div", { class: "card" }, h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Recent activity"), h("div", { class: "sub" }, "Kept until the app is closed"))));
  if (!S.activity.length) {
    card.append(empty("list", "Nothing yet", "Connections, transfers and calls appear here."));
    return card;
  }
  card.append(
    h(
      "div",
      { class: "list" },
      S.activity.map((a) => h("div", { class: "list-item" }, h("div", { class: `ico ${a.tone}` }, ico(a.icon)), h("div", { class: "txt" }, h("div", { class: "main-t" }, a.title), h("div", { class: "sub-t" }, a.detail)), h("div", { class: "meta" }, fmtTime(a.time_ms)))),
    ),
  );
  return card;
}

// ----- Device -----

async function device() {
  const app = S.app;
  const dev = await call("device_info").catch(() => ({}));
  const st = S.status || {};
  const cap = app.capsule || {};
  const soon = cap.expires_ms && cap.expires_ms - Date.now() < 7 * 864e5;
  const open = h("button", { class: "btn", icon: "folderOpen" }, "Open profile folder");
  open.addEventListener("click", () => call("reveal", { path: app.profile }));
  const lockBtn = h("button", { class: "btn", icon: "lock" }, "Lock now");
  lockBtn.addEventListener("click", lockNow);
  const hw = h(
    "div",
    { class: "card" },
    h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Hardware key"), h("div", { class: "sub" }, "Binds your access to this computer"))),
    h(
      "div",
      { class: "card-body stack" },
      h(
        "dl",
        { class: "dl" },
        h("dt", {}, "Key"), h("dd", {}, dev.kind === "tpm" ? pill("TPM 2.0, cannot be exported", "success") : dev.kind === "software" ? pill("Software (lab mode)", "warning") : pill("None: enrol again", "danger")),
        h("dt", {}, "Proven on this connection"), h("dd", {}, st.state === "connected" ? (st.device_key && st.device_key !== "none" ? pill("Yes", "success") : pill("No", "danger")) : "—"),
        h("dt", {}, "Matches the capsule"), h("dd", {}, cap.device_sha256 ? (cap.device_sha256 === dev.fingerprint ? pill("Yes", "success") : pill("No", "danger")) : h("span", { class: "muted" }, "Capsule from an older version")),
      ),
      dev.fingerprint ? h("div", {}, h("div", { class: "small muted", style: "font-weight:600;margin-bottom:6px" }, "Device key SHA-256"), h("div", { class: "fingerprint" }, groupId(dev.fingerprint))) : null,
      h("p", { class: "small muted" }, "A copy of this profile on another computer cannot connect: the gateway asks for a fresh signature from this computer's TPM on every connection."),
    ),
  );
  return [
    soon ? banner("warning", "Enrollment expires soon", `Access for this device ends on ${fmtDate(cap.expires_ms)}. Ask IT to renew it.`) : null,
    hw,
    h(
      "div",
      { class: "grid cols-2" },
      h(
        "div",
        { class: "card" },
        h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "This device"), h("div", { class: "sub" }, "Identity created on this computer"))),
        h("div", { class: "card-body stack" }, h("dl", { class: "dl" }, h("dt", {}, "Device name"), h("dd", {}, app.name), h("dt", {}, "Profile"), h("dd", { class: "mono" }, app.profile), h("dt", {}, "Identity keys"), h("dd", {}, "ML-DSA-87 + Ed25519, passphrase-encrypted")), h("div", {}, h("div", { class: "small muted", style: "font-weight:600;margin-bottom:6px" }, "Device peer ID"), h("div", { class: "fingerprint" }, groupId(app.peer_id)))),
        h("div", { class: "card-footer" }, open, h("span", { style: "flex:1" }), lockBtn),
      ),
      h(
        "div",
        { class: "card" },
        h("div", { class: "card-header" }, h("div", {}, h("h3", {}, "Enrollment"), h("div", { class: "sub" }, "Issued and signed by your gateway"))),
        h("div", { class: "card-body stack" }, h("dl", { class: "dl" }, h("dt", {}, "Gateway"), h("dd", {}, cap.gateway), h("dt", {}, "Addresses"), h("dd", {}, (cap.addresses || [cap.address]).map((a) => h("div", { class: "mono" }, a))), h("dt", {}, "Connected via"), h("dd", { class: "mono" }, st.state === "connected" ? st.address : "—"), h("dt", {}, "Access"), h("dd", {}, (cap.services || []).map((s) => h("span", { class: "tag" }, SVC_LABEL[s] || s))), h("dt", {}, "Issued"), h("dd", {}, fmtDate(cap.issued_ms)), h("dt", {}, "Valid until"), h("dd", { style: soon ? "color:var(--warning);font-weight:650" : "" }, fmtDate(cap.expires_ms))), h("div", {}, h("div", { class: "small muted", style: "font-weight:600;margin-bottom:6px" }, "Gateway peer ID"), h("div", { class: "fingerprint" }, groupId(cap.gateway_peer_id)))),
      ),
    ),
  ];
}

// Keep "connected for" and similar counters fresh.
setInterval(() => {
  if (S.app?.stage === "unlocked" && S.page === "home" && !document.querySelector(".modal-backdrop")) render();
}, 5000);

boot();
