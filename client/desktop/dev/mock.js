// Design-review harness only (not shipped): simulates the native backend.
(() => {
  const q = new URLSearchParams(location.search);
  const screen = q.get("screen") || "home";
  const now = Date.now();
  const listeners = {};
  const capsule = {
    gateway: "gw-1.bank.internal", address: "gw-1.bank.internal:7443", gateway_peer_id: "zt1af9b974aaba38528d3065fb2d1766f0539bd1c33",
    services: ["ztop", "voquic", "messages"], issued_ms: now - 21 * 864e5, expires_ms: now + 9 * 864e5, require_pq_tls: true,
    addresses: ["10.0.4.20:7443", "gw-1.example.org:7443"], device_sha256: "4f1c9a0b7e22d5aa31c8e0f9b6d2471a5e3c90bb18f74d2c6a0e5b9d3f81c7a2",
  };
  const stage = { setup: "setup", enroll: "enroll", confirm: "enroll", locked: "locked" }[screen] || "unlocked";
  const app = { stage, profile: "C:\\Users\\a.sharma\\AppData\\Roaming\\Latticeway\\Client", name: "teller-014-01", peer_id: "zt14041f119f4295ce259f84a5759c50275b0693d91", capsule: stage === "enroll" ? null : capsule };
  const reconnecting = screen === "reconnecting";
  const status = {
    state: reconnecting ? "reconnecting" : "connected", gateway: capsule.gateway, gateway_peer_id: capsule.gateway_peer_id, address: "10.0.4.20:7443",
    session: "251128ed4e326c986e94e363009cd950", connected_since_ms: reconnecting ? null : now - 3725000, rtt_ms: reconnecting ? null : 0.84, trust: 86.5,
    attempt: reconnecting ? 3 : 0, retry_in_secs: reconnecting ? 4 : null, error: reconnecting ? "connection closed: timed out" : null,
    device_key: "tpm", messaging: "ready",
  };
  const transfers = [
    { id: 5, name: "loan-application-88213.pdf", path: "C:\\Users\\a.sharma\\Documents\\loan-application-88213.pdf", size: 18_452_112, done: 11_200_000, state: "sending", message: "Encrypting and sending", stored_name: "", started_ms: now - 4000, finished_ms: null },
    { id: 4, name: "kyc-scan-front.jpg", path: "", size: 2_311_092, done: 0, state: "queued", message: "Waiting", stored_name: "", started_ms: now - 2000, finished_ms: null },
    { id: 3, name: "daily-cash-report.xlsx", path: "", size: 482_112, done: 482_112, state: "stored", message: "Delivered, receipt verified", stored_name: "daily-cash-report.xlsx", started_ms: now - 60000, finished_ms: now - 58000 },
    { id: 2, name: "setup-tool.exe", path: "", size: 1_204_224, done: 0, state: "rejected", message: "policy violation: file name rejected: file type not allowed", stored_name: "", started_ms: now - 90000, finished_ms: now - 89500 },
    { id: 1, name: "branch-014-reconciliation.csv", path: "", size: 9_821_440, done: 9_821_440, state: "stored", message: "Delivered, receipt verified", stored_name: "branch-014-reconciliation (1).csv", started_ms: now - 300000, finished_ms: now - 296000 },
  ];
  const act = (m, tone, icon, title, detail) => ({ time_ms: now - m * 60000, tone, icon, title, detail });
  const activity = [
    act(0.2, "success", "fileCheck", "daily-cash-report.xlsx delivered", "Stored as daily-cash-report.xlsx; signed receipt verified"),
    act(1.5, "danger", "fileX", "setup-tool.exe rejected", "policy violation: file name rejected: file type not allowed"),
    act(5, "success", "fileCheck", "branch-014-reconciliation.csv delivered", "Stored as branch-014-reconciliation (1).csv; signed receipt verified"),
    act(62, "success", "link", "Connected to gw-1.bank.internal", "Post-quantum session 251128ed4e32"),
    act(63, "warning", "wifiOff", "Connection lost", "connection closed: timed out"),
    act(240, "success", "link", "Connected to gw-1.bank.internal", "Post-quantum session 9a01bb4c2e10"),
  ];
  const inbox = [
    { id: "n1".padEnd(32, "0"), kind: "notice", peer: "", name: "IT department", title: "Planned maintenance tonight", text: "The gateway restarts at 22:00 for about five minutes. Save your work before then.", severity: "warning", require_ack: true, at_ms: now - 50 * 60000, read: false, acknowledged: false, status: "" },
    { id: "m2".padEnd(32, "0"), kind: "in", peer: "zt17c1e0bd3aa91f8e2c4d00123456789abcdef0123", name: "treasury-ws-03", title: "", text: "The FX rates file is on its way to your device. Please confirm the totals before 16:00.", severity: "", require_ack: false, at_ms: now - 12 * 60000, read: false, acknowledged: false, status: "received" },
    { id: "m1".padEnd(32, "0"), kind: "out", peer: "zt17c1e0bd3aa91f8e2c4d00123456789abcdef0123", name: "treasury-ws-03", title: "", text: "Branch 014 reconciliation is done; sending it to the gateway now.", severity: "", require_ack: false, at_ms: now - 30 * 60000, read: true, acknowledged: false, status: "read" },
  ];
  const handlers = {
    messages_list: () => ({ items: inbox, unread: inbox.filter((i) => i.kind !== "out" && !i.read).length, online: true, can_message: true }),
    message_people: () => [
      { peer: "zt17c1e0bd3aa91f8e2c4d00123456789abcdef0123", name: "treasury-ws-03", online: true, reachable: true },
      { peer: "zt1b2f9e117c3d84a6e09ab0123456789abcdef0123", name: "batch-recon-01", online: false, reachable: true },
    ],
    message_send: ({ to, text }) => ({ id: "x".padEnd(32, "0"), kind: "out", peer: to, name: "treasury-ws-03", text, at_ms: Date.now(), status: "sent" }),
    message_read: ({ id }) => { const i = inbox.find((x) => x.id === id); if (i) i.read = true; },
    notice_ack: ({ id }) => { const i = inbox.find((x) => x.id === id); if (i) i.acknowledged = i.read = true; },
    device_info: () => ({ tpm_ok: true, tpm_error: null, kind: "tpm", fingerprint: capsule.device_sha256 }),
    enrol_with_key: () => capsule,
    app_state: () => app,
    status: () => status,
    unlock: () => status,
    transfers: () => transfers,
    activity: () => activity,
    inspect_capsule: () => capsule,
  };
  window.__TAURI__ = {
    core: { invoke: async (cmd, args) => { if (!handlers[cmd]) throw `mock: ${cmd}`; return handlers[cmd](args || {}); } },
    dialog: { open: async () => "C:\\Users\\a.sharma\\Downloads\\teller-014-01-capsule.json", save: async () => null },
    event: { listen: async (name, fn) => { listeners[name] = (payload) => fn({ payload }); return () => {}; } },
    webview: { getCurrentWebview: () => ({ onDragDropEvent: async () => () => {} }) },
  };
  window.addEventListener("load", () => {
    setTimeout(() => {
      if (stage === "unlocked" && listeners.status) {
        const rtts = [0.91, 0.84, 1.02, 0.77, 0.81, 0.95, 0.88, 0.79, 1.12, 0.86, 0.83, 0.9, 0.84, 0.8, 0.93, 0.87, 0.82, 0.84];
        if (!reconnecting) for (const r of rtts) listeners.status({ ...status, rtt_ms: r });
        else listeners.status(status);
      }
      const nav = { files: "files", messages: "messages", calls: "calls", activity: "activity", device: "device" }[screen];
      if (nav) document.querySelector(`.nav-item[data-page="${nav}"]`)?.click();
      if (screen === "confirm") setTimeout(() => document.querySelector(".btn.primary.lg")?.click(), 100);
    }, 150);
  });
})();
