// Design-review harness only (not shipped): simulates the native backend so
// the real console code can be rendered in a normal browser.
(() => {
  const q = new URLSearchParams(location.search);
  const screen = q.get("screen") || "overview";
  const now = Date.now();
  const min = 60000;
  const peer = (s) => "zt1" + (s + "0123456789abcdef0123456789abcdef01234567").slice(0, 40);
  const gw = {
    name: "gw-1.example.internal", listen: "0.0.0.0:7443", public_addr: "gw-1.example.internal:7443",
    peer_id: "zt1af9b974aaba38528d3065fb2d1766f0539bd1c33", fingerprint: "0cb9e2d568835fa27b54221bc13e6dc22ca5bd250e39ebbe6b8e2fca8c161260",
    require_pq_tls: true, dir: "D:\\Latticeway\\gateway",
  };
  const clients = [
    { peer_id: peer("4041f119f4295ce259f8"), name: "teller-014-01", services: ["ztop"], enrolled_ms: now - 21 * 864e5, expires_ms: now + 9 * 864e5, status: "active", device: "tpm", device_sha256: "4f1c9a0b7e22d5aa31c8e0f9b6d2471a5e3c90bb18f74d2c6a0e5b9d3f81c7a2" },
    { peer_id: peer("7c1e0bd3aa91f8e2c4d0"), name: "ops-ws-03", services: ["ztop", "voquic", "messages"], device: "tpm", enrolled_ms: now - 40 * 864e5, expires_ms: now + 4 * 864e5, status: "active" },
    { peer_id: peer("b2f9e117c3d84a6e09ab"), name: "batch-recon-01", services: ["ztop", "messages"], device: "tpm", enrolled_ms: now - 12 * 864e5, expires_ms: now + 18 * 864e5, status: "active" },
    { peer_id: peer("e5a3c94d1f27b6080e3c"), name: "atm-mgmt-02", services: ["voquic"], device: "none", enrolled_ms: now - 5 * 864e5, expires_ms: now + 25 * 864e5, status: "active" },
    { peer_id: peer("19d7aa0c5e3f62b8d471"), name: "ops-laptop-17", services: ["ztop", "voquic"], enrolled_ms: now - 60 * 864e5, expires_ms: now + 2 * 864e5, status: "revoked", reason: "Device reported lost" },
    { peer_id: peer("a8c2e6f041b97d3e5f20"), name: "audit-ws-01", services: ["ztop"], enrolled_ms: now - 95 * 864e5, expires_ms: now - 3 * 864e5, status: "expired" },
  ];
  const sessions = [
    { session: "a1", peer_id: clients[0].peer_id, name: "teller-014-01", remote: "10.14.2.31:52811", since_ms: now - 142 * min, trust: 92.5, decision: "allow", streams: 214, device: "tpm" },
    { session: "a2", peer_id: clients[1].peer_id, name: "ops-ws-03", remote: "81.2.69.160:61002", since_ms: now - 47 * min, trust: 86, decision: "allow", streams: 1290, device: "tpm" },
    { session: "a3", peer_id: clients[2].peer_id, name: "batch-recon-01", remote: "10.9.0.12:50133", since_ms: now - 9 * min, trust: 80.5, decision: "allow", streams: 36, device: "tpm" },
    { session: "a4", peer_id: clients[3].peer_id, name: "atm-mgmt-02", remote: "172.20.4.9:49920", since_ms: now - 3 * min, trust: 58, decision: "degraded", streams: 12, device: "pending" },
  ];
  const ev = (mAgo, event, data) => ({ seq: 0, time_ms: now - mAgo * min, event, data });
  const auditRows = [
    ev(0.4, "session_open", { peer_id: clients[3].peer_id, name: "atm-mgmt-02", remote: "172.20.4.9:49920", session: "e1f0" }),
    ev(1.2, "peer_transfer_refused", { peer_id: clients[3].peer_id, from_peer: clients[3].peer_id, name: "payload.exe", size: 81920, reason: "file name rejected: file type not allowed" }),
    ev(2.0, "trust_event", { peer_id: clients[3].peer_id, event: "NetworkChanged", trust: 58 }),
    ev(4.5, "file_transfer", { peer_id: clients[2].peer_id, name: "recon-2026-12-06.csv", size: 48213992, stored: "D:\\Latticeway\\gateway\\incoming\\...", rejected: null, sha384: "9f2c…" }),
    ev(6.1, "handshake_failed", { remote: "203.0.113.77:40112", reason: "authentication failed: client has been revoked" }),
    ev(9.0, "session_open", { peer_id: clients[2].peer_id, name: "batch-recon-01", remote: "10.9.0.12:50133" }),
    ev(15.0, "file_transfer", { peer_id: clients[0].peer_id, name: "invoice-4471.exe", size: 220144, rejected: "file type not allowed" }),
    ev(21.0, "peer_transfer", { peer_id: clients[1].peer_id, from_peer: clients[1].peer_id, to_peer: clients[0].peer_id, name: "quarterly-figures.xlsx", size: 2311092 }),
    ev(47.0, "session_open", { peer_id: clients[1].peer_id, name: "ops-ws-03", remote: "10.2.8.104:61002" }),
    ev(142.0, "session_open", { peer_id: clients[0].peer_id, name: "teller-014-01", remote: "10.14.2.31:52811" }),
    ev(150.0, "server_start", { name: gw.name, listen: "0.0.0.0:7443", require_pq_tls: true }),
  ].map((r, i, a) => ({ ...r, seq: 4800 + a.length - i }));
  const adminRows = [
    { seq: 12, time_ms: now - 26 * 60 * min, event: "client_revoked", data: { peer_id: clients[4].peer_id, reason: "Device reported lost" } },
    { seq: 11, time_ms: now - 5 * 1440 * min, event: "client_approved", data: { peer_id: clients[3].peer_id, name: "atm-mgmt-02", services: ["voquic"] } },
    { seq: 10, time_ms: now - 12 * 1440 * min, event: "client_approved", data: { peer_id: clients[2].peer_id, name: "batch-recon-01", services: ["ztop"] } },
  ];
  const status = {
    state: "running", name: gw.name, listen: "0.0.0.0:7443", started_ms: now - 150 * min, updated_ms: now, pid: 4120,
    metrics: { connections_active: 4, connections_total: 311, handshakes_failed: 3, streams_total: 9921, files_received: 1287, peer_transfers: 214, refused_busy: 0 },
    sessions,
  };
  const unlocked = !["welcome", "lock", "create"].includes(screen);
  const ctx = { config_path: screen === "welcome" || screen === "create" ? null : "D:\\Latticeway\\gateway\\server.toml", gateway: gw, unlocked, last_config: "D:\\Latticeway\\gateway\\server.toml", platform_service: true };
  const config = {
    _path: "D:\\Latticeway\\gateway\\server.toml", _dir: "D:\\Latticeway\\gateway",
    server: { name: gw.name, listen: "0.0.0.0:7443", public_addr: gw.public_addr, capsule_validity_days: 30 },
    security: { require_pq_tls: true, clock_skew_secs: 30, heartbeat_interval_secs: 10, heartbeat_max_missed: 3, rekey_after_frames: 1048576, rekey_after_secs: 600, kdf_iterations: 600000 },
    trust: { initial_score: 80, healthy_threshold: 70, revoke_threshold: 40, missed_heartbeat_penalty: 10, posture_failure_penalty: 40, network_change_penalty: 15, policy_violation_penalty: 30 },
    limits: { max_connections: 1024, max_concurrent_handshakes: 64, max_streams_per_connection: 256, max_frame_payload: 65536 },
    ztop: { enabled: true, incoming_dir: "incoming", max_file_size: 4294967296, block_executables: true, denied_extensions: ["exe", "dll", "scr", "bat", "cmd", "ps1", "vbs", "js", "msi"] },
  };
  const handlers = {
    get_context: () => ctx,
    gateway_status: () => ({ status, live: true, now_ms: now, service: q.get("svc") || "running", local_running: false, local_error: null }),
    list_clients: () => clients,
    read_audit: ({ which }) => (which === "admin" ? adminRows : auditRows),
    verify_audit: () => ({ gateway: { present: true, ok: true, records: 4811 }, admin: { present: true, ok: true, records: 12 } }),
    config_view: () => config,
    inspect_request: () => ({ name: "teller-021-04", peer_id: "zt13b9c02f7e1d48a56c0e9f2b7d41a3c8e6f9b1d27", created_ms: now - 18 * min, existing: null, device: "tpm", device_sha256: "9e0c2b7a41d3f58c6e1a0b9d7c3f2e4a5b6c7d8e9f0a1b2c3d4e5f60718293a4", policy_error: null }),
    portal_info: () => ({ enabled: true, listen: "0.0.0.0:8443", public_url: "https://enrol.example.org:8443", organisation: "Example Organisation", domains: ["example.org"], default_services: ["ztop", "messages"], mail_mode: "smtp", fingerprint: "7d2e41c09ab3f5e8d61c0b9a4e27f3d85c1a6b0e94d27c3f8a5b1e60d9c4f2a7", installer: true, installer_path: "D:\\Latticeway\\gateway\\portal\\Latticeway-Client-setup.exe", link_validity_hours: 72, outbox: "" }),
    portal_list: () => [
      { id: "3f9a0c11d2e4b5a6978877665544332a", name: "Priya Nair", email: "priya.nair@example.org", department: "Operations", ip: "81.2.69.160", created_ms: now - 22 * min, verified_ms: now - 20 * min, state: "pending", services: [] },
      { id: "8b77e0aa1c2d3e4f5061728394a5b6c7", name: "Tom Okafor", email: "tom.okafor@example.org", department: "Branch 014", ip: "10.14.2.40", created_ms: now - 95 * min, verified_ms: now - 93 * min, state: "pending", services: [] },
      { id: "c4d5e6f708192a3b4c5d6e7f80910a1b", name: "Lena Fischer", email: "lena.fischer@example.org", department: "Compliance", ip: "10.2.8.77", created_ms: now - 26 * 60 * min, state: "enrolled", decided_by: "administrator (console)", peer_id: clients[1].peer_id, enrolled_ms: now - 25 * 60 * min, services: ["ztop", "messages"] },
      { id: "0a1b2c3d4e5f60718293a4b5c6d7e8f9", name: "J. Smith", email: "jsmith@example.org", department: "", ip: "203.0.113.9", created_ms: now - 50 * 60 * min, state: "rejected", decided_by: "administrator (console)", reject_reason: "Not a current employee", services: [] },
    ],
    messages_status: () => ({
      enabled: true, user_messages: true, user_messages_waiting: 3, user_messages_24h: 41, mailboxes: 4, pending_import: [],
      notices: [
        { id: "a".repeat(32), title: "Planned maintenance tonight", body: "The gateway restarts at 22:00 for five minutes. Save your work.", from: "IT department", severity: "warning", require_ack: true, created_ms: now - 80 * min, devices: 4, delivered: 3, acknowledged: 2,
          targets: clients.slice(0, 4).map((c, i) => ({ peer: c.peer_id, name: c.name, delivered_ms: i < 3 ? now - 70 * min : null, acknowledged_ms: i < 2 ? now - 60 * min : null })) },
      ],
    }),
    addresses_get: () => ({ local: ["10.20.0.15:7443"], public: gw.public_addr, all: ["10.20.0.15:7443", gw.public_addr], listen: "0.0.0.0:7443" }),
    addresses_set: ({ local, public: p }) => ({ all: [...local, p] }),
    notice_send: () => ({ id: "b".repeat(32), devices: 4 }),
    unlock: () => ({ ...ctx, unlocked: true }),
    lock: () => ({ ...ctx, unlocked: false }),
  };
  window.__TAURI__ = {
    core: { invoke: async (cmd, args) => { if (!handlers[cmd]) throw `mock: ${cmd}`; return handlers[cmd](args || {}); } },
    dialog: { open: async () => "C:\\Users\\teller\\Downloads\\enrollment-request.json", save: async () => null },
    event: { listen: async () => () => {} },
    webview: { getCurrentWebview: () => ({ onDragDropEvent: async () => () => {} }) },
  };
  const nav = { sessions: "sessions", clients: "clients", enroll: "enroll", enroll2: "enroll", signups: "signups", notices: "notices", audit: "audit", service: "service", settings: "settings" }[screen];
  window.addEventListener("load", () => {
    setTimeout(() => {
      if (nav) document.querySelector(`.nav-item[data-page="${nav}"]`)?.click();
      if (screen === "enroll2") setTimeout(() => document.querySelector(".empty .btn")?.click(), 150);
      if (screen === "create") setTimeout(() => [...document.querySelectorAll(".choice")].pop()?.click(), 50);
      if (screen === "revoke") setTimeout(() => { document.querySelector('.nav-item[data-page="sessions"]').click(); setTimeout(() => document.querySelector(".btn.danger")?.click(), 200); }, 50);
    }, 120);
  });
})();
