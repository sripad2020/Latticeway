// VoQUIC transport inside the Latticeway Client.
//
// Same interface the room engine always used (control messages, voice
// datagrams, one stream per file transfer), but carried by the device's
// post-quantum Latticeway session instead of a browser WebTransport:
//   control  -> a ZTSL-protected VoQUIC stream to the gateway
//   voice    -> QUIC datagrams with the ZTSL-D inner layer (never retransmitted)
//   files    -> one lower-priority ZTSL stream per transfer, flow-controlled
// If the gateway connection drops, the client reconnects and this transport
// resumes the same seat with its token, usually within a second.
const te = new TextEncoder(), td = new TextDecoder();
const TAURI = window.__TAURI__;
const invoke = TAURI.core.invoke;

// frame kinds on the room channel (see client/desktop/src/voquic.rs)
const K_CONTROL = 0, K_DATAGRAM = 1, K_PIPE_OPEN = 2, K_PIPE_DATA = 3, K_PIPE_END = 4, K_PIPE_RESET = 5, K_CLOSED = 6;
// reasons after which this seat must not reconnect by itself
const FINAL = /left|resumed elsewhere|revoked|not authorised|disabled/;
const PIPE_HWM = 4 << 20;

const u32 = (b, o) => new DataView(b.buffer, b.byteOffset + o, 4).getUint32(0);

export class Transport extends EventTarget {
  constructor({ roomId, auth, name, token }) {
    super();
    Object.assign(this, { roomId, auth, name, token });
    this.state = "idle";
    this.outbox = [];
    this.rtt = null;
    this.left = false;
    this.downSince = null;
    this.connects = 0;
    this.maxDatagram = 1100;
    this.handle = null;
    this.gen = 0;
    this.pipes = new Map();
  }

  emit(type, detail) { this.dispatchEvent(new CustomEvent(type, { detail })); }
  setState(s) { if (this.state !== s) { this.state = s; this.emit("state", s); } }

  async start() {
    addEventListener("online", () => this.emit("netchange", "online"));
    addEventListener("offline", () => this.emit("netchange", "offline"));
    navigator.connection?.addEventListener?.("change", () =>
      this.emit("netchange", navigator.connection.effectiveType || navigator.connection.type || "changed"));
    // The app tells every window when its gateway connection drops and returns.
    TAURI.event.listen("status", e => {
      const s = e.payload;
      if (s?.state === "reconnecting" && this.welcomed) this.emit("log", { level: "warn", text: "gateway connection lost · the client is reconnecting" });
    }).catch(() => {});
    setInterval(() => this.ping(), 1000);
    await this.connectLoop();
  }

  async connectLoop() {
    let delay = 0;
    while (!this.left) {
      if (delay) await new Promise(r => setTimeout(r, delay));
      try { await this.connectOnce(); return; }
      catch (e) {
        const msg = String(e?.message || e);
        this.emit("log", { level: "warn", text: `connect failed: ${msg}` });
        if (FINAL.test(msg) || /locked/.test(msg)) { this.left = true; this.setState("failed"); this.emit("fatal", new Error(msg)); return; }
        delay = Math.min(2000, (delay || 150) * 2);
        if (this.connects === 0 && delay >= 2000 && !/Not connected/.test(msg)) { this.setState("failed"); this.emit("fatal", new Error(msg)); return; }
      }
    }
  }

  async connectOnce() {
    this.setState(this.connects ? "reconnecting" : "connecting");
    const gen = ++this.gen;
    const ch = new TAURI.core.Channel();
    ch.onmessage = buf => this.onFrame(gen, new Uint8Array(buf));
    const r = await invoke("voq_connect", { channel: ch });
    if (gen !== this.gen) { invoke("voq_close", { handle: r.handle }).catch(() => {}); return; }
    this.handle = r.handle;
    this.maxDatagram = r.maxDatagram || 1100;
    this.gateway = r.gateway;
    this.connects++;
    this.welcomed = false;
    this.write({ t: "hello", room: this.roomId, auth: this.auth, name: this.name, token: this.token });
  }

  onFrame(gen, b) {
    if (gen !== this.gen || !b.length) return;
    switch (b[0]) {
      case K_CONTROL: {
        let msg; try { msg = JSON.parse(td.decode(b.subarray(1))); } catch { return; }
        this.onControl(msg);
        break;
      }
      case K_DATAGRAM: this.emit("datagram", b.subarray(1)); break;
      case K_PIPE_OPEN: this.pipeOpen(u32(b, 1), td.decode(b.subarray(5))); break;
      case K_PIPE_DATA: this.pipes.get(u32(b, 1))?.data(b.slice(5)); break;
      case K_PIPE_END: this.pipes.get(u32(b, 1))?.end(); break;
      case K_PIPE_RESET: this.pipes.get(u32(b, 1))?.reset(); break;
      case K_CLOSED: this.lost(gen, td.decode(b.subarray(1))); break;
    }
  }

  // Incoming file pipe: the engine reads "<json header>\n<bytes...>" from a
  // ReadableStream. Credit returns to the gateway as the engine consumes, so
  // at most a few MB are ever buffered here.
  pipeOpen(id, headerJson) {
    const handle = this.handle;
    let ctrl, owed = 0;
    const credit = () => {
      if (owed > 0) { const n = owed; owed = 0; invoke("voq_pipe_credit", { handle, id, bytes: n }).catch(() => {}); }
    };
    const readable = new ReadableStream({
      start(c) { ctrl = c; c.enqueue(te.encode(headerJson + "\n")); },
      pull() { credit(); },
      cancel: () => { this.pipes.delete(id); },
    }, new ByteLengthQueuingStrategy({ highWaterMark: PIPE_HWM }));
    this.pipes.set(id, {
      data: d => { try { ctrl.enqueue(d); owed += d.length; if (ctrl.desiredSize > 0) credit(); } catch { /* cancelled */ } },
      end: () => { this.pipes.delete(id); try { ctrl.close(); } catch {} },
      reset: () => { this.pipes.delete(id); try { ctrl.error(new Error("transfer interrupted")); } catch {} },
    });
    this.emit("uni", readable);
  }

  lost(gen, why) {
    if (gen !== this.gen || this.left) return;
    this.gen++;
    for (const p of this.pipes.values()) p.reset();
    this.pipes.clear();
    if (this.handle != null) invoke("voq_close", { handle: this.handle }).catch(() => {});
    this.handle = null; this.welcomed = false;
    if (FINAL.test(why)) {
      this.left = true;
      this.setState("failed");
      this.emit("fatal", new Error(why));
      return;
    }
    this.downSince = performance.now();
    this.emit("log", { level: "warn", text: `connection lost (${why}) · resuming…` });
    this.setState("reconnecting");
    this.connectLoop();
  }

  write(msg) {
    if (this.handle == null) return;
    invoke("voq_send", { handle: this.handle, msg: JSON.stringify(msg) }).catch(() => {});
  }

  send(msg) {
    if (this.welcomed) this.write(msg);
    else if (this.outbox.length < 1000) this.outbox.push(msg);
  }

  onControl(msg) {
    if (msg.t === "pong") {
      if (typeof msg.c === "number") this.rtt = performance.now() - msg.c;
      return;
    }
    if (msg.t === "welcome") {
      this.welcomed = true;
      this.token = msg.you.token;
      const downtime = this.downSince ? performance.now() - this.downSince : null;
      this.downSince = null;
      this.setState("online");
      const queued = this.outbox.splice(0);
      queued.forEach(m => this.write(m));
      this.emit("welcome", { ...msg, downtime });
      return;
    }
    if (msg.t === "closed") {
      // The gateway ended this seat; the stream end that follows is handled by lost().
      if (FINAL.test(msg.reason || "")) this.finalReason = msg.reason;
      return;
    }
    if (msg.t === "error" && !this.welcomed) {
      this.left = true;
      this.setState("failed");
      this.emit("fatal", new Error(msg.reason));
      if (this.handle != null) invoke("voq_close", { handle: this.handle }).catch(() => {});
      return;
    }
    this.emit("control", msg);
  }

  sendDatagram(bytes) {
    if (this.handle == null || !this.welcomed) return false;
    // Raw body: no JSON or base64 on the voice path. The result is not awaited;
    // the app drops stale voice itself when the path is congested.
    invoke("voq_dgram", bytes, { headers: { "x-h": String(this.handle) } }).catch(() => {});
    return true;
  }

  // Outgoing file pipe. The engine writes "<json header>\n" then data frames.
  async openUni() {
    if (this.handle == null || !this.welcomed) throw new Error("offline");
    const handle = this.handle;
    let id = null, head = new Uint8Array(0);
    return new WritableStream({
      async write(chunk) {
        let data = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
        if (id === null) {
          const all = new Uint8Array(head.length + data.length); all.set(head); all.set(data, head.length);
          const nl = all.indexOf(10);
          if (nl < 0) { head = all; return; }
          const header = JSON.parse(td.decode(all.subarray(0, nl)));
          id = await invoke("voq_pipe_open", { handle, header });
          data = all.subarray(nl + 1);
          if (!data.length) return;
        }
        await invoke("voq_pipe_write", data, { headers: { "x-p": String(id) } });
      },
      async close() { if (id !== null) await invoke("voq_pipe_end", { id }); },
      async abort() { if (id !== null) await invoke("voq_pipe_reset", { id }).catch(() => {}); },
    });
  }

  ping() {
    if (this.welcomed) this.write({ t: "ping", c: performance.now() });
  }

  async stats() {
    if (this.handle == null) return null;
    try { return await invoke("voq_stats", { handle: this.handle }); } catch { return null; }
  }

  leave() {
    this.left = true;
    if (this.welcomed) this.write({ t: "leave" });
    const h = this.handle;
    setTimeout(() => { if (h != null) invoke("voq_close", { handle: h }).catch(() => {}); }, 300);
  }
}
