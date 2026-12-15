// Resumable, end-to-end encrypted file transfer up to 10 GB between enrolled devices.
// Each transfer gets its own QUIC stream (lower priority than voice and chat).
// The receiver acknowledges chunks after they are safely on disk; the sender
// keeps at most WINDOW unacknowledged chunks in flight, so nothing — sender,
// server or receiver — ever buffers more than a few MB. After any interruption
// the transfer restarts from the first unacknowledged chunk, not from zero.
import * as C from "./crypto.js";

export const MAX_SIZE = 10 * 1024 ** 3;
const CHUNK = 256 * 1024;
const WINDOW = 32;            // 8 MB in flight
const WINDOW_CONGESTED = 4;   // 1 MB in flight while voice reports congestion
const ACK_EVERY = 4;
const te = new TextEncoder(), td = new TextDecoder();

function nonce(salt, idx) {
  const iv = new Uint8Array(12);
  iv.set(salt.subarray(0, 4));
  new DataView(iv.buffer).setBigUint64(4, BigInt(idx));
  return iv;
}

class Worker2 {
  constructor() {
    this.w = new Worker("js/file-worker.js");
    this.n = 0; this.wait = new Map();
    this.w.onmessage = e => { const p = this.wait.get(e.data.id); if (p) { this.wait.delete(e.data.id); e.data.ok ? p.res(e.data) : p.rej(new Error(e.data.error)); } };
  }
  call(msg, transfer) {
    const id = ++this.n;
    return new Promise((res, rej) => { this.wait.set(id, { res, rej }); this.w.postMessage({ ...msg, id }, transfer || []); });
  }
}

export class Files extends EventTarget {
  constructor({ transport, chat }) {
    super();
    this.t = transport; this.chat = chat;
    this.out = new Map(); this.inc = new Map();
    this.worker = null;
    this.congested = () => false;   // set by the room: is the voice call seeing congestion?
    transport.addEventListener("uni", e => this.onStream(e.detail));
    transport.addEventListener("welcome", () => setTimeout(() => this.resumeAll(), 300));
    setInterval(() => this.tickRates(), 1000);
  }
  emit(type, detail) { this.dispatchEvent(new CustomEvent(type, { detail })); }
  get w() { return this.worker || (this.worker = new Worker2()); }
  list() { return [...this.out.values(), ...this.inc.values()]; }

  // ── sending ──────────────────────────────────────────────────────
  async send(file, toId) {
    if (file.size > MAX_SIZE) throw new Error("Files up to 10 GB");
    const to = this.chat.members.get(toId);
    if (!to?.pairKey) throw new Error("Their keys haven't arrived yet");
    const fileId = (await C.sha256(C.utf8(`${file.name}|${file.size}|${file.lastModified}|${to.uid}`))).slice(0, 24);
    const prev = this.out.get(fileId);
    if (prev && ["sending", "waiting"].includes(prev.state)) return fileId;
    const o = { dir: "out", fileId, file, name: file.name, size: file.size, toId, peer: to.name, state: "waiting",
      salt: C.rand(4), acked: 0, sent: 0, bytes: 0, lastBytes: 0, rate: 0, started: performance.now() };
    this.out.set(fileId, o);
    await this.offer(o);
    this.emit("changed");
    return fileId;
  }

  offer(o) {
    o.state = "waiting";
    return this.chat.sendPair(o.toId, { k: "file_offer", fileId: o.fileId, name: o.name, size: o.size, mime: o.file.type, salt: C.b64u.enc(o.salt) });
  }

  async onAccept(fromId, d) {
    const o = this.out.get(d.fileId);
    if (!o || o.toId !== fromId) return;
    o.acked = o.sent = Math.max(0, d.chunk | 0);
    o.resumedAt = o.acked > 0 ? o.acked * CHUNK : null;
    if (o.resumedAt) this.emit("resumed", { name: o.name, byte: o.resumedAt, dir: "out" });
    this.pump(o);
  }

  onAck(fromId, d) {
    const o = this.out.get(d.fileId);
    if (!o || o.toId !== fromId) return;
    if (d.chunk > o.acked) { o.acked = d.chunk; o.wake?.(); }
    if (d.done) { o.state = "done"; o.acked = Math.ceil(o.size / CHUNK); this.emit("changed"); this.emit("complete", o); }
  }

  async pump(o) {
    const gen = (o.gen || 0) + 1; o.gen = gen;
    const total = Math.ceil(o.size / CHUNK);
    o.state = "sending"; this.emit("changed");
    let writer;
    try {
      const stream = await this.t.openUni(-1);   // lower priority than voice & chat
      writer = stream.getWriter();
      await writer.write(te.encode(JSON.stringify({ to: o.toId, fileId: o.fileId, chunk: o.acked }) + "\n"));
      const key = this.chat.members.get(o.toId)?.pairKey;
      for (let i = o.acked; i < total; i++) {
        // voice first: while a call reports congestion, keep only 1 MB in flight and pace chunks
        const busy = this.congested();
        if (busy) { o.yielding = true; await new Promise(r => setTimeout(r, 40)); } else o.yielding = false;
        while (i - o.acked >= (busy ? WINDOW_CONGESTED : WINDOW)) {
          await new Promise(r => { o.wake = r; setTimeout(r, 1500); });
          if (o.gen !== gen || o.state !== "sending") throw new Error("superseded");
        }
        if (o.gen !== gen || o.state !== "sending") throw new Error("stopped");
        const plain = new Uint8Array(await o.file.slice(i * CHUNK, Math.min(o.size, (i + 1) * CHUNK)).arrayBuffer());
        const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce(o.salt, i) }, key, plain);
        const frame = new Uint8Array(4 + ct.byteLength);
        new DataView(frame.buffer).setUint32(0, ct.byteLength);
        frame.set(new Uint8Array(ct), 4);
        await writer.write(frame);
        o.sent = i + 1; o.bytes += plain.length;
      }
      await writer.close();
    } catch (e) {
      try { await writer?.abort(); } catch {}
      if (o.gen === gen && o.state === "sending") { o.state = "paused"; this.emit("changed"); }
    }
  }

  cancel(fileId) {
    const o = this.out.get(fileId), i = this.inc.get(fileId);
    if (o) { o.state = "cancelled"; o.gen++; o.wake?.(); this.chat.sendPair(o.toId, { k: "file_cancel", fileId }).catch(() => {}); }
    if (i) { i.state = "cancelled"; this.chat.sendPair(i.fromId, { k: "file_cancel", fileId }).catch(() => {}); this.discard(fileId); }
    this.emit("changed");
  }

  async resumeAll() {
    for (const o of this.out.values()) {
      if (["paused", "sending", "waiting"].includes(o.state) && this.chat.members.get(o.toId)?.state !== "reconnecting") {
        o.gen = (o.gen || 0) + 1;
        try { await this.offer(o); } catch {}
      }
    }
  }
  onMemberOnline(id) {
    for (const o of this.out.values()) if (o.toId === id && ["paused", "sending"].includes(o.state)) { o.gen++; this.offer(o).catch(() => {}); }
  }
  onMemberGone(id) {
    for (const o of this.out.values()) if (o.toId === id && !["done", "cancelled"].includes(o.state)) { o.state = "cancelled"; o.gen++; }
    for (const i of this.inc.values()) if (i.fromId === id && i.state !== "done") i.state = "paused";
    this.emit("changed");
  }

  // ── receiving ────────────────────────────────────────────────────
  async onOffer(fromId, d) {
    const m = this.chat.members.get(fromId);
    if (!m || !(d.size > 0) || d.size > MAX_SIZE) return;
    const meta = await this.chat.fileMeta(d.fileId);
    const i = { dir: "in", fileId: d.fileId, name: String(d.name).slice(0, 200), size: d.size, mime: d.mime, fromId, peer: m.name,
      salt: C.b64u.dec(d.salt), chunk: meta?.chunk || 0, bytes: 0, lastBytes: 0, rate: 0, state: "offered" };
    i.done = i.chunk * CHUNK;
    const prev = this.inc.get(d.fileId);
    this.inc.set(d.fileId, i);
    if (meta || (prev && prev.state !== "offered")) await this.accept(d.fileId, true);   // known transfer: resume silently
    else this.emit("offer", i);
    this.emit("changed");
  }

  async accept(fileId, resume = false) {
    const i = this.inc.get(fileId);
    if (!i) return;
    try {
      const est = await navigator.storage.estimate?.();
      if (est && est.quota - est.usage < i.size - i.chunk * CHUNK) throw new Error("Not enough free disk space for this file");
      navigator.storage.persist?.();
      await this.w.call({ op: "open", name: this.part(fileId), truncate: i.chunk * CHUNK });
      await this.chat.putFileMeta({ fileId, name: i.name, size: i.size, chunk: i.chunk });
      i.state = "receiving";
      if (resume && i.chunk) this.emit("resumed", { name: i.name, byte: i.chunk * CHUNK, dir: "in" });
      await this.chat.sendPair(i.fromId, { k: "file_accept", fileId, chunk: i.chunk });
    } catch (e) {
      i.state = "error"; i.error = e.message;
    }
    this.emit("changed");
  }

  decline(fileId) {
    const i = this.inc.get(fileId);
    if (i) { this.chat.sendPair(i.fromId, { k: "file_cancel", fileId }).catch(() => {}); this.inc.delete(fileId); this.emit("changed"); }
  }

  onCancel(fromId, d) {
    const o = this.out.get(d.fileId);
    if (o && o.toId === fromId) { o.state = "cancelled"; o.gen++; o.wake?.(); }
    const i = this.inc.get(d.fileId);
    if (i && i.fromId === fromId && i.state !== "done") { i.state = "cancelled"; this.discard(d.fileId); }
    this.emit("changed");
  }

  part(fileId) { return `vq-${fileId}.part`; }

  async onStream(readable) {
    const reader = readable.getReader();
    let buf = new Uint8Array(0), hdr = null, i = null, key = null, idx = 0, sinceAck = 0;
    const append = v => { const n = new Uint8Array(buf.length + v.length); n.set(buf); n.set(v, buf.length); buf = n; };
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (value) append(value);
        if (!hdr) {
          const nl = buf.indexOf(10);
          if (nl < 0) { if (done) return; continue; }
          hdr = JSON.parse(td.decode(buf.subarray(0, nl)));
          buf = buf.slice(nl + 1);
          i = this.inc.get(hdr.fileId);
          if (!i || i.fromId !== hdr.from || i.state !== "receiving") { reader.cancel().catch(() => {}); return; }
          key = this.chat.members.get(i.fromId)?.pairKey;
          idx = hdr.chunk;
          if (idx !== i.chunk) { idx = i.chunk; }   // sender will restart from our ack; trust our own disk
          i.stream = reader;
        }
        let off = 0;
        while (buf.length - off >= 4) {
          const len = new DataView(buf.buffer, buf.byteOffset + off).getUint32(0);
          if (buf.length - off - 4 < len) break;
          const ct = buf.subarray(off + 4, off + 4 + len);
          off += 4 + len;
          const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce(i.salt, idx) }, key, ct);   // integrity check per chunk
          const last = (idx + 1) * CHUNK >= i.size;
          await this.w.call({ op: "write", name: this.part(i.fileId), at: idx * CHUNK, buf: plain, flush: last || (sinceAck + 1) % ACK_EVERY === 0 }, [plain]);
          idx++; i.chunk = idx; i.done = Math.min(i.size, idx * CHUNK); i.bytes += len - 16;
          if (++sinceAck >= ACK_EVERY || last) {
            sinceAck = 0;
            await this.chat.putFileMeta({ fileId: i.fileId, name: i.name, size: i.size, chunk: idx });
            this.chat.sendPair(i.fromId, { k: "file_ack", fileId: i.fileId, chunk: idx, done: last }).catch(() => {});
          }
          if (last) { await this.finish(i); return; }
        }
        if (off) buf = buf.slice(off);
        if (done) break;
      }
    } catch (e) {
      // network switch or sender gone: keep what's on disk; resumes on the next offer
    }
    if (i && i.state === "receiving") { i.state = "paused"; this.emit("changed"); }
  }

  async finish(i) {
    await this.w.call({ op: "close", name: this.part(i.fileId) });
    i.state = "done"; i.done = i.size;
    this.emit("changed");
    this.emit("complete", i);
  }

  async save(fileId) {
    const i = this.inc.get(fileId);
    const root = await navigator.storage.getDirectory();
    const file = await (await root.getFileHandle(this.part(fileId))).getFile();
    if (window.showSaveFilePicker) {
      // Stream from the private store straight to the chosen file: no 10 GB copy in memory.
      let handle;
      try { handle = await window.showSaveFilePicker({ suggestedName: i?.name || "file" }); }
      catch (e) { if (e?.name === "AbortError") return false; throw e; }
      const w = await handle.createWritable();
      await file.stream().pipeTo(w);
      return true;
    }
    const url = URL.createObjectURL(file.slice(0, file.size, i?.mime || "application/octet-stream"));
    const a = document.createElement("a");
    a.href = url; a.download = i?.name || "file"; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    return true;
  }

  async discard(fileId) {
    await this.w.call({ op: "delete", name: this.part(fileId) }).catch(() => {});
    await this.chat.delFileMeta(fileId).catch(() => {});
    const i = this.inc.get(fileId);
    if (i && i.state === "done") this.inc.delete(fileId);
    this.emit("changed");
  }

  tickRates() {
    let any = false;
    for (const x of this.list()) {
      if (x.state === "sending" || x.state === "receiving") {
        const b = x.dir === "out" ? x.acked * CHUNK : x.done;
        x.rate = Math.max(0, b - (x.lastBytes ?? b)); x.lastBytes = b; any = true;
      } else x.rate = 0;
    }
    if (any) this.emit("changed");
  }

  progress(x) {
    const done = x.dir === "out" ? Math.min(x.size, x.acked * CHUNK) : x.done;
    return { done, pct: x.size ? done / x.size * 100 : 0 };
  }
}
