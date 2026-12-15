// Pulse Relay voice engine
//   send:    mic → Opus (WebCodecs) → FEC packing → AES-GCM → QUIC datagram
//   receive: datagram → decrypt → reorder / FEC rebuild → Opus decode → adaptive playout
//
// Network adaptation (all automatic):
//   * jitter      → adaptive jitter buffer (receiver)
//   * random loss → more FEC copies, spread apart for bursts (sender, from receiver reports)
//   * congestion  → receivers measure queuing delay from per-packet send timestamps;
//                   senders lower the Opus bitrate *before* queues overflow, drop FEC
//                   copies that would only add load, and recover gently when the link clears
//   * outages     → speech held while offline is replayed (rewind), with hard latency caps
import { seal, open } from "./crypto.js";

const FRAME_US = 20000;
const DG_VOICE = 1;
const F_DUMMY = 1, F_WHISPER = 2, F_REPLAY = 4;
const HDR = 10;                       // seq u32 | sendTime u32 | flags u8 | n u8
// Privacy mode: every packet is exactly this size before encryption (room for a
// 40 kbps CBR frame + 3 redundant copies; 2G mode uses much smaller frames).
const PRIVACY_SIZE = 460;
const PRIVACY_SIZE_2G = 140;
const BACKLOG_MAX = 75;               // ≤1.5 s of speech held while offline (rewind), keeps catch-up short
const REPORT_MS = 1000;

// bitrate limits (bits/s)
const BR = { hd: { start: 32000, min: 8000, max: 48000 }, low: { start: 8000, min: 6000, max: 12000 } };

export function mosScore({ rtt = 40, bufferMs = 60, lossPct = 0, queueMs = 0 }) {
  const d = rtt / 2 + queueMs + bufferMs + 25;            // mouth-to-ear delay
  const id = 0.024 * d + (d > 177.3 ? 0.11 * (d - 177.3) : 0);
  const ie = 95 * lossPct / (lossPct + 10);                 // Opus is robust: Bpl ≈ 10
  const R = Math.max(0, 93.2 - id - ie);
  const mos = Math.max(1, Math.min(4.5, 1 + 0.035 * R + 7e-6 * R * (R - 60) * (100 - R)));
  const reason = ie > id && lossPct > 0.5 ? `${lossPct.toFixed(1)}% audio lost after FEC`
    : d > 200 ? `${Math.round(d)} ms delay` : null;
  return { mos, reason, delay: d };
}

export class Voice extends EventTarget {
  constructor(transport, roomKey) {
    super();
    this.t = transport;
    this.key = roomKey;
    this.rx = new Map();         // sender id -> receive state
    this.seq = 0;
    this.history = new Map();    // seq -> encoded frame (for redundancy)
    this.capT = new Map();       // encoder timestamp -> capture time (ms)
    this.fecOffsets = [1];
    this.reports = new Map();    // receiver id -> latest network report about us
    this.muted = false;
    this.privacy = false;
    this.lowBw = false;
    this.whisperTo = 0;
    this.backlog = [];
    this.levels = {};
    this.tx = { packets: 0, bytes: 0, backlogged: 0, replayed: 0, lastBytes: 0, kbps: 0 };
    this.myRms = 0;
    this.active = false;
    this.cc = { state: "starting", changedAt: 0, clearSince: 0, why: "starting" };
  }
  emit(type, detail) { this.dispatchEvent(new CustomEvent(type, { detail })); }

  static supported() { return "AudioEncoder" in window && "AudioDecoder" in window && "AudioWorkletNode" in window; }
  get limits() {
    const l = this.lowBw ? BR.low : BR.hd;
    return this.privacy ? { ...l, max: Math.min(l.max, 40000) } : l;
  }
  get congested() { return this.cc.state === "congested" && performance.now() - this.cc.changedAt < 4000; }

  async start() {
    if (!Voice.supported()) throw new Error("Voice needs WebCodecs — use Chrome, Edge or Firefox.");
    this.ctx = new AudioContext({ sampleRate: 48000, latencyHint: "interactive" });
    await this.ctx.audioWorklet.addModule("js/voice-worklet.js");
    this.mic = await navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 },
    });
    const src = this.ctx.createMediaStreamSource(this.mic);
    this.cap = new AudioWorkletNode(this.ctx, "vq-capture", { numberOfInputs: 1, numberOfOutputs: 0 });
    src.connect(this.cap);
    this.play = new AudioWorkletNode(this.ctx, "vq-playback", { numberOfInputs: 0, numberOfOutputs: 1, outputChannelCount: [1] });
    this.play.connect(this.ctx.destination);
    this.play.port.onmessage = e => { if (e.data.type === "levels") this.levels = e.data.lv; };
    this.cap.port.onmessage = e => this.onCapture(e.data);
    this.bitrate = this.limits.start;
    await this.configureEncoder();
    this.tsUs = 0;
    this.active = true;
    this.onDg = e => this.onDatagram(e.detail);
    this.t.addEventListener("datagram", this.onDg);
    this.onWelcome = () => this.flushBacklog();
    this.t.addEventListener("welcome", this.onWelcome);
    this.drainTimer = setInterval(() => { for (const [id, r] of this.rx) this.drain(id, r); }, 10);
    this.statTimer = setInterval(() => this.publishStats(), 1000);
    this.reportTimer = setInterval(() => this.sendReports(), REPORT_MS);
    this.ccTimer = setInterval(() => this.control(), 500);
    if (this.ctx.state === "suspended") await this.ctx.resume();
  }

  encoderConfig() {
    const lossHint = Math.max(5, Math.min(30, Math.round(this.lastLoss || 0) + 5));
    const base = { codec: "opus", sampleRate: 48000, numberOfChannels: 1, bitrate: this.bitrate,
      bitrateMode: this.privacy ? "constant" : "variable" };
    return { base, full: { ...base, opus: { frameDuration: FRAME_US, complexity: this.lowBw ? 5 : 9, useinbandfec: true, packetlossperc: lossHint, usedtx: false } } };
  }

  async configureEncoder() {
    const { base, full } = this.encoderConfig();
    if (this.optsOk === undefined) {
      try { this.optsOk = (await AudioEncoder.isConfigSupported(full)).supported; } catch { this.optsOk = false; }
    }
    const cfg = this.optsOk ? full : base;
    if (!this.enc || this.enc.state === "closed") {
      this.enc = new AudioEncoder({ output: c => this.onEncoded(c), error: e => this.emit("error", e.message) });
    }
    this.enc.configure(cfg);   // reconfiguring in place: no gap in the audio
    this.codecInfo = `Opus ${(this.bitrate / 1000).toFixed(0)} kbps${cfg.opus ? " · in-band FEC" : ""}${this.privacy ? " · CBR" : ""}`;
  }

  // ── send ──────────────────────────────────────────────────────────
  onCapture({ pcm, rms }) {
    this.myRms = this.myRms * 0.6 + rms * 0.4;
    if (!this.active) return;
    if (this.muted) {
      if (this.privacy) this.sendPacket([], F_DUMMY, this.seq, performance.now());   // keep the flat line while muted
      return;
    }
    const ts = this.tsUs; this.tsUs += FRAME_US;
    if (this.enc.state !== "configured" || this.enc.encodeQueueSize > 3) return;   // never let frames pile up
    this.capT.set(ts, performance.now());
    const data = new AudioData({ format: "f32-planar", sampleRate: 48000, numberOfFrames: pcm.length, numberOfChannels: 1, timestamp: ts, data: pcm });
    this.enc.encode(data);
    data.close();
  }

  onEncoded(chunk) {
    const bytes = new Uint8Array(chunk.byteLength);
    chunk.copyTo(bytes);
    const capturedAt = this.capT.get(chunk.timestamp) ?? performance.now();
    this.capT.delete(chunk.timestamp);
    if (this.capT.size > 50) this.capT.clear();
    const seq = ++this.seq;
    this.history.set(seq, bytes);
    this.history.delete(seq - 8);
    const frames = [[0, bytes]];
    for (const off of this.fecOffsets) {
      const old = this.history.get(seq - off);
      if (old) frames.push([off, old]);
    }
    this.sendPacket(frames, this.whisperTo ? F_WHISPER : 0, seq, capturedAt);
  }

  async sendPacket(frames, flags, seq, capturedAt) {
    if (this.t.state !== "online") flags |= F_REPLAY;     // will be replayed later: don't use for delay estimates
    const size0 = () => frames.reduce((n, [, b]) => n + 3 + b.length, HDR);
    let len = size0();
    let size = len;
    if (this.privacy) {
      // every packet exactly the same size, speech or silence: drop redundancy before ever exceeding it
      size = this.lowBw ? PRIVACY_SIZE_2G : PRIVACY_SIZE;
      while (len > size && frames.length > 1) { frames.pop(); len = size0(); }
      if (len > size) return;   // never send a tell-tale bigger packet
    }
    const p = new Uint8Array(size), dv = new DataView(p.buffer);
    dv.setUint32(0, seq); dv.setUint32(4, Math.floor(capturedAt) >>> 0); p[8] = flags; p[9] = frames.length;
    let o = HDR;
    for (const [off, b] of frames) { p[o] = off; dv.setUint16(o + 1, b.length); p.set(b, o + 3); o += 3 + b.length; }
    const ct = await seal(this.key, p);
    const dg = new Uint8Array(3 + ct.length);
    dg[0] = DG_VOICE; new DataView(dg.buffer).setUint16(1, this.whisperTo || 0); dg.set(ct, 3);
    if (this.t.sendDatagram(dg)) {
      this.tx.packets++; this.tx.bytes += dg.length;
    } else if (!(flags & F_DUMMY) && this.t.state !== "online") {
      // offline (network switching): hold speech, replay it when the connection is back
      this.backlog.push(dg);
      if (this.backlog.length > BACKLOG_MAX) this.backlog.shift();
      this.tx.backlogged++;
    }
  }

  flushBacklog() {
    if (!this.backlog.length) return;
    const n = this.backlog.length;
    this.emit("rewind", { ms: n * 20 });
    const step = () => {
      while (this.backlog.length) {
        if (!this.t.sendDatagram(this.backlog[0])) { setTimeout(step, 4); return; }
        this.backlog.shift(); this.tx.replayed++;
      }
    };
    step();
  }

  // ── receive ───────────────────────────────────────────────────────
  rxState(id) {
    let r = this.rx.get(id);
    if (r) return r;
    r = {
      frames: new Map(), next: null, waitSince: null, highest: -1,
      jitter: 0, lastArr: null, lastSeq: null,
      recv: 0, lostRaw: 0, fec: 0, concealed: 0, played: 0, bursts: [], whisper: 0, dummies: 0,
      // queuing-delay estimator: one-way delay minus its recent minimum
      dMins: [], dMinCur: Infinity, dMinAt: performance.now(), qd: 0,
      win: { recv: 0, lostRaw: 0, bytes: 0, qdSum: 0, qdN: 0, qdMax: 0 },
      rxKbps: 0,
      dec: new AudioDecoder({ output: a => this.onDecoded(id, a), error: () => {} }),
      targetMs: 50,
    };
    r.dec.configure({ codec: "opus", sampleRate: 48000, numberOfChannels: 1 });
    this.rx.set(id, r);
    this.play.port.postMessage({ type: "target", id, ms: r.targetMs });
    return r;
  }

  async onDatagram(dg) {
    if (!this.active || dg[0] !== DG_VOICE || dg.length < 20) return;
    const from = (dg[1] << 8) | dg[2];
    let p;
    try { p = await open(this.key, dg.subarray(3)); } catch { return; }
    const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
    const seq = dv.getUint32(0), sent = dv.getUint32(4), flags = p[8], n = p[9];
    const r = this.rxState(from);
    if (flags & F_DUMMY) { r.dummies++; return; }
    if (flags & F_WHISPER) r.whisper = performance.now();
    const now = performance.now();
    r.win.bytes += dg.length;
    if (!(flags & F_REPLAY) && seq > r.highest) this.trackDelay(r, now - sent, now);
    // RFC 3550 interarrival jitter
    if (r.lastArr !== null && seq > r.lastSeq && !(flags & F_REPLAY)) {
      const D = (now - r.lastArr) - (seq - r.lastSeq) * 20;
      r.jitter += (Math.abs(D) - r.jitter) / 16;
    }
    if (r.lastSeq === null || seq > r.lastSeq) { r.lastArr = now; r.lastSeq = seq; }
    if (r.highest >= 0 && seq > r.highest + 1) {
      const gap = seq - r.highest - 1;
      if (gap < 50) { r.lostRaw += gap; r.win.lostRaw += gap; }
      // FEC tunes for short bursts; longer gaps are outages, which rewind handles instead
      if (gap <= 8) { r.bursts.push(gap); if (r.bursts.length > 40) r.bursts.shift(); }
    }
    if (seq > r.highest) r.highest = seq;
    r.recv++; r.win.recv++;
    if (r.next !== null && seq + 50 < r.next) r.next = null;      // sender restarted
    let o = HDR, depth = 0;
    for (let i = 0; i < n && o + 3 <= p.length; i++) {
      const off = p[o], len = dv.getUint16(o + 1), bytes = p.slice(o + 3, o + 3 + len);
      o += 3 + len;
      depth = Math.max(depth, off);
      const s = seq - off;
      if ((r.next === null || s >= r.next) && !r.frames.has(s)) r.frames.set(s, { bytes, fec: off !== 0 });
    }
    r.fecDepth = depth;   // how far apart this sender spreads its redundant copies
    this.drain(from, r);
  }

  // Clocks differ between computers, but the *change* in one-way delay is exact:
  // queuing delay = current delay − lowest delay seen in the last ~10 s.
  trackDelay(r, d, now) {
    r.dMinCur = Math.min(r.dMinCur, d);
    if (now - r.dMinAt > 1000) {
      r.dMins.push(r.dMinCur); if (r.dMins.length > 10) r.dMins.shift();
      r.dMinCur = Infinity; r.dMinAt = now;
    }
    const base = Math.min(r.dMinCur, ...r.dMins);
    const q = Math.max(0, d - base);
    r.qd += (q - r.qd) * 0.2;
    r.win.qdSum += q; r.win.qdN++; r.win.qdMax = Math.max(r.win.qdMax, q);
  }

  drain(id, r) {
    if (!r.frames.size) return;
    if (r.next === null) r.next = Math.min(...r.frames.keys());
    // Clean link: give up on a missing frame quickly (lowest latency). Lossy link: wait just
    // long enough for the redundant copy riding in a later packet to arrive (FEC recovery).
    const base = r.jitter * 2 + 8;
    const waitMs = r.lossRecent > 1
      ? Math.min(r.targetMs - 5, Math.max(base, (r.fecDepth || 1) * 20 + base))
      : Math.max(15, Math.min(100, base));
    for (let guard = 0; guard < 200; guard++) {
      const f = r.frames.get(r.next);
      if (f) {
        r.frames.delete(r.next);
        if (f.fec) r.fec++;
        this.decode(r, f.bytes, r.next);
        r.next++; r.waitSince = null;
        continue;
      }
      if (!r.frames.size) break;
      const oldest = Math.min(...r.frames.keys());
      if (oldest - r.next > 50) { r.next = oldest; continue; }   // big jump: resync, don't conceal
      const now = performance.now();
      if (r.waitSince === null) r.waitSince = now;
      if (now - r.waitSince < waitMs) break;
      // still missing after waiting for late/redundant copies: conceal up to the next frame we have
      while (r.next < oldest) {
        r.concealed++;
        this.play.port.postMessage({ type: "plc", id });
        r.next++;
      }
      r.waitSince = null;
    }
  }

  decode(r, bytes, seq) {
    try {
      r.dec.decode(new EncodedAudioChunk({ type: "key", timestamp: seq * FRAME_US, data: bytes }));
    } catch { /* decoder reset */ }
  }

  onDecoded(id, audio) {
    const pcm = new Float32Array(audio.numberOfFrames);
    audio.copyTo(pcm, { planeIndex: 0, format: "f32-planar" });
    audio.close();
    const r = this.rx.get(id);
    if (r) r.played++;
    this.play.port.postMessage({ type: "pcm", id, pcm }, [pcm.buffer]);
  }

  // ── receiver → sender network reports (once a second) ─────────────
  sendReports() {
    for (const [id, r] of this.rx) {
      const w = r.win;
      const total = w.recv + w.lostRaw;
      r.rxKbps = w.bytes * 8 / REPORT_MS;
      if (total < 10) { r.win = { recv: 0, lostRaw: 0, bytes: 0, qdSum: 0, qdN: 0, qdMax: 0 }; continue; }
      const loss = w.lostRaw / total * 100;
      r.lossRecent = r.lossRecent === undefined ? loss : r.lossRecent * 0.5 + loss * 0.5;
      const burst = r.bursts.length ? r.bursts.reduce((a, b) => a + b, 0) / r.bursts.length : 0;
      const qd = w.qdN ? w.qdSum / w.qdN : 0;
      this.emit("report", { to: id, loss, burst, qd, qdMax: w.qdMax, kbps: r.rxKbps });
      r.win = { recv: 0, lostRaw: 0, bytes: 0, qdSum: 0, qdN: 0, qdMax: 0 };
    }
  }

  onReport(from, rep) {
    this.reports.set(from, { ...rep, at: performance.now() });
  }

  // ── sender congestion control: delay-based + loss-based (like GCC / SCReAM) ──
  control() {
    const now = performance.now();
    let loss = 0, burst = 0, qd = 0, qdMax = 0, n = 0, rxMin = Infinity;
    for (const [id, rep] of this.reports) {
      if (now - rep.at > 5000) { this.reports.delete(id); continue; }
      loss = Math.max(loss, rep.loss); burst = Math.max(burst, rep.burst);
      qd = Math.max(qd, rep.qd); qdMax = Math.max(qdMax, rep.qdMax); n++;
      if (rep.kbps > 0) rxMin = Math.min(rxMin, rep.kbps);
    }
    this.lastLoss = loss; this.worstQd = qd;
    const L = this.limits;
    const cc = this.cc;
    let br = this.bitrate, offs, why, state;

    // congestion = the link's queue is growing (delay up), with or without loss.
    // Loss with flat delay is just a noisy link: answer it with FEC, not lower bitrate.
    const severe = qd > 120 || (loss > 20 && qd > 40);
    const congested = n && (severe || qd > 45 || (loss > 6 && qd > 30));
    if (congested) {
      if (now - cc.changedAt > 700) {
        // The rate receivers actually get IS the link capacity. Size the whole packet
        // stream (Opus + FEC + headers) to ~90% of it, so the queue drains.
        const wire = this.tx.kbps;
        let factor = severe ? 0.65 : 0.82;
        if (wire > 0 && rxMin < Infinity) factor = Math.min(factor, (rxMin * 0.9) / wire);
        br = Math.max(L.min, Math.round(br * Math.max(0.4, factor)));
      }
      offs = severe ? [] : [1];                 // redundancy would only feed the queue
      state = "congested"; cc.clearSince = now;
      why = `queue delay ${Math.round(qd)} ms${loss > 1 ? `, loss ${loss.toFixed(0)}%` : ""}: easing off`;
    } else {
      if (this.lowBw || loss > 10) { offs = [1, 3, 5]; why = "heavy loss: 3 spread copies"; }
      else if (burst >= 1.7) { offs = [1, 3]; why = "burst loss: copies spread apart"; }
      else if (loss > 2) { offs = [1, 2]; why = "random loss: 2 copies"; }
      else { offs = [1]; why = "clean link: 1 copy"; }
      // probe upwards gently once the link has been clear for 3 s (avoids see-sawing)
      if (now - cc.clearSince > 3000 && now - cc.changedAt > 1000 && br < L.max && qd < 20) {
        br = Math.min(L.max, Math.round(br * 1.06 + 500));
        state = "probing";
      } else state = br >= L.max ? "stable" : cc.state === "congested" ? "recovering" : (cc.state === "starting" ? "probing" : cc.state);
    }
    if (offs.join() !== this.fecOffsets.join()) {
      this.fecOffsets = offs;
      this.emit("fecmode", { offsets: offs, why, loss, burst });
    }
    this.fecWhy = congested ? (offs.length ? "congestion: 1 copy" : "congestion: no copies") : why;
    if (Math.abs(br - this.bitrate) >= 500) {
      const from = this.bitrate;
      this.bitrate = br;
      cc.changedAt = now;
      this.configureEncoder();
      this.emit("bitrate", { from, to: br, why: congested ? why : `link clear: probing up` });
    }
    if (state !== cc.state && congested) cc.changedAt = now;
    cc.state = state || cc.state; cc.why = why;
  }

  // ── stats ─────────────────────────────────────────────────────────
  publishStats() {
    const peers = {};
    let worst = null;
    this.tx.kbps = (this.tx.bytes - this.tx.lastBytes) * 8 / 1000; this.tx.lastBytes = this.tx.bytes;
    for (const [id, r] of this.rx) {
      const lv = this.levels[id] || {};
      const total = r.recv + r.lostRaw;
      const lossRaw = total ? r.lostRaw / total * 100 : 0;
      const after = r.played + r.concealed ? r.concealed / (r.played + r.concealed) * 100 : 0;
      // smallest buffer that still absorbs the measured jitter: low latency first.
      // Only when packets are actually being lost does it grow to give FEC copies time to arrive.
      let target = Math.max(30, r.jitter * 2.5 + 25 + (this.lowBw ? 20 : 0));
      if (r.lossRecent > 1) target = Math.max(target, (r.fecDepth || 1) * 20 + r.jitter * 2 + 30);
      target = Math.round(Math.min(300, target));
      if (Math.abs(target - r.targetMs) >= 4) { r.targetMs = target; this.play.port.postMessage({ type: "target", id, ms: target }); }
      const q = mosScore({ rtt: this.t.rtt ?? 40, bufferMs: lv.ms ?? target, lossPct: after, queueMs: r.qd });
      peers[id] = { jitter: r.jitter, lossRaw, lossAfter: after, fec: r.fec, concealed: r.concealed, bufferMs: lv.ms ?? 0,
        targetMs: target, rate: lv.rate ?? 1, rms: lv.rms ?? 0, playing: !!lv.playing, mos: q.mos, reason: q.reason,
        queueMs: r.qd, delay: q.delay, rxKbps: r.rxKbps,
        whisper: r.whisper > 0 && performance.now() - r.whisper < 1500, privacyPeer: r.dummies > 0 };
      if (!worst || q.mos < worst.mos) worst = { id, ...peers[id] };
    }
    this.emit("stats", {
      peers, worst, tx: { ...this.tx }, fec: this.fecOffsets, fecWhy: this.fecWhy || "clean link: 1 copy",
      codec: this.codecInfo, myRms: this.myRms, bitrate: this.bitrate, cc: this.cc.state, ccWhy: this.cc.why,
      upQueueMs: this.worstQd || 0,
    });
  }

  // ── controls ──────────────────────────────────────────────────────
  setMuted(m) { this.muted = m; }
  setWhisper(id) { this.whisperTo = id || 0; }
  async setPrivacy(on) { this.privacy = on; this.bitrate = Math.min(this.bitrate, this.limits.max); await this.configureEncoder(); }
  async setLowBandwidth(on) {
    this.lowBw = on;
    this.bitrate = this.limits.start;
    await this.configureEncoder();
    this.control();
  }
  removePeer(id) {
    const r = this.rx.get(id);
    if (r) { try { r.dec.close(); } catch {} this.rx.delete(id); }
    this.reports.delete(id);
    this.play?.port.postMessage({ type: "remove", id });
  }

  async stop() {
    this.active = false;
    [this.drainTimer, this.statTimer, this.reportTimer, this.ccTimer].forEach(clearInterval);
    this.t.removeEventListener("datagram", this.onDg);
    this.t.removeEventListener("welcome", this.onWelcome);
    for (const id of [...this.rx.keys()]) this.removePeer(id);
    try { this.enc?.close(); } catch {}
    this.mic?.getTracks().forEach(t => t.stop());
    try { await this.ctx?.close(); } catch {}
  }
}
