// Runs on the real-time audio thread.
const FRAME = 960; // 20 ms @ 48 kHz

class Capture extends AudioWorkletProcessor {
  constructor() { super(); this.buf = new Float32Array(FRAME); this.n = 0; }
  process(inputs) {
    const ch = inputs[0] && inputs[0][0];
    if (!ch) return true;
    for (let i = 0; i < ch.length; i++) {
      this.buf[this.n++] = ch[i];
      if (this.n === FRAME) {
        let s = 0;
        for (let k = 0; k < FRAME; k++) s += this.buf[k] * this.buf[k];
        const pcm = this.buf;
        this.port.postMessage({ pcm, rms: Math.sqrt(s / FRAME) }, [pcm.buffer]);
        this.buf = new Float32Array(FRAME); this.n = 0;
      }
    }
    return true;
  }
}

// One ring buffer per speaker. The buffer level is the jitter buffer:
//  - waits until `target` ms are queued before starting (absorbs jitter)
//  - if far above target (after a network gap, audio held by the sender arrives
//    in a burst) it plays up to 1.15x faster until caught up  → "rewind"
//  - more than 2 s behind live: jump to live (latency beats completeness)
//  - tiny ±1% speed corrections keep two sound cards' clocks from drifting
//    apart during long calls, so latency never creeps up over 10+ minutes
const RING = 48000 * 6;
class Playback extends AudioWorkletProcessor {
  constructor() {
    super();
    this.s = new Map();
    this.tick = 0;
    this.port.onmessage = e => this.onMsg(e.data);
  }
  sp(id) {
    let v = this.s.get(id);
    if (!v) {
      v = { ring: new Float32Array(RING), w: 0, r: 0, started: false, target: 48 * 60, last: new Float32Array(FRAME), rms: 0, rate: 1, gain: 1 };
      this.s.set(id, v);
    }
    return v;
  }
  push(v, pcm) {
    for (let i = 0; i < pcm.length; i++) v.ring[(v.w + i) % RING] = pcm[i];
    v.w += pcm.length;
    if (v.w - v.r > RING - 4800) v.r = v.w - v.target; // overflow: jump to live
    v.last = pcm;
  }
  onMsg(m) {
    if (m.type === "pcm") this.push(this.sp(m.id), m.pcm);
    else if (m.type === "plc") {
      // conceal a lost frame: repeat the last one, faded, so a single loss is inaudible
      const v = this.sp(m.id), out = new Float32Array(FRAME);
      for (let i = 0; i < FRAME; i++) out[i] = v.last[i] * 0.55 * (1 - i / (FRAME * 1.6));
      this.push(v, out);
      v.last = out;
    } else if (m.type === "target") this.sp(m.id).target = Math.round(m.ms * 48);
    else if (m.type === "gain") this.sp(m.id).gain = m.gain;
    else if (m.type === "remove") this.s.delete(m.id);
  }
  process(_in, outputs) {
    const out = outputs[0][0];
    const n = out.length;
    out.fill(0);
    for (const v of this.s.values()) {
      let level = v.w - v.r;
      if (!v.started) {
        if (level >= v.target) v.started = true;
        else { v.rms *= 0.9; continue; }
      }
      const t = v.target;
      // hard latency cap: never play more than 2 s behind live; skip straight to near-live
      if (level > t + 96000) { v.r = v.w - t; level = t; }
      let rate = 1;
      if (level > t * 1.6 + 1920) rate = Math.min(1.15, 1 + (level - t) / (t * 5 + 7200));
      else if (level > t + 960) rate = 1.01;
      else if (level < t * 0.5) rate = 0.99;
      v.rate = rate;
      let e = 0;
      for (let i = 0; i < n; i++) {
        if (v.w - v.r < 2) { v.started = false; break; }  // ran dry: pause and re-buffer
        const i0 = Math.floor(v.r), f = v.r - i0;
        const a = v.ring[i0 % RING], b = v.ring[(i0 + 1) % RING];
        const x = (a + (b - a) * f) * v.gain;
        out[i] += x; e += x * x;
        v.r += rate;
      }
      v.rms = v.rms * 0.8 + Math.sqrt(e / n) * 0.2;
    }
    for (let i = 0; i < n; i++) { const x = out[i]; if (x > 0.95 || x < -0.95) out[i] = Math.tanh(x); }
    if (++this.tick % 30 === 0) {
      const lv = {};
      for (const [id, v] of this.s) lv[id] = { ms: (v.w - v.r) / 48, rms: v.rms, rate: v.rate, playing: v.started };
      this.port.postMessage({ type: "levels", lv });
    }
    return true;
  }
}

registerProcessor("vq-capture", Capture);
registerProcessor("vq-playback", Playback);
