// Chat with no server database. Messages live only on members' devices (IndexedDB).
//  * group message: signed with the sender's enrolled identity (Ed25519 + ML-DSA-87),
//    encrypted with the sender's personal key
//  * private message: signed, encrypted with a pairwise post-quantum key
//    (hybrid X25519 + ML-KEM-1024, agreed between the two devices)
//  * every introduction is signed and must match the peer id the gateway attests,
//    so no member (and not the gateway) can impersonate another device
//  * each sender's messages form a hash chain (seq + hash of previous), so history
//    pulled from another member via Sync can be verified: nothing edited, dropped or invented
//  * when a member leaves, everyone deletes that member's key and messages (crypto-shredding)
import * as C from "./crypto.js";

const SYNC_MAX = 400;

function idb(name) {
  return new Promise((res, rej) => {
    const r = indexedDB.open(name, 1);
    r.onupgradeneeded = () => {
      const db = r.result;
      const m = db.createObjectStore("msgs", { keyPath: "id" });
      m.createIndex("from", "from"); m.createIndex("peer", "peer");
      db.createObjectStore("keys", { keyPath: "uid" });
      db.createObjectStore("files", { keyPath: "fileId" });
    };
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
const tx = (db, store, mode, fn) => new Promise((res, rej) => {
  const t = db.transaction(store, mode), s = t.objectStore(store);
  const out = fn(s);
  t.oncomplete = () => res(out && "result" in out ? out.result : out);
  t.onerror = () => rej(t.error);
});
const all = (db, store) => tx(db, store, "readonly", s => s.getAll());

export class Chat extends EventTarget {
  constructor({ roomId, roomKey, identity, transport, saved }) {
    super();
    this.roomId = roomId;
    this.dbName = `zt-voquic-${roomId}`;
    this.pendingKem = new Map();
    this.roomKey = roomKey;
    this.id = identity;
    this.t = transport;
    this.members = new Map();   // member id -> info + keys
    this.byUid = new Map();
    this.me = null;
    this.seq = saved?.seq || 0;
    this.prev = saved?.prev || "0";
    this.view = new Map();      // msg id -> decrypted view
    this.typing = new Map();
  }
  emit(type, detail) { this.dispatchEvent(new CustomEvent(type, { detail })); }

  async init() {
    this.db = await idb(this.dbName);
    for (const k of await all(this.db, "keys")) this.byUid.set(k.uid, { ...k, cached: true });
  }

  // ── membership & keys ────────────────────────────────────────────
  setMe(me) { this.me = me; }

  async addMember(m) {
    const cur = this.members.get(m.id) || {};
    const info = { ...cur, ...m };   // peer and device are attested by the gateway
    this.members.set(m.id, info);
    const cached = this.byUid.get(m.uid);
    if (cached && !info.msgKey && cached.peer === info.peer) await this.applyKeys(info, cached);
    this.emit("members");
    return info;
  }

  async applyKeys(info, k) {
    info.ident = k.ident; info.kem = k.kem; info.msgKeyB64 = k.msgKey;
    info.msgKey = await C.importMsgKey(k.msgKey);
    info.pairB64 = k.pair || null;
    info.pairKey = k.pair ? await C.importMsgKey(k.pair) : null;
    info.peer = info.peer || k.peer;
    this.byUid.set(info.uid, info);
  }

  putKeys(k) { return tx(this.db, "keys", "readwrite", s => s.put(k)); }

  introBytes(d) { return C.utf8(JSON.stringify(["intro", this.roomId, d.uid, d.name, d.peer, d.ident, d.kem, d.msgKey])); }

  async intro() {
    const d = { k: "intro", uid: this.me.uid, name: this.me.name, peer: this.id.peer, ident: this.id.ident,
      kem: await C.kemOffer(this.roomId), msgKey: this.id.msgKeyB64 };
    d.sig = await C.sign("intro", this.introBytes(d));
    return d;
  }
  async announce(to) { await this.sendRoom(await this.intro(), to); }

  async onIntro(fromId, d) {
    const m = this.members.get(fromId);
    if (!m || m.uid !== d.uid) return;
    // The identity must be the one the gateway attested for this seat, and it must have signed this.
    if (d.peer !== m.peer || !(await C.verify(d.ident, m.peer, "intro", d.sig, this.introBytes(d)))) {
      m.keyFail = true;
      this.emit("keyfail", m);
      this.emit("members");
      return;
    }
    const old = this.byUid.get(d.uid);
    const sameOffer = old && old.kem === d.kem && old.ident === d.ident;
    const k = { uid: d.uid, name: d.name, peer: m.peer, ident: d.ident, kem: d.kem, msgKey: d.msgKey,
      pair: sameOffer ? (old.pairB64 || old.pair || null) : null };
    await this.putKeys(k);
    await this.applyKeys(m, k);
    m.keyFail = false;
    if (!m.pairKey && this.me.uid < d.uid) await this.answerKem(m);
    const pending = this.pendingKem.get(d.uid);
    if (pending) { this.pendingKem.delete(d.uid); await this.onKem(fromId, pending); }
    this.emit("members");
    await this.reverifyAll();
  }

  // Pairwise key agreement: the smaller uid answers the other member's KEM offer.
  kemBytes(from, to, offerHash, reply) { return C.utf8(JSON.stringify(["kem", this.roomId, from, to, offerHash, reply])); }

  async answerKem(m) {
    const ctx = C.pairContext(this.roomId, this.me.uid, m.uid);
    const { reply, keyB64 } = await C.kemEncap(m.kem, ctx);
    const offerHash = await C.sha256(C.b64u.dec(m.kem));
    const sig = await C.sign("kem", this.kemBytes(this.me.uid, m.uid, offerHash, reply));
    await this.setPair(m, keyB64);
    await this.sendRoom({ k: "kem", uid: this.me.uid, to: m.uid, reply, sig }, m.id);
  }

  async onKem(fromId, d) {
    const m = this.members.get(fromId);
    if (!m || m.uid !== d.uid || d.to !== this.me.uid) return;
    if (!m.ident) { this.pendingKem.set(d.uid, d); return; }   // their introduction is still on its way
    const offerHash = await C.sha256(C.b64u.dec(await C.kemOffer(this.roomId)));
    if (!(await C.verify(m.ident, m.peer, "kem", d.sig, this.kemBytes(d.uid, d.to, offerHash, d.reply)))) return;
    let keyB64;
    try { keyB64 = await C.kemDecap(this.roomId, d.reply, C.pairContext(this.roomId, this.me.uid, m.uid)); }
    catch { return; }
    await this.setPair(m, keyB64);
    this.emit("members");
    await this.reverifyAll();
  }

  async setPair(m, keyB64) {
    m.pairB64 = keyB64;
    m.pairKey = await C.importMsgKey(keyB64);
    const k = await tx(this.db, "keys", "readonly", s => s.get(m.uid));
    if (k) await this.putKeys({ ...k, pair: keyB64 });
    this.byUid.set(m.uid, m);
  }

  async onLeave(id, uid) {
    const m = this.members.get(id);
    this.members.delete(id);
    this.byUid.delete(uid);
    this.pendingKem.delete(uid);
    // crypto-shredding: destroy their key and everything they sent or received privately
    let n = 0;
    await tx(this.db, "keys", "readwrite", s => s.delete(uid));
    const rows = await all(this.db, "msgs");
    await tx(this.db, "msgs", "readwrite", s => {
      for (const r of rows) if (r.from === uid || r.peer === uid) { s.delete(r.id); this.view.delete(r.id); n++; }
    });
    this.emit("shred", { name: m?.name || "member", count: n, id });
    this.emit("members");
    this.emit("changed");
  }

  // Same emojis on every screen = everyone sees the same set of enrolled devices.
  safetyCode() {
    return C.safetyCode([this.id.peer, ...[...this.members.values()].map(m => m.peer).filter(Boolean)]);
  }

  // ── wire helpers ─────────────────────────────────────────────────
  async sendRoom(inner, to) {
    const msg = { t: "relay", data: { r: await C.sealJSON(this.roomKey, inner) } };
    if (to) msg.to = to;
    this.t.send(msg);
  }
  async sendPair(to, inner) {
    const m = this.members.get(to);
    if (!m?.pairKey) throw new Error("no key for this member yet");
    this.t.send({ t: "relay", to, data: { p: await C.sealJSON(m.pairKey, inner) } });
  }
  async decodeRelay(fromId, data) {
    try {
      if (data?.r) return await C.openJSON(this.roomKey, data.r);
      if (data?.p) {
        const m = this.members.get(fromId);
        if (m?.pairKey) return { ...(await C.openJSON(m.pairKey, data.p)), _private: true };
      }
    } catch { /* not for us / tampered */ }
    return null;
  }

  // ── sending ──────────────────────────────────────────────────────
  async send(text, toId) {
    text = String(text).slice(0, 4000);
    const to = toId ? this.members.get(toId) : null;
    if (toId && !to?.pairKey) throw new Error("waiting for their keys");
    const body = { id: C.b64u.enc(C.rand(12)), uid: this.me.uid, name: this.me.name, ts: Date.now(), text };
    if (to) body.to = to.uid;
    else { body.seq = ++this.seq; body.prev = this.prev; }
    const bytes = C.utf8(JSON.stringify(body));
    if (!to) this.prev = await C.sha256(bytes);
    const env = {
      id: body.id, from: this.me.uid, ts: body.ts,
      ct: C.b64u.enc(await C.seal(to ? to.pairKey : this.id.msgKey, bytes)),
      sig: await C.sign("msg", bytes),
    };
    if (to) { env.to = to.uid; env.peer = to.uid; env.dm = true; }
    await this.store(env, { body, sigOk: true, chain: "ok", mine: true });
    if (to) await this.sendPair(toId, { k: "dm", env });
    else await this.sendRoom({ k: "msg", env });
    this.emit("saved", { seq: this.seq, prev: this.prev });
    return body.id;
  }

  async store(env, view) {
    const row = { ...env, reactions: env.reactions || {} };
    await tx(this.db, "msgs", "readwrite", s => s.put(row));
    if (view) this.view.set(env.id, { ...view, row });
    this.emit("changed");
  }

  // ── receiving ────────────────────────────────────────────────────
  async onEnvelope(fromId, env, isDm) {
    const m = this.members.get(fromId);
    if (!m || env.from !== m.uid) return;
    if (isDm) { env.dm = true; env.peer = m.uid; }
    const v = await this.open(env);
    if (!v) return;
    await this.store(env, v);
    if (!isDm) { await this.verifyChain(m.uid); this.emit("changed"); }
    this.emit("incoming", { from: m, dm: isDm, body: v.body });
  }

  async open(env) {
    const sender = env.from === this.me.uid ? null : this.byUid.get(env.from);
    try {
      let key, ident, peer;
      if (env.from === this.me.uid) {
        key = env.dm ? this.byUid.get(env.peer)?.pairKey : this.id.msgKey;
        ident = this.id.ident; peer = this.id.peer;
      } else {
        if (!sender?.msgKey) return null;
        key = env.dm ? sender.pairKey : sender.msgKey;
        ident = sender.ident; peer = sender.peer;
      }
      if (!key) return null;
      const bytes = await C.open(key, C.b64u.dec(env.ct));
      const body = JSON.parse(C.unutf8(bytes));
      if (body.uid !== env.from || body.id !== env.id) return null;
      const sigOk = await C.verify(ident, peer, "msg", env.sig, bytes);
      return { body, sigOk, chain: env.dm ? "dm" : "pending", hash: await C.sha256(bytes), mine: env.from === this.me.uid };
    } catch { return null; }
  }

  // Verify one sender's hash chain: every message must point at the hash of the one before.
  async verifyChain(uid) {
    const rows = [...this.view.values()].filter(v => v.body.uid === uid && !v.row.dm).sort((a, b) => a.body.seq - b.body.seq);
    let prevHash = null, prevSeq = null, ok = 0, bad = 0, gaps = 0;
    for (const v of rows) {
      if (!v.hash) v.hash = await C.sha256(C.utf8(JSON.stringify(v.body)));
      let state;
      if (!v.sigOk) state = "bad-sig";
      else if (v.body.seq === 1) state = v.body.prev === "0" ? "ok" : "broken";
      else if (prevSeq === v.body.seq - 1) state = v.body.prev === prevHash ? "ok" : "broken";
      else state = "gap";
      v.chain = state;
      if (state === "ok") ok++; else if (state === "gap") gaps++; else bad++;
      prevHash = v.hash; prevSeq = v.body.seq;
    }
    return { ok, bad, gaps };
  }

  async reverifyAll() {
    // messages whose sender keys just arrived (after a reload / late intro)
    for (const row of await all(this.db, "msgs")) {
      if (this.view.has(row.id)) continue;
      const v = await this.open(row);
      if (v) this.view.set(row.id, { ...v, row });
    }
    const uids = new Set([...this.view.values()].map(v => v.body.uid));
    for (const u of uids) await this.verifyChain(u);
    this.emit("changed");
  }

  // ── sync: pull history from other members' browsers ──────────────
  requestSync() {
    this.syncStats = { got: 0, added: 0, rejected: 0, from: new Set() };
    return this.sendRoom({ k: "sync_req", have: [...this.view.keys()].slice(-3000) });
  }
  async onSyncReq(fromId, d) {
    const have = new Set(d.have || []);
    const rows = (await all(this.db, "msgs")).filter(r => !r.dm && !have.has(r.id))
      .sort((a, b) => a.ts - b.ts).slice(-SYNC_MAX)
      .map(({ id, from, ts, ct, sig }) => ({ id, from, ts, ct, sig }));
    if (rows.length) await this.sendRoom({ k: "sync_res", envs: rows }, fromId);
    else await this.sendRoom({ k: "sync_res", envs: [] }, fromId);
  }
  async onSyncRes(fromId, d) {
    const st = this.syncStats || (this.syncStats = { got: 0, added: 0, rejected: 0, from: new Set() });
    st.from.add(this.members.get(fromId)?.name || "member");
    const touched = new Set();
    for (const env of d.envs || []) {
      st.got++;
      if (this.view.has(env.id)) continue;
      const v = await this.open(env);
      if (!v || !v.sigOk) { st.rejected++; continue; }
      await tx(this.db, "msgs", "readwrite", s => s.put({ ...env, reactions: {} }));
      this.view.set(env.id, { ...v, row: env });
      touched.add(env.from); st.added++;
    }
    let ok = 0, bad = 0, gaps = 0;
    for (const u of touched) { const r = await this.verifyChain(u); ok += r.ok; bad += r.bad; gaps += r.gaps; }
    this.emit("changed");
    this.emit("synced", { from: [...st.from], added: st.added, rejected: st.rejected + bad, gaps });
  }

  // ── extras ───────────────────────────────────────────────────────
  async react(msgId, emoji) {
    await this.applyReaction(this.me.uid, msgId, emoji);
    const v = this.view.get(msgId);
    if (v?.row.dm) {
      const other = [...this.members.values()].find(m => m.uid === (v.row.from === this.me.uid ? v.row.peer : v.row.from));
      if (other) await this.sendPair(other.id, { k: "react", id: msgId, emoji });
    } else await this.sendRoom({ k: "react", id: msgId, emoji });
  }
  async applyReaction(uid, msgId, emoji) {
    const v = this.view.get(msgId);
    if (!v || !/^.{1,8}$/u.test(emoji)) return;
    const r = v.row.reactions || (v.row.reactions = {});
    const list = new Set(r[emoji] || []);
    list.has(uid) ? list.delete(uid) : list.add(uid);
    if (list.size) r[emoji] = [...list]; else delete r[emoji];
    await tx(this.db, "msgs", "readwrite", s => s.put(v.row));
    this.emit("changed");
  }

  async flush() {
    await tx(this.db, "msgs", "readwrite", s => s.clear());
    this.view.clear();
    this.emit("changed");
  }

  async destroy() {
    try { this.db?.close(); } catch {}
    await new Promise(r => { const q = indexedDB.deleteDatabase(this.dbName); q.onsuccess = q.onerror = q.onblocked = () => r(); });
  }

  messages(peerUid) {
    return [...this.view.values()]
      .filter(v => peerUid ? (v.row.dm && v.row.peer === peerUid) : !v.row.dm)
      .sort((a, b) => a.body.ts - b.body.ts || (a.body.id < b.body.id ? -1 : 1));
  }

  // files metadata (for resumable transfers) lives in the same per-room database
  fileMeta(fileId) { return tx(this.db, "files", "readonly", s => s.get(fileId)); }
  putFileMeta(meta) { return tx(this.db, "files", "readwrite", s => s.put(meta)); }
  delFileMeta(fileId) { return tx(this.db, "files", "readwrite", s => s.delete(fileId)); }
}
