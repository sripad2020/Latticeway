// VoQUIC end-to-end crypto. The gateway never sees any of these keys.
//
//  * room key     : HKDF-SHA256 of a 256-bit room secret that only travels in
//                   the room code (out of band); AES-256-GCM for room traffic
//  * signatures   : the device's enrolled Ed25519 + ML-DSA-87 identity, held by
//                   the app (never by this page); bound to the peer id the
//                   gateway attests, so keys cannot be swapped by anyone
//  * pairwise keys: hybrid X25519 + ML-KEM-1024 (post-quantum), one per pair
//                   of members per room, for private messages, calls and files
//  * bulk crypto  : AES-256-GCM in this page (WebCrypto) for speed
const enc = new TextEncoder(), dec = new TextDecoder();
const subtle = crypto.subtle;
const invoke = window.__TAURI__.core.invoke;

export const b64u = {
  enc(buf) {
    const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let s = "";
    for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
  dec(str) {
    const s = atob(str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4));
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  },
};
export const hex = buf => [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, "0")).join("");
export const rand = n => crypto.getRandomValues(new Uint8Array(n));
export const utf8 = s => enc.encode(s);
export const unutf8 = b => dec.decode(b);

// ── room code ──────────────────────────────────────────────────────────
const B32 = "abcdefghijkmnpqrstuvwxyz23456789";
export function newRoom() {
  const id = [...rand(10)].map(x => B32[x % B32.length]).join("");
  return { roomId: id, secret: b64u.enc(rand(32)) };   // 256-bit secret
}
export function parseRoomLink(text) {
  const m = String(text || "").trim().match(/([a-z0-9]{6,64})\.([A-Za-z0-9_-]{16,64})\s*$/);
  return m ? { roomId: m[1], secret: m[2] } : null;
}

export async function deriveRoom(roomId, secret) {
  const base = await subtle.importKey("raw", b64u.dec(secret), "HKDF", false, ["deriveKey", "deriveBits"]);
  const salt = utf8("zt-voquic:" + roomId);
  const roomKey = await subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: utf8("room-key") },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  // The gateway stores this to check that joiners hold the code; it can't derive keys from it.
  const auth = hex(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: utf8("join-proof") }, base, 256));
  return { roomKey, auth };
}

// ── AES-GCM ────────────────────────────────────────────────────────────
export async function seal(key, bytes, iv = rand(12)) {
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv }, key, bytes));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv); out.set(ct, 12);
  return out;
}
export async function open(key, packed) {
  return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: packed.subarray(0, 12) }, key, packed.subarray(12)));
}
export async function sealJSON(key, obj) { return b64u.enc(await seal(key, utf8(JSON.stringify(obj)))); }
export async function openJSON(key, str) { return JSON.parse(unutf8(await open(key, b64u.dec(str)))); }
export const importMsgKey = b64 => subtle.importKey("raw", b64u.dec(b64), "AES-GCM", false, ["encrypt", "decrypt"]);
export const newMsgKey = () => b64u.enc(rand(32));

// ── device identity (held by the app) ──────────────────────────────────
let idCache = null;
/** { peer, ident, device }: peer id attested by the gateway, encoded public identity. */
export async function deviceIdentity() {
  return idCache || (idCache = await invoke("voq_identity"));
}
/** Hybrid Ed25519 + ML-DSA-87 signature over bytes, for one purpose. */
export async function sign(purpose, bytes) {
  return invoke("voq_sign", { purpose, data: b64u.enc(bytes) });
}
/** Verifies that `ident` belongs to `peer` and signed `bytes` for `purpose`. */
export async function verify(ident, peer, purpose, sigB64, bytes) {
  if (!ident || !peer || !sigB64) return false;
  try { return await invoke("voq_verify", { ident, peer, purpose, data: b64u.enc(bytes), sig: sigB64 }); }
  catch { return false; }
}

// ── pairwise post-quantum keys ─────────────────────────────────────────
// Every member publishes one hybrid KEM offer per room in its signed
// introduction. For each pair, the member with the smaller uid answers the
// other's offer; both end up with the same key and nobody else can.
export const pairContext = (roomId, a, b) => { const [x, y] = [a, b].sort(); return `${roomId}|${x}|${y}`; };
export const kemOffer = roomId => invoke("voq_kem_offer", { room: roomId });
export async function kemEncap(offerB64, ctx) {
  const r = await invoke("voq_kem_encap", { offer: offerB64, ctx });
  return { reply: r.reply, keyB64: r.key };
}
export const kemDecap = (roomId, replyB64, ctx) => invoke("voq_kem_decap", { room: roomId, reply: replyB64, ctx });

export async function sha256(bytes) { return hex(await subtle.digest("SHA-256", bytes)); }

// Short code people compare out loud: same code on every screen = same devices in the room.
const EMOJI = ["🐬", "🦊", "🐼", "🦉", "🐙", "🦋", "🌻", "🍉", "🚀", "⚡", "🎈", "🍀", "🌙", "🔥", "🎧", "🧩"];
export async function safetyCode(peerIds) {
  const h = new Uint8Array(await subtle.digest("SHA-256", utf8([...new Set(peerIds)].sort().join("|"))));
  return [0, 1, 2, 3, 4].map(i => EMOJI[h[i] % 16]).join(" ");
}

// ── app helpers ────────────────────────────────────────────────────────
export const windowLink = () => invoke("voq_window_link");
export const closeWindow = () => invoke("voq_close_window");
export const openRoomWindow = (link, mode) => invoke("voq_open_window", { link, mode });
