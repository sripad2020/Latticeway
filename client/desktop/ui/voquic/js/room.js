import * as C from "./crypto.js";
import { Transport } from "./transport.js";
import { Chat } from "./chat.js";
import { Voice, mosScore } from "./voice.js";
import { Files } from "./files.js";

const $ = s => document.querySelector(s);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const COLORS = ["#2f6bff", "#ff3d8b", "#e0a400", "#8a4dff", "#13a8a0", "#ff7a1a"];
const colorOf = uid => COLORS[parseInt(String(uid).slice(0, 6), 16) % COLORS.length || 0];
const initials = n => (n || "?").split(/\s+/).map(w => w[0]).join("").slice(0, 2).toUpperCase();
const fmtBytes = b => b >= 1024 ** 3 ? (b / 1024 ** 3).toFixed(2) + " GB" : b >= 1024 ** 2 ? (b / 1024 ** 2).toFixed(1) + " MB" : b >= 1024 ? (b / 1024).toFixed(0) + " KB" : b + " B";
const fmtTime = ts => new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
const short = h => h ? h.slice(0, 4) + " " + h.slice(4, 8) + " " + h.slice(8, 12) + " " + h.slice(12, 16) : "—";

function toast(msg, ms = 3400) {
  const t = $("#toast"); t.textContent = msg; t.classList.add("on");
  clearTimeout(toast.h); toast.h = setTimeout(() => t.classList.remove("on"), ms);
}

// ── room code ─────────────────────────────────────────────────────────
// The app hands this window its room code (never part of any URL) and tells it who we are.
const W = await C.windowLink().catch(() => ({}));
const link = C.parseRoomLink(W.link);
// "call" mode is a standalone call: the same room machinery, shown as just a call
const MODE = W.mode === "call" ? "call" : "room";
document.body.dataset.mode = MODE;
const S = { // app state
  transport: null, chat: null, voice: null, files: null, me: null, tab: "room", unread: new Map(),
  // call: null | { ch: "room", key } for the group call | { ch: "p:…", key, peer } for a private call
  call: null, ring: null,
  inCall: new Map(),   // member id -> "room" | "priv"
  whisperTo: 0, migrations: 0, hist: [], lastStats: null, typingAt: 0,
};
const RING_MS = 30000;
const nameOf = id => S.chat?.members.get(id)?.name || "someone";
// Per-room state is kept on this device (the app's private profile), so reopening a room
// shows its history and resumes the seat within the grace period.
const saveKey = link ? `vq:${link.roomId}` : null;
const saved = (() => { try { return JSON.parse(localStorage.getItem(saveKey) || "null"); } catch { return null; } })();
function persist(extra = {}) {
  if (!saveKey) return;
  const cur = (() => { try { return JSON.parse(localStorage.getItem(saveKey) || "{}"); } catch { return {}; } })();
  localStorage.setItem(saveKey, JSON.stringify({ ...cur, ...extra }));
}

// ── event log (connection panel) ──────────────────────────────────────
const t0 = performance.now();
function logEv(text, cls = "") {
  const li = el("li");
  li.append(el("span", "t", ((performance.now() - t0) / 1000).toFixed(1).padStart(6, " ") + "s"), el("span", cls, text));
  const log = $("#evlog"); log.append(li);
  while (log.children.length > 200) log.firstChild.remove();
  log.scrollTop = log.scrollHeight;
}

function setStatus(state, extra) {
  const s = $("#status");
  s.className = "status st-" + state;
  $("#statusText").textContent = extra || { online: "connected · post-quantum", connecting: "connecting", reconnecting: "reconnecting…", failed: "offline" }[state] || state;
}

// ── join ──────────────────────────────────────────────────────────────
function boot() {
  if (MODE === "call") {
    document.title = "Latticeway Call";
    $("#joinScreen .kicker").textContent = "Call";
    $("#joinScreen h1").textContent = "Join the call";
    $("#joinScreen p").textContent = "An end-to-end encrypted voice call between enrolled devices, over your post-quantum Latticeway connection.";
    $("#joinBtn").textContent = "Join call";
    $("#invTitle").textContent = "Invite to the call";
    goPane("people");
    if (link) $("#fullRoom").onclick = e => { e.preventDefault(); C.openRoomWindow(`${link.roomId}.${link.secret}`, "room").catch(err => toast(String(err))); };
  }
  if (!link) {
    $("#joinScreen h1").textContent = "Room code missing";
    $("#joinScreen p").textContent = W.link === undefined ? "Unlock the Latticeway Client and open the room from Calls." : "That room code is not valid.";
    $(".field").hidden = true;
    $("#joinBtn").textContent = "Close";
    $("#joinBtn").onclick = () => C.closeWindow();
    setStatus("failed", "no room");
    return;
  }
  $("#roomChip").textContent = link.roomId;
  const nm = saved?.name || localStorage.getItem("vq:name") || W.device || "";
  $("#nameInput").value = nm;
  $("#joinBtn").onclick = () => join();
  $("#nameInput").addEventListener("keydown", e => { if (e.key === "Enter") join(); });
  if (!("AudioEncoder" in window)) $("#joinErr").textContent = "Voice needs WebCodecs; update Microsoft Edge WebView2. Chat and files still work.";
  if (saved?.token && saved?.msgKey) join();   // reopened inside the grace window: resume the same seat
  else $("#nameInput").focus();
}

async function join() {
  const name = ($("#nameInput").value || "").trim().slice(0, 32);
  if (!name) { $("#joinErr").textContent = "Please enter your name"; return; }
  localStorage.setItem("vq:name", name);
  $("#joinBtn").disabled = true; $("#joinErr").textContent = "";
  try {
    const { roomKey, auth } = await C.deriveRoom(link.roomId, link.secret);
    // Signing keys stay in the app; this page only holds the AES key for its own messages.
    const dev = await C.deviceIdentity();
    const msgKeyB64 = saved?.msgKey || C.newMsgKey();
    const identity = { ...dev, msgKeyB64, msgKey: await C.importMsgKey(msgKeyB64) };
    persist({ name, msgKey: msgKeyB64 });
    const transport = new Transport({ roomId: link.roomId, auth, name, token: saved?.token });
    const chat = new Chat({ roomId: link.roomId, roomKey, identity, transport, saved });
    await chat.init();
    Object.assign(S, { transport, chat, roomKey, identity, name });
    S.files = new Files({ transport, chat });
    wire();
    $("#joinScreen").hidden = true; $("#app").hidden = false; $("#mtabs").hidden = false;
    renderAll();
    await transport.start();
  } catch (e) {
    $("#joinBtn").disabled = false;
    $("#joinErr").textContent = e.message || String(e);
  }
}

// ── wiring ────────────────────────────────────────────────────────────
function wire() {
  const { transport: T, chat: CH, files: F } = S;

  T.addEventListener("state", e => {
    setStatus(e.detail);
    if (e.detail === "reconnecting") logEv("connection lost · resuming seat…", "warn");
  });
  T.addEventListener("log", e => logEv(e.detail.text, e.detail.level === "warn" ? "warn" : "info"));
  T.addEventListener("netchange", e => logEv(`network change detected (${e.detail})`, "warn"));
  T.addEventListener("fatal", e => {
    $("#app").hidden = true; $("#mtabs").hidden = true; $("#joinScreen").hidden = false;
    $("#joinErr").textContent = e.detail?.message || "Could not connect";
    $("#joinBtn").disabled = false;
    if (/wrong room key|bad room link|revoked/.test(e.detail?.message || "")) localStorage.removeItem(saveKey);
  });

  T.addEventListener("welcome", async e => {
    const w = e.detail;
    const fresh = !w.resumed;
    if (fresh && saved?.uid && saved.uid !== w.you.uid && !S.me) {
      // our old seat expired: the room already shredded it, so drop our stale copy too
      await CH.flush();
      CH.seq = 0; CH.prev = "0";
    }
    S.me = { id: w.you.id, uid: w.you.uid, name: w.you.name, peer: w.you.peer, device: w.you.device };
    CH.setMe(S.me);
    persist({ token: w.you.token, uid: w.you.uid, seq: CH.seq, prev: CH.prev });
    for (const m of w.members) await CH.addMember(m);
    $("#cidOrig").textContent = short(w.conn.session);
    $("#cidNow").textContent = short(w.conn.path);
    $("#addrNow").textContent = w.conn.addr;
    setLab(w.features?.lab !== false);
    if (w.resumed) {
      logEv(`resumed same seat on a new post-quantum session in ${w.downtime ? Math.round(w.downtime) + " ms" : "—"}`, "ok");
      if (w.downtime) toast(`Back online in ${Math.round(w.downtime)} ms. Same seat, nothing lost.`);
      ["#cidOrig", "#cidNow", "#addrNow"].forEach(s => flash($(s)));
    } else {
      logEv(`connected as ${w.you.device} · QUIC + ZTSL (ML-KEM-1024, ML-DSA-87) · ${w.conn.addr}`, "ok");
    }
    await CH.announce();
    if (S.call) { T.send({ t: "call", on: true, ch: S.call.ch }); announceCall(); }
    else if (MODE === "call" && !S.autoJoined) { S.autoJoined = true; joinCall(); }   // a call link puts you straight in the call
    await CH.reverifyAll();
    renderAll();
  });

  T.addEventListener("control", async e => {
    const m = e.detail;
    if (m.t === "member_join") {
      await CH.addMember(m.member);
      await CH.announce(m.member.id);
      if (S.call) announceCall(m.member.id);
      sysMsg(`${m.member.name} joined`);
      logEv(`${m.member.name} joined the room`, "info");
    } else if (m.t === "member_leave") {
      const who = CH.members.get(m.id);
      S.voice?.removePeer(m.id); S.inCall.delete(m.id); F.onMemberGone(m.id);
      if (S.ring?.peer === m.id) clearRing();
      if (S.call?.peer === m.id) { await stopVoice(); toast(`${who?.name || "They"} left, so the private call ended`); }
      await CH.onLeave(m.id, m.uid);
      if (S.tab === m.uid) S.tab = "room";
    } else if (m.t === "member_state") {
      const who = CH.members.get(m.id);
      if (who) { who.state = m.state; logEv(`${who.name} ${m.state === "online" ? "is back" : "is reconnecting"}`, m.state === "online" ? "ok" : "warn"); }
      if (m.state === "online") F.onMemberOnline(m.id);
      renderMembers();
    } else if (m.t === "relay") {
      await onRelay(m.from, m.data);
    } else if (m.t === "path") {
      S.migrations++;
      $("#migrations").textContent = `${S.migrations} handover${S.migrations === 1 ? "" : "s"}`;
      $("#addrNow").textContent = m.to; $("#cidNow").textContent = short(m.path);
      flash($("#addrNow")); flash($("#cidNow"));
      logEv(`path migrated ${m.from} → ${m.to}`, "ok");
      logEv(`same post-quantum session ${String(m.session).slice(0, 8)} · QUIC connection kept`, "ok");
      toast("Network switched. Same QUIC connection, call never dropped.");
    } else if (m.t === "impair_ok") {
      if (m.enabled === false) { setLab(false); return; }
      const on = m.loss || m.jitter || m.latency || m.bandwidth;
      $("#labState").textContent = on ? "active" : "off";
      if (on) logEv(`lab: ${m.loss}% loss · ${m.jitter} ms jitter · +${m.latency} ms · ${m.bandwidth ? m.bandwidth + " kbps link" : "no bandwidth cap"}`, "warn");
    }
  });

  CH.addEventListener("members", () => { renderMembers(); renderTabs(); });
  CH.addEventListener("changed", () => renderMessages());
  CH.addEventListener("saved", e => persist({ seq: e.detail.seq, prev: e.detail.prev }));
  CH.addEventListener("incoming", e => {
    const key = e.detail.dm ? e.detail.from.uid : "room";
    if (key !== S.tab || document.hidden) S.unread.set(key, (S.unread.get(key) || 0) + 1);
    if (document.body.dataset.pane !== "chat") document.querySelector('.mtabs [data-go="chat"]').classList.add("ping");
    renderTabs();
  });
  CH.addEventListener("shred", e => {
    sysMsg(`${e.detail.name} left. Their key was destroyed and ${e.detail.count} message${e.detail.count === 1 ? "" : "s"} shredded`);
    logEv(`${e.detail.name} left · crypto-shredded ${e.detail.count} messages`, "bad");
  });
  CH.addEventListener("keyfail", e => {
    logEv(`⚠ ${e.detail.name}: identity check failed (introduction not signed by device ${e.detail.device})`, "bad");
    toast(`Could not verify ${e.detail.name}'s device identity. Their messages are not trusted.`, 6000);
  });
  CH.addEventListener("synced", e => {
    const d = e.detail;
    const v = d.rejected ? `⚠ ${d.rejected} rejected (bad signature/chain)` : "all signatures ✓ · chains verified";
    toast(`Synced ${d.added} message${d.added === 1 ? "" : "s"} from ${d.from.join(", ")}. ${v}`, 5000);
    logEv(`sync: +${d.added} from ${d.from.join(", ")} · ${v}`, d.rejected ? "bad" : "ok");
  });

  F.addEventListener("changed", () => renderTransfers());
  F.addEventListener("offer", e => { toast(`${e.detail.peer} wants to send you ${e.detail.name} (${fmtBytes(e.detail.size)})`, 6000); document.querySelector('.mtabs [data-go="files"]').classList.add("ping"); });
  F.addEventListener("resumed", e => { logEv(`transfer “${e.detail.name}” resumed at byte ${e.detail.byte.toLocaleString("en-IN")}`, "ok"); toast(`Resumed at byte ${e.detail.byte.toLocaleString("en-IN")}, not from zero`); });
  F.addEventListener("complete", e => { logEv(`transfer “${e.detail.name}” complete (${fmtBytes(e.detail.size)})`, "ok"); });

  // UI
  $("#composer").addEventListener("submit", e => { e.preventDefault(); sendMsg(); });
  $("#msgInput").addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); sendMsg(); } });
  $("#msgInput").addEventListener("input", e => {
    const ta = e.target; ta.style.height = "auto"; ta.style.height = Math.min(140, ta.scrollHeight) + "px";
    const now = Date.now();
    if (now - S.typingAt > 2500 && ta.value) {
      S.typingAt = now;
      const to = dmTarget();
      if (to) CH.sendPair(to.id, { k: "typing" }).catch(() => {}); else CH.sendRoom({ k: "typing" });
    }
  });
  $("#syncBtn").onclick = () => { CH.requestSync(); toast("Asking other members' devices for history…"); logEv("sync requested from members", "info"); };
  $("#flushBtn").onclick = async () => { if (confirm("Delete this room's chat from this device? It can't be undone (others keep theirs).")) { await CH.flush(); sysMsg("You flushed your local chat"); } };
  $("#callBtn").onclick = () => {
    if (S.ring?.dir === "out") return cancelRing();
    if (S.call?.peer) return endPrivate(true);
    return S.call ? leaveCall() : joinCall();
  };
  $("#ringYes").onclick = acceptRing;
  $("#ringNo").onclick = declineRing;
  $("#muteBtn").onclick = () => {
    if (!S.voice) return;
    const m = !S.voice.muted; S.voice.setMuted(m);
    $("#muteBtn").textContent = m ? "Unmute" : "Mute"; $("#muteBtn").classList.toggle("muted-on", m);
    announceCall();
  };
  $("#privacyT").onchange = async e => {
    if (S.voice) await S.voice.setPrivacy(e.target.checked);
    logEv(e.target.checked ? "privacy mode on: constant-size, constant-rate packets" : "privacy mode off", "info");
    toast(e.target.checked ? "Privacy mode on: observers can't tell when you speak" : "Privacy mode off");
  };
  $("#lowbwT").onchange = async e => {
    if (S.voice) await S.voice.setLowBandwidth(e.target.checked);
    logEv(e.target.checked ? "2G mode: 8 kbps Opus + 3 spread FEC copies" : "HD mode: 40 kbps Opus", "info");
  };
  $("#inviteBtn").onclick = openInvite;
  $("#closeInvite").onclick = () => $("#inviteModal").hidden = true;
  $("#inviteModal").onclick = e => { if (e.target.id === "inviteModal") $("#inviteModal").hidden = true; };
  $("#copyBtn").onclick = async () => { try { await navigator.clipboard.writeText($("#inviteLink").value); toast("Link copied"); } catch { $("#inviteLink").select(); } };
  $("#leaveBtn").onclick = leave;
  $("#fileInput").onchange = async e => {
    const f = e.target.files[0]; e.target.value = "";
    if (!f || !S.fileTo) return;
    try { await F.send(f, S.fileTo); toast(`Offering ${f.name} (${fmtBytes(f.size)})`); }
    catch (err) { toast(err.message); }
  };
  document.querySelectorAll(".mtabs button").forEach(b => b.onclick = () => {
    document.body.dataset.pane = b.dataset.go;
    document.querySelectorAll(".mtabs button").forEach(x => x.classList.toggle("on", x === b));
    b.classList.remove("ping");
  });

  // network lab
  const lab = [["#lLoss", "#lvLoss", "%"], ["#lJit", "#lvJit", " ms"], ["#lLat", "#lvLat", " ms"], ["#lBw", "#lvBw", ""]];
  const BW_STEPS = [0, 16, 20, 24, 32, 40, 48, 64, 80, 96, 128, 160, 192, 256, 384, 512];   // kbit/s, 0 = unlimited
  let labT;
  const sendLab = () => {
    lab.forEach(([s, v, u]) => { $(v).textContent = $(s).value + u; $(s).style.setProperty("--p", ($(s).value / $(s).max * 100) + "%"); });
    const bw = BW_STEPS[+$("#lBw").value];
    $("#lvBw").textContent = bw ? `${bw} kbps` : "unlimited";
    clearTimeout(labT);
    labT = setTimeout(() => T.send({ t: "impair", loss: +$("#lLoss").value, jitter: +$("#lJit").value, latency: +$("#lLat").value, bandwidth: bw }), 120);
  };
  lab.forEach(([s]) => $(s).addEventListener("input", sendLab));
  $("#labReset").onclick = () => { lab.forEach(([s]) => $(s).value = 0); sendLab(); };
  sendLab.call();

  // whisper lasts exactly as long as the button is held, wherever the pointer is released
  const endWhisper = () => { if (S.whisperTo) { setWhisper(S.whisperTo, false); renderMembers(); } };
  ["pointerup", "pointercancel", "blur"].forEach(ev => addEventListener(ev, endWhisper));
  setInterval(updateLive, 1000);
  setInterval(() => renderTyping(), 1000);
  addEventListener("pagehide", () => persist({ seq: CH.seq, prev: CH.prev }));
}

async function onRelay(fromId, data) {
  const { chat: CH, files: F } = S;
  const d = await CH.decodeRelay(fromId, data);
  if (!d) return;
  const who = CH.members.get(fromId);
  switch (d.k) {
    case "intro": await CH.onIntro(fromId, d); updateSafety(); break;
    case "kem": await CH.onKem(fromId, d); renderMembers(); break;
    case "msg": await CH.onEnvelope(fromId, d.env, false); break;
    case "dm": if (d._private) await CH.onEnvelope(fromId, d.env, true); break;
    case "typing": if (who) { who.typingAt = Date.now(); who.typingDm = !!d._private; renderTyping(); } break;
    case "react": if (who) await CH.applyReaction(who.uid, d.id, d.emoji); break;
    case "sync_req": await CH.onSyncReq(fromId, d); break;
    case "sync_res": await CH.onSyncRes(fromId, d); break;
    case "fec": S.voice?.onReport(fromId, d); break;
    case "pcall": if (d._private) await onPrivateCall(fromId, d); break;
    case "call":
      if (d.on) S.inCall.set(fromId, d.priv ? "priv" : "room"); else S.inCall.delete(fromId);
      if (who) who.muted = !!d.muted;
      renderMembers(); break;
    case "file_offer": if (d._private) await F.onOffer(fromId, d); break;
    case "file_accept": if (d._private) await F.onAccept(fromId, d); break;
    case "file_ack": if (d._private) F.onAck(fromId, d); break;
    case "file_cancel": if (d._private) F.onCancel(fromId, d); break;
  }
}

// ── call ──────────────────────────────────────────────────────────────
// One voice engine at a time, in one "call channel": the room's group call ("room", encrypted
// with the room key) or a private 1:1 call ("p:<random>", encrypted with a fresh key that only
// the two callers have). The server relays voice only between members on the same channel.
async function startVoice(call) {
  const v = new Voice(S.transport, call.key);
  v.privacy = $("#privacyT").checked; v.lowBw = $("#lowbwT").checked;
  await v.start();
  S.voice = v; S.call = call;
  v.addEventListener("stats", e => { S.lastStats = e.detail; });
  v.addEventListener("report", e => { const { to, ...rep } = e.detail; S.chat.sendRoom({ k: "fec", ...rep }, to); });
  v.addEventListener("bitrate", e => logEv(`bandwidth control: ${(e.detail.from / 1000).toFixed(0)} → ${(e.detail.to / 1000).toFixed(0)} kbps · ${e.detail.why}`, e.detail.to < e.detail.from ? "warn" : "info"));
  S.files.congested = () => !!S.voice?.congested;
  v.addEventListener("fecmode", e => logEv(`adaptive FEC → ${e.detail.why} (loss ${e.detail.loss.toFixed(1)}%, burst ${e.detail.burst.toFixed(1)})`, "info"));
  v.addEventListener("rewind", e => { logEv(`rewind: replaying ${e.detail.ms} ms of speech held during the outage`, "ok"); toast(`Rewound ${(e.detail.ms / 1000).toFixed(1)} s of your speech. Nothing lost.`); });
  v.addEventListener("error", e => logEv(`voice: ${e.detail}`, "bad"));
  $("#muteBtn").disabled = false;
  S.transport.send({ t: "call", on: true, ch: call.ch });
  announceCall();
  logEv(`${call.peer ? "private call with " + nameOf(call.peer) : "joined group call"} · ${v.codecInfo} · AES-256-GCM + ZTSL-D datagrams`, "ok");
  renderCall(); renderMembers();
}

async function stopVoice() {
  const v = S.voice;
  if (!v) return;
  if (S.whisperTo) setWhisper(S.whisperTo, false);
  S.voice = null; S.call = null;
  await v.stop();
  S.transport.send({ t: "call", on: false });
  announceCall();
  $("#muteBtn").disabled = true; $("#muteBtn").textContent = "Mute"; $("#muteBtn").classList.remove("muted-on");
  $("#micBar").style.height = "0";
  S.lastStats = null;
  renderCall(); renderMembers(); renderQuality(null);
}

// tell the room whether we're in a call (and whether it's a private one, but never with whom)
function announceCall(to) {
  if (!S.chat?.me) return;
  S.chat.sendRoom({ k: "call", on: !!S.call, priv: !!S.call?.peer, muted: !!S.voice?.muted }, to);
}

function micError(e) {
  toast(e.name === "NotAllowedError" ? "Microphone permission is needed for calls" : (e.message || String(e)), 5000);
}

async function joinCall() {
  const btn = $("#callBtn");
  btn.disabled = true;
  try { await startVoice({ ch: "room", key: S.roomKey }); }
  catch (e) { micError(e); }
  btn.disabled = false;
}

async function leaveCall() {
  await stopVoice();
  logEv("left call", "info");
}

// ── private 1:1 calls ─────────────────────────────────────────────────
// Signalling travels as private (pair-key encrypted) messages: ring → accept / decline / busy,
// cancel (caller gave up), end (hang up). The ring carries the call's fresh voice key, so the
// group (who share the room key) can't decode it even if the packets reached them.
async function callPeer(id) {
  if (S.ring || S.call?.peer) return;
  const ch = "p:" + C.hex(C.rand(12));
  const key = C.b64u.enc(C.rand(32));
  try { await S.chat.sendPair(id, { k: "pcall", a: "ring", ch, key }); }
  catch (e) { toast(e.message); return; }
  S.ring = { dir: "out", peer: id, ch, key, timer: setTimeout(() => { cancelRing(); toast(`${nameOf(id)} didn't answer`); }, RING_MS) };
  logEv(`calling ${nameOf(id)} privately…`, "info");
  renderCall(); renderMembers();
  if (document.body.dataset.pane !== "people") goPane("people");
}

function clearRing() {
  if (!S.ring) return;
  clearTimeout(S.ring.timer);
  stopRingTone();
  $("#ringModal").hidden = true;
  S.ring = null;
  renderCall(); renderMembers();
}

function cancelRing() {
  const r = S.ring;
  if (!r) return;
  if (r.dir === "out") S.chat.sendPair(r.peer, { k: "pcall", a: "cancel", ch: r.ch }).catch(() => {});
  clearRing();
}

function showRing(from) {
  const m = S.chat.members.get(from);
  const av = $("#ringAv");
  av.textContent = initials(m?.name); av.style.background = colorOf(m?.uid || "0");
  $("#ringTitle").textContent = `${nameOf(from)} is calling you`;
  $("#ringSub").textContent = S.call
    ? "Accepting moves you out of the group call into a private 1:1 call."
    : "A private 1:1 call. Only the two of you will hear each other.";
  $("#ringModal").hidden = false;
  $("#ringYes").focus();
  startRingTone();
  navigator.vibrate?.([300, 200, 300]);
}

async function onPrivateCall(from, d) {
  const who = nameOf(from), r = S.ring;
  switch (d.a) {
    case "ring":
      if (typeof d.ch !== "string" || !/^p:[0-9a-f]{24}$/.test(d.ch) || typeof d.key !== "string") return;
      if (S.ring || S.call?.peer) {
        S.chat.sendPair(from, { k: "pcall", a: "busy", ch: d.ch }).catch(() => {});
        sysMsg(`Missed a private call from ${who} (you were busy)`);
        return;
      }
      S.ring = { dir: "in", peer: from, ch: d.ch, key: d.key,
        timer: setTimeout(() => { clearRing(); sysMsg(`Missed private call from ${who}`); }, RING_MS + 2000) };
      logEv(`${who} is calling you privately`, "info");
      showRing(from);
      renderMembers();
      break;
    case "cancel":
      if (r?.dir === "in" && r.peer === from && r.ch === d.ch) { clearRing(); sysMsg(`Missed private call from ${who}`); toast(`Missed call from ${who}`); }
      break;
    case "decline":
    case "busy":
      if (r?.dir === "out" && r.peer === from && r.ch === d.ch) {
        clearRing();
        const msg = d.a === "busy" ? `${who} is on another call` : `${who} declined the call`;
        toast(msg); logEv(msg, "warn");
      }
      break;
    case "accept":
      if (r?.dir === "out" && r.peer === from && r.ch === d.ch) { clearRing(); await enterPrivate(from, d.ch, r.key); }
      break;
    case "end":
      if (S.call?.peer === from && S.call.ch === d.ch) { await stopVoice(); toast(`${who} ended the call`); logEv(`private call with ${who} ended`, "info"); }
      break;
  }
}

async function enterPrivate(peer, ch, keyB64) {
  try {
    if (S.voice) await stopVoice();          // leaves the group call, if we were in it
    await startVoice({ ch, key: await C.importMsgKey(keyB64), peer });
    toast(`🔒 Private call with ${nameOf(peer)}`);
  } catch (e) {
    micError(e);
    S.chat.sendPair(peer, { k: "pcall", a: "end", ch }).catch(() => {});
  }
}

async function acceptRing() {
  const r = S.ring;
  if (!r || r.dir !== "in") return;
  clearRing();
  S.chat.sendPair(r.peer, { k: "pcall", a: "accept", ch: r.ch }).catch(() => {});
  await enterPrivate(r.peer, r.ch, r.key);
}

function declineRing() {
  const r = S.ring;
  if (!r || r.dir !== "in") return;
  S.chat.sendPair(r.peer, { k: "pcall", a: "decline", ch: r.ch }).catch(() => {});
  logEv(`declined private call from ${nameOf(r.peer)}`, "info");
  clearRing();
}

async function endPrivate(notify) {
  const c = S.call;
  if (!c?.peer) return;
  if (notify) S.chat.sendPair(c.peer, { k: "pcall", a: "end", ch: c.ch }).catch(() => {});
  await stopVoice();
  logEv(`private call with ${nameOf(c.peer)} ended`, "info");
}

let ringCtx, ringTimer;
function startRingTone() {
  try {
    ringCtx = ringCtx || new AudioContext();
    ringCtx.resume?.();
    const beep = () => [0, 0.28].forEach((dt, i) => {
      const t = ringCtx.currentTime + dt, o = ringCtx.createOscillator(), g = ringCtx.createGain();
      o.frequency.value = i ? 660 : 880;
      g.gain.setValueAtTime(0.0001, t); g.gain.exponentialRampToValueAtTime(0.12, t + 0.02); g.gain.exponentialRampToValueAtTime(0.0001, t + 0.24);
      o.connect(g).connect(ringCtx.destination); o.start(t); o.stop(t + 0.26);
    });
    beep(); ringTimer = setInterval(beep, 2000);
  } catch { /* no audio output: the dialog still shows */ }
}
function stopRingTone() { clearInterval(ringTimer); ringTimer = null; }

function renderCall() {
  const r = S.ring, c = S.call, btn = $("#callBtn");
  let title = MODE === "call" ? "Call" : "Group call";
  let sub = "Not connected to the call", label = MODE === "call" ? "🎙 Join call" : "🎙 Join group call";
  if (r?.dir === "out") { title = `Calling ${nameOf(r.peer)}…`; sub = "Private call · ringing"; label = "Cancel"; }
  else if (c?.peer) { title = `🔒 ${nameOf(c.peer)}`; sub = `Private call · ${S.voice?.codecInfo || ""}`; label = "End call"; }
  else if (c) { sub = S.voice?.codecInfo || ""; label = "Leave call"; }
  $("#callTitle").textContent = title;
  $("#callSub").textContent = sub;
  btn.textContent = label;
  btn.classList.toggle("in-call", !!(c || r?.dir === "out"));
  $("#callcard").classList.toggle("private", !!(c?.peer || r?.dir === "out"));
  $("#whisperHint").hidden = !!(c?.peer || r?.dir === "out");
}

function setWhisper(id, on) {
  if (on && S.call?.ch !== "room") { toast("Join the group call first"); return; }
  S.whisperTo = on ? id : 0;
  S.voice?.setWhisper(S.whisperTo);
  const who = S.chat.members.get(id);
  $("#whisperHint").classList.toggle("on", on);
  $("#whisperHint").innerHTML = on ? `🤫 Whispering only to <b></b>…` : "Hold <b>🤫</b> next to someone to whisper only to them.";
  if (on) $("#whisperHint b").textContent = who?.name || "";
}

async function leave() {
  if (!confirm(MODE === "call" ? "Hang up and leave this call?" : "Leave this room? Your messages will be shredded from everyone's browsers.")) return;
  if (S.ring) cancelRing();
  if (S.call?.peer) S.chat.sendPair(S.call.peer, { k: "pcall", a: "end", ch: S.call.ch }).catch(() => {});
  await S.voice?.stop();
  for (const x of S.files?.list() || []) if (x.dir === "in" && x.state !== "done") await S.files.discard(x.fileId);
  S.transport?.leave();
  await S.chat?.destroy();
  localStorage.removeItem(saveKey);
  setTimeout(() => C.closeWindow(), 400);
}

// ── rendering ─────────────────────────────────────────────────────────
function flash(node) { node.classList.remove("flash"); void node.offsetWidth; node.classList.add("flash"); }

function avatar(name, uid, speaking, state) {
  const a = el("span", "avatar" + (speaking ? " speaking" : ""), initials(name));
  a.style.background = colorOf(uid);
  if (state) { const d = el("i", "dot" + (state === "reconnecting" ? " rc" : "")); a.append(d); }
  return a;
}

function renderAll() { renderCall(); renderMembers(); renderTabs(); renderMessages(); renderTransfers(); updateSafety(); }

async function updateSafety() {
  if (!S.chat?.me) return;
  $("#safety").textContent = await S.chat.safetyCode();
}

function renderMembers() {
  const ul = $("#memberList"); if (!ul || !S.chat) return;
  ul.replaceChildren();
  const peers = S.lastStats?.peers || {};
  if (S.me) {
    const li = el("li", "mrow");
    li.append(avatar(S.me.name, S.me.uid, S.voice && S.voice.myRms > 0.02 && !S.voice.muted, "online"));
    const mine = S.call?.peer ? `🔒 private call with ${nameOf(S.call.peer)}` : S.voice ? "in group call" : "online";
    const nm = el("div", "mname"); nm.append(el("b", null, S.me.name + " (you)"), el("span", null, S.voice?.muted ? mine + " · muted" : mine));
    li.append(nm); ul.append(li);
  }
  for (const m of S.chat.members.values()) {
    const li = el("li", "mrow");
    const p = peers[m.id];
    li.append(avatar(m.name, m.uid, p && p.rms > 0.015, m.state));
    const nm = el("div", "mname");
    const where = S.inCall.get(m.id);
    const sub = m.state === "reconnecting" ? "reconnecting…"
      : S.ring?.peer === m.id ? (S.ring.dir === "out" ? "📞 ringing…" : "📞 calling you…")
      : where === "priv" ? (S.call?.peer === m.id ? "🔒 private call with you" : "📞 on a private call")
      : where === "room" ? (m.muted ? "in group call · muted" : p?.whisper ? "🤫 whispering to you" : "in group call")
      : m.keyFail ? "⚠ identity not verified"
      : !m.msgKey ? "exchanging keys…" : !m.pairKey ? "agreeing private key…" : "online";
    const who = el("b", null, m.name);
    if (m.device) who.append(el("span", "dev" + (m.ident && !m.keyFail ? " ok" : ""), (m.ident && !m.keyFail ? " ✓ " : " ") + m.device));
    nm.append(who, el("span", null, sub));
    nm.title = `${m.name} · device ${m.device || "?"} · ${m.peer || ""}\n${sub}`;
    li.append(nm);
    const act = el("div", "mact");
    const wb = el("button", "icon-btn" + (S.whisperTo === m.id ? " held" : ""), "🤫"); wb.title = "Hold to whisper"; wb.disabled = S.call?.ch !== "room" || where !== "room";
    wb.addEventListener("pointerdown", e => { e.preventDefault(); setWhisper(m.id, true); renderMembers(); });
    const busyWith = S.call?.peer === m.id || S.ring?.peer === m.id;
    const cb = el("button", "icon-btn only-room" + (busyWith ? " held" : ""), "📞");
    cb.title = "Private 1:1 call"; cb.setAttribute("aria-label", `Private call with ${m.name}`);
    cb.disabled = !m.pairKey || m.state !== "online" || !!S.ring || !!S.call?.peer;
    cb.onclick = () => callPeer(m.id);
    const db = el("button", "icon-btn only-room", "💬"); db.title = "Private message"; db.disabled = !m.pairKey;
    db.onclick = () => { S.tab = m.uid; S.unread.delete(m.uid); renderTabs(); renderMessages(); goPane("chat"); $("#msgInput").focus(); };
    const fb = el("button", "icon-btn only-room", "📎"); fb.title = "Send a file (up to 10 GB)"; fb.disabled = !m.pairKey || m.state !== "online";
    fb.onclick = () => { S.fileTo = m.id; $("#fileInput").click(); };
    act.append(wb, cb, db, fb); li.append(act);
    ul.append(li);
  }
  $("#memberCount").textContent = 1 + S.chat.members.size;
  updateSafety();
}

function goPane(p) {
  document.body.dataset.pane = p;
  document.querySelectorAll(".mtabs button").forEach(x => x.classList.toggle("on", x.dataset.go === p));
}

function dmTarget() {
  if (S.tab === "room") return null;
  return [...S.chat.members.values()].find(m => m.uid === S.tab) || null;
}

function renderTabs() {
  const box = $("#chatTabs"); if (!S.chat) return;
  box.replaceChildren();
  const mk = (key, label, dm) => {
    const b = el("button", "tab" + (dm ? " dm" : "") + (S.tab === key ? " on" : ""), label);
    b.setAttribute("role", "tab");
    const u = S.unread.get(key);
    if (u) b.append(el("span", "badge", String(u)));
    b.onclick = () => { S.tab = key; S.unread.delete(key); renderTabs(); renderMessages(); };
    box.append(b);
  };
  mk("room", "# Room", false);
  const dmUids = new Set(S.chat.messages(null) && [...S.chat.view.values()].filter(v => v.row.dm).map(v => v.row.peer));
  if (S.tab !== "room") dmUids.add(S.tab);
  for (const uid of dmUids) {
    const m = [...S.chat.members.values()].find(x => x.uid === uid);
    if (m) mk(uid, "🔒 " + m.name, true);
  }
  if (S.tab !== "room" && !dmTarget()) { S.tab = "room"; renderTabs(); }
  $("#msgInput").placeholder = S.tab === "room" ? "Message the room…" : `Private message to ${dmTarget()?.name || ""}…`;
  $("#syncBtn").hidden = S.tab !== "room";
}

function renderMessages() {
  const box = $("#msgs"); if (!S.chat) return;
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 80;
  const keepSys = [...box.querySelectorAll(".sysmsg")].slice(-6);
  box.replaceChildren();
  const list = S.chat.messages(S.tab === "room" ? null : S.tab);
  if (!list.length) {
    const e = el("div", "empty");
    e.append(el("div", null, S.tab === "room" ? "💬 No messages yet" : "🔒 Private conversation"),
      el("div", "tiny", S.tab === "room" ? "Messages live only in members' browsers. Joined late? Press Sync." : "Only the two of you can read this. Even the server can't."));
    box.append(e);
  }
  for (const v of list) {
    const b = v.body, mine = b.uid === S.me?.uid;
    const row = el("div", "msg" + (mine ? " mine" : "") + (v.row.dm ? (mine ? " dmm" : " dm") : ""));
    row.append(avatar(b.name, b.uid));
    const bub = el("div", "bubble");
    const meta = el("div", "bmeta");
    meta.append(el("b", null, mine ? "You" : b.name), el("span", null, fmtTime(b.ts)));
    const st = v.row.dm ? (v.sigOk ? ["v-ok", "🔒 signed"] : ["v-bad", "⚠ bad signature"])
      : !v.sigOk ? ["v-bad", "⚠ bad signature"] : v.chain === "ok" ? ["v-ok", "✓ verified"] : v.chain === "gap" ? ["v-gap", "⛓ earlier history missing"] : v.chain === "broken" ? ["v-bad", "⚠ chain broken"] : null;
    if (st) { const s = el("span", "vbadge " + st[0], st[1]); s.title = "Signature and hash-chain check"; meta.append(s); }
    bub.append(meta, el("p", "btext", b.text));
    const rx = v.row.reactions || {};
    if (Object.keys(rx).length) {
      const rr = el("div", "reacts");
      for (const [emo, uids] of Object.entries(rx)) {
        const btn = el("button", uids.includes(S.me?.uid) ? "me" : "", `${emo} ${uids.length}`);
        btn.onclick = () => S.chat.react(b.id, emo);
        rr.append(btn);
      }
      bub.append(rr);
    }
    const pop = el("div", "rbar-pop");
    for (const emo of ["👍", "❤️", "😂", "🎉", "🔥"]) { const x = el("button", null, emo); x.onclick = () => S.chat.react(b.id, emo); x.setAttribute("aria-label", "React " + emo); pop.append(x); }
    bub.append(pop);
    row.append(bub);
    box.append(row);
  }
  keepSys.forEach(s => box.append(s));
  if (atBottom) box.scrollTop = box.scrollHeight;
}

function sysMsg(text) {
  const box = $("#msgs");
  box.append(el("div", "sysmsg", text));
  box.scrollTop = box.scrollHeight;
}

function renderTyping() {
  if (!S.chat) return;
  const now = Date.now();
  const who = [...S.chat.members.values()].filter(m => now - (m.typingAt || 0) < 3500 && (S.tab === "room" ? !m.typingDm : m.uid === S.tab && m.typingDm));
  $("#typing").textContent = who.length ? `${who.map(m => m.name).join(", ")} ${who.length > 1 ? "are" : "is"} typing…` : "";
}

async function sendMsg() {
  const ta = $("#msgInput"), text = ta.value.trim();
  if (!text) return;
  const to = dmTarget();
  try {
    await S.chat.send(text, to?.id);
    ta.value = ""; ta.style.height = "";
    S.typingAt = 0;
  } catch (e) { toast(e.message); }
}

function renderTransfers() {
  const ul = $("#tlist"); if (!S.files) return;
  const items = S.files.list();
  ul.replaceChildren();
  if (!items.length) { ul.append(el("li", "empty muted tiny", "Use “📎” next to a person to send a file.")); return; }
  for (const x of items.slice().reverse()) {
    const { done, pct } = S.files.progress(x);
    const li = el("li", "titem" + (x.state === "offered" ? " offer" : "") + (x.state === "done" ? " done" : ""));
    const top = el("div", "ttop");
    top.append(el("span", "tico", x.dir === "out" ? "⬆" : "⬇"));
    const nm = el("div", "tname"); nm.append(el("b", null, x.name), el("span", null, `${x.dir === "out" ? "to" : "from"} ${x.peer} · ${fmtBytes(x.size)}`));
    top.append(nm);
    const pill = el("span", "pill tiny " + ({ sending: "pill-yellow", receiving: "pill-yellow", done: "pill-blue", paused: "pill-pink", cancelled: "", error: "pill-pink", offered: "pill-yellow", waiting: "" }[x.state] || ""), x.state === "error" ? "error" : x.state);
    top.append(pill);
    li.append(top);
    const bar = el("div", "tbar"); const fill = el("i"); fill.style.width = pct.toFixed(1) + "%"; bar.append(fill); li.append(bar);
    const foot = el("div", "tfoot");
    const eta = x.rate > 0 && x.state !== "done" ?` · ${fmtBytes(x.rate)}/s · ${Math.ceil((x.size - done) / x.rate)} s left` : "";
    foot.append(el("span", null, x.error || `${fmtBytes(done)} of ${fmtBytes(x.size)} (${pct.toFixed(1)}%)${eta}`));
    const btns = el("div", "tbtns");
    const btn = (label, cls, fn) => { const b = el("button", "btn btn-xs " + cls, label); b.onclick = fn; btns.append(b); };
    if (x.state === "offered") { btn("Accept", "btn-primary", () => S.files.accept(x.fileId)); btn("Decline", "btn-ghost", () => S.files.decline(x.fileId)); }
    else if (x.state === "done" && x.dir === "in") { btn("Save", "btn-primary", () => S.files.save(x.fileId)); btn("Remove", "btn-ghost", () => S.files.discard(x.fileId)); }
    else if (["sending", "receiving", "waiting", "paused"].includes(x.state)) btn("Cancel", "btn-ghost", () => S.files.cancel(x.fileId));
    foot.append(btns);
    li.append(foot);
    ul.append(li);
  }
}

// ── live quality ──────────────────────────────────────────────────────
async function updateLive() {
  if (!S.transport) return;
  const st = await S.transport.stats();
  const rtt = st?.rtt ?? S.transport.rtt;
  $("#kRtt").textContent = rtt != null ? Math.round(rtt) + " ms" : "—";
  if (S.voice) {
    const v = S.lastStats;
    renderQuality(v, rtt);
    $("#micBar").style.height = Math.min(100, (S.voice.myRms || 0) * 600) + "%";
    renderMembers();
  } else {
    S.hist.push({ rtt: rtt || 0, jit: 0 }); if (S.hist.length > 60) S.hist.shift();
    drawSpark();
  }
}

function renderQuality(v, rtt) {
  const ring = $("#qRing");
  if (v) {
    $("#kBr").textContent = `${(v.bitrate / 1000).toFixed(0)} kbps · ${Math.round(v.tx.kbps)} on wire`;
    const cc = $("#kCc");
    cc.textContent = { congested: "⬇ easing off", probing: "⬆ probing", recovering: "↗ recovering", stable: "✓ max quality", starting: "starting" }[v.cc] || v.cc;
    cc.classList.toggle("cong", v.cc === "congested");
    cc.title = v.ccWhy || "";
  } else {
    ["#kBr", "#kCc", "#kE2e", "#kQd"].forEach(s => $(s).textContent = "—");
  }
  if (!v || !v.worst) {
    $("#qMos").textContent = "—"; $("#qLbl").textContent = S.voice ? "waiting" : "no call";
    ring.style.setProperty("--p", 0);
    $("#qReason").textContent = S.voice ? "Waiting for someone else to speak in the call…" : "Join the call to see live quality.";
    if (v) { $("#fecPill").textContent = `FEC · ${v.fecWhy}`; $("#kCodec").textContent = v.codec || "—"; }
    S.hist.push({ rtt: rtt || 0, jit: 0 }); if (S.hist.length > 60) S.hist.shift(); drawSpark();
    return;
  }
  const w = v.worst;
  const q = mosScore({ rtt: rtt ?? 40, bufferMs: w.bufferMs, lossPct: w.lossAfter, queueMs: w.queueMs });
  // mouth-to-ear: capture frame + encode + one-way network (incl. queue) + jitter buffer + output
  const e2e = 20 + 5 + (rtt ?? 40) / 2 + w.queueMs + w.bufferMs + 10;
  $("#kE2e").textContent = `${Math.round(e2e)} ms`;
  $("#kQd").textContent = `${Math.round(w.queueMs)} ms`;
  const [lbl, col] = q.mos >= 4.1 ? ["HD", "#19c37d"] : q.mos >= 3.6 ? ["Good", "#2f6bff"] : q.mos >= 3.1 ? ["Fair", "#ffc21a"] : ["Poor", "#ff3d8b"];
  $("#qMos").textContent = q.mos.toFixed(1); $("#qLbl").textContent = lbl;
  ring.style.setProperty("--p", ((q.mos - 1) / 3.5 * 100).toFixed(0)); ring.style.setProperty("--c", col);
  const name = S.chat.members.get(+w.id)?.name || "peer";
  $("#qReason").textContent = q.reason ? `Limited by ${q.reason} (from ${name})` : `Crystal clear from ${name}. FEC rebuilt ${w.fec} packet${w.fec === 1 ? "" : "s"}.`;
  $("#kJit").textContent = w.jitter.toFixed(1) + " ms";
  $("#kLoss").textContent = `${w.lossRaw.toFixed(1)}% → ${w.lossAfter.toFixed(1)}%`;
  $("#kFec").textContent = w.fec;
  $("#kPlc").textContent = w.concealed;
  $("#kBuf").textContent = `${Math.round(w.bufferMs)} / ${w.targetMs} ms`;
  const rk = $("#kRate");
  rk.textContent = w.rate > 1.02 ? `⏪ ${w.rate.toFixed(2)}× catching up` : w.rate.toFixed(2) + "×";
  rk.classList.toggle("rewind", w.rate > 1.02);
  $("#kCodec").textContent = v.codec || "—";
  $("#fecPill").textContent = `FEC · ${v.fecWhy}`;
  S.hist.push({ rtt: rtt || 0, jit: w.jitter }); if (S.hist.length > 60) S.hist.shift();
  drawSpark();
}

function drawSpark() {
  const c = $("#spark"); if (!c) return;
  const dpr = devicePixelRatio || 1, w = c.clientWidth, h = 70;
  if (!w) return;
  if (c.width !== Math.round(w * dpr)) { c.width = Math.round(w * dpr); c.height = h * dpr; }
  const g = c.getContext("2d"); g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, w, h);
  const H = S.hist; if (H.length < 2) return;
  const max = Math.max(60, ...H.map(p => Math.max(p.rtt, p.jit * 4)));
  const line = (f, color) => {
    g.beginPath();
    H.forEach((p, i) => { const x = (i / 59) * w, y = h - 6 - (f(p) / max) * (h - 14); i ? g.lineTo(x, y) : g.moveTo(x, y); });
    g.strokeStyle = color; g.lineWidth = 2; g.lineJoin = "round"; g.stroke();
  };
  line(p => p.rtt, "#2f6bff"); line(p => p.jit * 4, "#ff3d8b");
  g.font = "600 10px JetBrains Mono, monospace"; g.fillStyle = "#2f6bff"; g.fillText("RTT", 4, 12); g.fillStyle = "#ff3d8b"; g.fillText("jitter ×4", 44, 12);
}

// ── invite ────────────────────────────────────────────────────────────
// The room code is the only way in. It never touches the gateway in readable form,
// and only enrolled devices that have it (and the voquic service) can join.
function openInvite() {
  $("#inviteLink").value = `${link.roomId}.${link.secret}`;
  $("#inviteModal").hidden = false;
  $("#inviteLink").select();
}

function setLab(enabled) {
  const card = document.querySelector(".card.lab");
  if (!card) return;
  card.classList.toggle("disabled", !enabled);
  card.querySelectorAll("input,button").forEach(x => x.disabled = !enabled);
  if (!enabled) $("#labState").textContent = "disabled by IT";
}

window.__vq = S;   // handy for debugging from the console
boot();
