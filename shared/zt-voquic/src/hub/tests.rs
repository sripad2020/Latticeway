//! Hub behaviour, ported from the Pulse Relay server tests and extended with
//! the zero-trust rules (device-bound seats, revocation, rate limits, audit).

use super::*;
use std::collections::VecDeque;

#[derive(Default)]
struct Mock {
    ctl: Mutex<VecDeque<Value>>,
    dgs: Mutex<VecDeque<Bytes>>,
    closed: Mutex<Option<String>>,
}

impl Link for Mock {
    fn send_control(&self, msg: Value) {
        self.ctl.lock().push_back(msg);
    }
    fn send_datagram(&self, data: Bytes) {
        self.dgs.lock().push_back(data);
    }
    fn close(&self, reason: &str) {
        *self.closed.lock() = Some(reason.into());
    }
    fn addr(&self) -> String {
        "203.0.113.7:5000".into()
    }
    fn conn_info(&self) -> Value {
        json!({"session": "s", "path": "p"})
    }
}

impl Mock {
    /// Next control message of type `t`, skipping others.
    fn take(&self, t: &str) -> Option<Value> {
        let mut q = self.ctl.lock();
        let pos = q.iter().position(|m| m["t"] == t)?;
        q.remove(pos)
    }
    fn has(&self, t: &str) -> bool {
        self.ctl.lock().iter().any(|m| m["t"] == t)
    }
    fn dg(&self) -> Option<Bytes> {
        self.dgs.lock().pop_front()
    }
    fn dg_count(&self) -> usize {
        self.dgs.lock().len()
    }
}

const ROOM: &str = "testroom01";
fn auth(b: u8) -> String {
    format!("{b:02x}").repeat(32)
}

struct T {
    hub: Arc<Hub<Mock>>,
    events: Arc<Mutex<Vec<(&'static str, Value)>>>,
}

impl T {
    fn new(cfg: HubConfig) -> Self {
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev = events.clone();
        let hub = Hub::new(cfg, Arc::new(move |e, v| ev.lock().push((e, v))));
        Self { hub, events }
    }

    fn connect(&self, peer: &str) -> (Arc<Mock>, SessionId) {
        let m = Arc::new(Mock::default());
        let sid = self.hub.attach(m.clone(), peer, &format!("dev-{peer}"));
        (m, sid)
    }

    /// Joins ROOM; returns the link, session and welcome.
    fn join(&self, peer: &str, name: &str) -> (Arc<Mock>, SessionId, Value) {
        let (m, sid) = self.connect(peer);
        self.hub
            .on_control(sid, &json!({"t": "hello", "room": ROOM, "auth": auth(7), "name": name}));
        let w = m.take("welcome").expect("welcome");
        (m, sid, w)
    }

    fn call(&self, sid: SessionId, ch: &str) {
        self.hub.on_control(sid, &json!({"t": "call", "on": true, "ch": ch}));
    }

    fn voice(&self, sid: SessionId, to: u16, payload: &[u8]) {
        let mut d = vec![DG_VOICE];
        d.extend_from_slice(&to.to_be_bytes());
        d.extend_from_slice(payload);
        self.hub.on_datagram(sid, &d);
    }

    fn audited(&self, e: &str) -> Vec<Value> {
        self.events.lock().iter().filter(|(n, _)| *n == e).map(|(_, v)| v.clone()).collect()
    }
}

fn id(w: &Value) -> u16 {
    w["you"]["id"].as_u64().unwrap() as u16
}

#[tokio::test]
async fn join_relay_voice_and_dm_routing() {
    let t = T::new(HubConfig::default());
    let (a, sa, wa) = t.join("pa", "alice");
    assert_eq!(wa["members"], json!([]));
    assert_eq!(wa["proto"], 1);
    assert_eq!(wa["you"]["peer"], "pa");
    assert_eq!(wa["you"]["device"], "dev-pa");
    assert_eq!(wa["conn"]["addr"], "203.0.113.7:5000");
    let (b, sb, wb) = t.join("pb", "bob");
    assert_eq!(wb["members"][0]["name"], "alice");
    assert_eq!(wb["members"][0]["peer"], "pa", "members see each other's attested identity");
    assert_eq!(a.take("member_join").unwrap()["member"]["name"], "bob");
    let (c, sc, _) = t.join("pc", "carol");

    // broadcast relay reaches everyone else; private relay only the target
    t.hub.on_control(sa, &json!({"t": "relay", "data": {"e": "ciphertext"}}));
    assert_eq!(b.take("relay").unwrap()["data"], json!({"e": "ciphertext"}));
    assert_eq!(c.take("relay").unwrap()["from"], id(&wa));
    assert!(!a.has("relay"));
    t.hub.on_control(sa, &json!({"t": "relay", "to": id(&wb), "data": {"dm": 1}}));
    assert_eq!(b.take("relay").unwrap()["data"], json!({"dm": 1}));
    assert!(!c.has("relay"));
    t.hub.on_control(sa, &json!({"t": "relay", "to": 999, "ref": 5, "data": {}}));
    assert_eq!(a.take("undeliverable").unwrap()["ref"], 5);

    // voice: sender id is stamped by the hub, never trusted from the packet
    t.call(sa, "room");
    t.call(sb, "room");
    t.voice(sa, 0, b"opus");
    let got = b.dg().unwrap();
    assert_eq!(&got[..], &[&[DG_VOICE][..], &id(&wa).to_be_bytes(), b"opus"].concat()[..]);
    assert!(c.dg().is_none(), "carol is not in the call");
    // whisper: addressed to one member only
    t.call(sc, "room");
    t.voice(sa, id(&wb), b"psst");
    assert_eq!(&b.dg().unwrap()[3..], b"psst");
    assert!(c.dg().is_none());
}

#[tokio::test]
async fn wrong_room_key_and_bad_links_rejected() {
    let t = T::new(HubConfig::default());
    t.join("pa", "alice");
    let (x, sx) = t.connect("px");
    t.hub
        .on_control(sx, &json!({"t": "hello", "room": ROOM, "auth": auth(8), "name": "x"}));
    assert_eq!(x.take("error").unwrap()["reason"], "wrong room key");
    t.hub.on_control(sx, &json!({"t": "hello", "room": "a b", "auth": auth(7)}));
    assert_eq!(x.take("error").unwrap()["reason"], "bad room link");
    t.hub.on_control(sx, &json!({"t": "relay", "data": 1}));
    assert_eq!(x.take("error").unwrap()["reason"], "say hello first");
    assert_eq!(t.audited("voquic_denied").len(), 1);
}

#[tokio::test]
async fn room_full_and_server_busy() {
    let t = T::new(HubConfig {
        max_members: 2,
        max_rooms: 1,
        ..HubConfig::default()
    });
    t.join("p1", "a");
    t.join("p2", "b");
    let (x, sx) = t.connect("p3");
    t.hub.on_control(sx, &json!({"t": "hello", "room": ROOM, "auth": auth(7)}));
    assert_eq!(x.take("error").unwrap()["reason"], "room is full");
    t.hub.on_control(sx, &json!({"t": "hello", "room": "otherroom", "auth": auth(7)}));
    assert_eq!(x.take("error").unwrap()["reason"], "server busy");
}

#[tokio::test]
async fn names_are_sanitised_and_default_to_the_device() {
    let t = T::new(HubConfig::default());
    let (_, _, w) = t.join("pa", "  \u{7}evil\nname that is far too long for the limit  ");
    assert_eq!(w["you"]["name"], "evilname that is far too long fo");
    let (_, _, w2) = t.join("pb", "");
    assert_eq!(w2["you"]["name"], "dev-pb");
}

#[tokio::test]
async fn voice_only_reaches_members_in_the_same_call() {
    let t = T::new(HubConfig::default());
    let (_a, sa, _) = t.join("pa", "a");
    let (b, sb, _) = t.join("pb", "b");
    let (lurker, _sl, _) = t.join("pl", "lurker");
    t.voice(sa, 0, b"x");
    assert_eq!(b.dg_count(), 0, "not in a call: nothing is relayed");
    t.call(sa, "room");
    t.call(sb, "room");
    for _ in 0..5 {
        t.voice(sa, 0, b"x");
    }
    assert_eq!(b.dg_count(), 5);
    assert_eq!(lurker.dg_count(), 0);
    // malformed datagrams are ignored
    t.hub.on_datagram(sa, &[DG_VOICE, 0]);
    t.hub.on_datagram(sa, &[9, 0, 0, 1]);
    t.hub.on_datagram(sa, &vec![DG_VOICE; 5000]);
    assert_eq!(b.dg_count(), 5);
}

#[tokio::test]
async fn private_call_is_separate_from_group_call() {
    let t = T::new(HubConfig::default());
    let (a, sa, _) = t.join("pa", "a");
    let (b, sb, _) = t.join("pb", "b");
    let (c, sc, _) = t.join("pc", "c");
    let (d, sd, _) = t.join("pd", "d");
    let ch = "p:0123456789abcdef0123";
    t.call(sa, ch);
    t.call(sb, ch);
    t.call(sc, "room");
    t.call(sd, "room");
    t.voice(sa, 0, b"private");
    assert_eq!(&b.dg().unwrap()[3..], b"private");
    t.voice(sc, 0, b"group");
    assert_eq!(&d.dg().unwrap()[3..], b"group");
    assert_eq!(a.dg_count() + b.dg_count() + c.dg_count(), 0);
    // a whisper from the group call to a member in a private call goes nowhere
    t.voice(sc, 1, b"leak");
    assert_eq!(a.dg_count(), 0);
    // invalid channel names switch the call off
    t.hub.on_control(sa, &json!({"t": "call", "on": true, "ch": "p:short"}));
    t.voice(sb, 0, b"hi");
    assert_eq!(a.dg_count(), 0);
    assert!(t.audited("voquic_call").iter().any(|e| e["kind"] == "private"));
}

#[tokio::test(start_paused = true)]
async fn disconnect_resume_and_timeout_shred() {
    let t = T::new(HubConfig {
        grace: Duration::from_secs(30),
        ..HubConfig::default()
    });
    let (a, _sa, _) = t.join("pa", "alice");
    let (_b, sb, wb) = t.join("pb", "bob");
    t.hub.detach(sb);
    assert_eq!(a.take("member_state").unwrap()["state"], "reconnecting");

    // another device cannot use bob's token
    let (thief, st) = t.connect("evil");
    t.hub.on_control(
        st,
        &json!({"t": "hello", "room": ROOM, "auth": auth(7), "name": "bob", "token": wb["you"]["token"]}),
    );
    let tw = thief.take("welcome").unwrap();
    assert_eq!(tw["resumed"], false, "token is bound to the device that owns the seat");
    assert_ne!(id(&tw), id(&wb));

    // bob's own device resumes the same seat
    let (b2, sb2) = t.connect("pb");
    t.hub.on_control(
        sb2,
        &json!({"t": "hello", "room": ROOM, "auth": auth(7), "name": "bob", "token": wb["you"]["token"]}),
    );
    let w2 = b2.take("welcome").unwrap();
    assert_eq!(w2["resumed"], true);
    assert_eq!(id(&w2), id(&wb));
    assert_eq!(a.take("member_state").unwrap()["state"], "online");

    // the old grace timer was cancelled by the resume
    tokio::time::sleep(Duration::from_secs(40)).await;
    assert!(!a.has("member_leave"));

    // disconnect again and let the seat expire: everyone shreds bob
    t.hub.detach(sb2);
    tokio::time::sleep(Duration::from_secs(31)).await;
    let leave = a.take("member_leave").unwrap();
    assert_eq!(leave["uid"], wb["you"]["uid"]);
    assert_eq!(leave["reason"], "timed out");
}

#[tokio::test]
async fn resume_on_a_second_connection_closes_the_first() {
    let t = T::new(HubConfig::default());
    let (b1, _s1, wb) = t.join("pb", "bob");
    let (b2, s2) = t.connect("pb");
    t.hub.on_control(
        s2,
        &json!({"t": "hello", "room": ROOM, "auth": auth(7), "token": wb["you"]["token"]}),
    );
    assert_eq!(b2.take("welcome").unwrap()["resumed"], true);
    assert_eq!(b1.closed.lock().as_deref(), Some("resumed elsewhere"));
}

#[tokio::test]
async fn leave_is_immediate_and_empty_rooms_vanish() {
    let t = T::new(HubConfig::default());
    let (a, _sa, _) = t.join("pa", "a");
    let (b, sb, _) = t.join("pb", "b");
    t.hub.on_control(sb, &json!({"t": "leave"}));
    assert_eq!(a.take("member_leave").unwrap()["reason"], "left");
    assert_eq!(b.closed.lock().as_deref(), Some("left"));
    assert_eq!(t.hub.snapshot()["members"], 1);
    t.hub.remove_peer("pa", "client revoked");
    assert_eq!(t.hub.snapshot()["rooms"], 0);
    // the room no longer exists, so a different key can create it afresh
    let (x, sx) = t.connect("px");
    t.hub.on_control(sx, &json!({"t": "hello", "room": ROOM, "auth": auth(9)}));
    assert!(x.take("welcome").is_some());
}

#[tokio::test]
async fn revoked_device_is_removed_at_once() {
    let t = T::new(HubConfig::default());
    let (a, _sa, _) = t.join("pa", "a");
    let (m, _sm, wm) = t.join("pm", "mallory");
    // mallory also holds a seat in another room
    let (_m2, sm2) = t.connect("pm");
    t.hub.on_control(sm2, &json!({"t": "hello", "room": "secondroom", "auth": auth(3)}));
    assert_eq!(t.hub.remove_peer("pm", "client revoked"), 2);
    let leave = a.take("member_leave").unwrap();
    assert_eq!(leave["uid"], wm["you"]["uid"]);
    assert_eq!(leave["reason"], "client revoked");
    assert_eq!(m.closed.lock().as_deref(), Some("client revoked"));
    assert_eq!(t.hub.snapshot()["rooms"], 1);
}

#[tokio::test]
async fn file_pipe_routing() {
    let t = T::new(HubConfig::default());
    let (_a, sa, wa) = t.join("pa", "a");
    let (_b, _sb, wb) = t.join("pb", "b");
    let Ok(r) = t.hub.pipe_route(sa, &json!({"to": id(&wb), "fileId": "f1", "chunk": 7})) else {
        panic!("no route");
    };
    assert_eq!(r.header, json!({"from": id(&wa), "fileId": "f1", "chunk": 7}));
    assert_eq!((r.from_peer.as_str(), r.to_peer.as_str()), ("pa", "pb"));
    assert!(t.hub.pipe_route(sa, &json!({"to": id(&wa)})).is_err(), "not to yourself");
    assert!(t.hub.pipe_route(sa, &json!({"to": 999})).is_err());
    let (_x, sx) = t.connect("px");
    assert!(t.hub.pipe_route(sx, &json!({"to": id(&wb)})).is_err(), "must be in the room");
}

#[tokio::test]
async fn voice_rate_limit() {
    let t = T::new(HubConfig {
        max_datagrams_per_sec: 50,
        ..HubConfig::default()
    });
    let (_a, sa, _) = t.join("pa", "a");
    let (b, sb, _) = t.join("pb", "b");
    t.call(sa, "room");
    t.call(sb, "room");
    for _ in 0..200 {
        t.voice(sa, 0, b"flood");
    }
    let n = b.dg_count();
    assert!((50..=52).contains(&n), "relayed {n}");
    assert!(t.hub.snapshot()["voice_dropped"].as_u64().unwrap() >= 148);
}

#[tokio::test]
async fn lab_is_off_unless_enabled() {
    let t = T::new(HubConfig::default());
    let (_a, sa, _) = t.join("pa", "a");
    let (b, sb, _) = t.join("pb", "b");
    t.hub.on_control(sb, &json!({"t": "impair", "loss": 60}));
    let ok = b.take("impair_ok").unwrap();
    assert_eq!(ok["enabled"], false);
    assert_eq!(ok["loss"], 0.0);
    t.call(sa, "room");
    t.call(sb, "room");
    for _ in 0..50 {
        t.voice(sa, 0, b"x");
    }
    assert_eq!(b.dg_count(), 50);
}

#[tokio::test(start_paused = true)]
async fn impairment_drops_and_delays_only_for_the_requester() {
    let t = T::new(HubConfig {
        lab: true,
        ..HubConfig::default()
    });
    let (_a, sa, _) = t.join("pa", "a");
    let (b, sb, _) = t.join("pb", "b");
    let (c, sc, _) = t.join("pc", "c");
    for s in [sa, sb, sc] {
        t.call(s, "room");
    }
    t.hub.on_control(sb, &json!({"t": "impair", "loss": 30, "latency": 100}));
    assert_eq!(b.take("impair_ok").unwrap()["loss"], 30.0);
    for _ in 0..200 {
        t.voice(sa, 0, b"v");
    }
    assert_eq!(c.dg_count(), 200, "others are unaffected");
    assert_eq!(b.dg_count(), 0, "delayed by the extra latency");
    tokio::time::sleep(Duration::from_millis(150)).await;
    let got = b.dg_count();
    assert!((100..=170).contains(&got), "received {got} of 200 at 30% loss");
}

#[tokio::test(start_paused = true)]
async fn bandwidth_limit_queues_then_drops() {
    let t = T::new(HubConfig {
        lab: true,
        ..HubConfig::default()
    });
    let (_a, sa, _) = t.join("pa", "a");
    let (b, sb, _) = t.join("pb", "b");
    let (c, sc, _) = t.join("pc", "c");
    for s in [sa, sb, sc] {
        t.call(s, "room");
    }
    t.hub.on_control(sb, &json!({"t": "impair", "bandwidth": 16}));
    assert_eq!(b.take("impair_ok").unwrap()["bandwidth"], 16.0);
    // a burst of 60 x 200-byte packets at once into a 16 kbit/s link
    for _ in 0..60 {
        t.voice(sa, 0, &[0u8; 200]);
    }
    assert_eq!(c.dg_count(), 60);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let n = b.dg_count();
    // 400 ms of queue at 16 kbit/s holds about 4 packets of 203 bytes
    assert!((2..10).contains(&n), "delivered {n}");
}

#[tokio::test]
async fn path_change_is_announced() {
    let t = T::new(HubConfig::default());
    let (a, sa, _) = t.join("pa", "a");
    t.hub.on_path_change(sa, "10.0.0.2:5000", "100.64.0.9:4000");
    let p = a.take("path").unwrap();
    assert_eq!(p["to"], "100.64.0.9:4000");
    assert_eq!(p["session"], "s");
}

#[test]
fn helpers() {
    assert!(valid_call("room"));
    assert!(valid_call("p:0123456789abcdef"));
    assert!(!valid_call("p:0123456789ABCDEF"));
    assert!(!valid_call("p:"));
    assert!(parse_auth(&auth(0xab)).is_some());
    assert!(parse_auth("zz").is_none());
    assert_eq!(b64url(b"\xff\xff\xff"), "____");
    assert_eq!(b64url(&[0u8; 18]).len(), 24);
}
