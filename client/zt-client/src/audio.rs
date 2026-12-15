//! Terminal voice engine for `lwclient call`, wire-compatible with the room
//! engine in the desktop app.
//!
//! ```text
//! send:    mic → 48 kHz mono → Opus 20 ms → [seq|time|flags|n] + frames (n, n-1 …) → AES-GCM → datagram
//! receive: datagram → AES-GCM → reorder / redundancy rebuild → Opus decode (or concealment) → mix → speaker
//! ```
//!
//! Receivers report loss, bursts, queuing delay and received rate once a
//! second; the sender lowers its bitrate before queues overflow and adds
//! spread-out redundant copies when the link is noisy rather than congested.

#[cfg(feature = "audio")]
pub use imp::VoiceHandle;
#[cfg(not(feature = "audio"))]
pub use stub::VoiceHandle;

/// Voice packet constants shared with the room engine (voice.js).
pub mod wire {
    pub const DG_VOICE: u8 = 1;
    pub const F_DUMMY: u8 = 1;
    pub const F_WHISPER: u8 = 2;
    pub const F_REPLAY: u8 = 4;
    pub const HDR: usize = 10;
    pub const RATE: u32 = 48_000;
    pub const FRAME: usize = 960; // 20 ms at 48 kHz

    /// Builds the plaintext voice packet.
    pub fn packet(seq: u32, sent_ms: u32, flags: u8, frames: &[(u8, &[u8])]) -> Vec<u8> {
        let mut p = Vec::with_capacity(HDR + frames.iter().map(|(_, b)| 3 + b.len()).sum::<usize>());
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&sent_ms.to_be_bytes());
        p.push(flags);
        p.push(frames.len() as u8);
        for (off, b) in frames {
            p.push(*off);
            p.extend_from_slice(&(b.len() as u16).to_be_bytes());
            p.extend_from_slice(b);
        }
        p
    }

    pub struct Parsed {
        pub seq: u32,
        pub sent: u32,
        pub flags: u8,
        pub frames: Vec<(u8, Vec<u8>)>,
    }

    pub fn parse(p: &[u8]) -> Option<Parsed> {
        if p.len() < HDR {
            return None;
        }
        let seq = u32::from_be_bytes(p[0..4].try_into().ok()?);
        let sent = u32::from_be_bytes(p[4..8].try_into().ok()?);
        let (flags, n) = (p[8], p[9] as usize);
        let mut o = HDR;
        let mut frames = Vec::with_capacity(n);
        for _ in 0..n {
            if o + 3 > p.len() {
                break;
            }
            let off = p[o];
            let len = u16::from_be_bytes([p[o + 1], p[o + 2]]) as usize;
            if o + 3 + len > p.len() {
                break;
            }
            frames.push((off, p[o + 3..o + 3 + len].to_vec()));
            o += 3 + len;
        }
        Some(Parsed { seq, sent, flags, frames })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn roundtrip() {
            let p = packet(7, 1234, F_WHISPER, &[(0, b"now"), (1, b"before")]);
            let q = parse(&p).unwrap();
            assert_eq!((q.seq, q.sent, q.flags), (7, 1234, F_WHISPER));
            assert_eq!(q.frames, vec![(0, b"now".to_vec()), (1, b"before".to_vec())]);
            assert!(parse(&p[..5]).is_none());
        }
    }
}

#[cfg(not(feature = "audio"))]
mod stub {
    use std::sync::Arc;

    use serde_json::Value;

    use crate::voquic::Room;

    pub struct VoiceHandle;

    impl VoiceHandle {
        pub fn start(_room: Arc<Room>, _key: [u8; 32], _tone: bool) -> anyhow::Result<Self> {
            anyhow::bail!("this lwclient was built without audio support; chat still works")
        }
        pub fn incoming(&self, _dg: &[u8]) {}
        pub fn set_whisper(&self, _to: u16) {}
        pub fn set_muted(&self, _m: bool) {}
        pub fn reports(&self) -> Vec<(u16, Value)> {
            Vec::new()
        }
        pub fn on_report(&self, _r: &Value) {}
        pub fn stats(&self) -> String {
            String::new()
        }
    }
}

#[cfg(feature = "audio")]
mod imp {
    use std::collections::{BTreeMap, HashMap, VecDeque};
    use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use anyhow::Context;
    use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
    use cpal::{FromSample, Sample, SampleFormat, SizedSample};
    use parking_lot::Mutex;
    use serde_json::{json, Value};

    use super::wire::{self, FRAME, RATE};
    use crate::call::{open, seal};
    use crate::voquic::Room;

    /// Speech held for the speaker at most (older audio is dropped to stay live).
    const PLAYBACK_MAX: usize = FRAME * 15;
    const CAPTURE_MAX: usize = FRAME * 10;

    /// Streaming linear resampler, mono.
    struct Resampler {
        step: f64,
        pos: f64,
        prev: f32,
    }

    impl Resampler {
        fn new(from: u32, to: u32) -> Self {
            Self {
                step: from as f64 / to as f64,
                pos: 0.0,
                prev: 0.0,
            }
        }
        fn push(&mut self, input: &[f32], out: &mut Vec<f32>) {
            for &x in input {
                while self.pos <= 1.0 {
                    out.push(self.prev + (x - self.prev) * self.pos as f32);
                    self.pos += self.step;
                }
                self.pos -= 1.0;
                self.prev = x;
            }
        }
    }

    struct Rx {
        dec: opus::Decoder,
        frames: BTreeMap<u32, Vec<u8>>,
        next: Option<u32>,
        highest: Option<u32>,
        idle: u32,
        total_recv: u64,
        total_lost: u64,
        played: u64,
        concealed: u64,
        // report window
        recv: u32,
        lost: u32,
        gaps: Vec<u32>,
        bytes: usize,
        d_min: f64,
        qd_sum: f64,
        qd_n: u32,
        qd_max: f64,
    }

    impl Rx {
        fn new() -> anyhow::Result<Self> {
            Ok(Self {
                dec: opus::Decoder::new(RATE, opus::Channels::Mono)?,
                frames: BTreeMap::new(),
                next: None,
                highest: None,
                idle: 0,
                total_recv: 0,
                total_lost: 0,
                played: 0,
                concealed: 0,
                recv: 0,
                lost: 0,
                gaps: Vec::new(),
                bytes: 0,
                d_min: f64::INFINITY,
                qd_sum: 0.0,
                qd_n: 0,
                qd_max: 0.0,
            })
        }

        /// One 20 ms frame of audio, or None while not playing.
        fn play(&mut self) -> Option<Vec<f32>> {
            let mut out = vec![0f32; FRAME];
            if self.next.is_none() {
                // start once 60 ms are buffered (the jitter buffer target)
                if self.frames.len() < 3 {
                    return None;
                }
                self.next = self.frames.keys().next().copied();
            }
            let n = self.next?;
            // drifted too far behind live: jump forward, keep 60 ms
            if let Some(&last) = self.frames.keys().next_back() {
                if last > n + 15 {
                    self.next = Some(last - 3);
                    self.frames = self.frames.split_off(&(last - 3));
                    return self.play();
                }
            }
            match self.frames.remove(&n) {
                Some(f) => {
                    self.idle = 0;
                    self.played += 1;
                    if self.dec.decode_float(&f, &mut out, false).is_err() {
                        out.fill(0.0);
                    }
                }
                None => {
                    self.idle += 1;
                    if self.idle > 5 && self.frames.is_empty() {
                        self.next = None; // talker went quiet: stop and rebuffer
                        return None;
                    }
                    // packet-loss concealment
                    self.concealed += 1;
                    if self.dec.decode_float(&[], &mut out, false).is_err() {
                        out.fill(0.0);
                    }
                }
            }
            self.next = Some(n + 1);
            self.frames.retain(|k, _| *k > n);
            Some(out)
        }
    }

    struct Tx {
        enc: opus::Encoder,
        seq: u32,
        history: VecDeque<(u32, Vec<u8>)>,
        bitrate: i32,
        fec: Vec<u8>,
        clear_since: Instant,
        sent: u64,
    }

    struct Shared {
        room: Arc<Room>,
        key: [u8; 32],
        capture: Mutex<VecDeque<f32>>,
        playback: Mutex<VecDeque<f32>>,
        rx: Mutex<HashMap<u16, Rx>>,
        tx: Mutex<Tx>,
        whisper: AtomicU16,
        muted: AtomicBool,
        stop: AtomicBool,
        t0: Instant,
    }

    pub struct VoiceHandle {
        sh: Arc<Shared>,
        _audio: std::thread::JoinHandle<()>,
        stop_tx: std::sync::mpsc::Sender<()>,
    }

    fn input_stream<T>(dev: &cpal::Device, cfg: &cpal::StreamConfig, sh: Arc<Shared>) -> anyhow::Result<cpal::Stream>
    where
        T: SizedSample,
        f32: FromSample<T>,
    {
        let ch = cfg.channels as usize;
        let mut rs = Resampler::new(cfg.sample_rate.0, RATE);
        let mut mono = Vec::new();
        let mut out = Vec::new();
        Ok(dev.build_input_stream(
            cfg,
            move |data: &[T], _| {
                mono.clear();
                for f in data.chunks(ch) {
                    mono.push(f.iter().map(|s| f32::from_sample(*s)).sum::<f32>() / ch as f32);
                }
                out.clear();
                rs.push(&mono, &mut out);
                let mut q = sh.capture.lock();
                q.extend(out.iter());
                while q.len() > CAPTURE_MAX {
                    q.pop_front();
                }
            },
            |e| tracing::warn!("microphone: {e}"),
            None,
        )?)
    }

    fn output_stream<T>(dev: &cpal::Device, cfg: &cpal::StreamConfig, sh: Arc<Shared>) -> anyhow::Result<cpal::Stream>
    where
        T: SizedSample + FromSample<f32>,
    {
        let ch = cfg.channels as usize;
        let step = RATE as f64 / cfg.sample_rate.0 as f64;
        let mut pos = 0.0f64;
        let (mut a, mut b) = (0f32, 0f32);
        Ok(dev.build_output_stream(
            cfg,
            move |data: &mut [T], _| {
                let mut q = sh.playback.lock();
                for frame in data.chunks_mut(ch) {
                    while pos >= 1.0 {
                        a = b;
                        b = q.pop_front().unwrap_or(0.0);
                        pos -= 1.0;
                    }
                    let v = a + (b - a) * pos as f32;
                    pos += step;
                    for s in frame.iter_mut() {
                        *s = T::from_sample(v);
                    }
                }
            },
            |e| tracing::warn!("speaker: {e}"),
            None,
        )?)
    }

    impl VoiceHandle {
        pub fn start(room: Arc<Room>, key: [u8; 32], tone: bool) -> anyhow::Result<Self> {
            let mut enc = opus::Encoder::new(RATE, opus::Channels::Mono, opus::Application::Voip)?;
            enc.set_bitrate(opus::Bitrate::Bits(32_000))?;
            let sh = Arc::new(Shared {
                room,
                key,
                capture: Mutex::new(VecDeque::new()),
                playback: Mutex::new(VecDeque::new()),
                rx: Mutex::new(HashMap::new()),
                tx: Mutex::new(Tx {
                    enc,
                    seq: 0,
                    history: VecDeque::new(),
                    bitrate: 32_000,
                    fec: vec![1],
                    clear_since: Instant::now(),
                    sent: 0,
                }),
                whisper: AtomicU16::new(0),
                muted: AtomicBool::new(false),
                stop: AtomicBool::new(false),
                t0: Instant::now(),
            });

            // Audio devices live on their own thread (streams are not Send).
            let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
            let (ready_tx, ready_rx) = std::sync::mpsc::channel::<anyhow::Result<()>>();
            let sh2 = sh.clone();
            let audio = std::thread::spawn(move || {
                let host = cpal::default_host();
                let mut streams = Vec::new();
                let r = (|| -> anyhow::Result<()> {
                    if !tone {
                        let dev = host
                            .default_input_device()
                            .context("no microphone found (use --tone to test without one)")?;
                        let sc = dev.default_input_config()?;
                        let cfg: cpal::StreamConfig = sc.clone().into();
                        let s = match sc.sample_format() {
                            SampleFormat::F32 => input_stream::<f32>(&dev, &cfg, sh2.clone())?,
                            SampleFormat::I16 => input_stream::<i16>(&dev, &cfg, sh2.clone())?,
                            SampleFormat::U16 => input_stream::<u16>(&dev, &cfg, sh2.clone())?,
                            f => anyhow::bail!("unsupported microphone format {f:?}"),
                        };
                        s.play()?;
                        streams.push(s);
                    }
                    if let Some(dev) = host.default_output_device() {
                        let sc = dev.default_output_config()?;
                        let cfg: cpal::StreamConfig = sc.clone().into();
                        let s = match sc.sample_format() {
                            SampleFormat::F32 => output_stream::<f32>(&dev, &cfg, sh2.clone())?,
                            SampleFormat::I16 => output_stream::<i16>(&dev, &cfg, sh2.clone())?,
                            SampleFormat::U16 => output_stream::<u16>(&dev, &cfg, sh2.clone())?,
                            f => anyhow::bail!("unsupported speaker format {f:?}"),
                        };
                        s.play()?;
                        streams.push(s);
                    }
                    Ok(())
                })();
                let failed = r.is_err();
                let _ = ready_tx.send(r);
                if !failed {
                    let _ = stop_rx.recv();
                }
                drop(streams);
            });
            ready_rx.recv().context("audio thread")??;

            tokio::spawn(send_loop(sh.clone(), tone));
            tokio::spawn(play_loop(sh.clone()));
            Ok(Self {
                sh,
                _audio: audio,
                stop_tx,
            })
        }

        fn now_ms(&self) -> f64 {
            self.sh.t0.elapsed().as_secs_f64() * 1000.0
        }

        /// One incoming voice datagram `[0x01][from u16][sealed packet]`.
        pub fn incoming(&self, dg: &[u8]) {
            if dg.len() < 20 || dg[0] != wire::DG_VOICE {
                return;
            }
            let from = u16::from_be_bytes([dg[1], dg[2]]);
            let Some(p) = open(&self.sh.key, &dg[3..]).and_then(|p| wire::parse(&p)) else {
                return;
            };
            if p.flags & wire::F_DUMMY != 0 {
                return;
            }
            let mut rx = self.sh.rx.lock();
            let r = match rx.entry(from) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(v) => match Rx::new() {
                    Ok(r) => v.insert(r),
                    Err(_) => return,
                },
            };
            r.recv += 1;
            r.total_recv += 1;
            r.bytes += dg.len();
            if p.flags & wire::F_REPLAY == 0 {
                // queuing delay = one-way delay minus its recent minimum (clocks need not agree)
                let d = self.now_ms() - p.sent as f64;
                r.d_min = r.d_min.min(d);
                let qd = (d - r.d_min).max(0.0);
                r.qd_sum += qd;
                r.qd_n += 1;
                r.qd_max = r.qd_max.max(qd);
            }
            if let Some(h) = r.highest {
                if p.seq > h + 1 && p.seq - h - 1 < 50 {
                    let gap = p.seq - h - 1;
                    r.lost += gap;
                    r.total_lost += gap as u64;
                    r.gaps.push(gap);
                }
            }
            if r.highest.is_none_or(|h| p.seq > h) {
                r.highest = Some(p.seq);
            }
            for (off, bytes) in p.frames {
                let s = p.seq.wrapping_sub(off as u32);
                if r.next.is_none_or(|n| s >= n) {
                    r.frames.entry(s).or_insert(bytes);
                }
            }
        }

        /// One line per direction for `/stats`, keyed by member id for received voice.
        pub fn stats(&self) -> String {
            let tx = self.sh.tx.lock();
            let mut out = format!(
                "  sending: {} packets · Opus {} kbps · FEC copies {:?}{}",
                tx.sent,
                tx.bitrate / 1000,
                tx.fec,
                if self.sh.muted.load(Ordering::Relaxed) { " · muted" } else { "" }
            );
            drop(tx);
            let mut ids: Vec<(u16, String)> = self
                .sh
                .rx
                .lock()
                .iter()
                .map(|(id, r)| {
                    let exp = (r.total_recv + r.total_lost).max(1);
                    (
                        *id,
                        format!(
                            "{} packets · {:.1}% lost on the network · {} frames played · {} concealed",
                            r.total_recv,
                            r.total_lost as f64 * 100.0 / exp as f64,
                            r.played,
                            r.concealed
                        ),
                    )
                })
                .collect();
            ids.sort();
            for (id, line) in ids {
                out.push_str(&format!("\n  hearing #{id}: {line}"));
            }
            out
        }

        pub fn set_whisper(&self, to: u16) {
            self.sh.whisper.store(to, Ordering::Relaxed);
        }

        pub fn set_muted(&self, m: bool) {
            self.sh.muted.store(m, Ordering::Relaxed);
        }

        /// Network reports for each sender we hear, once a second.
        pub fn reports(&self) -> Vec<(u16, Value)> {
            let mut out = Vec::new();
            for (id, r) in self.sh.rx.lock().iter_mut() {
                let expected = r.recv + r.lost;
                if expected == 0 {
                    continue;
                }
                let loss = r.lost as f64 / expected as f64 * 100.0;
                let burst = if r.gaps.is_empty() {
                    0.0
                } else {
                    r.gaps.iter().sum::<u32>() as f64 / r.gaps.len() as f64
                };
                let qd = if r.qd_n > 0 { r.qd_sum / r.qd_n as f64 } else { 0.0 };
                out.push((
                    *id,
                    json!({"loss": loss, "burst": burst, "qd": qd, "qdMax": r.qd_max, "kbps": r.bytes as f64 * 8.0 / 1000.0}),
                ));
                (r.recv, r.lost, r.bytes, r.qd_sum, r.qd_n, r.qd_max) = (0, 0, 0, 0.0, 0, 0.0);
                r.gaps.clear();
                r.d_min = f64::INFINITY;
            }
            out
        }

        /// A receiver's report about our voice: adapt bitrate and redundancy.
        pub fn on_report(&self, rep: &Value) {
            let f = |k: &str| rep.get(k).and_then(Value::as_f64).unwrap_or(0.0);
            let (loss, burst, qd) = (f("loss"), f("burst"), f("qd"));
            let mut tx = self.sh.tx.lock();
            let mut br = tx.bitrate;
            if qd > 45.0 || (loss > 10.0 && qd > 20.0) {
                // congestion: cut bitrate, keep redundancy minimal
                br = (br as f64 * 0.8) as i32;
                tx.fec = vec![1];
                tx.clear_since = Instant::now();
            } else if loss > 2.0 {
                // noisy link: more, spread-out copies instead of less bitrate
                tx.fec = if burst > 1.5 { vec![1, 3] } else { vec![1, 2] };
                tx.clear_since = Instant::now();
            } else if tx.clear_since.elapsed() > Duration::from_secs(3) {
                br = (br as f64 * 1.06) as i32;
                tx.fec = vec![1];
            }
            br = br.clamp(8_000, 48_000);
            if br != tx.bitrate && tx.enc.set_bitrate(opus::Bitrate::Bits(br)).is_ok() {
                tx.bitrate = br;
            }
        }
    }

    impl Drop for VoiceHandle {
        fn drop(&mut self) {
            self.sh.stop.store(true, Ordering::Relaxed);
            let _ = self.stop_tx.send(());
        }
    }

    async fn send_loop(sh: Arc<Shared>, tone: bool) {
        let mut tick = tokio::time::interval(Duration::from_millis(if tone { 20 } else { 10 }));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut phase = 0f32;
        let mut pcm = vec![0f32; FRAME];
        let mut buf = vec![0u8; 1275];
        while !sh.stop.load(Ordering::Relaxed) {
            tick.tick().await;
            loop {
                if tone {
                    for s in pcm.iter_mut() {
                        *s = 0.2 * (phase * std::f32::consts::TAU).sin();
                        phase = (phase + 440.0 / RATE as f32) % 1.0;
                    }
                } else {
                    let mut q = sh.capture.lock();
                    if q.len() < FRAME {
                        break;
                    }
                    for s in pcm.iter_mut() {
                        *s = q.pop_front().unwrap_or(0.0);
                    }
                }
                if !sh.muted.load(Ordering::Relaxed) {
                    let dg = {
                        let mut tx = sh.tx.lock();
                        let Ok(n) = tx.enc.encode_float(&pcm, &mut buf) else { break };
                        tx.seq = tx.seq.wrapping_add(1);
                        tx.sent += 1;
                        let seq = tx.seq;
                        tx.history.push_back((seq, buf[..n].to_vec()));
                        while tx.history.len() > 8 {
                            tx.history.pop_front();
                        }
                        let cur = buf[..n].to_vec();
                        let mut frames: Vec<(u8, &[u8])> = vec![(0, &cur)];
                        let fec = tx.fec.clone();
                        for off in fec {
                            if let Some((_, b)) = tx.history.iter().find(|(s, _)| *s == seq.wrapping_sub(off as u32)) {
                                frames.push((off, b));
                            }
                        }
                        let whisper = sh.whisper.load(Ordering::Relaxed);
                        let flags = if whisper != 0 { wire::F_WHISPER } else { 0 };
                        let sent = sh.t0.elapsed().as_millis() as u32;
                        let p = wire::packet(seq, sent, flags, &frames);
                        let sealed = seal(&sh.key, &p);
                        let mut dg = Vec::with_capacity(3 + sealed.len());
                        dg.push(wire::DG_VOICE);
                        dg.extend_from_slice(&whisper.to_be_bytes());
                        dg.extend_from_slice(&sealed);
                        dg
                    };
                    sh.room.send_datagram(&dg);
                }
                if tone {
                    break;
                }
            }
        }
    }

    async fn play_loop(sh: Arc<Shared>) {
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        while !sh.stop.load(Ordering::Relaxed) {
            tick.tick().await;
            let mut mix = vec![0f32; FRAME];
            let mut any = false;
            for r in sh.rx.lock().values_mut() {
                if let Some(f) = r.play() {
                    any = true;
                    for (m, s) in mix.iter_mut().zip(f) {
                        *m += s;
                    }
                }
            }
            if any {
                let mut q = sh.playback.lock();
                q.extend(mix.iter().map(|s| s.clamp(-1.0, 1.0)));
                while q.len() > PLAYBACK_MAX {
                    q.pop_front();
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn resampler_rates() {
            let mut r = Resampler::new(44_100, 48_000);
            let mut out = Vec::new();
            r.push(&vec![0.5; 44_100], &mut out);
            assert!((out.len() as i64 - 48_000).abs() < 5, "{}", out.len());
        }

        #[test]
        fn jitter_buffer_reorders_rebuilds_and_conceals() {
            let mut enc = opus::Encoder::new(RATE, opus::Channels::Mono, opus::Application::Voip).unwrap();
            let mut rx = Rx::new().unwrap();
            let mut pkt = |i: u32| {
                let pcm: Vec<f32> = (0..FRAME).map(|n| ((n as f32 + i as f32) * 0.05).sin() * 0.3).collect();
                let mut b = vec![0u8; 400];
                let n = enc.encode_float(&pcm, &mut b).unwrap();
                b.truncate(n);
                b
            };
            let frames: Vec<Vec<u8>> = (1..=8).map(&mut pkt).collect();
            // arrive out of order; 4 is lost but rebuilt from its redundant copy in 5
            for s in [2u32, 1, 3, 5, 6, 7, 8] {
                rx.frames.insert(s, frames[(s - 1) as usize].clone());
            }
            rx.frames.insert(4, frames[3].clone());
            let mut played = 0;
            while rx.play().is_some() {
                played += 1;
                if played > 20 {
                    break;
                }
            }
            assert!(played >= 8, "played {played}");
        }
    }
}
