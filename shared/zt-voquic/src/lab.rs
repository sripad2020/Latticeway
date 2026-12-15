//! Network-impairment lab. A member can ask the gateway to damage the voice
//! *it receives*: bursty loss, jitter, extra latency and a bandwidth cap that
//! behaves like a congested router (a FIFO queue that fills, then drops).
//! Only that member's incoming voice is affected. Enabled by `voquic.lab`.

use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// The most queueing delay the simulated bottleneck holds, like a router buffer.
pub const QUEUE_LIMIT: Duration = Duration::from_millis(400);

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Impairment {
    /// Average loss in percent (0 to 60).
    pub loss: f64,
    /// Jitter in milliseconds (0 to 400).
    pub jitter: f64,
    /// Extra one-way latency in milliseconds (0 to 1500).
    pub latency: f64,
    /// Bottleneck rate in kbit/s; 0 means unlimited (otherwise 4 to 10000).
    pub bandwidth: f64,
}

impl Impairment {
    pub fn from_msg(m: &Value) -> Self {
        let num = |k: &str, hi: f64| {
            m.get(k)
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite())
                .map(|v| v.clamp(0.0, hi))
                .unwrap_or(0.0)
        };
        let mut i = Self {
            loss: num("loss", 60.0),
            jitter: num("jitter", 400.0),
            latency: num("latency", 1500.0),
            bandwidth: num("bandwidth", 10_000.0),
        };
        if i.bandwidth > 0.0 && i.bandwidth < 4.0 {
            i.bandwidth = 4.0;
        }
        i
    }

    pub fn is_active(&self) -> bool {
        self.loss > 0.0 || self.jitter > 0.0 || self.latency > 0.0 || self.bandwidth > 0.0
    }

    pub fn to_json(&self) -> Value {
        json!({"loss": self.loss, "jitter": self.jitter, "latency": self.latency, "bandwidth": self.bandwidth})
    }
}

/// Small fast PRNG for the simulator (not used for anything security relevant).
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    pub fn next_u64(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// Uniform in [0, 1).
    pub fn uniform(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
    /// Standard normal (Box-Muller).
    pub fn gauss(&mut self) -> f64 {
        let u1 = self.uniform().max(1e-12);
        let u2 = self.uniform();
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }
}

/// Per-receiver simulator state.
#[derive(Debug)]
pub struct LabState {
    pub imp: Impairment,
    lost_prev: bool,
    link_free_at: Option<Instant>,
    rng: Rng,
}

/// What to do with one packet.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Fate {
    Drop,
    Deliver(Duration),
}

impl LabState {
    pub fn new(imp: Impairment, seed: u64) -> Self {
        Self {
            imp,
            lost_prev: false,
            link_free_at: None,
            rng: Rng::new(seed),
        }
    }

    /// Decides the fate of a packet of `len` bytes arriving at `now`.
    pub fn fate(&mut self, len: usize, now: Instant) -> Fate {
        let imp = self.imp;
        // Gilbert model: losses come in bursts like real links; the long-run
        // average equals the configured loss.
        let p = imp.loss / 100.0;
        if p > 0.0 {
            let q = p.max(0.3); // P(lost | previous lost)
            let g = if p < 1.0 { (p * (1.0 - q) / (1.0 - p)).min(1.0) } else { 1.0 }; // P(lost | previous ok)
            self.lost_prev = self.rng.uniform() < if self.lost_prev { q } else { g };
            if self.lost_prev {
                return Fate::Drop;
            }
        }
        let mut delay = (imp.latency + self.rng.gauss().abs() * imp.jitter) / 1000.0;
        if imp.bandwidth > 0.0 {
            let free = self.link_free_at.unwrap_or(now).max(now);
            if free.duration_since(now) > QUEUE_LIMIT {
                return Fate::Drop; // queue full: tail drop
            }
            let tx = Duration::from_secs_f64(len as f64 * 8.0 / (imp.bandwidth * 1000.0));
            let done = free + tx;
            self.link_free_at = Some(done);
            delay += done.duration_since(now).as_secs_f64();
        }
        Fate::Deliver(Duration::from_secs_f64(delay.max(0.0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_clamps() {
        let i = Impairment::from_msg(&json!({"loss": 90, "jitter": -5, "latency": "x", "bandwidth": 2}));
        assert_eq!(i.loss, 60.0);
        assert_eq!(i.jitter, 0.0);
        assert_eq!(i.latency, 0.0);
        assert_eq!(i.bandwidth, 4.0);
        assert!(!Impairment::from_msg(&json!({})).is_active());
    }

    #[test]
    fn long_run_loss_matches_setting_and_is_bursty() {
        let mut s = LabState::new(
            Impairment {
                loss: 12.0,
                ..Default::default()
            },
            42,
        );
        let now = Instant::now();
        let n = 200_000;
        let (mut lost, mut bursts, mut prev) = (0, 0, false);
        for _ in 0..n {
            let l = s.fate(100, now) == Fate::Drop;
            if l {
                lost += 1;
                if !prev {
                    bursts += 1;
                }
            }
            prev = l;
        }
        let rate = lost as f64 / n as f64 * 100.0;
        assert!((rate - 12.0).abs() < 1.0, "loss {rate}");
        assert!((lost as f64 / bursts as f64) > 1.3, "losses should come in bursts");
    }

    #[test]
    fn bottleneck_queues_then_drops() {
        // 16 kbit/s link, 200-byte packets every 20 ms = 80 kbit/s offered
        let mut s = LabState::new(
            Impairment {
                bandwidth: 16.0,
                ..Default::default()
            },
            1,
        );
        let t0 = Instant::now();
        let mut delivered = 0;
        let mut max_delay = Duration::ZERO;
        for i in 0..500 {
            match s.fate(200, t0 + Duration::from_millis(20 * i)) {
                Fate::Deliver(d) => {
                    delivered += 1;
                    max_delay = max_delay.max(d);
                }
                Fate::Drop => {}
            }
        }
        // the link carries ~20% of the offered load and never holds more than the queue limit
        assert!((80..=130).contains(&delivered), "delivered {delivered}");
        assert!(max_delay <= QUEUE_LIMIT + Duration::from_millis(120), "delay {max_delay:?}");
    }
}
