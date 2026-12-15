//! Continuous trust evaluation.
//!
//! One score model for the whole suite (the drafts had four incompatible
//! ones). Every weight and threshold comes from configuration. The engine is
//! safe to share between tasks: state sits behind a `parking_lot::Mutex` that
//! is held only for the few arithmetic operations of one update.
//!
//! Recovery never raises the score (an earlier draft reset it to 100, which
//! let an attacker launder a degraded session by forcing a reconnect).

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct TrustPolicy {
    pub initial_score: f64,
    pub max_score: f64,
    /// At or above: full access.
    pub healthy_threshold: f64,
    /// Below this: the session is terminated.
    pub revoke_threshold: f64,
    pub heartbeat_reward: f64,
    pub missed_heartbeat_penalty: f64,
    pub posture_failure_penalty: f64,
    pub network_change_penalty: f64,
    pub auth_failure_penalty: f64,
    pub chain_mismatch_penalty: f64,
    pub policy_violation_penalty: f64,
}

impl Default for TrustPolicy {
    fn default() -> Self {
        Self {
            initial_score: 80.0,
            max_score: 100.0,
            healthy_threshold: 70.0,
            revoke_threshold: 40.0,
            heartbeat_reward: 0.5,
            missed_heartbeat_penalty: 10.0,
            posture_failure_penalty: 40.0,
            network_change_penalty: 15.0,
            auth_failure_penalty: 25.0,
            chain_mismatch_penalty: 100.0,
            policy_violation_penalty: 30.0,
        }
    }
}

impl TrustPolicy {
    pub fn validate(&self) -> Result<(), String> {
        let in_range = |v: f64| v.is_finite() && (0.0..=self.max_score).contains(&v);
        if !(self.max_score.is_finite() && self.max_score > 0.0) {
            return Err("trust.max_score must be positive".into());
        }
        for (name, v) in [
            ("initial_score", self.initial_score),
            ("healthy_threshold", self.healthy_threshold),
            ("revoke_threshold", self.revoke_threshold),
        ] {
            if !in_range(v) {
                return Err(format!("trust.{name} must be between 0 and max_score"));
            }
        }
        if self.revoke_threshold > self.healthy_threshold {
            return Err("trust.revoke_threshold must not exceed healthy_threshold".into());
        }
        if self.initial_score < self.revoke_threshold {
            return Err("trust.initial_score is below revoke_threshold".into());
        }
        for v in [
            self.heartbeat_reward,
            self.missed_heartbeat_penalty,
            self.posture_failure_penalty,
            self.network_change_penalty,
            self.auth_failure_penalty,
            self.chain_mismatch_penalty,
            self.policy_violation_penalty,
        ] {
            if !(v.is_finite() && v >= 0.0) {
                return Err("trust rewards and penalties must be non-negative".into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustEvent {
    HeartbeatOk,
    HeartbeatMissed,
    PostureFailed,
    NetworkChanged,
    AuthFailure,
    ChainMismatch,
    PolicyViolation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustDecision {
    Allow,
    /// Still connected, but callers should restrict sensitive operations.
    Degraded,
    Revoke,
}

#[derive(Debug)]
pub struct TrustEngine {
    policy: TrustPolicy,
    score: Mutex<f64>,
}

impl TrustEngine {
    pub fn new(policy: TrustPolicy) -> Self {
        let s = policy.initial_score;
        Self {
            policy,
            score: Mutex::new(s),
        }
    }

    /// Starts from a previous session's score (recovery). The score carries
    /// over unchanged, capped at the initial score: recovery never adds trust.
    pub fn resume(policy: TrustPolicy, previous: f64) -> Self {
        let s = previous.min(policy.initial_score).max(0.0);
        Self {
            policy,
            score: Mutex::new(s),
        }
    }

    pub fn score(&self) -> f64 {
        *self.score.lock()
    }

    pub fn decision(&self) -> TrustDecision {
        self.classify(self.score())
    }

    fn classify(&self, s: f64) -> TrustDecision {
        if s < self.policy.revoke_threshold {
            TrustDecision::Revoke
        } else if s < self.policy.healthy_threshold {
            TrustDecision::Degraded
        } else {
            TrustDecision::Allow
        }
    }

    pub fn record(&self, ev: TrustEvent) -> TrustDecision {
        let p = &self.policy;
        let mut g = self.score.lock();
        let delta = match ev {
            TrustEvent::HeartbeatOk => p.heartbeat_reward,
            TrustEvent::HeartbeatMissed => -p.missed_heartbeat_penalty,
            TrustEvent::PostureFailed => -p.posture_failure_penalty,
            TrustEvent::NetworkChanged => -p.network_change_penalty,
            TrustEvent::AuthFailure => -p.auth_failure_penalty,
            TrustEvent::ChainMismatch => -p.chain_mismatch_penalty,
            TrustEvent::PolicyViolation => -p.policy_violation_penalty,
        };
        *g = (*g + delta).clamp(0.0, p.max_score);
        let s = *g;
        drop(g);
        self.classify(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_valid() {
        TrustPolicy::default().validate().unwrap();
    }

    #[test]
    fn invalid_policy_rejected() {
        let p = TrustPolicy {
            revoke_threshold: 90.0,
            ..TrustPolicy::default()
        };
        assert!(p.validate().is_err());
        let p = TrustPolicy {
            heartbeat_reward: f64::NAN,
            ..TrustPolicy::default()
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn decisions_follow_score() {
        let e = TrustEngine::new(TrustPolicy::default());
        assert_eq!(e.decision(), TrustDecision::Allow);
        assert_eq!(e.record(TrustEvent::NetworkChanged), TrustDecision::Degraded);
        assert_eq!(e.record(TrustEvent::PostureFailed), TrustDecision::Revoke);
        assert!(e.score() >= 0.0);
    }

    #[test]
    fn score_is_clamped() {
        let e = TrustEngine::new(TrustPolicy::default());
        for _ in 0..1000 {
            e.record(TrustEvent::HeartbeatOk);
        }
        assert_eq!(e.score(), 100.0);
        e.record(TrustEvent::ChainMismatch);
        assert_eq!(e.score(), 0.0);
    }

    #[test]
    fn recovery_never_adds_trust() {
        let p = TrustPolicy::default();
        assert_eq!(TrustEngine::resume(p.clone(), 55.0).score(), 55.0);
        assert_eq!(TrustEngine::resume(p.clone(), 99.0).score(), p.initial_score);
    }

    #[test]
    fn concurrent_updates_are_consistent() {
        let e = std::sync::Arc::new(TrustEngine::new(TrustPolicy {
            initial_score: 50.0,
            ..TrustPolicy::default()
        }));
        let hs: Vec<_> = (0..8)
            .map(|_| {
                let e = e.clone();
                std::thread::spawn(move || {
                    for _ in 0..10 {
                        e.record(TrustEvent::HeartbeatOk);
                    }
                })
            })
            .collect();
        hs.into_iter().for_each(|h| h.join().unwrap());
        assert!((e.score() - 90.0).abs() < 1e-9);
    }
}
