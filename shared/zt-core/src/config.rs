//! Configuration.
//!
//! Nothing operational is hard-coded: every address, path, limit, timeout,
//! threshold and policy is read from a TOML file. Relative paths resolve
//! against the directory of that file. Values that commonly differ between
//! environments can also be overridden by environment variables:
//!
//! | Variable          | Overrides                    |
//! |-------------------|------------------------------|
//! | `ZT_LISTEN`       | `server.listen`              |
//! | `ZT_SERVER_ADDR`  | `client.server_addr`         |
//!
//! Secrets are never stored in configuration. The key passphrase is read from
//! the environment variable named by `security.key_passphrase_env`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, ZtError};
use crate::identity::MIN_PBKDF2_ITERATIONS;
use crate::trust::TrustPolicy;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct SecurityConfig {
    /// Accept only the hybrid X25519MLKEM768 group in the outer QUIC/TLS handshake.
    pub require_pq_tls: bool,
    /// Name of the environment variable holding the identity key passphrase.
    pub key_passphrase_env: String,
    /// Allow identity keys stored without a passphrase (development only).
    pub allow_unencrypted_keys: bool,
    pub kdf_iterations: u32,
    /// Maximum allowed clock difference for handshake timestamps.
    pub clock_skew_secs: u64,
    pub handshake_timeout_ms: u64,
    pub heartbeat_interval_secs: u64,
    /// Missed heartbeats tolerated before the session is closed.
    pub heartbeat_max_missed: u32,
    /// Ratchet traffic keys after this many frames in one direction.
    pub rekey_after_frames: u64,
    /// Ratchet traffic keys after this many seconds.
    pub rekey_after_secs: u64,
    /// Exchange state-chain checkpoints every N frames.
    pub checkpoint_every_frames: u64,
    /// Gateway: every device must prove a hardware-bound device key (TPM 2.0)
    /// on each connection. Devices enrolled without one are refused and must
    /// enrol again.
    pub require_device_key: bool,
    /// Gateway: also accept device keys held in software instead of a TPM.
    /// For automated tests and labs only; never in production.
    pub allow_software_device_keys: bool,
    /// Client: where this device's key lives: "tpm" (Windows Platform Crypto
    /// Provider, non-exportable) or "software" (tests and labs only).
    pub device_key: String,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            require_pq_tls: true,
            key_passphrase_env: "ZT_KEY_PASSPHRASE".into(),
            allow_unencrypted_keys: false,
            kdf_iterations: 600_000,
            clock_skew_secs: 30,
            handshake_timeout_ms: 10_000,
            heartbeat_interval_secs: 10,
            heartbeat_max_missed: 3,
            rekey_after_frames: 1 << 20,
            rekey_after_secs: 600,
            checkpoint_every_frames: 1024,
            require_device_key: true,
            allow_software_device_keys: false,
            device_key: "tpm".into(),
        }
    }
}

impl SecurityConfig {
    fn validate(&self) -> Result<()> {
        if self.kdf_iterations < MIN_PBKDF2_ITERATIONS {
            return Err(ZtError::Config(format!(
                "security.kdf_iterations must be at least {MIN_PBKDF2_ITERATIONS}"
            )));
        }
        if self.key_passphrase_env.is_empty() {
            return Err(ZtError::Config("security.key_passphrase_env must name a variable".into()));
        }
        nonzero("security.handshake_timeout_ms", self.handshake_timeout_ms)?;
        nonzero("security.heartbeat_interval_secs", self.heartbeat_interval_secs)?;
        nonzero("security.rekey_after_frames", self.rekey_after_frames)?;
        nonzero("security.rekey_after_secs", self.rekey_after_secs)?;
        nonzero("security.checkpoint_every_frames", self.checkpoint_every_frames)?;
        if self.heartbeat_max_missed == 0 {
            return Err(ZtError::Config("security.heartbeat_max_missed must be at least 1".into()));
        }
        if !matches!(self.device_key.as_str(), "tpm" | "software") {
            return Err(ZtError::Config("security.device_key must be \"tpm\" or \"software\"".into()));
        }
        Ok(())
    }

    /// Reads the passphrase from the configured environment variable.
    pub fn passphrase(&self) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        std::env::var(&self.key_passphrase_env)
            .ok()
            .filter(|s| !s.is_empty())
            .map(|s| zeroize::Zeroizing::new(s.into_bytes()))
    }
}

fn nonzero(name: &str, v: u64) -> Result<()> {
    if v == 0 {
        Err(ZtError::Config(format!("{name} must be greater than zero")))
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct TransportConfig {
    /// "bbr" (low latency) or "cubic".
    pub congestion: String,
    pub keep_alive_ms: u64,
    pub idle_timeout_ms: u64,
    pub initial_rtt_ms: u64,
    pub stream_receive_window: u64,
    pub receive_window: u64,
    pub send_window: u64,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            congestion: "bbr".into(),
            keep_alive_ms: 5_000,
            idle_timeout_ms: 30_000,
            initial_rtt_ms: 50,
            stream_receive_window: 4 << 20,
            receive_window: 32 << 20,
            send_window: 32 << 20,
        }
    }
}

impl TransportConfig {
    fn validate(&self) -> Result<()> {
        if !matches!(self.congestion.as_str(), "bbr" | "cubic") {
            return Err(ZtError::Config("transport.congestion must be \"bbr\" or \"cubic\"".into()));
        }
        nonzero("transport.idle_timeout_ms", self.idle_timeout_ms)?;
        nonzero("transport.initial_rtt_ms", self.initial_rtt_ms)?;
        nonzero("transport.stream_receive_window", self.stream_receive_window)?;
        if self.keep_alive_ms >= self.idle_timeout_ms {
            return Err(ZtError::Config("transport.keep_alive_ms must be less than idle_timeout_ms".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsConfig {
    pub max_connections: usize,
    pub max_streams_per_connection: u32,
    pub max_frame_payload: usize,
    /// Maximum concurrent handshakes (protects against CPU exhaustion).
    pub max_concurrent_handshakes: usize,
    /// Retired setting of the removed tunnel service; accepted when loading
    /// an older file and dropped when the file is migrated.
    #[serde(default, rename = "max_tunnels_per_client", skip_serializing)]
    pub retired_max_tunnels: Option<toml::Value>,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            max_streams_per_connection: 256,
            max_frame_payload: 64 * 1024,
            max_concurrent_handshakes: 64,
            retired_max_tunnels: None,
        }
    }
}

impl LimitsConfig {
    fn validate(&self) -> Result<()> {
        nonzero("limits.max_connections", self.max_connections as u64)?;
        nonzero("limits.max_streams_per_connection", self.max_streams_per_connection as u64)?;
        nonzero("limits.max_concurrent_handshakes", self.max_concurrent_handshakes as u64)?;
        if !(1024..=16 * 1024 * 1024).contains(&self.max_frame_payload) {
            return Err(ZtError::Config("limits.max_frame_payload must be between 1 KiB and 16 MiB".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct ZtopConfig {
    pub enabled: bool,
    pub incoming_dir: PathBuf,
    pub max_file_size: u64,
    pub denied_extensions: Vec<String>,
    /// Reject Windows PE, ELF and Mach-O executables by content, whatever
    /// their file name says.
    pub block_executables: bool,
    /// ZTOP Direct: enrolled devices with the ztop service may send files to
    /// each other through the gateway (end-to-end encrypted, gateway-audited).
    #[serde(default = "yes")]
    pub peer_transfers: bool,
    /// Devices may list the other devices they can send files to.
    #[serde(default = "yes")]
    pub peer_directory: bool,
    /// How long a recipient has to accept a device-to-device transfer.
    #[serde(default = "default_offer_timeout")]
    pub offer_timeout_secs: u64,
}

fn yes() -> bool {
    true
}

fn default_offer_timeout() -> u64 {
    120
}

impl Default for ZtopConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            incoming_dir: "incoming".into(),
            max_file_size: 4 << 30,
            denied_extensions: [
                "exe", "dll", "scr", "bat", "cmd", "com", "ps1", "vbs", "js", "msi", "jar", "hta", "lnk",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            block_executables: true,
            peer_transfers: true,
            peer_directory: true,
            offer_timeout_secs: default_offer_timeout(),
        }
    }
}

/// Operations: logging, health and metrics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct OpsConfig {
    /// Gateway log file, rotated by size. The Windows service and Linux
    /// service always log here; `lwgateway run` also logs to stderr.
    pub log_file: PathBuf,
    /// Rotate the log when it reaches this size (MiB).
    pub log_max_mb: u64,
    /// Rotated logs to keep (gateway.log.1 … gateway.log.N).
    pub log_keep: u32,
    /// Local HTTP endpoint for `/healthz` and Prometheus `/metrics`, for
    /// example "127.0.0.1:9478". Empty disables it. It has no authentication,
    /// so it only binds to a loopback address unless `metrics_allow_remote`.
    pub metrics_listen: String,
    pub metrics_allow_remote: bool,
}

impl Default for OpsConfig {
    fn default() -> Self {
        Self {
            log_file: "gateway.log".into(),
            log_max_mb: 20,
            log_keep: 5,
            metrics_listen: String::new(),
            metrics_allow_remote: false,
        }
    }
}

impl OpsConfig {
    pub fn metrics_addr(&self) -> Result<Option<SocketAddr>> {
        if self.metrics_listen.trim().is_empty() {
            return Ok(None);
        }
        let a: SocketAddr = self
            .metrics_listen
            .trim()
            .parse()
            .map_err(|_| ZtError::Config(format!("ops.metrics_listen is not ip:port: {}", self.metrics_listen)))?;
        if !a.ip().is_loopback() && !self.metrics_allow_remote {
            return Err(ZtError::Config(
                "ops.metrics_listen is not a loopback address; the endpoint has no authentication, set ops.metrics_allow_remote = true only behind a firewall".into(),
            ));
        }
        Ok(Some(a))
    }

    pub fn validate(&self) -> Result<()> {
        if !(1..=1024).contains(&self.log_max_mb) {
            return Err(ZtError::Config("ops.log_max_mb must be 1 to 1024".into()));
        }
        if self.log_keep > 100 {
            return Err(ZtError::Config("ops.log_keep must be at most 100".into()));
        }
        self.metrics_addr()?;
        Ok(())
    }
}

/// VoQUIC: voice calls, chat and peer-to-peer file transfer between enrolled
/// devices, relayed by the gateway. Content is end-to-end encrypted by the
/// clients; the gateway only routes it and records metadata in the audit log.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct VoquicConfig {
    pub enabled: bool,
    /// Rooms that may exist at once.
    pub max_rooms: usize,
    /// Members per room (voice is relayed through the gateway, so this bounds fan-out).
    pub max_members: usize,
    /// How long a disconnected member keeps its seat for a seamless resume.
    pub seat_grace_secs: u64,
    /// Largest reassembled control message (chat history sync batches).
    pub max_control_bytes: usize,
    /// Largest voice datagram payload accepted from a client.
    pub max_datagram: usize,
    /// Voice packets per second accepted from one member before excess is dropped.
    pub max_datagrams_per_sec: u32,
    /// Network-impairment lab: members may ask the gateway to add loss, jitter,
    /// latency or a bandwidth cap to the voice *they* receive. For testing.
    pub lab: bool,
}

impl Default for VoquicConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_rooms: 500,
            max_members: 16,
            seat_grace_secs: 30,
            max_control_bytes: 4 << 20,
            max_datagram: 1200,
            max_datagrams_per_sec: 400,
            lab: false,
        }
    }
}

impl VoquicConfig {
    pub fn validate(&self) -> Result<()> {
        if self.max_rooms == 0 {
            return Err(ZtError::Config("voquic.max_rooms must be at least 1".into()));
        }
        if !(2..=256).contains(&self.max_members) {
            return Err(ZtError::Config("voquic.max_members must be 2 to 256".into()));
        }
        if self.seat_grace_secs > 3600 {
            return Err(ZtError::Config("voquic.seat_grace_secs must be at most 3600".into()));
        }
        if !(64 * 1024..=64 << 20).contains(&self.max_control_bytes) {
            return Err(ZtError::Config("voquic.max_control_bytes must be 64 KiB to 64 MiB".into()));
        }
        if !(64..=65_000).contains(&self.max_datagram) {
            return Err(ZtError::Config("voquic.max_datagram must be 64 to 65000".into()));
        }
        nonzero("voquic.max_datagrams_per_sec", self.max_datagrams_per_sec as u64)?;
        Ok(())
    }
}

fn check_host_port(name: &str, a: &str) -> Result<()> {
    let ok = a
        .trim()
        .rsplit_once(':')
        .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p != 0));
    if ok {
        Ok(())
    } else {
        Err(ZtError::Config(format!("{name}: \"{a}\" is not host:port")))
    }
}

/// Persistent application queues (`[queue]`): four journals, c2s and s2c on
/// the device and on the gateway, bridged over the device's QUIC session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct QueueConfig {
    /// Gateway: accept the queue service. Device: allow the bridge to run.
    pub enabled: bool,
    /// Journal directory; holds `c2s/` and `s2c/`.
    pub dir: PathBuf,
    /// "disk": acknowledge a message only once it is flushed to the storage
    /// device (survives power loss). "memory": once it is in the OS page
    /// cache (survives a process crash; microsecond acknowledgements).
    /// Delivery to readers is immediate in both modes.
    pub durability: String,
    pub segment_mb: u32,
    /// Oldest segments are removed beyond this size (0 = no limit).
    pub max_gb: u32,
    /// Segments older than this are removed (0 = keep).
    pub retention_hours: u32,
    /// Messages in flight without an acknowledgement, per direction.
    pub window: u32,
    pub max_message_bytes: usize,
    /// "balanced" (little CPU when idle) or "low_latency" (bridge threads spin).
    pub idle: String,
    /// Gateway: also publish every stored device message over Aeron, for
    /// backends on other hosts (uses the `[aeron]` media driver settings).
    pub aeron_publish: bool,
    pub aeron_channel: String,
    pub aeron_stream_id: i32,
    /// Gateway: accept messages for devices over Aeron (backends on other
    /// hosts). The gateway then writes s2c itself; local backends cannot.
    pub aeron_receive: bool,
    /// The gateway's receiving address, e.g. "aeron:udp?endpoint=10.20.0.15:40125".
    pub aeron_receive_channel: String,
    pub aeron_receive_stream_id: i32,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dir: "queue".into(),
            durability: "disk".into(),
            segment_mb: 128,
            max_gb: 16,
            retention_hours: 168,
            window: 4096,
            max_message_bytes: 1 << 20,
            idle: "balanced".into(),
            aeron_publish: false,
            aeron_channel: "aeron:udp?endpoint=127.0.0.1:40124".into(),
            aeron_stream_id: 1002,
            aeron_receive: false,
            aeron_receive_channel: "aeron:udp?endpoint=127.0.0.1:40125".into(),
            aeron_receive_stream_id: 1003,
        }
    }
}

impl QueueConfig {
    pub fn validate(&self) -> Result<()> {
        if self.durability != "disk" && self.durability != "memory" {
            return Err(ZtError::Config("queue.durability must be \"disk\" or \"memory\"".into()));
        }
        if self.idle != "balanced" && self.idle != "low_latency" {
            return Err(ZtError::Config("queue.idle must be \"balanced\" or \"low_latency\"".into()));
        }
        if !(1..=4096).contains(&self.segment_mb) {
            return Err(ZtError::Config("queue.segment_mb must be 1 to 4096".into()));
        }
        if !(1..=1 << 20).contains(&self.window) {
            return Err(ZtError::Config("queue.window must be 1 to 1048576".into()));
        }
        // a record must fit in a quarter of a segment
        if self.max_message_bytes == 0 || self.max_message_bytes > (self.segment_mb as usize) << 18 || self.max_message_bytes > 64 << 20 {
            return Err(ZtError::Config(
                "queue.max_message_bytes must be 1 B to a quarter of a segment (and at most 64 MiB)".into(),
            ));
        }
        Ok(())
    }
}

/// Device-addressed messaging: notices from the organisation to chosen
/// devices, and end-to-end encrypted messages between users. Messages wait
/// on the gateway until the addressed device connects.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct MessagesConfig {
    pub enabled: bool,
    /// Users with the `messages` service may message each other.
    pub user_messages: bool,
    /// Largest message body accepted (bytes, before encryption overhead).
    pub max_message_bytes: usize,
    /// Undelivered messages and delivery records are removed after this many days.
    pub retention_days: u32,
    /// Messages waiting for one device before new ones are refused.
    pub max_queue_per_device: usize,
    /// Message store (ciphertext of user messages, notices, delivery state).
    pub store_dir: PathBuf,
}

impl Default for MessagesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            user_messages: true,
            max_message_bytes: 32 * 1024,
            retention_days: 30,
            max_queue_per_device: 1000,
            store_dir: "messages".into(),
        }
    }
}

impl MessagesConfig {
    pub fn validate(&self) -> Result<()> {
        if !(256..=256 * 1024).contains(&self.max_message_bytes) {
            return Err(ZtError::Config("messages.max_message_bytes must be 256 B to 256 KiB".into()));
        }
        if !(1..=3650).contains(&self.retention_days) {
            return Err(ZtError::Config("messages.retention_days must be 1 to 3650".into()));
        }
        nonzero("messages.max_queue_per_device", self.max_queue_per_device as u64)?;
        Ok(())
    }
}

/// Optional event output over Aeron (UDP or IPC) for the organisation's own
/// systems: SIEM, business applications, back office, Java/Chronicle bridges. Every
/// gateway audit record (and the administrative log) is published as the
/// exact HMAC-chained line written to disk, so consumers can verify it.
/// Aeron does not encrypt: publish only inside a protected network.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct AeronConfig {
    pub enabled: bool,
    /// Aeron channel, for example "aeron:udp?endpoint=10.20.0.30:40123"
    /// (the subscriber's address) or "aeron:ipc" (same host).
    pub channel: String,
    pub stream_id: i32,
    /// The gateway starts and supervises Aeron's media driver (`aeronmd`) as a
    /// child process, restarting it if it exits. Off: connect to a driver that
    /// is already running in `aeron_dir` (for example a shared host driver).
    pub managed_driver: bool,
    /// The `aeronmd` executable for a managed driver; empty uses the one next
    /// to `lwgateway`.
    pub driver_path: PathBuf,
    /// Media driver directory; empty uses `aeron/` next to server.toml for a
    /// managed driver, or Aeron's default for an external one.
    pub aeron_dir: PathBuf,
    /// Allow UDP endpoints that are neither loopback nor private (RFC 1918,
    /// unique-local IPv6). Aeron traffic is unencrypted.
    pub allow_public_endpoint: bool,
    /// "gateway" (audit.log) and/or "admin" (admin-audit.log).
    pub events: Vec<String>,
    /// Events waiting for the publisher thread; when full, new events are
    /// dropped and counted (the gateway never waits for Aeron).
    pub queue_capacity: usize,
    /// Events kept while no subscriber is connected or the link is back-pressured.
    pub pending_capacity: usize,
    /// "balanced" (wakes on demand, no busy CPU) or "low_latency" (spins a
    /// core for sub-10 µs hand-off).
    pub idle: String,
    /// How long to retry a back-pressured offer before parking it in the pending queue.
    pub offer_retry_us: u64,
    /// Interval of the latency and counter report in the log and /metrics.
    pub stats_interval_secs: u64,
}

impl Default for AeronConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            channel: "aeron:udp?endpoint=127.0.0.1:40123".into(),
            stream_id: 1001,
            managed_driver: true,
            driver_path: PathBuf::new(),
            aeron_dir: PathBuf::new(),
            allow_public_endpoint: false,
            events: vec!["gateway".into(), "admin".into()],
            queue_capacity: 65_536,
            pending_capacity: 100_000,
            idle: "balanced".into(),
            offer_retry_us: 200,
            stats_interval_secs: 10,
        }
    }
}

impl AeronConfig {
    /// The UDP endpoint host of the channel, if it names one.
    pub fn endpoint_host(&self) -> Option<String> {
        let q = self.channel.split_once('?')?.1;
        let ep = q.split('|').find_map(|kv| kv.strip_prefix("endpoint="))?;
        let host = match ep.strip_prefix('[') {
            Some(rest) => rest.split(']').next().unwrap_or(rest).to_string(),
            None => ep.rsplit_once(':').map(|(h, _)| h).unwrap_or(ep).to_string(),
        };
        Some(host)
    }

    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let ch = self.channel.trim();
        if !(ch == "aeron:ipc" || ch.starts_with("aeron:ipc?") || ch.starts_with("aeron:udp?")) {
            return Err(ZtError::Config(
                "aeron.channel must be aeron:ipc or aeron:udp?endpoint=host:port".into(),
            ));
        }
        if ch.chars().any(|c| c.is_control()) {
            return Err(ZtError::Config("aeron.channel contains control characters".into()));
        }
        if self.stream_id == 0 {
            return Err(ZtError::Config("aeron.stream_id must not be 0".into()));
        }
        if ch.starts_with("aeron:udp") {
            let host = self
                .endpoint_host()
                .ok_or_else(|| ZtError::Config("aeron.channel: aeron:udp needs endpoint=host:port".into()))?;
            if !self.allow_public_endpoint && !is_local_or_private(&host) {
                return Err(ZtError::Config(format!(
                    "aeron.channel endpoint {host} is not loopback or private; Aeron is unencrypted, set aeron.allow_public_endpoint = true only on a protected link"
                )));
            }
        }
        if self.events.is_empty() || self.events.iter().any(|e| !matches!(e.as_str(), "gateway" | "admin")) {
            return Err(ZtError::Config("aeron.events must list \"gateway\" and/or \"admin\"".into()));
        }
        if !(1024..=4_194_304).contains(&self.queue_capacity) || self.pending_capacity > 10_000_000 {
            return Err(ZtError::Config(
                "aeron.queue_capacity must be 1024 to 4194304, pending_capacity at most 10000000".into(),
            ));
        }
        if !matches!(self.idle.as_str(), "balanced" | "low_latency") {
            return Err(ZtError::Config("aeron.idle must be \"balanced\" or \"low_latency\"".into()));
        }
        if self.offer_retry_us > 1_000_000 {
            return Err(ZtError::Config("aeron.offer_retry_us must be at most 1000000".into()));
        }
        nonzero("aeron.stats_interval_secs", self.stats_interval_secs)?;
        Ok(())
    }
}

/// Loopback, RFC 1918 / CGNAT / link-local IPv4, or loopback / unique-local IPv6.
/// Names other than "localhost" are treated as not private.
pub fn is_local_or_private(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v)) => {
            let o = v.octets();
            v.is_loopback() || v.is_private() || v.is_link_local() || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        Ok(std::net::IpAddr::V6(v)) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => false,
    }
}

/// How the enrolment portal sends verification codes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct PortalMailConfig {
    /// "smtp" sends email; "log" writes each message to `outbox_dir` and the
    /// gateway log instead (labs and demonstrations only).
    pub mode: String,
    pub smtp_host: String,
    pub smtp_port: u16,
    /// "starttls" (port 587), "tls" (implicit TLS, port 465) or "none" (a
    /// relay on a trusted network, port 25).
    pub smtp_security: String,
    /// Empty for relays that need no authentication.
    pub smtp_user: String,
    /// Environment variable holding the SMTP password (never stored in the file).
    pub smtp_password_env: String,
    pub from: String,
    pub outbox_dir: PathBuf,
}

impl Default for PortalMailConfig {
    fn default() -> Self {
        Self {
            mode: "log".into(),
            smtp_host: String::new(),
            smtp_port: 587,
            smtp_security: "starttls".into(),
            smtp_user: String::new(),
            smtp_password_env: "ZT_SMTP_PASSWORD".into(),
            from: String::new(),
            outbox_dir: "portal/outbox".into(),
        }
    }
}

/// Enrolment website. People sign up with their work email, confirm a code,
/// and an administrator approves them; only then can they download the
/// client and receive a one-time enrolment key for their device.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct PortalConfig {
    pub enabled: bool,
    /// HTTPS listen address, for example "0.0.0.0:8443".
    pub listen: String,
    /// Address people open in a browser, for example
    /// "https://enrol.example.com:8443". Used in emails.
    pub public_url: String,
    /// Organisation name shown on the website.
    pub organisation: String,
    /// TLS certificate and key (PEM). Use a certificate from a CA the users'
    /// browsers trust; `lwgateway portal init-cert` creates a self-signed one
    /// for labs.
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    /// Only addresses at these domains may sign up (for example "example.com").
    pub allowed_email_domains: Vec<String>,
    /// Services granted when an administrator approves a sign-up (can be
    /// changed per person when approving).
    pub default_services: Vec<String>,
    pub code_ttl_mins: u32,
    pub max_code_attempts: u32,
    /// How long the download link and enrolment key stay valid after approval.
    pub link_validity_hours: u32,
    /// Sign-ups accepted per source address per hour.
    pub max_signups_per_hour_per_ip: u32,
    /// Client installer offered to approved people.
    pub installer: PathBuf,
    /// Sign-ups, codes (hashed) and enrolment keys (hashed).
    pub state_file: PathBuf,
    pub mail: PortalMailConfig,
}

impl Default for PortalConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "0.0.0.0:8443".into(),
            public_url: String::new(),
            organisation: String::new(),
            tls_cert: "portal/portal.crt".into(),
            tls_key: "portal/portal.key".into(),
            allowed_email_domains: Vec::new(),
            default_services: vec!["ztop".into(), "messages".into()],
            code_ttl_mins: 10,
            max_code_attempts: 5,
            link_validity_hours: 72,
            max_signups_per_hour_per_ip: 10,
            installer: "portal/Latticeway-Client-setup.exe".into(),
            state_file: "portal/signups.json".into(),
            mail: PortalMailConfig::default(),
        }
    }
}

impl PortalConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr> {
        self.listen
            .trim()
            .parse()
            .map_err(|_| ZtError::Config(format!("portal.listen is not ip:port: {}", self.listen)))
    }

    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        self.listen_addr()?;
        if self.allowed_email_domains.iter().all(|d| d.trim().is_empty()) {
            return Err(ZtError::Config(
                "portal.allowed_email_domains must list at least one domain when the portal is enabled".into(),
            ));
        }
        if !(1..=60).contains(&self.code_ttl_mins) {
            return Err(ZtError::Config("portal.code_ttl_mins must be 1 to 60".into()));
        }
        if !(1..=20).contains(&self.max_code_attempts) {
            return Err(ZtError::Config("portal.max_code_attempts must be 1 to 20".into()));
        }
        if !(1..=720).contains(&self.link_validity_hours) {
            return Err(ZtError::Config("portal.link_validity_hours must be 1 to 720".into()));
        }
        nonzero("portal.max_signups_per_hour_per_ip", self.max_signups_per_hour_per_ip as u64)?;
        match self.mail.mode.as_str() {
            "log" => {}
            "smtp" => {
                if self.mail.smtp_host.trim().is_empty() || self.mail.from.trim().is_empty() {
                    return Err(ZtError::Config("portal.mail: smtp mode needs smtp_host and from".into()));
                }
                if !matches!(self.mail.smtp_security.as_str(), "starttls" | "tls" | "none") {
                    return Err(ZtError::Config(
                        "portal.mail.smtp_security must be \"starttls\", \"tls\" or \"none\"".into(),
                    ));
                }
            }
            _ => return Err(ZtError::Config("portal.mail.mode must be \"smtp\" or \"log\"".into())),
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    pub name: String,
    pub listen: SocketAddr,
    /// Public address clients should dial (written into enrollment capsules).
    pub public_addr: String,
    /// Further addresses of this gateway, for example its LAN address
    /// "10.20.0.15:7443". Capsules list them before `public_addr`; devices
    /// try them all and keep whichever connects first, so one installation
    /// works inside the office and over the internet.
    #[serde(default)]
    pub local_addrs: Vec<String>,
    pub identity_file: PathBuf,
    pub registry_file: PathBuf,
    pub audit_log: PathBuf,
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    /// Lifetime of enrollment capsules issued to clients.
    pub capsule_validity_days: u32,
    /// Live status written by the running gateway for the console.
    #[serde(default = "default_status_file")]
    pub status_file: PathBuf,
    /// Passphrase sealed with Windows DPAPI for unattended service start.
    #[serde(default = "default_passphrase_file")]
    pub passphrase_file: PathBuf,
}

fn default_device_file() -> PathBuf {
    "device.json".into()
}

fn default_mailbox_file() -> PathBuf {
    "mailbox.key".into()
}

fn default_status_file() -> PathBuf {
    "status.json".into()
}

fn default_passphrase_file() -> PathBuf {
    "identity.pass.dpapi".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub server: ServerSection,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub trust: TrustPolicy,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub transport: TransportConfig,
    #[serde(default)]
    pub ztop: ZtopConfig,
    #[serde(default)]
    pub voquic: VoquicConfig,
    #[serde(default)]
    pub ops: OpsConfig,
    #[serde(default)]
    pub messages: MessagesConfig,
    #[serde(default)]
    pub portal: PortalConfig,
    #[serde(default)]
    pub aeron: AeronConfig,
    #[serde(default)]
    pub queue: QueueConfig,
    /// Retired `[zeropath]` section (tunnel service removed); accepted when
    /// loading an older file and dropped by `lwgateway migrate-config`.
    #[serde(default, rename = "zeropath", skip_serializing)]
    pub retired_zeropath: Option<toml::Value>,
    #[serde(skip)]
    pub base_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClientSection {
    pub name: String,
    pub identity_file: PathBuf,
    pub capsule_file: PathBuf,
    /// Hardware device key record (key name in the TPM and public key).
    #[serde(default = "default_device_file")]
    pub device_file: PathBuf,
    /// Sealed mailbox key for end-to-end encrypted messages.
    #[serde(default = "default_mailbox_file")]
    pub mailbox_file: PathBuf,
    /// Overrides the address in the capsule (for example behind a load balancer).
    #[serde(default)]
    pub server_addr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub client: ClientSection,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub transport: TransportConfig,
    /// Application queues on this device (`lwclient queue ...`).
    #[serde(default = "client_queue_default")]
    pub queue: QueueConfig,
    /// Retired `[vpn]` section (tunnel service removed).
    #[serde(default, rename = "vpn", skip_serializing)]
    pub retired_vpn: Option<toml::Value>,
    #[serde(skip)]
    pub base_dir: PathBuf,
}

fn client_queue_default() -> QueueConfig {
    // a staff PC: smaller segments (each journal pre-allocates two)
    QueueConfig {
        enabled: true,
        segment_mb: 16,
        max_gb: 2,
        ..QueueConfig::default()
    }
}

fn read_toml<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let text = std::fs::read_to_string(path).map_err(|e| ZtError::Config(format!("cannot read {}: {e}", path.display())))?;
    toml::from_str(&text).map_err(|e| ZtError::Config(format!("{}: {e}", path.display())))
}

fn base_of(path: &Path) -> PathBuf {
    path.parent()
        .map(Path::to_path_buf)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn env_override<T: std::str::FromStr>(name: &str, slot: &mut T) -> Result<()> {
    if let Ok(v) = std::env::var(name) {
        *slot = v
            .parse()
            .map_err(|_| ZtError::Config(format!("environment variable {name} has an invalid value")))?;
    }
    Ok(())
}

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let mut c: Self = read_toml(path)?;
        c.base_dir = base_of(path);
        env_override("ZT_LISTEN", &mut c.server.listen)?;
        c.validate()?;
        Ok(c)
    }

    /// A starting configuration for `ztnode init server`. The caller supplies
    /// the deployment-specific values.
    pub fn template(name: &str, listen: SocketAddr, public_addr: &str) -> Self {
        Self {
            server: ServerSection {
                name: name.into(),
                listen,
                public_addr: public_addr.into(),
                local_addrs: Vec::new(),
                identity_file: "identity.key".into(),
                registry_file: "clients.json".into(),
                audit_log: "audit.log".into(),
                tls_cert: "tls/server.crt".into(),
                tls_key: "tls/server.key".into(),
                capsule_validity_days: 30,
                status_file: default_status_file(),
                passphrase_file: default_passphrase_file(),
            },
            security: SecurityConfig::default(),
            trust: TrustPolicy::default(),
            limits: LimitsConfig::default(),
            transport: TransportConfig::default(),
            ztop: ZtopConfig::default(),
            voquic: VoquicConfig::default(),
            ops: OpsConfig::default(),
            messages: MessagesConfig::default(),
            portal: PortalConfig::default(),
            aeron: AeronConfig::default(),
            queue: QueueConfig::default(),
            retired_zeropath: None,
            base_dir: PathBuf::new(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.server.name.trim().is_empty() {
            return Err(ZtError::Config("server.name must not be empty".into()));
        }
        if self.server.public_addr.trim().is_empty() {
            return Err(ZtError::Config("server.public_addr must not be empty".into()));
        }
        if self.server.capsule_validity_days == 0 || self.server.capsule_validity_days > 397 {
            return Err(ZtError::Config("server.capsule_validity_days must be 1 to 397".into()));
        }
        self.security.validate()?;
        self.trust.validate().map_err(ZtError::Config)?;
        self.limits.validate()?;
        self.transport.validate()?;
        if self.ztop.max_file_size == 0 {
            return Err(ZtError::Config("ztop.max_file_size must be greater than zero".into()));
        }
        if !(5..=3600).contains(&self.ztop.offer_timeout_secs) {
            return Err(ZtError::Config("ztop.offer_timeout_secs must be 5 to 3600".into()));
        }
        self.voquic.validate()?;
        self.ops.validate()?;
        self.messages.validate()?;
        self.portal.validate()?;
        self.aeron.validate()?;
        self.queue.validate()?;
        // the queue's Aeron channels follow the same rules as the event stream's
        for (on, ch, id, what) in [
            (
                self.queue.aeron_publish,
                &self.queue.aeron_channel,
                self.queue.aeron_stream_id,
                "queue.aeron_channel",
            ),
            (
                self.queue.aeron_receive,
                &self.queue.aeron_receive_channel,
                self.queue.aeron_receive_stream_id,
                "queue.aeron_receive_channel",
            ),
        ] {
            if on {
                AeronConfig {
                    enabled: true,
                    channel: ch.clone(),
                    stream_id: id,
                    events: vec!["gateway".into()],
                    ..self.aeron.clone()
                }
                .validate()
                .map_err(|e| ZtError::Config(format!("{what}: {e}")))?;
            }
        }
        if self.queue.aeron_publish
            && self.queue.aeron_receive
            && self.queue.aeron_channel == self.queue.aeron_receive_channel
            && self.queue.aeron_stream_id == self.queue.aeron_receive_stream_id
        {
            return Err(ZtError::Config("queue: the Aeron publish and receive streams must differ".into()));
        }
        for a in &self.server.local_addrs {
            check_host_port("server.local_addrs", a)?;
        }
        check_host_port("server.public_addr", &self.server.public_addr)?;
        Ok(())
    }

    /// Every address devices may dial: local addresses first, then the public one.
    pub fn all_addrs(&self) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for a in self.server.local_addrs.iter().chain(std::iter::once(&self.server.public_addr)) {
            let a = a.trim().to_string();
            if !a.is_empty() && !v.contains(&a) {
                v.push(a);
            }
        }
        v
    }

    pub fn resolve(&self, p: &Path) -> PathBuf {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.base_dir.join(p)
        }
    }

    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| ZtError::Config(e.to_string()))
    }

    /// Settings from an older version that are ignored now.
    pub fn retired_settings(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.retired_zeropath.is_some() {
            v.push("[zeropath] (the tunnel service was removed)");
        }
        if self.limits.retired_max_tunnels.is_some() {
            v.push("limits.max_tunnels_per_client");
        }
        v
    }
}

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let mut c: Self = read_toml(path)?;
        c.base_dir = base_of(path);
        if let Ok(v) = std::env::var("ZT_SERVER_ADDR") {
            c.client.server_addr = Some(v);
        }
        c.validate()?;
        Ok(c)
    }

    pub fn template(name: &str) -> Self {
        Self {
            client: ClientSection {
                name: name.into(),
                identity_file: "identity.key".into(),
                capsule_file: "capsule.json".into(),
                device_file: default_device_file(),
                mailbox_file: default_mailbox_file(),
                server_addr: None,
            },
            security: SecurityConfig::default(),
            limits: LimitsConfig::default(),
            transport: TransportConfig::default(),
            queue: client_queue_default(),
            retired_vpn: None,
            base_dir: PathBuf::new(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.client.name.trim().is_empty() {
            return Err(ZtError::Config("client.name must not be empty".into()));
        }
        self.security.validate()?;
        self.limits.validate()?;
        self.transport.validate()?;
        self.queue.validate()?;
        Ok(())
    }

    pub fn resolve(&self, p: &Path) -> PathBuf {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.base_dir.join(p)
        }
    }

    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| ZtError::Config(e.to_string()))
    }

    /// Settings from an older version that are ignored now.
    pub fn retired_settings(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.retired_vpn.is_some() {
            v.push("[vpn] (the tunnel service was removed)");
        }
        if self.limits.retired_max_tunnels.is_some() {
            v.push("limits.max_tunnels_per_client");
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_template_roundtrips_and_validates() {
        let c = ServerConfig::template("gw", "0.0.0.0:7443".parse().unwrap(), "gw.example:7443");
        c.validate().unwrap();
        let text = c.to_toml().unwrap();
        let back: ServerConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.server, c.server);
        assert_eq!(back.trust, c.trust);
    }

    #[test]
    fn client_template_roundtrips_and_validates() {
        let c = ClientConfig::template("teller-01");
        c.validate().unwrap();
        let back: ClientConfig = toml::from_str(&c.to_toml().unwrap()).unwrap();
        assert_eq!(back.client, c.client);
    }

    #[test]
    fn rejects_bad_values_and_unknown_keys() {
        let mut c = ServerConfig::template("gw", "0.0.0.0:7443".parse().unwrap(), "gw:7443");
        c.security.kdf_iterations = 10;
        assert!(c.validate().is_err());
        let text = ClientConfig::template("x").to_toml().unwrap() + "\n[bogus]\nx = 1\n";
        assert!(toml::from_str::<ClientConfig>(&text).is_err());
    }

    #[test]
    fn aeron_settings_are_checked() {
        let mut a = AeronConfig {
            enabled: true,
            ..Default::default()
        };
        a.validate().unwrap();
        assert_eq!(a.endpoint_host().as_deref(), Some("127.0.0.1"));
        a.channel = "aeron:udp?endpoint=10.20.0.30:40123|mtu=1408".into();
        a.validate().unwrap();
        a.channel = "aeron:udp?endpoint=203.0.113.9:40123".into();
        assert!(a.validate().is_err(), "public endpoint refused by default");
        a.allow_public_endpoint = true;
        a.validate().unwrap();
        a.channel = "aeron:udp?endpoint=[fd00::5]:40123".into();
        a.allow_public_endpoint = false;
        a.validate().unwrap();
        a.channel = "aeron:ipc".into();
        a.validate().unwrap();
        a.channel = "tcp://x".into();
        assert!(a.validate().is_err());
        a.channel = "aeron:ipc".into();
        a.idle = "turbo".into();
        assert!(a.validate().is_err());
    }

    #[test]
    fn older_files_with_retired_tunnel_settings_still_load() {
        let mut text = ServerConfig::template("gw", "0.0.0.0:7443".parse().unwrap(), "gw:7443")
            .to_toml()
            .unwrap();
        text = text.replace("[limits]\n", "[limits]\nmax_tunnels_per_client = 64\n");
        text.push_str("\n[zeropath]\nenabled = true\nallow = [\"example.com\"]\n");
        let c: ServerConfig = toml::from_str(&text).unwrap();
        c.validate().unwrap();
        assert_eq!(c.retired_settings().len(), 2);
        // migration: writing the file back drops them
        let migrated = c.to_toml().unwrap();
        assert!(!migrated.contains("zeropath") && !migrated.contains("max_tunnels"));
        let mut ct = ClientConfig::template("x").to_toml().unwrap();
        ct.push_str("\n[vpn]\nsocks_listen = \"127.0.0.1:1080\"\n");
        let cc: ClientConfig = toml::from_str(&ct).unwrap();
        assert_eq!(cc.retired_settings(), vec!["[vpn] (the tunnel service was removed)"]);
        assert!(!cc.to_toml().unwrap().contains("vpn"));
    }
}
