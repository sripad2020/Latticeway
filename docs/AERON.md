# Aeron event stream

The gateway can publish every audit record, as it happens, over [Aeron](https://github.com/aeron-io/aeron) UDP or IPC to systems **behind** the gateway, such as a SIEM forwarder, a fraud or risk engine, or a monitoring bus. Devices are unaffected: they still talk to the gateway only over post-quantum QUIC. Aeron is used only on the server side.

```
devices ──PQ QUIC──▶ lwgateway ──audit.log (HMAC chain)──▶ disk
                        │
                        └─ Aeron UDP / IPC ──▶ subscribers (SIEM, fraud engine, …)
```

## What is sent

| Kind | Source | When |
|---|---|---|
| `gateway` | `audit.log`: start and stop, sessions, failed handshakes, trust events, refused services, file transfers, device-to-device transfers, VoQUIC rooms and calls, messages | as each record is written |
| `admin` | `admin-audit.log`: approvals, revocations, notices, portal actions (written by `lwgateway` commands and the Console) | within 1 s (the gateway follows the file) |
| `heartbeat` | the publisher | every second while there is no other traffic |

Each Aeron message is one frame. The header is 48 bytes, and all integers are little-endian:

| Offset | Field | Meaning |
|---|---|---|
| 0 | `LWEV` | magic |
| 4 | u16 version | 1 |
| 6 | u16 kind | 1 gateway, 2 admin, 3 heartbeat |
| 8 | u64 epoch_ms | the gateway run (its start time); `seq` restarts with each epoch |
| 16 | u64 seq | contiguous event number in this epoch; for a heartbeat, the next number |
| 24 | u64 enqueue_ns | when the gateway queued the event (Unix ns) |
| 32 | u64 publish_ns | when it was handed to Aeron (Unix ns) |
| 40 | u32 len | payload length |
| 44 | u32 flags | bit 0: replay (sent again after a link failure) |
| 48 | payload | the audit record exactly as written to the log: one JSON line, including its `mac` |

Because the payload is the audit line itself, a subscriber that holds the audit key can recompute the HMAC-SHA-384 chain. Without the key, `seq` and the heartbeats still show whether anything was lost.

## Delivery guarantees

* **Order.** Events are published in audit-log order (the sink runs under the log's lock), on one publication.
* **Never blocks the gateway.** The audit sink only `try_send`s into a bounded queue (`queue_capacity`). If the queue is full, the event is dropped and counted in `zt_aeron_dropped_total`. The audit log itself is never affected.
* **No subscriber yet, or back-pressure.** Events wait in a bounded pending queue (`pending_capacity`) and are flushed in order when a subscriber connects. If that queue overflows, the oldest events are dropped and counted, and subscribers see the gap in `seq`.
* **Driver or link failure.** A successful Aeron offer only means the event is in the driver's buffer. Events offered just before a driver dies may never leave the host, so the publisher keeps what it offered in the last 2 s (12 s with an external driver, which matches the client's driver timeout). When the link fails, it re-sends those events with the replay flag set. Subscribers drop duplicates by (`epoch_ms`, `seq`); `SeqTracker` in the reference subscriber does this. The result is **at-least-once** delivery across driver failures, and exactly-once after de-duplication.
* **Durability.** The audit log on disk is the record of truth. The stream is a real-time copy: a subscriber that was down re-reads `audit.log` (or `lwgateway verify-audit` plus its own offset) to fill a gap longer than the pending queue.

## Configuration

```toml
[aeron]
enabled = true
# UDP to the subscriber's address (unicast), or "aeron:ipc" for a subscriber on the gateway host.
# Aeron URI parameters may follow, for example "|mtu=1408|term-length=16m".
channel = "aeron:udp?endpoint=10.20.0.30:40123"
stream_id = 1001
managed_driver = true        # the gateway runs aeronmd and restarts it if it exits
driver_path = ""             # empty: aeronmd(.exe) next to lwgateway
aeron_dir = ""               # empty: <gateway folder>\aeron (managed) or Aeron's default (external)
allow_public_endpoint = false
events = ["gateway", "admin"]
queue_capacity = 65536
pending_capacity = 100000
idle = "balanced"            # or "low_latency"
offer_retry_us = 200         # retry a back-pressured offer this long before parking it
stats_interval_secs = 10
```

`lwgateway check -c server.toml` confirms that the build has Aeron support and that the driver is present. A gateway built without the `aeron` feature refuses to start with `enabled = true`; it does not ignore the setting silently.

### Media driver

* **Managed** (default). The gateway starts `aeronmd` as a child process in a Windows job object, so the driver dies with the gateway however the gateway exits. The driver uses its own directory, cleaned on start and on shutdown, and pre-allocated, pre-touched term buffers, so there are no page faults on the hot path. The gateway restarts the driver with back-off if it exits. The driver's output goes to `aeron.driver.log` in the gateway folder. Ship `aeronmd.exe`, `aeron_driver.dll` and `aeron.dll` next to `lwgateway.exe`.
* **External** (`managed_driver = false`). The gateway connects to a driver that is already running in `aeron_dir`, for example one shared by several applications on the host.
* **Tuning.** The driver settings come from the profile below. Any `AERON_*` environment variable set for the gateway service overrides them, so operators can tune without a new build.

### Profiles

| `idle` | Media driver | Publisher thread | CPU when idle |
|---|---|---|---|
| `balanced` | one shared agent; after activity, spins 100 times, then yields 20,000 times, then parks (1 µs up to 1 ms) | wakes on demand | ~0 |
| `low_latency` | one shared agent, never parks | spins while a subscriber is connected; sleeps in 1 ms steps when none is | about two cores |

Both profiles use 2 MiB socket buffers and a 2 MiB receive window. The default window is 128 KiB, which throttled bursts above about 50,000 events/s.

## Running a subscriber

The reference subscriber is part of `lwgateway`:

```powershell
# on the gateway host (shares the gateway's driver)
lwgateway aeron-tail -c server.toml                      # print events
lwgateway aeron-tail -c server.toml --latency --csv lat.csv   # one latency row per second

# on another host (starts its own driver)
lwgateway aeron-tail --driver .\aeronmd.exe --channel "aeron:udp?endpoint=10.20.0.30:40123" --stream-id 1001 --latency
```

Integrators can use any Aeron client (Java, C, C++, .NET, Rust) with the frame format above. `zt_server::aeron_out::{Subscriber, SeqTracker, frame}` is the Rust reference.

## Monitoring

* `/metrics` (with `[ops] metrics_listen`) adds:
  * `zt_aeron_link_up`, `zt_aeron_subscriber_connected`;
  * `zt_aeron_enqueued_total`, `zt_aeron_published_total`, `zt_aeron_pending`;
  * `zt_aeron_dropped_total`, `zt_aeron_replayed_total`, `zt_aeron_backpressure_retries_total`;
  * `zt_aeron_link_failures_total`, `zt_aeron_driver_starts_total`;
  * `zt_aeron_publish_latency_seconds{quantile=...}`.
* The gateway log has one line per `stats_interval_secs` (`aeron publish latency (enqueue to Aeron)`) with events, rate, p50, p90, p99, p99.9 and max. Events that waited for a subscriber to connect are delivered but left out of these figures, so they describe the live path. The status file and `lwgateway status` include the same counters.
* Alert on any increase in `zt_aeron_dropped_total`, on `zt_aeron_subscriber_connected == 0` during business hours, and on `zt_aeron_link_failures_total` rising.

## Security

Aeron does not encrypt or authenticate traffic. The gateway refuses non-private endpoints unless `allow_public_endpoint = true`. Run the stream on a protected management VLAN or under IPsec, and firewall the UDP port to the subscribers. The stream carries only what `audit.log` holds: identities, addresses, event metadata and file hashes. It never carries keys, message text or file contents. See [SECURITY.md](SECURITY.md).

## Latency

### Method

`examples/aeron_bench.rs` drives the real pipeline:

1. the audit sink (`AeronOut::publish`);
2. the bounded queue;
3. the publisher thread;
4. the media driver;
5. Aeron;
6. a subscriber.

Latency is measured from the moment the event is queued (`enqueue_ns`) to the moment the subscriber receives it. Each table row is one second of steady load, using 400-byte events (the size of a typical audit line). The tables give the median of the per-second percentiles over seconds 2–5 (a warm-up second is excluded), plus the worst single maximum. No events were missing in any run.

Topologies:

* **udp2**: UDP between two drivers, as with a subscriber on another host;
* **udp1**: UDP through one shared driver;
* **ipc**: `aeron:ipc`, for a subscriber on the gateway host.

Every per-second row of every run, before and after tuning, is in [aeron-latency-intervals.csv](aeron-latency-intervals.csv).

Test machine: a laptop, Windows 11, 8 hardware threads, on the default power plan. The publisher, both drivers, the subscriber and the load generator all ran on it. On a server with dedicated cores, tails are lower; Windows also parks for at least about 1 ms. Reproduce with:

```powershell
cargo run --release -p zt-server --features aeron --example aeron_bench -- <aeronmd.exe> balanced 1000,10000,50000,100000 5 400 out.csv udp2
```

### Before tuning: `balanced` with Aeron's defaults (udp2)

| Rate (events/s) | p50 µs | p90 µs | p99 µs | p99.9 µs | worst max µs |
|---|---|---|---|---|---|
| 1,000 | 1,066 | 1,851 | 2,095 | 2,437 | 2,914 |
| 10,000 | 970 | 1,774 | 2,269 | 2,677 | 4,301 |
| 50,000 | 61 | 1,286 | 2,187 | 3,179 | 51,773 |
| 100,000 | 25 | 1,284 | 2,119 | 3,716 | 53,150 |

The driver's back-off reached its 1 ms park after a few idle polls. On Windows a park lasts at least ~1 ms, and that set the median. Flow control (a 128 KiB window) and a 50 µs back-pressure sleep, which Windows turns into ≥ 1 ms, caused the 50 ms spikes.

### Changes

1. **Long yield phase before parking** (`AERON_SHARED_IDLE_STRATEGY_INIT_ARGS=100-20000-1us-1ms`): after any activity the driver stays responsive for a few milliseconds, so bursts never pay the park.
2. **2 MiB receive window and socket buffers**: no flow-control stalls at 100,000 events/s.
3. **Pre-touched, non-sparse term buffers**: no page faults on the hot path.
4. **Publisher yields instead of sleeping** under back-pressure.
5. **Batch hand-off**: the publisher drains up to 8,192 queued events per wake and offers each one with a gather write (`offer_parts`: header + payload, no extra copy).
6. **`low_latency` profile**: busy-polling driver and publisher, for deployments that can give the stream a core.

### After tuning (udp2: subscriber on its own driver, as on another host)

`balanced`:

| Rate (events/s) | p50 µs | p90 µs | p99 µs | p99.9 µs | worst max µs |
|---|---|---|---|---|---|
| 1,000 | 54 | 99 | 174 | 572 | 1,152 |
| 10,000 | 19 | 29 | 114 | 654 | 1,458 |
| 50,000 | 17 | 22 | 161 | 1,190 | 2,411 |
| 100,000 | 17 | 26 | 177 | 1,027 | 6,591 |

`low_latency`:

| Rate (events/s) | p50 µs | p90 µs | p99 µs | p99.9 µs | worst max µs |
|---|---|---|---|---|---|
| 1,000 | 12.6 | 37 | 99 | 382 | 1,063 |
| 10,000 | 11.1 | 19 | 401 | 1,363 | 17,416 |
| 50,000 | 10.5 | 18 | 574 | 1,488 | 2,578 |
| 100,000 | 13.1 | 66 | 787 | 2,211 | 8,151 |

`balanced` improved roughly 20× at the median (1,066 → 54 µs at 1,000/s) and 12× at p99, and the 50 ms spikes are gone. `low_latency` halves the median again. On this laptop its tail is higher than `balanced`, because five threads spin on 8 hardware threads; with dedicated cores this disappears.

### Topologies (after tuning)

| Topology | Profile | 1,000/s p50 / p99 µs | 10,000/s p50 / p99 µs | 100,000/s p50 / p99 µs |
|---|---|---|---|---|
| ipc (same host) | balanced | 28.9 / 122 | 6.7 / 51 | 5.4 / 55 |
| ipc (same host) | low_latency | 1.6 / 78 | 1.1 / 125 | 1.0 / 158 |
| udp1 (one driver) | balanced | 77 / 162 | 24 / 1,846 | 16 / 106 |
| udp1 (one driver) | low_latency | 17 / 119 | 12 / 93 | 16 / 1,981 |
| udp2 (two drivers) | balanced | 54 / 174 | 19 / 114 | 17 / 177 |
| udp2 (two drivers) | low_latency | 12.6 / 99 | 11.1 / 401 | 13.1 / 787 |

On the same host, `aeron:ipc` with `low_latency` delivers in about 1 µs at the median.

### Low rates (typical audit traffic: tens of events per second)

At realistic audit rates, events arrive after quiet gaps. Measured on udp2 with a quiet machine:

| Rate (events/s) | Profile | p50 µs | p99 µs | queue → Aeron (our code) p50 µs | Aeron → subscriber p50 µs |
|---|---|---|---|---|---|
| 10 | balanced | 2,206 | 3,474 | — | — |
| 100 | balanced | 99 | 306 | — | — |
| 10 | low_latency | 74 | 174 | 4–7 | 64–86 |
| 100 | low_latency | 79 | 5,988 | 4–7 | 56–76 |
| 1,000 | low_latency | 21 | 886 | 1–2 | 18–20 |
| 10,000 | low_latency | 12 | 529 | 0.7 | 11–12 |

* **`balanced` at 10 events/s pays the park.** A 100 ms gap outlasts the yield phase, so both drivers are parked when the event arrives, and each wakes after about 1 ms on Windows. That is the price of zero idle CPU, and for audit consumption (SIEM, monitoring) it is negligible. From about 100 events/s the yield phase keeps the drivers awake.
* **`low_latency` keeps the gateway's part at a few microseconds** at every rate. The publisher spins and never yields while a subscriber is connected, and sleeps when none is. An earlier version yielded after 20,000 idle polls and occasionally lost a whole scheduler quantum (hundreds of µs); spinning removed that. The remaining time at low rates is the media driver and the operating system's UDP path, which is slower when traffic is sparse.

### Production guidance

* **Choose the profile by the latency you need.** `balanced` costs nothing when idle, gives about 2 ms after a quiet spell, and tens of microseconds under load. `low_latency` keeps the stream at tens of microseconds at every rate (about 1 µs over `aeron:ipc`), but uses about two cores: the driver and the publisher.
* For the lowest tail:
  * use the High performance power plan and disable core parking;
  * give the gateway host enough cores for the spinning threads (driver and publisher);
  * on Linux, pin the threads to isolated cores (`AERON_*_CPU_AFFINITY`, `isolcpus`).
* Keep the subscriber's network path short (same rack or VLAN). Aeron UDP adds the network's own latency to the figures above.
