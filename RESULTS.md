# Results

These are measured results for Latticeway's persistent queues, the `zt-journal` journal, and the Aeron event stream. Every number comes from the benchmarks in this repository and can be reproduced (see the end of this page).

**Test conditions.**
- Hardware: a Windows 11 laptop with 8 hardware threads, a consumer SSD and the default power plan.
- Messages are 400 bytes unless stated otherwise.
- Gateway, device and backend all run on that one machine over loopback, so no real network is involved.
- Each percentile is the median of the per-second percentiles over seconds 2–5, after a warm-up second. "Worst max" is the single largest value seen.

Every per-second row of every run is in [docs/queue-latency-intervals.csv](docs/queue-latency-intervals.csv) and [docs/aeron-latency-intervals.csv](docs/aeron-latency-intervals.csv).

![Queue round trip p99 before and after tuning](docs/results/queue-p99-disk.svg)

![Aeron median latency before and after tuning](docs/results/aeron-p50.svg)

## 1. Journal (`zt-journal`)

| Metric | Result |
|---|---|
| Append, memory durability, sustained 100,000/s | p50 0.1 µs · p99 0.3 µs · p99.9 4.3 µs · max 0.22 ms |
| Append, disk durability, sustained 100,000/s | p50 0.1 µs · p99 0.4 µs · p99.9 2.8 µs |
| Append → reader in another thread | p50 0.1–0.2 µs · p99 1.6 µs |
| One record alone, made durable on disk | p50 1.9 ms · p99 3.4 ms (one SSD sync) |
| Maximum throughput | 2.3 M records/s (memory) · 1.6 M records/s (disk) |

Notes:
- 0.1 µs is the resolution of the Windows timer, so the true median append time may be lower.
- In disk mode at a sustained 100,000/s, one stall of about 31 ms remains. It occurs in the middle of a segment, not at a segment roll; the cause is most likely the operating system.

**What tuning changed:**
- Disk-mode p99 went from 3.2 µs to 0.4 µs.
- Stalls of 70–320 ms at segment rolls were eliminated. They came from the OS flushing a whole pre-touched file.

## 2. Queue round trip: device → gateway → backend → device

The full path: the application appends to the device's `c2s` journal → the bridge → post-quantum QUIC → the gateway's `c2s` journal → the backend → the gateway's `s2c` journal → QUIC → the device's `s2c` journal → the application.

| Durability | Rate | p50 | p99 | p99.9 | Worst max |
|---|---|---|---|---|---|
| memory | 100/s | 365 µs | 567 µs | 671 µs | 0.8 ms |
| memory | 1,000/s | 181 µs | 366 µs | 534 µs | 0.9 ms |
| memory | 10,000/s | 186 µs | 767 µs | 1.5 ms | 4.2 ms |
| disk | 100/s | 405 µs | 699 µs | 923 µs | 1.0 ms |
| disk | 1,000/s | 213 µs | 389 µs | 597 µs | 3.9 ms |
| disk | 10,000/s | 239 µs | 873 µs | 1.5 ms | 5.6 ms |

All figures use the `balanced` profile. Results for the `low_latency` profile are in [docs/QUEUES.md](docs/QUEUES.md).

**Where the time goes:**
- The journals take under 2 µs of each round trip.
- Each direction costs about 70–120 µs at 1,000 msg/s or more. The device → backend direction costs about 275 µs at 100 msg/s, mostly waking idle threads. That time goes to QUIC, TLS and ZTSL encryption, the operating system's network stack, and thread wake-ups.
- Disk durability adds about 10–50 µs, because only acknowledgements wait for the disk; delivery does not.

**Before and after tuning (p50 / p99):**

| | 100/s | 1,000/s | 10,000/s |
|---|---|---|---|
| First version (memory) | 1,079 / 1,710 µs | 190 / 592 µs | 199 / 1,148 µs |
| Final (memory) | 365 / 567 µs | 181 / 366 µs | 186 / 767 µs |
| First disk design (flushing mapped pages) | 901 / 3,627 µs | 1,007 / 11,772 µs | 1,996 / 15,024 µs |
| Final disk design (write-ahead log, doorbell) | 405 / 699 µs | 213 / 389 µs | 239 / 873 µs |

## 3. Aeron event stream (gateway → subscriber)

| Path | Profile | 1,000/s p50 | 10,000/s p50 | 100,000/s p50 |
|---|---|---|---|---|
| UDP, two media drivers (as if on another host) | balanced | 54 µs | 19 µs | 17 µs |
| UDP, two media drivers | low_latency | 12.6 µs | 11.1 µs | 13.1 µs |
| IPC, same host | low_latency | 1.6 µs | 1.1 µs | 1.0 µs |
| Before tuning (UDP, balanced) | | 1,066 µs | 970 µs | 25 µs (spikes to 53 ms) |

Notes:
- The gateway's own share, from its queue to the Aeron offer, is 1–7 µs.
- At very low rates (about 10 events/s), `balanced` takes about 2 ms, because the idle media driver must wake. `low_latency` takes about 75 µs there and keeps about two cores busy.

## 4. Reliability

| Scenario | Result |
|---|---|
| 6,000 messages with two cut connections, a gateway restart and a backend restart | 0 lost, 0 duplicates, in order |
| Messages deliberately re-sent at the protocol level | each stored exactly once |
| Power loss after a write was reported durable | records restored from the write-ahead log |
| Crash in the middle of a segment roll; segment header lost after a roll | repaired on open |
| Aeron media driver killed | restarted; events from the outage re-sent and de-duplicated |
| Remote backend over Aeron sending every reply twice | each reply reaches the device exactly once |
| Test suite | 156 tests passing (default build), 32 with Aeron enabled |

## 5. Limits of these results

- **One machine.** The laptop's 8 hardware threads are shared by the gateway, device, backend and benchmark. On a real network, add the link's latency. On dedicated servers, expect lower tail latencies.
- **No external review.** Nothing here has been independently audited or load-tested at production scale.
- **No sub-microsecond network claims.** The figures above are what was measured.

## Reproduce

```powershell
cargo run --release -p zt-journal --example journal_bench -- 400 2000000           # journal; LW_RATE=100000 paces it
cargo run --release -p zt-server --example queue_bench -- memory balanced 100,1000,10000 5 400 out.csv
cargo run --release -p zt-server --features aeron --example aeron_bench -- <aeronmd.exe> balanced 1000,10000,100000 5 400 out.csv udp2
```

Method and design details: [docs/QUEUES.md](docs/QUEUES.md) and [docs/AERON.md](docs/AERON.md).
