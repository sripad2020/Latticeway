# Persistent application queues

Latticeway carries application messages, such as payment instructions, requests and responses, between programs on staff devices and systems behind the gateway. The messages travel through four persistent journals:

```
 Device (staff PC)                                         Gateway host                       Backend
 ┌──────────────────────────────┐                ┌───────────────────────────────┐
 │ application ──append──▶ c2s ─┼─ bridge ══PQ QUIC══▶ bridge ─▶ c2s ──read──────┼─▶ payment / risk system
 │ application ◀──read─── s2c ◀─┼─ bridge ◀═══════════ bridge ◀─ s2c ◀──append───┼── (same host: journal;
 └──────────────────────────────┘   device-authenticated,     └───────────────────────────────┘     other host: Aeron)
                                     TPM-bound, encrypted
```

| Layer | What | Why |
|---|---|---|
| Journals (`zt-journal`) | memory-mapped, append-only, single writer, named readers, replay | persistence, recovery and sub-microsecond hand-off between processes |
| Latticeway QUIC (service 8) | post-quantum TLS + SGCP session + ZTSL streams | the only link to devices: authenticated, encrypted, zero trust |
| Aeron UDP or IPC (optional) | fan-out of stored device messages; replies from remote backends | microsecond transport to systems on other hosts behind the gateway |

Devices never use Aeron. It has no encryption or authentication, and devices sit on untrusted networks.

## Guarantees

* **Stored before acknowledged.** The gateway acknowledges a device message only after it is in `c2s`. With `durability = "disk"` that also means it has reached the storage device. The device works the same way for `s2c`. Unacknowledged messages are re-sent after a reconnect.
* **Exactly once in each journal.** `(device, device journal, index)` is the idempotency key, and re-sent messages are dropped. The gateway keeps a snapshot of this table and rebuilds it from the journal after a restart. Replies that arrive over Aeron are de-duplicated by `(source, sequence)` in the same way.
* **Ordered.** Each direction keeps journal order end to end.
* **Delivery never waits for the disk.** Readers see a message as soon as it is appended. Durability gates only the acknowledgement.
* **Bounded.** At most `window` messages per direction are in flight without an acknowledgement. A slow device only falls behind in the journal, and the gateway never blocks on it.
* **Survives:** connection loss, gateway restart, backend restart, process crash (the journals are in the OS page cache) and power loss (`disk`: write-ahead log replay, see below). The tests check each of these.

## Message envelope

Every record in the four journals and on the wire is the same fixed binary envelope. All integers are little-endian. It is defined in `zt_journal::envelope`.

| Offset | Field | Meaning |
|---|---|---|
| 0 | u8 version | 1 |
| 1 | u8 peer_len | |
| 2 | u16 msg_type | application-defined |
| 4 | u16 flags | application-defined |
| 8 | u64 correlation_id | links a response to its request |
| 16 | u64 send_ts_ns | when the original sender created it |
| 24 | u64 recv_ts_ns | when the receiving bridge stored it |
| 32 | u64 origin_journal | journal it came from, set by bridges (part of the idempotency key) |
| 40 | u64 origin_index | its index there: the sequence number |
| 48 | peer | gateway journals: the device (sender in `c2s`, recipient in `s2c`); empty on devices |
| 48 + peer_len | payload | the application message (up to `max_message_bytes`, default 1 MiB) |

On the gateway, `peer` in `c2s` is always the device's authenticated identity (`zt1…`), whatever the device sent.

## Journals

`zt-journal` follows Chronicle Queue's design, implemented natively in Rust (Chronicle Queue itself is Java):

* **Segments:** fixed-size, memory-mapped files (`NNNNNNNNNN.lwj`), pre-allocated and pre-touched by a background thread so an append never page-faults. A roll to the next segment never waits for the disk.
* **Records:** `u32 state` (written last, with release ordering), `u32 CRC-32`, `u64 index`, payload. Readers in any process see a record with one acquire load; there is no system call on either side.
* **Writers:** one per journal, enforced by an OS lock on `.lock`.
* **Readers:** named readers keep their position in `tailers/<name>.pos`. A sleeping reader is woken by a cross-process doorbell (a named event on Windows), so it uses no CPU and still wakes in microseconds.
* **Durability:**
  * `memory`: in the page cache. It survives a crash of the writing process, not a power loss.
  * `disk`: a log-writer thread copies new records into a write-ahead log (`NNNNNNNNNN.wal`) and syncs it. Each sync covers everything appended since the last one (group commit), and then the durable index is published. The mapped pages are never flushed while the writer uses them; flushing a page that is being written makes the writer wait for the disk. A finished segment is flushed in the background and its log deleted. After a power loss, opening the journal restores the records from the logs.
* **Recovery:** a torn record, and anything after it, is discarded. A crash in the middle of a roll is repaired. A segment header lost after a roll is rebuilt.
* **Retention:** by size (`max_gb`) and age (`retention_hours`). A segment whose log is still needed is never removed.

## Configuration

```toml
[queue]                          # gateway server.toml (device: same keys in client.toml)
enabled = true                   # gateway: accept the service; device: allow the bridge
dir = "queue"                    # holds c2s/ and s2c/
durability = "disk"              # or "memory"
segment_mb = 128                 # devices default to 16
max_gb = 16                      # devices default to 2
retention_hours = 168
window = 4096                    # unacknowledged messages per direction
max_message_bytes = 1048576
idle = "balanced"                # or "low_latency" (watcher threads spin)
aeron_publish = false            # gateway: also publish stored device messages over Aeron
aeron_channel = "aeron:udp?endpoint=10.20.0.30:40124"
aeron_stream_id = 1002
aeron_receive = false            # gateway: accept replies over Aeron (the gateway then writes s2c)
aeron_receive_channel = "aeron:udp?endpoint=10.20.0.15:40125"
aeron_receive_stream_id = 1003
```

Each device needs the `queue` grant at approval (`--services queue,...`, or the *Application queues* box in the Console). Aeron settings (media driver, directory, public endpoints) come from `[aeron]`; see [AERON.md](AERON.md). The Aeron options need a gateway built with `--features aeron`.

## Using it

**Device side.** Run the bridge, then send and read:

```powershell
lwclient queue run -c client.toml                       # keeps the queues in step, reconnects by itself
lwclient queue send -c client.toml --type 7 --correlation 1001 "pay 250.00 GBP to ACC-9912"
lwclient queue tail -c client.toml --follow             # responses
```

From Rust: `zt_client::queue::Producer` (append to `c2s`; `.with_bridge()` wakes a bridge in the same process at once) and `zt_client::queue::consumer` (a named reader of `s2c`).

**Gateway side.** A backend reads `c2s` with a named reader and writes `s2c`:

```powershell
lwgateway queue tail -c server.toml --name risk --follow
lwgateway queue send -c server.toml --to teller-07 --correlation 1001 "accepted"
lwgateway queue echo -c server.toml                      # reference backend: answers every message
lwgateway queue status -c server.toml
```

From Rust: `zt_server::queue::c2s_reader` and `BackendWriter`. Backends in other languages on the gateway host read the journal files directly (format above). Backends on other hosts use Aeron in any language: they receive `queue_c2s` frames (the `c2s` index, then the envelope) and send `queue_s2c` frames, using the `LWEV` frame format in AERON.md.

## Monitoring

`/metrics` adds:

* `zt_queue_c2s_stored_total`, `zt_queue_c2s_duplicates_total`, `zt_queue_c2s_gaps_total`;
* `zt_queue_c2s_next_index`, `zt_queue_c2s_undurable`;
* `zt_queue_s2c_sent_total`, `zt_queue_sessions`;
* with Aeron, `zt_queue_aeron_published_total` and `zt_queue_aeron_dropped_total`.

The status file has the same counters under `queue`. Alert on `zt_queue_c2s_gaps_total`: it means messages were pruned on a device before they were sent, so the device's retention is too short.

## Latency

### Method

`examples/queue_bench.rs` measures the full round trip:

1. the device application appends to its `c2s`;
2. the bridge reads it and sends it over post-quantum QUIC;
3. the gateway stores it in its `c2s`;
4. a backend thread reads it and answers in the gateway's `s2c`;
5. the gateway sends the answer over QUIC to the device bridge;
6. the bridge stores it in the device's `s2c`;
7. the application reads it.

Gateway and device run on one laptop over loopback, Windows 11 with 8 hardware threads, using 400-byte messages. Values are the median of the per-second percentiles over seconds 2–5, plus the worst single maximum. No message was lost or duplicated in any run.

The legs:

* **c2s leg:** device send → backend read.
* **s2c leg:** backend reply → application read.

The journals themselves account for under 2 µs of the total. The rest is QUIC, TLS and ZTSL encryption, the operating system's network stack, and thread wake-ups.

Every per-second row of every stage is in [queue-latency-intervals.csv](queue-latency-intervals.csv). Reproduce a run with:

```powershell
cargo run --release -p zt-server --example queue_bench -- memory balanced 100,1000,10000 5 400 out.csv
```

### Journal alone (`examples/journal_bench.rs`, 400-byte records)

| | p50 | p99 | p99.9 |
|---|---|---|---|
| append, memory (sustained 100,000/s) | 0.1 µs | 0.3 µs | 4.3 µs |
| append, disk (sustained 100,000/s) | 0.1 µs | 0.4 µs | 2.8 µs |
| append → reader in another thread | 0.1–0.2 µs | 1.6 µs | 26 µs |
| append → durable on disk, one record alone | 1.9 ms | 3.4 ms | (one SSD sync) |
| maximum throughput | 2.3 M records/s (memory), 1.6 M records/s (disk) | | |

The disk figures are one sync of a consumer SSD on Windows. Group commit means throughput does not depend on it.

### Tuning, stage by stage (round trip, µs)

| Stage | Profile | 100/s p50 / p99 | 1,000/s p50 / p99 | 10,000/s p50 / p99 |
|---|---|---|---|---|
| 1. first version: reader thread → channel → sender task → writer task | memory, balanced | 1,079 / 1,710 | 190 / 592 | 199 / 1,148 |
| 2. one task owns the stream; in-process producers wake it directly | memory, balanced | 338 / 1,162 | 172 / 429 | 153 / 902 |
| 3. disk durability by flushing mapped pages | disk, balanced | 901 / 3,627 | 1,007 / 11,772 | 1,996 / 15,024 |
| 4. disk durability by a write-ahead log | disk, balanced | 900 / 1,333 | 239 / 783 | 293 / 1,878 |
| 5. final: cross-process doorbell, rolls that never wait for the disk | see below | | | |

What changed between stages:

* **1 → 2:** removed two thread and task hand-offs per side. Each one can mean a context switch when a task is idle.
* **3 → 4:** flushing a mapped page that is being written makes the writer wait for the disk. The write-ahead log never flushes the pages the writer uses.
* **4 → 5:**
  * readers sleep on a kernel event and are woken by the writer in microseconds, instead of polling;
  * a segment roll no longer flushes the new segment, which on Windows means the whole pre-touched file (70–320 ms).

An attempt to keep the device's sender task spinning made things worse: about 2–5 ms medians, because it starved the network event loop. It was reverted.

### Final (round trip, µs)

| Durability | Profile | Rate | p50 | p90 | p99 | p99.9 | worst max | c2s leg | s2c leg |
|---|---|---|---|---|---|---|---|---|---|
| memory | balanced | 100/s | 365 | 471 | 567 | 671 | 797 | 274 | 88 |
| memory | balanced | 1,000/s | 181 | 247 | 366 | 534 | 862 | 116 | 63 |
| memory | balanced | 10,000/s | 186 | 285 | 767 | 1,541 | 4,162 | 95 | 89 |
| memory | low_latency | 100/s | 380 | 519 | 710 | 718 | 1,819 | 282 | 92 |
| memory | low_latency | 1,000/s | 191 | 266 | 602 | 1,448 | 2,748 | 122 | 66 |
| memory | low_latency | 10,000/s | 182 | 383 | 1,948 | 4,819 | 19,186 | 90 | 89 |
| disk | balanced | 100/s | 405 | 511 | 699 | 923 | 985 | 279 | 122 |
| disk | balanced | 1,000/s | 213 | 266 | 389 | 597 | 3,867 | 116 | 96 |
| disk | balanced | 10,000/s | 239 | 382 | 873 | 1,530 | 5,567 | 114 | 119 |
| disk | low_latency | 100/s | 314 | 486 | 726 | 932 | 1,551 | 193 | 93 |
| disk | low_latency | 1,000/s | 169 | 232 | 513 | 1,192 | 3,191 | 99 | 67 |
| disk | low_latency | 10,000/s | 147 | 235 | 577 | 1,113 | 8,864 | 68 | 75 |

What the final numbers show:

* **Disk durability now costs little.** It adds about 10–50 µs to the round trip, because only acknowledgements wait for the sync.
* **`balanced` is the right default.** With the doorbell it matches `low_latency` at the median and has a tighter tail on this 8-thread laptop. `low_latency` helps when the host has spare cores.
* **The c2s leg at 100/s (about 275 µs) is wake-up cost.** At 100 messages/s, QUIC's threads are asleep when each message arrives, and waking them on Windows costs about 150–200 µs more than at 1,000/s.
* **Tails** (p99.9 and above) come from five busy threads sharing 8 hardware threads on one laptop. On a gateway server with its own cores, and the device on its own PC, they are lower.

## Security

* Device ↔ gateway uses only Latticeway QUIC: post-quantum TLS, the device's TPM-bound key on every connection, and per-request authorisation. Revoking a device ends its queue session immediately.
* The journals are files on the gateway and the device. Protect them like the other gateway data: an ACL limited to the service account, and disk encryption. A message's integrity on disk is covered by the record CRC, which detects corruption but is not a MAC. For tamper evidence, the audit log records the session.
* Aeron is unencrypted. Use it only on a protected network segment, and see [AERON.md](AERON.md).
