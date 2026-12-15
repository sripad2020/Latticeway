# Design

This document describes how the suite works and how it differs from the source drafts:

* draft-ztop-secdispatch-protocol-00 (ZTOP)
* draft-ztsl-secdispatch-protocol-00 (ZTSL)
* draft-sgcp-state-graph-cryptographic-protocol-00 (SGCP)

Earlier versions also carried a TCP tunnel service. It has been removed from the product; its service id (3) and opcode range (0x04xx) stay reserved and are never reused, and older capsules that list it still load (the entry grants nothing).

## 1. Cryptographic suite

There is one suite and no negotiation, so there is nothing to downgrade.

| Purpose | Algorithm | Standard |
|---|---|---|
| Outer key exchange (TLS) | X25519MLKEM768 | draft-ietf-tls-ecdhe-mlkem |
| Inner key exchange (SGCP) | X25519 + ML-KEM-1024 | RFC 7748, FIPS 203 |
| Signatures | Ed25519 + ML-DSA-87; both must verify | RFC 8032, FIPS 204 |
| Encryption | AES-256-GCM | NIST SP 800-38D |
| KDF, hash, MAC | HKDF-SHA-384, SHA-384, HMAC-SHA-384 | RFC 5869, FIPS 180-4 |
| Key-file protection | PBKDF2-HMAC-SHA-384 (600,000 iterations) + AES-256-GCM | SP 800-132 |

All primitives come from AWS-LC through `aws-lc-rs`. AWS-LC has FIPS 140-3 validated builds. ML-KEM-1024 and ML-DSA-87 are NIST category 5, the level required by CNSA 2.0.

The hybrid KEM combiner hashes both shared secrets together with every public value: both X25519 keys, the ML-KEM key and the ML-KEM ciphertext. The result stays secret as long as either component is unbroken. X25519 outputs that are all zero, which low-order points produce, are rejected.

## 2. Handshake (SGCP)

The handshake runs on the first bidirectional QUIC stream.

```
Client                                              Server
ClientHello: version, suite, random, time,
             client identity, X25519, ML-KEM ek  --->
                                                    authorise identity (registry)
                                                    encapsulate; TH1 = H(CH, SH, binding)
             <---  ServerHello: random, session id, time, server identity,
                    X25519, ML-KEM ct, Sig(TH1), Finished(TH1)
pin server identity; verify Sig and Finished
ClientFinish: Sig(TH2), Finished(TH2)  --->        verify; session established
```

* **binding** is a 48-byte TLS exporter value from the QUIC connection. A handshake cannot be relayed into a different QUIC connection.
* **master** is `HKDF-Extract(H(TH1, binding), kem_secret)`.
* Finished keys are `HKDF-Expand(master, "finished", role)`.
* The client pins the server identity from its capsule. The server looks the client up in its registry, and compares the full public keys as well as the peer ID.
* Authorisation happens before the server performs any expensive cryptography for the client.
* The handshake fails if the timestamps differ by more than `clock_skew_secs`.

## 3. Key schedule

```
master
 ├─ finished keys (client, server)
 ├─ state-chain key ── per stream, per direction
 └─ per QUIC stream s, direction d:  T(0) = Expand(master, d, s)
       T(n+1) = Expand(T(n), "ratchet", n+1); T(n) is erased
       AES key = Expand(T(n), "aead key");  IV = Expand(T(n), "aead iv")
       nonce   = IV XOR seq   (64-bit sequence, RFC 8446 construction)
```

Keys ratchet after `rekey_after_frames` frames or `rekey_after_secs` seconds, whichever comes first. The sender announces the change with a KeyUpdate frame, protected by the old key. Erasing each epoch secret gives forward secrecy between epochs.

## 4. Frame format (ZTSL)

```
 0      2    3     4        6        8        12               20       24
 +------+----+-----+--------+--------+--------+----------------+--------+
 | 'ZT' | v  |flags| opcode | rsvd=0 | epoch  |      seq       |  len   |
 +------+----+-----+--------+--------+--------+----------------+--------+
 | AES-256-GCM ciphertext || tag                                         |
```

* **AAD** is the header, the session ID and the stream ID. A frame cannot be altered, retyped, replayed, reordered, or moved to another stream or session.
* **Bounds** are checked before any allocation. Reserved fields must be zero, and unknown opcodes are rejected.
* **State chain.** Both endpoints keep `head = HMAC(chain_key, head ‖ count ‖ opcode ‖ epoch ‖ seq ‖ tag)` over every frame, and exchange heads in Checkpoint frames every `checkpoint_every_frames`. A mismatch closes the session.

### Opcode registry (16-bit)

0x07xx device binding and 0x0801 messaging were added with hardware binding and messaging; see 5a.

| Range | Use |
|---|---|
| 0x0001 to 0x0008 | Control: heartbeat, key update, checkpoint, close, error, service selection |
| 0x0101 to 0x0103 | SGCP handshake |
| 0x0201 | Application data |
| 0x0301 to 0x0306 | ZTOP |
| 0x0401 to 0x0405 | reserved (removed tunnel service) |
| 0x0501 to 0x0506 | VoQUIC: control messages (with fragmentation) and file pipes |
| 0x0601 to 0x0607 | ZTOP Direct: open, offer, accept, reject, data, end, directory |

Service ids in ServiceOpen: 1 Control, 2 ZTOP, 3 reserved, 4 VoQUIC, 5 ZTOP Direct.

## 5. Services

Each new QUIC stream begins with a ServiceOpen frame. The gateway re-checks four things on every stream:

1. The client is still enrolled and not revoked.
2. The service is enabled on the gateway.
3. The client has been granted that service.
4. The session trust score permits it.

In the ServiceAccept reply, the gateway announces its frame-size limit. The client never exceeds it.

**ZTOP.** The offer carries the name, size and chunking. Chunks follow in strict order. The completion message carries the manifest (offer, Merkle root, SHA-384 of the file) signed with the sender's hybrid key. The receiver writes to a temporary file. It stores the file under `incoming/<peer id>/` only if all of the following hold:

* the signature is valid;
* the manifest matches the offer;
* the recomputed root and hash match;
* the content check passes.

The receiver then returns a receipt signed with its own hybrid key. The sender reads and hashes the file once, while streaming. If the file changes during sending, the transfer is aborted.

**Control.** The client sends heartbeats carrying a sequence number, timestamp and device posture. The gateway updates the trust score and replies with it.

**ZTOP Direct (device to device).** A device sends a file to another enrolled device through the gateway, end to end:

```text
sender                      gateway                          recipient
DirectOpen{to,name,size} -> both enrolled with ztop? name/type/size allowed?
                            recipient online?  DirectOffer{from, identity} -> user accepts
                         <- DirectAccept{recipient identity} <- DirectAccept
DirectData  <============ opaque bytes relayed both ways ============>  DirectData
  inside: SGCP handshake device<->device (X25519+ML-KEM-1024, Ed25519+ML-DSA-87),
          ZTSL channel (stream id 0), unchanged ZTOP (Merkle chunks, signed
          manifest by the sender, signed receipt by the recipient)
```

* The gateway opens a stream *towards* the recipient (server-initiated QUIC stream) for the offer, so the recipient needs no listening port.
* The sender pins the recipient's identity from the gateway registry; the recipient's inner handshake only authorises the sender the gateway announced. The inner session is bound to the transfer id and both peer ids (`hash("zt ztop direct binding", transfer, sender, recipient)`) instead of a TLS exporter, because the two hops are different QUIC connections.
* The gateway enforces policy on the announced metadata (denied extensions, maximum size, both devices granted `ztop`, recipient online) and writes `peer_transfer`, `peer_transfer_declined` and `peer_transfer_refused` audit records. It never holds a key for the content. The recipient applies its own policy to the signed manifest (sanitised name, denied extensions, executable content by magic bytes) and flags a manifest that differs from the announced metadata.
* Files are stored under `<receive folder>/<sender peer id>/`; nothing is overwritten.

**VoQUIC (calls, chat, peer files).** A room-based relay for voice, chat and file sharing between enrolled devices:

| Carrier | Content | Protection |
|---|---|---|
| ZTSL stream, `VoqControl` | JSON control messages (join, presence, relay, calls); `VoqControlPart` fragments messages larger than one frame | ZTSL (hop) + AES-256-GCM end to end for anything relayed |
| QUIC datagrams | voice `[0x01][member u16][E2E payload]` with a slot byte for the room | **ZTSL-D** (below) + end-to-end AES-256-GCM |
| one ZTSL stream per file pipe, lower priority | resumable chunked files | ZTSL (hop) + end-to-end AES-256-GCM per chunk |

*ZTSL-D* is the datagram layer: `0x5A | epoch u16 | packet number u64 | AES-256-GCM(payload)`, AAD = header ‖ session id. Keys come from the SGCP session for a reserved key id that can never be a QUIC stream id, the nonce is IV XOR packet number, a 4096-packet sliding window rejects replays, and the sender ratchets the key after `rekey_after_frames` packets or `rekey_after_secs`; the receiver accepts the previous, current and next epoch so reordering across a ratchet is seamless.

The gateway hub keeps rooms in memory: seats (member ids), a 30 s grace period so a dropped device resumes the same seat with a resume token, group and private call channels (voice is relayed only between members on the same channel), whisper (voice to one member), file pipes (opened by the gateway towards the receiving device, flow-controlled end to end), and an optional network-impairment lab. Zero-trust rules on top of a plain relay:

* every member carries the **peer id and device name attested by the gateway**; display names are cosmetic;
* a seat resume token only works for the device that owns the seat;
* revoking a device (or losing trust) removes it from every room at once; members then delete its keys and messages;
* voice per member is rate limited (`max_datagrams_per_sec`); join, leave, call and pipe metadata is audited.

End-to-end keys between members, none of which the gateway sees:

* **room key**: HKDF-SHA256 of a 256-bit room secret that travels only in the room code (out of band); the gateway stores a separate HKDF-derived join proof;
* **signatures**: every introduction, key-exchange message and chat message is signed with the device's enrolled Ed25519 + ML-DSA-87 identity, and the signer's identity must hash to the peer id the gateway attested;
* **pairwise keys** (private messages, 1:1 calls, files): each member publishes one hybrid X25519 + ML-KEM-1024 offer per room in its signed introduction; for each pair, the member with the smaller id encapsulates to the other's offer and sends a signed reply; the key is HKDF of the hybrid secret bound to the room and both member ids;
* **voice**: AES-256-GCM with the room key (group call) or a fresh random key exchanged under the pairwise key (private call).

The room engine (Opus 20 ms frames, adaptive FEC with spread copies, delay-based congestion control from receiver reports, adaptive jitter buffer, concealment, rewind after outages, privacy mode with constant-size packets, signed hash-chained chat with sync and crypto-shredding, resumable 10 GB transfers) runs in the desktop app's room windows; `lwclient call` implements the same protocol in Rust (Opus via libopus, cpal audio), so terminal and desktop users share rooms.

## 5a. Device binding, messaging and enrolment (service ids 6 and 7)

**Device proof (service 6, opcodes 0x07xx).** The first stream after SGCP. `DeviceChallenge` (32 random bytes) → `DeviceProof` (ECDSA P-256 r‖s over SHA-256 of `"zt1 device key" ‖ "connection proof" ‖ session id ‖ peer id ‖ challenge`, length-prefixed) → `DeviceVerified`. The key is the one recorded in the registry at enrolment; until verified, every other stream receives `Error`, and the connection is closed (code 6) after the handshake timeout. P-256 is what TPM 2.0 implements; post-quantum protection of the session is SGCP's job, the device key proves possession of the hardware.

**Enrolment request and capsule, version 2.** The request adds `device {kind, public_key}`; the request bytes include the version and the device key, are signed by the identity (hybrid) and by the device key. The capsule adds `addrs` (every gateway address, LAN first) and `device_sha256`, both inside the gateway signature. Version 1 documents still verify; a v1 request is refused by a gateway that requires device keys.

**Messaging (service 7, opcode 0x0801, JSON frames).** One long-lived stream per connection: `hello {mailbox}` → `hello_ok`, then gateway pushes (`notice`, `message`, `receipt`) that the device acknowledges with `got`; requests carry `rid` (`send`, `keys`, `dir`); `receipt` and `ack_notice` flow upward. Envelope: header (id, from, to, created) → `kem_respond(recipient mailbox offer)` → HKDF(`zt1 message key`, header) → AES-256-GCM(body, AAD = header); hybrid signature by the sender over header, KEM ciphertext and ciphertext. Mailbox keys: a long-term `KemStatic` per device, published signed by the identity, stored sealed (`seal_at_rest`: random salt → HKDF → AES-256-GCM) under an identity-derived secret.

**Enrolment website.** Hyper HTTP/1.1 over tokio-rustls inside the gateway process. State in `portal/signups.json` under a cross-process lock file (the CLI and console change it too). Tokens are `id.tag` with `tag = HMAC-SHA-384(secret, purpose ‖ fields)[..16]`: status link (`status`, id, email), enrolment key (`enrol`, id, approval time, so re-approval rotates it), download ticket (`download`, id, expiry), email code (`code`, id, code). The enrolment key handed to the client is `ztenrol1:` + base64url JSON `{u: host:port, k: token, f: certificate SHA-256}`; the client pins `f` and posts its existing v2 request.

**Addresses.** The client resolves every candidate, starts a QUIC handshake to the first at once and to each next one 250 ms later, and keeps the first that completes (per address family endpoints); errors from all are reported together.

## 6. Trust model

There is one 0 to 100 score per session. Every weight and threshold comes from configuration.

| Score | Decision | Effect |
|---|---|---|
| ≥ healthy_threshold | Allow | All granted services |
| between | Degraded | Heartbeats only, until the score recovers |
| < revoke_threshold | Revoke | Connection closed, event audited |

Penalties apply for these events:

* missed or stale heartbeats;
* posture failures;
* network address changes, detected through QUIC migration;
* authentication failures;
* policy violations, such as out-of-order heartbeats or protocol misuse on a file pipe;
* state-chain mismatches.

A new session starts at `initial_score`. Recovery never raises the score.

## 7. Applications

* **Gateway:** `server/zt-server`, run by `lwgateway`, the Windows service, or the console.
* **Client:** `client/zt-client`, run by `lwclient` or the desktop app. Gateway-opened streams (VoQUIC pipes, ZTOP Direct offers) are dispatched by one accept loop per connection.
* **VoQUIC:** `shared/zt-voquic` holds the hub, ZTSL-D, control fragmentation and the lab; the gateway glue is `server/zt-server/src/voquic.rs`, the client side `client/zt-client/src/voquic.rs` and `call.rs`/`audio.rs`, the room UI `client/desktop/ui/voquic/`.
* **ZTOP Direct:** gateway `server/zt-server/src/direct.rs`, device `client/zt-client/src/direct.rs`.
* **Shared code:** both depend only on the protocol crates and `zt-common`. Neither depends on the other.
* **Live status without an admin port.** The gateway writes `status.json` every 2 s, and the console reads it. The gateway therefore exposes no administrative network interface.
* **Client supervisor.** It owns the connection. It reconnects with exponential backoff (1 s doubling to 30 s), sends heartbeats, publishes state on a `watch` channel, and hands file offers from other devices to the application on whichever connection is current.

## 8. Concurrency and latency

* **Tasks, not threads.** Tokio runs a multi-threaded scheduler with one task per connection and one per stream. Each direction of a stream is owned by one task, so the per-frame path takes no locks.
* **Semaphores** bound concurrent connections, concurrent handshakes (the CPU-heavy step), rooms and room members. When a limit is reached, new work is refused at once rather than queued without bound.
* **Locks.** `parking_lot` mutexes and read-write locks protect shared maps: the registry, the VoQUIC hub, the trust score and the audit writer. They are held only for short non-async sections. The registry uses a read-write lock, so authorisation checks run in parallel.
* **Thread-local storage** keeps C API error messages per calling thread.
* **Shutdown** uses a `watch` channel. The gateway stops accepting, closes connections with a reason code, and waits for the endpoint to drain.
* **Latency.** BBR congestion control, a short initial RTT estimate, large flow-control windows, no 0-RTT (which is replayable), and voice on unreliable datagrams so it never waits behind files. Each frame costs one AES-GCM operation, one short HMAC and two buffered writes.

## 9. Fixes relative to the drafts

| Draft | Problem in the draft | Resolution here |
|---|---|---|
| ZTOP | Peer ID salted with fresh randomness, so not stable; also tied to IP:port | Peer ID is a hash of the two public keys, stable for the key's life |
| ZTOP | `session_key` never defined | All keys come from the SGCP key schedule |
| ZTOP | Unkeyed SHA-256 "integrity footer" | AES-GCM tag per frame plus a keyed state chain |
| ZTOP | Merkle tree duplicated the odd leaf and did not bind the leaf count | Domain-separated leaves bound to their index; odd nodes promoted; root commits to the count |
| ZTOP | Heuristic "malware analysis" | Content check for PE, ELF and Mach-O by magic bytes, plus extension deny-list |
| ZTOP | Seven-signature chain | Two hybrid signatures (manifest, receipt) covering the same facts |
| ZTOP | No path-traversal protection | Strict file-name validation, per-peer directories, atomic store, never overwrite |
| ZTSL | Server generated and shipped client private keys | Clients generate their own keys; only public keys travel |
| ZTSL | Keys (`sk_socket`, `session_key` and others) undefined | Single derived key schedule |
| ZTSL | Three signatures per message | One AEAD per frame with opcode binding; hybrid signatures where non-repudiation matters |
| ZTSL | Called transport layer but requested ALPN | Runs over QUIC; ALPN `zt/1` identifies the suite |
| SGCP | Handshake key and H undefined | Finished keys derived; H is domain-separated SHA-384 |
| SGCP | Root secret anchored every epoch | Ratchet erases previous epoch secrets |
| SGCP | Nonce fields overflowed 96 bits | IV XOR 64-bit sequence |
| SGCP | Node ID omitted direction | Keys, chains and nonces are separated per direction and per stream |
| SGCP | Version and suite outside the key derivation | Both in the signed transcript |
| SGCP | Signatures classical only | Hybrid Ed25519 + ML-DSA-87 |
| All | "Attested" device claims were self-reported | Posture is still self-reported, and this is stated plainly; see SECURITY.md |
| All | Four opcode schemes, four trust models | One registry, one trust engine |

### Scope not carried over

* **The 380-byte CEM file header and execution-policy flags** (ZTOP): the signed manifest replaces them.

It can be added as a new service without changing the lower layers.
