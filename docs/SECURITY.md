# Security

## Threat model

The design assumes the following:

* **Network attackers** can read, modify, drop, replay and inject packets, and redirect DNS.
* **Malicious clients** may hold valid enrollment but attempt path traversal, executable upload, access to internal networks, resource exhaustion or replay.
* **A future quantum adversary** may record traffic today and break X25519 and ECDSA later.
* **Insiders** may try to edit or delete audit records.

* **Credential theft** may copy a device's profile folder (identity file, capsule) and learn its passphrase.
* **Strangers** may use the public enrolment website.

It does not assume that endpoint operating systems are trustworthy. A compromised client device can act with that client's identity until it is revoked. Copying the profile to another machine is not enough, because the device key stays in the original computer's TPM.

## Controls implemented

| Threat | Control |
|---|---|
| Eavesdropping, including record-now-decrypt-later | Two independent hybrid post-quantum layers (TLS X25519MLKEM768; SGCP X25519 + ML-KEM-1024) |
| Server impersonation | TLS certificate pinned by SHA-256, plus server identity pinned in a signed capsule |
| Client impersonation | Hybrid signature over the handshake transcript; registry check of the full public key |
| Session relay | SGCP bound to the QUIC TLS exporter |
| Tampering, replay, reordering | AES-GCM with header, session and stream as AAD; strict sequence; keyed state chain |
| Key compromise impact | Per-stream, per-direction keys; ratcheting with erasure; ephemeral KEM keys |
| Downgrade | One suite; TLS 1.3 only; PQ-only TLS group by default; no 0-RTT |
| Path traversal and overwrite | File-name validation, per-peer directories, atomic rename, never overwrite |
| Malicious uploads | Extension deny-list; executable magic-byte check; size limits |
| Resource exhaustion | Connection, handshake, stream, room and voice-rate limits; frame-size checks before allocation; timeouts |
| Audit tampering | HMAC chain per log; verified at start-up; single-writer lock |
| Revocation latency | Checked on every new stream and by a periodic watchdog |
| Memory disclosure | Secrets zeroised on drop; no secrets in logs or errors sent to peers |
| Stolen or copied device profile | Device key in the TPM (non-exportable); a fresh challenge signed by it, bound to the session, before any service; refusal is audited (`device_proof_failed`) and lowers trust |
| Enrolment by outsiders | Website: work-email domains only, emailed code (HMAC-stored, limited attempts, expiry), administrator approval before any download or key; one-time keys valid for one computer and a limited time; per-address rate limits; everything audited |
| Enrolment key interception | The key works once; the client pins the website's certificate from the key; the capsule is checked against the device's own identity and TPM key |
| Reading or forging messages at the gateway | Messages encrypted on the sender's device to the recipient's mailbox key (hybrid post-quantum KEM) and signed by the sender; the gateway stores ciphertext; mailbox keys signed by their device; notices signed by the gateway identity; receipts signed by the recipient |
| Memory-safety bugs | Rust; `unsafe` is confined to small, commented modules: the C ABI, the memory-mapped journal and doorbell, and Windows API calls (TPM, DPAPI, job objects) |

## Verification performed

* **89 automated tests** (82 Rust, 7 Python), plus C and C++ example programs run end to end. They include:
  * adversarial tests: impostor gateway, unknown client, relayed handshake, tampered frames (every single-bit flip is detected), replayed and cross-stream frames, oversized and truncated frames;
  * malicious senders: a wrong hash with a valid signature, and the wrong signer;
  * random-input tests on every decoder;
  * end-to-end tests over real QUIC, including gateway restart and automatic client reconnection;
  * GUI command tests: the console's administrator workflow and the client app's staff workflow, driven through Tauri's IPC layer against a real gateway.
* `cargo clippy -D warnings` is clean.
* The C and C++ examples compile with `/W4 /WX`.
* Every screen of both desktop apps was rendered and reviewed. The release builds were launched and confirmed to render and reach their native backends.

## Desktop application controls

* **Content Security Policy.** `default-src 'self'`, no inline script, and no remote content. All text from peers, logs and file names is inserted as text, never as HTML.
* **Minimal permissions.** The apps' Tauri capabilities grant only the core APIs and native open and save dialogs.
* **Locked by default.** The console needs the gateway passphrase before any change. The client needs the device passphrase to connect. Passphrases are not stored by either app.
* **Unattended service start.** The passphrase is sealed with DPAPI in machine scope, so a file copied to another computer is useless. Anyone with administrator rights on the gateway host can still unseal it, so protect that host accordingly, or move the identity into an HSM (item 3 below).

## Device-to-device features (VoQUIC, ZTOP Direct)

* **What the gateway sees.** For ZTOP Direct: sender, recipient, announced file name and size, time and relayed byte count. For VoQUIC: room ids, membership, call on/off, pipe sizes. Never content: files, chat, keys and voice are end-to-end encrypted between devices with keys the gateway does not hold.
* **Identity binding.** Inner handshakes and room signatures pin the identities in the gateway registry. A compromised gateway that also rewrites its registry could introduce a device; compare peer ids (ZTOP Direct offer dialog) or the room safety code out of band for high-value exchanges.
* **Room codes are bearer secrets.** Anyone enrolled for `voquic` who has a code can join that room; share codes over a trusted channel and create new rooms rather than reusing old codes.
* **Local storage.** Room chat history, pairwise keys and received room files live in the desktop app's WebView profile (`%LOCALAPPDATA%\com.latticeway.client`); protect it like other user data (disk encryption, user-only ACLs). Leaving a room deletes them.
* **Backups** contain the gateway's identity and TLS keys (the identity key still passphrase-encrypted) under a second passphrase. Store backup files and their passphrase separately, on write-once media where possible.
* **Metrics endpoint** has no authentication; it binds to loopback unless `metrics_allow_remote` is set, and then it must be firewalled to the monitoring hosts.
* **Lab.** `voquic.lab` lets a member ask the gateway to delay or drop the voice it receives; keep it off in production.

## Enrolment website, device binding and messages

* **Exposure.** The website is a TCP listener reachable by anyone who can route to it. It serves only static pages and a small JSON API, limits body sizes, header time and connections, and rate-limits sign-ups, codes and enrolments per source address. Put it behind a WAF or reverse proxy if it faces the internet, or publish it only on the internal network and VPN.
* **What the gateway stores.** Sign-ups hold name, work email, department and source address (personal data: set a retention policy; `lwgateway portal prune` removes stale ones). Codes, status links and enrolment keys are not stored, only HMAC tags under `portal/portal.secret`. Protect that file like the identity key.
* **Email.** The code proves control of a work mailbox only; the administrator's approval is the real decision. Use an internal SMTP relay over STARTTLS/TLS; `mode = "log"` is for labs.
* **Hardware binding is per device, not per person.** A user who can log on to the enrolled computer and knows the passphrase can connect from it. Combine with the operating system's own controls (Windows Hello, BitLocker, screen lock). TPM key attestation is the remaining step (item 4 below).
* **Mailbox keys and history.** The device's mailbox private key and its message history are sealed under keys derived from the device identity (so they open only with the passphrase), with a fresh salt per write. Deleting a profile does not remove its TPM key; remove it with `certutil -csp "Microsoft Platform Crypto Provider" -user -delkey "<name>"` (the name is in `device.json`).
* **Metadata.** The gateway sees who messages whom and when, message sizes, and notice delivery and confirmation. It never sees message text.

## Persistent queues

* Device ↔ gateway queue traffic uses only the device's post-quantum QUIC session (TPM-bound device, per-stream authorisation, the `queue` grant); Aeron is never used towards devices.
* The gateway writes the authenticated device identity into every stored message; a device cannot claim to be another.
* Journals are files on disk with a CRC per record (corruption detection, not a MAC): protect `queue/` with ACLs and disk encryption like the rest of the gateway data.

## Aeron event stream

* **Not encrypted or authenticated on the wire.** Aeron carries audit records in clear text. The gateway refuses endpoints that are not loopback or private unless `aeron.allow_public_endpoint = true`; run the stream on a protected management VLAN or under IPsec, and firewall the UDP port to the subscribers.
* **Integrity is end to end.** Each event is the audit line itself, with its HMAC-SHA-384 chain MAC, so a subscriber holding the audit key detects altered, missing or reordered events; `seq` and heartbeats reveal loss even without the key.
* **Contents.** Only what audit.log holds: identities, addresses, event metadata and file hashes. No keys, message text or file contents.
* **Isolation.** The managed media driver runs as a child process in a job object (killed with the gateway), with its own directory under the gateway folder; the gateway never waits for it (bounded queues, counted drops).

## Required before any real-world use

Latticeway has not been independently assessed, certified or deployed in production. Anyone considering real-world use would have to complete these items first:

1. **Independent review.** Get a cryptographic design review and a penetration test from a qualified third party. Treat the protocols as new until reviewed.
2. **FIPS mode, if required.** Build AWS-LC in FIPS mode (`aws-lc-rs` feature `fips`; needs CMake, Go and NASM; remove the prebuilt-NASM setting in `.cargo/config.toml`) and confirm the validated module version with your compliance team.
3. **Key custody.** Move gateway identity and TLS keys into an HSM or OS key store, and provide passphrases from a secrets manager. The current implementation reads encrypted key files.
4. **Device attestation.** Devices prove possession of a TPM-held key on every connection, but the gateway trusts the device's statement that the key was generated in a TPM. Add TPM key attestation (attestation identity key and endorsement-key certificate chain to the TPM vendor) at enrolment. Heartbeat posture is still self-reported (`posture_ok`): connect it to an MDM or EDR compliance verdict before relying on it for access decisions.
5. **Continuous fuzzing.** Run coverage-guided fuzzing with `cargo-fuzz` on the frame, handshake, manifest, VoQUIC control and datagram parsers. The included random-input tests are a smoke test, not a substitute.
6. **Load and soak testing** at the expected peak connection count, including denial-of-service scenarios on UDP.
7. **Windows ACLs.** On Windows, key files inherit their directory's ACL. Restrict the directory to the service account.
8. **Clock synchronisation.** Handshakes and heartbeats reject timestamps outside `clock_skew_secs`, so use NTP on all hosts.
9. **Content scanning.** Integrate your antivirus or content-disarm service on `incoming/` before files are released downstream, and on the receive folders of devices that accept ZTOP Direct files (the gateway cannot scan end-to-end encrypted content; decide whether `ztop.peer_transfers` fits your DLP policy).
10. **Change control.** Pin dependency versions (`Cargo.lock`), and review `cargo audit` output in CI.

## Reporting

Report vulnerabilities privately to the maintainers. Do not open a public issue.
