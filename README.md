# Latticeway

**Post-quantum secure file exchange and voice for regulated organisations: banks, financial institutions, government departments and defence.**

Latticeway connects an organisation's enrolled devices through a gateway that it runs itself. Staff send files to the organisation's back office, send files to each other, and hold calls and chats. Every device is enrolled and verified, every connection uses post-quantum cryptography, every request is checked against policy, and every action is recorded in a tamper-evident audit log. Nothing depends on a cloud service.

| Capability | What it gives the organisation |
|---|---|
| **Secure intake (ZTOP)** | Files from branches and staff to the back office: signed by the device, verified chunk by chunk (Merkle tree, SHA-384), checked for disguised programs, receipted by the gateway's signature |
| **Device-to-device files (ZTOP Direct)** | Files between named colleagues' devices. Encrypted end to end with a post-quantum session between the two devices, accepted by the recipient, receipted by the recipient's device. The gateway enforces policy and audits who sent what to whom, but cannot read the file. |
| **Calls and chat (VoQUIC)** | HD group calls, private 1:1 calls, chat with signed history, and files up to 10 GB, end-to-end encrypted, between enrolled devices only. Built for poor networks (branches on 4G, field offices). |
| **Secure messages and notices** | Signed notices from the organisation to chosen devices (with read confirmation), and end-to-end encrypted messages between people, delivered to their device even if it was offline, with signed delivery and read receipts |
| **Enrolment website** | People sign up with their work email and confirm a code; an administrator approves them; only then can they download the client and enrol **one** computer with a one-time key |
| **Hardware-bound devices** | Each device's key lives in its TPM 2.0 chip and is proven on every connection: a copied profile or cloned disk cannot connect |
| **Office and remote alike** | Capsules carry the gateway's LAN and internet addresses; devices try both and keep whichever answers first |
| **Zero-trust control plane (SGCP + ZTSL)** | Mutually authenticated post-quantum handshake per device, a per-request policy check, a continuous trust score, revocation in seconds, and an HMAC-chained audit trail |

---

## Contents

1. [Who it is for](#1-who-it-is-for)
2. [What changed in this release](#2-what-changed-in-this-release)
3. [Products and packages](#3-products-and-packages)
4. [How it works](#4-how-it-works)
5. [Functional guide](#5-functional-guide)
6. [Deploying in an organisation's network](#6-deploying-in-an-organisations-network)
7. [Operations: health, monitoring, backup, upgrade, support](#7-operations-health-monitoring-backup-upgrade-support)
8. [Installing and first run](#8-installing-and-first-run)
9. [Technical implementation](#9-technical-implementation)
10. [Configuration](#10-configuration)
11. [Security and production readiness](#11-security-and-production-readiness)
12. [Building, testing and the demo](#12-building-testing-and-the-demo)
13. [Troubleshooting](#13-troubleshooting)

---

## 1. Who it is for

### Banking and financial services

| Need | How Latticeway meets it |
|---|---|
| Branches and back office exchange statements, KYC documents, loan files, reconciliations | ZTOP intake to the gateway, with a signed receipt per file; ZTOP Direct between named staff devices, with the recipient's acceptance and a device-signed receipt |
| Stop data leaving through email, USB and consumer chat apps | Only enrolled devices can send or receive; file types and sizes are enforced centrally; every transfer is audited with sender, recipient, name, size and SHA-384 |
| Treasury and dealing-room calls that must stay inside the bank | VoQUIC rooms between enrolled devices, end-to-end encrypted, relayed by the bank's own gateway, with membership and call metadata audited |
| Supervisory expectations for encryption in transit, strong authentication, logging and incident traceability (for example RBI cyber-security directions, PCI DSS requirements 4 and 10, SWIFT CSP, ISO 27001 Annex A) | Hybrid post-quantum encryption on every hop, device keys that never leave the device, per-request authorisation, a tamper-evident audit log with verification, and revocation that takes effect immediately |
| Harvest-now-decrypt-later risk for long-lived financial data | Key exchange and signatures are hybrid classical + post-quantum on every connection |

### Government and defence

| Need | How Latticeway meets it |
|---|---|
| Sovereign, on-premises operation | The gateway, registry and audit log run on infrastructure the organisation controls; no vendor cloud, no telemetry, no licence server |
| Networks with restricted or no internet | No external dependencies at run time: suitable for isolated and air-gapped networks (one UDP port between devices and the gateway) |
| Post-quantum transition mandates | The inner session layer (SGCP + ZTSL), which protects all traffic and device-to-device transfers, uses the algorithms NSA's CNSA 2.0 specifies for national security systems: **ML-KEM-1024**, **ML-DSA-87**, **AES-256**, **SHA-384**. Classical X25519 and Ed25519 are combined with them, so the result is never weaker than either. The outer TLS layer adds the standard X25519MLKEM768 hybrid. |
| Need-to-know between named people | Device-to-device transfers need the recipient's explicit acceptance. Rooms are only joinable by enrolled devices holding the room code. Members see each other's gateway-attested device identity. |
| Insider and compromised-device response | Revoking a device closes its sessions on the next request and removes it from every room at once. The trust score drops sessions that misbehave. |
| Field and deployed units on poor links | VoQUIC uses adaptive forward error correction, congestion control, path migration (Wi-Fi to 4G without dropping) and seat resume |

> Compliance and certification are the deploying organisation's responsibility. Latticeway supplies technical controls; see [section 11](#11-security-and-production-readiness) for what must be completed before production use.

---

## 2. What changed in this release

| Area | Change |
|---|---|
| **Name, 1.0.0** | The product is now **Latticeway** (previously developed as "ZeroTrust", a generic category term). Programs are `lwgateway` and `lwclient`; the apps are *Latticeway Gateway Console* and *Latticeway Client*. Upgrade steps are in [RELEASE-NOTES.md](RELEASE-NOTES.md). A CycloneDX SBOM (`SBOM.cdx.json`) and `THIRD-PARTY-NOTICES.md` ship with the release. |
| **Enrolment website** | The gateway can serve an HTTPS sign-up site (`[portal]`): work-email sign-up with a 6-digit code, administrator approval (Console *Sign-ups* or `lwgateway portal approve`), then a client download and a one-time **enrolment key** for one computer. The client enrols with *Enrol with a key* / `lwclient enrol-key`. The file-based request/capsule exchange still works. |
| **Hardware-bound devices** | New profiles create an ECDSA P-256 key in the **TPM 2.0** (Microsoft Platform Crypto Provider, non-exportable). Enrolment requests and capsules (version 2) carry it, and the gateway demands a fresh signature from it, bound to the session, before any service opens. `security.require_device_key = true` by default. |
| **Messaging** | Notices (gateway-signed; info, warning, critical; optional confirmation) from the Console *Notices* page or `lwgateway notify`; end-to-end encrypted user messages (X25519 + ML-KEM-1024, AES-256-GCM, sender-signed) with offline delivery and signed receipts: client *Messages* page, `lwclient message / messages / ack`. New service **`messages`**. |
| **LAN and internet** | `server.local_addrs` (Console *Configuration → Addresses*, `lwgateway addresses`): capsules list every address and devices dial them in parallel. Live sessions show whether a device is on the LAN or the internet. |
| **Upgrade note** | Devices enrolled by earlier versions have no hardware key and are refused while `require_device_key` is on: enrol them again (new profile, or the website). To migrate gradually, set `require_device_key = false` until every device has re-enrolled; devices that do have a key must prove it either way. |
| **Earlier in this release** | |
| **Scope** | The TCP tunnel service (ZeroPath) has been **removed**: no SOCKS proxy, no tunnel page, no `lwclient vpn`, no `[zeropath]` policy. The product focuses on secure file exchange and communication. Existing installations upgrade cleanly (see below). |
| **Operations** | Rotating gateway log; `lwgateway health` with monitoring exit codes; local `/healthz` and Prometheus `/metrics`; encrypted **backup and restore**; **support bundles** (gateway and device) that never contain keys; `migrate-config` for upgrades; a crash-safe write for every state file and a last-good copy of the device registry. The Console has a new **Maintenance** page. |
| **Linux server** | A hardened systemd service and installer for RHEL/Rocky/Alma, Ubuntu, Debian and SLES (`packaging/linux`) |
| **Upgrade compatibility** | Older `server.toml` and `client.toml` files with tunnel settings still load; the settings are reported and ignored until `migrate-config` removes them. Older capsules that list the tunnel service still verify (the entry grants nothing). The tunnel's service id and opcodes are reserved and never reused. |
| **Earlier in this version** | VoQUIC calls and chat; ZTOP Direct device-to-device transfers; separate server and client packages; Files and Calls pages in the client app |

---

## 3. Products and packages

```
dist/
├── server/     Latticeway Gateway: Windows
│   ├── Latticeway Gateway Console_<v>_x64-setup.exe / .msi    administrator GUI
│   ├── lwgateway.exe                                         gateway, Windows service host, enrolment website, CLI
│   ├── server.ps1, README.md                                 demo and quick guide
├── client/     Latticeway Client: Windows staff PCs
│   ├── Latticeway Client_<v>_x64-setup.exe / .msi             staff GUI (everything is in the app)
│   ├── lwclient.exe                                          command line for scripts and terminal calls
│   ├── client.ps1, README.md
├── linux/      Latticeway Gateway: Linux (systemd)
│   ├── lwgateway.service, install.sh, README-LINUX.md        (binary built on a Linux build host)
├── sdk/        embed the client: C library (latticeway.dll, latticeway.h), Python wheel
├── RELEASE-NOTES.md, THIRD-PARTY-NOTICES.md, SBOM.cdx.json
└── SHA256SUMS.txt
```

| | Gateway (server) | Client |
|---|---|---|
| Runs on | Windows Server or hardened Linux, in the data centre or DMZ | Windows staff PCs |
| GUI | **Gateway Console**: create the gateway, install the service, enroll devices and grant services, **sign-ups** from the website, **notices**, live sessions with trust scores, device keys and LAN/internet, revoke, audit log with verification, configuration and **addresses**, **maintenance** (health, backup, restore, support bundle, upgrade) | **Latticeway Client**: setup with TPM check, enrolment with a key or a capsule, connection status, **Files** (to the gateway or to a colleague, incoming offers), **Messages** (notices and encrypted messages), **Calls** (rooms), activity, device and hardware-key details |
| CLI | `lwgateway init · run · status · approve · revoke · list · addresses · notify · messages · portal (list, approve, reject, init-cert, prune) · verify-audit · check · health · backup · restore · support-bundle · migrate-config · service` | `lwclient init · enrol-key · import · device · ping · send · send --to · receive · peers · message · messages · ack · call · support-bundle · migrate-config` |
| Network | listens on one UDP port (default 7443); optional HTTPS port for the enrolment website (e.g. 8443); optional local metrics port | listens on nothing; dials the gateway |
| Secrets | gateway identity and TLS key, passphrase-encrypted (DPAPI-sealed for the Windows service, root-only env file on Linux) | device identity, passphrase-encrypted; never leaves the device |

---

## 4. How it works

```
 staff device                                   gateway (organisation-run)
 ─────────────                                  ──────────────────────────
 Latticeway Client ──── one QUIC connection (UDP) ────► lwgateway
   │  TLS 1.3, key exchange X25519MLKEM768, certificate pinned in the device's capsule
   │  SGCP: X25519 + ML-KEM-1024 key exchange, Ed25519 + ML-DSA-87 mutual authentication
   │  device proof: fresh challenge signed by the device's TPM key (nothing else opens before it)
   │  ZTSL streams: AES-256-GCM, ratcheting keys, state chain, one stream per request:
   │     control (heartbeats → trust score)
   │     messages (notices, end-to-end encrypted messages, receipts)
   │     ZTOP (file to the gateway)
   │     ZTOP Direct (file to a colleague: a second SGCP + ZTSL inside, end to end)
   │     VoQUIC control and file pipes
   │  QUIC datagrams + ZTSL-D: VoQUIC voice
   ▼
 policy · trust engine · device registry · VoQUIC hub · HMAC-chained audit log · health/metrics
```

* **Bound to the hardware.** The identity file is protected by the user's passphrase; the device key cannot leave the TPM. Both are needed on every connection.
* **Devices only dial out.** No staff PC listens on the network or needs a public address; device-to-device traffic is relayed by the gateway.
* **Two independent post-quantum layers** on every connection (TLS 1.3 hybrid and SGCP hybrid), and a third, end to end, for device-to-device content.
* **Zero trust per request.** Every new stream re-checks enrollment, revocation, expiry, the granted service, gateway policy and the session's trust score.

---

## 5. Functional guide

### Administrator: Gateway Console or `lwgateway`

| Task | Gateway Console | Command line |
|---|---|---|
| Create the gateway | *Create a new gateway* | `lwgateway init --dir D --name gw-1.bank.example --listen 0.0.0.0:7443 --public-addr gw-1.bank.example:7443` |
| Run it | *Gateway service → Install service* | `lwgateway service install -c server.toml` (Windows), `install.sh` (Linux) |
| Approve people from the website | *Sign-ups*: who signed up (email confirmed), **Approve** with services, or **Reject** | `lwgateway portal list -c server.toml`, `portal approve -c server.toml <email or id> --services ztop,messages`, `portal reject` |
| Enroll a device by file | *Enrollment*: open the request, check its **device key (TPM)**, **confirm the device peer ID by phone**, tick the services, save the capsule | `lwgateway approve -c server.toml --request req.json --services ztop,voquic,messages -o capsule.json` |
| Tell devices something | *Notices*: title, message, severity, optional confirmation, all devices or chosen ones; delivery and confirmations per device | `lwgateway notify -c server.toml --title … --body … [--to a,b] [--severity warning] [--require-ack]`, `lwgateway messages -c server.toml` |
| LAN and internet addresses | *Configuration → Addresses devices use* | `lwgateway addresses -c server.toml --local 10.20.0.15:7443 --public gw.example:7443` |
| Who is connected | *Overview*, *Live sessions* (device, address and LAN/internet, device key, trust score) | `lwgateway status -c server.toml` |
| Revoke a device | *Clients → Revoke* | `lwgateway revoke -c server.toml --peer-id zt1…` |
| Audit | *Audit log*, with chain verification | `lwgateway verify-audit -c server.toml` |
| Health, backup, support, upgrade | *Maintenance* | `health`, `backup`, `restore`, `support-bundle`, `migrate-config` |

### Staff: Latticeway Client or `lwclient`

| Task | Latticeway Client | Command line |
|---|---|---|
| Get access | Sign up on the organisation's enrolment website → confirm the emailed code → wait for approval → download the client | — |
| First use | Create identity (TPM checked) → *Enrol with a key* (paste the key from the website). Or: send the request file to IT → *Import capsule* → confirm the gateway peer ID | `lwclient init`, `lwclient enrol-key -c client.toml ztenrol1:…`, or `lwclient import` |
| Notices and messages | *Messages*: notices (confirm when asked), messages from colleagues, *New message* (encrypted on this PC for the recipient only), delivery and read status | `lwclient messages -c client.toml [--read]`, `lwclient message -c client.toml --to bob-desk "text"`, `lwclient ack -c client.toml <id>` |
| Check this computer's key | *This device → Hardware key* | `lwclient device -c client.toml` |
| File to the organisation | *Files → To the organisation (gateway)* → drop files → *Delivered, receipt verified* | `lwclient send -c client.toml file.pdf` |
| File to a colleague | *Files → To a colleague's device* → pick the recipient (online shown) → drop files → *Awaiting acceptance* → *Delivered; receipt signed by their device* | `lwclient peers`, `lwclient send --to teller-02 file.xlsx` |
| Receive from a colleague | Dialog: *Accept / Save to… / Decline*; saved under the receive folder per sender; programs refused | `lwclient receive --dir received` (asks y/N; `--yes`, `--from`) |
| Calls and chat | *Calls → New room / Start a call / Join with a code*; in the room: group call, private call, whisper, chat, private messages, files, network panel | `lwclient call --new` or `lwclient call <code>`, then `/help` |
| Help for IT | — | `lwclient support-bundle -c client.toml -o pc.zip` |

---

## 6. Deploying in an organisation's network

```
                         Internet / WAN                              Organisation network
 remote staff ──┐                                    ┌─────────── DMZ ───────────┐
 (home, 4G)     │  UDP 7443 to gw-1.bank.example     │ firewall / NAT            │
                ├─────────► 203.0.113.10:7443 ───────┤ UDP 7443 → 10.20.0.15     │
 branch office ─┘                                    │                           │
                                                     │ gateway 10.20.0.15        │
 HQ staff ── LAN ── gw-1.bank.example → 10.20.0.15 ─►│ listen 0.0.0.0:7443       │
             (split-horizon DNS)                     └───────────────────────────┘
```

| Where | Setting | Example | Why |
|---|---|---|---|
| `server.toml [server]` | `listen` | `0.0.0.0:7443` | listen on every interface (`127.0.0.1` accepts only the same machine) |
| `server.toml [server]` | `public_addr` | `gw-1.bank.example:7443` | the internet address devices dial; written into each **capsule**, so use a DNS name |
| `server.toml [server]` | `local_addrs` | `["10.20.0.15:7443"]` | LAN addresses, also written into capsules. Devices dial them first and the public address 250 ms later, and keep whichever connects: one install works in the office and at home without split DNS |
| `server.toml [portal]` | `listen`, `public_url` | `0.0.0.0:8443`, `https://enrol.bank.example:8443` | the enrolment website (TCP, HTTPS); publish it inside, outside or both |
| Gateway host firewall | inbound | `New-NetFirewallRule -DisplayName "Latticeway Gateway" -Direction Inbound -Protocol UDP -LocalPort 7443 -Action Allow` / `firewall-cmd --add-port=7443/udp` | QUIC is **UDP** |
| Perimeter NAT | forward | public UDP 7443 → gateway UDP 7443 | remote and branch devices |
| DNS | public A record and internal split-horizon record | `gw-1.bank.example` → public IP outside, `10.20.0.15` inside | office PCs reach the gateway directly |
| Device (exceptional) | `[client] server_addr` or `ZT_SERVER_ADDR` | `10.20.0.15:7443` (comma-separated list allowed) | overrides the capsule's addresses on that PC |
| `server.toml [trust]` | `network_change_penalty` | `5` for mobile staff | each Wi-Fi ↔ 4G switch costs trust (default 15) |
| All hosts | NTP | domain time | handshakes reject clocks more than 30 s apart |

* **Changing addresses**: capsules hold the addresses of the day they were issued. Re-approve devices, or set `server_addr` on them.
* **Several sites or gateways**: each gateway has its own identity and registry, and a capsule pins one gateway. Behind a load balancer, use UDP pass-through with source affinity.
* **IPv6**: `listen = "[::]:7443"` and an AAAA record.
* **What administrators see**: *Live sessions* shows each device's address (ISP IP for remote staff, branch NAT, LAN IP). The audit log records `session_open` with the address, and `network_changed` when a device migrates networks within the same session.

| From | To | Port |
|---|---|---|
| every device | gateway `local_addrs` / `public_addr` | **UDP 7443** |
| people's browsers and the client (enrolment only) | enrolment website | **TCP 8443** (if the portal is on) |
| monitoring host (optional) | gateway metrics | TCP 9478 (only if `metrics_allow_remote`) |

---

## 7. Operations: health, monitoring, backup, upgrade, support

| Concern | Provided |
|---|---|
| **Health** | `lwgateway health -c server.toml`: process running and reporting, TLS certificate validity, device registry (and devices expiring within 7 days), both audit chains, configuration (retired settings, lab, unencrypted keys), log. Exit code **0 ok, 1 warning, 2 critical**, for Nagios, Zabbix, SCOM, PRTG or a scheduled task. The same checks are on the Console's *Maintenance* page. |
| **Metrics** | `[ops] metrics_listen = "127.0.0.1:9478"` serves `GET /metrics` (Prometheus: `zt_up`, `zt_connections_active`, `zt_handshakes_failed_total`, `zt_files_received_total`, `zt_peer_transfers_total`, `zt_voquic_rooms`, `zt_voquic_in_call`, …) and `GET /healthz` (JSON). Loopback-only by default, because it has no authentication. |
| **Logs** | `gateway.log`, rotated at `log_max_mb` (20) keeping `log_keep` (5) files; JSON with `--log-format json` for a SIEM; counters every 60 s. The audit log is separate and HMAC-chained. |
| **Backup** | `lwgateway backup -c server.toml -o gw-2026-12-15.lwbackup [--include-incoming]` or *Maintenance → Back up now*. Contains configuration, gateway identity, TLS certificate and key, device registry, audit key and logs. AES-256-GCM in authenticated chunks under a separate passphrase (PBKDF2-HMAC-SHA-384). |
| **Restore** | `lwgateway restore --from file --dir <new empty folder>` or *Maintenance → Restore*. Every file is verified against the backup's SHA-384 manifest; a wrong passphrase, tampering or truncation is refused; it never overwrites. Devices keep working because the gateway identity and certificate are restored. |
| **Upgrade** | Back up → stop → install the new version → `lwgateway migrate-config` (keeps a `.bak`) → `lwgateway check` → start. On Linux, re-running `install.sh` does all of it. |
| **Crash safety** | Configuration, registry, capsules, status and certificates are written atomically (temporary file, flush, rename). The registry also keeps `clients.json.prev`. |
| **Support** | `lwgateway support-bundle` / `lwclient support-bundle`, or the *Maintenance* page: configuration, health, status, counts, recent log, and (for devices) a live connection test. Never keys, passphrases, device identities, audit contents or files. |

---

## 8. Installing and first run

**Gateway on Windows**

1. Run *Latticeway Gateway Console setup*. Choose *Create a new gateway* (name, listen `0.0.0.0:7443`, public address, passphrase).
2. Open *Gateway service* and click *Install service* (run the Console as Administrator).
3. Configure the firewall, NAT and DNS (section 6), and schedule a backup (section 7).

**Gateway on Linux**

On a Linux build host, run `cargo build --release -p zt-server`. Copy `lwgateway` into `packaging/linux`, then run `sudo ./install.sh --name gw-1.bank.example --public-addr gw-1.bank.example:7443`. See [packaging/linux/README-LINUX.md](packaging/linux/README-LINUX.md).

**Enrolment website (optional)**

1. In `server.toml` under `[portal]`: `enabled = true`, `listen`, `public_url`, `organisation`, `allowed_email_domains`, and `[portal.mail]` with your SMTP relay (`mode = "smtp"`, `smtp_host`, `from`; the password in the environment variable `ZT_SMTP_PASSWORD`).
2. Put a certificate your users' browsers trust in `portal/portal.crt` and `portal/portal.key` (for a lab: `lwgateway portal init-cert`), and the client installer in `portal/Latticeway-Client-setup.exe`.
3. Restart the gateway and open the firewall for the portal's TCP port.

**Staff PC**

1. Sign up on the enrolment website and confirm the emailed code; after approval, download and run *Latticeway Client setup* (Windows 10/11 with TPM 2.0).
2. Create the identity (the client checks the TPM and creates the device key in it), choose *Enrol with a key* and paste the key from the sign-up page.
3. Without the website: send the request file to IT, who approve it in the Console and return the capsule; *Import capsule* and confirm the gateway peer ID. From then on, the passphrase connects.

---

## 9. Technical implementation

### 9.1 Cryptography

| Purpose | Algorithms |
|---|---|
| Transport | QUIC + TLS 1.3, X25519MLKEM768 only, server certificate pinned by SHA-256 in the capsule |
| Handshake (SGCP) | X25519 + ML-KEM-1024 hybrid key exchange; Ed25519 + ML-DSA-87 hybrid identities; transcript-bound; bound to the TLS exporter |
| Channels (ZTSL) | AES-256-GCM, nonce = IV ⊕ sequence; opcode, epoch, sequence, session and stream in the AAD; key ratchet every 2^20 frames or 600 s with old keys erased; HMAC state chain with checkpoints |
| Voice (ZTSL-D) | AES-256-GCM per datagram, keys from the SGCP session, 4096-packet replay window, epoch ratchet |
| Files (ZTOP) | Merkle tree (domain-separated, index- and count-bound leaves), SHA-384 file hash, manifest signed by the sender, receipt signed by the receiver |
| Device to device | A second complete SGCP + ZTSL session between the two devices, bound to the transfer and both peer ids |
| Device binding | ECDSA P-256 key in the TPM 2.0 (non-exportable); signs enrolment requests and a fresh 32-byte gateway challenge bound to the SGCP session id and peer id on every connection |
| Messages | Per message: hybrid KEM (X25519 + ML-KEM-1024) to the recipient's mailbox key → HKDF → AES-256-GCM; sender's Ed25519 + ML-DSA-87 signature over header, KEM ciphertext and ciphertext; signed receipts. Mailbox keys are signed by the device identity. Notices: gateway Ed25519 + ML-DSA-87 signature |
| Enrolment website | HTTPS (TLS 1.3/1.2, X25519MLKEM768 preferred); codes, status tokens, enrolment keys and download tickets are HMAC-SHA-384 tags under a gateway-held secret; the client pins the site's certificate by the SHA-256 inside the enrolment key |
| VoQUIC end to end | Room key from a 256-bit secret (HKDF-SHA-256); pairwise X25519 + ML-KEM-1024 keys; Ed25519 + ML-DSA-87 signatures bound to gateway-attested peer ids; AES-256-GCM |
| At rest | Key files: PBKDF2-HMAC-SHA-384 (600 000 iterations) + AES-256-GCM; mailbox key and message history on the device: AES-256-GCM under keys derived from the identity, fresh random salt per write; Windows service passphrase: DPAPI; backups: AES-256-GCM chunks under a separate passphrase; the gateway stores user messages only as ciphertext |
| Audit | HMAC-SHA-384 chain per log, verifiable offline |

### 9.2 Flows

**Enrollment.** The device generates its identity keys and its TPM key, and signs a request with both. The administrator confirms the peer ID out of band and approves it (or approves the person on the website, and the device presents the one-time key). The gateway checks the device-key policy, records the device and its key, and signs a capsule containing the addresses, pinned certificate, gateway identity, services, expiry and the device key's fingerprint.

```
browser ── sign-up (work email) ──► portal ── code by email ──► browser ── code ──► "waiting for approval"
administrator ── approve (services) ──► portal: download + one-time key  (HMAC-tagged, 72 h, one use)
client ── HTTPS, certificate pinned from the key: {key, request signed by identity + TPM} ──► capsule
```

**Device proof.** After the SGCP handshake the device opens the device stream; the gateway sends 32 random bytes; the TPM signs (session id, peer id, challenge); the gateway verifies against the enrolled key. Until then every other stream is refused, and the connection is closed if no proof arrives within the handshake timeout.

**Messaging.** The device opens one messaging stream per connection and publishes its mailbox key. The gateway pushes everything waiting for that device (notices, messages, receipts) and keeps each item until the device acknowledges it. A sender fetches the recipient's identity and mailbox key from the gateway, verifies the mailbox key's signature, encrypts on its own device and hands over the envelope; the gateway checks only the sender's signature, policy and quota.

**ZTOP (to the gateway).** Offer → accept → ordered chunks → signed manifest → the gateway checks the signature, Merkle root, hash and content type → stores the file atomically → signed receipt.

**ZTOP Direct (to a colleague).**

```
sender ── DirectOpen{to,name,size} ──► gateway: both have ztop? type/size allowed? recipient online?
                                      gateway ── DirectOffer{sender identity} ──► recipient: Accept?
sender ◄── DirectAccept{recipient identity} ◄────────────────────────────────── Accept
sender ◄════════ opaque bytes, relayed ════════► recipient
        inside: SGCP device↔device → ZTSL → ZTOP (signed manifest, signed receipt)
```

**VoQUIC.** A control stream carries JSON for join, presence, relayed end-to-end payloads and calls, fragmented when large. QUIC datagrams with ZTSL-D carry voice, relayed only between members on the same call channel. Files use lower-priority pipe streams that the gateway opens towards the receiver. Each device introduction is signed and bound to its attested identity, pairwise keys come from a post-quantum KEM, and members are removed at once when revoked.

**Trust.** Each session has a score from 0 to 100. Heartbeats raise it. Missed heartbeats, posture failures, network changes, authentication failures, policy violations and state-chain mismatches lower it. Below 70 only heartbeats are allowed on new streams; below 40 the session is closed.

### 9.3 Code layout

```
shared/   zt-core (crypto, identity, config, frames, trust)  zt-sgcp  zt-ztsl  zt-ztop  zt-voquic  zt-common  ui-kit
server/   zt-server (gateway: server, direct, voquic, messages, portal + portal/ web pages, ops, audit, registry, Windows service, lwgateway)   console (GUI)
client/   zt-client (client, supervisor, device (TPM), messages, portal, direct, voquic, call, audio, ops, lwclient)   desktop (GUI; ui/voquic room windows)
bindings/ zt-ffi (C ABI)  zt-py (Python)        packaging/linux        demo/        docs/
```

Design details are in [docs/DESIGN.md](docs/DESIGN.md), operations in [docs/OPERATIONS.md](docs/OPERATIONS.md), and security in [docs/SECURITY.md](docs/SECURITY.md).

---

## 10. Configuration

Every setting lives in `server.toml` (gateway) or `client.toml` (device); unknown keys are rejected. The full reference is in [docs/OPERATIONS.md](docs/OPERATIONS.md). Main policy sections:

```toml
[ztop]                      # files
max_file_size = 4294967296
denied_extensions = ["exe", "dll", "ps1", "js", "msi", ...]
block_executables = true    # by content, whatever the name says
peer_transfers = true       # device-to-device (ZTOP Direct); false keeps every file on the gateway path
offer_timeout_secs = 120

[server]
local_addrs = ["10.20.0.15:7443"]   # LAN addresses, tried before public_addr

[security]
require_device_key = true           # every device proves a TPM key on every connection
allow_software_device_keys = false  # labs and tests only

[messages]
enabled = true
user_messages = true        # people with the messages service may message each other
max_message_bytes = 32768
retention_days = 30

[portal]                    # enrolment website (off by default)
enabled = true
listen = "0.0.0.0:8443"
public_url = "https://enrol.bank.example:8443"
organisation = "Example Bank"
allowed_email_domains = ["bank.example"]     # ".bank.example" also allows subdomains
default_services = ["ztop", "messages"]
link_validity_hours = 72

[portal.mail]
mode = "smtp"               # "log" writes emails to portal/outbox (labs)
smtp_host = "smtp.bank.example"
smtp_port = 587
smtp_security = "starttls"  # "tls" (465) or "none" (trusted relay, no password)
smtp_user = "latticeway"
smtp_password_env = "ZT_SMTP_PASSWORD"
from = "Latticeway <no-reply@bank.example>"

[voquic]                    # calls and chat
enabled = true
max_members = 16
lab = false                 # testing only

[ops]
log_file = "gateway.log"
log_max_mb = 20
log_keep = 5
metrics_listen = ""         # e.g. "127.0.0.1:9478"

[aeron]                     # audit events to systems behind the gateway (off by default)
enabled = true
channel = "aeron:udp?endpoint=10.20.0.30:40123"   # the subscriber; or "aeron:ipc" on the same host
stream_id = 1001
managed_driver = true       # the gateway runs and supervises aeronmd
events = ["gateway", "admin"]
idle = "balanced"           # or "low_latency" (spins one core)
```

```toml
[queue]                     # persistent application queues device <-> backend (off by default)
enabled = true
durability = "disk"         # acknowledge only once on disk ("memory": microseconds, survives process crashes)
aeron_publish = false       # also fan stored device messages out over Aeron to remote backends
```

Queues are described in [docs/QUEUES.md](docs/QUEUES.md): four journals (c2s and s2c on the device and on the gateway), the guarantees, the envelope, the CLI and APIs, and measured latency. The `[aeron]` stream is described in [docs/AERON.md](docs/AERON.md): what is sent, delivery guarantees, operations, security and measured latency. It needs a gateway built with `--features aeron`.

Services granted per device: `ztop` (files to the gateway and between devices), `voquic` (calls), `messages` (messages between people; notices reach every device regardless) and `queue` (persistent application queues to backend systems).

---

## 11. Security and production readiness

**Built in.** Identity keys never leave the device and the device key never leaves its TPM; a copied profile cannot connect. Every hop uses hybrid post-quantum cryptography. Authorisation is checked per request and revocation takes effect immediately. A trust score and an HMAC-chained audit log back this up. Device-to-device content is end-to-end encrypted. The gateway exposes no admin network port, the metrics endpoint is opt-in and loopback-only, state is written crash-safe, backups are encrypted, and support bundles contain no secrets.

**Before selling or deploying into production**, the vendor or the organisation must complete the following (details in [docs/SECURITY.md](docs/SECURITY.md)):

1. An **independent cryptographic review and penetration test**. Treat the protocols as new until reviewed.
2. A **FIPS 140-3 validated build** if required (AWS-LC FIPS mode), and confirmation of the module version.
3. **Code signing** of the installers and binaries with the vendor's certificate (Authenticode on Windows, a signed repository on Linux).
4. **Key custody** in an HSM or OS key store for gateway keys.
5. **Device attestation**: devices are bound to their TPM key, but the gateway takes the device's word that the key was created in a TPM. Add TPM key attestation (endorsement-key certificate chain) and an MDM or EDR posture signal; posture in heartbeats is still self-reported.
6. **Enrolment website**: a certificate from a CA the users' browsers trust, an SMTP relay with SPF/DKIM for the sender domain, and a reverse proxy or WAF in front if it is exposed to the internet.
7. **Content scanning** of `incoming/` and of devices' receive folders (end-to-end content cannot be scanned at the gateway).
8. **Fuzzing, load and soak tests** at the expected scale, a security-update process (`cargo audit`), and clock synchronisation on every host.

---

## 12. Building, testing and the demo

```powershell
cargo build --release -p zt-server -p zt-client -p zt-ffi        # lwgateway, lwclient, latticeway.dll
cd server\console; cargo tauri build                             # Gateway Console installers
cd client\desktop; cargo tauri build                             # Latticeway Client installers
maturin build --release -m bindings\zt-py\Cargo.toml             # Python wheel
cargo test --workspace                                           # unit + end-to-end over real QUIC + GUI IPC tests
# Aeron event stream (needs CMake and libclang; see docs/AERON.md):
cargo build --release -p zt-server --features aeron
$env:LW_AERONMD = "<path>\aeronmd.exe"; cargo test -p zt-server --features aeron --test aeron_e2e
cargo clippy --workspace --all-targets -- -D warnings
```

`lwclient call` uses libopus, which is built with CMake. The GUIs and the SDK don't need it.

The tests cover:

* enrollment, files, service policy, revocation and the audit chain;
* VoQUIC with three devices: voice, call isolation, fragmentation, pipes, seat resume, stolen-token refusal, revocation;
* ZTOP Direct: accept, decline, policy refusals, executable detection;
* the GUIs' real command handlers;
* backup and restore (including tamper and truncation), log rotation, health, support bundles and migration;
* upgrade compatibility with earlier configuration files and capsules;
* hardware binding: proof on every connection, a copied profile with another key refused, a profile without a key locked out, policy at approval (old requests, software keys); the real TPM path with `cargo test -p zt-client tpm -- --ignored`;
* LAN and internet addresses: an unreachable LAN address and a working internet address;
* messaging: offline delivery, notices to all devices, read receipts, confirmations, ciphertext-only storage, service policy;
* the enrolment website over HTTPS: domain policy, wrong and right codes, nothing before approval, enrolment with the key, one use only, a key for another certificate refused;
* persistent queues: request/response in order and exactly once (including 300 KB fragmented messages), connection cuts plus a gateway restart plus a backend restart without loss or duplicates, re-sent messages stored once, the grant enforced; the journal: rolls, reopen, named readers, torn records, a crash mid-roll, a lost header, power loss restored from the write-ahead log, retention, another process reading, the doorbell; over Aeron, a remote backend that sends every answer twice;
* the Aeron event stream (feature `aeron`): the stream equals the audit log byte for byte and in order, late subscribers get queued events, admin commands are streamed, the gateway restarts a killed media driver and re-sends what may have been lost, and a gateway without subscribers is unaffected.

**Demo on one PC** (three PowerShell windows):

```powershell
powershell -ExecutionPolicy Bypass -File dist\server\server.ps1 -Reset
powershell -ExecutionPolicy Bypass -File dist\client\client.ps1
powershell -ExecutionPolicy Bypass -File dist\client\client.ps1 -Name teller-02   # sends teller-01 a file
```

For several PCs, add `-Listen 0.0.0.0:7443 -PublicAddr <server IP>:7443 -Exchange \\share\lw-exchange` on the server and `-Exchange \\share\lw-exchange` on each client.

---

## 13. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Device stays on "connecting" from another network | UDP blocked, or `listen` is 127.0.0.1 | `listen = "0.0.0.0:7443"`; allow **UDP** on the host firewall and forward it on NAT |
| Works remotely but not in the office | the router cannot hairpin | split-horizon DNS, or `ZT_SERVER_ADDR=<internal IP>:7443` |
| "handshake failed" after rebuilding the gateway | new gateway identity; devices pin the old one | restore the backup (identity included), or re-enroll devices |
| `lwgateway health` exit 2, "status is … old" | the process is hung or was killed | restart the service; collect a support bundle |
| "trust degraded: only heartbeats are allowed" | violations or network switches lowered trust below 70 | reconnect (a new session starts at 80); tune `[trust]` |
| "client is not authorised for file transfer / for calls" | service not granted | re-approve with `--services ztop,voquic` |
| "the tunnel service was removed in this version" | approving with `zeropath` | grant `ztop` and/or `voquic` |
| "note: ignoring retired setting …" | configuration from an earlier version | `lwgateway migrate-config` (or the Console's *Maintenance* page) |
| "this computer cannot hold a hardware device key" | TPM 2.0 off or missing | turn on TPM (PTT/fTPM) in the firmware settings |
| "the gateway refused this device: its hardware key does not match" | the profile was copied to another computer, or the TPM was cleared | enrol this computer again |
| "enrolled without a hardware device key … enrol the device again" | device enrolled by an earlier version | enrol again (website or request file); or temporarily `require_device_key = false` |
| "this request uses a software device key (lab mode)" | request from `lwclient init --insecure-no-passphrase` | create it without lab mode, or allow software keys in a lab |
| "this enrolment key has already been used" / "has expired" | keys enrol one computer within `link_validity_hours` | approve the person again in *Sign-ups* (this issues a new key) |
| enrolment key: "secure connection … failed" | the portal certificate changed after the key was issued | open the sign-up page again for a fresh key |
| no verification email | `[portal.mail]` in `log` mode, or SMTP refused | check `gateway.log`; in labs read `portal/outbox` |
| "… has not opened the Latticeway Client since enrolling" | the recipient has not connected yet, so has no mailbox key | they connect once; then messages work even while they are offline |
| "the recipient is not connected" / "did not answer" | ZTOP Direct needs the recipient online and accepting | they open the Latticeway Client or `lwclient receive` |
| "wrong backup passphrase, or the backup was modified" | wrong passphrase, or a damaged file | use the right passphrase or another copy |
