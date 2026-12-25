# Operations

## Files on a gateway

| File | Sensitivity | Purpose |
|---|---|---|
| `server.toml` | Internal | Configuration |
| `identity.pass.dpapi` | **Secret**, DPAPI-sealed | Passphrase for unattended service start (Windows) |
| `status.json` | Internal | Live status written every 2 s for the console and `lwgateway status` |
| `gateway.log` | Internal | Service log (Windows service only) |
| `identity.key` | **Secret**, encrypted | Hybrid signing keys (Ed25519 + ML-DSA-87) |
| `tls/server.key` | **Secret** | TLS private key (ECDSA P-384) |
| `tls/server.crt` | Public | TLS certificate; clients pin its SHA-256 |
| `clients.json` | Internal | Client registry: public keys, services, expiry, revocation |
| `audit.log`, `audit.key` | Internal / **secret key** | Gateway audit chain and its MAC key |
| `admin-audit.log`, `admin-audit.key` | Internal / **secret key** | Administrative audit chain and its MAC key |
| `incoming/<peer id>/` | Data | Received files |
| `messages/store.json` | Internal | Notices, delivery state, mailbox public keys, and user messages waiting for delivery (ciphertext only) |
| `messages/outbox/` | Internal | Signed notices created by the CLI or console, waiting for the running gateway to pick them up |
| `portal/portal.crt`, `portal/portal.key` | Public / **secret** | Enrolment website certificate and key |
| `portal/portal.secret` | **Secret** | HMAC key for codes, status links, enrolment keys and download tickets |
| `portal/signups.json` | **Personal data** | Sign-ups: name, work email, department, source address, state |
| `portal/outbox/` | Personal data | Emails written in lab mail mode |
| `portal/Latticeway-Client-setup.exe` | Public | Installer offered to approved people |

Restrict the gateway directory to the service account. On Linux, key files are created with mode 0600. On Windows, apply an ACL to the directory at deployment.

## Configuration reference

`ztnode server init` and `ztnode client init` write a complete configuration with every key present. Relative paths resolve against the configuration file's directory. Unknown keys are rejected, so a typing mistake fails loudly instead of being ignored.

| Section | Key | Default | Meaning |
|---|---|---|---|
| server | `listen` | set at init | UDP listen address |
| server | `public_addr` | set at init | Internet address written into client capsules |
| server | `local_addrs` | `[]` | LAN addresses written into capsules before `public_addr`; devices dial all and keep the first to connect |
| security | `require_device_key` | true | Every device must prove its TPM-held key on every connection; requests without one are refused at approval |
| security | `allow_software_device_keys` | false | Accept lab/test software device keys (set by `init --insecure-no-passphrase`) |
| security (client) | `device_key` | `tpm` | Where a new profile's device key is created (`software` for tests) |
| server | `capsule_validity_days` | 30 | Client enrollment lifetime (1 to 397) |
| security | `require_pq_tls` | true | Allow only X25519MLKEM768 in TLS |
| security | `key_passphrase_env` | ZT_KEY_PASSPHRASE | Environment variable holding the key passphrase |
| security | `allow_unencrypted_keys` | false | Development only |
| security | `kdf_iterations` | 600000 | PBKDF2 iterations for key files (minimum 210000) |
| security | `clock_skew_secs` | 30 | Allowed clock difference |
| security | `handshake_timeout_ms` | 10000 | QUIC plus SGCP handshake limit |
| security | `heartbeat_interval_secs` / `heartbeat_max_missed` | 10 / 3 | Session liveness |
| security | `rekey_after_frames` / `rekey_after_secs` | 1048576 / 600 | Key ratchet triggers |
| security | `checkpoint_every_frames` | 1024 | State-chain checkpoint interval |
| trust | thresholds and penalties | see file | Trust engine |
| limits | `max_connections` | 1024 | Concurrent connections (gateway) |
| limits | `max_concurrent_handshakes` | 64 | Concurrent handshakes (gateway) |
| limits | `max_streams_per_connection` | 256 | QUIC stream limit |
| limits | `max_frame_payload` | 65536 | Largest frame accepted |
| transport | `congestion` | bbr | `bbr` or `cubic` |
| transport | windows, keep-alive, idle timeout | see file | QUIC tuning |
| ztop | `incoming_dir`, `max_file_size` | incoming, 4 GiB | File storage |
| ztop | `denied_extensions`, `block_executables` | list, true | Content policy |
| ztop | `peer_transfers` | true | Devices may send files to each other (ZTOP Direct) |
| ztop | `peer_directory` | true | Devices may list who they can send files to |
| ztop | `offer_timeout_secs` | 120 | Time a recipient has to accept (5 to 3600) |
| voquic | `enabled` | true | Calls, chat and file sharing between devices |
| voquic | `max_rooms` / `max_members` | 500 / 16 | Room limits (members 2 to 256) |
| voquic | `seat_grace_secs` | 30 | A dropped device keeps its seat this long |
| voquic | `max_control_bytes` | 4 MiB | Largest reassembled control message |
| voquic | `max_datagram` / `max_datagrams_per_sec` | 1200 / 400 | Voice packet size and per-member rate limit |
| voquic | `lab` | false | Network-impairment lab (testing only) |
| ops | `log_file` | gateway.log | Gateway log (service and `run`), rotated by size |
| ops | `log_max_mb` / `log_keep` | 20 / 5 | Rotate at this size; keep this many old files |
| ops | `metrics_listen` | empty (off) | Local `/healthz` and Prometheus `/metrics`, e.g. `127.0.0.1:9478` |
| ops | `metrics_allow_remote` | false | Allow a non-loopback metrics address (no authentication; firewall it) |

Settings of the removed tunnel service (`[zeropath]`, `limits.max_tunnels_per_client`, client `[vpn]`) are accepted and ignored when an older file is loaded; `lwgateway migrate-config` / `lwclient migrate-config` remove them.

On a client, the gateway-only limits are ignored.

Environment overrides:

| Variable | Overrides |
|---|---|
| `ZT_LISTEN` | server.listen |
| `ZT_SERVER_ADDR` | client.server_addr |
| `ZT_LOG` | log filter |
| `ZT_CLIENT_PROFILE` | client app profile folder |

## Services granted per device

`lwgateway approve --services` (or the console's enrollment page) grants any of:

| Service | Name in capsules | What the device can do |
|---|---|---|
| Secure file transfer | `ztop` | send files to the gateway; send and receive files with other devices (ZTOP Direct) |
| Calls | `voquic` | VoQUIC rooms: voice, chat, file sharing with other devices |

| Messages | `messages` | send and receive end-to-end encrypted messages to and from other people with this service |

Notices from administrators reach every enrolled device, whatever its services. A service the device was not granted is refused on every stream, and the refusal is audited.

### Messaging and the enrolment website

| Section | Key | Default | Meaning |
|---|---|---|---|
| messages | `enabled` | true | Messaging stream (notices and user messages) |
| messages | `user_messages` | true | Messages between people with the `messages` service |
| messages | `max_message_bytes` | 32768 | Largest message body |
| messages | `retention_days` | 30 | Undelivered items and delivery records are dropped after this |
| messages | `max_queue_per_device` | 1000 | Waiting items per device before new messages are refused |
| portal | `enabled` | false | Serve the enrolment website |
| portal | `listen`, `public_url`, `organisation` | `0.0.0.0:8443`, empty, empty | HTTPS address, the address in emails, the name shown |
| portal | `allowed_email_domains` | `[]` (required) | Work domains; `.example.com` also allows subdomains |
| portal | `default_services` | `["ztop","messages"]` | Pre-selected when approving |
| portal | `code_ttl_mins`, `max_code_attempts` | 10, 5 | Email code lifetime and tries |
| portal | `link_validity_hours` | 72 | Download link and one-time enrolment key lifetime |
| portal | `max_signups_per_hour_per_ip` | 10 | Rate limit |
| portal | `tls_cert`, `tls_key`, `installer`, `state_file` | `portal/…` | Files above |
| portal.mail | `mode` | `log` | `smtp` to send, `log` to write emails to `outbox_dir` (labs) |
| portal.mail | `smtp_host`, `smtp_port`, `smtp_security` | –, 587, `starttls` | Relay; `tls` for port 465, `none` only for a trusted relay without password |
| portal.mail | `smtp_user`, `smtp_password_env`, `from` | –, `ZT_SMTP_PASSWORD`, – | Authentication (password from the environment) and sender |

## Running as a service

### Windows

Run these as Administrator:

```
lwgateway service install -c C:\zt\gw\server.toml      # prompts for the passphrase, or reads ZT_KEY_PASSPHRASE
lwgateway service start
lwgateway service status
```

* **Unattended start.** `install` verifies the passphrase, seals it with DPAPI in machine scope (`identity.pass.dpapi`), and registers *Latticeway Gateway* (`LatticewayGateway`). The service starts automatically and restarts after 5 s, 30 s, then 2 min on failure. It logs to `gateway.log`.
* **Account.** The service runs as LocalSystem by default. To use a dedicated account, pass `--account "NT SERVICE\LatticewayGateway"` or a domain account with `--account-password`. Grant that account read access to the gateway directory, and restrict `identity.pass.dpapi` to Administrators and the service account.
* **Passphrase changes.** After changing the passphrase, run `lwgateway service seal-passphrase -c ...` again.
* **Console.** The Gateway Console's *Gateway service* page does the same with buttons, and shows the service state. Run the console as Administrator to install, start or stop the service.

### Linux (systemd)

```ini
[Unit]
Description=Latticeway gateway
After=network-online.target

[Service]
User=ztgw
ExecStart=/opt/latticeway/lwgateway --log-format json run --config /etc/latticeway/server.toml
EnvironmentFile=/run/secrets/ztgw.env
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/latticeway
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

Allow inbound UDP on the listen port. Only one gateway process can use a directory at a time.

## Desktop applications

**Latticeway Gateway Console** (`server/console`) is for administrators.

* It opens a gateway directory and must be unlocked with the gateway passphrase. Every change is signed with the gateway identity and written to the administrative audit log.
* It opens no network port. It reads `status.json`, the registry and the audit logs, and makes changes through the same library as `lwgateway`.
* Pages:
  * *Overview*: health, metrics and recent events.
  * *Live sessions*: connected devices, trust scores, revoke.
  * *Clients*: registry, search, revoke.
  * *Enrollment*: verify a request, grant services, issue a capsule.
  * *Audit log*: both logs, filter, integrity check.
  * *Gateway service*: Windows service control, or run the gateway in the console for testing.
  * *Configuration*: effective settings.
* If a gateway is running inside the console, closing the window asks for confirmation first.

**Latticeway Client** (`client/desktop`) is for staff.

* A three-step wizard creates the device identity, exports the enrollment request, and imports the capsule. The user confirms the gateway peer ID before importing.
* After that, one passphrase connects.
* *Home* shows connection state, round-trip time, trust score and the algorithms in use.
* *Files* sends to the gateway or to a colleague's device (drag-and-drop or a file picker), shows offers from colleagues to accept or decline, and per-file progress and receipt status in both directions.
* *Calls* creates and joins VoQUIC rooms; each room opens in its own window.
* The connection reconnects automatically with backoff.
* The profile is stored in `%APPDATA%\Latticeway\Client`. Set `ZT_CLIENT_PROFILE` to override it.

Both apps are built with Tauri 2 on the system WebView2. They enforce a strict Content Security Policy: no remote content, no inline scripts, and native file dialogs only.

## Monitoring

* **Logs** go to the rotating `gateway.log` (`[ops]`), and to stderr for `lwgateway run`. Use `--log-format json` for a SIEM. Gateway and VoQUIC counters are logged every 60 seconds.
* **Health.** `lwgateway health -c server.toml` checks the process, certificate, registry, audit chains and configuration; exit code 0 ok, 1 warning, 2 critical (for Nagios/Zabbix/SCOM agents or a scheduled task). The Console's *Maintenance* page shows the same checks.
* **Metrics.** With `[ops] metrics_listen = "127.0.0.1:9478"`, `GET /metrics` serves Prometheus counters (`zt_connections_active`, `zt_handshakes_failed_total`, `zt_files_received_total`, `zt_peer_transfers_total`, `zt_voquic_*`, …) and `GET /healthz` a JSON liveness answer.
* **Audit** events cover start and stop, session open and close, failed handshakes, trust events, refused services, file transfers (with SHA-384), device-to-device transfers, rooms and calls (metadata only), terminations, approvals and revocations.
* **Verify** both audit chains regularly with `lwgateway verify-audit`. Ship the logs to write-once storage for retention.
* **Queues.** `lwgateway queue status|tail|send|echo` on the gateway, `lwclient queue run|send|tail|status` on devices. `/metrics` adds `zt_queue_*` (stored, duplicates, gaps, undurable records, sessions). Journals live in `queue/c2s` and `queue/s2c`; include them in backups and keep them on encrypted disks. Alert on `zt_queue_c2s_gaps_total`. See [QUEUES.md](QUEUES.md).
* **Aeron event stream.** With `[aeron] enabled = true` (gateway built with `--features aeron`), every audit record is also published over Aeron UDP or IPC to systems behind the gateway, in order and within microseconds. `/metrics` adds `zt_aeron_*` (link and subscriber state, published, pending, dropped, replayed, and enqueue-to-Aeron latency quantiles over the last interval); the gateway log carries one latency line per `stats_interval_secs`. `lwgateway aeron-tail -c server.toml --latency` shows the end-to-end latency per interval. See [AERON.md](AERON.md).

## Backup, restore, upgrade and support

| Task | How |
|---|---|
| Backup | Console *Maintenance → Back up now*, or `lwgateway backup -c server.toml -o gw.lwbackup [--include-incoming]` (passphrase from `ZT_BACKUP_PASSPHRASE` or prompted, min 12 characters). Contains configuration, gateway identity (still passphrase-encrypted), TLS certificate and key, device registry, audit key and both audit logs; AES-256-GCM in authenticated 1 MiB chunks, key from PBKDF2-HMAC-SHA-384. The DPAPI-sealed service passphrase is not included (it only works on the machine that sealed it). |
| Restore | *Maintenance → Restore a backup*, or `lwgateway restore --from gw.lwbackup --dir <new empty folder>`. Every file is checked against the SHA-384 manifest; a wrong passphrase, tampering or truncation is refused. Then `lwgateway check`, and reinstall the service. Devices keep working because the gateway identity and certificate are restored. |
| Upgrade | Back up, stop the service, install the new version, run `lwgateway migrate-config -c server.toml` (keeps `server.toml.<time>.bak`), `lwgateway check`, start. On Linux, `install.sh` does all of this. Clients: install the new app; `lwclient migrate-config` for command-line installs. |
| Damaged registry | Every registry write keeps the previous version as `clients.json.prev`; the error message names it. |
| Support | Console *Maintenance → Create support bundle*, `lwgateway support-bundle -c server.toml -o gw.zip`, or on a device `lwclient support-bundle -c client.toml -o pc.zip`. Bundles hold configuration, health, status, counts and recent logs; never keys, passphrases, device identities, audit contents or files. |

State files (configuration, registry, capsules, status, certificates) are written atomically (temporary file, flush, rename), so a crash or power loss never leaves a half-written file.

## Lifecycle tasks

| Task | How |
|---|---|
| Enroll a client (website) | Person signs up and confirms the code → Console *Sign-ups → Approve* or `lwgateway portal approve` → person downloads the client → *Enrol with a key* or `lwclient enrol-key` |
| Enroll a client (files) | Client app wizard, or `lwclient init`; then console *Enrollment* or `lwgateway approve`; then *Import capsule* or `lwclient import` |
| Replace a computer | Revoke the old device; approve the person again in *Sign-ups* (new key) or approve a new request. Each computer has its own TPM key |
| Send a notice | Console *Notices* or `lwgateway notify`; follow delivery and confirmations there or with `lwgateway messages` |
| Add a LAN address | Console *Configuration → Addresses* or `lwgateway addresses --local …`; then re-approve devices that should get it |
| Renew a client | Approve its existing enrollment request again before expiry, and send the new capsule |
| Revoke a client | Console *Clients* or *Live sessions*, or `lwgateway revoke --peer-id ...`; new streams fail at once and open sessions close within one heartbeat |
| Rotate the gateway TLS certificate | Replace `tls/server.crt` and `tls/server.key`, restart, and re-issue capsules (they pin the certificate) |
| Rotate the gateway identity | Create a new gateway directory, re-approve clients, and move clients over gradually |
| Change policy | Edit `server.toml` and restart; registry changes need no restart |
| Back up | `lwgateway backup` or Console *Maintenance* (see above); schedule it and keep copies off the host |
