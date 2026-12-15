# Latticeway Gateway: Server package

For the IT / security team that runs the gateway. The full guide is `README.md` in the source tree; this page is the short version.

## Contents

| File | What it is |
|---|---|
| `Latticeway Gateway Console_0.1.0_x64-setup.exe` / `.msi` | Administrator GUI: create the gateway, install it as a Windows service, enroll devices, **sign-ups** from the enrolment website, **notices**, live sessions, revoke, audit log, settings and addresses, maintenance (health, backup, restore, support bundle, upgrade) |
| `lwgateway.exe` | Gateway command line (also what the Windows service runs, including the enrolment website) |
| `server.ps1` | One-shot demo gateway (do not use in production) |

## Install

1. Run the Console setup on the gateway host (a DMZ server reachable on one UDP port).
2. *Create a new gateway*: name, **listen** `0.0.0.0:7443`, **public address** `gw.yourbank.example:7443` (what staff devices will dial; use a DNS name), passphrase.
3. *Gateway service* → *Install service* (run the Console as Administrator).
4. Network: allow **UDP 7443** inbound on the host firewall, forward **UDP** 7443 on the perimeter NAT to this host, publish the DNS name.
5. *Configuration → Addresses devices use*: add the gateway's **LAN address** (for example `10.20.0.15:7443`). Devices try it and the internet address together, so the same installation works in the office and at home.

Command line instead of the Console:

```powershell
$env:ZT_KEY_PASSPHRASE = '...'
lwgateway init --dir C:\zt\gw --name gw-1.yourbank.example --listen 0.0.0.0:7443 --public-addr gw.yourbank.example:7443
lwgateway service install -c C:\zt\gw\server.toml
lwgateway service start
New-NetFirewallRule -DisplayName "Latticeway Gateway" -Direction Inbound -Protocol UDP -LocalPort 7443 -Action Allow
```

## Enrolment website (optional)

Staff sign up themselves; you only approve. In `server.toml`:

```toml
[portal]
enabled = true
listen = "0.0.0.0:8443"
public_url = "https://enrol.yourorg.example:8443"
organisation = "Your Organisation"
allowed_email_domains = ["yourorg.example"]

[portal.mail]
mode = "smtp"
smtp_host = "smtp.yourorg.example"
from = "Latticeway <no-reply@yourorg.example>"
smtp_user = "latticeway"          # password in the ZT_SMTP_PASSWORD environment variable
```

Put your CA certificate and key in `portal\portal.crt` / `portal.key` (lab: `lwgateway portal init-cert -c server.toml --name enrol.yourorg.example`), copy the client installer to `portal\Latticeway-Client-setup.exe`, allow **TCP 8443**, restart.

Then: a person signs up and confirms the emailed code → Console *Sign-ups* → **Approve** (pick services) → they download the client and enrol **one** computer with the one-time key on their page. `lwgateway portal list / approve <email> / reject <email>` do the same.

## Enroll a staff device by file

Console → *Enrollment*: open the request the user sent, check that it has a **TPM device key**, **confirm the device peer ID with the user by phone**, tick the services, save the capsule and send it back.

| Service | Grants |
|---|---|
| File transfer (`ztop`) | files to the bank, and files to/from colleagues' devices (end-to-end, recipient accepts) |
| Calls (`voquic`) | rooms with voice calls, chat and file sharing between devices |
| Messages (`messages`) | end-to-end encrypted messages between people (notices from you reach every device regardless) |

`lwgateway approve -c server.toml --request req.json --services ztop,voquic,messages -o capsule.json` does the same.

**Hardware binding.** Every device keeps its key in its TPM 2.0 chip and proves it on every connection; a copied profile cannot connect. Devices enrolled by an earlier version must enrol again (or set `[security] require_device_key = false` while you migrate).

## Day to day

* *Live sessions* / `lwgateway status`: who is connected, from which IP (LAN or internet), with which device key, trust score, rooms and calls in progress.
* *Notices* / `lwgateway notify -c server.toml --title … --body … [--to dev1,dev2] [--severity warning] [--require-ack]`: signed notices to every device or chosen ones; delivered at once or when they connect; delivery and confirmations per device (`lwgateway messages`).
* *Clients* → Revoke / `lwgateway revoke --peer-id zt1…`: the device is cut off on its next request and removed from every room immediately.
* *Audit log* / `lwgateway verify-audit`: hash-chained record of sessions, files, device-to-device transfers, rooms and calls (metadata only), and of every admin action.
* Policy lives in `server.toml` (*Settings* shows it): `[ztop]` file types, size, `peer_transfers`; `[voquic]` limits; `[ops]` logging and metrics; `[trust]` thresholds. Restart the service after editing.

## Health, backup, support, upgrade

| Task | Console | Command line |
|---|---|---|
| Health (for monitoring) | *Maintenance* | `lwgateway health -c server.toml` (exit 0 ok, 1 warning, 2 critical) |
| Metrics | — | `[ops] metrics_listen = "127.0.0.1:9478"`, then `/metrics` (Prometheus) and `/healthz` |
| Encrypted backup | *Maintenance → Back up now* | `lwgateway backup -c server.toml -o gw.lwbackup` |
| Restore (new machine) | *Maintenance → Restore* | `lwgateway restore --from gw.lwbackup --dir C:\zt\gw-restored` |
| Support bundle | *Maintenance → Create support bundle* | `lwgateway support-bundle -c server.toml -o gw-support.zip` |
| Upgrade | install the new version, then *Maintenance → Update configuration* if shown | `lwgateway migrate-config -c server.toml` |

Logs: `gateway.log` next to `server.toml`, rotated by size.

## Try it on one PC

```powershell
powershell -ExecutionPolicy Bypass -File server.ps1 -Reset
```

Then run `client.ps1` from the client package in another window. For other PCs: `server.ps1 -Reset -Listen 0.0.0.0:7443 -PublicAddr <public IP or name>:7443 -LocalAddr <this PC's LAN IP>:7443 -Exchange \\share\lw-exchange`.

With the enrolment website: `server.ps1 -Reset -Portal`, open `https://127.0.0.1:8443`, sign up with an `@example.org` address (the code is in `C:\lw-demo\gw\portal\outbox`), approve with `lwgateway portal approve`, then `client.ps1 -Name dana -EnrolKey <key>`. On a PC without TPM add `-AllowLabKeys` here and `-LabKeys` to `client.ps1`.
