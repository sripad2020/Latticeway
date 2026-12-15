# Latticeway Gateway on Linux

For data centres that run gateways on hardened Linux. The gateway is the same program as on Windows. The Gateway Console GUI is Windows-only, but it can open a Linux gateway's folder over a share, and every task is also available from the `lwgateway` command line.

## Supported systems

These systemd distributions on x86_64: RHEL / Rocky / Alma 8+, Ubuntu 22.04+, Debian 12+, SLES 15+. One UDP port is required (default 7443).

## Build the binary (on a Linux build host)

```bash
# prerequisites: Rust 1.89+, a C compiler, cmake  (e.g. dnf install gcc cmake / apt install build-essential cmake)
cargo build --release -p zt-server
cp target/release/lwgateway packaging/linux/
```

## Install

```bash
cd packaging/linux
sudo ./install.sh --name gw-1.bank.example --public-addr gw-1.bank.example:7443
```

The installer:

* creates the `lwgateway` system user, `/opt/latticeway` (program) and `/var/lib/latticeway/gw` (state);
* asks for the key passphrase and stores it in `/etc/latticeway/gateway.env` (root only, mode 0600);
* initialises the gateway on first install, installs the hardened `lwgateway.service`, starts it and runs a health check.

The service runs with no capabilities, a read-only system, and write access only to `/var/lib/latticeway`. Its system calls are filtered.

Open the port: `firewall-cmd --permanent --add-port=7443/udp && firewall-cmd --reload` (or `ufw allow 7443/udp`).

## Operate

| Task | Command (as root) |
|---|---|
| Status / live sessions | `sudo -u lwgateway /opt/latticeway/lwgateway status -c /var/lib/latticeway/gw/server.toml` |
| Health (for monitoring) | `… lwgateway health -c …/server.toml` (exit 0 ok, 1 warning, 2 critical) |
| Prometheus | set `[ops] metrics_listen = "127.0.0.1:9478"`, restart, scrape `/metrics`; `/healthz` for load balancers on the host |
| Enroll a device | `… lwgateway approve -c …/server.toml --request req.json --services ztop,voquic --out capsule.json` |
| Revoke | `… lwgateway revoke -c …/server.toml --peer-id zt1…` |
| Verify audit | `… lwgateway verify-audit -c …/server.toml` |
| Backup | `ZT_BACKUP_PASSPHRASE=… lwgateway backup -c …/server.toml -o /backup/gw-$(date +%F).lwbackup` |
| Restore (new host) | `lwgateway restore --from gw.lwbackup --dir /var/lib/latticeway/gw`, then `install.sh` (it keeps the restored state) |
| Support bundle | `… lwgateway support-bundle -c …/server.toml -o /tmp/gw-support.zip` |
| Logs | `/var/lib/latticeway/gw/gateway.log` (rotated by size, `[ops]`), and `journalctl -u lwgateway` |

## Upgrade

Copy the new `lwgateway` next to `install.sh` and run `sudo ./install.sh` again. It stops the service, replaces the binary, and migrates `server.toml` (the original is kept as `server.toml.<time>.bak`). Then it starts the service and runs a health check. Take a backup first.
