# Latticeway 1.0.0 release notes

Latticeway is the new name of the product previously developed as "ZeroTrust". "Zero trust" is the name of a whole security category and cannot identify one product; everything a customer sees now carries the Latticeway name.

## Products

| Package | Contents |
|---|---|
| Latticeway Gateway | `lwgateway` (gateway, Windows service, enrolment website, command line), **Latticeway Gateway Console** (administrator GUI), Linux systemd package |
| Latticeway Client | **Latticeway Client** (staff GUI), `lwclient` (command line) |
| Latticeway SDK | C library `latticeway.dll` / `latticeway.h` (functions keep the `zt_` prefix), Python package `latticeway` |

## Capabilities in 1.0.0

* **Secure files**: to the organisation with signed receipts (ZTOP), and device to device, end-to-end encrypted, accepted by the recipient (ZTOP Direct).
* **Calls and chat** (VoQUIC): group and private calls, chat, files; end-to-end encrypted; resilient on poor networks.
* **Messages and notices**: gateway-signed notices with delivery and read confirmation; end-to-end encrypted messages between people with offline delivery and signed receipts.
* **Enrolment website**: work-email sign-up, emailed code, administrator approval, client download, one-time enrolment key for one computer.
* **Hardware-bound devices**: device key in the TPM 2.0, proven on every connection.
* **Office and internet**: capsules carry LAN and internet addresses; devices use whichever answers first.
* **Zero-trust core**: hybrid post-quantum cryptography (ML-KEM-1024 + X25519, ML-DSA-87 + Ed25519, AES-256-GCM, SHA-384; TLS 1.3 X25519MLKEM768), per-request authorisation, trust score, instant revocation, HMAC-chained audit log.
* **Operations**: health checks with monitoring exit codes, Prometheus metrics, rotating logs, encrypted backup and restore, support bundles without secrets, configuration migration, Windows service and Linux systemd.

## Compliance artefacts

* `SBOM.cdx.json`: CycloneDX 1.5 software bill of materials (369 third-party packages).
* `THIRD-PARTY-NOTICES.md`: package, version, licence and source of every third-party component. All permissive except six MPL-2.0 packages used unmodified; no GPL or LGPL.

## Upgrading from the earlier "ZeroTrust" builds

| What | Change | Action |
|---|---|---|
| Command line | `ztgateway` → `lwgateway`, `ztclient` → `lwclient` | update scripts and scheduled tasks |
| Windows service | `ZeroTrustGateway` → `LatticewayGateway` | before installing 1.0.0: `ztgateway service stop` and `ztgateway service uninstall` with the old program (or `sc.exe delete ZeroTrustGateway`); then `lwgateway service install -c server.toml` |
| Linux | `/opt/zerotrust`, `/var/lib/zerotrust`, `/etc/zerotrust`, user and unit `ztgateway` → `latticeway` paths, `lwgateway` user and unit | stop and disable `ztgateway`, move `/var/lib/zerotrust/gw` to `/var/lib/latticeway/gw` and `/etc/zerotrust/gateway.env` to `/etc/latticeway/gateway.env`, run the new `install.sh` |
| Client profile folder | `%APPDATA%\ZeroTrust\Client` → `%APPDATA%\Latticeway\Client` | none: an existing profile in the old folder is used automatically |
| Backups | default extension `.ztbackup` → `.lwbackup` | none: old backups restore unchanged (the format is the same) |
| Python | `import zerotrust` → `import latticeway` | update imports; install the new wheel |
| C | `zerotrust.h` / `zerotrust.dll` → `latticeway.h` / `latticeway.dll` | update the include and link names; functions are unchanged |
| Devices enrolled before hardware binding | refused while `security.require_device_key = true` | enrol them again (website or request file), or set it to `false` during the migration |
| Data | gateway identity, certificates, registry, audit logs, capsules, peer ids (`zt1…`) and enrolment keys (`ztenrol1:`) are unchanged | none |

## Known limitations

* TPM key attestation (proving the device key is in a genuine TPM, via the EK certificate chain and credential activation) is not yet in the product; see `docs/TPM-ATTESTATION-NOTES.md`.
* Hardware-bound device keys are supported on Windows only.
* The Linux gateway binary must be built on a Linux build host.

## Before selling (vendor actions)

* Sign the installers and binaries with the vendor's code-signing certificate.
* Decide the product licence: the source manifests still declare `Apache-2.0`, an open-source licence. Replace it and add an end-user licence agreement if Latticeway is sold under proprietary terms.
* Independent cryptographic review and penetration test; FIPS 140-3 validated build where required.
* Run `cargo audit` (RustSec advisory database) in the release pipeline.
* Trademark search for "Latticeway" in the target markets before registering domains or printing material.
