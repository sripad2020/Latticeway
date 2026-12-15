# TPM key attestation: engineering notes

Status: **not implemented in the product yet.** Devices prove possession of a TPM-held key on every connection, but the gateway does not yet verify that the key was generated in a genuine TPM. These notes record what was established on real hardware (Intel PTT, Tiger Lake, TPM 2.0, Windows 11) so the work can continue.

## Verified on hardware, without administrator rights

| Step | How | Result |
|---|---|---|
| EK public key | `NCryptGetProperty(provider, "PCP_EKPUB")` | `BCRYPT_RSAKEY_BLOB`, RSA-2048, exponent 65537 (also `PCP_ECC_EKPUB`: P-384 full-curve blob) |
| EK certificate | `PCP_EKCERT` / `PCP_EKNVCERT` / `PCP_RSA_EKCERT` return an **HCERTSTORE handle** (8 bytes); enumerate with `CertEnumCertificatesInStore` | 897-byte certificate, issuer `CN=CSME TGL PTT 01SVN`, OID 2.23.133.8.1; contains the EK modulus |
| Intermediates | `PCP_INTERMEDIATE_CA_EKCERT` (HCERTSTORE) | 3 certificates (640, 708, 631 bytes) |
| AIK | `NCryptCreatePersistedKey(RSA)`, `PCP_KEY_USAGE_POLICY = NCRYPT_PCP_IDENTITY_KEY (8)`, `PCP_RSA_SCHEME_HASH_ALG = 0x000B` as **u32** (TPM_ALG_SHA256), `PCP_TPM12_IDBINDING = nonce` before finalize | restricted signing key, RSASSA-**SHA256**. Without the hash setting Windows uses SHA-1. A string value or `PCP_RSA_SCHEME` makes creation fail. |
| AIK public and name | `PCP_TPM12_IDBINDING` starts with the AIK `TPM2B_PUBLIC`; `PCP_TPM2BNAME` = `0x000B ‖ SHA-256(TPMT_PUBLIC)` | computed name matches |
| Key attestation | `NCryptCreateClaim(deviceKey, aik, NCRYPT_CLAIM_SUBJECT_ONLY (2), [NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE], …)` | `KAST` header (28 bytes; offset of the inner blob at byte 12) → `KADS` blob: header 24 bytes (magic, platform 2, header size, cbAttest, cbSignature, cbKeyBlob), then `TPMS_ATTEST` (magic `ff544347`, type `0x8017` certify, extraData = nonce, certified name = device key name), then the raw RSA signature (256 bytes, PKCS#1 v1.5 SHA-256, **verifies with aws-lc-rs**), then a `PCPM` key blob that contains the device key `TPM2B_PUBLIC` (attributes `0x00040472`: fixedTPM, fixedParent, sensitiveDataOrigin, sign) whose X coordinate equals the exported public key. |
| Wrong claim type | `NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT (3)` | signed by a Windows-internal ECC key, **not** the given AIK; do not use |

## Not working yet: credential activation (AIK ↔ EK binding)

`NCryptSetProperty(aik, "PCP_TPM12_IDACTIVATION", blob)` is accepted; `NCryptGetProperty(aik, "PCP_TPM12_IDACTIVATION")` returns `0x80280084` (TPM_RC_VALUE) from a standard-user process.

* Blob tried: `TPM2B_ID_OBJECT ‖ TPM2B_ENCRYPTED_SECRET`, both size-prefixed (same as go-attestation). Without the outer size on the ID object Windows itself refuses the blob (`0x80090027`), so the layout is parsed.
* MakeCredential as in TPM 2.0 Part 1 §24 / go-tpm `credactivation`: seed (16 and 32 bytes tried), RSA-OAEP to `PCP_EKPUB` with label `"IDENTITY\0"` (SHA-256, SHA-1, SHA-384 tried), symmetric key `KDFa(SHA-256, seed, "STORAGE", aikName, -, 128)`, AES-128-CFB (zero IV) over `TPM2B_DIGEST(secret)`, HMAC key `KDFa(seed, "INTEGRITY", -, -, 256)`, HMAC over `encIdentity ‖ aikName`.
* Evidence that activation needs administrator or SYSTEM: smallstep/go-attestation PR #14 reports activation succeeding as SYSTEM and failing with exactly `0x80280084` for a non-admin user; rotk-launcher PR #53 had to elevate its launcher for activation. **Not yet confirmed here with an elevated run.**

## Proposed design (pending decision)

A small Windows service installed by the client installer (runs as SYSTEM): it owns the machine's AIK, answers the gateway's activation challenge and produces key attestations for the user's device key, so staff need no administrator rights. Gateway side: verify the EK certificate chain against configured TPM vendor roots (Microsoft's TrustedTpm.cab bundle), check the EK certificate's key equals the EK public, issue the credential challenge, verify the KADS certify signature with the AIK, the certified name, the device key attributes and public key. Policy `security.tpm_attestation = "required" | "audit" | "off"`.

Exploration programs used to establish the above were removed from the tree after these notes were written.
