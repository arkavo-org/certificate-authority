# certificate-authority (`arkavo-ca`)

Arkavo MTC is Arkavo's experimental post-quantum certificate authority for Merkle Tree Certificates (MTC), as specified in draft-ietf-plants-merkle-tree-certs-09 from the IETF [PLANTS (PKI, Logs, And Tree Signatures) working group](https://datatracker.ietf.org/wg/plants/about/), using ML-DSA signatures and post-quantum TLS 1.3 (X25519MLKEM768 and MLKEM1024). This repository holds the CA and its issuance log (arkavo-ca) and the mtc and mtc-rustls Rust crates. The ACME front end is in [registration-authority](https://github.com/arkavo-org/registration-authority), and the log mirror and cosigner (activity-mtcd) is in [activity](https://github.com/arkavo-org/activity). It is not a browser-trusted root: relying parties trust an Arkavo bundle distributed out of band, and v0 does not claim compliance with the [Chrome Quantum-resistant Root Program (CQRP)](https://googlechrome.github.io/chromerootprogram/cqrp/policy/).

MTC-only post-quantum Certificate Authority workspace implementing [`draft-ietf-plants-merkle-tree-certs-09`](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09) (PLANTS-09), [`draft-ietf-tls-trust-anchor-ids-08`](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08) (TAI-08), [`c2sp.org/mtc-tlog@v0.2.0`](https://c2sp.org/mtc-tlog@v0.2.0), [`tlog-tiles@v1.0.0`](https://c2sp.org/tlog-tiles@v1.0.0), [`tlog-witness@v1.1.0`](https://c2sp.org/tlog-witness@v1.1.0), [`tlog-mirror@v0.1.0`](https://c2sp.org/tlog-mirror@v0.1.0), [`RFC 9881`](https://www.rfc-editor.org/rfc/rfc9881.html) (ML-DSA in X.509), [`RFC 9925`](https://www.rfc-editor.org/rfc/rfc9925.html) (unsigned CA certificates), and [`RFC 9964`](https://www.rfc-editor.org/rfc/rfc9964.html) (ML-DSA in COSE).

`arkavo-ca` sequences the authoritative SHA-256 issuance log, independently enforces issuance policy and CSR proof of possession, pushes checkpoints and entry packages to an append-only `tlog-mirror` (`activity-mtcd`), allocates periodic landmarks, publishes authenticated `mtc-tlog@v0.2.0` `/landmarks` documents, and assembles both standalone and landmark-relative Merkle Tree Certificates (MTCs).

## Workspace Crates

| Crate | Path | Responsibility |
|---|---|---|
| `arkavo-ca-api` | `crates/ca-api` | RA–CA wire contract (`/v1/issue`, `/v1/issue/status`), ML-DSA-87 `COSE_Sign1` request and `/landmarks` envelopes, replay guard, PKCS#8 seed-only ML-DSA keys, and PQ-only TLS 1.3 helpers (`X25519MLKEM768` / `MLKEM1024`). |
| `mtc` | `crates/mtc` | Pure-Rust PLANTS-09 encoding/decoding (`MtcLogEntry`, `TbsCertificateLogEntry`, `MtcProof`, `SubscriberCertificate`, RFC 9925 `CaCertificate`, `TrustAnchorId`), `mtc-tlog@v0.2.0` `/landmarks` grammar, and landmark subtree helpers. |
| `mtc-rustls` | `crates/mtc-rustls` | Relying-party `rustls::client::danger::ServerCertVerifier` (`MtcServerVerifier`): unsigned CA trust bundles (`bundle.json` and ML-DSA-87 `COSE_Sign1` `bundle.cose`), PLANTS-09 §7.2 verification (including step-11 trusted-subtree no-fallback), PLANTS-09 §7.4 `verify_subtree_consistency_proof` landmark verification, and §7.5 `revoked_ranges`. |
| `arkavo-ca` | `crates/arkavo-ca` | Authoritative issuance log (`IssuanceLog`), crash-safe SQLite index (`Store`), configurable Trust Anchor IDs (`CaIdentity`), independent multi-RA issuance policy, pluggable role-bound `Signer` backends (`software`, `pkcs11`, `kms-envelope`), `tlog-mirror` publisher, periodic landmark allocator, TOML config, `/healthz`/`/readyz`/`/metrics` admin listener, and graceful `SIGTERM`/`SIGINT` drain. |
| `arkavo-mtc-ctl` | `crates/arkavo-mtc-ctl` | Production and Marketplace first-boot bootstrap and key-ceremony CLI (`init-internal-pki`, `issue-service-cert`, `keygen`, `seal-key`, `verify-wiring`). |
| `mtc-testbed` | `crates/mtc-testbed` | Cross-repo end-to-end acceptance suite orchestrating `arkavo-mtc-ctl`, `activity-mtcd`, `arkavo-ca`, `arkavo-ra`, `instant-acme`, and `mtc-rustls`. |

## Key-Separation & Repository Boundaries

`registration-authority` (`arkavo-ra`), `certificate-authority` (`arkavo-ca`), and `activity/mtc` (`activity-mtcd`) are strictly privilege-separated:

- **What `arkavo-ca` owns:**
  - Role-bound non-exporting `Signer` handles (`SignerRole::CaCosigner` ML-DSA-44 for checkpoints/subtrees; optional `SignerRole::LogOperator` ML-DSA-87 for `COSE_Sign1` trust bundles and `/landmarks` publication).
  - Authoritative SHA-256 issuance log (`size`, `checkpoint`, `coverage.log`, `landmarks.log`, `tile/...`, `writer.lock`) and SQLite WAL index (`issuances`, `append_intent`, `mirror_state`, `replay_guard`, mode `0600`).
  - Independent issuance policy enforcement and pre-issuance `TBSCertificateLogEntry` linting.
  - Startup verification that all configured SPKIs (`ca-cosigner`, `mirror`, `restricted-leaf`, `public-leaf`, `ra-client`, optional `bundle-signer`, `client-auth-root`, `mirror-root`) are pairwise distinct and blocked from subscriber CSR issuance.
- **What `arkavo-ca` never sees or holds:**
  - Zero ACME accounts, orders, authorizations, challenge tokens, or key authorizations.
  - Zero mirror private keys (holds only `--mirror-spki`, a public ML-DSA-44 SPKI).
  - Zero legacy conventional X.509 issuance, OCSP, or CRL signing surfaces (`MTC-only`).

## Service Endpoints

### Restricted mTLS API (`--restricted-listen`, default `127.0.0.1:8445`)

Requires PQ TLS 1.3 mutual authentication chaining exclusively to `--client-auth-root`, plus a canonical tagged ML-DSA-87 `COSE_Sign1` body (`Content-Type: application/cose; cose-type="cose-sign1"`) bound to `aud`, `op`, `iat`/`exp`, and a replay-guarded `(kid, jti)`:

| Method | Path | Behavior |
|---|---|---|
| `POST` | `/v1/issue` | Enforces independent CA policy, reserves durable `append_intent`, appends `TBSCertificateLogEntry` to issuance log 1 (`serial = (1 << 48) \| index`), and returns `202 Accepted` (`state: "logged"`). Idempotent per `(client_kid, request_id)`; body mismatch returns `409 Conflict`. Policy refusals return synchronous `403 Forbidden` (`application/problem+json`) without logging. |
| `POST` | `/v1/issue/status` | Returns client-scoped issuance state (`logged` or `issued`), `serial`, `not_before`, `not_after`, standalone `certificate_pem` once mirror-cosigned, and `landmark_certificate_pem` (`None` prior to landmark allocation or if expired before receiving a landmark; `Some(pem)` once covered by an allocated cosigned landmark). |

### Public Trust & Landmark Serving (`--public-listen` or Decoupled Export/Push)

For production deployments, **disable the in-process public listener** (`--disable-public-listen` / `disable_public_listen = true`) and export or push the self-authenticating trust artifacts out of CA Core (`--trust-export-dir` or `--trust-publish-url` + `--trust-publish-root`) to an external mirror, object-storage bucket, or CDN pipeline so CA Core requires **zero internet ingress** and zero unauthenticated HTTP parsing inside the signing process. Exported/pushed artifacts: `bundle.json`, `bundle.cose`, `mtc-ca.pem`, `landmarks`, and `landmarks.cose`.

When `--public-listen` (default `127.0.0.1:8443`) is enabled for dev/test or private loopback serving, it runs on an isolated Tokio runtime so public traffic cannot starve restricted issuance:

| Method | Path | Content |
|---|---|---|
| `GET` | `/trust` | JSON index of public trust and landmark URLs. |
| `GET` | `/trust/bundle.json` | Version-1 MTC trust bundle (`ca_certificate_pem`, cosigners, quorum policy, PLANTS-09 §7.5 `revoked_ranges`). |
| `GET` | `/trust/bundle.cose` | ML-DSA-87 `COSE_Sign1`-signed trust bundle (external AAD `arkavo-mtc-trust-bundle-v1`, monotonic `sequence`, `issued_at`/`expires_at`). Returns `404` when `--bundle-signer` is not configured. |
| `GET` | `/trust/ca.pem` | RFC 9925 unsigned MTC CA certificate (`id-alg-unsigned`, zero-length `signatureValue`). Also served at `/trust/mtc-ca-1001.pem` when using the default `32473.1001` dev identity. |
| `GET` | `/trust/landmarks` | Live `c2sp.org/mtc-tlog@v0.2.0` `/landmarks` document (`text/plain; charset=utf-8`). |
| `GET` | `/trust/landmarks.cose` | ML-DSA-87 `COSE_Sign1` envelope over exact `mtc-tlog` bytes (protected `content_type = "text/plain"`, external AAD `arkavo-mtc-landmarks-v1\n` \|\| `log_origin`). Returns `404` when `--bundle-signer` is not configured. |
| `GET` | `/mtc/ca/<ca-id>/<log-number>/landmarks` | Alias serving the live `mtc-tlog@v0.2.0` `/landmarks` document at the canonical log path derived from `--ca-trust-anchor-id` and `--log-number`. |

### Optional Admin / Observability Listener (`--admin-listen`, default disabled)

Plain HTTP/1.1 loopback/admin listener for Kubernetes probes, NLB health checks, and Prometheus scrapers:

| Method | Path | Content |
|---|---|---|
| `GET` | `/healthz` | Process liveness (`200 OK`). |
| `GET` | `/readyz` | Verifies SQLite, log health, and optional `--max-mirror-lag` threshold (`200 OK` / `503 Service Unavailable`). |
| `GET` | `/metrics` | Prometheus text exposition (`ca_policy_rejected_total`, `ca_envelope_rejected_total`, `mirror_rejected_total`, `ca_issuance_logged_age_seconds`, `ca_log_size`, `ca_mirror_cosigned_size`, `ca_active_landmarks`, `ca_latest_landmark`). |

### Mirror & Landmark Publication (`--mirror-url` + `--mirror-root`)

When configured, `arkavo-ca` pushes over PQ-TLS HTTP/1.1 to the serving mirror (`activity-mtcd`):

- `POST /mtc/mirror/add-checkpoint` — CA-signed checkpoint note + consistency proof (`tlog-mirror@v0.1.0`).
- `POST /mtc/mirror/add-entries` — Entry packages + subtree consistency proofs; verifies the returned mirror checkpoint cosignature and records `mirror_cosigned_size`.
- `POST /mtc/mirror/sign-subtree` — Mirror-only reference checkpoint + covering half consistency proofs (`tlog-witness@v1.1.0`); verifies ML-DSA-44 subtree signatures (`timestamp = 0`) before assembling standalone MTCs.
- `POST /mtc/mirror/landmarks` — Authenticated ML-DSA-87 `COSE_Sign1` (`arkavo_ca_api::sign_landmarks_with`) over the exact `mtc-tlog@v0.2.0` `/landmarks` bytes whenever a new landmark is allocated.

## Issuance Policy & DCV Allowlist

Before any log append, `arkavo-ca` enforces all checks fail-closed:

- **Profile & key separation:** Only `mtc-tls-server` is accepted; CSR SPKI must be a canonical pure ML-DSA-44/65/87 key (parameters absent, empty context) that verifies CSR proof of possession and does not match any blocked infrastructure SPKI.
- **Identifiers, namespace & CAA gate:** Exact match between CSR `SubjectAltName` (`dNSName` only, no duplicates, max 100) and request identifiers; lowercase LDH DNS names strictly below the RA client suffix (`--ra-namespace-suffix`, default `.test`). `.test` names never consult CAA. Any other name is refused with `caa-unsupported` unless `--caa-issuer-domain` is set; then it is issued only if an RFC 8659 CAA tree climb (CNAME-aware) is empty or has an `issue` property naming that issuer domain, and is refused with `caa-forbidden` (other issuer, unknown critical tag) or `caa-lookup-failed` (timeout, `SERVFAIL`, malformed or truncated reply). CAA is resolved before the issuer lock is taken. Default configuration behaves exactly as before.
- **DCV method allowlist & freshness:** Strict lowercase allowlist defaulting to `http-01`, `dns-01`, and `tls-alpn-01` (configurable via `--allow-dcv-method`); rejects empty, uppercase, padded, or unknown methods. Enforces `now - 3600 <= validated_at <= now + 60`.
- **Validity window:** Inclusive 1-hour to 7-day (`604_799` s) bounds without silent clamping. A hint past the CA anchor's `notAfter` is rejected; the default 7 days ends no later than the anchor.
- **Pre-issuance lint & flat hierarchy:** Rejects `BasicConstraints(cA=TRUE)` and `KeyUsage(keyCertSign | cRLSign)` on CSRs; enforces the 5-extension ARI-ready subscriber profile (`SAN`, `KeyUsage(digitalSignature)`, `EKU(serverAuth)`, `CertificatePolicies(2.23.140.1.2.1)`, `AuthorityKeyIdentifier(keyIdentifier = ca_id)`).

## Landmarks & Relying-Party Verification

- **Allocation (`PLANTS-09` §§6.4.1–6.4.2, `CQRP` §2.6.2):** Allocates landmarks on a configurable cadence (`--landmark-interval-secs`, default `3600`) up to the latest mirror-cosigned tree size and persists them atomically in `landmarks.log`. Skips duplicate tree sizes when idle, enforces `expiry = max(now + max_cert_lifetime, max_not_after_in_prefix, prev_landmark.expiry)`, and enforces the 220 active / rolling 7-day landmark cap.
- **Landmark-relative MTC assembly (`PLANTS-09` §6.4.4):** Assembles zero-cosignature landmark-relative MTCs against the lowest covering landmark's unique `split_interval` half and caches them in SQLite (`StatusResponse.landmark_certificate_pem`). Issuances that expire before a covering landmark is allocated transition from `pending` to `expired` so they never remain indefinitely pending.
- **Relying-party verification (`mtc-rustls`, `PLANTS-09` §§7.2, 7.4):** `MtcServerVerifier` accepts trusted landmark subtrees ONLY after verifying the reference checkpoint's cosigner quorum and running `tlog_core::verify_subtree_consistency_proof` on every derived subtree (either dynamically via `with_verified_landmarks` / `verify_subtree_proof` or on bundle load via `trusted_landmark_sets`). During TLS verification (§7.2 step 11), a hash mismatch against a matching trusted subtree fails closed immediately without falling back to standalone cosignatures.

## Hardening Controls

- `#![forbid(unsafe_code)]`, `clippy::all = "deny"`, and no `unwrap`/`expect`/`panic` in production code.
- PQ-only TLS 1.3 (`X25519MLKEM768` / `MLKEM1024`, ML-DSA-44/65/87 `CertificateVerify`), HTTP/1.1-only with bounded headers, body limits, concurrent connection semaphores, handshake/header/request timeouts, and load shedding. Every connection is closed after 5 minutes. The public listener allows 128 connections, 16 per IPv4 address or IPv6 /64, and 2 once half of the 128 are in use. Behind a proxy that hides client addresses, all clients share one address's limit.
- **Signer production guards:** `SignerBackend::Software` is refused for any namespace outside `.test` unless `--allow-software-signer-in-production` is explicitly configured (mirroring `--allow-documentation-pen`). Note that `kms-envelope` implements **KMS-wrapped in-memory software signing** (the ML-DSA key is decrypted into zeroized CA process memory on startup for local signing—it is **not** remote HSM signing); use `pkcs11` for non-exportable hardware signing. Outside `.test`, and in `.test` when a helper command, a PKCS#11 module or AWS is configured, the CA refuses a TOML config file that is a symlink, group/world-writable, or owned by the unprivileged CA user. `kms_command` and `[hwm_command]` programs must meet the same rule; for all of them, every directory above the file also fails closed if group/world-writable or owned by the unprivileged CA user (a sticky directory such as `/tmp` is accepted further up, and OS-managed symlinked parents such as merged-`/usr` `/bin -> usr/bin` are permitted only when neither the symlink nor its target directory is owned by the CA user or group/world-writable). Install them as `root:arkavo-ca` with `0440`/`0550` inside `root`-owned `0755` directories so a compromised CA process cannot `chmod` or unlink-replace them. A PKCS#11 `module_path` follows the same rule, except that it may be a symlink, as in many distribution and vendor packages, if the CA user can change neither the link nor its directory. Outside `.test`, the rule also covers the files that decide whom the CA trusts: RA client keys, `client_auth_root`, `mirror_spki`, `mirror_root`, `mirror_monitor_root`, and `trust_publish_root`, wherever they are set. `arkavo-mtc-ctl verify-wiring` makes the same checks, but compares owners with the user who runs it, so run it as the CA user on the installed files.
- **DR equivocation prevention & persistent replay guard:**
  - Pluggable `HighWaterMarkStore` with fenced compare-and-set semantics (`FileHighWaterMarkStore` via `--hwm-file` stored on an independent filesystem outside `--log-dir`, native `DynamoDbHwmStore` via `[hwm_dynamodb]`, or `CommandHighWaterMarkStore` via `[hwm_command]` suitable for DynamoDB conditional writes, GCS object generation preconditions, Azure Blob leases, or etcd transactions). Before signing any checkpoint/subtree, persisting any landmark, or signing any trust bundle, `arkavo-ca` durably advances `(log_number, size, root, landmark_number, landmark_tree_size, bundle_sequence)` under its fencing token; if fencing or CAS fails, it poisons the log handle and refuses to sign or append. Outside `.test`, `--hwm-file` must reside on a separate filesystem/volume from `--log-dir`. Both an external HWM store (`--hwm-file`, `[hwm_dynamodb]`, or `[hwm_command]`) and `--mirror-monitor-url` should be configured in production to enable fail-closed rollback protection.
  - Outside `.test`, `arkavo-ca` refuses to start without a high-water mark unless `--allow-missing-hwm-in-production` is set, and `arkavo-mtc-ctl verify-wiring --ca-config` reports the same error for the config file. A mark given only as `--hwm-file` on the command line is not visible to `verify-wiring`. To add a mark to an existing log, start once with `--allow-hwm-bootstrap`.
  - Checkpoint and subtree hashes are computed from hashes held in memory since the last signed checkpoint, never from tile files at signing time. Each new root must extend the last signed root and match the stored entries and tiles, or the CA signs nothing. It then stops issuing until it is restarted, which checks every stored entry and tile. If a tile changes during signing, the signatures still cover the right tree, and the CA stops at the next checkpoint at the latest.
  - On startup, `arkavo-ca` runs two-phase verification: first read-only local + external HWM + mirror reconciliation (`local_size >= max(external_hwm.size, mirror_checkpoint.size)`, matching Merkle roots, and matching landmark high-water mark) **without** claiming a fencing lease (so a stale standby never fences a live primary), and only then acquires the external HWM fencing token. An absent/unmounted external HWM on a non-empty log fails closed unless one-time `--allow-hwm-bootstrap` is explicitly passed during initial migration.
  - **Clean DR recovery paths:**
    1. *Verified tail rebuild (`arkavo-ca --recover-tail-from-mirror` / `recover_tail_from_mirror`):* When `local_size < mirror_checkpoint.size` **and** a pre-existing non-zero `external_hwm.size <= mirror_checkpoint.size` proves no CA-signed checkpoint exists beyond the mirror, validates all missing entries and the exact rebuilt Merkle root (at both `mirror_checkpoint.size` and `external_hwm.size`) in memory before acquiring the fence, then commits the recovered tail and SQLite index atomically.
    2. *Escalate `--log-number` (`1..=5`):* Whenever `external_hwm.size > mirror_checkpoint.size`, landmark history rolled back, or local tail completeness cannot be proven, **never resume the rolled-back log**—provision a fresh log directory and SQLite index on the next `--log-number` (`1..=5`).
  - Active `(kid, jti)` COSE replay-guard entries (within `exp + grace`) are persisted durably in SQLite (`replay_guard`) via a dedicated WAL connection and rehydrated on startup so replays remain rejected across restarts without contending on issuance locks.
- Crash-safe `append_intent` write-ahead reservation reconciled against on-disk tiles on startup, streaming O(1)-RAM tile verification, atomic temp+fsync+rename durability for `size`, `checkpoint`, and `landmarks.log`, and `0600` `O_NOFOLLOW` enforcement on private keys and SQLite WAL files.

## CLI Flags

```text
arkavo-ca [OPTIONS] --log-dir <PATH> --sqlite <PATH> --ca-cosigner <PATH> \
  --mirror-spki <PATH> --ra-client-spki <PATH> --restricted-cert <PATH> \
  --restricted-key <PATH> --public-cert <PATH> --public-key <PATH> \
  --client-auth-root <PATH>
```

| Flag | Default | Description |
|---|---|---|
| `--config <PATH>` | *(optional)* | TOML configuration file (strict unknown-field rejection; CLI flags override individual fields). |
| `--log-dir <PATH>` | *(required)* | Authoritative issuance log directory. |
| `--sqlite <PATH>` | *(required)* | SQLite WAL issuance index path (mode `0600`). |
| `--ca-trust-anchor-id <OID>` | `32473.1001` | CA Trust Anchor ID (`RELATIVE-OID`, `<= 32` binary bytes; documentation PEN `32473` refused outside `.test` without `--allow-documentation-pen`). |
| `--mirror-trust-anchor-id <OID>` | `32473.1002` | Mirror Trust Anchor ID (`RELATIVE-OID`, distinct from CA Trust Anchor ID). |
| `--log-number <U16>` | `1` | Issuance log number (`1..=5`). |
| `--allow-documentation-pen` | `false` | Explicit opt-in required to run with documentation PEN `32473.*` outside `.test`. |
| `--allow-software-signer-in-production` | `false` | Explicit opt-in required to run with `SignerBackend::Software` outside `.test`. |
| `--allow-missing-hwm-in-production` | `false` | **Unsafe.** Runs outside `.test` without an external high-water mark, so a log directory restored from an older copy is not detected at startup. |
| `--ca-cosigner-backend <MODE>` | `software` | CA cosigner backend (`software` \| `pkcs11` \| `kms-envelope`). Note: `kms-envelope` is KMS-wrapped in-memory software signing, not remote HSM signing. |
| `--ca-cosigner <PATH>` | *(required)* | CA cosigner PKCS#8 PEM (`PRIVATE KEY`, mode `0600`, ML-DSA-44) or sealed envelope JSON. |
| `--mirror-spki <PATH>` | *(required)* | Mirror cosigner SPKI PEM (`PUBLIC KEY`, ML-DSA-44). |
| `--ra-client-spki <PATH>` | *(required)* | Registered RA COSE client SPKI PEM (`PUBLIC KEY`, ML-DSA-87; repeatable, or configure `[[ra_clients]]` in TOML). |
| `--bundle-signer <PATH>` | *(optional)* | Log-operator PKCS#8 PEM (`PRIVATE KEY`, mode `0600`, ML-DSA-87; alias `--log-operator`) or sealed envelope JSON for signing `/trust/bundle.cose` and `/landmarks`. |
| `--admin-listen <ADDR>` | *(disabled)* | Optional plain HTTP loopback/admin listener for `/healthz`, `/readyz`, `/metrics`. |
| `--shutdown-timeout-secs <SECS>` | `15` | Bounded graceful drain timeout on `SIGTERM`/`SIGINT` before SQLite WAL checkpoint and exit `0`. |
| `--max-mirror-lag <COUNT>` | *(disabled)* | Optional maximum `log_size - mirror_cosigned_size` lag tolerated by `/readyz`. |
| `--allow-private-namespace` | `false` | Explicit opt-in enabling private enterprise suffixes (e.g., `.corp.internal`) without public CAA while preserving fail-closed CAA on public suffixes. |
| `--allow-dcv-method <METHOD>` | `http-01`, `dns-01`, `tls-alpn-01` | Repeatable strict DCV method allowlist. |
| `--landmark-interval-secs <SECS>` | `3600` | Periodic landmark allocation cadence in seconds (`0` disables automatic allocation). |
| `--max-active-landmarks <COUNT>` | `220` | Active and rolling 7-day landmark cap (`1..=220`, CQRP §2.6.2). |
| `--allow-short-landmark-interval` | `false` | Opt-in for testbeds where `landmark-interval-secs * max-active-landmarks < 7 days`. |
| `--log-prefix <URL>` | `https://127.0.0.1:8700/mtc/ca/32473.1001` (dev `.test` + `32473` only) | HTTPS CA prefix URL embedded in the CA certificate and trust bundle. Required for non-documentation PENs or non-`.test` namespaces. |
| `--ca-not-before <UNIX>` / `--ca-not-after <UNIX>` | `2026-01-01` .. `2036-01-01` | Optional CA anchor validity bounds (must be paired). |
| `--restricted-listen <ADDR>` | `127.0.0.1:8445` | Restricted mTLS API listen address. |
| `--public-listen <ADDR>` | `127.0.0.1:8443` | Public trust/landmarks listen address (conflicts with `--disable-public-listen`). |
| `--disable-public-listen` | `false` | Disable the in-process public TLS listener completely (`--public-cert`/`--public-key` not required) for zero internet ingress to CA Core. |
| `--public-trust-origin <URL>` | derived | Optional HTTPS public trust origin URL used when `--disable-public-listen` is set. |
| `--trust-export-dir <PATH>` | *(off)* | Atomically export signed/public trust artifacts (`bundle.json`, `bundle.cose`, `mtc-ca.pem`, `landmarks`, `landmarks.cose`) on startup and landmark updates. |
| `--trust-publish-url <URL>` / `--trust-publish-root <PATH>` | *(optional, paired)* | Push signed/public trust artifacts out of CA Core over PQ-TLS on startup and landmark updates. |
| `--restricted-cert <PATH>` / `--restricted-key <PATH>` | *(required)* | Restricted listener ML-DSA TLS certificate chain and `0600` key PEM. |
| `--public-cert <PATH>` / `--public-key <PATH>` | *(required unless `--disable-public-listen`)* | Public listener ML-DSA TLS certificate chain and `0600` key PEM. |
| `--client-auth-root <PATH>` | *(required)* | Dedicated client-auth trust root PEM for restricted mTLS. |
| `--mirror-url <URL>` / `--mirror-root <PATH>` | *(optional, paired)* | HTTPS mirror submission base URL and server trust root PEM. |
| `--mirror-monitor-url <URL>` / `--mirror-monitor-root <PATH>` | *(optional)* | HTTPS mirror monitoring prefix (`https://mirror/mtc/ca/<id>/<log>`) checked on startup (`GET /checkpoint`) to fail closed on disk rollback (root defaults to `--mirror-root`). |
| `--hwm-file <PATH>` | *(one high-water mark is required outside `.test`)* | External file-backed fenced high-water mark path (must reside outside `--log-dir`, and on a separate filesystem outside `.test`). For DynamoDB/GCS/Azure/etcd CAS, configure `[hwm_command]` in TOML. |
| `--allow-hwm-bootstrap` | `false` *(CLI-only)* | Explicit one-time CLI-only migration opt-in (rejected in TOML) allowing an empty external HWM store to be initialized from an already non-empty local log. Omit in steady state so unmounted/wiped HWM backends fail closed. |
| `--recover-tail-from-mirror` | `false` | One-shot DR tail recovery mode: fetches and verifies missing tail entries from `--mirror-monitor-url` against `--hwm-file`/`[hwm_command]`, commits atomically, checkpoints SQLite WAL, and exits `0`. |
| `--ra-namespace-suffix <SUFFIX>` | `.test` | RA client namespace; names must be strictly below it. Outside `.test` it needs at least two labels, no special-use TLD or listed public suffix, and `--caa-issuer-domain`. |
| `--caa-issuer-domain <DOMAIN>` | *(off)* | Issuer domain accepted in CAA `issue` properties (for example `ca.arkavo.net`). Enables CAA for names outside `.test`. |
| `--caa-dns-server <IP[:PORT]>` | `/etc/resolv.conf` | Repeatable recursive resolver for CAA lookups; use a DNSSEC-validating resolver. |

### Issuing for real domains: what still blocks production

The CAA gate lets the CA issue for Arkavo-controlled names (for example under `.arkavo.net`) in a private trust bundle. It is not sufficient for production public-name issuance. Still required: an Arkavo IANA Private Enterprise Number (the CA uses documentation PEN `32473`), an HSM-backed `Signer` for the CA cosigner, multi-perspective (MPIC) validation vantages deployed on the RA, and an independently operated mirror (activity issue #9). See [`docs/pki-architecture.md`](docs/pki-architecture.md#caa-gate-for-names-outside-test).

## Building & Testing

Requires Rust `1.100` (see `Cargo.toml`).

```sh
# Build the CA binary
cargo build --offline --locked --bin arkavo-ca

# Run all workspace unit and integration tests (excluding cross-repo mtc-testbed)
cargo test --workspace --exclude mtc-testbed --offline --locked

# Run strict clippy checks across all targets
cargo clippy --workspace --all-targets --offline --locked -- -D warnings

# Bootstrap keys, internal PKI, sealed envelopes, and offline wiring checks
arkavo-mtc-ctl init-internal-pki --out-dir ./pki
arkavo-mtc-ctl issue-service-cert --ca-cert ./pki/server-root.pem --ca-key ./pki/server-root.key \
  --role server --cn ca-restricted --san-ip 127.0.0.1 --cert-out ./certs/restricted.pem --key-out ./certs/restricted.key
arkavo-mtc-ctl keygen --role ca-cosigner --private-out ./keys/ca-cosigner.pem --public-out ./keys/ca-cosigner.spki.pem
# Seal a key with passphrase, local 32-byte raw/base64 KEK, or external --kms-wrap-command
arkavo-mtc-ctl seal-key --role ca-cosigner --key-in ./keys/ca-cosigner.pem \
  --envelope-out ./keys/ca-cosigner.sealed.json --passphrase-file /run/secrets/pass
arkavo-mtc-ctl verify-wiring --ca-config /etc/arkavo-ca/config.toml
# Run it as the CA's user. If arkavo-ca gets --ra-namespace-suffix, --ra-client-spki, --client-auth-root,
# --mirror-spki or --mirror-root as flags, pass them here (--mirror-root as --server-root) so those files get
# the checks the CA makes outside .test. --mirror-monitor-root and --trust-publish-root have no flag here.

# Security & dependency policy checks
cargo audit
cargo deny check

# Run cross-repo E2E acceptance test (requires sibling ../registration-authority and ../activity/mtc, plus binding TCP port 80)
cargo test -p mtc-testbed --offline --locked -- --test-threads=1
```

## Documentation

- [docs/pki-architecture.md](docs/pki-architecture.md) — PKI architecture, repository boundaries, wire contracts, and threat model.
- [docs/implementation-guidance.md](docs/implementation-guidance.md) — Specification ambiguities, traps, and binding implementation rules.
- [docs/mtc-design-review.md](docs/mtc-design-review.md) — Design review findings and recovery invariants.
