# Arkavo Post-Quantum PKI Architecture

| | |
|---|---|
| Author | Arkavo design review |
| Date | 2026-12-08 |
| Status | Draft |
| Supersedes | `certificate-authority/docs/architecture.md` (experimental v0, same date) where the two disagree |
| Repositories | `arkavo-org/registration-authority`, `arkavo-org/certificate-authority`, `arkavo-org/activity` |

For the implemented standalone profile and recovery behavior, see the [MTC design review](mtc-design-review.md) and [Implementation Guidance](implementation-guidance.md).

> **MTC-only cutover note (2026-12-09):** `certificate-authority` has been narrowed to MTC-only operation. Legacy conventional X.509 (`x509-tls-server`, `/trust/x509-roots.pem`, `SignerRole::X509Issuer`), OCSP (`/ocsp*`), and CRL/revocation (`/v1/revoke`, `/crl/*`, `cRLSign`) stubs and endpoints have been removed in favor of short-lived validity windows and PLANTS-09 §7.5 `revoked_ranges`. Sections below referencing `/v1/revoke`, `/crl/*`, `/ocsp`, or `x509-tls-server` reflect the pre-cutover draft.

## Overview

Arkavo will run an experimental post-quantum certification authority that issues Merkle Tree Certificates (MTCs) and can later be split from the operator's own registration front end. An ACME client proves control of a `.test` name to the registration authority (RA). The RA submits a PKCS#10 request to the certificate authority (CA) over mutual TLS and a COSE_Sign1 envelope. The CA re-checks the request under its own policy, appends a `TBSCertificateLogEntry` to an issuance log that only the CA sequences, and returns a standalone MTC once the CA cosigner and one mirror cosigner have signed the covering subtree. A Rust TLS server presents that certificate. An independently configured client, which trusts an out-of-band bundle and not the WebPKI, verifies the MTC, its inclusion proof and cosignatures, and a TLS 1.3 handshake that uses `X25519MLKEM768` and ML-DSA.

The transparency log is not a second issuer. `draft-ietf-plants-merkle-tree-certs-09` makes the CA the only party that appends to an issuance log and the party whose cosigner certifies every entry. Activity keeps an append-only mirror, cosigns with a distinct ML-DSA-44 key, and publishes the tiled log. It never sees CA signing keys, and the CA never sees ACME accounts, orders, or challenges.

## Key Decisions

1. **The CA sequences the issuance log. Activity is a tlog-mirror and mirror cosigner.** PLANTS §5.2 gives the log no public submission API; §6.3 has the CA sign the checkpoint and then collect external subtree cosignatures. Activity's append-only copy is the public log. It does not assign serials. The alternative (Activity as the only log) is recorded below and rejected.
2. **SHA-256 MTC trees never share a build with the SHA-384 activity log.** `tlog_core`'s hash is a crate-global Cargo feature (`azul` rev `6e38b1c`, `crates/tlog_core/src/lib.rs`). MTC work stays in `certificate-authority` and in the nested workspace `activity/mtc`, both without the `sha384` feature.
3. **Do not reuse `bootstrap_mtc_api` or `activity-log` as the MTC implementation.** The former is draft-davidben-05 with experimental OIDs. The latter is a SHA-384, ML-DSA-87 activity log with a different entry format and no tiled public HTTP API.
4. **The RA–CA wire contract is the code in `arkavo-ca-api`, not the prose in the previous architecture note, where they differ.** In particular, the replay key is `(kid, jti)` and the `iat` window is the predicate in `verify_request`, not `|now − iat| ≤ 60s`. The doc comment on `ValidityHint` in `types.rs` ("The CA clamps to its profile policy.") is the one place this document overrides a code comment on purpose: a hint in the past, shorter than one hour, or longer than seven days is a rejection. The CA does not clamp. PR 1 may replace that comment and no other line of `ca-api`.
5. **Names outside `.test` need the RA namespace and CAA.** By default the RA client's namespace is `.test` and no CAA issuer domain is configured, so every other DNS name is refused before a log append with `caa-unsupported`, exactly as in v0. An operator may set a different suffix (`--ra-namespace-suffix`, for example `.arkavo.net`) only together with `--caa-issuer-domain`; a name outside `.test` is then issued only when it is under that suffix and RFC 8659 CAA permits this issuer, else it is refused (see [CAA gate](#caa-gate-for-names-outside-test)). This is a hard gate, not a warning. The gate alone does not make public-name issuance production-ready; see the blockers listed there.
6. **The acceptance certificate is a standalone MTC.** Landmark-relative certificates are optional (PLANTS §6.4). The RA serves the standalone certificate and advertises an alternate only once landmark issuance is supported.
7. **OCSP does not apply to MTCs in this deployment.** Revocation for MTCs is the validity window, the revoked serial ranges in PLANTS §7.5, and a CRL signed by the CA cosigner key (PLANTS §5.4; CQRP Policy 2.4.3.3). OCSP is reserved for a future conventional X.509 issuer and, until that issuer exists, answers `unauthorized`.
8. **PEN `32473` is the documentation PEN.** It is acceptable for this experiment and it blocks public enrollment. Trust anchor IDs, log origins, and the CA certificate all change when Arkavo registers a PEN.
9. **One issuance log (number 1) and one Arkavo-operated mirror cosigner.** The CA certificate's `maxSerial` still covers logs 1 through 5, matching CQRP 2.5.1.3, so a later log rotation does not require a new trust anchor. The mirror is not an independent witness. v0 does not claim CQRP compliance.
10. **The acceptance test does not issue a conventional X.509 chain.** The profile enum value exists; the CA refuses it with a stable problem type until a later change. Whether a demo script should also exercise that profile is an open question and does not change the acceptance test. The ACME directory tokens are `mtc` and `x509`. Those strings are not `Profile` wire names. The RA maps an omitted profile or `"mtc"` to `mtc-tls-server`, and `"x509"` to `x509-tls-server`, before it builds `IssueRequest`. Any other ACME profile string is `malformed` at the RA and is not sent. The CA never deserializes the ACME token.
11. **Software keys sit behind a `Signer` trait that cannot export private key bytes.** v0 does not integrate an HSM. The trait's guarantees are the same ones an HSM backend must keep.
12. **Mirror submission is authorized by the CA checkpoint signature, not by possession of a CA key and not by an ACME credential.** Binding the submission port to loopback is an experiment-only operational control.

## Background and Motivation

The experimental goal is an operational CA, not a browser root. Chrome's Quantum-resistant Root Program (policy 1.0.0, 2026-12-04, local copy `certificate-authority/docs/references/cqrp-policy.md`) will not add classical X.509 post-quantum certificates to the Chrome Root Store. Public MTC issuance has prerequisites this experiment does not meet: a non-documentation PEN, FIPS 140-3 Level 3 (or CC EAL 4+) key storage, multi-perspective domain validation, CAA, an independent mirroring operator, audits, and eligibility that today is limited to organizations that ran a usable CT log before 2026-02-01 (CQRP 1.1). Relying parties in v0 trust an Arkavo bundle that is distributed out of band.

What exists today is a contract crate and three empty services.

| Path | State on 2026-12-08 |
|---|---|
| `certificate-authority/crates/ca-api/` | Implemented. COSE_Sign1 request envelope, ML-DSA keys, request types, PQ TLS provider. |
| `certificate-authority/crates/arkavo-ca/` | Stub. `src/lib.rs` is `//! arkavo-ca`. `src/bin/arkavo-ca.rs` is `fn main() {}`. |
| `certificate-authority/crates/mtc/`, `mtc-rustls/`, `mtc-testbed/` | Stubs. Module docs only. `mtc-testbed/src/bin/` has no source file. |
| `registration-authority/crates/arkavo-ra/` | Stub. `src/lib.rs` is `//! arkavo-ra`. `src/bin/arkavo-ra.rs` is `fn main() {}`. |
| `activity/crates/activity-log`, `activity-core`, `activity-pep`, `activity-verify` | Implemented SHA-384 / ML-DSA-87 activity log. Not an MTC log. |
| `activity/mtc/crates/activity-mtc/` | Stub workspace for SHA-256 MTC transparency. `src/lib.rs` is `//! activity-mtc`. `src/bin/activity-mtcd.rs` is `fn main() {}`. |

`cargo test -p arkavo-ca-api --offline` in `certificate-authority` was run on 2026-12-08: 9 tests passed, 0 failed. No other crate's tests were run. No release build was run.

The previous note at `certificate-authority/docs/architecture.md` describes the intended services in detail. It is not a description of running code. Where it disagrees with `arkavo-ca-api`, this document follows the code:

| Topic | Previous note | Code (`crates/ca-api/src/envelope.rs`) |
|---|---|---|
| `iat` window | `\|now − iat\| ≤ 60s` | Reject if `iat > now + max_skew` (60s) or if `now > iat + max_skew + max_lifetime` (180s). Separately reject if `exp < iat`, `exp − iat > 120`, or `exp < now`. A request with `iat = now − 100` and `exp = now + 20` verifies. |
| Replay identity | `jti` unseen | `(kid, jti)` in `ReplayGuard::check_and_insert`. A poisoned mutex fails closed. |
| Authorization scope | Checked before the handler runs | Not checked by `verify_request`. The CA handler must check scope after verification. |
| Signed request audit hash | Implied | `VerifiedRequest.request_sha256` is SHA-256 of the exact COSE bytes. |

`tlog_core::Subtree` at azul `6e38b1c` comments that it follows draft-davidben-06 §4.1. `Subtree::new` implements the same predicate as PLANTS-09 §4.1 `is_valid_subtree`, including the `size > 2^63` case that is valid only when `start == 0`. Use the function. Do not re-derive the predicate from the stale comment.

## Goals and Non-Goals

### Goals

- RA, CA, and Activity run as separate processes with separate service identities and no shared signing keys.
- An off-the-shelf ACME client (`instant-acme` 0.8.6, which only produces ES256 account JWS; `SigningAlgorithm` in that crate is `Es256` or `Hs256`) completes `http-01` for `mtc.example.test`, finalizes an ML-DSA-65 CSR, and downloads one standalone MTC.
- A rustls server presents that MTC. A second process, configured only with the trust bundle file, accepts the handshake only when the MTC, the cosignature quorum, the name, and the hybrid group all check out.
- The same client rejects a tampered proof, a missing mirror cosignature, a serial in a revoked range, a wrong hostname, and a non-hybrid group.
- ACME revocation of that serial puts it on a CRL signed by the CA cosigner. The client rejects the certificate when CRL checking is enabled.
- The CA fails closed on policy errors: nothing is appended, and no certificate is returned.

### Non-goals for v0

- Browser trust, CQRP inclusion, or use of `https://www.gstatic.com/mtcs/cosigners/v1/cosigners.json` (CQRP policy says that file is not a trust anchor for non-Chrome clients).
- Public DNS names and multi-perspective validation. (The CAA gate now exists, but it is off by default and is not sufficient for production public-name issuance; see [CAA gate](#caa-gate-for-names-outside-test).)
- Landmark-relative certificates as the certificate the acceptance client deploys. The URL exists; it does not have to return a certificate during the test.
- ACME Renewal Information (RFC 9773). The directory does not advertise `renewalInfo` until a later change. Renewal in v0 is a new order.
- A conventional ML-DSA X.509 chain in the acceptance test.
- HSM-backed signing, reserve-cosigner ceremony, CP/CPS, WebTrust, or a second operator's mirror.
- Mixing this log with `activity-log` entries, or serving MTC tiles from `activity-readd`'s `/v1/checkpoint` and `/v1/consistency`.
- `crypto-profile` and `authnz-rs`. Neither is on this path. `crypto-profile` is not a crate in these three repositories.

## Normative Baseline

Local copies live under `certificate-authority/docs/references/`. Network checks below were made on 2026-12-08. The implementation targets the version in the "Target" column. Editor's copies in the tree are not given a version in their own front matter; the version is the tagged document they link, confirmed where noted.

| Document | What was read | Target |
|---|---|---|
| Merkle Tree Certificates | Local `draft-ietf-plants-merkle-tree-certs-09.txt`, dated 2 December 2026, expires 5 June 2027. Datatracker on 2026-12-08 shows `-09` as the active plants WG draft. No `-10` was published. | **draft-09.** This is the certificate, log, landmark, ACME, and relying-party specification. |
| mtc-tlog | Local `mtc-tlog.md` (editor's copy). It links `draft-09` and `tlog-tiles@v1.0.0`. `https://c2sp.org/mtc-tlog@v0.2.0` was fetched: v0.2.0, 2026-12-04. | **v0.2.0.** SHA-256 only. ML-DSA-44 cosigners. Prefix extension OID `1.3.6.1.4.1.64829.2.2`. `/landmarks` text format. |
| tlog-tiles | Local `tlog-tiles.md`. `https://c2sp.org/tlog-tiles@main` says the latest release is **v1.0.0**; `main` is a 2026-12-03 development tip. | **v1.0.0**, not `main`, and not the v0.1.0 pin in `cqrp-testing.md`. |
| tlog-checkpoint | Local `tlog-checkpoint.md`. Fetched page reports **v1.1.0** (2026-10-07). | **v1.1.0.** |
| tlog-cosignature | Local `tlog-cosignature.md`. Fetched page reports **v1.1.0** (2026-10-07). | **v1.1.0.** `subtree/v1` ML-DSA-44. Do not use `cosignature/v1` (Ed25519, checkpoint-only). |
| tlog-witness | Local `tlog-witness.md`. The v1.0.0 page states that the latest release is **v1.1.0**. The local text still cites PLANTS draft-07 for subtree validity. | **v1.1.0 wire format.** Validate subtrees with PLANTS-09 §4 and `tlog_core::Subtree::new`, not with the draft-07 citation in the witness text. |
| tlog-mirror | Local `tlog-mirror.md`, which links `@v0.1.0` and still cites PLANTS draft-07 for the subtree definition. A newer tagged page was not opened. | **Local editor's copy / v0.1.0 wire** (`add-checkpoint`, `add-entries`, optional `sign-subtree`). Subtree math is PLANTS-09. |
| signed-note | Local `signed-note.md`, linking the v1.1.0 rendered reference. A newer tagged page was not opened. | **v1.1.0 as linked by the local copy.** |
| TLS trust anchor IDs | Local `tai.txt`: `draft-ietf-tls-trust-anchor-ids-08`, 2 December 2026. A newer draft was not opened. | **-08.** |
| ML-DSA in TLS 1.3 | Local `tls-mldsa.txt`: `draft-ietf-tls-mldsa-06`, 11 September 2026. | **-06.** `mldsa44(0x0904)`, `mldsa65(0x0905)`, `mldsa87(0x0906)`. Not HashML-DSA. |
| Hybrid key agreement | Local `ecdhe-mlkem.txt`: `draft-ietf-tls-ecdhe-mlkem-05`, 26 May 2026. | **-05.** `X25519MLKEM768` is 4588 (`0x11EC`). |
| ACME | Local `rfc8555.txt` (March 2019). | **RFC 8555.** |
| ARI | Local `rfc9773.txt` (June 2025). | Not in the v0 directory. |
| CT hashing | Local `rfc9162.txt` (December 2021) §2.1, as required by PLANTS §5.2. | **RFC 9162 §2.1.1–§2.1.4** for Merkle operations inside PLANTS subtrees. Not the RFC 6962 submission API. |
| ML-DSA in X.509 | Local `rfc9881.txt` (October 2025). | **RFC 9881.** Pure ML-DSA, parameters absent, empty context. |
| Unsigned certificates | Local `rfc9925.txt` (February 2026). | **RFC 9925** for the MTC CA trust-anchor certificate. |
| ML-DSA in JOSE/COSE | Local `rfc9964.txt` (May 2026). | **RFC 9964.** COSE alg −48/−49/−50. JOSE `ML-DSA-44/65/87`, `kty=AKP`. Empty `ctx`. |
| Hybrid terminology | Local `rfc9794.txt` (June 2025). | Terminology only. `X25519MLKEM768` is the mechanism we implement. |
| X.509 profile | Local `rfc5280.txt`. | Fields that PLANTS does not replace. |
| CQRP | Local `cqrp-policy.md` 1.0.0 (2026-12-04), `cqrp-apply.md` (2026-12-04), `cqrp-testing.md`, `cqrp-faq.md`, `cqrp-root-store.md`. | **Not a v0 conformance target.** Used only to choose algorithms and to sequence later work. `cqrp-testing.md` still says new test CAs must "minimally" implement PLANTS-07 and cites `tlog-tiles@v0.1.0`, while policy §2.5.1.1 requires PLANTS-09 and `tlog-tiles@v1.0.0`. v0 follows policy §2.5.1.1 and mtc-tlog v0.2.0. |
| tlog-policy | Fetched `https://c2sp.org/tlog-policy` (unversioned `main`). Not in the local reference set. | **Not used for MTC certificate verification.** It describes checkpoint witness quorums. It explicitly does not carry the keys needed to verify a logged certificate. PLANTS §7.1 remains the certificate trust configuration. |
| Landmark distribution point | Datatracker lists `draft-ietf-plants-mtc-ldp-00` (2026-11-26). The draft text was not opened. | **Not a v0 target.** Landmarks use the mtc-tlog text format, which PLANTS §6.4.3 already points at. |

`draft-ietf-acme-profiles` is not in the local set and was not opened. v0 does not cite it. `new-order` takes an optional Arkavo `profile` string defined in this document.

## Repository Boundaries

```mermaid
flowchart LR
  subgraph Internet
    AC[ACME client]
    RP[Relying party]
    MON[Monitors]
  end
  subgraph RA["registration-authority"]
    ACME["/acme RFC 8555"]
    VAL[http-01]
    RADB[(accounts, orders, authz, nonces)]
  end
  subgraph CA["certificate-authority"]
    API["mTLS /v1/issue /status /revoke"]
    POL[policy, independent of the RA]
    LOG[(authoritative issuance log)]
    SGN[[Signer]]
    PUB["/trust /crl /ocsp"]
  end
  subgraph ACT["activity/mtc"]
    SUB["tlog-mirror submission"]
    TIL["public tiles, checkpoint, landmarks"]
    CSG[[mirror cosigner]]
  end
  AC -->|JWS, TLS 1.3 X25519MLKEM768| ACME
  VAL --> AC
  RA -->|mTLS and COSE_Sign1 ML-DSA-87| API
  API --> POL --> LOG
  LOG --> SGN
  LOG -->|CA-signed checkpoint and entries| SUB
  SUB --> CSG
  CSG -->|subtree cosignature| LOG
  PUB -.->|out-of-band bundle| RP
  RP -->|audit tiles| TIL
  MON --> TIL
```

| Repository | Owns | Must never |
|---|---|---|
| `registration-authority` (`crates/arkavo-ra`) | ACME accounts, orders, authorizations, challenges, nonces, `http-01`, CSR shape check, calls to the CA, certificate download and revocation requests. Future enrollment protocols terminate here. | Hold a path, environment variable, or API that can read a CA cosigner, X.509 issuer, log-operator, or mirror key. Sign a subtree, checkpoint, CRL, or OCSP response. Invent a certificate. Store or log challenge key authorizations. |
| `certificate-authority` (`arkavo-ca`, `ca-api`, `mtc`, `mtc-rustls`, `mtc-testbed`) | Issuance policy, the authoritative log, CA cosigner, serials, landmarks, MTC and (later) X.509 issuance, revocation state, CRL, trust configuration, the `Signer` trait, relying-party verification library. | Parse ACME JWS, account URLs, order URLs, or challenge tokens. Accept an issuance that is not a verified COSE request from a registered `kid`. Sign a `TBSCertificate` with the MTC cosigner key. Append an entry the policy did not accept. Serve tiles as the mirror of record for relying parties (the CA may keep tiles; the URL in the CA certificate points at Activity). |
| `activity` nested workspace `mtc/` (`activity-mtc`) | Append-only mirror, mirror cosigner, public tlog-tiles, mtc-tlog CA prefix, landmark document publication, room for a second mirror. | Accept an entry the CA-signed checkpoint does not prove. Rewrite or truncate a tree it has cosigned. Hold any CA key. Sequence serials. Implement ACME. Reuse `activity-log`'s SHA-384 signer or `/v1/entries`. |

The parent `activity` workspace (`activity-log`, `activity-core`, `activity-pep`, `activity-verify`) stays the CNSA 2.0 activity log. `Cargo.toml` already has `exclude = ["mtc"]`. That exclusion stays. `activity/.github/workflows/ci.yml` runs `cargo test --workspace` on the parent only, so it does not build `mtc/` today. MTC CI has to be a separate job with `working-directory: mtc`.

The RA and the CA are privilege-separated programs of one operator. This is not a CA/Browser Forum delegated third party. Domain validation stays inside the operator. The CA still does not trust the RA's claim without its own checks, and those checks are deliberately weaker than a second DCV: the CA cannot see the `http-01` token. That residual is accepted in v0 and closed only by multi-perspective validation plus CAA before any non-`.test` name. The CA now performs the CAA half itself (below); multi-perspective validation remains an RA deployment item.

### Why the log is split this way

PLANTS §5.2: the CA chooses every entry, assigns `index` from zero, and sets `serialNumber = (log_number << 48) | index`. PLANTS §5.4: a CA cosigner signature certifies every entry in the subtree, and the cosigner must not sign an entry type it does not recognize. PLANTS §6.3: the CA signs the checkpoint, chooses the two covering subtrees (§4.5), signs them, and then asks external cosigners. If Activity were the sequencer, the CA would be signing a tree it did not build, which is the failure PLANTS §5.4 tells the CA to refuse.

Activity is still the public issuance log in the operational sense. mtc-tlog requires each log to be served as a tiled log under the CA prefix URL. That URL is an Activity origin. The CA pushes a checkpoint it has signed (`tlog-mirror` `add-checkpoint`, which retains the log signature and must not add the mirror signature) and entry packages proved against that checkpoint (`add-entries`). A completed `add-entries` returns the mirror's checkpoint cosignature. Activity verifies with `tlog_witness::validate_add_checkpoint_request` and `tlog_mirror::wire`, persists, then serves the same bytes at:

- the mirror monitoring prefix `<monitoring>/<origin-hash>/…` (tlog-mirror), and
- the CA prefix `<ca-prefix>/<log-number>/…` (mtc-tlog).

The served checkpoint carries the CA `subtree/v1` signature and the mirror `subtree/v1` signature. Activity cannot insert an entry the CA did not sign, and the CA cannot show a relying party a tree the mirror has refused, because the acceptance policy requires the mirror cosignature. Monitors read Activity, not the CA's private disk.

A pull-based mirror that reconstructed the tree only from public tiles would also be append-only, but v0 uses the push protocol already implemented as parsers in azul (`tlog_witness`, `tlog_mirror::wire`). No second tile layout is defined. On-disk paths come from `tlog_tiles::TlogTile::path`, the same helper `activity-log`'s `DirTiles` already uses (`activity/crates/activity-log/src/tiles.rs`). The hash function in that directory is SHA-256 because this workspace does not enable `sha384`. Copy the durability pattern (write temp, `sync`, rename). Do not call `activity_log::LogWriter`: it hashes with SHA-384 and wraps entries in `activity_core::entry::Entry`.

## Proposed Design

### Cryptographic profile

Experimental identities, all under the documentation PEN. ASCII form is `draft-ietf-tls-trust-anchor-ids-08` §4. Binary form is the RELATIVE-OID contents octets, relative to `1.3.6.1.4.1`. The example in TAI §4 is `32473.1` = `{0x81, 0xfd, 0x59, 0x01}`. The same encoding gives:

| Entity | ASCII trust anchor ID | Origin or cosigner name | Binary contents |
|---|---|---|---|
| MTC CA, and the CA cosigner | `32473.1001` | `oid/1.3.6.1.4.1.32473.1001` | `81 fd 59 87 69` |
| Issuance log 1 | `32473.1001.0.1` | `oid/1.3.6.1.4.1.32473.1001.0.1` | `81 fd 59 87 69 00 01` |
| Landmark L of log 1 | `32473.1001.1.1.L` | | |
| Landmark group L of log 1 | `32473.1001.2.1.L` | | |
| Activity mirror cosigner | `32473.1002` | `oid/1.3.6.1.4.1.32473.1002` | `81 fd 59 87 6a` |

PKIX DN for the CA, TAI §4.1: one RDN, attribute `id-rdna-trustAnchorID` (`1.3.6.1.5.5.7.25.3`), value the DER RELATIVE-OID. For `32473.1001` that value is `0d 05 81 fd 59 87 69`, so the RFC 4514 string is `1.3.6.1.5.5.7.25.3=#0d0581fd598769`. Reject any trust anchor ID whose binary contents exceed 32 bytes (TAI §4), even though PLANTS §6.2 writes `TrustAnchorID<1..2^8-1>`.

`MTCProof` cosignatures are ordered by that binary ID (PLANTS §6.2): shorter first, then lexicographic. `32473.1001` sorts before `32473.1002`. Verifiers reject duplicates and reorderings.

| Use | Algorithm | Notes |
|---|---|---|
| Log hash | SHA-256 | PLANTS §5 recommends it; mtc-tlog requires it. Leaf hash is `tlog_core::record_hash` = SHA-256(`0x00` \|\| entry). |
| CA cosigner | ML-DSA-44 | OID `2.16.840.1.101.3.4.3.17`. AlgorithmIdentifier DER `300b0609608648016503040311` (`MlDsaLevel::algorithm_identifier_der`). Pure, empty context. CQRP 2.6.2 Active #1. |
| Mirror cosigner | ML-DSA-44 | Same encoding. Distinct key and distinct cosigner ID (PLANTS §5.3). |
| Subscriber | ML-DSA-65 by default; 44 and 87 accepted | OIDs `.18` and `.19`, DER suffixes `0x12` and `0x13`. Acceptance CSR is ML-DSA-65. |
| RA → CA request | COSE_Sign1, alg −50, ML-DSA-87 | `arkavo_ca_api::envelope`. |
| Conventional X.509, not in the acceptance test | Root ML-DSA-87 offline, issuing CA ML-DSA-65 | Key must be distinct from every MTC cosigner (PLANTS §5.4). |
| Service TLS | ML-DSA-65 certificate, TLS 1.3 only | Groups: `X25519MLKEM768` then `MLKEM1024`, as in `pqtls::provider`. No X25519, no P-256, no secp384. Cipher suites are the three TLS 1.3 suites already listed in `provider()`. |
| Account JWS | ES256 for the acceptance client; ML-DSA-44/65/87 accepted | `instant-acme` 0.8.6 cannot produce any other account signature. RA must not require ML-DSA account keys in v0. |

Serial of log 1 index 0 is `1 << 48` (`281474976710656`, API form `0x1000000000000`). `format_serial` / `parse_serial` in `ca-api/src/types.rs` are the wire form. CA certificate extension `id-pe-mtcCertificationAuthority-SHA256` (`1.3.6.1.5.5.7.1.38`), critical:

- `sigAlg` = ML-DSA-44, parameters absent
- `minSerial` = `2^48`
- `maxSerial` = `(5 << 48) | (2^48 − 1)`

Revoked ranges implied by that certificate are `[0, 2^48)` and `[maxSerial+1, 2^64)`. v0 also revokes nothing else until an operator adds a range. Logs 2–5 are inside `maxSerial` and stay empty. The CA refuses to append to any log other than the current log, which is 1 (PLANTS §5.2).

Validity for `mtc-tls-server`: `notBefore` is the time the entry is appended, which is within 24 hours before the checkpoint signature and not after it (CQRP 2.4.3.2). If `validity_hint.not_after` is absent, `notAfter = notBefore + 7 days`, or the CA anchor's `notAfter` if that is earlier. If it is present, reject the request when the hint is in the past, when `not_after − not_before < 1 hour`, when the lifetime would exceed 7 days, or when it is after the CA anchor's `notAfter`. With under an hour left on the anchor, the CA refuses new issuance as `inactive-anchor` and `/readyz` reports not ready. Do not clamp, and do not silently shorten a too-long hint to 7 days. This overrides the `ValidityHint` doc comment in `crates/ca-api/src/types.rs`, which says the CA clamps. That comment is not the contract. Seven days is CQRP 2.6.2 for the single active ML-DSA-44 cosigner. Checkpoint job period is 1 second in the testbed. Issuance latency target for the acceptance test is under 5 seconds from a successful `finalize` to an order in `valid`.

Subscriber `TBSCertificateLogEntry` (and therefore the certificate's TBS fields, PLANTS §6.2):

- version v3
- empty subject (domain-validated; `certificatePolicies` contains `2.23.140.1.2.1`)
- issuer = CA DN above
- `subjectPublicKeyAlgorithm` byte-for-byte one of the three ML-DSA AlgorithmIdentifiers
- `subjectPublicKeyInfoHash` = SHA-256 of the DER SubjectPublicKeyInfo
- extensions, all copied into the certificate: critical `subjectAltName` of `dNSName` only; critical `keyUsage` with only `digitalSignature`; non-critical `extKeyUsage` with only `id-kp-serverAuth`; non-critical `certificatePolicies` with only `2.23.140.1.2.1`
- no signed certificate timestamp list (CQRP 2.4.3.2 forbids it)
- log-entry extensions empty in v0

The certificate's `signature` and `signatureAlgorithm` are `id-alg-mtcProof` (`1.3.6.1.5.5.7.6.67`), parameters absent. `signatureValue` is the `MTCProof` with no extra ASN.1 wrapper (PLANTS §6.2). `start` and `end` are one half returned by `tlog_core::Subtree::split_interval` on the interval of entries new since the previous checkpoint, chosen as specified in the issuance sequence: the non-empty half for which `Subtree::contains(index)` is true. They are not the checkpoint interval `(0, tree size)` unless that pair is the selected half. `inclusion_proof` is the concatenation of SHA-256 hashes from `tlog_core::subtree_inclusion_proof` for that half. Each cosignature is over `tlog_cosignature::subtree_v1::build_cosigned_message` with `timestamp = 0`. Checkpoint signatures use a non-zero timestamp and are not embedded in the certificate (PLANTS §5.3.2).

CA trust-anchor certificate (PLANTS §5.5, RFC 9925):

- `signature` and `signatureAlgorithm` = `id-alg-unsigned` (`1.3.6.1.5.5.7.6.36`), parameters absent
- `signatureValue` = BIT STRING of length zero (RFC 9925 §3.1)
- issuer = subject = CA DN, so the issuer is not empty (RFC 9925 §3.2 allows this)
- `subjectPublicKeyInfo` = CA cosigner ML-DSA-44 SPKI
- critical `basicConstraints` `cA=TRUE`
- critical `keyUsage` with `keyCertSign` and `cRLSign` (CQRP 2.4.3.1 requires `cRLSign` as well as the PLANTS `keyCertSign` bit)
- critical Merkle Tree CA extension as above
- non-critical SKI = the 5-byte CA ID
- non-critical `id-mtcTlogPrefixURLs` (`1.3.6.1.4.1.64829.2.2`). The extension value is `MTCTlogPrefixURLs`, which mtc-tlog defines as `SEQUENCE SIZE (1..MAX) OF IA5String`. v0 encodes a SEQUENCE of one IA5String, the Activity CA prefix `https://127.0.0.1:8700/mtc/ca/32473.1001`. A bare IA5String, without the SEQUENCE, is not this extension and must not be issued.

Relying parties must not verify `id-alg-unsigned` (RFC 9925 §4). They accept the certificate only because its bytes, subject, and SPKI match the pinned bundle.

### Keys and the Signer trait

`MlDsaKey` in `ca-api/src/keys.rs` already generates, loads, and signs. It refuses PEM files readable by group or others (`check_private_permissions`) and refuses to overwrite (`write_pem_file`, mode `0600`). It signs the full message with hedged ML-DSA, not a caller-supplied digest. The service trait is narrower than `MlDsaKey`, because `MlDsaKey::to_pkcs8_der` can export the seed. Issuance code must not hold an `MlDsaKey` except inside the software backend.

```rust
pub trait Signer: Send + Sync {
    fn role(&self) -> SignerRole;
    fn public_key(&self) -> &arkavo_ca_api::MlDsaPublicKey;
    /// Pure ML-DSA over `msg`, empty context, hedged.
    /// `msg` is the full encoded input, never a prehash.
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignerError>;
}

pub enum SignerRole {
    CaCosigner,   // ML-DSA-44. CosignedSubtree and MTC CRL TBSCertList only.
    LogOperator,  // ML-DSA-87. Landmark-publication COSE_Sign1 only.
    X509Issuer,   // ML-DSA-65. Not loaded in the v0 acceptance configuration.
}
```

Invariants the software backend and any later HSM backend both have to keep:

- `sign` returns a signature of `MlDsaLevel::signature_len` or an error. No truncated output.
- The trait has no method that returns a seed, PKCS#8, or raw private key.
- One handle is constructed for one role. `sign` does not take a role argument, so a caller who has the log-operator handle cannot ask it to sign a subtree.
- The CA process builds the exact bytes it will sign (`build_cosigned_message`, or the CRL `TBSCertList`). It does not sign bytes forwarded from the RA.
- At startup, `arkavo-ca` collects every configured SPKI, including service TLS keys and registered RA client keys, and refuses to run if any two roles share a public key or if a signing key file fails `check_private_permissions`.
- The RA configuration struct has no field whose type is a CA key path. This is a type-level check, not a review comment.

v0 storage is a PKCS#8 PEM file per role, mode `0600`, on the CA host or the Activity host for the mirror key. The mirror key is not a `Signer` in the CA process. Activity has its own handle with the same export ban. Reserve cosigner keys are not generated in the acceptance setup.

Service TLS keys are ML-DSA-65 and are rustls keys, not `Signer` handles. They authenticate the process. They do not authorize issuance. Issuance authorization is the COSE `kid`.

### CA issuance policy

The CA applies this after `verify_request` succeeds and before any log append. A policy failure is a synchronous `403` with `urn:arkavo:ca:error:policy` or `urn:arkavo:ca:error:profile-unavailable`. The handler writes no tile and inserts no `issuances` row. `IssuanceState::Rejected` stays in `types.rs` because this plan does not change that enum. v0 does not produce a `rejected` row, and `POST /v1/issue/status` does not return `state: "rejected"`. `StatusResponse.serial` is a required `String`. A refusal has no serial, so status is not a channel for policy errors. A later retry of the same `request_id` with the same body gets the same `403`. A different body with that `request_id` is a new attempt, because the refusal did not consume the idempotency key. The `409` conflict rule applies only after an `issuances` row exists.

1. `kid` is in the client table. v0 has one client, the RA. Its profile set is `{mtc-tls-server}`. Its namespace is the DNS suffix `.test` unless `--ra-namespace-suffix` sets another; names must be strictly below the suffix (the suffix apex itself is outside it). `revoke-any` is false.
2. `profile` is allowed for that client. `x509-tls-server` is a known enum value (`types.rs`) and is refused with `urn:arkavo:ca:error:profile-unavailable` until an X.509 issuer is loaded. Do not treat "unimplemented" as "issue an MTC instead".
3. CSR is DER PKCS#10. The signature over `certificationRequestInfo` verifies with the SPKI inside the CSR (proof of possession). Algorithm is ML-DSA-44, 65, or 87 with the exact AlgorithmIdentifier bytes above. HashML-DSA and absent-but-wrong lengths fail.
4. The CSR `subjectAltName` set equals the request `identifiers` set. Comparison is exact, after the checks in the next item. No extra names, no missing names.
5. Every identifier has `type = dns`. The value is already lower-case LDH: letters, digits, hyphens, and dots; no empty label; no trailing dot; no wildcard; no underscore; at most 253 bytes; at most 100 names. Anything else fails with reason `caa-unsupported`. A name that does not end in `.test` also fails with `caa-unsupported` when no CAA issuer domain is configured (the default). Then every name must be under the client suffix (`namespace`). Finally every name outside `.test` needs a CAA verdict of "permitted" for this CA's issuer domain: a forbidding relevant RRset is `caa-forbidden`, and any lookup failure, or a lookup that did not finish, is `caa-lookup-failed`. `.test` names never consult CAA.
6. `validation.method` is `http-01`. `validated_at` is not in the future beyond 60 seconds and is not older than 1 hour. The CA does not fetch the HTTP challenge. It does not receive the token.
7. Validity rules in the cryptographic profile.
8. A structural lint of the `TBSCertificateLogEntry` the CA is about to hash: version, empty subject, issuer DN equals this CA, extensions are the set above, critical bits match, entry encodes to at most 65535 bytes (PLANTS §5.2.1). Unknown extension OIDs fail. This is not a third-party linter. CQRP 2.4.4's expectation of an external MTC linter is a later gap, called out in rollout.

Idempotency: `UNIQUE (client_kid, request_id)`. The same body returns the same `issuance_id` and must not append a second entry. A different body with the same `request_id` is `409` `urn:arkavo:ca:error:conflict` and must not return the original certificate.

### CAA gate for names outside `.test`

The `.test`-only suffix check is replaced by "CAA permits this issuer, else refuse" (RFC 8659), without changing the default.

Configuration (all checked at startup, before any key or file is read):

| Flag | Default | Rule |
|---|---|---|
| `--ra-namespace-suffix <SUFFIX>` | `.test` | Leading dot optional. Lower-case LDH, no wildcard, no trailing dot, not empty. A suffix outside `.test` needs at least two labels, must not be under a special-use TLD (`alt`, `arpa`, `example`, `internal`, `invalid`, `local`, `localhost`, `onion`), must not be one of a short list of two-label public suffixes (`co.uk`, `github.io`, …), and requires `--caa-issuer-domain`. The two-label rule is the guard; the list is not the Public Suffix List. |
| `--caa-issuer-domain <DOMAIN>` | none | The issuer-domain-name this CA accepts in an `issue` property, such as `ca.arkavo.net`. Lower-case LDH, at least two labels. Without it, CAA is off and every name outside `.test` is `caa-unsupported`. |
| `--caa-dns-server <IP[:PORT]>` | `nameserver` lines of `/etc/resolv.conf` | Repeatable. Use a DNSSEC-validating recursive resolver. Startup fails if CAA is on and no server is known. |

Request path: after the COSE envelope verifies, and **before** the issuer mutex is taken, the handler computes the names that need CAA (`policy::caa_lookup_names`: lower-case LDH `dns` names outside `.test`, under the client suffix, at most 100) and resolves them concurrently (8 at a time) within a 10-second budget, with one per-request cache so shared parents are queried once. Names outside the suffix are never queried, so the CA cannot be used to probe arbitrary names. The verdicts are passed to `Issuer::issue_with_caa`; policy stays synchronous and never does I/O under the lock. A replayed `request_id` still returns the stored issuance regardless of verdicts.

Algorithm (`crates/arkavo-ca/src/caa.rs`):

1. Relevant RRset (RFC 8659 §3): query CAA for the name, then each parent up to but not including the root, and stop at the first non-empty RRset. Each query follows CNAME aliases in the answer section, as a recursive resolver returns them (bounded to 8 hops, loops are an error). The climb continues from the parent of the original name, not of an alias target.
2. Empty all the way up: permitted (RFC 8659 §4).
3. Any property with the Issuer Critical Flag (`0x80`) and a tag other than `issue`, `issuewild`, `iodef`: forbidden. Tags match case-insensitively; other flag bits are ignored.
4. No `issue` property: permitted (`iodef` and `issuewild` do not restrict non-wildcard names; wildcards are refused earlier).
5. Otherwise permitted only if some `issue` value matches the RFC 8659 §4.2 grammar and its issuer-domain-name equals the configured issuer domain (case-insensitive). A malformed value, or `;` with no domain, authorizes nobody. Parameters are issuer-defined; this CA defines none and ignores them. RFC 8657 `accounturi` and `validationmethods` are not enforced.
6. Any DNS failure is `caa-lookup-failed`: timeout (5 s per query, 2 s per server), RCODE other than `NOERROR`/`NXDOMAIN` (so a validating resolver's DNSSEC `SERVFAIL` is a refusal), mismatched transaction id or question, malformed RDATA or names (more than 16 compression pointers, more than 255 octets), or `TC=1` without a TCP answer. `NXDOMAIN` and `NODATA` are empty sets.

The resolver is a hand-rolled UDP client adapted from the RA's `dns-01` resolver: random transaction ids checked on every reply, connected UDP sockets, up to four stray datagrams discarded, RFC 1035 §4.2.2 TCP fallback on truncation, EDNS0 with a 1232-byte payload, and no new dependency. It does not validate DNSSEC itself. `CaaResolver` is a trait; `MapCaaResolver` is the map-backed test implementation.

What still blocks public-name issuance in production, even with this gate configured:

- **Arkavo Private Enterprise Number.** The CA still uses documentation PEN `32473` for its trust anchor ID, log origin, and CA certificate (Key Decision 8). A registered PEN changes all of them and must ship before any non-test bundle is distributed.
- **HSM-backed `Signer`.** The CA cosigner is a software PKCS#8 file (Key Decision 11). An HSM backend that cannot export is required.
- **Multi-perspective validation on the RA.** The CA cannot re-check DCV. MPIC vantage points must be deployed on the RA before the RA's DCV evidence is acceptable for real names.
- **Independent mirror.** The only mirror cosigner is Arkavo's own (`32473.1002`, "same operator; not independent"). An independently operated mirror is tracked in activity issue #9.

Until those land, a non-`.test` suffix is for Arkavo-controlled names in a private trust bundle only.

### Acceptance names and ports

| Service | Listen | Authentication |
|---|---|---|
| RA ACME | `127.0.0.1:8444` | TLS 1.3, `pqtls::server_config` with no client auth. JWS on POST. Server certificate is the testbed RA leaf below. |
| Subscriber `http-01` | `127.0.0.1:80` | Started by the ACME client in the test, not by the RA. RFC 8555 §8.3 step 3: the RA's GET goes to TCP port 80. |
| CA restricted | `127.0.0.1:8445` | TLS 1.3 mutual auth. `client_roots` is only the client-auth root below. Plus COSE. |
| CA public | `127.0.0.1:8443` | TLS 1.3, no client auth. |
| Activity submission | `127.0.0.1:8701` | TLS to the Activity leaf in the acceptance test. Authorization is the CA checkpoint signature, not the client certificate. Loopback bind is not part of the protocol. |
| Activity public | `127.0.0.1:8700` | TLS 1.3, no client auth. |

`mtc.example.test` resolves to `127.0.0.1` by the test harness, not by the public DNS. The RA builds `http://mtc.example.test/.well-known/acme-challenge/{token}` (RFC 8555 §8.3) and GETs it on TCP port 80. The body must equal the key authorization. The test listener binds `0.0.0.0:80`, which accepts the RA's connection to `127.0.0.1:80`. Binding port 80 to the loopback address itself is refused on macOS 27. There is no alternate challenge port and no test-only base URL. If the wildcard bind fails, the acceptance test fails. RFC 8555 §8.3 says the server SHOULD follow redirects. v0 does not. A redirect is `urn:ietf:params:acme:error:connection` and the authorization becomes `invalid`. The redirect target is not a name the CA re-checks, and the harness serves the challenge on the name itself.

### Testbed bootstrap

`cargo test -p mtc-testbed` does not build `activity-mtcd` or `arkavo-ra`. Those crates live in other workspaces: `activity/Cargo.toml` has `exclude = ["mtc"]`, and `registration-authority` only path-depends on `ca-api`. `mtc-testbed/Cargo.toml` does not depend on them, and it does not depend on `tlog_cosignature`. PR 11 adds that dependency because the tile audit calls `SubtreeV1NoteVerifier`. The test invokes the three binaries by absolute path after:

```text
cargo build -p activity-mtc --bin activity-mtcd
```

run in `activity/mtc`,

```text
cargo build -p arkavo-ra --bin arkavo-ra
```

run in `registration-authority`, and

```text
cargo build -p arkavo-ca --bin arkavo-ca
```

run in `certificate-authority`. PR 8 does not shell out to `activity-mtcd`. Its test uses an in-process fixture that speaks the `add-checkpoint` / `add-entries` / `sign-subtree` handshake below, including a `202` ticket retry and a `sign-subtree` request that is rejected when the checkpoint still carries the CA signature.

Before those processes start, the testbed generates an ephemeral conventional PKI with `rcgen` 0.14. This is not an MTC and not a `Signer` key. Two ML-DSA-87 roots, each lifetime one day, `notBefore` sixty seconds ago:

| Root | Subject | What it issues |
|---|---|---|
| Server root | `CN=arkavo-testbed-server-root` | Four ML-DSA-65 server certificates, lifetime one hour, SAN `iPAddress` `127.0.0.1`: RA `:8444`, CA public `:8443`, CA restricted server identity on `:8445`, Activity `:8700` and `:8701`. |
| Client-auth root | `CN=arkavo-testbed-client-root` | One ML-DSA-65 client certificate, lifetime one hour, subject `CN=arkavo-testbed-ra`. No `serverAuth` EKU. This root issues nothing else. |

Files live under the test's temporary directory, keys mode `0600`: `pki/server-root.pem` and `.key`, `pki/client-root.pem` and `.key`, `pki/ra-server.pem` and `.key`, `pki/ca-public.pem` and `.key`, `pki/ca-restricted.pem` and `.key`, `pki/activity.pem` and `.key`, `pki/ra-client.pem` and `.key`, plus `bundle.json` and the three role PEMs (`ca/cosigner.pem`, `ca/log-operator.pem`, `activity/mirror.pem`).

`pqtls::server_config` builds a `WebPkiClientVerifier` over the whole `client_roots` store (`crates/ca-api/src/pqtls.rs`). Any chain to that store is accepted as a client. The restricted listener therefore passes only the client-auth root. It does not pass the server root. A server leaf presented as a client certificate does not chain and the handshake fails. COSE `kid` remains the issuance authorization. mTLS identifies the RA process.

The acceptance ACME client uses `instant_acme::Account::builder_with_root` on `pki/server-root.pem`, or `Account::builder_with_http` with a client whose only root is that PEM (`instant-acme` 0.8.6, `account.rs`). It must not call `Account::builder()`. That constructor uses the platform verifier, which will reject the loopback RA certificate. The RA's outbound client to `:8445` uses `pqtls::client_config` with the server root and the RA client identity.

Startup of `arkavo-ca` asserts that the server-root SPKI, the client-auth-root SPKI, every service-leaf SPKI, the RA client SPKI, and every `Signer` SPKI are pairwise distinct, and that neither infrastructure root is a `Signer` role. `bundle.json`'s `x509_roots_pem` stays `""` and must not contain either root. The MTC verifier does not load them. These certificates authenticate loopback services. They are not trust anchors for an MTC.

## API and Interface Changes

### RA: `https://127.0.0.1:8444/acme/`

All POST requests are RFC 8555 JWS. GET resources that RFC 8555 defines as POST-as-GET are POST-as-GET. An illegal identifier is `urn:ietf:params:acme:error:rejectedIdentifier`. An ACME `profile` string other than the two tokens below is `urn:ietf:params:acme:error:malformed` at the RA and is not forwarded. The CA never sees the ACME token. The RA translates before it builds `IssueRequest`, whose `profile` field deserializes only as `mtc-tls-server` or `x509-tls-server` (`crates/ca-api/src/types.rs`):

| ACME `new-order` `profile` | `IssueRequest.profile` |
|---|---|
| omitted, or `"mtc"` | `mtc-tls-server` |
| `"x509"` | `x509-tls-server`, which v0 rejects with `profile-unavailable` |
| any other string | not sent; RA returns `malformed` |

`GET /acme/directory`:

```json
{
  "newNonce": "https://127.0.0.1:8444/acme/new-nonce",
  "newAccount": "https://127.0.0.1:8444/acme/new-account",
  "newOrder": "https://127.0.0.1:8444/acme/new-order",
  "revokeCert": "https://127.0.0.1:8444/acme/revoke-cert",
  "keyChange": "https://127.0.0.1:8444/acme/key-change",
  "meta": {
    "termsOfService": "https://127.0.0.1:8444/acme/terms",
    "profiles": {
      "mtc": "https://127.0.0.1:8444/acme/profile/mtc",
      "x509": "https://127.0.0.1:8444/acme/profile/x509"
    }
  }
}
```

`meta.profiles` is informational and is not a citation of `draft-ietf-acme-profiles`, which was not opened. There is no `renewalInfo` URL. `x509` is advertised only so a client can see the name. An order that sends it is translated to `x509-tls-server` and becomes `invalid` when the CA returns `profile-unavailable`. The acceptance client omits `profile` or sends `mtc`, both of which become `mtc-tls-server`. `orders.profile` stores the CA wire name after translation, not the ACME token.

| Method | Path | Behavior |
|---|---|---|
| `HEAD`, `GET` | `/acme/new-nonce` | `Replay-Nonce`, at least 128 bits, stored until expiry. |
| `POST` | `/acme/new-account` | RFC 8555 §7.3. `onlyReturnExisting` supported. JWS `alg` of `ES256` or `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` with `kty` `AKP` (RFC 9964). `jwk` on create, `kid` afterwards. Reject `EdDSA` in v0 rather than accept a signature the RA does not verify. |
| `POST` | `/acme/acct/{id}` | POST-as-GET and account update. Deactivation supported. |
| `POST` | `/acme/acct/{id}/orders` | Order list. |
| `POST` | `/acme/key-change` | RFC 8555 §7.3.5. Inner and outer JWS. |
| `POST` | `/acme/new-order` | Identifiers, DNS only. Optional `"profile"` as in the map above. At most 10 orders per account per rolling hour, counted when the order row is inserted. The 11th is HTTP 429 `urn:ietf:params:acme:error:rateLimited`, creates no order, and does not call the CA. Returns authorizations and a finalize URL. |
| `POST` | `/acme/authz/{id}` | POST-as-GET. One `http-01` challenge. No `dns-01`, no `tls-alpn-01`. |
| `POST` | `/acme/chall/{id}` | Client acknowledges. RA performs `http-01`. On success the authz becomes `valid`. On failure, `invalid` with an ACME problem. The token is stored and is not logged. |
| `POST` | `/acme/order/{id}` | POST-as-GET of order state. |
| `POST` | `/acme/order/{id}/finalize` | CSR DER, base64url, in the JWS payload (`instant-acme`'s `Order::finalize_csr`). RA checks PoP and name set, then calls `POST /v1/issue`. Order moves to `processing`, then `valid` when status is `issued`, or `invalid` when the CA rejects. |
| `POST` | `/acme/cert/{id}` | POST-as-GET returns the standalone MTC as one PEM certificate with content type `application/pem-certificate-chain`. |

| `POST` | `/acme/revoke-cert` | RFC 8555 §7.6, account key or certificate key. RA calls `POST /v1/revoke` with `issuer: mtc` and the reason, limited to 0, 1, 3, 4, 5. |

`Accept: application/pem-certificate-chain-with-properties` is not implemented in v0. The server returns the PEM type above. Trust anchor IDs for the acceptance client come from the bundle, not from a `CertificatePropertyList`. That list is PLANTS §9.2 and is a later RA change.

Nonce, URL, and `kid`/`jwk` rules are RFC 8555 §6. A bad nonce is `urn:ietf:params:acme:error:badNonce` with a fresh nonce.

### CA restricted API

Listener `127.0.0.1:8445`. Every request body is a tagged COSE_Sign1, `Content-Type: application/cose; cose-type="cose-sign1"` (`COSE_SIGN1_MEDIA_TYPE`). Protected headers: `alg` −50, `kid` UTF-8, content type `application/json`. Unprotected `alg`, `kid`, or content type is rejected. Untagged COSE is rejected. Detached payload is rejected. External AAD is empty. Implementation: `sign_request` and `verify_request`.

Claims, as `envelope::Claims`:

```json
{
  "iss": "ra-1",
  "aud": "oid/1.3.6.1.4.1.32473.1001",
  "iat": 1797000000,
  "exp": 1797000060,
  "jti": "<base64url of at least 16 bytes>",
  "op": "issue",
  "body": {}
}
```

`sign_request` sets `exp = now + 60` and draws `jti` from 16 random bytes. The verifier rejects a `jti` that does not base64url-decode to at least 16 bytes.

The handler calls `verify_request` with `VerifierPolicy::new("oid/1.3.6.1.4.1.32473.1001")`, which allows only `MlDsaLevel::L87`. Then it checks the client table. Failures are RFC 9457 `application/problem+json` (`Problem` in `types.rs`):

| Condition | HTTP | `type` |
|---|---|---|
| Bad COSE, bad signature, unknown `kid`, wrong `aud` or `op`, time window, short `jti` | 401 | `urn:arkavo:ca:error:unauthorized` |
| Replay | 401 | `urn:arkavo:ca:error:replay` |
| Too many recent requests to remember for replay checks (`Retry-After`) | 429 | `urn:arkavo:ca:error:overloaded` |
| Body does not match the op's schema | 400 | `urn:arkavo:ca:error:malformed` |
| Policy refusal, including namespace, CAA, and PoP | 403 | `urn:arkavo:ca:error:policy` |
| `x509-tls-server` | 403 | `urn:arkavo:ca:error:profile-unavailable` |
| Same `request_id`, different body | 409 | `urn:arkavo:ca:error:conflict` |
| Unknown `issuance_id` or serial | 404 | `urn:arkavo:ca:error:not-found` |

Problem `detail` is a stable reason code (`caa-unsupported`, `caa-forbidden`, `caa-lookup-failed`, `pop-failed`, `name-set`, `validity`, `lint`, `namespace`, `validation-stale`, `wrong-client`, `forbidden-key`, `request-id`). It is not a stack trace and it does not echo the CSR.

| Reason | Meaning |
|---|---|
| `caa-unsupported` | Identifier is not a lower-case LDH `dns` name, or is outside `.test` while no CAA issuer domain is configured. |
| `namespace` | A name is not strictly below the client suffix, or there are more than 100 names. |
| `caa-forbidden` | RFC 8659 relevant RRset has `issue` properties and none names this CA's issuer domain, or it has an unknown property with the critical flag. |
| `caa-lookup-failed` | CAA could not be determined: timeout, `SERVFAIL`/`REFUSED`, malformed or mismatched reply, truncation without a TCP answer, or the 10-second per-request budget ran out. Fail closed; retrying later is safe. |

`POST /v1/issue`, `op = issue`, body = `IssueRequest`. On success, `202` and `IssueResponse`:

```json
{
  "issuance_id": "6f1c0c3e-7b2a-4e1a-9c2d-0a0b1c2d3e4f",
  "state": "logged",
  "serial": "0x1000000000000",
  "log_number": 1,
  "index": 0,
  "retry_after": 1
}
```

The `202` is returned only after the entry is durable on disk. `certificate_pem` is not in this response. `state` is `logged`, not `issued`.

`POST /v1/issue/status`, body `StatusRequest`. Response `StatusResponse`. v0 returns this only for an `issuances` row, whose `state` is `logged` or `issued` and whose `serial` is the required `0x` string. While the mirror checkpoint cosignature or the subtree cosignature is outstanding, `state` is `logged` and `certificate_pem` is absent. When both have verified, `state` is `issued` and `certificate_pem` is the standalone PEM. `landmark_certificate_pem` stays absent in v0. An unknown `issuance_id` is `404`. The CA never upgrades `logged` to `issued` by dropping the mirror cosignature, and it never reports `rejected` here.

`POST /v1/revoke`, body `RevokeRequest`. The serial must be one this `kid` requested, unless the client has `revoke-any`. Success:

```json
{ "status": "revoked", "revoked_at": 1797000100 }
```

A second revoke of the same serial with the same reason returns the original `revoked_at`. A different reason is `conflict` and does not rewrite history. Revocation does not remove the log entry. Before the handler returns `revoked`, it rebuilds the full MTC CRL, including the new serial, signs it with the CA cosigner, and replaces the DER served by `GET /crl/mtc-1001.crl`. `nextUpdate` stays one hour after `thisUpdate`. The acceptance test GETs the CRL immediately and must not sleep until `nextUpdate`. An empty CRL is still signed once at startup so the URL exists before the first revoke.

mTLS is required and is not sufficient. A client certificate that chains to the infrastructure root but whose COSE `kid` is not in the table is unauthorized. A valid COSE signature presented without the matching client certificate is rejected by rustls before the handler runs.

### CA public endpoints

| Path | MTC | Conventional X.509 |
|---|---|---|
| `GET /trust` | JSON index of the URLs below. | Same document. |
| `GET /trust/bundle.json` | Relying-party bundle. This is what clients pin. | Includes `x509_roots_pem`, empty in v0. |
| `GET /trust/mtc-ca-1001.pem` | The RFC 9925 certificate. | |
| `GET /trust/x509-roots.pem` | | Empty PEM file in v0, so the URL exists and contains no trust anchor. |
| `GET /crl/mtc-1001.crl` | DER CRL. Signature is ML-DSA-44 by the CA cosigner over `TBSCertList` (PLANTS §5.4, CQRP 2.4.3.3). Issuer DN is the CA DN. Entries are MTC serials. `thisUpdate` is the time the handler signed this generation. `nextUpdate` is one hour later. The revoke handler replaces this DER before it returns `revoked`. An empty revokedCertificates list is still signed and served. | |
| `GET /crl/x509-issuing.crl` | | Not served in v0. `404`. |
| `POST /ocsp`, `GET /ocsp/{base64}` | Not applicable. | v0 has no X.509 issuer. Every request gets an OCSP response with `responseStatus = unauthorized` (5), RFC 6960. The handler does not look at the issuer to decide this. No successful `CertStatus` is produced. |

`bundle.json` version 1. The `policy` and `revoked_ranges` members are an Arkavo application of PLANTS §7.1. They are not a C2SP document and not `tlog-policy`.

```json
{
  "version": 1,
  "mtc_cas": [{
    "ca_id": "32473.1001",
    "hash": "sha256",
    "ca_certificate_pem": "-----BEGIN CERTIFICATE-----\n...",
    "log_prefix_urls": ["https://127.0.0.1:8700/mtc/ca/32473.1001"],
    "cosigners": [
      {
        "id": "32473.1001",
        "role": "ca",
        "algorithm": "ML-DSA-44",
        "public_key_spki_b64": "<DER SPKI, standard base64>"
      },
      {
        "id": "32473.1002",
        "role": "mirror",
        "algorithm": "ML-DSA-44",
        "public_key_spki_b64": "<DER SPKI>",
        "operator": "Arkavo Activity; same operator; not independent"
      }
    ],
    "policy": {
      "require": ["32473.1001"],
      "quorum": { "min": 1, "of": ["32473.1002"] }
    },
    "revoked_ranges": [
      ["0", "281474976710656"],
      ["1688849860263936", "18446744073709551616"]
    ],
    "crl_urls": ["https://127.0.0.1:8443/crl/mtc-1001.crl"]
  }],
  "x509_roots_pem": ""
}
```

Each `revoked_ranges` member is a pair of decimal strings for a half-open interval `[start, end)`. The verifier parses them as integers, not as `u64`: the exclusive end `2^64` is `18446744073709551616` and does not fit in a `u64`. It recomputes `[0, minSerial)` and `[maxSerial+1, 2^64)` from the CA certificate and rejects the bundle if `revoked_ranges` does not include both. With `minSerial = 2^48` and `maxSerial = (5 << 48) | (2^48 − 1) = 1688849860263935`, those pairs are `["0", "281474976710656"]` and `["1688849860263936", "18446744073709551616"]`. A bundle that lists only the lower range is rejected. Extra ranges are unions. `require` must include the CA id. `quorum.min` of the mirror ids must be at least 1 in v0. A bundle that sets `min` to 0 is rejected by the acceptance client. Unknown `role` values are rejected. SPKI bytes must match the CA certificate's SPKI for the CA cosigner and must parse with `MlDsaPublicKey::from_spki_der`. `x509_roots_pem` is empty and must not contain the testbed server root or the client-auth root.

### Activity

Submission prefix `https://127.0.0.1:8701/mtc/mirror`. Monitoring prefix `https://127.0.0.1:8700/mtc`. CA prefix `https://127.0.0.1:8700/mtc/ca/32473.1001`. Origin of log 1 is `oid/1.3.6.1.4.1.32473.1001.0.1`. Origin hash is lowercase hex SHA-256 of that origin string, with no newline.

| Method | Path | Body |
|---|---|---|
| `POST` | `/mtc/mirror/add-checkpoint` | tlog-witness request: `old <size>` line, up to 63 base64 proof hashes, blank line, CA-signed checkpoint. Parsed by `tlog_witness::parse_add_checkpoint_request` and checked by `validate_add_checkpoint_request`. Unknown origin: `404`. Bad CA signature: `403`. Old size mismatch: `409` with `Content-Type: text/x.tlog.size` (`CONTENT_TYPE_TLOG_SIZE`). Proof failure: `422`. Success: `200` with an empty body (tlog-mirror allows this). The mirror updates the pending checkpoint, retains the CA signature, and must not add its own signature in this call. An empty body is not a mirror cosignature. |
| `POST` | `/mtc/mirror/add-entries` | `Content-Type: application/octet-stream`. Header is `tlog_mirror::wire::AddEntriesRequestHeader`: origin length, origin, `upload_start`, `upload_end`, `ticket_size`, ticket. Then entry packages from `package_ranges`, each a 16-bit length-prefixed entry run plus at most 63 subtree-consistency hashes. The first request uses an empty ticket. `upload_end` is the pending checkpoint size. Each package is checked with `tlog_core::verify_subtree_consistency_proof` against that pending checkpoint, which still carries the CA signature. A package that does not match is `422` and is not stored. `202` and `409` use `Content-Type: text/x.tlog.mirror-info`: pending size, next entry, base64 ticket, each line ending in `U+000A`. `200` is one or more note signature lines, each starting with `U+2014`, and those lines are the mirror key's checkpoint cosignatures (tlog-mirror, same body as a witness `add-checkpoint` success). The mirror persists that checkpoint before it responds. |
| `POST` | `/mtc/mirror/sign-subtree` | tlog-witness `sign-subtree`, parsed by `parse_sign_subtree_request`. The reference checkpoint must contain exactly one note signature, and that signature must be this mirror's own key (tlog-witness: anything else is `400` or `403`). The CA-signed note is not a legal reference checkpoint. Response `200` is the base64 ML-DSA-44 subtree signature and a newline. The signed message has `timestamp = 0`. |
| `GET` | `/mtc/<origin-hash>/checkpoint` and `/mtc/ca/32473.1001/1/checkpoint` | The public note. `Content-Type: text/plain; charset=utf-8`. This artifact is not the `sign-subtree` input. It carries both the retained CA signature and the mirror signature, both `subtree/v1`. `Cache-Control` of a few seconds. No redirects (tlog-tiles). |
| `GET` | `…/tile/<L>/<N>[.p/<W>]` and `…/tile/entries/…` | `tlog_tiles::TlogTile` bytes. `Content-Type: application/octet-stream`. Immutable cache headers. Full tiles are 256 hashes, 8192 bytes. |
| `GET` | `/mtc/ca/32473.1001/1/landmarks` | The accepted mtc-tlog document. Before the first real landmark, serve the specified empty document (`0` then `0 0`). |

Entry bundles are length-prefixed the way `activity-log`'s `encode_bundle` already does for tlog-tiles (16-bit big-endian length, entry bytes), with the entry being the `MTCLogEntry` encoding, not an `activity_core` entry. Partial tiles use the `.p/<W>` suffix from tlog-tiles.

`POST /mtc/mirror/landmarks` is not in v0. PR 6 serves the static empty mtc-tlog document and does not accept a landmark upload. `verify_request` cannot authenticate that upload: it accepts only a JSON `Claims` object (`op`, `body`, the CA audience, `jti`). A later publisher, not this PR sequence, uses a different message and must not call `verify_request`. That message is a tagged COSE_Sign1. Protected headers are `alg` −50, the log-operator `kid`, and content type `text/plain`. The payload is the exact mtc-tlog document bytes, with no JSON wrapper. A detached payload is rejected. `aud` is the log origin. Activity compares those payload bytes to the document it publishes, then applies the mtc-tlog grammar. Failure publishes nothing.

The mirror cosigner's additional statement is the tlog-mirror statement: the entries through this checkpoint are durably stored and available at the monitoring prefix. It does not claim domain validation. That claim is only the CA cosigner's (PLANTS §5.4).

### Issuance sequence

```mermaid
sequenceDiagram
  participant C as ACME client
  participant RA
  participant CA
  participant A as Activity mirror
  C->>RA: newAccount, newOrder (ES256 JWS)
  RA-->>C: http-01 challenge
  C->>RA: POST challenge
  RA->>C: GET /.well-known/acme-challenge/token
  C->>RA: finalize(ML-DSA-65 CSR)
  RA->>RA: PoP and name set
  RA->>CA: POST /v1/issue
  CA->>CA: policy, then durable MTCLogEntry
  CA-->>RA: 202 logged
  CA->>CA: CA-signed checkpoint and split_interval
  CA->>A: add-checkpoint (CA signature only)
  A-->>CA: 200 empty body
  CA->>A: add-entries, empty ticket
  A-->>CA: 202 mirror-info, or 200 mirror signature lines
  CA->>CA: note with exactly that one mirror signature
  CA->>A: sign-subtree (mirror-signed note)
  A-->>CA: subtree signature, timestamp 0
  CA->>CA: MTCProof, state=issued
  RA->>CA: POST /v1/issue/status
  CA-->>RA: issued PEM
  RA-->>C: order valid, standalone PEM
  C->>S: rustls server loads PEM and ML-DSA-65 key
  RP->>S: TLS 1.3 X25519MLKEM768
  RP->>RP: MTC verify, then CertificateVerify
  RP->>A: GET checkpoint and tiles
```

The background job runs one instance at a time (PLANTS §6.3). One checkpoint covers every entry appended since the previous checkpoint. Let that half-open index interval be `[lo, hi)`.

1. Cover `[lo, hi)` with one call to `Subtree::split_interval` before any mirror call. For a one-entry interval the second half is empty (`lo == hi`). The CA cosigner signs only a half with `lo < hi`, using `build_cosigned_message` and `timestamp = 0`. For each new index, the certificate will embed the half for which `Subtree::contains(index)` is true. Do not embed the checkpoint subtree `(start = 0, end = tree size)` unless that pair is the selected half. `split_interval(0, 1)` returns `([0, 1), [1, 1))`, so the acceptance certificate uses `[0, 1)`. `split_interval(0, 2)` returns `([0, 1), [1, 2))`, so each entry uses its own half and neither certificate uses `[0, 2)`. The wrong half fails inclusion and must not be issued.
2. Sign the checkpoint with the CA cosigner: `timestamp` is the current POSIX second, `start = 0`, `end = hi`. This note is the `add-checkpoint` body. `add-checkpoint` may return an empty `200`. That response does not contain a mirror signature. A `403` or `422` on this call is not retried with the same body. The entries stay `logged`.
3. An `add-checkpoint` size conflict supplies the mirror’s previous size. Build the consistency proof from that size and retry. Upload one canonical entry package per request and resume from the next index and ticket supplied by the mirror. Bound retries when the mirror stops advancing.
4. Verify each line with `SubtreeV1NoteVerifier` for cosigner name `oid/1.3.6.1.4.1.32473.1002`. `NoteVerifier::verify` reconstructs `start = 0`, `end = checkpoint size`, and takes the timestamp from the first eight bytes of the signature blob. Accept a line only when verification succeeds and that timestamp is not more than 60 seconds in the future. The mirror chooses this timestamp when it signs. It is not required to equal the CA cosigner's timestamp. Ignore unknown keys, as tlog-witness requires. If no line verifies, `certificate_pem` stays empty. If more than one line verifies under this single key, keep the one with the greatest timestamp and discard the rest. The reference note still carries exactly one signature.
5. Build the `sign-subtree` reference checkpoint from the same checkpoint text plus exactly that one mirror signature line. Do not include the CA signature line. For each covering half required by a pending issuance, including halves from earlier checkpoints, send `subtree <start> <end>`, the base64 subtree hash, the consistency proof from that subtree to the checkpoint (at most 63 lines), a blank line, and that note. A `403` from sending the CA-signed note is a client bug. Do not retry that body, and do not go back to `add-checkpoint` to "fix" it. A `422` is a bad proof. Correct the proof if it was built wrong. Do not resubmit the CA note. No verified mirror checkpoint signature, or a subtree signature that fails step 6, leaves `certificate_pem` empty and `state` at `logged`.
6. Verify the returned subtree signature with `SubtreeV1NoteVerifier::verify_subtree` at `timestamp = 0` before moving the row to `issued`. The public GET checkpoint, which carries both signatures, is not substituted for the reference note in step 5.

The job does not issue a certificate signed only by the CA. Entries stay `logged` until step 6 succeeds.

## Data Model

### RA

SQLite, WAL, file mode `0600`, via `rusqlite` (already a dependency, unused). No other store.

`accounts`: `id` (ACME id), `jwk_thumbprint` unique, `jwk_json`, `status` (`valid`, `deactivated`, `revoked`), `contacts_json`, `created_at`.

`orders`: `id`, `account_id`, `status` (`pending`, `ready`, `processing`, `valid`, `invalid`), `profile` (the CA wire name `mtc-tls-server` or `x509-tls-server` after the ACME map, never the token `mtc` or `x509`), `identifiers_json`, `csr_der`, `issuance_id`, `certificate_pem`, `not_before`, `not_after`, `expires`, `error_type`, `error_detail`. An order counts toward the 10-per-hour limit when this row is inserted.

`authorizations`: `id`, `order_id`, `identifier_type`, `identifier_value`, `status`, `expires`.

`challenges`: `id`, `authz_id`, `type` (`http-01`), `token`, `status`, `validated_at`, `error_type`. The token is required to answer the challenge. It is not copied into `tracing` fields.

`nonces`: `nonce` primary key, `expires`.

`ca_calls`: `order_id`, `request_sha256`, `issuance_id`, `http_status`, `created_at`. Stores the hash, not the COSE bytes. The CA is the system of record for the signed request.

### CA

SQLite is the operational index. The log itself is the tile directory. Both must agree or the process refuses to start.

`clients`: `kid` primary key, `issuer_name`, `profiles_json`, `namespace_suffix`, `revoke_any`, `spki_sha256`. Populated from configuration, not from the network. In the current implementation the client is the in-memory `Client` built from flags: `namespace_suffix` comes from `--ra-namespace-suffix` (default `.test`).

`issuances`: `issuance_id` primary key, `client_kid`, `request_id`, unique `(client_kid, request_id)`, `body_sha256`, `profile`, `state` (`logged` or `issued` in v0), `serial` as the `0x` text from `format_serial` (required once the row exists, matching `StatusResponse.serial`), `log_number`, `log_index`, `csr_der`, `identifiers_json`, `not_before`, `not_after`, `certificate_pem`, `detail`, `request_sha256`, `created_at`. `IssuanceState::Rejected` is not written. A policy refusal has no row here. `detail` stays unused in v0.

`revocations`: `serial` primary key, `issuer` (`mtc` or `x509`), `reason`, `revoked_at`, `client_kid`.

`requests`: `request_sha256` primary key, `kid`, `op`, `received_at`, `cose_bytes`. This table is the audit copy of the signed request. It is not a tracing target. File and backup permissions match the key directory.

`log_heads`: `log_number` primary key, `committed_size`, `checkpoint_note`.

SQLite reserves the request ID, issuance ID, serial, and index together with the exact encoded entry in an append intent. The row becomes visible after the durable append and byte comparison at the reserved index. Startup validates stored issuance metadata against the log and finishes an interrupted intent. A legacy orphan requires matching private recovery data. Startup stops on a mismatch.

### Activity

No SQLite in v0. Per origin:

- tile directory using `TlogTile::path`
- `checkpoint` note
- `pending-checkpoint` note and `tlog_mirror::TicketSealer` state
- `landmarks.txt`, the published document
- mirror cosigner PEM, mode `0600`

`activity-log`'s checkpoint is signed by `activity_core::note::MlDsa87NoteSigner` with signature type `activity.arkavo.net/ml-dsa-87-sha384/v1` and a SHA-384 key id (`activity/crates/activity-core/src/note.rs`). That signer must not be used under `activity/mtc`. Mirror signatures are `SubtreeV1CheckpointSigner` / `SubtreeV1NoteVerifier` (ML-DSA-44, signature type byte `0x06`, SHA-256 key id, 32-byte hash in `CosignedSubtree`).

## Relying-Party Verification

The acceptance client reads `bundle.json` from a file path. It may also fetch `/trust/bundle.json` during setup; the test compares the file to that response once, then drops the network trust in the CA's TLS name for the verification process. Verification does not use WebPKI and does not use `id-alg-unsigned` as a signature.

Handshake path, in order. Any failure aborts. There is no fallback to a classical group or to "CA signature only".

1. **Trust bundle.** `mtc-rustls` parses `bundle.json`, parses the CA certificate with `x509-cert`, checks `id-alg-unsigned` and a zero-length `signatureValue`, checks the subject DN and SKI, checks the critical MTC extension, and checks that the bundle SPKI equals the certificate SPKI. Rejects `quorum.min < 1`. Computes `[0, minSerial)` and `[maxSerial+1, 2^64)` and rejects the bundle unless both appear in `revoked_ranges`. Range ends are decimal integers, not `u64`, because `2^64` does not fit. Extra ranges are unions. **Gap:** `mtc-rustls/src/lib.rs` is empty.
2. **Parse the leaf.** `mtc` requires `signatureAlgorithm` `id-alg-mtcProof` with parameters omitted. Intermediates must be empty. **Gap:** `mtc/src/lib.rs` is empty.
3. **Decode `MTCProof`.** Reject if the BIT STRING length is not a multiple of 8 or if trailing bytes remain (PLANTS §7.2 steps 1–2). Reject duplicate or unordered `cosigner_id`s. Reject IDs longer than 32 bytes.
4. **Serial.** Reject negative or wider than 64 bits. Reject if the serial is inside a revoked range (step 4). `index` is the low 48 bits. `log_number = serial >> 48`. Reject `log_number == 0`.
5. **Rebuild the entry.** Copy version, issuer, validity, subject, unique IDs, and extensions from the TBS. Set `subjectPublicKeyAlgorithm` from the SPKI. Set `subjectPublicKeyInfoHash` to SHA-256 of the SPKI DER. Encode `MTCLogEntry` type `tbs_cert_entry` (1) with the proof's extensions (empty). `entry_hash = tlog_core::record_hash(entry)`.
6. **Inclusion.** `tlog_core::evaluate_subtree_inclusion_proof` for `Subtree::new(start, end)` and this index. Failure rejects. This is PLANTS §7.2 step 10.
7. **Landmarks.** v0's acceptance client has no trusted subtree list, so step 11 of §7.2 does not succeed. Control passes to the cosigner check. A later client may accept a landmark subtree only after `verify_subtree_consistency_proof` against a checkpoint that meets the same quorum (PLANTS §7.4).
8. **Cosignatures.** For each required id, rebuild `CosignedSubtree` with `build_cosigned_message`: cosigner name from the id, `timestamp = 0`, log origin from `log_number`, `start`, `end`, and `expected_subtree_hash`. Verify ML-DSA-44 with `MlDsaPublicKey::verify`. Unrecognized ids are ignored (PLANTS §7.2 step 12), which is why GREASE would be safe, but v0 certificates do not carry GREASE. The CA id is required. At least one id in the mirror quorum is required. Missing either one rejects.
9. **Name and lifetime.** `notBefore <= now < notAfter`. SAN contains the DNS name, and no name constraint logic beyond the SAN the profile allows. `keyUsage` and `extKeyUsage` match the profile. These checks live in `mtc-rustls`, not in webpki. `rustls-webpki` 0.103.17 does not understand `id-alg-mtcProof`; `WebPkiServerVerifier` is the wrong verifier for this certificate. `pqtls::server_config` uses webpki and is correct for the RA, CA, and Activity service certificates, which are ordinary ML-DSA X.509, and wrong for the subscriber MTC.
10. **rustls hook.** Implement `rustls::client::danger::ServerCertVerifier` (`rustls` 0.23.48, `src/verify.rs`). `verify_server_cert` runs steps 2–9. A non-empty `ocsp_response` is `CertificateError::BadEncoding` or `InvalidCertificate`, not a successful staple: OCSP is not MTC revocation. `verify_tls13_signature` checks CertificateVerify with the leaf SPKI and `pqtls::signature_algorithms` (ML-DSA-44/65/87 only). `verify_tls12_signature` returns an error.
11. **Group.** After the handshake, the acceptance client reads the negotiated group from rustls and requires `NamedGroup::X25519MLKEM768`. `MLKEM1024` is allowed by the server provider and is not the acceptance client's requirement. Any other group fails the test. The server offered only the two PQ groups, so a classical client cannot connect.

CRL checking is a flag on the verifier, default off for the first positive handshake in the test and on for the revocation case. When on, the verifier fetches `crl_urls` (or reads a file the test downloaded), checks the ML-DSA-44 signature with the CA cosigner key, and rejects a serial that appears. It does not fetch OCSP. The verifier checks the issuer and requires the verification time to fall within `[thisUpdate, nextUpdate)`. The CA refreshes the CRL in the last five minutes of its one-hour validity window.

Independent audit, same client, after the handshake, in `mtc-testbed` rather than inside `verify_server_cert`:

1. `GET` the CA-prefix checkpoint and the monitoring-prefix checkpoint. The notes must be identical and must verify under both cosigner keys via `SubtreeV1NoteVerifier`.
2. Re-encode the `MTCLogEntry` from the certificate and compare those bytes to the entry in the tile bundle at `index`.
3. `tlog_core::verify_subtree_consistency_proof` from the certificate's `[start, end)` to the checkpoint size, using hashes read from the tiles.
4. A mismatch is a failed test, not a handshake fallback.

Negative cases the test must observe as handshake or audit failure: flip one inclusion-proof byte; remove the mirror cosignature and re-encode; put the serial in an extra revoked range; present the certificate for a different SNI; configure a client provider that offers only `X25519`.

## What Is Implemented, Stubbed, and Missing

### Implemented

`arkavo-ca-api`:

- `types.rs`: `Profile`, `IssueRequest`, `IssueResponse`, `StatusRequest`, `StatusResponse`, `RevokeRequest`, `RevokeResponse`, `Problem`, `format_serial`, `parse_serial`.
- `envelope.rs`: `sign_request`, `verify_request`, `ReplayGuard`, `VerifierPolicy::new`.
- `keys.rs`: `MlDsaKey`, `MlDsaPublicKey`, PKCS#8 PEM, SPKI checks, permission checks.
- `pqtls.rs`: `provider`, `server_config`, `client_config`, group and signature restrictions.

Tests covering those four modules passed (`cargo test -p arkavo-ca-api --offline`, 9 passed).

`activity-log` and `activity-core` implement a different log: `LogWriter::append`, `DirTiles`, `ingest::router` mounted only at `POST /v1/entries`, `MlDsa87NoteSigner`. Reuse the tile-file durability approach. Do not reuse the types.

azul `6e38b1cff99c4efd94cf325b8b35a2c76c2c8acd` is already a git dependency of both MTC workspaces, without `sha384`: `Subtree::split_interval`, `evaluate_subtree_inclusion_proof`, `verify_subtree_consistency_proof`, `build_cosigned_message`, `tlog_witness` parsers, `tlog_mirror::wire`.

`instant-acme` 0.8.6 `Order::finalize_csr` accepts an externally built DER CSR. `rcgen` 0.14 with `aws_lc_rs_unstable` is already a workspace dependency for building that CSR. This document does not claim an ML-DSA CSR has been generated in this workspace; no such test was run.

### Stubbed

Empty library roots and empty `main` functions listed in Background. Cargo manifests already depend on the crates they will need (`arkavo-ca/Cargo.toml` depends on `mtc`, `tlog_*`, `axum`, `rusqlite`; `arkavo-ra/Cargo.toml` depends on `arkavo-ca-api`; `activity-mtc/Cargo.toml` depends on `tlog_witness`, `tlog_mirror`, `tlog_cosignature`). Dependencies are not behavior.

### Missing, in the order the acceptance test needs them

1. `mtc`: `MTCLogEntry`, `TBSCertificateLogEntry`, `MTCProof`, trust-anchor ID encode/decode, CA certificate builder, subscriber certificate builder. Copy the RELATIVE-OID encoder from `azul/crates/bootstrap_mtc_api/src/relative_oid.rs` (BSD-3-Clause) into `mtc`. Do not depend on `bootstrap_mtc_api`. Its `ID_ALG_MTCPROOF` is `1.3.6.1.4.1.44363.47.0` and its `MtcProof` layout is draft-davidben-05 (no extensions field, `start`/`end` as `u64` rather than the draft-09 `uint48` inside the proof).
2. `Signer` and startup distinctness check. Not present. `MlDsaKey` is the software backend only.
3. Issuance log: durable append, checkpoint, `split_interval`, recovery that fails closed. Not present.
4. Policy module. Not present. The `.test` gate therefore does not exist yet, which means the CA must not be exposed even on loopback until it does.
5. `activity-mtcd` HTTP. Not present. Parent activity CI will not compile it until a job is added.
6. CA HTTP routes. Not present.
7. CA-to-mirror client and standalone assembly. Not present. Without the `add-entries` signature line being the only signature on the `sign-subtree` note, `state` cannot become `issued`.
8. RA ACME. Not present. Without this, no client can register.
9. `mtc-rustls` `ServerCertVerifier`. Not present. Without this, rustls will reject `id-alg-mtcProof` or, worse, a mistaken webpki configuration could skip it. The implementation must not call `WebPkiServerVerifier` on an MTC.
10. `mtc-testbed` harness. Not present.
11. MTC CRL builder and verifier flag. Not present. The revoke handler must sign and publish the new DER before it returns `revoked`.
12. Landmark allocation beyond serving the empty mtc-tlog document. Not required to download the standalone certificate.

`docs/architecture.md` §9 says several of these are "the plan". They are still unwritten.

## Alternatives Considered

### A. CA-authoritative log and Activity as mirror, versus Activity as the only log

**Recommendation: CA-authoritative log, Activity as mirror and cosigner.**

Activity-as-only-log matches a loose reading of "append-only certificate issuance log" and would let the CA be a stateless signer. It conflicts with PLANTS §5.2 and §6.3: serials are log indexes, the CA cosigner certifies entries by signing subtrees of a log it operates, and there is no public add-entry API for a third party to sequence. It also puts the availability of issuance on Activity's write path and would require the CA to sign hashes it did not compute. The mirror split keeps the public tile service, the independent cosignature, and the ability to add another mirror later without moving the sequencer.

### B. ACME inside the CA, versus a separate RA

**Recommendation: separate RA.**

Embedding ACME in `arkavo-ca` is fewer processes and matches how small CAs are usually built. It also puts challenge tokens, account keys, and the cosigner key in one address space, and it makes every future enrollment protocol a change to the signer. The CA API in `ca-api` was built with no ACME types specifically so that a second front end can submit the same `IssueRequest`. The cost is the COSE hop and the fact that DCV evidence is not cryptographic. That cost is accepted; the `.test` gate and the public log are what keep a compromised RA visible.

### C. Reuse the SHA-384 activity log for MTC, versus a nested SHA-256 workspace

**Recommendation: nested workspace `activity/mtc`, which already exists and is empty.**

One log would avoid a second process. It is not available. Enabling `sha384` on the activity workspace changes `tlog_core::HASH_SIZE` to 48 for every crate in that build (`tlog_core/src/lib.rs` documents this). mtc-tlog forbids that for MTC. `activity_core::entry::Entry` is a CBOR envelope plus TDF parts (`activity/docs/entry-format.md`); an `MTCLogEntry` is not that structure, and the leaf hash would not be RFC 9162's `0x00 || entry` over the MTC encoding if it went through `activity_log::leaf_hash`. A hash-generic `tlog_core` is worth proposing upstream and is not a prerequisite. Until then, two workspaces is the correct build.

### D. tlog-policy or cosigners.json as the trust bundle

Rejected for certificate verification. `tlog-policy` covers checkpoint quorums and says certificate keys are out of scope. `cosigners.json` is Chrome's file and the policy forbids other clients from treating it as a trust anchor. The JSON bundle in this document is explicit about being an application profile of PLANTS §7.1.

## Security and Privacy

### Assets

CA cosigner seed, mirror cosigner seed, log-operator seed, RA COSE key, service TLS keys, issuance log (pre-certificate names and public keys), ACME account keys, challenge tokens, the trust bundle.

### Adversaries and fail-closed controls

| Adversary | What they try | Control that fails closed |
|---|---|---|
| Network attacker | Forge an account, replay a JWS, or read the control plane later | RFC 8555 nonces and URL binding. TLS 1.3 with only `X25519MLKEM768` and `MLKEM1024` (`pqtls::provider`). Classical groups are not configured, so the handshake fails rather than downgrading. |
| Malicious subscriber | Finalize a CSR for a name they do not control, or for a non-`.test` name | RA DCV and the CA's independent name-set, PoP, namespace, and CAA checks. By default public names never reach the log; with a configured suffix only names under it whose CAA permits this issuer do. |
| Malicious or compromised RA | Submit an issuance the subscriber did not ask for, or replay a CA request | CA policy, PoP, namespace, 1-hour validation age. COSE `aud`, `op`, `iat`, `exp`, `(kid, jti)`. mTLS. The log makes the issuance public at Activity. The CA cannot cryptographically re-check DCV; that is the accepted v0 residual and the reason non-`.test` names are refused. |
| Compromised CA cosigner | Sign a subtree the policy did not build, or sign a `TBSCertificate` directly | `Signer` is role-bound and does not accept RA-supplied bytes. Startup rejects shared SPKIs. PLANTS §5.4 forbids using this key for `TBSCertificate`; the only messages the CA cosigner handle is given are `CosignedSubtree` and `TBSCertList`. Mirror quorum stops a relying party that still has an honest mirror. A cosigner compromise is still fatal for clients who accept that cosigner's history; the mitigation is serial-range distrust and key retirement, not a silent reissue. |
| Equivocating CA | Show one tree to the client and another to monitors | Client requires the mirror signature. Mirror will not sign two inconsistent trees (`validate_checkpoint_transition`). Monitors read the mirror's tiles. |
| Malicious mirror | Invent entries, drop entries, or cosign a tree the CA did not sign | `add-entries` proofs against the CA-signed checkpoint. The CA accepts a subtree signature only after `add-entries` returned a checkpoint signature from `32473.1002` and `sign-subtree` was given that signature alone. Clients check the subtree signature again. |
| Compromised log-operator key | Publish a false landmark file | Landmarks are not on the v0 verification path. When they are, §7.4 still requires a consistency proof to a quorum checkpoint. A landmark file alone is not trust. |

### Privacy

v0 logs DNS names that are under `.test` and the subject's public key. It does not log account contact contents at `info`. Challenge tokens, key authorizations, PKCS#8, COSE private keys, and raw JWS signing input do not appear in tracing. The CA audit table stores COSE request bytes so an operator can reproduce a decision; that file is treated as key material for backup purposes. Subscriber names in the public mirror are the point of the log; do not put personal contact data into the CSR subject. The subject is empty.

## Observability

`tracing` JSON logs, one event per lifecycle step, with `target` `arkavo_ra`, `arkavo_ca`, or `activity_mtc`.

| Event | Fields | Level |
|---|---|---|
| `order.created` | account id, order id, names, profile | info |
| `challenge.result` | authz id, name, method, status | info |
| `ca.call` | op, `request_sha256`, issuance id or problem type | info |
| `issuance.appended` | serial, index, profile | info |
| `issuance.rejected` | problem `type`, reason code. Synchronous `403`. No `issuances` row. | warn |
| `caa.checked` | client kid, request id, name, verdict (`permitted`, `forbidden`, `lookup-failed`, `timeout`) | info |
| `issuance.issued` | serial, checkpoint size | info |
| `mirror.rejected` | origin, HTTP status from Activity | warn |
| `verify.rejected` | reason code, serial if parsed | warn |

Never fields: `token`, `keyAuthorization`, `csr` private key, PEM `PRIVATE KEY`, JWS signature, COSE signature, `cose_bytes`.

Fail-closed rejections are the `warn` events above plus counters `ca_policy_rejected_total{reason}`, `ca_envelope_rejected_total{reason}`, `mirror_rejected_total{status}`, `rp_verify_rejected_total{reason}`. An operator detects a stuck issuance by `state=logged` older than 30 seconds (`ca_issuance_logged_age_seconds`) and a dead mirror by `mirror.rejected` or by the public checkpoint size lagging `log_heads.committed_size` by more than two checkpoint intervals. v0 alerting is the test harness asserting those counters stay at zero on the success path, and a log scrape of `issuance.rejected`. No pager is in scope.

Audit: an accepted issuance is the `requests` row plus the log entry. A policy refusal is the `requests` row and the `403`. It is not an `issuances` row. Revocation is the `revocations` row and the CRL the revoke handler has already replaced. Activity's mirror is the public audit of what was actually certified.

## Rollout

v0 does not depend on a browser trusting Arkavo. The acceptance test is the exit criterion for this document.

| Phase | What changes | What remains blocked |
|---|---|---|
| P0, this experiment | The acceptance test. Loopback, `.test`, software `Signer`, one log, one same-operator mirror, `http-01`, standalone MTC, CRL. | Public names, browsers. |
| P1, private enrollment | Arkavo PEN and new trust anchor IDs. HSM backend of `Signer` that still cannot export. CAA implementation, at which point the `.test` suffix check is replaced by "CAA permits this issuer, else refuse" (implemented as an opt-in gate; see [CAA gate](#caa-gate-for-names-outside-test)). Multi-perspective `http-01`. `dns-01`. Signed bundle distribution. Landmark-relative certificates and a client that checks §7.4. RFC 9773 `renewalInfo`. External MTC linter. | Browser inclusion. The mirror is still the same operator, so CQRP 2.4.5 is not met. |
| P2, independent transparency | A second organization runs `activity-mtc` or any tlog-mirror, with its own cosigner ID, and the bundle quorum names that id. Arkavo's mirror can keep serving. Witnesses, if added, are additional cosigners, not a replacement for the mirror. | CQRP eligibility (policy 1.1) unless the operator ran a usable CT log before 2026-02-01, which this design does not assume. `cqrp-apply.md` says a wider applicant pool is only expected in 2027H2, and only after time as a mirroring operator. |
| P3, public TLS names | CP/CPS, audits, incident reporting, status page (CQRP 2.1), BR DCV, MPIC, CAA, lint mapping. PEN must already have shipped in P1. | Chrome still does not trust the bundle. |
| P4, CQRP application | Three to six ML-DSA-44 cosigner keys, reserves offline, at most five logs, landmark cadence within CQRP 2.6.2 (about hourly, at most 220 landmarks in 7 days), ARI reports, `mtc-disclosures.json`, then the Chromium issue template. FIPS 140-3 Level 3 or CC EAL 4+ for the CA cosigner (CQRP 2.6.1), with the CMVP ML-DSA exception only until 2029-01-01. | Not started. Inclusion is not implied by finishing P0. |

Distrust, when it is needed, is removal of the CA from the bundle or a lowered `maxSerial` (PLANTS §7.5). That is an out-of-band bundle update. There is no browser CRL for the trust anchor.

## Risks

| Risk | Severity | Mitigation |
|---|---|---|
| Documentation PEN shipped past the experiment | High for any public name; none for `.test` | The `.test` gate and a bundle `ca_id` that verifiers treat as experimental. Public enrollment is a different CA id, not a config flag on this one. |
| Same-operator mirror does not detect a split view against the operator | High against an operator who is the adversary; low against a network attacker | Stated in the bundle `operator` field. P2 adds an independent cosigner before any public trust claim. v0 clients still require the mirror signature so the CA process alone cannot mint a certificate the Activity process did not see. |
| RA compromise mints `.test` certificates | Medium | Public log, PoP, namespace, and the `new-order` limit of 10 orders per account per rolling hour (`rateLimited`, no CA call). No path to public names. |
| `id-alg-mtcProof` accidentally verified by webpki or ignored | High | `mtc-rustls` is a separate verifier. Tests must show `WebPkiServerVerifier` is not constructed for the MTC client. Non-empty OCSP staple fails. |
| Log database and tiles diverge | High | Startup reconciliation fails closed. No automatic re-issuance. |
| Software cosigner copied off the host | High relative to CQRP, accepted for v0 | File mode, no export method, separate hosts for RA and CA. HSM is P1, not a v0 pretend. |
| Checkpoint issued without the mirror, and a bug treats it as `issued` | High | State machine test: `certificate_pem == None` whenever the mirror signature has not verified. |
| azul `Subtree` comment is mistaken for a different subtree rule than PLANTS-09 | Medium | Call `Subtree::new` and test it against PLANTS Appendix C. Do not reimplement from the comment. |
| `cqrp-testing.md` v0.1.0 tile pin implemented by mistake | Medium | This document targets tlog-tiles v1.0.0. Tile paths come from `TlogTile`, not from a hand-rolled layout. |
| Wider `iat` window than the old prose | Low | The code's predicate is the contract. Replay and `exp` still bound use. Tightening is a behavior change and is not required for acceptance. |
| Activity parent CI green while `mtc/` is broken | Medium | Separate CI job. The parent `exclude` hides it today. |

## Open Questions

1. **When should Arkavo apply for an IANA PEN?** v0 does not need an answer. Public enrollment does. The new PEN changes every trust anchor ID, origin string, and the CA certificate, so it should happen before any non-test bundle is distributed, not after.
2. **Should the demo script also complete `x509-tls-server` in the same run?** The acceptance test does not. The CA returns `profile-unavailable` for that profile until a follow-on change loads an ML-DSA-65 issuer and serves `/crl/x509-issuing.crl` and a real OCSP responder. Say if the demo should wait for that follow-on.
3. **When is `dns-01` required?** Not for acceptance. It is the first method that matters for names the RA cannot HTTP-fetch. It should land with CAA and multi-perspective validation, not before the `.test` gate is removed.

These are decided and are not open: `.test` only by default (names outside it only through the opt-in CAA gate), `http-01` only, software `Signer`, one log, one mirror cosigner, standalone MTC as the deployed certificate, ML-DSA-65 subscriber, ML-DSA-44 cosigners, ML-DSA-87 inter-service COSE, ES256 account JWS for the `instant-acme` client, SHA-256 log, CA as sequencer.

## References

- `certificate-authority/docs/architecture.md` (superseded where it disagrees with this document or with `arkavo-ca-api`)
- `certificate-authority/docs/references/` as cited in Normative Baseline
- `certificate-authority/crates/ca-api/src/{envelope,keys,types,pqtls}.rs`
- `certificate-authority/Cargo.toml` and `registration-authority/Cargo.toml` (azul rev `6e38b1c`, no `sha384`)
- `activity/Cargo.toml` (`sha384` enabled, `exclude = ["mtc"]`) and `activity/mtc/Cargo.toml`
- `activity/crates/activity-core/src/note.rs`, `activity/crates/activity-log/src/{lib,tiles,ingest}.rs`, `activity/docs/entry-format.md`
- azul checkout `crates/tlog_core/src/lib.rs`, `crates/tlog_cosignature/src/subtree_v1.rs`, `crates/tlog_witness/src/lib.rs`, `crates/tlog_mirror/src/lib.rs`, `crates/bootstrap_mtc_api/src/lib.rs`
- `instant-acme` 0.8.6 `Order::finalize_csr` and `SigningAlgorithm`
- PLANTS-09 §4, §5.2, §5.4, §5.5, §6.2, §6.3, §6.4, §7.2, §7.4, §7.5, §9
- RFC 8555, RFC 9162 §2.1, RFC 9881, RFC 9925, RFC 9964
- CQRP Policy 1.0.0 §1.1, §2.4.3, §2.4.5, §2.5, §2.6

## Original PR Plan (8 December 2026)

`arkavo-ca-api` is already implemented and its 9 unit tests passed on 2026-12-08. No PR rewrites its types or verification. The only `ca-api` edit in this sequence is the `ValidityHint` doc comment in PR 1. `activity-log` is not rewritten. MTC transparency is new code in the existing `activity/mtc` workspace, using azul's parsers and the on-disk tile pattern. Empty crates (`mtc`, `mtc-rustls`, `arkavo-ca`, `arkavo-ra`, `activity-mtc`) are filled by the PRs below, not redesigned. Conventional X.509 issuance, `dns-01`, ARI, landmark-relative certificates, `POST /mtc/mirror/landmarks`, and PKCS#11 are not in this sequence. GitHub issues with the titles below are filed later; this plan does not call the GitHub API.

### PR 1 — Add CI that runs the existing CA contract tests

- **Issue:** Add CI for the arkavo-ca-api contract tests
- **Repository:** certificate-authority
- **Files:** `.github/workflows/ci.yml`, and the doc comment on `ValidityHint` in `crates/ca-api/src/types.rs`
- **Depends on:** none
- **Changes:** A workflow that runs `cargo test -p arkavo-ca-api --locked` and `cargo clippy -p arkavo-ca-api --locked -- -D warnings` on Rust 1.100. The only library edit replaces "The CA clamps to its profile policy." with a comment that a hint outside the profile window is rejected and is not clamped. No type, serde, or function change.
- **Acceptance:** The workflow is green on a pull request. Locally, `cargo test -p arkavo-ca-api --offline` still reports 9 passed. `git diff -U0 -- crates/ca-api` shows only that comment.

### PR 2 — Implement the MTC certificate and proof library

- **Issue:** Implement PLANTS-09 certificate and proof encoding in mtc
- **Repository:** certificate-authority
- **Files:** `crates/mtc/src/**`, including a copied BSD-3 relative-OID encoder
- **Depends on:** none
- **Changes:** Encode and decode `MTCLogEntry`, `TBSCertificateLogEntry`, and `MTCProof` per draft-09. Build and parse the RFC 9925 CA certificate and a subscriber certificate. The prefix extension is OID `1.3.6.1.4.1.64829.2.2` with value `MTCTlogPrefixURLs` (`SEQUENCE SIZE (1..MAX) OF IA5String`), one IA5String in v0. Trust anchor IDs, serial `(log << 48) | index`, and inclusion checks call `tlog_core::Subtree` and `evaluate_subtree_inclusion_proof`. Do not depend on `bootstrap_mtc_api`.
- **Acceptance:** `cargo test -p mtc --offline` passes, including PLANTS Appendix C subtree vectors and a fixture whose `id-alg-mtcProof` OID is `1.3.6.1.5.5.7.6.67`. A draft-05 proof blob (no extensions field) fails to decode. A prefix extension whose value is a bare IA5String fails to parse. `cargo clippy -p mtc --locked -- -D warnings` is clean.

### PR 3 — Add the role-bound Signer and refuse shared keys

- **Issue:** Add a non-exporting Signer and fail startup on shared keys
- **Repository:** certificate-authority
- **Files:** `crates/arkavo-ca/src/signer.rs`, `crates/arkavo-ca/src/lib.rs`
- **Depends on:** none (uses `arkavo-ca-api` only)
- **Changes:** The `Signer` trait in this document and a software backend around `MlDsaKey`. Startup check over role SPKIs and file modes. No PKCS#8 method on the trait.
- **Acceptance:** `cargo test -p arkavo-ca --offline` shows a test that two roles with one key return an error, a test that `0600` is required, and a compile-fail or API test that the trait object has no export method. `sign` of a known message verifies with `MlDsaPublicKey::verify`.

### PR 4 — Append and checkpoint the authoritative issuance log

- **Issue:** Persist the CA issuance log and sign checkpoints
- **Repository:** certificate-authority
- **Files:** `crates/arkavo-ca/src/log.rs`, tile directory helpers
- **Depends on:** PR 2, PR 3
- **Changes:** Durable `MTCLogEntry` append, serial assignment, `Subtree::split_interval`, CA-cosigner checkpoint and subtree signatures via `build_cosigned_message`, restart reconciliation that exits on divergence.
- **Acceptance:** A test appends two entries in one checkpoint, reopens the directory, and verifies each inclusion proof against its own half from `split_interval(0, 2)`, which is `[0, 1)` and `[1, 2)`, not `[0, 2)`. It fails when a tile byte is flipped. Inputs the log refuses are not given an index. `cargo test -p arkavo-ca --offline` passes.

### PR 5 — Enforce issuance policy before any append

- **Issue:** Fail closed on CA issuance policy
- **Repository:** certificate-authority
- **Files:** `crates/arkavo-ca/src/policy.rs`
- **Depends on:** PR 4
- **Changes:** PoP, identifier set equality, LDH, `.test` gate with reason `caa-unsupported`, 7-day validity with rejection instead of clamping, structural lint. A policy failure inserts no `issuances` row. Idempotency conflict, once a row exists, when the body hash differs. A hint longer than seven days is an error, not a shortened certificate.
- **Acceptance:** A name outside `.test` returns `403` `caa-unsupported` and the log size is unchanged. A CSR whose signature is valid but whose SAN differs from `identifiers` is rejected the same way. No status body with `state: rejected` is produced. `cargo test -p arkavo-ca --offline policy` passes.

### PR 6 — Serve the MTC mirror, tiles, and landmarks

- **Issue:** Implement activity-mtcd as a SHA-256 tlog mirror
- **Repository:** activity
- **Files:** `mtc/crates/activity-mtc/src/**`, `.github/workflows/ci.yml` (add a job with `working-directory: mtc`)
- **Depends on:** none
- **Changes:** `add-checkpoint`, `add-entries`, and `sign-subtree` using `tlog_witness` and `tlog_mirror::wire`. `add-checkpoint` success is an empty `200` and does not add the mirror signature. `add-entries` success is the mirror checkpoint-signature lines. `sign-subtree` accepts a note with exactly that one signature and rejects the CA-signed note. Public checkpoint and tiles at the monitoring prefix and the CA prefix. `GET .../landmarks` serves the static document `0\n0 0\n`. There is no `POST /mtc/mirror/landmarks`. No `sha384` feature. No `activity_core` dependency.
- **Acceptance:** From `activity/mtc`, `cargo test -p activity-mtc --offline` pushes a fixture CA-signed checkpoint and entries, observes an empty `add-checkpoint` body, a `200` `add-entries` body of mirror signature lines, a `403` from `sign-subtree` when the note still has the CA signature, and a `200` subtree signature when the note has exactly the mirror signature. The public GET checkpoint contains both signatures. The landmarks GET is the empty document. The new CI job runs that command. Parent `cargo test --workspace` behavior is unchanged.

### PR 7 — Expose the CA HTTP API, trust bundle, and MTC CRL

- **Issue:** Serve the restricted CA API and public trust and CRL endpoints
- **Repository:** certificate-authority
- **Files:** `crates/arkavo-ca/src/http.rs`, `crates/arkavo-ca/src/bin/arkavo-ca.rs`
- **Depends on:** PR 3, PR 4, PR 5
- **Changes:** mTLS listener on `:8445` for `/v1/issue`, `/v1/issue/status`, `/v1/revoke`, using `verify_request` and the policy module. `client_roots` is only a root that has not issued a server certificate. Public `:8443` for `/trust`, `/trust/bundle.json`, the CA PEM, and `/crl/mtc-1001.crl` signed by the CA cosigner. The bundle's `revoked_ranges` contains both decimal pairs in this document. `/ocsp` returns OCSP `unauthorized` only. `x509-tls-server` returns `profile-unavailable`. `202` means durable `logged`, not `issued`. The revoke handler replaces the CRL DER before it returns `revoked`. Status is not served for a request that never inserted an `issuances` row.
- **Acceptance:** In-process tests with `tower`. A COSE body signed by an unknown key is `401`. A `.test` name with a valid CSR is `202` and a status poll is `logged` with `certificate_pem` absent. A non-`.test` name is `403` `caa-unsupported` and a following status call with a fresh id is `404`. A revoke is followed by an immediate `GET /crl/mtc-1001.crl` that contains the serial and verifies under the cosigner key, with no sleep. `cargo test -p arkavo-ca --offline` passes.

### PR 8 — Collect the mirror cosignature and build the standalone MTC

- **Issue:** Move issuances from logged to issued after the mirror cosigns
- **Repository:** certificate-authority
- **Files:** `crates/arkavo-ca/src/mirror.rs`, status response assembly
- **Depends on:** PR 6, PR 7
- **Changes:** Background job runs the six-step handshake in the issuance sequence against an in-process fixture, not against a relative `activity-mtcd` path. The fixture returns an empty `add-checkpoint` body, then `202` `text/x.tlog.mirror-info`, then `200` mirror signature lines, and it returns `403` if `sign-subtree`'s note contains the CA signature or more than one signature. The job builds the one-signature note from the `add-entries` body, verifies the subtree signature at `timestamp = 0`, and only then sets `issued`. The certificate uses the `split_interval` half that contains the index. Failure leaves `logged` and `certificate_pem` empty.
- **Acceptance:** `cargo test -p arkavo-ca --offline` shows status stay `logged` across the `202`, then `issued` after the fixture accepts the mirror-signed note, and the PEM's proof verifies in `mtc`. A fixture that returns `403` to the CA-signed note does not move the row to `issued`. Stopping the fixture does not set `issued`.

### PR 9 — Implement the ACME registration authority

- **Issue:** Implement RFC 8555 http-01 issuance against the CA API
- **Repository:** registration-authority
- **Files:** `crates/arkavo-ra/src/**`, `crates/arkavo-ra/src/bin/arkavo-ra.rs`
- **Depends on:** PR 7 for the live client test; unit tests use a fake CA
- **Changes:** Directory, nonce, account, order, `http-01`, finalize, certificate, revoke, key change. The ACME profile map in this document is applied before `IssueRequest` is built. The CA is never sent `"mtc"` or `"x509"`. ES256 and ML-DSA JWS. Calls `arkavo_ca_api::sign_request`. Standalone PEM response. `http-01` is a GET on TCP port 80 with no redirect. The 11th order for an account in a rolling hour is `429` `rateLimited` and does not call the CA. No CA key in the RA config. Tokens not logged.
- **Acceptance:** `cargo test -p arkavo-ra --offline` completes an order against a fake CA that returns a fixed PEM, including a failed `http-01` and a revoke. The fake CA observes `profile` equal to `mtc-tls-server` when the order omitted `profile` or sent `mtc`, and it is not called for a profile string `nope`. The 11th order is `rateLimited`. The challenge fetch is to port 80. The test binds `0.0.0.0:80`. If that bind fails, the test fails. It does not switch ports. A grep test or log capture shows the challenge token is absent from tracing. `cargo clippy -p arkavo-ra --locked -- -D warnings` is clean.

### PR 10 — Verify MTCs in rustls

- **Issue:** Add an MTC ServerCertVerifier that does not use webpki
- **Repository:** certificate-authority
- **Files:** `crates/mtc-rustls/src/**`
- **Depends on:** PR 2
- **Changes:** `ServerCertVerifier` implementing the verification algorithm in this document, optional CRL check, `X25519MLKEM768` client config for the acceptance client. Non-empty OCSP input fails. `verify_tls12_signature` fails.
- **Acceptance:** `cargo test -p mtc-rustls --offline` accepts a fixture standalone certificate and rejects a flipped proof, a missing mirror signature, a revoked serial, a wrong name, and an expired certificate. A test asserts the verifier type is not `WebPkiServerVerifier`.

### PR 11 — Run the acceptance test

- **Issue:** Accept an ACME-issued MTC on a post-quantum TLS handshake
- **Repository:** certificate-authority
- **Files:** `crates/mtc-testbed/src/**`, `crates/mtc-testbed/Cargo.toml` (add `tlog_cosignature`), binary under `crates/mtc-testbed/src/bin/`
- **Depends on:** PR 6, PR 8, PR 9, PR 10
- **Changes:** Build the three binaries with the commands in Testbed bootstrap and pass those absolute paths in. Generate the two ML-DSA-87 roots and the ML-DSA-65 leaves described there. `client_roots` on `:8445` is only the client-auth root. The ACME client uses `Account::builder_with_root` on the server-root PEM and does not call `Account::builder()`. Assert neither root SPKI is a `Signer` key and neither appears in `bundle.json`. `instant-acme` 0.8.6 registers an ES256 account, orders `mtc.example.test` with `profile` omitted, serves `http-01` on port 80 (`0.0.0.0:80`), and `finalize_csr`s an ML-DSA-65 CSR from `rcgen`. A rustls server loads the PEM. A second client with only `bundle.json` completes TLS 1.3, requires `X25519MLKEM768`, verifies the MTC, and audits tiles at the CA prefix with `SubtreeV1NoteVerifier`. The pinned bundle contains both revoked ranges. Negative cases fail. ACME revoke returns, the test GETs `/crl/mtc-1001.crl` immediately, and the client with CRL checking rejects the serial. The download advertises only certificate forms the CA can supply.
- **Acceptance:** `cargo test -p mtc-testbed --offline -- --test-threads=1` exits 0. The test log contains one `issuance.issued` and no `issuance.rejected` on the success path. A classical-only client configuration fails the handshake. A run that cannot bind port 80 fails rather than using another port. This is the last PR in the sequence.
