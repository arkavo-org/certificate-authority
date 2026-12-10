# Arkavo Post-Quantum PKI — Architecture, Contracts and Threat Model

> Superseded where it disagrees with [pki-architecture.md](pki-architecture.md), [implementation-guidance.md](implementation-guidance.md), or `crates/ca-api`. Legacy X.509, OCSP, and CRL routes/types have since been removed as part of the MTC-only cutover. This note is the earlier experimental draft.

Status: **experimental (v0)** · Date: 2026-12-08 · Owners: registration-authority, certificate-authority, activity

## 1. Normative baseline (retrieved 2026-12-08)

| Area | Document | Version used | Notes |
|---|---|---|---|
| MTC | draft-ietf-plants-merkle-tree-certs | **-09** (2 Dec 2026) | Normative for log entries, subtrees, cosignatures, certificate format, landmarks, RP verification, ACME extensions |
| MTC log profile | c2sp.org/mtc-tlog | v0.2.0 (editor's copy pins -09) | SHA-256 only; **ML-DSA-44 cosigners**; CA prefix URLs ext `1.3.6.1.4.1.64829.2.2`; `/landmarks` text format |
| Tiles | c2sp.org/tlog-tiles | v1.0.0 | Static tile serving |
| Checkpoints / notes | c2sp.org/tlog-checkpoint, signed-note | v1.1.0 | |
| Cosignatures | c2sp.org/tlog-cosignature | v1.1.0 | `subtree/v1` ML-DSA-44 = MTC `CosignedSubtree` |
| Witness | c2sp.org/tlog-witness | v1.1.0 | `add-checkpoint`, `sign-subtree` |
| Mirror | c2sp.org/tlog-mirror | v0.1.0 | `add-checkpoint`, `add-entries`, monitoring prefix |
| Trust anchor IDs | draft-ietf-tls-trust-anchor-ids | -08 | IDs, binary form, PKIX DN (`id-rdna-trustAnchorID` 1.3.6.1.5.5.7.25.3), CertificatePropertyList |
| Unsigned certs | RFC 9925 | | `id-alg-unsigned` 1.3.6.1.5.5.7.6.36 for the MTC CA trust-anchor cert |
| ML-DSA in X.509 | RFC 9881 | | id-ml-dsa-44/65/87 = 2.16.840.1.101.3.4.3.17/18/19, params absent, pure ML-DSA, empty ctx |
| ML-DSA in JOSE/COSE | RFC 9964 | | JOSE `ML-DSA-44/65/87`, `kty=AKP`; COSE alg −48/−49/−50 |
| ML-DSA in TLS 1.3 | draft-ietf-tls-mldsa | -06 | SignatureScheme 0x0904/0x0905/0x0906 |
| Hybrid KEX | draft-ietf-tls-ecdhe-mlkem | -05 | `X25519MLKEM768` (0x11EC) |
| ACME | RFC 8555, RFC 9773 (ARI), draft-ietf-acme-profiles | | |
| CT-style hashing | RFC 9162 §2.1 | | |
| Browser policy | Chrome Quantum-resistant Root Program (CQRP) Policy | **1.0.0** (2026-12-04) | See §11 |

## 2. Architecture

```mermaid
flowchart LR
  subgraph Internet
    AC[ACME client]
    RP[Relying party: TLS client]
    MON[Monitors / independent mirrors]
  end
  subgraph RA["registration-authority (arkavo-ra)"]
    ACME["/acme/* RFC 8555 + ARI"]
    VAL[DCV validators: http-01]
    RADB[(accounts, orders, authz, nonces)]
  end
  subgraph CA["certificate-authority (arkavo-ca)"]
    API["restricted: /v1/issue, /v1/issue/status, /v1/revoke"]
    POL[Independent issuance policy + linting]
    LOG[(authoritative issuance log: sequencer, stored hashes)]
    SGN[[Signer abstraction: software / HSM]]
    PUB["public: /trust, /crl, /ocsp"]
  end
  subgraph ACT["activity (activity-mtcd)"]
    MIR["tlog-mirror: add-checkpoint / add-entries"]
    CSG["sign-subtree (mirror cosigner)"]
    TIL["public tiles + checkpoints + /landmarks"]
  end
  AC -- "JWS over TLS 1.3 X25519MLKEM768" --> ACME
  VAL -- http-01 --> Internet
  RA -- "mTLS + COSE_Sign1(ML-DSA-87)" --> API
  API --> POL --> LOG
  LOG -- "CA-signed checkpoint, entries (tlog-mirror)" --> MIR
  LOG -- "sign-subtree" --> CSG
  LOG -- "COSE-signed landmark sequence" --> TIL
  SGN --- LOG
  RP -- "trust bundle (out of band)" --- PUB
  RP -- "optional audit: tiles, cosigned checkpoint" --> TIL
  MON --> TIL
```

### 2.1 Repository boundaries

| Repo | Owns | Must never |
|---|---|---|
| `arkavo-org/registration-authority` | ACME (RFC 8555) accounts, orders, authorizations, challenges, DCV, CSR proof of possession, ARI, profiles, revocation requests; CA client | Hold or reach CA signing keys; issue anything itself; expose CA internals |
| `arkavo-org/certificate-authority` | Issuance policy (independent of RA), MTC issuance log + CA cosigner, landmark allocation, ML-DSA X.509 issuance, revocation state, CRL/OCSP, trust configuration, signer/HSM abstraction, `mtc` protocol library and RP verifier | Know ACME accounts/orders/challenges; accept unauthenticated issuance; sign with a key outside its role |
| `arkavo-org/activity` | MTC transparency: append-only mirror of issuance logs, inclusion and consistency proofs, cosigned checkpoints, landmark publication, public tiles, mirror cosigner, support for independent mirrors/witnesses | Accept entries not proven consistent with a CA-signed checkpoint; rewrite history; hold CA keys |

The RA and CA are operated by the same CA operator (CA/B Forum BR §1.3.2 forbids delegating domain validation to a Delegated Third Party). The separation is **privilege separation**, not organizational delegation.

### 2.2 Why issuance-log authority sits in the CA and publication sits in Activity

Draft-09 §5.2 makes the issuance log part of the CA: the CA sequences entries (serial = `log_number << 48 | index`) and its cosigner certifies every entry in each signed subtree (§5.4). The CA therefore keeps the authoritative copy of the log and computes all hashes itself, so it never signs a subtree containing entries it didn't add. Activity receives the log through the standard **tlog-mirror** push protocol. Each upload is proven against a CA-signed checkpoint, so Activity can't inject or reorder entries and the CA can't fork history without Activity detecting it. Activity then serves the log at the CA prefix URL named in the CA certificate (mtc-tlog) and at its tlog-mirror monitoring prefix. This matches the proposed CA endpoint list, which has no public tile endpoints.

### 2.3 Reuse decisions (from inspection)

| Existing component | Decision |
|---|---|
| `arkavo-org/azul` fork: `tlog_core` (subtree hashing, subtree inclusion/consistency proofs), `tlog_tiles`, `tlog_checkpoint`, `signed_note`, `tlog_cosignature::subtree_v1` (ML-DSA-44), `tlog_witness::sign_subtree`, `tlog_mirror::wire` | **Reuse** at rev `6e38b1c` **without** the `sha384` feature (MTC/mtc-tlog mandate SHA-256) |
| `azul/bootstrap_mtc_api` | **Not reused**: implements draft-davidben-05 bootstrap mode (CT-derived entries, experimental OIDs). `relative_oid.rs` encoding logic is reused (BSD-3) |
| `activity` log (`activity-log`, SHA-384, ML-DSA-87, CNSA 2.0) | **Not reused for MTC hashing.** `tlog_core` selects its hash with a crate-global Cargo feature, so a SHA-256 MTC mirror can't share a build with the SHA-384 log. MTC transparency goes in `activity/mtc/`, a separate Cargo workspace in the same repo that follows the `activity-log` storage/tiles patterns. Follow-up: make `tlog_core` hash-generic |
| `activity` COSE/ML-DSA producer-signing convention | **Reused** as the inter-service request authentication pattern (COSE_Sign1, ML-DSA-87) |
| `crypto-profile` (rustls provider/policy over aws-lc-rs) | **Deferred.** Its profiles don't yet admit ML-DSA TLS signature schemes generally ("wait for composite certificates"). v0 configures rustls 0.23.48 + aws-lc-rs 1.19 directly; adoption tracked as an issue |
| `authnz-rs` (CWT/COSE ES256 tokens) | Not on the issuance path in v0 (ACME uses JWS). Candidate for operator/admin authentication |
| rustls 0.23.48 / aws-lc-rs 1.19 | ML-DSA-44/65/87 TLS signing + verification; `X25519MLKEM768` preferred by default |
| rcgen 0.14 (`aws_lc_rs_unstable`) | ML-DSA CSRs, infrastructure TLS certs |
| OpenSSL 4.1.1 (local) | Independent interop check: X25519MLKEM768 handshake, ML-DSA parsing, CRL/OCSP parsing |

## 3. Identifiers and algorithms (testbed)

> [!WARNING]
> PEN 32473 is the RFC 5612 **documentation** PEN. It's acceptable only for the experiment. Any public deployment must use an IANA PEN registered to Arkavo (issue CA-1).

| Entity | Trust anchor ID | Name / origin string |
|---|---|---|
| MTC CA (= CA cosigner ID) | `32473.1001` | `oid/1.3.6.1.4.1.32473.1001`; DN `1.3.6.1.5.5.7.25.3=#0d0581fd598769` |
| Issuance log 1 | `32473.1001.0.1` | origin `oid/1.3.6.1.4.1.32473.1001.0.1` |
| Landmark *L* of log 1 | `32473.1001.1.1.L` | |
| Landmark group | `32473.1001.2.1.L` | |
| Activity mirror cosigner | `32473.1002` | `oid/1.3.6.1.4.1.32473.1002` |

| Parameter | Value | Source |
|---|---|---|
| Log hash | SHA-256 | draft-09 §5, mtc-tlog |
| CA cosigner | ML-DSA-44 (pure, AlgorithmIdentifier `300b0609608648016503040311`) | mtc-tlog, CQRP 2.4.3.1 |
| Mirror cosigner | ML-DSA-44 | mtc-tlog |
| Subscriber keys | ML-DSA-44 / 65 / 87 (testbed default ML-DSA-65) | CQRP 2.4.3.2 |
| Max subscriber validity | 7 days | CQRP 2.6.2 (Active #1) |
| Checkpoint cadence | 1 s (testbed), configurable | draft-09 §6.3 |
| Landmark cadence | 1 h prod / 10 s testbed; ≤ 220 per 7 d | draft-09 §6.4.2, CQRP 2.6.2 |
| Serial range | `minSerial = 1<<48` (log 1, index 0); `maxSerial = (5<<48) | (2^48-1)` | draft-09 §5.5, CQRP 2.5.1.3 (logs 1–5) |
| Conventional X.509 | Root ML-DSA-87 (offline) → issuing CA ML-DSA-65 → leaf | RFC 9881 |
| Inter-service request signatures | COSE_Sign1, ML-DSA-87 (alg −50) | RFC 9052, RFC 9964 |
| TLS | 1.3 only; groups `X25519MLKEM768` (+ `MLKEM1024` allowed); signature schemes ML-DSA-44/65/87 | |

## 4. Service contracts

### 4.1 RA — ACME (`https://<ra>/acme/`)

| Method | Path | Spec |
|---|---|---|
| GET | `/acme/directory` | RFC 8555 §7.1.1; `meta.profiles` (acme-profiles): `mtc` (default), `x509` |
| HEAD/GET | `/acme/new-nonce` | §7.2 |
| POST | `/acme/new-account`, `/acme/acct/{id}`, `/acme/acct/{id}/orders`, `/acme/key-change` | §7.3 |
| POST | `/acme/new-order`, `/acme/order/{id}`, `/acme/order/{id}/finalize` | §7.4 |
| POST | `/acme/authz/{id}`, `/acme/chall/{id}` | §7.5 |
| POST | `/acme/cert/{id}` | §7.4.2; MTC: standalone certificate + `Link: <…/cert/{id}/landmark>;rel="acme-optional-alternate"` |
| POST | `/acme/cert/{id}/landmark` | draft-09 §9.1: 202 + `Retry-After` until the landmark-relative cert exists |
| POST | `/acme/revoke-cert` | §7.6 (account key or certificate key) |
| GET | `/acme/renewal-info/{certID}` | RFC 9773 (certID from AKI keyIdentifier = CA ID binary, and serial) |

- JWS algorithms: `ES256`, `EdDSA` (interop with existing clients) and `ML-DSA-44/65/87` with `kty=AKP` (RFC 9964). Policy can require ML-DSA.
- Challenges: `http-01` (v0). `dns-01` and `tls-alpn-01` are tracked.
- Proof of possession: the RA verifies the CSR self-signature (ML-DSA only for the `mtc` profile) and that the CSR identifiers equal the order identifiers. The CA verifies both again, independently.
- `Accept: application/pem-certificate-chain-with-properties` → CertificatePropertyList with `trust_anchor_id`/`trust_anchor_groups` (draft-09 §9.2) — tracked (RA-6).

### 4.2 CA — restricted API (mTLS listener; every body is a COSE_Sign1)

**Envelope.** Tagged COSE_Sign1. Protected headers: `alg = -50` (ML-DSA-87), `kid` = client key ID (UTF-8 bytes), `content type = application/json`. The payload is JSON:

```json
{ "iss": "ra-1", "aud": "oid/1.3.6.1.4.1.32473.1001", "iat": 1797000000, "exp": 1797000060,
  "jti": "<≥128-bit random, base64url>", "op": "issue" | "issue-status" | "revoke", "body": { } }
```

The CA rejects the request (fail closed, RFC 9457 problem+json) unless all of these hold: `kid` is registered; the signature verifies; `aud` equals the CA's name; `op` matches the route; `|now − iat| ≤ 60 s`; `exp − iat ≤ 120 s` and `exp ≥ now`; `jti` is unseen within the replay window; and the client's authorization scope permits the request.

`POST /v1/issue` body:

```json
{ "request_id": "<uuid, idempotency key per client>",
  "profile": "mtc-tls-server" | "x509-tls-server",
  "csr": "<base64url DER PKCS#10>",
  "identifiers": [ { "type": "dns", "value": "mtc.example.test",
                     "validation": { "method": "http-01", "validated_at": 1797000000 } } ],
  "validity_hint": { "not_after": 1797600000 } }
```

→ `202 { "issuance_id", "state": "logged", "serial": "0x0001000000000005", "log_number": 1, "index": 5, "retry_after": 1 }`

`POST /v1/issue/status` body `{ "issuance_id" }` → `{ "state": "logged"|"issued"|"rejected", "certificate_pem", "landmark_certificate_pem"|null, "not_before", "not_after", "serial" }`

`POST /v1/revoke` body `{ "request_id", "serial", "issuer": "mtc"|"x509", "reason": 0|1|3|4|5 }` → `{ "status": "revoked", "revoked_at" }`. Allowed only for serials the same client requested (or clients with a `revoke-any` scope).

**Independent CA policy (fail closed).** Before anything is appended to the log, the CA requires all of the following:
- Profile allowed for this client.
- CSR signature valid (proof of possession) and key algorithm allowed for the profile (`mtc` ⇒ ML-DSA-44/65/87, encoded byte-for-byte as in CQRP).
- CSR SAN set equals the request identifiers, which are DNS names only, lower-case LDH, no wildcards in v0, and at most 100.
- Every identifier is inside the client's authorized namespace and outside the CA deny list.
- CAA: v0 accepts only names under `.test` with CAA checking disabled. Any other name is refused until CAA is implemented (CA-7).
- Validity ≤ the profile maximum (7 d).
- Pre-issuance lint of the `TBSCertificateLogEntry` passes (CQRP 2.4.4).

The CA never sees accounts, orders, challenge tokens or key authorizations.

### 4.3 CA — public endpoints

| Path | Content |
|---|---|
| `GET /trust` | Index (JSON) of the files below |
| `GET /trust/bundle.json` | Relying-party trust bundle (§6) |
| `GET /trust/mtc-ca-1001.pem` | MTC CA certificate (§5.5 draft-09) as an RFC 9925 unsigned certificate |
| `GET /trust/x509-roots.pem` | ML-DSA-87 root(s) for conventional X.509 |
| `GET /crl/mtc-1001.crl` | CRL for the MTC CA, signed by the CA cosigner key (draft-09 §5.4; CQRP 2.4.3.3) |
| `GET /crl/x509-issuing.crl` | CRL for the ML-DSA-65 issuing CA |
| `POST /ocsp`, `GET /ocsp/{b64}` | RFC 6960 for **conventional X.509 only**. Requests for the MTC issuer get `unauthorized` |

### 4.4 Activity — MTC transparency (`activity-mtcd`)

| Method | Path | Spec |
|---|---|---|
| POST | `/mtc/mirror/add-checkpoint` | tlog-mirror (witness semantics, retains log signature) |
| POST | `/mtc/mirror/add-entries` | tlog-mirror (entry packages proven against pending checkpoint) |
| POST | `/mtc/mirror/sign-subtree` | tlog-witness `sign-subtree`, mirror cosigner `oid/1.3.6.1.4.1.32473.1002` |
| POST | `/mtc/landmarks/{log-origin-hash}` | COSE_Sign1 (ML-DSA-87) from the CA log-operator key; validated against draft-09 §6.4.1 and the mirrored tree |
| GET | `/mtc/{origin-hash}/checkpoint`, `/tile/…`, `/tile/entries/…` | tlog-mirror monitoring prefix (tlog-tiles) |
| GET | `/mtc/ca/{ca-id}/{log}/checkpoint`, `/tile/…`, `/landmarks` | mtc-tlog CA prefix URL (`https://<activity>/mtc/ca/32473.1001`) |

The served checkpoint carries the CA cosigner signature and the Activity mirror cosignature (both `subtree/v1` ML-DSA-44 note signatures).

## 5. Issuance flow (MTC)

```mermaid
sequenceDiagram
  participant C as ACME client
  participant RA
  participant CA
  participant A as Activity mirror
  C->>RA: new-account / new-order (JWS)
  RA-->>C: authz + http-01 challenge
  C->>RA: respond to challenge
  RA->>C: GET /.well-known/acme-challenge/{token}
  C->>RA: finalize(CSR, ML-DSA-65)
  RA->>RA: CSR PoP + identifiers == order
  RA->>CA: POST /v1/issue (mTLS + COSE_Sign1)
  CA->>CA: policy, PoP, lint, append TBSCertificateLogEntry (durable)
  CA-->>RA: 202 logged (serial, index)
  loop checkpoint job (≤1 s)
    CA->>CA: sign checkpoint (subtree/v1, t≠0) + covering subtrees (t=0)
    CA->>A: add-checkpoint, add-entries
    A->>A: verify consistency + entries vs CA-signed checkpoint, persist
    CA->>A: sign-subtree (each covering subtree)
    A-->>CA: mirror cosignatures
    CA->>CA: build standalone certs (CA + mirror cosignatures)
  end
  RA->>CA: POST /v1/issue/status
  CA-->>RA: issued (standalone PEM)
  RA-->>C: order valid; cert + acme-optional-alternate
  Note over CA,A: hourly landmark allocation → POST landmarks → landmark-relative certs
```

## 6. Validity, revocation and trust configuration

**MTCs (no OCSP):**
1. **Short validity** (≤ 7 days) is the primary control. ARI (RFC 9773) tells clients to renew early, including after a revocation.
2. **Revoked serial ranges at the relying party** (draft-09 §7.5): `[0, minSerial)` and `[maxSerial+1, 2^64)` come from the CA certificate. Extra ranges in the trust bundle revoke log segments or whole logs, including entries whose contents are unknown.
3. **CRL for the MTC CA**, signed with the CA cosigner key (allowed by draft-09 §5.4, required form under CQRP 2.4.3.3). Issuer + serial uniquely identifies an entry (§7.5).
4. **Trusted subtrees** (landmarks) are accepted only after subtree-consistency proofs against a checkpoint cosigned by the required cosigners (§7.4).
5. **Distrust**: remove the CA, or set `maxSerial` (index-based distrust, analogous to SCTNotAfter).

**Conventional ML-DSA X.509:** OCSP (RFC 6960) + CRL, with AIA/CRLDP URLs in the certificates.

**Trust bundle** (`bundle.json`, distributed out of band; clients pin a local copy):

```json
{ "version": 1,
  "mtc_cas": [ {
    "ca_id": "32473.1001", "hash": "sha256",
    "ca_certificate_pem": "-----BEGIN CERTIFICATE----- (RFC 9925 unsigned) …",
    "log_prefix_urls": ["https://activity.testbed:8700/mtc/ca/32473.1001"],
    "cosigners": [
      { "id": "32473.1001", "role": "ca",     "algorithm": "ML-DSA-44", "public_key": "<b64 SPKI DER>" },
      { "id": "32473.1002", "role": "mirror", "algorithm": "ML-DSA-44", "public_key": "<b64 SPKI DER>",
        "operator": "Arkavo Activity (same operator; not independent)" } ],
    "policy": { "require": ["32473.1001"], "quorum": { "min": 1, "of": ["32473.1002"] } },
    "revoked_ranges": [ ["0", "281474976710656"] ],
    "crl_urls": ["https://ca.testbed:8443/crl/mtc-1001.crl"] } ],
  "x509_roots_pem": "…" }
```

Only the CA certificate format (draft-09 §5.5) and cosigner keys are standardized. No standard format exists for cosigner *policy*, so the `policy`/`revoked_ranges` keys are a minimal Arkavo profile, mapped one-to-one onto draft-09 §7.1.

## 7. Keys, identities and separation

| Key | Alg | Holder | Use only for | v0 storage |
|---|---|---|---|---|
| CA cosigner Active #1 | ML-DSA-44 | CA | Checkpoint + subtree cosignatures, MTC CRL | Signer: software (PKCS#8 seed, 0600) → HSM (CA-5) |
| CA cosigner Reserve #1, #2 | ML-DSA-44 | offline | Rotation / DR (CQRP 2.6.2) | generated, offline |
| X.509 root | ML-DSA-87 | offline | Issuing-CA certificate | offline file |
| X.509 issuing CA | ML-DSA-65 | CA | X.509 leaves, X.509 CRL, OCSP | Signer |
| CA log-operator | ML-DSA-87 | CA | COSE-signed landmark publication to Activity | Signer |
| RA client identity | ML-DSA-87 | RA | COSE_Sign1 CA API requests | RA file |
| Activity mirror cosigner | ML-DSA-44 | Activity | Mirror checkpoint/subtree cosignatures | Activity file |
| Infrastructure root | ML-DSA-87 | offline bootstrap | Service TLS server/client certs | offline file |
| Service TLS keys | ML-DSA-65 | each service | TLS 1.3 CertificateVerify | per service |

At startup the CA refuses to run if any two configured roles share a public key, or if any key file is group- or world-readable. The RA's configuration has no CA key fields, and RA and CA run as separate processes and service identities (separate hosts in production).

## 8. Threat model

| # | Boundary | Threat (STRIDE) | Mitigation | Residual / tracked |
|---|---|---|---|---|
| T1 | Internet → RA | Spoofed account / replayed JWS (S, R) | RFC 8555 nonces, URL binding, `kid`/`jwk` rules, key thumbprints | — |
| T2 | Internet → RA | Mis-validation (DNS/BGP hijack of http-01) (S) | Single-perspective validation in v0 | **MPIC** required for public trust (RA-4) |
| T3 | RA compromise | Rogue issuance for arbitrary names (E) | CA policy independently checks namespace scope, deny list, PoP, CAA gate; every issuance is publicly logged and mirrored (detectable); per-RA rate limits | RA attestation of DCV can't be cryptographically checked by the CA |
| T4 | RA → CA | Request forgery / replay / MITM (S, T, R) | mTLS (infra PKI, X25519MLKEM768) + COSE_Sign1 ML-DSA-87 with aud/iat/exp/jti; audit log stores signed request bytes | — |
| T5 | CA | Key misuse across roles (E) | One key per role, startup distinctness check, cosigner key never signs TBSCertificate (draft §5.4) | HSM-enforced usage (CA-5) |
| T6 | CA | Signing a subtree containing unvalidated entries (T) | CA is the only sequencer; computes hashes from its own durable log; refuses unknown entry types/extensions (§5.4) | — |
| T7 | CA → Activity | Activity alters/injects/hides entries (T, I) | tlog-mirror proofs vs CA-signed checkpoint; CA independently checks mirror cosignatures; RPs require CA + mirror quorum | Arkavo operates both; independent mirrors required (ACT-5) |
| T8 | CA (malicious/compromised) | Split view to RPs vs monitors (T) | RP quorum requires mirror cosignature; mirror enforces append-only; monitors read mirror tiles | — |
| T9 | Activity public | DoS on tiles/landmarks (D) | Static, cacheable tiles; CDN-friendly; standalone certs don't need landmark freshness | SLA (CQRP 2.5.1.4) |
| T10 | RP | Stale trust bundle / landmarks (T) | Landmarks accepted only after consistency proofs; staleness ⇒ fall back to CA ID only; revoked ranges | Bundle signing/distribution (CA-9) |
| T11 | RP | Parser confusion / malleability (T) | Strict DER, MTCProof ordering checks, reject trailing data, byte-exact AlgorithmIdentifiers, fuzzing | Fuzz targets (CA-10) |
| T12 | All | Harvest-now-decrypt-later on control plane (I) | TLS 1.3 restricted to X25519MLKEM768 / ML-KEM | — |
| T13 | Audit | Repudiation of lifecycle operations (R) | Hash-chained audit log of every request/decision; transparency log for issuance; CRL for revocations | Audit export to the Activity activity log (ACT-6) |
| T14 | Algorithms | Algorithm break (ML-DSA) | Algorithm IDs carried everywhere; new cosigner ID per algorithm (§5.3.3); log rotation; serial-range distrust | Hybrid/composite cosigners when standardized |

**Fail-closed rules.** Any failed check aborts issuance. A cosignature that can't be collected leaves the certificate in `logged`, never issued with a weaker policy. Verifiers reject unknown critical extensions, unexpected algorithms, ordering violations, revoked ranges and quorum shortfalls. TLS refuses non-hybrid groups.

## 9. Library gaps and interoperability notes

| Gap | Impact | Plan |
|---|---|---|
| No Rust implementation of MTC draft-09 | Core | New `mtc` crate (certificate-authority/crates/mtc) on top of `tlog_core`, validated with draft-09 Appendix C vectors |
| rustls/webpki: no `id-alg-mtcProof`, no `trust_anchors` extension | Must use a custom `ServerCertVerifier`; can't negotiate landmark vs standalone in-band | `mtc-rustls` verifier; upstream proposals (CA-11) |
| `tlog_core` hash chosen by a global Cargo feature | Can't mix SHA-384 and SHA-256 logs in one build | Separate `activity/mtc` workspace; hash-generic refactor upstream (ACT-7) |
| ACME clients: no RFC 9964 JWS, no `acme-optional-alternate`, no `pem-certificate-chain-with-properties` | Standard clients get standalone certs only | RA supports ES256/EdDSA too; contribute to instant-acme (RA-7) |
| PKCS#11 3.2 ML-DSA support in Rust (`cryptoki`) and HSM firmware | HSM-backed cosigner | Signer trait now; PKCS#11 backend (CA-5) |
| OCSP encoding crates | Minor | Hand-written RFC 6960 DER with `der` derive |
| `crypto-profile` lacks ML-DSA TLS schemes | Can't adopt yet | ACT/CA/RA follow-up (CA-12) |

## 10. Experimental deviations (v0, explicit)

1. Documentation PEN 32473 for all trust anchor IDs.
2. The mirror cosigner is operated by Arkavo (Activity), so it is **not independent** as CQRP §1.3 requires.
3. Software keys instead of FIPS 140-3 L3 HSMs (CQRP 2.6.1).
4. Single-perspective http-01 validation with a testbed resolver override (`*.test` → 127.0.0.1).
5. CAA is gated: only `.test` names are issued.
6. Reserve cosigner keys are generated but not onboarded; no CP/CPS, audits or status page.

## 11. Path to public enrollment and browser recognition

| Phase | Exit criteria |
|---|---|
| **P0 Experimental (this work)** | E2E acceptance test (§12) passes in CI; all three repos published; issues filed |
| **P1 Private / enterprise trust** | Arkavo PEN; HSM-backed cosigner + X.509 keys; CAA + MPIC; dns-01/tls-alpn-01; signed trust-bundle distribution; landmark-relative certs + trusted-subtree updater; ARI; monitoring/alerting; 99.9 % log availability |
| **P2 Independent transparency** | ≥ 1 independent mirroring operator cosigning (tlog-mirror); Arkavo mirror listed for other CAs; witness network participation |
| **P3 Public enrollment** | CP/CPS (RFC 3647) with RA/CA separation documented; WebTrust/ETSI audits; BR-compliant DCV, CAA, MPIC, linting; incident reporting; status page (CQRP 2.1) |
| **P4 CQRP application** | 3–6 ML-DSA-44 CA cosigner keys (1 active, 2 reserve offline, multi-person); ≤ 5 issuance logs; landmark cadence; ARI testing reports; MTC disclosures JSON; CCADB-style disclosures; then apply to CQRS |

Nothing in v0 depends on browser trust-store acceptance: relying parties trust the Arkavo bundle explicitly.

## 12. Initial acceptance test (E2E)

1. Bootstrap keys and infra certs; start `activity-mtcd`, `arkavo-ca`, `arkavo-ra` (TLS 1.3, X25519MLKEM768 only).
2. A standard ACME client (instant-acme, ES256 account key) registers, orders `mtc.example.test` (profile `mtc`), completes **http-01**, finalizes with an **ML-DSA-65** CSR, and downloads the **standalone MTC**.
3. A Rust TLS server (rustls) deploys the MTC and its ML-DSA-65 key.
4. An independently configured client (local trust bundle only):
   - completes TLS 1.3 with **X25519MLKEM768** and the **ML-DSA-65** CertificateVerify;
   - verifies the MTC per draft-09 §7.2 with policy CA cosigner + ≥ 1 mirror cosigner, validity, SAN, EKU and revoked ranges;
   - **audits transparency**: fetches the mirror-cosigned checkpoint and tiles from Activity, recomputes the entry from the certificate, verifies the subtree consistency proof against the cosigned checkpoint, and checks the entry bytes in the tile.
5. Negative cases fail closed: tampered proof, missing mirror cosignature, serial in a revoked range, wrong hostname, non-hybrid group.
6. Revocation via ACME makes the serial appear in the MTC CRL. The client fails when CRL checking is enabled.
7. OpenSSL 4.1.1 `s_client -groups X25519MLKEM768` independently confirms the hybrid handshake and ML-DSA-65 signature.
