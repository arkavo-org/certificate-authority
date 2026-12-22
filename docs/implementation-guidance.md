# Arkavo MTC Implementation Guidance — Specification Ambiguities & Traps

| | |
|---|---|
| Scope | MTC-only post-quantum PKI (`registration-authority`, `certificate-authority`, `activity/mtc`) |
| Normative baseline | `draft-ietf-plants-merkle-tree-certs-09`, `draft-ietf-tls-trust-anchor-ids-08`, `c2sp.org/mtc-tlog@v0.2.0`, `tlog-tiles@v1.0.0`, `tlog-checkpoint@v1.1.0`, `tlog-cosignature@v1.1.0`, `tlog-witness@v1.1.0`, `tlog-mirror@v0.1.0`, `signed-note@v1.1.0`, `RFC 9881`, `RFC 9925`, `RFC 9964`, `RFC 8555`, `RFC 9773`, `draft-ietf-tls-mldsa-06`, `CQRP Policy 1.0.0` |
| Date | 2026-12-09 |

This document catalogs specification ambiguities, cross-document conflicts, intentionally unspecified areas, and wire-level edge cases across the Merkle Tree Certificate (MTC) standards stack, and defines binding implementation rules for Arkavo's three PKI repositories.

---

## Summary Matrix

| # | Area | Spec Tension / Gap | Severity | Current Repo Impact |
|---|---|---|---|---|
| 1 | Version skew & stale citations | C2SP & CQRP docs cite conflicting draft/tag versions | Medium | Must pin baseline centrally; never copy `-05` code |
| 2 | Cosigner name vs. log origin | `tlog-checkpoint` says `name == origin`; `mtc-tlog` requires they differ | High | Handled in `activity-mtc`; watch generic witness libs |
| 3 | `TrustAnchorID` length & large arcs | `PLANTS-09` `<1..255>` vs. `TAI-08` `<1..32>`; `u64` arc overflow vs. GREASE | High | `mtc/src/proof.rs` + `relative_oid.rs` reject large-arc unrecognized cosigners |
| 4 | Proof verification vs. issuer profile | `PLANTS-09` §7.2 hashes verbatim TBS; profile rules are separate | High | `mtc/src/cert.rs` rejects valid PLANTS-09 certs with AKI / `IssuerAltName` |
| 5 | `MTCProof` malleability | Same `TBSCertificate` has multiple valid `MTCProof` encodings | High | `arkavo-ra/src/acme/revoke.rs` compares full cert DER bytes |
| 6 | Revocation, OCSP & `2^64` bounds | `PLANTS-09` permits OCSP/CRL; `2^64` overflows `u64`; key domain separation | High | Remove legacy X.509/OCSP stubs; keep `u128` ranges & CRL freshness |
| 7 | Missing AKI vs. ARI (`RFC 9773`) | `CQRP` mandates ARI; `RFC 9773` requires AKI `keyIdentifier` in leaf | High | `mtc/src/cert.rs` omits and rejects AKI |
| 8 | Trust bundle & quorum failure rules | Unstandardized policy format; §7.2 step 11 short-circuit; known-key bad sig | High | Must codify multi-mirror failure behavior before P2 |
| 9 | `tlog-mirror` / `tlog-witness` edge cases | Pending vs. committed size on `409`; `gzip` MUST; `excess_entries`; timestamps | High | `activity-mtc/src/http.rs` rejects `gzip`; `arkavo-ca/src/mirror.rs` retry assumptions |
| 10 | Landmarks & `/landmarks` grammar | Strict size monotonicity; `expiry >= max(notAfter)`; no push standard | Medium | Critical when enabling P1 landmark-relative certs |
| 11 | TLS 1.3 negotiation & sub-CA bypass | No `SignatureScheme` for `id-alg-mtcProof`; no `certificate_authorities`; `pathLen=0` bypass | High | `rustls` lacks TAI ext `51764`; enforce flat hierarchy |
| 12 | ACME & `CertificatePropertyList` | Permanently-202 alternate link; `trust_anchor_id` unprefixed; type `2` removed | Medium | Omit `acme-optional-alternate` until landmarks ship |
| 13 | ML-DSA PKCS#8 & cross-library interop | `RFC 9881` 3-way CHOICE (`seed`/`expandedKey`/`both`); `aws-lc-rs` vs. `ml-dsa` | Medium | Standardize `seed`-only generation & cross-crate round-trip tests |

---

## 1. Cross-Spec Version Skew & Stale Citations

### Ambiguity
The normative documents cite older versions of each other because the IETF and C2SP specs evolved in parallel:
- `tlog-witness@v1.1.0`, `tlog-mirror@v0.1.0`, and `tlog-cosignature@v1.1.0` still link `draft-ietf-plants-merkle-tree-certs-07` for subtree validity and consistency proofs.
- `draft-ietf-plants-merkle-tree-certs-09` §14.2 still cites `c2sp.org/mtc-tlog@v0.1.0` (predating the `/landmarks` move in `v0.2.0`), while `mtc-tlog@v0.2.0` links `draft-ietf-tls-trust-anchor-ids-06` instead of `-08`.
- `cqrp-testing.md` cites `tlog-tiles@v0.1.0` and "minimally PLANTS-07", while `cqrp-policy.md` 1.0.0 §2.5.1.1 mandates `tlog-tiles@v1.0.0` and `PLANTS-09`.
- ASN.1 module OIDs (`id-mod-mtc-2025`, `id-mod-trustAnchorIDs-2025`) are still `TBD` (non-wire), while wire OIDs and codepoints are early-allocated and could still shift before RFC publication.

### Implementation Guidance
- **Pin one authoritative target matrix across all three repos:** `PLANTS-09`, `TAI-08`, `mtc-tlog@v0.2.0`, `tlog-tiles@v1.0.0`, `tlog-checkpoint@v1.1.0`, `tlog-cosignature@v1.1.0`, `tlog-witness@v1.1.0`, `tlog-mirror@v0.1.0`, `signed-note@v1.1.0`.
- **Never copy wire layouts from pre-`-07` implementations** (such as `azul/crates/bootstrap_mtc_api`, which implements `draft-davidben-05`: experimental OID `1.3.6.1.4.1.44363.47.0`, `u64` instead of `uint48`, missing `extensions`, 16-bit instead of 24-bit `signatures` vector).
- **Centralize all draft OIDs and TLS codepoints** (`1.3.6.1.5.5.7.6.67`, `1.3.6.1.5.5.7.1.38`, `1.3.6.1.5.5.7.25.3`, `1.3.6.1.4.1.64829.2.2`, TLS `trust_anchors = 51764`, `mldsa44/65/87 = 0x0904..0x0906`) in one module (`crates/mtc/src/alg.rs`) with explicit draft-version doc comments.
- **Keep SHA-256 MTC logs isolated from SHA-384 `activity-log`:** `tlog_core` selects hash length via a crate-global Cargo feature; never mix them in one workspace until `tlog_core` is hash-generic.

---

## 2. Cosigner Name vs. Log Origin (`tlog-checkpoint` vs. `mtc-tlog`)

### Ambiguity
- `tlog-checkpoint@v1.1.0` §ML-DSA-44 states: *"When the log is authenticating itself, the cosigner name SHOULD be the log origin."*
- `mtc-tlog@v0.2.0` §Cosigners and `PLANTS-09` §§5.1–5.4 require them to be **different**:
  - Issuance log origin: `oid/1.3.6.1.4.1.<CA_ID>.0.<log_number>` (e.g., `oid/1.3.6.1.4.1.32473.1001.0.1`)
  - CA cosigner name: `oid/1.3.6.1.4.1.<CA_ID>` (e.g., `oid/1.3.6.1.4.1.32473.1001`)

### Implementation Guidance
- **Never assume `NoteSignature.name == CheckpointText.origin`** in witnesses, mirrors, monitors, or CA verification code.
- Configure mirrors and witnesses with an explicit mapping `(log_origin -> trusted CA cosigner verifier)` where the verifier's `KeyName` is the CA cosigner name, not the log origin.
- Pre-configure mirrors and witnesses to accept sequential log numbers `1..=5` under the same CA cosigner key (`mtc-tlog` §Cosigners, `CQRP` §2.5.1.3) so log-failure recovery (§12.2.1) does not stall waiting for mirror reconfiguration.

---

## 3. `TrustAnchorID` Length Bounds & Large OID Components

### Ambiguity
1. **Conflicting max length:** `PLANTS-09` §6.2 defines `opaque TrustAnchorID<1..2^8-1>` inside `MTCProof` (up to 255 bytes), while `TAI-08` §4 defines `opaque TrustAnchorID<1..32>` (hard 32-byte limit) and `PLANTS-09` §7.1 enforces the 32-byte limit on CA X.509 subjects.
2. **Arbitrarily large OID arcs vs. GREASE / unknown cosigners:**
   - `TAI-08` §8 states OID components may be arbitrarily large and TLS/wire implementations SHOULD operate on raw canonical bytes rather than decoding into fixed-width integers.
   - `PLANTS-09` §5.3.1 allows an implementation-defined component upper bound and requires failing signature generation/verification if out of range, **while** `PLANTS-09` §6.2 allows GREASE cosignatures and §7.2 step 12 mandates: *"Unrecognized cosigners MUST be ignored."*
   - **Current repo impact:** `certificate-authority/crates/mtc/src/proof.rs` decodes every `cosigner_id` via `TrustAnchorId::from_contents`, which parses every arc into `u64` (`relative_oid.rs`) and rejects `> 32` bytes. A valid external MTC containing an unrecognized or GREASE cosigner with a `> 64`-bit OID arc will fail `MtcProof::decode` instead of ignoring that cosigner.

### Implementation Guidance
- **Enforce canonical base-128 framing on raw bytes** (non-empty, no leading `0x80` octets, final byte has MSB `0`, no truncated arc) without forcing every wire `cosigner_id` through `Vec<u64>`.
- **Match and sort `cosigner_id` purely on raw bytes:** shorter length first, then unsigned byte-wise lexicographic order (`PLANTS-09` §6.2).
- **Apply length/arc limits by role:**
  - Locally minted IDs, CA subject/issuer DNs, and locally configured cosigners MUST obey `1..=32` bytes (`TAI-08` §4) and fit in `u64` (at minimum `u32` for PENs per `TAI-08` §8, and `u64` for landmark numbers up to `2^48 - 1`).
  - When parsing `MTCProof.signatures`, check canonical base-128 syntax and ordering on raw bytes; only convert recognized `cosigner_id`s to `oid/1.3.6.1.4.1.<dotted>` strings when building `CosignedSubtree`. Ignore unrecognized cosigners (including those with `> 64`-bit arcs) rather than rejecting the certificate.
  - Enforce the `<= 32`-byte cap strictly on `TrustAnchorID` per `TAI-08` §4 unless interop testing reveals a peer emitting `> 32`-byte GREASE IDs (in which case document the relaxation explicitly).

---

## 4. Proof Verification vs. Subscriber Profile Enforcement

### Ambiguity
`PLANTS-09` §7.2 defines certificate signature verification over the **verbatim DER fields** of the received `TBSCertificate` (copying `version`, `issuer`, `validity`, `subject`, `issuerUniqueID`, `subjectUniqueID`, and `extensions` unmodified, plus `subjectPublicKeyInfo.algorithm` and `HASH(DER(subjectPublicKeyInfo))`).
- `PLANTS-09` §5.2.1 explicitly allows optional non-critical `IssuerAltName` (`directoryName` only, purely cosmetic) and arbitrary non-empty `subject` / X.509 extensions.
- `CQRP` §2.4.3.2 allows `issuerAlternativeName`, additional Reserved Certificate Policy Identifiers, and non-ML-DSA subscriber keys in general/test profiles.
- **Current repo impact:** `certificate-authority/crates/mtc/src/cert.rs` (`SubscriberCertificate::from_der`) currently mixes proof decoding with Arkavo's strict 4-extension DV ML-DSA profile (rejecting `AuthorityKeyIdentifier`, `IssuerAltName`, non-empty `subject`, or other non-critical extensions inside the decoder). That blocks interop with other `PLANTS-09` issuers and even blocks adding ARI (`AuthorityKeyIdentifier`, see §7 below).

### Implementation Guidance
- **Separate two distinct layers in `mtc` and `mtc-rustls`:**
  1. **Transport / §7.2 proof verifier:** Parse strict canonical DER `Certificate`; verify `id-alg-mtcProof` (omitted parameters), `MTCProof` syntax, serial bounds/revocation, single-pass `TBSCertificateLogEntry` leaf hash directly from the received DER slices (`PLANTS-09` §7.2 & §12.6), inclusion proof, and trusted-subtree or cosigner quorum. Do **not** reject unknown non-critical X.509 extensions here; **do** reject unknown critical X.509 extensions (`RFC 5280` §4.2).
  2. **Subscriber policy verifier:** Independently check Arkavo/CQRP profile rules (validity window, SAN DNS match, `KeyUsage`, `ExtKeyUsage`, allowed subscriber key algorithms, flat hierarchy / no `BasicConstraints(cA=TRUE)`).
- **Single-pass hashing caveat (`PLANTS-09` §7.2 & §12.6):** Always require a strict DER parser (reject BER indefinite lengths, non-minimal lengths, trailing data, non-canonical booleans/bitstrings). Never reconstruct `TBSCertificateLogEntry` from a lossy parsed struct that reorders or drops extensions.
- **Unknown `MTCLogEntryExtension` handling (`PLANTS-09` §5.4 vs. §12.5):**
  - **CA side:** MUST refuse to append or sign any `MTCLogEntryType` or `MTCLogEntryExtensionType` it does not explicitly understand (fail closed).
  - **RP side:** Unknown `MTCLogEntryExtension` entries carried in `MTCProof.extensions` MUST still be syntax-checked (strictly ascending unique `u16` types) and hashed into `MTCLogEntry`, then ignored semantically (`PLANTS-09` §12.5).

---

## 5. `MTCProof` Malleability & Certificate Identity

### Ambiguity
Unlike RSA signatures, `MTCProof` is **inherently malleable** (`PLANTS-09` §12.6):
- A single issued `TBSCertificate` (and `serialNumber`) has at least two valid certificates: the standalone MTC and the landmark-relative MTC.
- Furthermore, any party may attach or remove non-required cosignatures (e.g., GREASE or extra mirrors, `PLANTS-09` §6.3) or construct a proof against a different valid covering subtree, yielding distinct outer `Certificate` DER bytes for the exact same issuance.
- **Current repo impact:** `registration-authority/crates/arkavo-ra/src/acme/revoke.rs` matches `/acme/revoke-cert` requests by exact byte comparison (`stored.as_slice() != der`) against the stored standalone PEM. If a subscriber submits their landmark-relative MTC (or an MTC with modified cosignatures) to `/acme/revoke-cert`, revocation will erroneously fail with `malformed`!

### Implementation Guidance
- **Never use full `Certificate` DER or `SHA-256(Certificate)` as a unique identifier** in RA/CA databases, revocation matching, ARI lookups, deduplication, or caches.
- **Key on `(issuer_id, serialNumber)` and/or `SHA-256(DER(TBSCertificate))`** (`PLANTS-09` §12.6).
- In `/acme/revoke-cert`: parse the submitted DER `Certificate`, verify canonical DER structure, extract `(issuer, serialNumber)` and `TBSCertificate`, verify `TBSCertificate` (or `(issuer, serialNumber)` + subscriber SPKI) matches the issued order, and authorize by owning ACME account OR subscriber key PoP (`RFC 8555` §7.6).

---

## 6. Revocation Semantics, OCSP Exclusion, `2^64` Bounds & Domain Separation

### Ambiguity
- `PLANTS-09` §5.4 & §12.7 state that legacy CRLs and OCSP apply unchanged and allow the CA cosigner key to sign `TBSCertList` and `OCSP ResponseData`.
- `PLANTS-09` §12.8 warns that reusing the CA cosigner key for `TBSCertList` / `OCSP ResponseData` relies on fragile ASN.1 tag-level domain separation (`subtree/v1\n\0` does not begin with `0x30`, and X.509 relies on an undocumented assumption that `TBSCertList` and `ResponseData` do not overlap).
- `CQRP` §2.4.3.1 & §2.4.3.3 mandate `cRLSign` on the MTC CA cert and CRLs signed by the Active CA Cosigner Key, while excluding OCSP.
- `PLANTS-09` §7.5 specifies half-open revoked serial intervals `[start, end)` where the upper bound for `[maxSerial + 1, 2^64)` is `18446744073709551616` (`2^64`), which **does not fit in `u64`**.

### Implementation Guidance
- **MTC-only revocation stack (no OCSP):**
  1. Primary control: short, landmark-bounded validity windows (`<= 7 days` for Active CA Cosigner #1).
  2. Coarse/emergency control: revoked serial ranges in trust configuration (`PLANTS-09` §7.5), including mandatory `[0, minSerial)` and `[maxSerial + 1, 2^64)`.
  3. Per-certificate revocation (when enabled): CRL signed by the Active CA Cosigner Key (`CQRP` §2.4.3.3) with `cRLSign` asserted in the MTC CA cert.
  4. **Never sign OCSP `ResponseData` with a CA cosigner key** in an MTC-only deployment, and **fail closed** in `mtc-rustls` if a server staples any non-empty `ocsp_response`. Remove legacy `/ocsp`, `x509-tls-server`, and `/crl/x509-issuing.crl` stubs when finalizing the MTC-only cut.
- **Avoid `u64` overflow in revoked ranges:** Parse and store half-open bounds as `u128` (validating `0 <= start <= end <= (1u128 << 64)`), or convert to inclusive `[start, end - 1]` `u64` ranges after rejecting empty intervals. Always require the bundle's `revoked_ranges` to cover `[0, minSerial)` and `[maxSerial + 1, 2^64)` derived from `MTCCertificationAuthority`.
- **CRL verification & freshness:** Because subscriber MTCs do not carry `cRLDistributionPoints`, CRL URLs come from the trust bundle. When CRL checking is enabled, verifiers MUST check: (a) exact ML-DSA-44 `AlgorithmIdentifier` (parameters absent) on both outer and inner `TBSCertList.signature`, (b) valid signature under the CA cosigner key, (c) `crl.issuer == ca_id.distinguished_name()`, and (d) `thisUpdate <= now < nextUpdate` (reject missing `nextUpdate`). The CA MUST periodically re-sign and republish the CRL before `nextUpdate` even with zero revocations.

---

## 7. Missing `AuthorityKeyIdentifier` vs. ACME Renewal Information (`RFC 9773`)

### Ambiguity
- `CQRP` §2.4.2 mandates **ACME Renewal Information (ARI, `RFC 9773`)**.
- `RFC 9773` §§2, 4.1 explicitly require every issued certificate to include the **`AuthorityKeyIdentifier` (AKI)** extension with a `keyIdentifier` field, because standard ARI clients construct the lookup URL as:
  ```text
  certID = base64url_nopad(AKI.keyIdentifier) "." base64url_nopad(DER_contents(serialNumber))
  ```
- `PLANTS-09` §5.5 sets the CA certificate's `SubjectKeyIdentifier` to the binary CA ID (e.g., `81 fd 59 87 69`), and `CQRP` §2.4.3.2 inherits Baseline Requirements §7.1.2.7 (which requires AKI matching CA SKI).
- **Current repo impact:** `certificate-authority/crates/mtc/src/cert.rs` and `crates/arkavo-ca/src/policy.rs` omit AKI from issued subscriber MTCs and reject AKI when parsing subscriber MTCs. Any standard `RFC 9773` client will be unable to compute an ARI `certID` for Arkavo-issued MTCs!

### Implementation Guidance
- **Include non-critical `AuthorityKeyIdentifier`** with only `keyIdentifier = ca_id.contents()` (matching the CA cert's `SubjectKeyIdentifier`, no `authorityCertIssuer` or `authorityCertSerialNumber`) in the subscriber MTC profile before enabling ARI.
- **Note DER `INTEGER` sign-byte subtlety in ARI `certID`:** `RFC 9773` §4.1 encodes the DER **value octets** of `serialNumber` (without tag `0x02` or length). For log numbers `1..=32767` (`0x0001..=0x7FFF`), the MSB of the 8-byte serial is `0` (so 7 bytes for log `1`, e.g., `01 00 00 00 00 00 00`). If a log number `>= 32768` were ever used, DER prepends a `0x00` sign byte—always derive the `certID` serial octets from the DER `INTEGER` value bytes, not raw `u64::to_be_bytes()`.

---

## 8. Trust Configuration, Cosigner Quorum Semantics & Step-11 Short-Circuit

### Ambiguity
1. **No normative trust-bundle or policy format:** `PLANTS-09` §§7.1, 7.3, 7.4 leave trust-store encoding, cosigner quorum expressions, and landmark transport out of scope. `c2sp.org/tlog-policy` explicitly omits certificate-verification keys; Chrome's `cosigners.json` explicitly prohibits third-party TLS clients from relying on it as a trust anchor.
2. **Trusted-subtree mismatch MUST NOT fall back to cosignatures (`PLANTS-09` §7.2 steps 11–12):**
   - Step 11: *"If `log_number`, `start`, and `end` match a trusted subtree (§7.4) for the CA, check that `expected_subtree_hash` is equal to the trusted subtree's hash. **Return success if it matches and failure if it does not.**"*
   - Falling through from a hash mismatch in step 11 to cosignature verification in step 12 violates the spec and hides a split-view attack!
   - Conversely, step 2 (`MTCProof` structural validation: octet alignment, no trailing bytes, strictly ordered unique `cosigner_id`s) MUST still run before step 11.
3. **Invalid signature from a recognized cosigner in `MTCProof`:**
   - `signed-note` requires rejecting the entire checkpoint note if any signature matching a known `(key_name, key_id)` fails verification.
   - `PLANTS-09` §7.2 step 12 requires ignoring *unrecognized* cosigners, but does **not** clearly specify whether an invalid signature from a *recognized* non-required quorum member (e.g., mirror A invalid, mirror B valid in a 1-of-2 mirror quorum) fails the entire certificate or is merely not counted toward the quorum.

### Implementation Guidance
- **Keep Arkavo's trust bundle explicit and versioned** (`bundle.json`), validated fail-closed on load:
  - CA cert MUST use `id-alg-unsigned` (`1.3.6.1.5.5.7.6.36`, omitted params) with zero-length `signatureValue` (`RFC 9925`), NEVER verified as a signature.
  - CA cert `SPKI`, `subject`, `SKI`, and `MTCCertificationAuthority` parameters MUST match the bundle metadata; reject any bundle missing implicit revoked ranges or with `quorum.min < 1` (for transparency-enforcing clients).
  - Sign `bundle.json` out-of-band before P1 distribution (`RFC 9925` §5: unsigned certs have no self-integrity check).
- **Implement §7.2 strictly in order:** step 2 (full `MTCProof` parse & ordering) → steps 3–10 (serial, revoked ranges, entry hash, inclusion) → step 11 (if `(log_number, start, end)` is in trusted subtrees, return `expected == trusted` immediately, **no fallback**) → step 12 (cosignature quorum).
- **Codify recognized-cosigner signature failure policy explicitly:**
  - **Implemented policy in `mtc-rustls`:** An invalid signature from a configured cosigner does not contribute to `require` or `quorum` (`verify_cosignatures` skips it and continues). Under v0 (`require: [CA]`, `quorum: 1-of-1 [mirror]`) any invalid CA or mirror signature still fails verification fail-closed; under P2+ (`M-of-N` independent mirrors) a single malfunctioning or corrupted mirror signature does not break quorum availability when `>= M` other mirrors validly sign.

---

## 9. `tlog-mirror`, `tlog-witness`, and `tlog-tiles` Edge Cases

### Ambiguities & Spec Traps
1. **`add-checkpoint` returns empty `200` and tracks the *pending* checkpoint:**
   - Unlike a witness, a `tlog-mirror` MUST NOT cosign in `POST /add-checkpoint`; it retains the CA signature on `pending-checkpoint` and may return an empty `200` body.
   - Its `409 Conflict` (`text/x.tlog.size`) reports the **pending checkpoint size**, NOT the committed `mirror_size` / `next_entry`!
   - **Current repo impact:** `certificate-authority/crates/arkavo-ca/src/mirror.rs` passes `add-checkpoint`'s `old_size` into `upload_entries` as initial `upload_start`, and rejects any `409`/`202` `MirrorInfo` whose `info.tree_size != tree_size`. If a prior run uploaded `add-checkpoint` for size `S2` (or another checkpoint advanced `pending` ahead of `S1`) while `next_entry` is still `S0 < S1`, `upload_entries` must recover using `info.next_entry`, `info.tree_size`, and `info.ticket` (re-fetching/advancing cleanly rather than failing hard).
2. **`sign-subtree` reference checkpoint MUST contain *exactly one* signature (the mirror's own):**
   - `tlog-witness` §sign-subtree forbids multi-signature checkpoints and CA-signed checkpoints.
   - Never pass `GET /checkpoint` (which carries both CA and mirror signatures) to `POST /sign-subtree`. Construct a synthetic note from `checkpoint_text` + the single mirror signature line returned by `POST /add-entries`.
3. **`Content-Encoding: gzip` is mandatory on `add-entries`:**
   - `tlog-mirror@v0.1.0` §add-entries states: **"Mirrors MUST support receiving `Content-Encoding: gzip` in `add-entries` requests."**
   - **Current repo impact:** `activity/mtc/crates/activity-mtc/src/http.rs` explicitly rejects `Content-Encoding: gzip` with `415 Unsupported Media Type`. While Arkavo's own CA sends uncompressed bodies in v0, any external MTC CA pushing to `activity-mtcd` in P2+ will fail unless bounded gzip decompression (with a decompressed byte cap, e.g., `MAX_ENTRIES_BODY`, to prevent zip bombs) is added and `Accept-Encoding: gzip` is advertised in responses.
4. **Unspecified `excess_entries` bound (`tlog-mirror` §add-entries):**
   - The spec says *"If `excess_entries` is too large, the mirror MUST respond with `409 Conflict`"* without specifying a numeric threshold.
   - **Rule:** Define and document the bound explicitly (`excess_entries > 256`, i.e., one `PACKAGE_ALIGNMENT` tile, as `activity-mtc` already implements). Clients SHOULD cap each `add-entries` request to `<= 32` packages (`8192` entries) per `tlog-mirror` §Implementation Considerations.
5. **Timestamp rules & clock skew (`tlog-cosignature` vs. `PLANTS-09` vs. `CQRP`):**
   - Checkpoint cosignatures: non-zero POSIX **seconds**, `start = 0`, `end = tree_size`, wire blob = `BE_u64(timestamp) || raw_sig` (2428 bytes for ML-DSA-44).
   - Subtree cosignatures: `timestamp = 0` inside `CosignedSubtree`, wire blob = `raw_sig` only (2420 bytes, **no** 8-byte prefix).
   - Note `azul::tlog_cosignature::SubtreeV1CheckpointSigner::sign` takes `UnixTimestampMillis` and divides by `1000` internally; always pass milliseconds to that trait method and seconds to `build_cosigned_message` / `checkpoint_cosignature`.
   - `CQRP` §2.4.3.2 requires `entry.notBefore <= first_checkpoint_timestamp` and `first_checkpoint_timestamp - entry.notBefore <= 24h`. Enforce monotonic clock / clamp `checkpoint_timestamp >= max(notBefore_in_batch)` (failing closed if clock jumped backwards beyond skew tolerance) so certificates never violate `notBefore <= checkpoint_timestamp`.
   - `tlog-cosignature` leaves future-timestamp skew unspecified ("MAY reject"); enforce a strict bound (e.g. `timestamp <= now + 60s`).
6. **Subtree splitting (`PLANTS-09` §4.5.1):**
   - `split_interval(lo, hi)` returns two subtrees `(left, right)` where `left.start <= lo` (so `left` can overlap entries from *prior* checkpoints!) and `right` is empty (`[hi, hi)`) when `hi - lo <= 1`.
   - Never assume `left.start == lo`; never sign empty subtrees `[x, x)` for certificates; never embed `[0, tree_size)` unless `split_interval` returned it as the containing half.
7. **Partial tile eviction & redirects (`tlog-tiles@v1.0.0`):**
   - Logs MUST NOT serve HTTP `3xx` redirects on checkpoints, tiles, entry bundles, or `/landmarks`.
   - Because logs MAY delete partial tiles once the full 256-wide tile exists, monitors/auditors receiving `404` on `.p/<W>` MUST fall back to fetching the corresponding full tile.

---

## 10. Landmark Allocation, Expiry Invariants & `/landmarks` Format

### Ambiguities
- **`mtc-tlog@v0.2.0` `/landmarks` strict grammar:**
  - Tree sizes MUST be **strictly** decreasing (`size[i] > size[i+1]`). Allocating a landmark when no new entries were appended produces duplicate tree sizes and creates an **invalid document** that conforming decoders MUST reject!
  - Expiration times MUST be **weakly** decreasing (`exp[i] >= exp[i+1]`), and the document MUST include at least one expired landmark (`0 0` when all non-zero landmarks are active; `0\n0 0\n` when no landmarks exist yet).
- **Expiry invariant (`PLANTS-09` §6.4.1):** `landmark.expiry` MUST be `>= notAfter` of **every** entry with `index < tree_size`. Simply setting `expiry = now + max_cert_lifetime` breaks if a profile's max lifetime is ever reduced while longer-lived certs are still unexpired.
- **No standard CA→Serving-Host landmark push protocol:** `mtc-tlog` defines `GET <ca-prefix>/<log>/landmarks`, not how the CA pushes updates to Activity or a CDN.

### Implementation Guidance
- **Skip landmark allocation when `tree_size == prev_landmark.tree_size`** (`PLANTS-09` §6.4.2 step 4.1).
- **Compute `landmark.expiry = max(now + max_cert_lifetime, max_not_after_in_log_prefix, prev_landmark.expiry)`** so both the `PLANTS-09` §6.4.1 coverage invariant and monotonic expiry hold across config changes and clock jitter.
- **Bound active landmarks** within relying-party caps (`<= 220` per 7 days for 1-hour cadence, `CQRP` §2.6.2).
- **Never trust `/landmarks` without §7.4 verification:** Pushing `/landmarks` from CA to Activity via `COSE_Sign1` (ML-DSA-87, payload = exact `mtc-tlog` bytes) authenticates publication, but relying parties MUST still verify every derived landmark subtree via `verify_subtree_consistency_proof` against a quorum-cosigned checkpoint before adding it to trusted subtrees.

---

## 11. TLS 1.3 Integration Gaps & Subordinate CA Bypass

### Ambiguities & Gaps
1. **`signature_algorithms_cert` has no codepoint for `id-alg-mtcProof`:**
   - `RFC 9846` §4.3.3 filters certificate signatures by `signature_algorithms_cert` (or `signature_algorithms` if absent), and `draft-ietf-tls-mldsa-06` §3.1 only assigns `0x0904..0x0906` to direct ML-DSA X.509 signatures.
   - `id-alg-mtcProof` has no `SignatureScheme`. Naive TLS selection logic will reject or skip MTCs unless MTC negotiation bypasses `signature_algorithms_cert` and checks `signature_algorithms` against the leaf's **`SubjectPublicKeyInfo`** (`CertificateVerify`, empty FIPS 204 `ctx`) plus `trust_anchors`.
2. **Do NOT use TLS `certificate_authorities` for MTCs (`PLANTS-09` §8):**
   - Standalone and landmark-relative certificates have the **identical `issuer` DN**. Advertising an MTC CA in `certificate_authorities` can cause a server to send an unsupported landmark-relative certificate.
   - **One opt-in exception:** `MtcServerVerifier::with_issuer_hint` names the CA there, for links to servers known to hold only a standalone MTC beside a classical chain (`arks`, arkavo-org/arkavo-rs#216). It is off by default, and it goes away once `rustls` exposes `trust_anchors`. An unexpected landmark-relative certificate fails the handshake; it is never accepted without a trusted subtree. The name is sent in the clear, to every server reached with that `ClientConfig`, so keep a separate config for those links.
3. **Mandatory TAI signaling rules (`TAI-08` §§5.5–5.6, `PLANTS-09` §8.2):**
   - Servers MUST NOT send a landmark-relative certificate unless the client signaled a matching landmark (`{caID}.1.{N}.{L}`) or landmark group (`{caID}.2.{N}.{L}` or timestamped group) in TLS `trust_anchors` (extension `51764`).
   - When a server selects a certificate matching `trust_anchors`, it MUST include an empty `trust_anchors` extension on the first `CertificateEntry` (`TAI-08` §5.5) and send **strictly** the leaf MTC (empty intermediates).
   - **Library gap:** `rustls 0.23` does not yet expose extension `51764` (`ClientHello`, `EncryptedExtensions`, `CertificateEntry`). P0/v0 deploys standalone MTCs without in-band TAI negotiation; P1 landmark negotiation requires upstream `rustls` hooks (or a custom TLS extension layer).
4. **Subordinate CA bypass (`PLANTS-09` §12.9):**
   - `PLANTS-09` §7.2 does not forbid subordinate CAs, and `BasicConstraints(cA=TRUE, pathLenConstraint=0)` on the MTC CA does **not** prevent self-issued subordinate CAs.

### Implementation Guidance
- **Enforce a strictly flat hierarchy everywhere:**
  - CA pre-issuance lint MUST reject any CSR/entry requesting `BasicConstraints(cA=TRUE)` or `KeyUsage(keyCertSign)` / `cRLSign`.
  - Relying-party verifier (`mtc-rustls`) MUST reject `intermediates.len() > 0`, reject `BasicConstraints(cA=TRUE)` on the leaf, and enforce `KeyUsage == digitalSignature` only (`ExtKeyUsage == id-kp-serverAuth` only).
- **Restrict TLS 1.3 handshake parameters fail-closed:**
  - TLS 1.3 only (`verify_tls12_signature` always errors).
  - Hybrid PQ key exchange (`X25519MLKEM768` `0x11EC`, optional `MLKEM1024`; no classical-only groups).
  - Pure ML-DSA `CertificateVerify` (`0x0904`/`0x0905`/`0x0906`, empty FIPS 204 `ctx`), matching the leaf `SPKI` OID exactly.

---

## 12. ACME & `CertificatePropertyList` Pitfalls

### Ambiguities & Traps
1. **Asynchronous issuance & permanently-202 alternates (`PLANTS-09` §9.1):**
   - Orders move to `processing` after `/finalize` until checkpointing + mirror cosigning finishes; ACME clients must poll the order URL.
   - Advertising `Link: <...>;rel="acme-optional-alternate"` when the CA cannot yet produce landmark-relative certificates traps compliant clients in an infinite `202 Accepted` retry loop.
2. **`CertificatePropertyList` encoding traps (`TAI-08` §§7.1–7.5 & `PLANTS-09` §9.2):**
   - Inside `CertificateProperty(trust_anchor_id = 0)`, `data` contains the raw binary `RELATIVE-OID` contents **with NO inner 1-byte length prefix** (unlike `TrustAnchorID` in TLS extensions, which has a 1-byte length prefix!).
   - `CertificatePropertyType(2)` (`trust_anchor_negotiation` from earlier drafts) is **removed/reserved** — MUST NOT be emitted.
   - `application/pem-certificate-chain-with-properties` MUST use strict `RFC 7468` PEM with **no explanatory text**, MUST place `-----BEGIN CERTIFICATE PROPERTIES-----` **first** (even when empty: `AAA=`), and MUST sort properties in strictly ascending `type` order with no duplicates.
3. **ACME account keys vs. subscriber CSR keys (`RFC 8555`, `RFC 9964`):**
   - Off-the-shelf Rust ACME clients (`instant-acme` 0.8.6) only generate `ES256` account JWS even when finalizing an ML-DSA CSR.
4. **`draft-ietf-acme-profiles` stability:**
   - Still a working-group draft; keep ACME profile tokens (`mtc`) translated inside `arkavo-ra` so `arkavo-ca` never couples to ACME directory metadata.

### Implementation Guidance
- **Do not emit `Link: rel="acme-optional-alternate"`** until landmark allocation and landmark-relative assembly are live. Once enabled, return `202 Accepted` with a bounded `Retry-After` until the next landmark, and `404`/`410` if the entry expires before a landmark exists.
- **Negotiate `Accept: application/pem-certificate-chain-with-properties` cleanly in P1:** serve `application/pem-certificate-chain` to clients that don't advertise properties support, and `application/pem-certificate-chain-with-properties` with `trust_anchor_id` + `trust_anchor_groups` (`{caID}.2.{0-}.{0-}` for standalone; `{caID}.2.{N}.{L-}` for landmark-relative) to clients that do. Test against `TAI-08` Appendix B and §7.3 PEM vectors.
- **Accept both `ES256` and `RFC 9964` `ML-DSA-44/65/87` (`kty: "AKP"`)** for ACME account JWS (configurable policy to require ML-DSA when PQ ACME clients are ready), while requiring ML-DSA for subscriber CSRs in the MTC profile.

---

## 13. ML-DSA Key Encodings & Cross-Library Interop (`RFC 9881`)

### Ambiguity
- `RFC 9881` §6 allows three distinct DER `CHOICE` representations inside PKCS#8 `OneAsymmetricKey.privateKey`:
  1. `seed [0] OCTET STRING (SIZE (32))` (RECOMMENDED)
  2. `expandedKey OCTET STRING (SIZE (2560 | 4032 | 4896))`
  3. `both SEQUENCE { seed, expandedKey }` (where `RFC 9881` §6 / Appendix C.4 requires rejecting inconsistent pairs!)
- Arkavo's stack spans multiple ML-DSA implementations: `aws-lc-rs` (`ca-api`, `mtc-rustls`), RustCrypto `ml-dsa` (`azul` / `activity-mtc`), `rcgen` (CSRs/infra certs), and OpenSSL 4.x (external interop verification).
- `RFC 9881` mandates **absent** `AlgorithmIdentifier.parameters` (never `ASN.1 NULL` `05 00`) and pure ML-DSA with empty `ctx` (never HashML-DSA).

### Implementation Guidance
- **Generate and store all PKCS#8 ML-DSA private keys in `seed`-only format** (`[0] OCTET STRING (SIZE (32))`, `RFC 9881` §6) with `0600` permissions and non-exporting `Signer` traits.
- **When accepting external PKCS#8 keys (or testing `both` format):** validate `KeyGen_internal(seed) == expandedKey` and fail closed on mismatch (`RFC 9881` Appendix C.4).
- **Enforce byte-exact `AlgorithmIdentifier` DER** (`300b0609608648016503040311` / `...12` / `...13`, parameters omitted) on every CSR, CA cert, subscriber cert, and CRL; reject `NULL` parameters and HashML-DSA OIDs.
- **Maintain cross-library interop tests** verifying key load, SPKI DER equality, and sign/verify round-trips across `aws-lc-rs`, RustCrypto `ml-dsa`, `rcgen`, and OpenSSL 4.x.

---

## Immediate Action Items for the Current Working Tree

Based on inspecting `certificate-authority`, `registration-authority`, and `activity/mtc` against the rules above:

1. **`registration-authority/crates/arkavo-ra/src/acme/revoke.rs`:** Replace exact full-certificate DER comparison (`stored.as_slice() != der`) with `(issuer, serialNumber)` / `TBSCertificate` matching (§5).
2. **`certificate-authority/crates/mtc/src/proof.rs` + `relative_oid.rs`:** Keep unrecognized `cosigner_id` decoding byte-oriented so large-arc GREASE/unrecognized cosigners are ignored instead of failing `MtcProof::decode` (§3).
3. **`certificate-authority/crates/mtc/src/cert.rs` + `arkavo-ca/src/policy.rs`:** Decouple generic `PLANTS-09` §7.2 `TBSCertificate` parsing/hashing from Arkavo's 4-extension DV policy, and add non-critical `AuthorityKeyIdentifier` (`keyIdentifier = ca_id.contents()`) before enabling `RFC 9773` ARI (§4, §7).
4. **`activity/mtc/crates/activity-mtc/src/http.rs`:** Implement bounded `Content-Encoding: gzip` decoding on `POST /mtc/mirror/add-entries` and return `Accept-Encoding: gzip` per `tlog-mirror@v0.1.0` (§9).
5. **`certificate-authority/crates/arkavo-ca/src/mirror.rs`:** Handle `add-entries` `409 Conflict` when `info.tree_size` advances past a prior pending checkpoint without aborting on `info.tree_size != tree_size` (§9).
6. **MTC-only cleanup:** Remove legacy `x509-tls-server`, `/ocsp`, `/trust/x509-roots.pem`, and `/crl/x509-issuing.crl` routes/stubs once the MTC-only scope is finalized (§6).
