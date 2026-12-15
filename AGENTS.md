# AGENTS.md

## Normative references

Read the local copy before changing protocol, encoding or policy code. The copies live in `docs/references/`, which is gitignored: they exist only in a local checkout, so never link to them from `README.md` or `docs/`. Link to the published version instead. If a file is missing, fetch the target version from its publisher.

The C2SP files are editor's copies and can differ from the version that the code targets. The target version wins; see "Normative Baseline" in `docs/pki-architecture.md`.

| Local file in `docs/references/` | Document and target version |
|---|---|
| `draft-ietf-plants-merkle-tree-certs-09.txt` | Merkle Tree Certificates (PLANTS-09) |
| `tai.txt` | `draft-ietf-tls-trust-anchor-ids-08` (TAI-08) |
| `ecdhe-mlkem.txt` | `draft-ietf-tls-ecdhe-mlkem-05` |
| `tls-mldsa.txt` | `draft-ietf-tls-mldsa-06` |
| `mtc-tlog.md` | `c2sp.org/mtc-tlog@v0.2.0` |
| `tlog-tiles.md` | `c2sp.org/tlog-tiles@v1.0.0` |
| `tlog-witness.md` | `c2sp.org/tlog-witness@v1.1.0` |
| `tlog-mirror.md` | `c2sp.org/tlog-mirror@v0.1.0` |
| `tlog-checkpoint.md` | `c2sp.org/tlog-checkpoint@v1.1.0` |
| `tlog-cosignature.md` | `c2sp.org/tlog-cosignature@v1.1.0` |
| `signed-note.md` | `c2sp.org/signed-note@v1.1.0` |
| `rfc5280.txt` | X.509 certificates and CRLs |
| `rfc8555.txt` | ACME |
| `rfc9162.txt` | Certificate Transparency 2.0 |
| `rfc9773.txt` | ACME Renewal Information |
| `rfc9794.txt` | Terminology for post-quantum/traditional hybrid schemes |
| `rfc9881.txt` | ML-DSA in X.509 |
| `rfc9925.txt` | Unsigned X.509 certificates |
| `rfc9964.txt` | ML-DSA in COSE |
| `cqrp-policy.md`, `cqrp-apply.md`, `cqrp-faq.md`, `cqrp-root-store.md`, `cqrp-testing.md` | Chrome Quantum-resistant Root Program: policy 1.0.0 and its guides |
