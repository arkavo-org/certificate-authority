//! End-to-end tests for `arkavo-mtc-ctl` (#22):
//! - Composable `init-internal-pki`, `issue-service-cert`, `keygen`, `seal-key`, `verify-wiring`
//! - Strict `0600` permissions, no-overwrite without `--force`, zero private-key output leakage
//! - Strict single-purpose EKUs (`serverAuth` vs `clientAuth`) and automated rotation (`--force`)
//! - Live PQ-mTLS `arkavo-ca` boot and issuance bootstrapped solely from `arkavo-mtc-ctl` outputs.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkavo_ca::Signer as _;
use arkavo_ca_api::envelope::sign_request_with_kid;
use arkavo_ca_api::keys::{MlDsaKey, pem_decode};
use arkavo_ca_api::pqtls;
use arkavo_ca_api::{
    COSE_SIGN1_MEDIA_TYPE, Identifier, IssueRequest, IssueResponse, Operation, Profile, Validation,
    ValidityHint,
};
use arkavo_mtc_ctl::{VerifyWiringArgs, verify_wiring_allowing_self_owned_for_tests};
use der::Decode;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_cert::ext::pkix::ExtendedKeyUsage;

fn ctl() -> Command {
    Command::new(env!("CARGO_BIN_EXE_arkavo-mtc-ctl"))
}

fn run_ctl(args: &[&str]) -> Output {
    let out = ctl().args(args).output().expect("exec arkavo-mtc-ctl");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Invariant: arkavo-mtc-ctl MUST NEVER print private key material.
    assert!(
        !stdout.contains("PRIVATE KEY") && !stderr.contains("PRIVATE KEY"),
        "private key leaked to output!\nstdout: {stdout}\nstderr: {stderr}"
    );
    out
}

fn assert_ok(args: &[&str]) -> serde_json::Value {
    let out = run_ctl(args);
    assert!(
        out.status.success(),
        "arkavo-mtc-ctl failed for {args:?}:\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("json stdout")
}

fn assert_mode_0600(path: &Path) {
    let mode = std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o600, "expected 0600 on {}", path.display());
}

fn cert_ekus(path: &Path) -> Vec<String> {
    let pem = std::fs::read_to_string(path).expect("read cert");
    let der_bytes = pem_decode(&pem, "CERTIFICATE").expect("pem");
    let cert = x509_cert::Certificate::from_der(&der_bytes).expect("x509");
    let eku_oid = der::asn1::ObjectIdentifier::new_unwrap("2.5.29.37");
    let ext = cert
        .tbs_certificate()
        .extensions()
        .into_iter()
        .flatten()
        .find(|e| e.extn_id == eku_oid)
        .expect("EKU extension");
    let eku = ExtendedKeyUsage::from_der(ext.extn_value.as_bytes()).expect("parse EKU");
    eku.0.into_iter().map(|oid| oid.to_string()).collect()
}

#[test]
fn ctl_ceremony_no_overwrite_rotation_ekus_and_verify_wiring() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki_dir = dir.path().join("pki");
    let keys_dir = dir.path().join("keys");
    let certs_dir = dir.path().join("certs");
    std::fs::create_dir_all(&keys_dir).expect("mkdir");
    std::fs::create_dir_all(&certs_dir).expect("mkdir");

    // 1. init-internal-pki creates distinct server-root and client-auth-root.
    let pki_json = assert_ok(&[
        "init-internal-pki",
        "--out-dir",
        pki_dir.to_str().expect("str"),
        "--validity-days",
        "30",
    ]);
    assert_ne!(
        pki_json["server_root_key_id"],
        pki_json["client_auth_root_key_id"]
    );
    assert_mode_0600(&pki_dir.join("server-root.key"));
    assert_mode_0600(&pki_dir.join("client-auth-root.key"));

    // Refuses overwrite without --force.
    let dup = run_ctl(&[
        "init-internal-pki",
        "--out-dir",
        pki_dir.to_str().expect("str"),
    ]);
    assert!(!dup.status.success());

    // 2. issue-service-cert for all 6 stack TLS leaves with strict EKUs.
    let server_root_cert = pki_dir.join("server-root.pem");
    let server_root_key = pki_dir.join("server-root.key");
    let client_root_cert = pki_dir.join("client-auth-root.pem");
    let client_root_key = pki_dir.join("client-auth-root.key");

    for name in [
        "ca-restricted",
        "ca-public",
        "ra-server",
        "mirror-submit",
        "mirror-public",
    ] {
        let cert_out = certs_dir.join(format!("{name}.pem"));
        let key_out = certs_dir.join(format!("{name}.key"));
        assert_ok(&[
            "issue-service-cert",
            "--ca-cert",
            server_root_cert.to_str().expect("str"),
            "--ca-key",
            server_root_key.to_str().expect("str"),
            "--role",
            "server",
            "--cn",
            name,
            "--san-dns",
            &format!("{name}.corp.test"),
            "--san-ip",
            "127.0.0.1",
            "--cert-out",
            cert_out.to_str().expect("str"),
            "--key-out",
            key_out.to_str().expect("str"),
            "--validity-hours",
            "24",
        ]);
        assert_mode_0600(&key_out);
        // serverAuth OID = 1.3.6.1.5.5.7.3.1 ONLY.
        assert_eq!(cert_ekus(&cert_out), vec!["1.3.6.1.5.5.7.3.1"]);
    }

    // Server cert without SAN must fail closed.
    let no_san = run_ctl(&[
        "issue-service-cert",
        "--ca-cert",
        server_root_cert.to_str().expect("str"),
        "--ca-key",
        server_root_key.to_str().expect("str"),
        "--role",
        "server",
        "--cn",
        "missing-san",
        "--cert-out",
        certs_dir.join("bad.pem").to_str().expect("str"),
        "--key-out",
        certs_dir.join("bad.key").to_str().expect("str"),
    ]);
    assert!(!no_san.status.success());

    // Client mTLS leaf: clientAuth OID = 1.3.6.1.5.5.7.3.2 ONLY.
    let ra_client_cert = certs_dir.join("ra-client.pem");
    let ra_client_key = certs_dir.join("ra-client.key");
    let first_client = assert_ok(&[
        "issue-service-cert",
        "--ca-cert",
        client_root_cert.to_str().expect("str"),
        "--ca-key",
        client_root_key.to_str().expect("str"),
        "--role",
        "client",
        "--cn",
        "arkavo-ra-1",
        "--cert-out",
        ra_client_cert.to_str().expect("str"),
        "--key-out",
        ra_client_key.to_str().expect("str"),
    ]);
    assert_mode_0600(&ra_client_key);
    assert_eq!(cert_ekus(&ra_client_cert), vec!["1.3.6.1.5.5.7.3.2"]);

    // Automated rotation with --force replaces cert & key with a fresh key_id.
    let rotated_client = assert_ok(&[
        "issue-service-cert",
        "--ca-cert",
        client_root_cert.to_str().expect("str"),
        "--ca-key",
        client_root_key.to_str().expect("str"),
        "--role",
        "client",
        "--cn",
        "arkavo-ra-1",
        "--cert-out",
        ra_client_cert.to_str().expect("str"),
        "--key-out",
        ra_client_key.to_str().expect("str"),
        "--force",
    ]);
    assert_ne!(first_client["key_id"], rotated_client["key_id"]);
    assert_mode_0600(&ra_client_key);

    // 3. keygen for all 4 cryptographic roles.
    let ca_cosigner_priv = keys_dir.join("ca-cosigner.pem");
    let ca_cosigner_pub = keys_dir.join("ca-cosigner.spki.pem");
    let ca_cosigner_raw = keys_dir.join("ca-cosigner.raw");
    let kg_ca = assert_ok(&[
        "keygen",
        "--role",
        "ca-cosigner",
        "--private-out",
        ca_cosigner_priv.to_str().expect("str"),
        "--public-out",
        ca_cosigner_pub.to_str().expect("str"),
        "--raw-public-out",
        ca_cosigner_raw.to_str().expect("str"),
    ]);
    assert_eq!(kg_ca["algorithm"], "ML-DSA-44");
    assert_mode_0600(&ca_cosigner_priv);
    assert_eq!(std::fs::read(&ca_cosigner_raw).expect("raw").len(), 1312);

    // Refuses overwrite without --force.
    let kg_dup = run_ctl(&[
        "keygen",
        "--role",
        "ca-cosigner",
        "--private-out",
        ca_cosigner_priv.to_str().expect("str"),
        "--public-out",
        ca_cosigner_pub.to_str().expect("str"),
    ]);
    assert!(!kg_dup.status.success());

    let log_op_priv = keys_dir.join("log-operator.pem");
    let log_op_pub = keys_dir.join("log-operator.spki.pem");
    let kg_op = assert_ok(&[
        "keygen",
        "--role",
        "log-operator",
        "--private-out",
        log_op_priv.to_str().expect("str"),
        "--public-out",
        log_op_pub.to_str().expect("str"),
    ]);
    assert_eq!(kg_op["algorithm"], "ML-DSA-87");
    assert_mode_0600(&log_op_priv);

    let mirror_priv = keys_dir.join("mirror-cosigner.pem");
    let mirror_pub = keys_dir.join("mirror-cosigner.spki.pem");
    let mirror_seed = keys_dir.join("mirror.seed");
    let kg_mirror = assert_ok(&[
        "keygen",
        "--role",
        "mirror-cosigner",
        "--private-out",
        mirror_priv.to_str().expect("str"),
        "--public-out",
        mirror_pub.to_str().expect("str"),
        "--seed-out",
        mirror_seed.to_str().expect("str"),
    ]);
    assert_eq!(kg_mirror["algorithm"], "ML-DSA-44");
    assert_mode_0600(&mirror_priv);
    assert_mode_0600(&mirror_seed);
    assert_eq!(std::fs::read(&mirror_seed).expect("seed").len(), 32);

    let ra_cose_priv = keys_dir.join("ra-cose.pem");
    let ra_cose_pub = keys_dir.join("ra-cose.spki.pem");
    let kg_ra = assert_ok(&[
        "keygen",
        "--role",
        "ra-cose",
        "--private-out",
        ra_cose_priv.to_str().expect("str"),
        "--public-out",
        ra_cose_pub.to_str().expect("str"),
    ]);
    assert_eq!(kg_ra["algorithm"], "ML-DSA-87");
    assert_mode_0600(&ra_cose_priv);

    // 4. Write arkavo-ca TOML config and run verify-wiring.
    let ca_toml = dir.path().join("ca.toml");
    std::fs::write(
        &ca_toml,
        format!(
            r#"
log_dir = "{log}"
sqlite = "{db}"
ca_trust_anchor_id = "54321.1001"
mirror_trust_anchor_id = "54321.1002"
log_number = 1
log_prefix = "https://ca.corp.internal/mtc/ca/54321.1001"
allow_software_signer_in_production = true
allow_missing_hwm_in_production = true
ca_cosigner = "{ca_priv}"
bundle_signer = "{op_priv}"
mirror_spki = "{mirror_pub}"
restricted_cert = "{ca_res_cert}"
restricted_key = "{ca_res_key}"
public_cert = "{ca_pub_cert}"
public_key = "{ca_pub_key}"
client_auth_root = "{client_root}"
mirror_root = "{server_root}"

[[ra_clients]]
kid = "ra-1"
spki = "{ra_pub}"
namespace_suffixes = [".corp.test"]
"#,
            log = dir.path().join("log").display(),
            db = dir.path().join("index.sqlite").display(),
            ca_priv = ca_cosigner_priv.display(),
            op_priv = log_op_priv.display(),
            mirror_pub = mirror_pub.display(),
            ca_res_cert = certs_dir.join("ca-restricted.pem").display(),
            ca_res_key = certs_dir.join("ca-restricted.key").display(),
            ca_pub_cert = certs_dir.join("ca-public.pem").display(),
            ca_pub_key = certs_dir.join("ca-public.key").display(),
            client_root = client_root_cert.display(),
            server_root = server_root_cert.display(),
            ra_pub = ra_cose_pub.display(),
        ),
    )
    .expect("write ca.toml");

    let report = assert_ok(&[
        "verify-wiring",
        "--ca-config",
        ca_toml.to_str().expect("str"),
        "--service-cert",
        ra_client_cert.to_str().expect("str"),
        "--service-key",
        ra_client_key.to_str().expect("str"),
    ]);
    assert_eq!(report["ok"], true);
    assert!(report["identities"].as_array().expect("array").len() >= 9);

    // 5. verify-wiring fails closed on key reuse (passing ca-cosigner as mirror-spki).
    let reused = run_ctl(&[
        "verify-wiring",
        "--ca-cosigner",
        ca_cosigner_priv.to_str().expect("str"),
        "--mirror-spki",
        ca_cosigner_pub.to_str().expect("str"),
    ]);
    assert!(!reused.status.success());

    // 6. verify-wiring fails closed on wrong parameter set (passing ML-DSA-44 as ra-client-spki).
    let wrong_level = run_ctl(&[
        "verify-wiring",
        "--ra-client-spki",
        mirror_pub.to_str().expect("str"),
    ]);
    assert!(!wrong_level.status.success());

    // 7. verify-wiring paired private+SPKI for the SAME role succeeds (including --server-root
    // matching ca.toml's mirror_root), while mismatched pair fails!
    let paired = assert_ok(&[
        "verify-wiring",
        "--ca-config",
        ca_toml.to_str().expect("str"),
        "--server-root",
        server_root_cert.to_str().expect("str"),
        "--ca-cosigner",
        ca_cosigner_priv.to_str().expect("str"),
        "--ca-cosigner-spki",
        ca_cosigner_pub.to_str().expect("str"),
        "--mirror-cosigner",
        mirror_priv.to_str().expect("str"),
        "--mirror-spki",
        mirror_pub.to_str().expect("str"),
        "--log-operator",
        log_op_priv.to_str().expect("str"),
        "--log-operator-spki",
        log_op_pub.to_str().expect("str"),
        "--service-cert",
        ra_client_cert.to_str().expect("str"),
        "--service-key",
        ra_client_key.to_str().expect("str"),
    ]);
    assert_eq!(paired["ok"], true);

    // Mismatched paired role key+SPKI fails closed.
    let mismatched_pair = run_ctl(&[
        "verify-wiring",
        "--ca-cosigner",
        ca_cosigner_priv.to_str().expect("str"),
        "--ca-cosigner-spki",
        mirror_pub.to_str().expect("str"),
    ]);
    assert!(!mismatched_pair.status.success());

    // Service key reusing ca-cosigner private key fails closed!
    let service_key_reuse = run_ctl(&[
        "verify-wiring",
        "--ca-cosigner",
        ca_cosigner_priv.to_str().expect("str"),
        "--service-key",
        ca_cosigner_priv.to_str().expect("str"),
    ]);
    assert!(!service_key_reuse.status.success());

    // 8. Root EKU separation: server-root cannot issue client cert; client-auth-root cannot issue server cert.
    let wrong_root_client = run_ctl(&[
        "issue-service-cert",
        "--ca-cert",
        server_root_cert.to_str().expect("str"),
        "--ca-key",
        server_root_key.to_str().expect("str"),
        "--role",
        "client",
        "--cn",
        "bad-client",
        "--cert-out",
        certs_dir.join("bad-client.pem").to_str().expect("str"),
        "--key-out",
        certs_dir.join("bad-client.key").to_str().expect("str"),
    ]);
    assert!(!wrong_root_client.status.success());

    let wrong_root_server = run_ctl(&[
        "issue-service-cert",
        "--ca-cert",
        client_root_cert.to_str().expect("str"),
        "--ca-key",
        client_root_key.to_str().expect("str"),
        "--role",
        "server",
        "--cn",
        "bad-server",
        "--san-ip",
        "127.0.0.1",
        "--cert-out",
        certs_dir.join("bad-server.pem").to_str().expect("str"),
        "--key-out",
        certs_dir.join("bad-server.key").to_str().expect("str"),
    ]);
    assert!(!wrong_root_server.status.success());

    // 9. Validity cap: exceeding signing CA notAfter (30d = 720h) OR exceeding 90d cap fails closed.
    let exceeds_ca = run_ctl(&[
        "issue-service-cert",
        "--ca-cert",
        server_root_cert.to_str().expect("str"),
        "--ca-key",
        server_root_key.to_str().expect("str"),
        "--role",
        "server",
        "--cn",
        "too-long",
        "--san-ip",
        "127.0.0.1",
        "--validity-hours",
        "800",
        "--cert-out",
        certs_dir.join("too-long.pem").to_str().expect("str"),
        "--key-out",
        certs_dir.join("too-long.key").to_str().expect("str"),
    ]);
    assert!(!exceeds_ca.status.success());

    // 10. seal-key with base64-encoded 32-byte KEK AND with --kms-wrap-command works end-to-end.
    let kek_b64_path = keys_dir.join("kek.b64");
    arkavo_ca_api::keys::write_private_file(
        &kek_b64_path,
        b"QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=\n",
    )
    .expect("write base64 kek");
    let sealed_kek = keys_dir.join("ca-cosigner.kek.json");
    assert_ok(&[
        "seal-key",
        "--role",
        "ca-cosigner",
        "--key-in",
        ca_cosigner_priv.to_str().expect("str"),
        "--envelope-out",
        sealed_kek.to_str().expect("str"),
        "--kek-file",
        kek_b64_path.to_str().expect("str"),
        "--kms-key-id",
        "arn:aws:kms:us-east-1:0000:key/b64",
    ]);
    assert_mode_0600(&sealed_kek);
    let unwrapper = arkavo_ca::FileKekUnwrapper::new(kek_b64_path);
    let opened = arkavo_ca::EnvelopeSealedSigner::open_with_unwrapper(
        arkavo_ca::SignerRole::CaCosigner,
        &sealed_kek,
        &unwrapper,
    )
    .expect("open base64-kek sealed envelope");
    assert_eq!(opened.public_key().key_id(), kg_ca["key_id"]);

    // External --kms-wrap-command (identity wrapper for test) + CommandKmsUnwrapper round-trip.
    let wrap_cmd = dir.path().join("mock-kms-wrap.sh");
    std::fs::write(&wrap_cmd, "#!/bin/sh\n/bin/cat\n").expect("write wrap script");
    std::fs::set_permissions(&wrap_cmd, std::fs::Permissions::from_mode(0o500)).expect("chmod");
    let sealed_cmd = keys_dir.join("ca-cosigner.cmd.json");
    assert_ok(&[
        "seal-key",
        "--role",
        "ca-cosigner",
        "--key-in",
        ca_cosigner_priv.to_str().expect("str"),
        "--envelope-out",
        sealed_cmd.to_str().expect("str"),
        "--kms-wrap-command",
        wrap_cmd.to_str().expect("str"),
        "--kms-key-id",
        "kms/cmd-test",
    ]);
    // CommandKmsUnwrapper feeds base64(wrapped_dek) on stdin; /bin/cat echoes it back as base64.
    let cmd_unwrapper = arkavo_ca::CommandKmsUnwrapper::new(wrap_cmd, Vec::new(), true)
        .with_allow_self_owned_for_tests();
    let opened_cmd = arkavo_ca::EnvelopeSealedSigner::open_with_unwrapper(
        arkavo_ca::SignerRole::CaCosigner,
        &sealed_cmd,
        &cmd_unwrapper,
    )
    .expect("open kms-command sealed envelope");
    assert_eq!(opened_cmd.public_key().key_id(), kg_ca["key_id"]);

    // 11. verify-wiring fails closed on 0644 private key permissions.
    std::fs::set_permissions(&ca_cosigner_priv, std::fs::Permissions::from_mode(0o644))
        .expect("chmod 644");
    let bad_perm = run_ctl(&[
        "verify-wiring",
        "--ca-config",
        ca_toml.to_str().expect("str"),
    ]);
    assert!(!bad_perm.status.success());
}

#[cfg(unix)]
#[tokio::test]
async fn live_arkavo_ca_bootstrapped_solely_via_arkavo_mtc_ctl() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki_dir = dir.path().join("pki");
    let keys_dir = dir.path().join("keys");
    let certs_dir = dir.path().join("certs");
    std::fs::create_dir_all(&keys_dir).expect("mkdir");
    std::fs::create_dir_all(&certs_dir).expect("mkdir");

    assert_ok(&[
        "init-internal-pki",
        "--out-dir",
        pki_dir.to_str().expect("str"),
        "--validity-days",
        "30",
    ]);
    for name in ["ca-restricted", "ca-public"] {
        assert_ok(&[
            "issue-service-cert",
            "--ca-cert",
            pki_dir.join("server-root.pem").to_str().expect("str"),
            "--ca-key",
            pki_dir.join("server-root.key").to_str().expect("str"),
            "--role",
            "server",
            "--cn",
            name,
            "--san-ip",
            "127.0.0.1",
            "--cert-out",
            certs_dir.join(format!("{name}.pem")).to_str().expect("str"),
            "--key-out",
            certs_dir.join(format!("{name}.key")).to_str().expect("str"),
        ]);
    }
    assert_ok(&[
        "issue-service-cert",
        "--ca-cert",
        pki_dir.join("client-auth-root.pem").to_str().expect("str"),
        "--ca-key",
        pki_dir.join("client-auth-root.key").to_str().expect("str"),
        "--role",
        "client",
        "--cn",
        "ra-1",
        "--cert-out",
        certs_dir.join("ra-client.pem").to_str().expect("str"),
        "--key-out",
        certs_dir.join("ra-client.key").to_str().expect("str"),
    ]);
    for role in ["ca-cosigner", "log-operator", "mirror-cosigner", "ra-cose"] {
        assert_ok(&[
            "keygen",
            "--role",
            role,
            "--private-out",
            keys_dir.join(format!("{role}.pem")).to_str().expect("str"),
            "--public-out",
            keys_dir
                .join(format!("{role}.spki.pem"))
                .to_str()
                .expect("str"),
        ]);
    }

    let pick_port = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };
    let restricted_port = pick_port();
    let public_port = pick_port();
    let admin_port = pick_port();

    let ca_toml = dir.path().join("ca.toml");
    std::fs::write(
        &ca_toml,
        format!(
            r#"
log_dir = "{log}"
sqlite = "{db}"
ca_trust_anchor_id = "54321.1001"
mirror_trust_anchor_id = "54321.1002"
log_number = 1
log_prefix = "https://ca.corp.internal/mtc/ca/54321.1001"
allow_software_signer_in_production = true
allow_missing_hwm_in_production = true
ca_cosigner = "{ca_priv}"
bundle_signer = "{op_priv}"
mirror_spki = "{mirror_pub}"
restricted_listen = "127.0.0.1:{restricted_port}"
public_listen = "127.0.0.1:{public_port}"
admin_listen = "127.0.0.1:{admin_port}"
restricted_cert = "{ca_res_cert}"
restricted_key = "{ca_res_key}"
public_cert = "{ca_pub_cert}"
public_key = "{ca_pub_key}"
client_auth_root = "{client_root}"
shutdown_timeout_secs = 5

[[ra_clients]]
kid = "ra-ctl-1"
spki = "{ra_pub}"
namespace_suffixes = [".corp.test"]
"#,
            log = dir.path().join("log").display(),
            db = dir.path().join("index.sqlite").display(),
            ca_priv = keys_dir.join("ca-cosigner.pem").display(),
            op_priv = keys_dir.join("log-operator.pem").display(),
            mirror_pub = keys_dir.join("mirror-cosigner.spki.pem").display(),
            ca_res_cert = certs_dir.join("ca-restricted.pem").display(),
            ca_res_key = certs_dir.join("ca-restricted.key").display(),
            ca_pub_cert = certs_dir.join("ca-public.pem").display(),
            ca_pub_key = certs_dir.join("ca-public.key").display(),
            client_root = pki_dir.join("client-auth-root.pem").display(),
            ra_pub = keys_dir.join("ra-cose.spki.pem").display(),
        ),
    )
    .expect("write ca.toml");

    // Outside `.test`, the same file is refused for its missing high-water mark. The test can't
    // create a config file owned by another user, so it calls the library.
    let no_mark = dir.path().join("ca-no-mark.toml");
    let text = std::fs::read_to_string(&ca_toml)
        .expect("read ca.toml")
        .replace("allow_missing_hwm_in_production = true\n", "")
        .replace(
            "namespace_suffixes = [\".corp.test\"]",
            "namespace_suffixes = [\".corp.internal\"]\nprivate_namespace = true",
        );
    std::fs::write(&no_mark, text).expect("write ca-no-mark.toml");
    std::fs::set_permissions(&no_mark, std::fs::Permissions::from_mode(0o440)).expect("chmod");
    let err = verify_wiring_allowing_self_owned_for_tests(&VerifyWiringArgs {
        ca_config: Some(no_mark),
        ..VerifyWiringArgs::default()
    })
    .expect_err("no high-water mark")
    .to_string();
    assert!(err.contains("high-water mark"), "{err}");

    // Preflight wiring verification succeeds before launching daemon.
    assert_ok(&[
        "verify-wiring",
        "--ca-config",
        ca_toml.to_str().expect("str"),
    ]);

    // Locate arkavo-ca binary next to arkavo-mtc-ctl in target/debug.
    let ctl_exe = std::path::PathBuf::from(env!("CARGO_BIN_EXE_arkavo-mtc-ctl"));
    let ca_exe = ctl_exe.parent().expect("bin dir").join("arkavo-ca");
    if !ca_exe.exists() {
        // Ensure arkavo-ca binary is built when running `cargo test -p arkavo-mtc-ctl` standalone.
        let status = Command::new("cargo")
            .args(["build", "--offline", "--locked", "-p", "arkavo-ca"])
            .status()
            .expect("build arkavo-ca");
        assert!(status.success(), "building arkavo-ca failed");
    }

    let mut ca = Command::new(&ca_exe)
        .arg("--config")
        .arg(&ca_toml)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn arkavo-ca");

    // Wait for admin /healthz.
    let admin_addr = format!("127.0.0.1:{admin_port}");
    let mut up = false;
    for _ in 0..50 {
        if let Ok(mut s) = TcpStream::connect(&admin_addr).await {
            s.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .await
                .expect("write");
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.expect("read");
            if resp.contains("200 OK") {
                up = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(up, "arkavo-ca did not come up from arkavo-mtc-ctl config");

    // Perform a live PQ-mTLS POST /v1/issue using the RA client cert + RA COSE key generated by arkavo-mtc-ctl.
    let roots =
        pqtls::root_store(&pqtls::load_certs(&pki_dir.join("server-root.pem")).expect("root"))
            .expect("store");
    let client_chain = pqtls::load_certs(&certs_dir.join("ra-client.pem")).expect("client cert");
    let client_key = pqtls::load_private_key(&certs_dir.join("ra-client.key")).expect("client key");
    let tls_cfg = Arc::new(
        pqtls::client_config(roots, Some((client_chain, client_key))).expect("client tls"),
    );

    let ra_cose_key = MlDsaKey::load_pem_file(&keys_dir.join("ra-cose.pem")).expect("ra cose");
    let sub_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("sub key");
    let mut csr_params =
        rcgen::CertificateParams::new(vec!["app.corp.test".into()]).expect("params");
    csr_params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = csr_params.serialize_request(&sub_key).expect("csr");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let req_body = IssueRequest {
        request_id: "ctl-boot-1".to_owned(),
        profile: Profile::MtcTlsServer,
        csr: arkavo_ca_api::keys::pem_encode("CERTIFICATE REQUEST", csr.der())
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<String>()
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_owned(),
        identifiers: vec![Identifier {
            kind: "dns".to_owned(),
            value: "app.corp.test".to_owned(),
            validation: Validation {
                method: "dns-01".to_owned(),
                validated_at: now,
            },
        }],
        validity_hint: ValidityHint::default(),
    };
    let cose = sign_request_with_kid(
        &ra_cose_key,
        "ra-ctl-1",
        "ra-ctl",
        "oid/1.3.6.1.4.1.54321.1001",
        Operation::Issue,
        &req_body,
        now,
    )
    .expect("sign cose");

    let tcp = TcpStream::connect(format!("127.0.0.1:{restricted_port}"))
        .await
        .expect("tcp");
    let mut tls = TlsConnector::from(tls_cfg)
        .connect(ServerName::try_from("127.0.0.1").expect("sni"), tcp)
        .await
        .expect("pq-mtls handshake");
    let header = format!(
        "POST /v1/issue HTTP/1.1\r\nHost: 127.0.0.1:{restricted_port}\r\nContent-Type: {COSE_SIGN1_MEDIA_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        cose.len()
    );
    tls.write_all(header.as_bytes()).await.expect("write hdr");
    tls.write_all(&cose).await.expect("write body");
    tls.flush().await.expect("flush");
    let mut raw_resp = Vec::new();
    tls.read_to_end(&mut raw_resp).await.expect("read resp");
    let resp_str = String::from_utf8_lossy(&raw_resp);
    assert!(
        resp_str.contains("202 Accepted"),
        "unexpected response: {resp_str}"
    );
    let json_body = resp_str.split("\r\n\r\n").nth(1).expect("body");
    let issued: IssueResponse = serde_json::from_str(json_body).expect("json");
    assert_eq!(issued.index, Some(0));

    // Graceful shutdown via SIGTERM.
    let pid = ca.id().to_string();
    let _ = Command::new("kill").args(["-TERM", &pid]).status();
    let status = ca.wait().expect("wait");
    assert!(status.success(), "arkavo-ca should exit 0 on SIGTERM");
}

#[test]
fn verify_wiring_checks_dedicated_mirror_client_auth_root_and_client_cert() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keys_dir = dir.path().join("keys");
    let pki_dir = dir.path().join("pki");
    let mirror_pki_dir = dir.path().join("mirror-pki");
    let certs_dir = dir.path().join("certs");
    std::fs::create_dir_all(&keys_dir).expect("mkdir");
    std::fs::create_dir_all(&certs_dir).expect("mkdir");

    assert_ok(&[
        "keygen",
        "--role",
        "ca-cosigner",
        "--private-out",
        keys_dir.join("ca-cosigner.pem").to_str().expect("str"),
        "--public-out",
        keys_dir.join("ca-cosigner.pub.pem").to_str().expect("str"),
    ]);
    assert_ok(&[
        "keygen",
        "--role",
        "mirror-cosigner",
        "--private-out",
        keys_dir.join("mirror.pem").to_str().expect("str"),
        "--public-out",
        keys_dir.join("mirror.pub.pem").to_str().expect("str"),
    ]);
    assert_ok(&[
        "keygen",
        "--role",
        "ra-cose",
        "--private-out",
        keys_dir.join("ra-cose.pem").to_str().expect("str"),
        "--public-out",
        keys_dir.join("ra-cose.pub.pem").to_str().expect("str"),
    ]);
    assert_ok(&[
        "init-internal-pki",
        "--out-dir",
        pki_dir.to_str().expect("str"),
    ]);
    assert_ok(&[
        "init-internal-pki",
        "--out-dir",
        mirror_pki_dir.to_str().expect("str"),
        "--client-cn",
        "arkavo-mtc-mirror-client-auth-root",
    ]);

    assert_ok(&[
        "issue-service-cert",
        "--ca-cert",
        pki_dir.join("server-root.pem").to_str().expect("str"),
        "--ca-key",
        pki_dir.join("server-root.key").to_str().expect("str"),
        "--role",
        "server",
        "--cn",
        "ca-restricted",
        "--san-ip",
        "127.0.0.1",
        "--cert-out",
        certs_dir.join("ca-restricted.pem").to_str().expect("str"),
        "--key-out",
        certs_dir.join("ca-restricted.key").to_str().expect("str"),
    ]);
    assert_ok(&[
        "issue-service-cert",
        "--ca-cert",
        mirror_pki_dir
            .join("client-auth-root.pem")
            .to_str()
            .expect("str"),
        "--ca-key",
        mirror_pki_dir
            .join("client-auth-root.key")
            .to_str()
            .expect("str"),
        "--role",
        "client",
        "--cn",
        "ca-mirror-submit-client",
        "--cert-out",
        certs_dir
            .join("ca-mirror-client.pem")
            .to_str()
            .expect("str"),
        "--key-out",
        certs_dir
            .join("ca-mirror-client.key")
            .to_str()
            .expect("str"),
    ]);
    // Also issue a client cert from RA->CA client-auth-root (wrong root for mirror submit!).
    assert_ok(&[
        "issue-service-cert",
        "--ca-cert",
        pki_dir.join("client-auth-root.pem").to_str().expect("str"),
        "--ca-key",
        pki_dir.join("client-auth-root.key").to_str().expect("str"),
        "--role",
        "client",
        "--cn",
        "ra-ca-client",
        "--cert-out",
        certs_dir.join("ra-client.pem").to_str().expect("str"),
        "--key-out",
        certs_dir.join("ra-client.key").to_str().expect("str"),
    ]);

    let write_cfg = |name: &str, m_cert: &Path, m_key: &Path| {
        let p = dir.path().join(name);
        std::fs::write(
            &p,
            format!(
                r#"
log_dir = "{log}"
sqlite = "{db}"
ca_cosigner = "{ca}"
mirror_spki = "{mirror}"
ra_client_spki = "{ra}"
restricted_cert = "{rc}"
restricted_key = "{rk}"
disable_public_listen = true
client_auth_root = "{car}"
mirror_url = "https://127.0.0.1:8701"
mirror_root = "{sr}"
mirror_client_cert = "{mc}"
mirror_client_key = "{mk}"
"#,
                log = dir.path().join("log").display(),
                db = dir.path().join("index.sqlite").display(),
                ca = keys_dir.join("ca-cosigner.pem").display(),
                mirror = keys_dir.join("mirror.pub.pem").display(),
                ra = keys_dir.join("ra-cose.pub.pem").display(),
                rc = certs_dir.join("ca-restricted.pem").display(),
                rk = certs_dir.join("ca-restricted.key").display(),
                car = pki_dir.join("client-auth-root.pem").display(),
                sr = pki_dir.join("server-root.pem").display(),
                mc = m_cert.display(),
                mk = m_key.display(),
            ),
        )
        .expect("write cfg");
        p
    };

    let good_cfg = write_cfg(
        "good-ca.toml",
        &certs_dir.join("ca-mirror-client.pem"),
        &certs_dir.join("ca-mirror-client.key"),
    );

    // 1. Valid dedicated mirror-client-auth-root passes verify-wiring.
    let report = assert_ok(&[
        "verify-wiring",
        "--ca-config",
        good_cfg.to_str().expect("str"),
        "--mirror-client-auth-root",
        mirror_pki_dir
            .join("client-auth-root.pem")
            .to_str()
            .expect("str"),
    ]);
    assert_eq!(report["ok"], true);
    let roles: Vec<&str> = report["identities"]
        .as_array()
        .expect("identities")
        .iter()
        .filter_map(|v| v["role"].as_str())
        .collect();
    assert!(roles.contains(&"ca-mirror-client-leaf"), "{roles:?}");
    assert!(roles.contains(&"mirror-client-auth-root"), "{roles:?}");

    // 2. Passing RA client-auth-root as --mirror-client-auth-root fails closed (duplicate root SPKI).
    let dup_root = run_ctl(&[
        "verify-wiring",
        "--ca-config",
        good_cfg.to_str().expect("str"),
        "--mirror-client-auth-root",
        pki_dir.join("client-auth-root.pem").to_str().expect("str"),
    ]);
    assert!(!dup_root.status.success());

    // 3. Passing an unrelated mirror-client-auth-root fails chain verification.
    let other_pki_dir = dir.path().join("other-pki");
    assert_ok(&[
        "init-internal-pki",
        "--out-dir",
        other_pki_dir.to_str().expect("str"),
    ]);
    let wrong_root = run_ctl(&[
        "verify-wiring",
        "--ca-config",
        good_cfg.to_str().expect("str"),
        "--mirror-client-auth-root",
        other_pki_dir
            .join("client-auth-root.pem")
            .to_str()
            .expect("str"),
    ]);
    assert!(!wrong_root.status.success());

    // 3b. A serverAuth root is refused for its ExtendedKeyUsage, as the mirror would.
    let server_root = run_ctl(&[
        "verify-wiring",
        "--ca-config",
        good_cfg.to_str().expect("str"),
        "--mirror-client-auth-root",
        other_pki_dir.join("server-root.pem").to_str().expect("str"),
    ]);
    assert!(!server_root.status.success());
    let stderr = String::from_utf8_lossy(&server_root.stderr);
    assert!(stderr.contains("clientAuth without serverAuth"), "{stderr}");

    // 4. mirror_client_cert issued by RA->CA client_auth_root fails closed.
    let bad_issuer_cfg = write_cfg(
        "bad-issuer-ca.toml",
        &certs_dir.join("ra-client.pem"),
        &certs_dir.join("ra-client.key"),
    );
    let bad_issuer = run_ctl(&[
        "verify-wiring",
        "--ca-config",
        bad_issuer_cfg.to_str().expect("str"),
    ]);
    assert!(!bad_issuer.status.success());

    // 5. Mismatched mirror_client_key fails closed.
    let bad_key_cfg = write_cfg(
        "bad-key-ca.toml",
        &certs_dir.join("ca-mirror-client.pem"),
        &certs_dir.join("ra-client.key"),
    );
    let bad_key = run_ctl(&[
        "verify-wiring",
        "--ca-config",
        bad_key_cfg.to_str().expect("str"),
    ]);
    assert!(!bad_key.status.success());
}

#[test]
fn inferred_aws_kms_signers_match_explicit_wiring() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("ca.toml");
    // The test can't create a config file owned by another user, so it calls the library.
    let verify = |text: &str| {
        let _ = std::fs::remove_file(&cfg);
        std::fs::write(&cfg, text).unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o440)).unwrap();
        verify_wiring_allowing_self_owned_for_tests(&VerifyWiringArgs {
            ca_config: Some(cfg.clone()),
            ..VerifyWiringArgs::default()
        })
        .map(|report| serde_json::to_value(report).unwrap())
    };
    let tables = format!(
        r#"
[ca_cosigner_aws_kms]
region = "us-east-1"
key_id = "arn:aws:kms:us-east-1:111122223333:key/ca"
pinned_spki_sha256 = "{}"
[bundle_signer_aws_kms]
region = "us-east-1"
key_id = "arn:aws:kms:us-east-1:111122223333:key/op"
pinned_spki_sha256 = "{}"
"#,
        "a".repeat(64),
        "b".repeat(64)
    );
    let explicit = "ca_cosigner_backend = 'aws-kms'\nbundle_signer_backend = 'aws-kms'\n";
    let expected = verify(&format!("{explicit}{tables}")).unwrap();
    assert_eq!(verify(&tables).unwrap(), expected);
    let err = verify(&tables.replace(&"b".repeat(64), &"a".repeat(64))).unwrap_err();
    assert!(err.to_string().contains("duplicate SPKI"), "{err}");
}
