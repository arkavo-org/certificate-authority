//! Integration tests for Issues #24 and #25:
//! - #24: External fenced high-water mark (`FileHighWaterMarkStore`,
//!   `InMemoryHighWaterMarkStore`, `CommandHighWaterMarkStore`), HWM-before-sign
//!   fencing (zero signatures emitted when fenced), automated DR disk-snapshot
//!   rollback refusal (library + live `arkavo-ca` subprocess), startup mirror
//!   checkpoint reconciliation, verified mirror-tail rebuild vs `--log-number`
//!   escalation, and persistent SQLite `(kid, jti)` replay guard across restarts.
//! - #25: Software-signer refusal outside `.test` without opt-in, decoupled
//!   `--disable-public-listen` live subprocess mode (no public cert/key/socket),
//!   signed public trust/landmark artifact export (`bundle.json`, `bundle.cose`,
//!   `mtc-ca.pem`, `landmarks`, `landmarks.cose`) + PQ-TLS push publication,
//!   and `kms_command` config/helper non-writability enforcement.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkavo_ca::caa::{CaaRecord, CaaResolver, MapCaaResolver};
use arkavo_ca::http::{
    CaHttp, CaHttpConfig, CaHttpError, CaaConfig, RaClientRegistration, restricted_router,
};
use arkavo_ca::hwm::{
    CommandHighWaterMarkStore, FileHighWaterMarkStore, HighWaterMarkStore, HwmCommandConfig,
    HwmError, InMemoryHighWaterMarkStore,
};
use arkavo_ca::identity::CaIdentity;
use arkavo_ca::log::{IssuanceLog, LogError};
use arkavo_ca::mirror::{MirrorClient, MirrorStartupCheck, recover_tail_from_mirror};
use arkavo_ca::policy::{Client, IssueError, Issuer};
use arkavo_ca::signer::{
    DEFAULT_PBKDF2_ITERATIONS, EnvelopeSealedSigner, MockPkcs11Session, Pkcs11Signer, Signer,
    SignerBackend, SignerError, SignerRole, SoftwareSigner, seal_key_with_passphrase,
    write_envelope_file,
};
use arkavo_ca_api::envelope::sign_request;
use arkavo_ca_api::keys::{MlDsaKey, MlDsaLevel, MlDsaPublicKey, pem_decode, write_private_file};
use arkavo_ca_api::pqtls;
use arkavo_ca_api::{
    COSE_SIGN1_MEDIA_TYPE, Identifier, IssueRequest, IssueResponse, Operation, Profile,
    StatusRequest, Validation, ValidityHint, verify_landmarks,
};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::{HeaderMap, Request, StatusCode, header};
use mtc::{CaCertificate, LandmarkDocument, MtcLogEntry, MtcLogEntryBody, TbsCertificateLogEntry};
use mtc_rustls::MtcServerVerifier;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer as RcgenIssuer, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65, PKCS_ML_DSA_87,
};
use rustls::pki_types::UnixTime;
use signed_note::{KeyName, Note, NoteSignature, NoteVerifier, SignatureType, compute_key_id};
use tlog_checkpoint::CheckpointText;
use tlog_core::{
    Hash, HashReader, Subtree, TlogError, stored_hashes, subtree_hash, tree_hash,
    verify_subtree_consistency_proof,
};
use tlog_cosignature::subtree_v1::{
    SubtreeV1NoteVerifier, build_cosigned_message, checkpoint_cosignature,
};
use tlog_mirror::{
    AddEntriesRequestHeader, EntryPackage, MIRROR_INFO_CONTENT_TYPE, MirrorInfo, PACKAGE_ALIGNMENT,
    package_ranges,
};
use tlog_tiles::TlogTile;
use tlog_witness::{
    parse_add_checkpoint_request, parse_sign_subtree_request, serialize_sign_subtree_response,
};
use tokio::net::TcpListener;
use tower::ServiceExt;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn csr_b64(names: &[&str]) -> String {
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("ml-dsa-65");
    let owned: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    let mut params = CertificateParams::new(owned).expect("params");
    params.distinguished_name = DistinguishedName::new();
    let csr = params.serialize_request(&key).expect("csr");
    URL_SAFE_NO_PAD.encode(csr.der())
}

fn issue_req(id: &str, domain: &str, now: u64) -> IssueRequest {
    IssueRequest {
        request_id: id.to_owned(),
        profile: Profile::MtcTlsServer,
        csr: csr_b64(&[domain]),
        identifiers: vec![Identifier {
            kind: "dns".to_owned(),
            value: domain.to_owned(),
            validation: Validation {
                method: "http-01".to_owned(),
                validated_at: now,
            },
        }],
        validity_hint: ValidityHint::default(),
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("mkdir dst");
    for entry in std::fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("entry");
        let name = entry.file_name();
        // Do not copy OS advisory lock file into snapshot backup.
        if name == "writer.lock" {
            continue;
        }
        let from = entry.path();
        let to = dst.join(name);
        if from.is_dir() {
            copy_dir_recursive(&from, &to);
        } else {
            std::fs::copy(&from, &to).expect("copy file");
        }
    }
}

fn restore_snapshot(snapshot_log: &Path, snapshot_db: &Path, live_log: &Path, live_db: &Path) {
    if live_log.exists() {
        std::fs::remove_dir_all(live_log).expect("remove live log");
    }
    copy_dir_recursive(snapshot_log, live_log);
    for suffix in ["", "-wal", "-shm"] {
        let mut p = live_db.as_os_str().to_owned();
        p.push(suffix);
        let path = std::path::PathBuf::from(p);
        if path.exists() {
            std::fs::remove_file(&path).expect("remove live db");
        }
    }
    std::fs::copy(snapshot_db, live_db).expect("restore snapshot db");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(live_db, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
}

struct CountingSigner {
    inner: Arc<dyn Signer>,
    calls: Arc<AtomicUsize>,
}

impl Signer for CountingSigner {
    fn role(&self) -> SignerRole {
        self.inner.role()
    }

    fn backend(&self) -> SignerBackend {
        self.inner.backend()
    }

    fn public_key(&self) -> &MlDsaPublicKey {
        self.inner.public_key()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.sign(msg)
    }
}

fn open_software_signer(dir: &Path, name: &str, role: SignerRole) -> Arc<dyn Signer> {
    let pem = dir.join(name);
    let key = MlDsaKey::generate(role.level()).expect("keygen");
    key.write_pem_file(&pem).expect("write pem");
    Arc::new(SoftwareSigner::open(role, &pem).expect("open signer"))
}

fn self_signed_tls_server() -> (String, String, String) {
    let root_key = KeyPair::generate_for(&PKCS_ML_DSA_87).expect("root key");
    let mut root_params = CertificateParams::default();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    root_params
        .distinguished_name
        .push(DnType::CommonName, "dr-test-root");
    let root_cert = root_params.self_signed(&root_key).expect("root cert");
    let root_issuer = RcgenIssuer::new(root_params, root_key);

    let leaf_key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("leaf key");
    let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".into()]).expect("leaf");
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "dr-test-server");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &root_issuer)
        .expect("leaf cert");
    (root_cert.pem(), leaf_cert.pem(), leaf_key.serialize_pem())
}

async fn oneshot_req(
    app: Router,
    method: &str,
    uri: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(ct) = content_type {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    let req = builder.body(axum::body::Body::from(body)).expect("req");
    let resp = app.oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("body")
        .to_vec();
    (status, bytes)
}

// ---------------------------------------------------------------------------
// Issue #24: Fenced HWM-before-sign prevents split-brain equivocation
// ---------------------------------------------------------------------------

#[test]
fn fenced_hwm_refuses_to_sign_without_calling_signer_and_poisons_log() {
    let dir = tempfile::tempdir().expect("tempdir");
    let base_signer = open_software_signer(dir.path(), "ca.pem", SignerRole::CaCosigner);
    let calls = Arc::new(AtomicUsize::new(0));
    let counting = CountingSigner {
        inner: Arc::clone(&base_signer),
        calls: Arc::clone(&calls),
    };

    let hwm_store: Arc<dyn HighWaterMarkStore> = Arc::new(InMemoryHighWaterMarkStore::new());
    let identity = CaIdentity::documentation_default();
    let log_dir = dir.path().join("log");
    let db_path = dir.path().join("ca.db");

    let mut issuer = Issuer::open_with_identity_and_hwm(
        &log_dir,
        &counting,
        &db_path,
        identity.clone(),
        Some(Arc::clone(&hwm_store)),
    )
    .expect("open issuer");

    let now = now_secs();
    issuer
        .issue(
            &Client::v0(),
            "ra-1",
            &issue_req("r0", "a.example.test", now),
            now,
        )
        .expect("issue 0");
    let cp1 = issuer.checkpoint(&counting).expect("checkpoint 1");
    assert_eq!(cp1.size, 1);
    let calls_after_cp1 = calls.load(Ordering::SeqCst);
    assert!(calls_after_cp1 >= 2, "expected subtree + checkpoint sigs");

    // Append entry 1 locally (size = 2), then simulate a second CA instance acquiring a higher fence!
    issuer
        .issue(
            &Client::v0(),
            "ra-1",
            &issue_req("r1", "b.example.test", now),
            now,
        )
        .expect("issue 1");
    let fenced_by_peer = hwm_store
        .acquire_fence(identity.log_origin(), identity.log_number())
        .expect("peer acquires fence 2");
    assert_eq!(fenced_by_peer.fencing_token, 2);
    assert_eq!(fenced_by_peer.size, 1);

    // Writer 1 attempts to sign checkpoint at size 2 -> MUST fail closed BEFORE invoking Signer!
    let err = issuer
        .checkpoint(&counting)
        .expect_err("fenced writer must fail closed");
    assert!(
        matches!(
            err,
            IssueError::Log(LogError::HighWaterMark(HwmError::Fenced))
        ),
        "unexpected error: {err:?}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        calls_after_cp1,
        "fenced writer MUST NOT invoke Signer::sign at all"
    );
    assert!(issuer.log().is_poisoned(), "fenced log handle must poison");
    assert!(
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("r2", "c.example.test", now),
                now
            )
            .is_err(),
        "poisoned log handle must refuse further appends"
    );
}

// ---------------------------------------------------------------------------
// Issue #24: Automated DR disk-snapshot rollback test (library + live binary)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dr_stale_snapshot_restore_refuses_startup_append_and_signing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signer = open_software_signer(dir.path(), "ca.pem", SignerRole::CaCosigner);
    let log_dir = dir.path().join("log");
    let db_path = dir.path().join("ca.db");
    let hwm_path = dir.path().join("external-hwm.json");
    let hwm_store: Arc<dyn HighWaterMarkStore> =
        Arc::new(FileHighWaterMarkStore::new(&hwm_path).expect("hwm file"));
    let identity = CaIdentity::documentation_default();
    let now = now_secs();

    // 1. Issue 2 entries and sign checkpoint at size 2.
    {
        let mut issuer = Issuer::open_with_identity_and_hwm(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Some(Arc::clone(&hwm_store)),
        )
        .expect("open 1");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("r0", "s0.example.test", now),
                now,
            )
            .expect("issue 0");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("r1", "s1.example.test", now),
                now,
            )
            .expect("issue 1");
        let cp2 = issuer.checkpoint(signer.as_ref()).expect("cp2");
        assert_eq!(cp2.size, 2);
        issuer.checkpoint_wal().expect("wal flush");
    }

    // 2. Take an async block-storage snapshot at size 2.
    let snap_log = dir.path().join("snapshot-log-2");
    let snap_db = dir.path().join("snapshot-2.db");
    copy_dir_recursive(&log_dir, &snap_log);
    std::fs::copy(&db_path, &snap_db).expect("copy db snapshot");

    // 3. Continue issuing up to size N = 4 and sign checkpoint at size 4.
    {
        let mut issuer = Issuer::open_with_identity_and_hwm(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Some(Arc::clone(&hwm_store)),
        )
        .expect("open 2");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("r2", "s2.example.test", now),
                now,
            )
            .expect("issue 2");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("r3", "s3.example.test", now),
                now,
            )
            .expect("issue 3");
        let cp4 = issuer.checkpoint(signer.as_ref()).expect("cp4");
        assert_eq!(cp4.size, 4);
        issuer.checkpoint_wal().expect("wal flush");
    }

    // 4. Simulate DR restore of the stale size-2 disk snapshot (while external HWM is at size 4).
    restore_snapshot(&snap_log, &snap_db, &log_dir, &db_path);

    // 5. Restarting Issuer / IssuanceLog with external HWM MUST fail closed!
    let err = Issuer::open_with_identity_and_hwm(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity.clone(),
        Some(Arc::clone(&hwm_store)),
    )
    .err()
    .expect("stale snapshot must fail closed on startup");
    assert!(
        matches!(err, IssueError::Log(LogError::RollbackDetected(_))),
        "expected RollbackDetected, got: {err:?}"
    );

    // 6. Even if someone appended 2 divergent entries locally to match size 4 without HWM,
    //    restarting with the external HWM MUST detect the Merkle root mismatch and fail closed!
    {
        let mut unguarded =
            Issuer::open_with_identity(&log_dir, signer.as_ref(), &db_path, identity.clone())
                .expect("open without hwm");
        unguarded
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("evil-2", "evil2.example.test", now),
                now,
            )
            .expect("evil 2");
        unguarded
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("evil-3", "evil3.example.test", now),
                now,
            )
            .expect("evil 3");
        unguarded.checkpoint_wal().expect("wal flush");
    }
    let root_err = Issuer::open_with_identity_and_hwm(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity.clone(),
        Some(Arc::clone(&hwm_store)),
    )
    .err()
    .expect("divergent root at same size must fail closed");
    assert!(
        matches!(root_err, IssueError::Log(LogError::RollbackDetected(_))),
        "expected RollbackDetected on root mismatch, got: {root_err:?}"
    );

    // 7. Restore stale size-2 snapshot again and verify the live `arkavo-ca` binary
    //    refuses to start when `--hwm-file` is ahead of local disk!
    restore_snapshot(&snap_log, &snap_db, &log_dir, &db_path);
    let (_, restricted_cert_pem, restricted_key_pem) = self_signed_tls_server();
    let (client_root_pem, _, _) = self_signed_tls_server();
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).expect("mirror");
    let ra_key = MlDsaKey::generate(MlDsaLevel::L87).expect("ra");
    let mirror_spki = dir.path().join("mirror.spki.pem");
    let ra_spki = dir.path().join("ra.spki.pem");
    let r_cert = dir.path().join("r.pem");
    let r_key = dir.path().join("r.key");
    let c_root = dir.path().join("croot.pem");
    std::fs::write(
        &mirror_spki,
        arkavo_ca_api::keys::pem_encode("PUBLIC KEY", &mirror_key.public_key().spki_der()),
    )
    .expect("mirror spki");
    std::fs::write(
        &ra_spki,
        arkavo_ca_api::keys::pem_encode("PUBLIC KEY", &ra_key.public_key().spki_der()),
    )
    .expect("ra spki");
    std::fs::write(&r_cert, restricted_cert_pem).expect("r cert");
    write_private_file(&r_key, restricted_key_pem.as_bytes()).expect("r key");
    std::fs::write(&c_root, client_root_pem).expect("c root");

    let ca_bin = env!("CARGO_BIN_EXE_arkavo-ca");
    let output = std::process::Command::new(ca_bin)
        .args([
            "--log-dir",
            log_dir.to_str().expect("utf8"),
            "--sqlite",
            db_path.to_str().expect("utf8"),
            "--ca-cosigner",
            dir.path().join("ca.pem").to_str().expect("utf8"),
            "--mirror-spki",
            mirror_spki.to_str().expect("utf8"),
            "--ra-client-spki",
            ra_spki.to_str().expect("utf8"),
            "--restricted-cert",
            r_cert.to_str().expect("utf8"),
            "--restricted-key",
            r_key.to_str().expect("utf8"),
            "--client-auth-root",
            c_root.to_str().expect("utf8"),
            "--disable-public-listen",
            "--hwm-file",
            hwm_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run arkavo-ca");
    assert!(
        !output.status.success(),
        "arkavo-ca MUST exit non-zero on stale snapshot rollback"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("rollback") || stderr.contains("Rollback"),
        "expected rollback diagnostic on stderr, got: {stderr}"
    );
}

// ---------------------------------------------------------------------------
// Issue #24: CommandHighWaterMarkStore (external CAS helper binary)
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn command_hwm_store_executes_hardened_cas_helper_and_rejects_writable_binary() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let state_file = dir.path().join("remote-cas.json");
    let helper = dir.path().join("hwm-cas.py");
    let script = format!(
        r#"#!/usr/bin/env python3
import json, os, sys
STATE = {state:?}
req = json.load(sys.stdin)
cur = None
if os.path.exists(STATE):
    with open(STATE, 'r') as f:
        cur = json.load(f)
op = req['op']
if op == 'read':
    print(json.dumps({{'status': 'ok', 'hwm': cur}}))
elif op == 'acquire_fence':
    if cur is None:
        cur = {{
            'version_schema': 1,
            'log_origin': req['log_origin'],
            'log_number': req['log_number'],
            'size': 0,
            'root_b64': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
            'fencing_token': 0,
            'version': 0,
        }}
    cur['fencing_token'] += 1
    cur['version'] += 1
    with open(STATE, 'w') as f:
        json.dump(cur, f)
    print(json.dumps({{'status': 'ok', 'hwm': cur}}))
elif op == 'advance_landmark':
    exp = req['expected']
    if cur is None or cur['fencing_token'] != exp['fencing_token']:
        print(json.dumps({{'status': 'fenced'}}))
    elif cur['version'] != exp['version']:
        print(json.dumps({{'status': 'conflict'}}))
    else:
        cur['landmark_number'] = req['next_landmark_number']
        cur['landmark_tree_size'] = req['next_landmark_tree_size']
        cur['version'] += 1
        with open(STATE, 'w') as f:
            json.dump(cur, f)
        print(json.dumps({{'status': 'ok', 'hwm': cur}}))
elif op == 'advance_bundle_sequence':
    exp = req['expected']
    if cur is None or cur['fencing_token'] != exp['fencing_token']:
        print(json.dumps({{'status': 'fenced'}}))
    elif cur['version'] != exp['version']:
        print(json.dumps({{'status': 'conflict'}}))
    elif req['next_bundle_sequence'] <= cur.get('bundle_sequence', 0):
        print(json.dumps({{'status': 'rollback'}}))
    else:
        cur['bundle_sequence'] = req['next_bundle_sequence']
        cur['version'] += 1
        with open(STATE, 'w') as f:
            json.dump(cur, f)
        print(json.dumps({{'status': 'ok', 'hwm': cur}}))
elif op == 'advance':
    exp = req['expected']
    if cur is None or cur['fencing_token'] != exp['fencing_token']:
        print(json.dumps({{'status': 'fenced'}}))
    elif cur['version'] != exp['version']:
        print(json.dumps({{'status': 'conflict'}}))
    else:
        cur['size'] = req['next_size']
        cur['root_b64'] = req['next_root_b64']
        cur['version'] += 1
        with open(STATE, 'w') as f:
            json.dump(cur, f)
        print(json.dumps({{'status': 'ok', 'hwm': cur}}))
"#,
        state = state_file.to_str().expect("utf8")
    );
    std::fs::write(&helper, script).expect("write helper");

    // Writable helper (0o700) must fail closed!
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let cfg = HwmCommandConfig {
        program: helper.clone(),
        args: Vec::new(),
        timeout_secs: Some(10),
    };
    assert!(CommandHighWaterMarkStore::new(&cfg).is_err());

    // Read-only self-owned helper (0o500) is ALSO rejected by strict production default
    // when running as non-root (prevents chmod/unlink-replace bypass by the CA user).
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o500)).expect("chmod");
    if let Ok(out) = std::process::Command::new("/usr/bin/id").arg("-u").output()
        && out.status.success()
        && String::from_utf8_lossy(&out.stdout).trim() != "0"
    {
        assert!(CommandHighWaterMarkStore::new(&cfg).is_err());
    }
    let store = CommandHighWaterMarkStore::new_allowing_self_owned_for_tests(&cfg)
        .expect("test helper opt-in ok");
    let origin = "oid/1.3.6.1.4.1.54321.1001.0.1";
    assert!(store.read(origin, 1).expect("read").is_none());
    let lease1 = store.acquire_fence(origin, 1).expect("fence 1");
    assert_eq!(lease1.fencing_token, 1);
    let adv = store.advance(&lease1, 3, [0x33u8; 32]).expect("advance 3");
    assert_eq!(adv.size, 3);
    let lm = store
        .advance_landmark(&adv, 1, 3)
        .expect("advance landmark");
    assert_eq!(lm.landmark_number, 1);
    assert_eq!(lm.landmark_tree_size, 3);
    let bseq = store
        .advance_bundle_sequence(&lm, 77)
        .expect("advance bundle sequence");
    assert_eq!(bseq.bundle_sequence, 77);
    assert!(matches!(
        store.advance_bundle_sequence(&bseq, 77),
        Err(HwmError::Rollback)
    ));
    let lease2 = store.acquire_fence(origin, 1).expect("fence 2");
    assert_eq!(lease2.fencing_token, 2);
    assert_eq!(lease2.bundle_sequence, 77);
    assert!(matches!(
        store.advance(&bseq, 4, [0x44u8; 32]),
        Err(HwmError::Fenced)
    ));
    assert!(matches!(
        store.advance_bundle_sequence(&bseq, 78),
        Err(HwmError::Fenced)
    ));
    let bseq2 = store
        .advance_bundle_sequence(&lease2, 78)
        .expect("lease 2 advance bundle sequence");
    assert_eq!(bseq2.bundle_sequence, 78);
}

// ---------------------------------------------------------------------------
// Issue #24: Startup mirror reconciliation + verified tail rebuild vs escalation
// ---------------------------------------------------------------------------

struct MonitoringMirror {
    identity: CaIdentity,
    mirror_key: MlDsaKey,
    mirror_verifier: SubtreeV1NoteVerifier,
    ca_verifier: SubtreeV1NoteVerifier,
    pending_size: u64,
    pending_note: Option<Vec<u8>>,
    committed_size: u64,
    committed_note: Option<Vec<u8>>,
    entries: Vec<Vec<u8>>,
    hashes: Vec<Hash>,
    uploaded_artifacts: HashMap<String, (String, Vec<u8>)>,
}

impl HashReader for MonitoringMirror {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        let mut out = Vec::with_capacity(indexes.len());
        for &idx in indexes {
            let slot = usize::try_from(idx).map_err(|_| TlogError::BadMath)?;
            out.push(
                self.hashes
                    .get(slot)
                    .copied()
                    .ok_or(TlogError::IndexesNotInTree)?,
            );
        }
        Ok(out)
    }
}

type SharedMonMirror = Arc<Mutex<MonitoringMirror>>;

fn note_verifier(name: &str, public: &MlDsaPublicKey) -> SubtreeV1NoteVerifier {
    let key_name = KeyName::new(name.to_owned()).expect("name");
    let mut material = Vec::with_capacity(1 + public.raw().len());
    material.push(SignatureType::MlDsa44 as u8);
    material.extend_from_slice(public.raw());
    let id = compute_key_id(&key_name, &material[..1], &material[1..]);
    let encoded = format!("{key_name}+{id:08x}+{}", STANDARD.encode(&material));
    SubtreeV1NoteVerifier::new_from_encoded_key(&encoded).expect("verifier")
}

async fn mon_add_checkpoint(State(state): State<SharedMonMirror>, body: Bytes) -> Response {
    let Ok(req) = parse_add_checkpoint_request(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut guard = state.lock().expect("lock");
    let list = signed_note::VerifierList::new(vec![Box::new(guard.ca_verifier.clone())]);
    let Ok((verified, unverified)) = req.checkpoint.verify(&list) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if verified.len() != 1 || !unverified.is_empty() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(text) = CheckpointText::from_bytes(req.checkpoint.text()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if text.origin() != guard.identity.log_origin() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if req.old_size != guard.pending_size {
        return (
            StatusCode::CONFLICT,
            [(header::CONTENT_TYPE, tlog_witness::CONTENT_TYPE_TLOG_SIZE)],
            format!("{}\n", guard.pending_size),
        )
            .into_response();
    }
    guard.pending_size = text.size();
    guard.pending_note = Some(req.checkpoint.to_bytes());
    StatusCode::OK.into_response()
}

async fn mon_add_entries(State(state): State<SharedMonMirror>, body: Bytes) -> Response {
    let mut cursor = body.as_ref();
    let Ok(hdr) = AddEntriesRequestHeader::read_from(&mut cursor) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut guard = state.lock().expect("lock");
    if hdr.log_origin != guard.identity.log_origin() || hdr.upload_end != guard.pending_size {
        return StatusCode::CONFLICT.into_response();
    }
    if hdr.upload_start != guard.committed_size {
        let info = MirrorInfo {
            tree_size: guard.pending_size,
            next_entry: guard.committed_size,
            ticket: Vec::new(),
        };
        return (
            StatusCode::CONFLICT,
            [(header::CONTENT_TYPE, MIRROR_INFO_CONTENT_TYPE)],
            info.to_body(),
        )
            .into_response();
    }
    let pending_note_bytes = guard.pending_note.clone().expect("pending note");
    let pending_note = Note::from_bytes(&pending_note_bytes).expect("note");
    let text = CheckpointText::from_bytes(pending_note.text()).expect("text");
    if !cursor.is_empty() {
        let (range_start, range_end) = package_ranges(hdr.upload_start, hdr.upload_end)
            .next()
            .expect("range");
        let pkg = EntryPackage::read_from(&mut cursor, range_end - range_start).expect("pkg");
        let mut idx = guard.committed_size;
        for entry in &pkg.entries {
            let fresh = stored_hashes(idx, entry, &*guard).expect("hashes");
            guard.hashes.extend(fresh);
            guard.entries.push(entry.clone());
            idx += 1;
        }
        let aligned = hdr.upload_start / PACKAGE_ALIGNMENT * PACKAGE_ALIGNMENT;
        let subtree = Subtree::new(aligned, idx).expect("subtree");
        let sub_hash = subtree_hash(&subtree, &*guard).expect("sub hash");
        if verify_subtree_consistency_proof(
            &pkg.proof,
            text.size(),
            *text.hash(),
            &subtree,
            sub_hash,
        )
        .is_err()
        {
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        }
        guard.committed_size = idx;
    }
    let root = tree_hash(guard.committed_size, &*guard).expect("root");
    if root != *text.hash() {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    }
    let ts = now_secs();
    let mirror_name = KeyName::new(guard.identity.mirror_cosigner_name().to_owned()).expect("name");
    let msg = build_cosigned_message(
        &mirror_name,
        ts,
        guard.identity.log_origin(),
        0,
        text.size(),
        text.hash(),
    );
    let raw_sig = guard.mirror_key.sign(&msg).expect("sign");
    let mirror_sig = NoteSignature::new(
        mirror_name,
        guard.mirror_verifier.key_id(),
        checkpoint_cosignature(ts, &raw_sig),
    );
    // Persist the cosigned checkpoint (CA + mirror signatures) for GET /checkpoint.
    let mut sigs = pending_note.signatures().to_vec();
    sigs.push(mirror_sig.clone());
    let cosigned = Note::new(pending_note.text(), &sigs).expect("cosigned note");
    guard.committed_note = Some(cosigned.to_bytes());

    let mut line = mirror_sig.to_bytes();
    if !line.ends_with(b"\n") {
        line.push(b'\n');
    }
    (StatusCode::OK, line).into_response()
}

async fn mon_sign_subtree(State(state): State<SharedMonMirror>, body: Bytes) -> Response {
    let Ok(req) = parse_sign_subtree_request(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let guard = state.lock().expect("lock");
    let mirror_name = KeyName::new(guard.identity.mirror_cosigner_name().to_owned()).expect("name");
    let msg = build_cosigned_message(
        &mirror_name,
        0,
        guard.identity.log_origin(),
        req.subtree_start,
        req.subtree_end,
        &req.subtree_hash,
    );
    let raw = guard.mirror_key.sign(&msg).expect("sign subtree");
    (StatusCode::OK, serialize_sign_subtree_response(&raw)).into_response()
}

async fn mon_get_checkpoint(State(state): State<SharedMonMirror>) -> Response {
    let guard = state.lock().expect("lock");
    match &guard.committed_note {
        Some(bytes) => (StatusCode::OK, bytes.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn mon_get_entry_tile(
    State(state): State<SharedMonMirror>,
    AxumPath(tail): AxumPath<String>,
) -> Response {
    let guard = state.lock().expect("lock");
    let full = u64::from(TlogTile::FULL_WIDTH);
    let (index_part, width) = if let Some((idx_s, w_s)) = tail.split_once(".p/") {
        let Ok(w) = w_s.parse::<u32>() else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        (idx_s, w)
    } else {
        (tail.as_str(), TlogTile::FULL_WIDTH)
    };
    let index_digits: String = index_part
        .split('/')
        .map(|seg| seg.trim_start_matches('x'))
        .collect();
    let Ok(tile_index) = index_digits.parse::<u64>() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let start = (tile_index * full) as usize;
    let end = start + width as usize;
    if end > guard.entries.len() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut bundle = Vec::new();
    for entry in &guard.entries[start..end] {
        let len = u16::try_from(entry.len()).expect("u16");
        bundle.extend_from_slice(&len.to_be_bytes());
        bundle.extend_from_slice(entry);
    }
    (StatusCode::OK, bundle).into_response()
}

async fn mon_post_trust_artifact(
    State(state): State<SharedMonMirror>,
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let mut guard = state.lock().expect("lock");
    guard.uploaded_artifacts.insert(name, (ct, body.to_vec()));
    StatusCode::NO_CONTENT.into_response()
}

#[tokio::test]
async fn startup_mirror_reconciliation_and_verified_tail_rebuild_vs_log_escalation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let identity = CaIdentity::documentation_default();
    let signer = open_software_signer(dir.path(), "ca.pem", SignerRole::CaCosigner);
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).expect("mirror");
    let mirror_pub = mirror_key.public_key().clone();
    let ra_key = MlDsaKey::generate(MlDsaLevel::L87).expect("ra");

    let shared_mirror: SharedMonMirror = Arc::new(Mutex::new(MonitoringMirror {
        identity: identity.clone(),
        mirror_verifier: note_verifier(identity.mirror_cosigner_name(), &mirror_pub),
        ca_verifier: note_verifier(identity.ca_cosigner_name(), signer.public_key()),
        mirror_key,
        pending_size: 0,
        pending_note: None,
        committed_size: 0,
        committed_note: None,
        entries: Vec::new(),
        hashes: Vec::new(),
        uploaded_artifacts: HashMap::new(),
    }));

    let (root_pem, leaf_pem, leaf_key_pem) = self_signed_tls_server();
    let leaf_key_path = dir.path().join("mock-mirror-tls.key");
    write_private_file(&leaf_key_path, leaf_key_pem.as_bytes()).expect("write leaf key");
    let tls_cfg = Arc::new(
        pqtls::server_config(
            pqtls::certs_from_pem(&leaf_pem).expect("leaf"),
            pqtls::load_private_key(&leaf_key_path).expect("key"),
            None,
        )
        .expect("tls"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let app = Router::new()
        .route("/mtc/mirror/add-checkpoint", post(mon_add_checkpoint))
        .route("/mtc/mirror/add-entries", post(mon_add_entries))
        .route("/mtc/mirror/sign-subtree", post(mon_sign_subtree))
        .route("/mtc/ca/32473.1001/1/checkpoint", get(mon_get_checkpoint))
        .route(
            "/mtc/ca/32473.1001/1/tile/entries/{*tail}",
            get(mon_get_entry_tile),
        )
        .route("/trust-push/{name}", post(mon_post_trust_artifact))
        .with_state(Arc::clone(&shared_mirror));
    let server = tokio::spawn(async move {
        let _ = arkavo_ca::http::serve_tls(listener, tls_cfg, app, 32).await;
    });

    let submit_client =
        MirrorClient::new(&format!("https://{addr}"), Some(&root_pem)).expect("submit client");
    let monitor_client = MirrorClient::new(
        &format!("https://{addr}/mtc/ca/32473.1001/1"),
        Some(&root_pem),
    )
    .expect("monitor client");

    let log_dir = dir.path().join("log");
    let db_path = dir.path().join("ca.db");
    let hwm_path = dir.path().join("external-hwm.json");
    let hwm_store: Arc<dyn HighWaterMarkStore> =
        Arc::new(FileHighWaterMarkStore::new(&hwm_path).expect("hwm"));
    let now = now_secs();

    // Brand-new mirror returns Ok(None) on fetch_checkpoint.
    assert!(
        monitor_client
            .fetch_checkpoint(&identity, signer.public_key(), &mirror_pub)
            .await
            .expect("empty mirror cp")
            .is_none()
    );

    // 1. Issue 2 certs and publish to mirror (cosigned size = 2). Snapshot at size 2.
    {
        let mut issuer = Issuer::open_with_identity_and_hwm(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Some(Arc::clone(&hwm_store)),
        )
        .expect("open 1");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("m0", "m0.example.test", now),
                now,
            )
            .expect("m0");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("m1", "m1.example.test", now),
                now,
            )
            .expect("m1");
        arkavo_ca::mirror::publish(
            &mut issuer,
            signer.as_ref(),
            &mirror_pub,
            &format!("https://{addr}"),
            Some(&root_pem),
        )
        .await
        .expect("publish 2");
        issuer.checkpoint_wal().expect("wal");
    }
    let snap2_log = dir.path().join("snap2-log");
    let snap2_db = dir.path().join("snap2.db");
    copy_dir_recursive(&log_dir, &snap2_log);
    std::fs::copy(&db_path, &snap2_db).expect("snap2 db");

    // 2. Issue 2 more certs and publish to mirror (cosigned size = 4, HWM size = 4).
    {
        let mut issuer = Issuer::open_with_identity_and_hwm(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Some(Arc::clone(&hwm_store)),
        )
        .expect("open 2");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("m2", "m2.example.test", now),
                now,
            )
            .expect("m2");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("m3", "m3.example.test", now),
                now,
            )
            .expect("m3");
        arkavo_ca::mirror::publish(
            &mut issuer,
            signer.as_ref(),
            &mirror_pub,
            &format!("https://{addr}"),
            Some(&root_pem),
        )
        .await
        .expect("publish 4");
        issuer.checkpoint_wal().expect("wal");
    }

    // 3. Restore stale snapshot at size 2.
    restore_snapshot(&snap2_log, &snap2_db, &log_dir, &db_path);

    // Startup reconciliation against mirror checkpoint MUST fail closed even without HWM!
    let mirror_cp = monitor_client
        .fetch_checkpoint(&identity, signer.public_key(), &mirror_pub)
        .await
        .expect("fetch mirror cp")
        .expect("mirror cp present");
    assert_eq!(mirror_cp.size, 4);

    let open_err = CaHttp::open(CaHttpConfig {
        log_dir: log_dir.clone(),
        database: db_path.clone(),
        identity: identity.clone(),
        allow_documentation_pen: false,
        allow_software_signer_in_production: false,
        allow_missing_hwm_in_production: false,
        signer: Arc::clone(&signer),
        mirror: mirror_pub.clone(),
        clients: vec![RaClientRegistration::default_for_key(
            ra_key.public_key().clone(),
        )],
        public_origin: "https://127.0.0.1:8443".to_owned(),
        bundle_signer: None,
        log_prefix_url: None,
        ca_validity: None,
        blocked_spkis: Vec::new(),
        max_active_landmarks: None,
        caa: None,
        max_mirror_lag: None,
        hwm_store: None,
        allow_hwm_bootstrap: false,
        mirror_checkpoint: Some(MirrorStartupCheck::Verified(mirror_cp.clone())),
    });
    assert!(
        matches!(
            open_err,
            Err(CaHttpError::Issue(IssueError::Log(
                LogError::RollbackDetected(_)
            )))
        ),
        "startup mirror reconciliation must fail closed on rollback"
    );

    // Mirror 404 (NoCheckpointPublished) on a log that ALREADY has a local signed checkpoint
    // MUST also fail closed with RollbackDetected (prevents 404 from silently bypassing reconciliation).
    let missing_cp_err = CaHttp::open(CaHttpConfig {
        log_dir: log_dir.clone(),
        database: db_path.clone(),
        identity: identity.clone(),
        allow_documentation_pen: false,
        allow_software_signer_in_production: false,
        allow_missing_hwm_in_production: false,
        signer: Arc::clone(&signer),
        mirror: mirror_pub.clone(),
        clients: vec![RaClientRegistration::default_for_key(
            ra_key.public_key().clone(),
        )],
        public_origin: "https://127.0.0.1:8443".to_owned(),
        bundle_signer: None,
        log_prefix_url: None,
        ca_validity: None,
        blocked_spkis: Vec::new(),
        max_active_landmarks: None,
        caa: None,
        max_mirror_lag: None,
        hwm_store: None,
        allow_hwm_bootstrap: false,
        mirror_checkpoint: Some(MirrorStartupCheck::NoCheckpointPublished),
    });
    assert!(
        matches!(
            missing_cp_err,
            Err(CaHttpError::Issue(IssueError::Log(
                LogError::RollbackDetected(_)
            )))
        ),
        "mirror 404 must fail closed when local log already has a signed checkpoint"
    );

    // By contrast, a brand-new empty log (checkpoint_size == 0) accepts mirror 404.
    assert!(
        CaHttp::open(CaHttpConfig {
            log_dir: dir.path().join("fresh-log-404-ok"),
            database: dir.path().join("fresh-404-ok.db"),
            identity: identity.clone(),
            allow_documentation_pen: false,
            allow_software_signer_in_production: false,
            allow_missing_hwm_in_production: false,
            signer: Arc::clone(&signer),
            mirror: mirror_pub.clone(),
            clients: vec![RaClientRegistration::default_for_key(
                ra_key.public_key().clone(),
            )],
            public_origin: "https://127.0.0.1:8443".to_owned(),
            bundle_signer: None,
            log_prefix_url: None,
            ca_validity: None,
            blocked_spkis: Vec::new(),
            max_active_landmarks: None,
            caa: None,
            max_mirror_lag: None,
            hwm_store: None,
            allow_hwm_bootstrap: false,
            mirror_checkpoint: Some(MirrorStartupCheck::NoCheckpointPublished),
        })
        .is_ok(),
        "brand-new empty log should accept mirror 404"
    );

    // And recover_tail_from_mirror against a 404 monitor endpoint also fails closed when
    // the local log already has a signed checkpoint.
    let bad_monitor_client = MirrorClient::new(
        &format!("https://{addr}/mtc/ca/32473.1001/999"),
        Some(&root_pem),
    )
    .expect("bad monitor client");
    let rec_404_err = recover_tail_from_mirror(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity.clone(),
        Arc::clone(&hwm_store),
        &bad_monitor_client,
        &mirror_pub,
    )
    .await
    .err()
    .expect("recover_tail_from_mirror must fail closed on 404 when local checkpoint > 0");
    assert!(
        rec_404_err.to_string().contains("404") || rec_404_err.to_string().contains("rollback"),
        "unexpected error: {rec_404_err}"
    );

    // 4. Clean recovery path 1: HWM == mirror (both size 4), so verified tail rebuild is SAFE!
    {
        let recovered = recover_tail_from_mirror(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Arc::clone(&hwm_store),
            &monitor_client,
            &mirror_pub,
        )
        .await
        .expect("verified tail rebuild succeeds");
        assert_eq!(recovered.log().size(), 4);
        assert_eq!(recovered.log().checkpoint_size(), 4);
        assert_eq!(recovered.mirror_cosigned_size().expect("cosigned"), 4);
        recovered.checkpoint_wal().expect("wal");
    }

    // Normal startup with BOTH HWM and mirror checkpoint now succeeds and can issue entry 4 (size 5)!
    {
        let ca = CaHttp::open(CaHttpConfig {
            log_dir: log_dir.clone(),
            database: db_path.clone(),
            identity: identity.clone(),
            allow_documentation_pen: false,
            allow_software_signer_in_production: false,
            allow_missing_hwm_in_production: false,
            signer: Arc::clone(&signer),
            mirror: mirror_pub.clone(),
            clients: vec![RaClientRegistration::default_for_key(
                ra_key.public_key().clone(),
            )],
            public_origin: "https://127.0.0.1:8443".to_owned(),
            bundle_signer: None,
            log_prefix_url: None,
            ca_validity: None,
            blocked_spkis: Vec::new(),
            max_active_landmarks: None,
            caa: None,
            max_mirror_lag: None,
            hwm_store: Some(Arc::clone(&hwm_store)),
            allow_hwm_bootstrap: false,
            mirror_checkpoint: Some(MirrorStartupCheck::Verified(mirror_cp)),
        })
        .expect("startup after tail rebuild succeeds");
        let req4 = sign_request(
            &ra_key,
            "ra-1",
            identity.cose_audience(),
            Operation::Issue,
            &issue_req("m4", "m4.example.test", now),
            now,
        )
        .expect("sign");
        let (st, _) = oneshot_req(
            restricted_router(ca.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            req4,
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
        ca.publish_with_client(&submit_client)
            .await
            .expect("publish 5");
        assert_eq!(ca.log_size().await.expect("size"), 5);
        ca.shutdown().await.expect("shutdown");
    }

    // 5. Clean recovery path 2: CA signs checkpoint at size 6 (advancing HWM to 6) WITHOUT
    //    publishing to mirror (mirror remains at size 5), then stale snapshot is restored.
    //    Tail rebuild MUST fail closed because tail completeness beyond size 5 cannot be proven!
    let snap5_log = dir.path().join("snap5-log");
    let snap5_db = dir.path().join("snap5.db");
    copy_dir_recursive(&log_dir, &snap5_log);
    std::fs::copy(&db_path, &snap5_db).expect("snap5 db");
    {
        let mut issuer = Issuer::open_with_identity_and_hwm(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Some(Arc::clone(&hwm_store)),
        )
        .expect("open 5");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("m5", "m5.example.test", now),
                now,
            )
            .expect("m5");
        let cp6 = issuer.checkpoint(signer.as_ref()).expect("cp6");
        assert_eq!(cp6.size, 6);
        issuer.checkpoint_wal().expect("wal");
    }
    restore_snapshot(&snap5_log, &snap5_db, &log_dir, &db_path);
    let err = recover_tail_from_mirror(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity.clone(),
        Arc::clone(&hwm_store),
        &monitor_client,
        &mirror_pub,
    )
    .await
    .err()
    .expect("HWM > mirror must refuse tail rebuild");
    assert!(
        err.to_string().contains("escalate --log-number") || err.to_string().contains("rollback"),
        "expected escalation error, got: {err}"
    );

    // Escalating to log number 2 on a fresh directory succeeds cleanly!
    let log2_identity = CaIdentity::new("32473.1001", "32473.1002", 2).expect("log 2");
    let hwm2_path = dir.path().join("external-hwm-log2.json");
    let hwm2: Arc<dyn HighWaterMarkStore> =
        Arc::new(FileHighWaterMarkStore::new(&hwm2_path).expect("hwm 2"));
    let escalated = Issuer::open_with_identity_and_hwm(
        &dir.path().join("log-2"),
        signer.as_ref(),
        &dir.path().join("ca-log2.db"),
        log2_identity,
        Some(hwm2),
    )
    .expect("escalation to log 2 succeeds");
    assert_eq!(escalated.identity().log_number(), 2);

    // Also verify PQ-TLS trust artifact push publication (#25) against our TLS receiver!
    let op_signer = open_software_signer(dir.path(), "op.pem", SignerRole::LogOperator);
    let ca_push = CaHttp::open(CaHttpConfig {
        log_dir: dir.path().join("push-log"),
        database: dir.path().join("push.db"),
        identity: identity.clone(),
        allow_documentation_pen: false,
        allow_software_signer_in_production: false,
        allow_missing_hwm_in_production: false,
        signer: Arc::clone(&signer),
        mirror: mirror_pub,
        clients: vec![RaClientRegistration::default_for_key(
            ra_key.public_key().clone(),
        )],
        public_origin: "https://trust.example.test".to_owned(),
        bundle_signer: Some(Arc::clone(&op_signer)),
        log_prefix_url: None,
        ca_validity: None,
        blocked_spkis: Vec::new(),
        max_active_landmarks: None,
        caa: None,
        max_mirror_lag: None,
        hwm_store: None,
        allow_hwm_bootstrap: false,
        mirror_checkpoint: None,
    })
    .expect("open push ca");
    let push_client = MirrorClient::new(&format!("https://{addr}/trust-push"), Some(&root_pem))
        .expect("push client");
    ca_push
        .publish_trust_artifacts_with_client(&push_client)
        .await
        .expect("publish trust artifacts");
    {
        let guard = shared_mirror.lock().expect("lock");
        for name in [
            "bundle.json",
            "bundle.cose",
            "mtc-ca.pem",
            "landmarks",
            "landmarks.cose",
        ] {
            assert!(
                guard.uploaded_artifacts.contains_key(name),
                "missing pushed artifact {name}"
            );
        }
        let (ct, cose_bundle) = guard.uploaded_artifacts.get("bundle.cose").expect("cose");
        assert_eq!(ct, COSE_SIGN1_MEDIA_TYPE);
        let verifier = MtcServerVerifier::from_signed_bundle(
            cose_bundle,
            &op_signer.public_key().spki_der(),
            1,
            UnixTime::now(),
        )
        .expect("pushed bundle.cose verifies");
        let (_, bundle_json) = guard.uploaded_artifacts.get("bundle.json").expect("json");
        let bundle: serde_json::Value = serde_json::from_slice(bundle_json).expect("bundle json");
        assert_eq!(verifier.bundle_sequence(), bundle["sequence"].as_u64());
        let (_, cose_lm) = guard.uploaded_artifacts.get("landmarks.cose").expect("lm");
        let lm_payload = verify_landmarks(cose_lm, identity.log_origin(), op_signer.public_key())
            .expect("pushed landmarks.cose verifies");
        assert!(LandmarkDocument::parse(&lm_payload, now_secs()).is_ok());
    }

    server.abort();
}

// ---------------------------------------------------------------------------
// Issue #24: Persistent SQLite `(kid, jti)` replay guard survives restarts
// ---------------------------------------------------------------------------

#[tokio::test]
async fn replay_guard_persists_active_jtis_in_sqlite_across_restarts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signer = open_software_signer(dir.path(), "ca.pem", SignerRole::CaCosigner);
    let mirror_pub = MlDsaKey::generate(MlDsaLevel::L44)
        .expect("mirror")
        .public_key()
        .clone();
    let ra_key = MlDsaKey::generate(MlDsaLevel::L87).expect("ra");
    let identity = CaIdentity::documentation_default();
    let log_dir = dir.path().join("log");
    let db_path = dir.path().join("ca.db");

    let open_ca = || {
        CaHttp::open(CaHttpConfig {
            log_dir: log_dir.clone(),
            database: db_path.clone(),
            identity: identity.clone(),
            allow_documentation_pen: false,
            allow_software_signer_in_production: false,
            allow_missing_hwm_in_production: false,
            signer: Arc::clone(&signer),
            mirror: mirror_pub.clone(),
            clients: vec![RaClientRegistration::default_for_key(
                ra_key.public_key().clone(),
            )],
            public_origin: "https://127.0.0.1:8443".to_owned(),
            bundle_signer: None,
            log_prefix_url: None,
            ca_validity: None,
            blocked_spkis: Vec::new(),
            max_active_landmarks: None,
            caa: None,
            max_mirror_lag: None,
            hwm_store: None,
            allow_hwm_bootstrap: false,
            mirror_checkpoint: None,
        })
        .expect("open ca")
    };

    let now = now_secs();
    let req_bytes = sign_request(
        &ra_key,
        "ra-1",
        identity.cose_audience(),
        Operation::Issue,
        &issue_req("replay-test-1", "replay.example.test", now),
        now,
    )
    .expect("sign");

    // Instance 1 accepts the request and rejects immediate in-process replay.
    let issuance_id = {
        let ca1 = open_ca();
        let (status, body) = oneshot_req(
            restricted_router(ca1.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            req_bytes.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let resp: IssueResponse = serde_json::from_slice(&body).expect("resp");

        let (replay_st, replay_body) = oneshot_req(
            restricted_router(ca1.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            req_bytes.clone(),
        )
        .await;
        assert_eq!(replay_st, StatusCode::UNAUTHORIZED);
        assert!(String::from_utf8_lossy(&replay_body).contains("replay"));
        ca1.shutdown().await.expect("shutdown");
        resp.issuance_id
    };

    // Instance 2 (fresh process restart on the SAME SQLite DB) MUST STILL reject the replayed COSE envelope!
    let ca2 = open_ca();
    let (restart_replay_st, restart_replay_body) = oneshot_req(
        restricted_router(ca2.clone()),
        "POST",
        "/v1/issue",
        Some(COSE_SIGN1_MEDIA_TYPE),
        req_bytes,
    )
    .await;
    assert_eq!(
        restart_replay_st,
        StatusCode::UNAUTHORIZED,
        "replayed jti must remain rejected after CA restart"
    );
    assert!(
        String::from_utf8_lossy(&restart_replay_body).contains("urn:arkavo:ca:error:replay"),
        "expected replay problem type, got: {}",
        String::from_utf8_lossy(&restart_replay_body)
    );

    // A fresh jti on Instance 2 succeeds!
    let status_req = sign_request(
        &ra_key,
        "ra-1",
        identity.cose_audience(),
        Operation::IssueStatus,
        &StatusRequest { issuance_id },
        now,
    )
    .expect("sign status");
    let (ok_st, _) = oneshot_req(
        restricted_router(ca2.clone()),
        "POST",
        "/v1/issue/status",
        Some(COSE_SIGN1_MEDIA_TYPE),
        status_req.clone(),
    )
    .await;
    assert_eq!(ok_st, StatusCode::OK);
    ca2.shutdown().await.expect("shutdown");
    drop(ca2);

    // Status request jti ALSO persists across a third restart!
    let ca3 = open_ca();
    let (status_replay_st, _) = oneshot_req(
        restricted_router(ca3),
        "POST",
        "/v1/issue/status",
        Some(COSE_SIGN1_MEDIA_TYPE),
        status_req,
    )
    .await;
    assert_eq!(status_replay_st, StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------
// Issue #25: Software-signer refusal outside `.test` (CaHttp::open)
// ---------------------------------------------------------------------------

#[test]
fn software_signer_refused_outside_test_unless_explicit_opt_in() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sw_ca = open_software_signer(dir.path(), "sw-ca.pem", SignerRole::CaCosigner);
    let sw_op = open_software_signer(dir.path(), "sw-op.pem", SignerRole::LogOperator);
    let pkcs11_ca: Arc<dyn Signer> = Arc::new(
        Pkcs11Signer::from_session(
            SignerRole::CaCosigner,
            Box::new(MockPkcs11Session::generate(MlDsaLevel::L44).expect("hsm")),
        )
        .expect("pkcs11"),
    );
    let env_op_raw = MlDsaKey::generate(MlDsaLevel::L87).expect("op");
    let env_op_path = dir.path().join("op.sealed.json");
    let pass_path = dir.path().join("op.pass");
    write_private_file(&pass_path, b"test-passphrase-25").expect("pass");
    let sealed_op = seal_key_with_passphrase(
        SignerRole::LogOperator,
        &env_op_raw,
        b"test-passphrase-25",
        DEFAULT_PBKDF2_ITERATIONS.min(100_000),
    )
    .expect("seal");
    write_envelope_file(&env_op_path, &sealed_op).expect("write env");
    let env_op: Arc<dyn Signer> = Arc::new(
        EnvelopeSealedSigner::open_passphrase_file(
            SignerRole::LogOperator,
            &env_op_path,
            &pass_path,
        )
        .expect("open env op"),
    );

    let mirror = MlDsaKey::generate(MlDsaLevel::L44)
        .expect("mirror")
        .public_key()
        .clone();
    let ra = MlDsaKey::generate(MlDsaLevel::L87)
        .expect("ra")
        .public_key()
        .clone();
    let prod_id = CaIdentity::new("54321.1001", "54321.1002", 1).expect("prod id");
    let map = MapCaaResolver::new();
    map.set(
        "app.arkavo.net",
        vec![CaaRecord {
            flags: 0,
            tag: "issue".to_owned(),
            value: b"ca.arkavo.net".to_vec(),
        }],
    );
    let caa = Some(CaaConfig {
        issuer_domain: "ca.arkavo.net".to_owned(),
        resolver: Arc::new(map) as Arc<dyn CaaResolver>,
    });

    // 1. Software CA cosigner outside `.test` without opt-in -> REFUSED.
    let err = CaHttp::open(CaHttpConfig {
        log_dir: dir.path().join("log-sw-ca"),
        database: dir.path().join("sw-ca.db"),
        identity: prod_id.clone(),
        allow_documentation_pen: false,
        allow_software_signer_in_production: false,
        allow_missing_hwm_in_production: false,
        signer: Arc::clone(&sw_ca),
        mirror: mirror.clone(),
        clients: vec![RaClientRegistration {
            kid: Some("ra-prod".to_owned()),
            public_key: ra.clone(),
            profiles: None,
            namespace_suffixes: Some(vec![".arkavo.net".to_owned()]),
            allowed_validation_methods: None,
            private_namespace: false,
        }],
        public_origin: "https://ca.arkavo.net".to_owned(),
        bundle_signer: None,
        log_prefix_url: Some("https://ca.arkavo.net/mtc/ca/54321.1001".to_owned()),
        ca_validity: None,
        blocked_spkis: Vec::new(),
        max_active_landmarks: None,
        caa: caa.clone(),
        max_mirror_lag: None,
        hwm_store: None,
        allow_hwm_bootstrap: false,
        mirror_checkpoint: None,
    });
    assert!(
        matches!(err, Err(CaHttpError::Config(msg)) if msg.contains("software signer")),
        "software CA cosigner outside .test must fail closed"
    );

    // 2. PKCS#11 CA cosigner + Software bundle_signer outside `.test` without opt-in -> REFUSED.
    let err_bundle = CaHttp::open(CaHttpConfig {
        log_dir: dir.path().join("log-sw-op"),
        database: dir.path().join("sw-op.db"),
        identity: prod_id.clone(),
        allow_documentation_pen: false,
        allow_software_signer_in_production: false,
        allow_missing_hwm_in_production: false,
        signer: Arc::clone(&pkcs11_ca),
        mirror: mirror.clone(),
        clients: vec![RaClientRegistration {
            kid: Some("ra-prod".to_owned()),
            public_key: ra.clone(),
            profiles: None,
            namespace_suffixes: Some(vec![".corp.internal".to_owned()]),
            allowed_validation_methods: None,
            private_namespace: true,
        }],
        public_origin: "https://ca.corp.internal".to_owned(),
        bundle_signer: Some(sw_op),
        log_prefix_url: Some("https://ca.corp.internal/mtc/ca/54321.1001".to_owned()),
        ca_validity: None,
        blocked_spkis: Vec::new(),
        max_active_landmarks: None,
        caa: None,
        max_mirror_lag: None,
        hwm_store: None,
        allow_hwm_bootstrap: false,
        mirror_checkpoint: None,
    });
    assert!(
        matches!(err_bundle, Err(CaHttpError::Config(msg)) if msg.contains("software signer")),
        "software bundle_signer outside .test must fail closed"
    );

    // 3. PKCS#11 CA cosigner + EnvelopeSealedSigner bundle_signer outside `.test` -> ACCEPTED without opt-in!
    assert!(
        CaHttp::open(CaHttpConfig {
            log_dir: dir.path().join("log-hsm-ok"),
            database: dir.path().join("hsm-ok.db"),
            identity: prod_id.clone(),
            allow_documentation_pen: false,
            allow_software_signer_in_production: false,
            allow_missing_hwm_in_production: true,
            signer: pkcs11_ca,
            mirror: mirror.clone(),
            clients: vec![RaClientRegistration {
                kid: Some("ra-prod".to_owned()),
                public_key: ra.clone(),
                profiles: None,
                namespace_suffixes: Some(vec![".arkavo.net".to_owned()]),
                allowed_validation_methods: None,
                private_namespace: false,
            }],
            public_origin: "https://ca.arkavo.net".to_owned(),
            bundle_signer: Some(env_op),
            log_prefix_url: Some("https://ca.arkavo.net/mtc/ca/54321.1001".to_owned()),
            ca_validity: None,
            blocked_spkis: Vec::new(),
            max_active_landmarks: None,
            caa,
            max_mirror_lag: None,
            hwm_store: None,
            allow_hwm_bootstrap: false,
            mirror_checkpoint: None,
        })
        .is_ok()
    );

    // 4. Software CA cosigner outside `.test` WITH explicit opt-in -> ACCEPTED.
    assert!(
        CaHttp::open(CaHttpConfig {
            log_dir: dir.path().join("log-sw-optin"),
            database: dir.path().join("sw-optin.db"),
            identity: prod_id,
            allow_documentation_pen: false,
            allow_software_signer_in_production: true,
            allow_missing_hwm_in_production: true,
            signer: sw_ca,
            mirror,
            clients: vec![RaClientRegistration {
                kid: Some("ra-prod".to_owned()),
                public_key: ra,
                profiles: None,
                namespace_suffixes: Some(vec![".corp.internal".to_owned()]),
                allowed_validation_methods: None,
                private_namespace: true,
            }],
            public_origin: "https://ca.corp.internal".to_owned(),
            bundle_signer: None,
            log_prefix_url: Some("https://ca.corp.internal/mtc/ca/54321.1001".to_owned()),
            ca_validity: None,
            blocked_spkis: Vec::new(),
            max_active_landmarks: None,
            caa: None,
            max_mirror_lag: None,
            hwm_store: None,
            allow_hwm_bootstrap: false,
            mirror_checkpoint: None,
        })
        .is_ok()
    );
}

// ---------------------------------------------------------------------------
// Issue #25: Live subprocess with `--disable-public-listen` + artifact export
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[tokio::test]
async fn live_ca_runs_with_public_listener_disabled_and_exports_verified_trust_artifacts() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().expect("tempdir");
    let (_, restricted_cert_pem, restricted_key_pem) = self_signed_tls_server();
    let (client_root_pem, _, _) = self_signed_tls_server();

    let cosigner_key = MlDsaKey::generate(MlDsaLevel::L44).expect("cosigner");
    let operator_key = MlDsaKey::generate(MlDsaLevel::L87).expect("operator");
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).expect("mirror");
    let ra_key = MlDsaKey::generate(MlDsaLevel::L87).expect("ra");

    let cosigner_path = dir.path().join("cosigner.pem");
    let operator_path = dir.path().join("operator.pem");
    let mirror_spki_path = dir.path().join("mirror.spki.pem");
    let ra_spki_path = dir.path().join("ra.spki.pem");
    let restricted_cert_path = dir.path().join("restricted.pem");
    let restricted_key_path = dir.path().join("restricted.key");
    let client_root_path = dir.path().join("client-root.pem");
    let export_dir = dir.path().join("trust-export");
    let hwm_path = dir.path().join("external-hwm.json");

    cosigner_key
        .write_pem_file(&cosigner_path)
        .expect("cosigner");
    operator_key
        .write_pem_file(&operator_path)
        .expect("operator");
    std::fs::write(
        &mirror_spki_path,
        arkavo_ca_api::keys::pem_encode("PUBLIC KEY", &mirror_key.public_key().spki_der()),
    )
    .expect("mirror spki");
    std::fs::write(
        &ra_spki_path,
        arkavo_ca_api::keys::pem_encode("PUBLIC KEY", &ra_key.public_key().spki_der()),
    )
    .expect("ra spki");
    std::fs::write(&restricted_cert_path, restricted_cert_pem).expect("r cert");
    write_private_file(&restricted_key_path, restricted_key_pem.as_bytes()).expect("r key");
    std::fs::write(&client_root_path, client_root_pem).expect("c root");

    let pick_port = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };
    let restricted_port = pick_port();
    let admin_port = pick_port();

    // Notice: NO public_listen, NO public_cert, NO public_key!
    let toml_path = dir.path().join("ca-no-public.toml");
    let toml = format!(
        r#"
log_dir = "{log_dir}"
sqlite = "{sqlite}"
ca_cosigner = "{cosigner}"
bundle_signer = "{operator}"
mirror_spki = "{mirror}"
ra_client_spki = "{ra}"
restricted_listen = "127.0.0.1:{restricted_port}"
disable_public_listen = true
public_trust_origin = "https://trust.example.test"
trust_export_dir = "{export_dir}"
hwm_file = "{hwm}"
admin_listen = "127.0.0.1:{admin_port}"
restricted_cert = "{r_cert}"
restricted_key = "{r_key}"
client_auth_root = "{c_root}"
shutdown_timeout_secs = 5
"#,
        log_dir = dir.path().join("log").display(),
        sqlite = dir.path().join("ca.db").display(),
        cosigner = cosigner_path.display(),
        operator = operator_path.display(),
        mirror = mirror_spki_path.display(),
        ra = ra_spki_path.display(),
        export_dir = export_dir.display(),
        hwm = hwm_path.display(),
        r_cert = restricted_cert_path.display(),
        r_key = restricted_key_path.display(),
        c_root = client_root_path.display(),
    );
    std::fs::write(&toml_path, toml).expect("write toml");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&toml_path, std::fs::Permissions::from_mode(0o640))
            .expect("chmod");
    }

    let ca_bin = env!("CARGO_BIN_EXE_arkavo-ca");
    let mut child = std::process::Command::new(ca_bin)
        .arg("--config")
        .arg(&toml_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn arkavo-ca");

    // Wait for admin /readyz to return 200 OK.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while tokio::time::Instant::now() < deadline {
        if let Ok(mut stream) = tokio::net::TcpStream::connect(("127.0.0.1", admin_port)).await {
            let _ = stream
                .write_all(b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .await;
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp).await;
            if resp.starts_with("HTTP/1.1 200") {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready,
        "arkavo-ca with disable_public_listen failed to become ready"
    );

    // Verify all 5 signed/public trust artifacts were atomically exported on startup!
    let bundle_json = std::fs::read(export_dir.join("bundle.json")).expect("bundle.json");
    let bundle_cose = std::fs::read(export_dir.join("bundle.cose")).expect("bundle.cose");
    let ca_pem = std::fs::read_to_string(export_dir.join("mtc-ca.pem")).expect("mtc-ca.pem");
    let landmarks = std::fs::read_to_string(export_dir.join("landmarks")).expect("landmarks");
    let landmarks_cose = std::fs::read(export_dir.join("landmarks.cose")).expect("landmarks.cose");

    let verifier = MtcServerVerifier::from_signed_bundle(
        &bundle_cose,
        &operator_key.public_key().spki_der(),
        1,
        UnixTime::now(),
    )
    .expect("exported bundle.cose must verify with mtc-rustls");
    let bundle: serde_json::Value = serde_json::from_slice(&bundle_json).expect("bundle json");
    assert_eq!(verifier.bundle_sequence(), bundle["sequence"].as_u64());
    assert!(MtcServerVerifier::from_bundle(&bundle_json).is_ok());

    let ca_der = pem_decode(&ca_pem, "CERTIFICATE").expect("ca pem");
    let ca_cert = CaCertificate::from_der(&ca_der).expect("unsigned MTC CA cert");
    assert_eq!(ca_cert.id.dotted(), "32473.1001");

    let verified_lm = verify_landmarks(
        &landmarks_cose,
        "oid/1.3.6.1.4.1.32473.1001.0.1",
        operator_key.public_key(),
    )
    .expect("exported landmarks.cose must verify");
    assert_eq!(verified_lm, landmarks.as_bytes());
    assert!(LandmarkDocument::parse(landmarks.as_bytes(), now_secs()).is_ok());

    // Verify external HWM file was initialized with fencing_token = 1.
    let hwm_store = FileHighWaterMarkStore::new(&hwm_path).expect("hwm");
    let hwm = hwm_store
        .read("oid/1.3.6.1.4.1.32473.1001.0.1", 1)
        .expect("read hwm")
        .expect("hwm initialized");
    assert_eq!(hwm.fencing_token, 1);

    // Send SIGTERM and verify clean exit 0.
    let pid = child.id().to_string();
    let kill_status = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("kill -TERM");
    assert!(kill_status.success());
    let exit = child.wait().expect("wait");
    assert!(exit.success(), "expected clean exit 0 on SIGTERM: {exit:?}");
}

// ---------------------------------------------------------------------------
// Security hardening regression tests (Claude PR #26 review findings)
// ---------------------------------------------------------------------------

#[test]
fn absent_hwm_on_non_empty_log_fails_closed_unless_bootstrap_opt_in_and_unmounted_dir_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signer = open_software_signer(dir.path(), "ca.pem", SignerRole::CaCosigner);
    let identity = CaIdentity::documentation_default();
    let log_dir = dir.path().join("log");
    let db_path = dir.path().join("ca.db");
    let now = now_secs();

    // 1. Pre-existing non-empty log without an HWM (legacy migration or wiped HWM backend).
    {
        let mut issuer =
            Issuer::open_with_identity(&log_dir, signer.as_ref(), &db_path, identity.clone())
                .expect("open legacy");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("b0", "b0.example.test", now),
                now,
            )
            .expect("issue 0");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("b1", "b1.example.test", now),
                now,
            )
            .expect("issue 1");
        let cp = issuer.checkpoint(signer.as_ref()).expect("cp 2");
        assert_eq!(cp.size, 2);
        issuer.checkpoint_wal().expect("wal");
    }

    // 2. Unmounted / missing parent directory for FileHighWaterMarkStore MUST fail closed
    //    and MUST NOT auto-create the missing parent directory.
    let unmounted_parent = dir.path().join("unmounted-volume");
    let unmounted_hwm = unmounted_parent.join("hwm.json");
    let unmounted_store: Arc<dyn HighWaterMarkStore> =
        Arc::new(FileHighWaterMarkStore::new(&unmounted_hwm).expect("new store"));
    let unmounted_err = Issuer::open_with_identity_and_startup(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity.clone(),
        Some(unmounted_store),
        true,
        None,
    );
    assert!(
        unmounted_err.is_err(),
        "unmounted parent dir must fail closed"
    );
    assert!(
        !unmounted_parent.exists(),
        "FileHighWaterMarkStore must never auto-create missing parent dirs"
    );

    // 3. Empty HWM file in an existing dir MUST fail closed on a non-empty log
    //    when allow_hwm_bootstrap == false (blocks wiped/empty HWM bypass).
    let hwm_path = dir.path().join("external-hwm.json");
    let hwm_store: Arc<dyn HighWaterMarkStore> =
        Arc::new(FileHighWaterMarkStore::new(&hwm_path).expect("hwm"));
    let err = Issuer::open_with_identity_and_startup(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity.clone(),
        Some(Arc::clone(&hwm_store)),
        false,
        None,
    );
    assert!(
        matches!(err, Err(IssueError::Log(LogError::RollbackDetected(_)))),
        "absent HWM on non-empty log must fail closed without allow_hwm_bootstrap"
    );
    // Failed preflight must NOT have created or leased the HWM file.
    assert!(
        hwm_store
            .read(identity.log_origin(), identity.log_number())
            .expect("read")
            .is_none()
    );

    // 4. Explicit one-time allow_hwm_bootstrap = true initializes HWM to size 2.
    {
        let issuer = Issuer::open_with_identity_and_startup(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Some(Arc::clone(&hwm_store)),
            true,
            None,
        )
        .expect("bootstrap migration succeeds");
        assert_eq!(issuer.log().high_water_mark().expect("hwm").size, 2);
        issuer.checkpoint_wal().expect("wal");
    }

    // 5. Subsequent normal startup with allow_hwm_bootstrap = false succeeds cleanly.
    let reopened = Issuer::open_with_identity_and_startup(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity,
        Some(hwm_store),
        false,
        None,
    )
    .expect("normal reopen after bootstrap succeeds");
    assert_eq!(reopened.log().size(), 2);
}

#[test]
fn failing_startup_never_acquires_fence_or_fences_live_primary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signer = open_software_signer(dir.path(), "ca.pem", SignerRole::CaCosigner);
    let identity = CaIdentity::documentation_default();
    let hwm_store: Arc<dyn HighWaterMarkStore> = Arc::new(InMemoryHighWaterMarkStore::new());
    let primary_log = dir.path().join("primary-log");
    let primary_db = dir.path().join("primary.db");
    let standby_log = dir.path().join("standby-log");
    let standby_db = dir.path().join("standby.db");
    let now = now_secs();

    // Primary opens (fencing_token = 1), issues 2 certs, checkpoints at size 2.
    let mut primary = Issuer::open_with_identity_and_hwm(
        &primary_log,
        signer.as_ref(),
        &primary_db,
        identity.clone(),
        Some(Arc::clone(&hwm_store)),
    )
    .expect("open primary");
    primary
        .issue(
            &Client::v0(),
            "ra-1",
            &issue_req("p0", "p0.example.test", now),
            now,
        )
        .expect("p0");
    primary
        .issue(
            &Client::v0(),
            "ra-1",
            &issue_req("p1", "p1.example.test", now),
            now,
        )
        .expect("p1");
    primary.checkpoint(signer.as_ref()).expect("cp 2");
    primary.checkpoint_wal().expect("wal");

    // Snapshot primary at size 2 into standby directory.
    copy_dir_recursive(&primary_log, &standby_log);
    std::fs::copy(&primary_db, &standby_db).expect("copy db");

    // Primary advances to size 3 (fencing_token is still 1).
    primary
        .issue(
            &Client::v0(),
            "ra-1",
            &issue_req("p2", "p2.example.test", now),
            now,
        )
        .expect("p2");
    primary.checkpoint(signer.as_ref()).expect("cp 3");
    let token_before = hwm_store
        .read(identity.log_origin(), identity.log_number())
        .expect("read")
        .expect("hwm")
        .fencing_token;
    assert_eq!(token_before, 1);

    // 1. Stale standby attempts startup -> fails in Phase 1 preflight WITHOUT fencing primary!
    let stale_err = Issuer::open_with_identity_and_startup(
        &standby_log,
        signer.as_ref(),
        &standby_db,
        identity.clone(),
        Some(Arc::clone(&hwm_store)),
        false,
        None,
    );
    assert!(matches!(
        stale_err,
        Err(IssueError::Log(LogError::RollbackDetected(_)))
    ));
    let token_after_stale = hwm_store
        .read(identity.log_origin(), identity.log_number())
        .expect("read")
        .expect("hwm")
        .fencing_token;
    assert_eq!(
        token_after_stale, token_before,
        "failing stale standby startup must NOT bump fencing_token"
    );

    // 2. Startup with MirrorStartupCheck::NoCheckpointPublished on a non-empty log
    //    also fails in Phase 1 WITHOUT bumping fencing_token!
    let log404 = dir.path().join("clone3-log");
    let db404 = dir.path().join("clone3.db");
    primary.checkpoint_wal().expect("wal");
    copy_dir_recursive(&primary_log, &log404);
    std::fs::copy(&primary_db, &db404).expect("copy db");
    let err_404 = Issuer::open_with_identity_and_startup(
        &log404,
        signer.as_ref(),
        &db404,
        identity.clone(),
        Some(Arc::clone(&hwm_store)),
        false,
        Some(&MirrorStartupCheck::NoCheckpointPublished),
    );
    assert!(matches!(
        err_404,
        Err(IssueError::Log(LogError::RollbackDetected(_)))
    ));
    assert_eq!(
        hwm_store
            .read(identity.log_origin(), identity.log_number())
            .expect("read")
            .expect("hwm")
            .fencing_token,
        token_before,
        "failing mirror reconciliation must NOT bump fencing_token"
    );

    // 3. Live primary is STILL unfenced and can checkpoint entry 3 (size 4)!
    primary
        .issue(
            &Client::v0(),
            "ra-1",
            &issue_req("p3", "p3.example.test", now),
            now,
        )
        .expect("p3");
    let cp4 = primary
        .checkpoint(signer.as_ref())
        .expect("primary must remain unfenced");
    assert_eq!(cp4.size, 4);
}

#[test]
fn landmark_rollback_at_same_checkpoint_size_is_caught_by_hwm() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signer = open_software_signer(dir.path(), "ca.pem", SignerRole::CaCosigner);
    let identity = CaIdentity::documentation_default();
    let hwm_store: Arc<dyn HighWaterMarkStore> = Arc::new(InMemoryHighWaterMarkStore::new());
    let log_dir = dir.path().join("log");
    let db_path = dir.path().join("ca.db");
    let snap_log = dir.path().join("snap-pre-lm-log");
    let snap_db = dir.path().join("snap-pre-lm.db");
    let now = now_secs();

    // 1. Issue 2 certs, checkpoint at size 2, record mirror cosigned size 2.
    {
        let mut issuer = Issuer::open_with_identity_and_hwm(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Some(Arc::clone(&hwm_store)),
        )
        .expect("open");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("l0", "l0.example.test", now),
                now,
            )
            .expect("l0");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("l1", "l1.example.test", now),
                now,
            )
            .expect("l1");
        issuer.checkpoint(signer.as_ref()).expect("cp 2");
        issuer.record_mirror_cosigned_size(2).expect("cosigned 2");
        issuer.checkpoint_wal().expect("wal");
    }

    // Snapshot BEFORE allocating landmark 1 (at exact same checkpoint_size == 2!).
    copy_dir_recursive(&log_dir, &snap_log);
    std::fs::copy(&db_path, &snap_db).expect("copy db");

    // 2. Allocate landmark 1 covering tree_size = 2 (durably recorded in HWM!).
    {
        let mut issuer = Issuer::open_with_identity_and_hwm(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Some(Arc::clone(&hwm_store)),
        )
        .expect("reopen");
        let lm = issuer
            .allocate_landmark(now + 10)
            .expect("allocate lm 1")
            .expect("lm allocated");
        assert_eq!(lm.number, 1);
        assert_eq!(lm.tree_size, 2);
        let hwm = hwm_store
            .read(identity.log_origin(), identity.log_number())
            .expect("read")
            .expect("hwm");
        assert_eq!(hwm.landmark_number, 1);
        assert_eq!(hwm.landmark_tree_size, 2);
        issuer.checkpoint_wal().expect("wal");
    }

    // 3. Restore snapshot from BEFORE landmark 1 (checkpoint_size == 2, root matches,
    //    ONLY landmarks.log rolled back!). Startup MUST fail closed!
    restore_snapshot(&snap_log, &snap_db, &log_dir, &db_path);
    let err = Issuer::open_with_identity_and_hwm(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity,
        Some(hwm_store),
    );
    assert!(
        matches!(err, Err(IssueError::Log(LogError::RollbackDetected(_)))),
        "landmark rollback at identical checkpoint size must fail closed"
    );
}

#[test]
fn tail_recovery_requires_existing_nonzero_hwm_and_is_atomic_on_corrupted_entries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signer = open_software_signer(dir.path(), "ca.pem", SignerRole::CaCosigner);
    let identity = CaIdentity::documentation_default();
    let hwm_store: Arc<dyn HighWaterMarkStore> = Arc::new(InMemoryHighWaterMarkStore::new());
    let log_dir = dir.path().join("log");
    let db_path = dir.path().join("ca.db");
    let snap2_log = dir.path().join("snap2-log");
    let snap2_db = dir.path().join("snap2.db");
    let now = now_secs();

    // Build size 2, snapshot, then advance to size 4 and capture verified mirror checkpoint + entries.
    let (cp4, entry2, entry3) = {
        let mut issuer = Issuer::open_with_identity_and_hwm(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Some(Arc::clone(&hwm_store)),
        )
        .expect("open");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("r0", "r0.example.test", now),
                now,
            )
            .expect("r0");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("r1", "r1.example.test", now),
                now,
            )
            .expect("r1");
        issuer.checkpoint(signer.as_ref()).expect("cp 2");
        issuer.record_mirror_cosigned_size(2).expect("cosigned 2");
        issuer.checkpoint_wal().expect("wal");
        copy_dir_recursive(&log_dir, &snap2_log);
        std::fs::copy(&db_path, &snap2_db).expect("snap2 db");

        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("r2", "r2.example.test", now),
                now,
            )
            .expect("r2");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("r3", "r3.example.test", now),
                now,
            )
            .expect("r3");
        let cp4 = issuer.checkpoint(signer.as_ref()).expect("cp 4");
        let e2 = issuer.log().entry(2).expect("entry 2");
        let e3 = issuer.log().entry(3).expect("entry 3");
        issuer.checkpoint_wal().expect("wal");
        (cp4, e2, e3)
    };
    let mirror_cp = arkavo_ca::MirrorCheckpoint {
        size: cp4.size,
        hash: cp4.hash,
        ca_timestamp: cp4.timestamp,
        ca_note: cp4.note.clone(),
    };
    let token_before = hwm_store
        .read(identity.log_origin(), identity.log_number())
        .expect("read")
        .expect("hwm")
        .fencing_token;

    // Restore snapshot at size 2.
    restore_snapshot(&snap2_log, &snap2_db, &log_dir, &db_path);

    // 1. Tail recovery against an EMPTY (non-existent) HWM store MUST fail closed!
    let empty_hwm: Arc<dyn HighWaterMarkStore> = Arc::new(InMemoryHighWaterMarkStore::new());
    let empty_err = Issuer::recover_tail_from_mirror_entries(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity.clone(),
        empty_hwm,
        &mirror_cp,
        &[entry2.clone(), entry3.clone()],
    );
    assert!(matches!(
        empty_err,
        Err(IssueError::Log(LogError::RollbackDetected(_)))
    ));

    // 2. Tail recovery with a CORRUPTED entry (flipped byte) MUST fail in memory
    //    WITHOUT acquiring a fence OR mutating local log/SQLite (log is NOT bricked!).
    let mut bad_entry3 = entry3.clone();
    if let Some(last) = bad_entry3.last_mut() {
        *last ^= 0xff;
    }
    let bad_err = Issuer::recover_tail_from_mirror_entries(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity.clone(),
        Arc::clone(&hwm_store),
        &mirror_cp,
        &[entry2.clone(), bad_entry3],
    );
    assert!(
        bad_err.is_err(),
        "corrupted mirror tail entry must fail closed"
    );
    assert_eq!(
        hwm_store
            .read(identity.log_origin(), identity.log_number())
            .expect("read")
            .expect("hwm")
            .fencing_token,
        token_before,
        "failed in-memory tail validation must NOT bump fencing_token"
    );
    // Verify local log is STILL intact at size 2 (not half-written / bricked!).
    {
        let local_check =
            Issuer::open_with_identity(&log_dir, signer.as_ref(), &db_path, identity.clone())
                .expect("local log must remain completely uncorrupted after failed recovery");
        assert_eq!(local_check.log().size(), 2);
        assert_eq!(local_check.log().checkpoint_size(), 2);
    }

    // 3. Intermediate HWM root mismatch (hwm.size = 3 < mirror_size = 4, wrong hwm.root)
    //    MUST fail closed in memory without mutating disk!
    let diverged_hwm: Arc<dyn HighWaterMarkStore> = Arc::new(InMemoryHighWaterMarkStore::new());
    let lease = diverged_hwm
        .acquire_fence(identity.log_origin(), identity.log_number())
        .expect("fence");
    diverged_hwm
        .advance(&lease, 3, [0xeeu8; 32])
        .expect("advance diverged hwm at size 3");
    let div_err = Issuer::recover_tail_from_mirror_entries(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity.clone(),
        diverged_hwm,
        &mirror_cp,
        &[entry2.clone(), entry3.clone()],
    );
    assert!(
        matches!(div_err, Err(IssueError::Log(LogError::RollbackDetected(_)))),
        "diverged intermediate HWM root at size 3 must fail closed"
    );

    // 4. Valid entries against the real HWM recover atomically to size 4!
    let recovered = Issuer::recover_tail_from_mirror_entries(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity,
        hwm_store,
        &mirror_cp,
        &[entry2, entry3],
    )
    .expect("valid tail recovery succeeds");
    assert_eq!(recovered.log().size(), 4);
    assert_eq!(recovered.log().checkpoint_size(), 4);
    assert_eq!(recovered.mirror_cosigned_size().expect("cosigned"), 4);
}

#[cfg(unix)]
#[test]
fn strict_fs_guard_rejects_self_owned_and_group_writable_parents() {
    use arkavo_ca::{FileGuardError, FileGuardPolicy, check_hardened_file_with_policy};
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let helper = dir.path().join("helper.sh");
    std::fs::write(&helper, "#!/bin/sh\nexit 0\n").expect("write");
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o500)).expect("chmod");

    // Non-root: strict production policy refuses self-owned file or parent.
    if let Ok(out) = std::process::Command::new("/usr/bin/id").arg("-u").output()
        && out.status.success()
        && String::from_utf8_lossy(&out.stdout).trim() != "0"
    {
        let err = check_hardened_file_with_policy(&helper, FileGuardPolicy::strict_executable())
            .expect_err("self-owned file/parent must fail closed under strict policy");
        assert!(matches!(
            err,
            FileGuardError::OwnedByCurrentUser | FileGuardError::ParentOwnedByCurrentUser
        ));
    }

    // Group-writable parent directory fails even when allow_self_owned is true!
    let bad_parent = dir.path().join("group-writable");
    std::fs::create_dir(&bad_parent).expect("mkdir");
    std::fs::set_permissions(&bad_parent, std::fs::Permissions::from_mode(0o770))
        .expect("chmod parent");
    let child = bad_parent.join("helper.sh");
    std::fs::write(&child, "#!/bin/sh\nexit 0\n").expect("write");
    std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o500)).expect("chmod");
    let parent_err = check_hardened_file_with_policy(
        &child,
        FileGuardPolicy {
            require_executable: true,
            allow_self_owned: true,
        },
    )
    .expect_err("group-writable parent must fail closed");
    assert!(matches!(
        parent_err,
        FileGuardError::ParentGroupOrWorldWritable
    ));

    // Root-owned system binary (canonicalized in case the distro symlinks `/bin/echo`
    // to `coreutils`) passes strict production policy cleanly!
    let real_bin = std::fs::canonicalize("/bin/echo").expect("canonicalize /bin/echo");
    let res = check_hardened_file_with_policy(&real_bin, FileGuardPolicy::strict_executable());
    assert!(
        res.is_ok(),
        "root-owned {} should satisfy strict policy, got: {res:?}",
        real_bin.display()
    );

    // Self-owned symlink pointing to `/usr/bin` MUST still be rejected under strict policy!
    let evil_bin = dir.path().join("evil-bin");
    std::os::unix::fs::symlink("/usr/bin", &evil_bin).expect("symlink parent");
    if let Ok(out) = std::process::Command::new("/usr/bin/id").arg("-u").output()
        && out.status.success()
        && String::from_utf8_lossy(&out.stdout).trim() != "0"
    {
        let sym_err = check_hardened_file_with_policy(
            &evil_bin.join("env"),
            FileGuardPolicy::strict_executable(),
        )
        .expect_err("self-owned symlink parent must fail closed");
        assert!(matches!(sym_err, FileGuardError::ParentOwnedByCurrentUser));
    }
}

#[test]
fn landmark_intent_rolls_forward_after_crash_between_hwm_and_landmarks_log() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signer = open_software_signer(dir.path(), "ca.pem", SignerRole::CaCosigner);
    let identity = CaIdentity::documentation_default();
    let hwm_store: Arc<dyn HighWaterMarkStore> = Arc::new(InMemoryHighWaterMarkStore::new());
    let log_dir = dir.path().join("log");
    let db_path = dir.path().join("ca.db");
    let now = now_secs();

    // 1. Issue 2 certs, checkpoint, cosign, and allocate landmark 1.
    let lm1 = {
        let mut issuer = Issuer::open_with_identity_and_hwm(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Some(Arc::clone(&hwm_store)),
        )
        .expect("open");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("li0", "li0.example.test", now),
                now,
            )
            .expect("li0");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("li1", "li1.example.test", now),
                now,
            )
            .expect("li1");
        issuer.checkpoint(signer.as_ref()).expect("cp 2");
        issuer.record_mirror_cosigned_size(2).expect("cosigned 2");
        let lm1 = issuer
            .allocate_landmark(now + 10)
            .expect("allocate lm1")
            .expect("lm1");
        issuer.checkpoint_wal().expect("wal");
        lm1
    };
    assert!(!log_dir.join("landmarks.intent").exists());

    // 2. Simulate crash right AFTER `store.advance_landmark` committed landmark 1
    //    and BEFORE `landmarks.log` was atomically replaced: `landmarks.log` is absent,
    //    `landmarks.intent` carries the durable pending landmark 1 record.
    std::fs::remove_file(log_dir.join("landmarks.log")).expect("remove landmarks.log");
    std::fs::write(
        log_dir.join("landmarks.intent"),
        format!(
            "v1\n{} {} {} {}\n",
            lm1.number, lm1.tree_size, lm1.expiry, lm1.allocated_at
        ),
    )
    .expect("write intent");

    {
        let recovered = Issuer::open_with_identity_and_hwm(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Some(Arc::clone(&hwm_store)),
        )
        .expect("crash between HWM advance_landmark and landmarks.log must roll forward");
        assert_eq!(recovered.log().landmarks(), &[lm1]);
        assert!(
            !log_dir.join("landmarks.intent").exists(),
            "intent file must be cleaned up after roll-forward"
        );
        recovered.checkpoint_wal().expect("wal");
    }

    // 3. Simulate crash BEFORE `store.advance_landmark` committed landmark 2:
    //    stale `landmarks.intent` for landmark 2 while HWM is still at landmark 1
    //    must be discarded cleanly on restart.
    {
        let mut issuer = Issuer::open_with_identity_and_hwm(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Some(Arc::clone(&hwm_store)),
        )
        .expect("open 3");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("li2", "li2.example.test", now),
                now,
            )
            .expect("li2");
        issuer.checkpoint(signer.as_ref()).expect("cp 3");
        issuer.checkpoint_wal().expect("wal");
    }
    std::fs::write(
        log_dir.join("landmarks.intent"),
        format!("v1\n2 3 {} {}\n", lm1.expiry + 100, lm1.allocated_at + 100),
    )
    .expect("write uncommitted intent 2");
    let reopened = Issuer::open_with_identity_and_hwm(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity,
        Some(hwm_store),
    )
    .expect("uncommitted intent before HWM advance must be discarded cleanly");
    assert_eq!(reopened.log().landmarks(), &[lm1]);
    assert!(!log_dir.join("landmarks.intent").exists());
}

#[test]
fn tail_recovery_resumes_cleanly_after_crash_between_log_tail_and_sqlite_batch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signer = open_software_signer(dir.path(), "ca.pem", SignerRole::CaCosigner);
    let identity = CaIdentity::documentation_default();
    let hwm_store: Arc<dyn HighWaterMarkStore> = Arc::new(InMemoryHighWaterMarkStore::new());
    let log_dir = dir.path().join("log");
    let db_path = dir.path().join("ca.db");
    let snap2_db = dir.path().join("snap2.db");
    let now = now_secs();

    let cp4 = {
        let mut issuer = Issuer::open_with_identity_and_hwm(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Some(Arc::clone(&hwm_store)),
        )
        .expect("open");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("cr0", "cr0.example.test", now),
                now,
            )
            .expect("cr0");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("cr1", "cr1.example.test", now),
                now,
            )
            .expect("cr1");
        issuer.checkpoint(signer.as_ref()).expect("cp 2");
        issuer.record_mirror_cosigned_size(2).expect("cosigned 2");
        issuer.checkpoint_wal().expect("wal");
        std::fs::copy(&db_path, &snap2_db).expect("snap2 db");

        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("cr2", "cr2.example.test", now),
                now,
            )
            .expect("cr2");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("cr3", "cr3.example.test", now),
                now,
            )
            .expect("cr3");
        let cp4 = issuer.checkpoint(signer.as_ref()).expect("cp 4");
        issuer.checkpoint_wal().expect("wal");
        cp4
    };
    let mirror_cp = arkavo_ca::MirrorCheckpoint {
        size: cp4.size,
        hash: cp4.hash,
        ca_timestamp: cp4.timestamp,
        ca_note: cp4.note.clone(),
    };

    // Simulate a crash right AFTER committing the recovered log tail (size 4)
    // and BEFORE `insert_recovered_batch` wrote rows 2..4 to SQLite (still at size 2).
    for suffix in ["", "-wal", "-shm"] {
        let mut p = db_path.as_os_str().to_owned();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
    std::fs::copy(&snap2_db, &db_path).expect("restore stale sqlite only");

    // 1. Normal startup MUST still fail closed with Diverged (never silently accept missing rows).
    let normal_err = Issuer::open_with_identity_and_hwm(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity.clone(),
        Some(Arc::clone(&hwm_store)),
    );
    assert!(
        matches!(normal_err, Err(IssueError::Log(LogError::Diverged))),
        "normal startup must fail closed when SQLite rows are behind log"
    );

    // 2. Re-running `recover_tail_from_mirror_entries` (with empty missing_entries since
    //    local_size == mirror_cp.size == 4) cleanly repairs SQLite rows [2..4) and mirror_state!
    {
        let recovered = Issuer::recover_tail_from_mirror_entries(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Arc::clone(&hwm_store),
            &mirror_cp,
            &[],
        )
        .expect("re-running tail recovery must repair unindexed SQLite rows");
        assert_eq!(recovered.log().size(), 4);
        assert_eq!(recovered.mirror_cosigned_size().expect("cosigned"), 4);
        recovered.checkpoint_wal().expect("wal");
    }

    // 3. Normal startup now succeeds and can issue entry 4!
    let mut reopened = Issuer::open_with_identity_and_hwm(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity,
        Some(hwm_store),
    )
    .expect("normal startup succeeds after resumable tail recovery");
    let logged = reopened
        .issue(
            &Client::v0(),
            "ra-1",
            &issue_req("cr4", "cr4.example.test", now),
            now,
        )
        .expect("issue entry 4");
    assert_eq!(logged.index, 4);
}

#[derive(Debug)]
struct CommitThenTimeoutHwmStore {
    inner: InMemoryHighWaterMarkStore,
    fail_next_advance: std::sync::atomic::AtomicBool,
    fail_next_advance_landmark: std::sync::atomic::AtomicBool,
    fail_next_advance_bundle_sequence: std::sync::atomic::AtomicBool,
}

impl CommitThenTimeoutHwmStore {
    fn new() -> Self {
        Self {
            inner: InMemoryHighWaterMarkStore::new(),
            fail_next_advance: std::sync::atomic::AtomicBool::new(false),
            fail_next_advance_landmark: std::sync::atomic::AtomicBool::new(false),
            fail_next_advance_bundle_sequence: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl HighWaterMarkStore for CommitThenTimeoutHwmStore {
    fn read(
        &self,
        log_origin: &str,
        log_number: u16,
    ) -> Result<Option<arkavo_ca::HighWaterMark>, HwmError> {
        self.inner.read(log_origin, log_number)
    }

    fn acquire_fence(
        &self,
        log_origin: &str,
        log_number: u16,
    ) -> Result<arkavo_ca::HighWaterMark, HwmError> {
        self.inner.acquire_fence(log_origin, log_number)
    }

    fn advance(
        &self,
        expected: &arkavo_ca::HighWaterMark,
        next_size: u64,
        next_root: [u8; 32],
    ) -> Result<arkavo_ca::HighWaterMark, HwmError> {
        let updated = self.inner.advance(expected, next_size, next_root)?;
        if self
            .fail_next_advance
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(HwmError::Backend(
                "simulated helper timeout after commit".to_owned(),
            ));
        }
        Ok(updated)
    }

    fn advance_landmark(
        &self,
        expected: &arkavo_ca::HighWaterMark,
        next_landmark_number: u64,
        next_landmark_tree_size: u64,
    ) -> Result<arkavo_ca::HighWaterMark, HwmError> {
        let updated =
            self.inner
                .advance_landmark(expected, next_landmark_number, next_landmark_tree_size)?;
        if self
            .fail_next_advance_landmark
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(HwmError::Backend(
                "simulated landmark helper timeout after commit".to_owned(),
            ));
        }
        Ok(updated)
    }

    fn advance_bundle_sequence(
        &self,
        expected: &arkavo_ca::HighWaterMark,
        next_bundle_sequence: u64,
    ) -> Result<arkavo_ca::HighWaterMark, HwmError> {
        let updated = self
            .inner
            .advance_bundle_sequence(expected, next_bundle_sequence)?;
        if self
            .fail_next_advance_bundle_sequence
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(HwmError::Backend(
                "simulated bundle sequence helper timeout after commit".to_owned(),
            ));
        }
        Ok(updated)
    }
}

#[test]
fn hwm_post_commit_timeout_recovers_cleanly_on_checkpoint_and_landmark_retries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signer = open_software_signer(dir.path(), "ca.pem", SignerRole::CaCosigner);
    let identity = CaIdentity::documentation_default();
    let flaky = Arc::new(CommitThenTimeoutHwmStore::new());
    let hwm_store: Arc<dyn HighWaterMarkStore> = Arc::clone(&flaky) as Arc<dyn HighWaterMarkStore>;
    let log_dir = dir.path().join("log");
    let db_path = dir.path().join("ca.db");
    let now = now_secs();

    {
        let mut issuer = Issuer::open_with_identity_and_hwm(
            &log_dir,
            signer.as_ref(),
            &db_path,
            identity.clone(),
            Some(Arc::clone(&hwm_store)),
        )
        .expect("open");

        // 1. Checkpoint `advance` commits size=2 in HWM then times out (`Backend`).
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("to0", "to0.example.test", now),
                now,
            )
            .expect("to0");
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("to1", "to1.example.test", now),
                now,
            )
            .expect("to1");
        flaky
            .fail_next_advance
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let cp_err = issuer
            .checkpoint(signer.as_ref())
            .expect_err("simulated post-commit timeout");
        assert!(cp_err.to_string().contains("timeout"));
        assert_eq!(
            flaky
                .read(identity.log_origin(), identity.log_number())
                .expect("read")
                .expect("hwm")
                .size,
            2
        );

        // 2. Another issuance arrives so the next checkpoint targets size=3 > 2.
        //    Own-fence conflict resync verifies local root at size=2 matches HWM and
        //    advances cleanly to size=3 without poisoning!
        issuer
            .issue(
                &Client::v0(),
                "ra-1",
                &issue_req("to2", "to2.example.test", now),
                now,
            )
            .expect("to2");
        let cp3 = issuer
            .checkpoint(signer.as_ref())
            .expect("retry at larger size must resync own fence and succeed");
        assert_eq!(cp3.size, 3);
        assert!(!issuer.log().is_poisoned());

        // 3. Landmark `advance_landmark` commits (1, 2) in HWM then times out (`Backend`).
        issuer.record_mirror_cosigned_size(2).expect("cosigned 2");
        flaky
            .fail_next_advance_landmark
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let lm_err = issuer
            .allocate_landmark(now + 10)
            .expect_err("simulated landmark post-commit timeout");
        assert!(lm_err.to_string().contains("timeout"));
        assert!(log_dir.join("landmarks.intent").exists());

        // 4. Before retry, mirror cosigned size grows from 2 to 3!
        //    Retry MUST reuse the pending (1, 2) landmark verbatim instead of
        //    overwriting `landmarks.intent` with (1, 3), resync own-fence conflict,
        //    and persist landmark 1 at tree_size=2 cleanly!
        issuer.record_mirror_cosigned_size(3).expect("cosigned 3");
        let lm1 = issuer
            .allocate_landmark(now + 20)
            .expect("landmark retry after post-commit timeout must succeed")
            .expect("lm1");
        assert_eq!(lm1.number, 1);
        assert_eq!(lm1.tree_size, 2);
        assert!(!log_dir.join("landmarks.intent").exists());
        assert!(!issuer.log().is_poisoned());

        // 5. Subsequent landmark tick allocates landmark 2 at tree_size=3 cleanly!
        let lm2 = issuer
            .allocate_landmark(now + 30)
            .expect("allocate lm2")
            .expect("lm2");
        assert_eq!(lm2.number, 2);
        assert_eq!(lm2.tree_size, 3);
        issuer.checkpoint_wal().expect("wal");
    }

    // 6. Restart against the same HWM store succeeds with both landmarks intact!
    let reopened = Issuer::open_with_identity_and_hwm(
        &log_dir,
        signer.as_ref(),
        &db_path,
        identity,
        Some(hwm_store),
    )
    .expect("reopen after post-commit timeouts must succeed");
    assert_eq!(reopened.log().landmarks().len(), 2);
    assert_eq!(reopened.log().landmarks()[0].tree_size, 2);
    assert_eq!(reopened.log().landmarks()[1].tree_size, 3);
}

#[test]
fn hwm_post_commit_timeout_recovers_cleanly_on_bundle_sequence_and_checkpoint_interleaving() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signer = open_software_signer(dir.path(), "ca.pem", SignerRole::CaCosigner);
    let identity = CaIdentity::documentation_default();
    let flaky = Arc::new(CommitThenTimeoutHwmStore::new());
    let hwm_store: Arc<dyn HighWaterMarkStore> = Arc::clone(&flaky) as Arc<dyn HighWaterMarkStore>;
    let log_dir = dir.path().join("log");

    {
        let mut log = IssuanceLog::open_with_identity_and_hwm(
            &log_dir,
            signer.as_ref(),
            identity.clone(),
            Some(Arc::clone(&hwm_store)),
        )
        .expect("open log");

        // 1. Bundle sequence `advance_bundle_sequence` commits 500 in HWM then times out (`Backend`).
        flaky
            .fail_next_advance_bundle_sequence
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let err = log
            .advance_bundle_sequence(500)
            .expect_err("simulated bundle sequence timeout");
        assert!(err.to_string().contains("timeout"));
        assert!(!log.is_poisoned());

        // 2. Retry resyncs own-fence conflict and advances strictly past 500 -> 501.
        let seq = log
            .advance_bundle_sequence(400)
            .expect("bundle sequence retry resyncs cleanly")
            .expect("hwm present");
        assert_eq!(seq, 501);
        assert!(!log.is_poisoned());

        // 3. Another bundle_sequence post-commit timeout (502), followed by a checkpoint
        //    before bundle_sequence retries -> checkpoint must resync own fence and preserve 502!
        flaky
            .fail_next_advance_bundle_sequence
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(log.advance_bundle_sequence(502).is_err());
        let entry = MtcLogEntry {
            extensions: Vec::new(),
            body: MtcLogEntryBody::Null,
        };
        let _ = log.append(&entry).expect("append");
        let cp = log
            .checkpoint(signer.as_ref())
            .expect("checkpoint resyncs past timed-out bundle_sequence commit");
        assert_eq!(cp.size, 1);
        assert_eq!(log.high_water_mark().expect("hwm").bundle_sequence, 502);

        // 4. Subsequent bundle sequence advances cleanly to 503.
        let seq2 = log
            .advance_bundle_sequence(1)
            .expect("next bundle sequence after checkpoint")
            .expect("hwm present");
        assert_eq!(seq2, 503);
    }

    // 5. Reopen against the same HWM store preserves both tree size and bundle_sequence.
    let reopened = IssuanceLog::open_with_identity_and_hwm(
        &log_dir,
        signer.as_ref(),
        identity,
        Some(hwm_store),
    )
    .expect("reopen after timeout recovery");
    assert_eq!(reopened.size(), 1);
    assert_eq!(
        reopened.high_water_mark().expect("hwm").bundle_sequence,
        503
    );
}

// Keep unused imports check clean if needed.
#[test]
fn recovered_entry_type_smoke() {
    let _ = std::any::type_name::<(
        IssuanceLog,
        MtcLogEntry,
        MtcLogEntryBody,
        TbsCertificateLogEntry,
    )>();
}
