//! End-to-end integration tests for production-readiness issues #18, #19, #20, and #21:
//! - #18: Non-32473 PEN Trust Anchor IDs, log number != 1, derived origin/aud/routes,
//!   trust bundle, mirror cosign, landmark publication, and `mtc-rustls` verification.
//! - #19: TOML config, `/healthz`, `/readyz` (including mirror lag threshold), `/metrics`,
//!   and graceful `SIGTERM` drain + clean SQLite WAL checkpoint on a live `arkavo-ca` process.
//! - #20: Multiple registered RA clients (`kid`s), cross-RA isolation, zero-downtime key
//!   rotation via overlapping `kid`s, and opt-in private enterprise namespaces (`.corp.internal`)
//!   preserving fail-closed public CAA.
//! - #21: `Pkcs11Signer` (mock HSM session with role enforcement, error/corruption injection,
//!   and `mtc-rustls` verification) and `EnvelopeSealedSigner` (passphrase-PBKDF2, local KEK,
//!   and external command KMS unwrapper).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkavo_ca::caa::{CaaRecord, CaaResolver, MapCaaResolver};
use arkavo_ca::http::{
    CaHttp, CaHttpConfig, CaHttpError, CaaConfig, RaClientRegistration, admin_router,
    public_router, restricted_router,
};
use arkavo_ca::identity::{CaIdentity, IdentityError};
use arkavo_ca::mirror::MirrorClient;
use arkavo_ca::signer::{
    CommandKmsUnwrapper, DEFAULT_PBKDF2_ITERATIONS, EnvelopeSealedSigner, FileKekUnwrapper,
    MockPkcs11Session, Pkcs11Signer, Signer, SignerError, SignerRole, SoftwareSigner,
    require_distinct_spkis, seal_key_with_kms_dek, seal_key_with_passphrase, wrap_dek_with_kek,
    write_envelope_file,
};
use arkavo_ca_api::envelope::{sign_request, sign_request_with_kid};
use arkavo_ca_api::keys::{MlDsaKey, MlDsaLevel, MlDsaPublicKey, pem_decode, write_private_file};
use arkavo_ca_api::pqtls;
use arkavo_ca_api::{
    COSE_SIGN1_MEDIA_TYPE, Identifier, IssuanceState, IssueRequest, IssueResponse, Operation,
    Profile, StatusRequest, StatusResponse, Validation, ValidityHint, verify_landmarks,
};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::{HeaderMap, Request, StatusCode, header};
use mtc::{CaCertificate, LandmarkDocument, SubscriberCertificate};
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

fn csr_b64(names: &[&str]) -> (String, KeyPair) {
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("ml-dsa-65");
    let owned: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    let mut params = CertificateParams::new(owned).expect("params");
    params.distinguished_name = DistinguishedName::new();
    let csr = params.serialize_request(&key).expect("csr");
    (URL_SAFE_NO_PAD.encode(csr.der()), key)
}

fn issue_req(id: &str, domain: &str, method: &str, now: u64) -> (IssueRequest, KeyPair) {
    let (csr, key) = csr_b64(&[domain]);
    (
        IssueRequest {
            request_id: id.to_owned(),
            profile: Profile::MtcTlsServer,
            csr,
            identifiers: vec![Identifier {
                kind: "dns".to_owned(),
                value: domain.to_owned(),
                validation: Validation {
                    method: method.to_owned(),
                    validated_at: now,
                },
            }],
            validity_hint: ValidityHint::default(),
        },
        key,
    )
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
// Parameterized mock mirror for custom CaIdentity E2E testing (#18 + #21)
// ---------------------------------------------------------------------------

struct MockMirrorState {
    identity: CaIdentity,
    mirror_key: MlDsaKey,
    mirror_verifier: SubtreeV1NoteVerifier,
    ca_verifier: SubtreeV1NoteVerifier,
    operator_public: MlDsaPublicKey,
    pending_size: u64,
    pending_note: Option<Vec<u8>>,
    committed_size: u64,
    hashes: Vec<Hash>,
    landmarks_bytes: Vec<u8>,
}

impl HashReader for MockMirrorState {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        let mut out = Vec::with_capacity(indexes.len());
        for &index in indexes {
            let slot = usize::try_from(index).map_err(|_| TlogError::BadMath)?;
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

type SharedMirror = Arc<Mutex<MockMirrorState>>;

fn note_verifier_for(name: &str, public: &MlDsaPublicKey) -> SubtreeV1NoteVerifier {
    let key_name = KeyName::new(name.to_owned()).expect("key name");
    let mut material = Vec::with_capacity(1 + public.raw().len());
    material.push(SignatureType::MlDsa44 as u8);
    material.extend_from_slice(public.raw());
    let id = compute_key_id(&key_name, &material[..1], &material[1..]);
    let encoded = format!("{key_name}+{id:08x}+{}", STANDARD.encode(&material));
    SubtreeV1NoteVerifier::new_from_encoded_key(&encoded).expect("verifier")
}

async fn mock_add_checkpoint(State(state): State<SharedMirror>, body: Bytes) -> Response {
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

async fn mock_add_entries(State(state): State<SharedMirror>, body: Bytes) -> Response {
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
    let Some(pending_note_bytes) = guard.pending_note.clone() else {
        return StatusCode::CONFLICT.into_response();
    };
    let pending_note = Note::from_bytes(&pending_note_bytes).expect("pending note");
    let text = CheckpointText::from_bytes(pending_note.text()).expect("checkpoint text");
    if !cursor.is_empty() {
        let Some((range_start, range_end)) =
            package_ranges(hdr.upload_start, hdr.upload_end).next()
        else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let Ok(pkg) = EntryPackage::read_from(&mut cursor, range_end - range_start) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let mut idx = guard.committed_size;
        for entry in &pkg.entries {
            let fresh = stored_hashes(idx, entry, &*guard).expect("stored hashes");
            guard.hashes.extend(fresh);
            idx += 1;
        }
        let aligned = hdr.upload_start / PACKAGE_ALIGNMENT * PACKAGE_ALIGNMENT;
        let subtree = Subtree::new(aligned, idx).expect("package subtree");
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
    let computed_root = tree_hash(guard.committed_size, &*guard).expect("tree root");
    if computed_root != *text.hash() {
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
    let raw_sig = guard.mirror_key.sign(&msg).expect("sign checkpoint");
    let sig_line = NoteSignature::new(
        mirror_name,
        guard.mirror_verifier.key_id(),
        checkpoint_cosignature(ts, &raw_sig),
    );
    let mut line = sig_line.to_bytes();
    if !line.ends_with(b"\n") {
        line.push(b'\n');
    }
    (StatusCode::OK, line).into_response()
}

async fn mock_sign_subtree(State(state): State<SharedMirror>, body: Bytes) -> Response {
    let Ok(req) = parse_sign_subtree_request(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let guard = state.lock().expect("lock");
    let list = signed_note::VerifierList::new(vec![Box::new(guard.mirror_verifier.clone())]);
    let Ok((verified, unverified)) = req.checkpoint.verify(&list) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if verified.len() != 1 || !unverified.is_empty() {
        return StatusCode::FORBIDDEN.into_response();
    }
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

async fn mock_post_landmarks(
    State(state): State<SharedMirror>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some(COSE_SIGN1_MEDIA_TYPE)
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let mut guard = state.lock().expect("lock");
    let Ok(payload) = verify_landmarks(&body, guard.identity.log_origin(), &guard.operator_public)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(doc) = LandmarkDocument::parse(&payload, now_secs()) else {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    };
    if doc.entries[0].tree_size > guard.committed_size {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    }
    guard.landmarks_bytes = payload;
    StatusCode::OK.into_response()
}

async fn mock_get_landmarks(State(state): State<SharedMirror>) -> Response {
    let guard = state.lock().expect("lock");
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, mtc::LANDMARKS_CONTENT_TYPE)],
        guard.landmarks_bytes.clone(),
    )
        .into_response()
}

fn self_signed_tls_server() -> (String, String, String) {
    let root_key = KeyPair::generate_for(&PKCS_ML_DSA_87).expect("root key");
    let mut root_params = CertificateParams::default();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    root_params
        .distinguished_name
        .push(DnType::CommonName, "test-root");
    let root_cert = root_params.self_signed(&root_key).expect("root cert");
    let root_issuer = RcgenIssuer::new(root_params, root_key);

    let leaf_key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("leaf key");
    let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".into()]).expect("leaf");
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "test-server");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &root_issuer)
        .expect("leaf cert");
    (root_cert.pem(), leaf_cert.pem(), leaf_key.serialize_pem())
}

// ---------------------------------------------------------------------------
// Issue #18 + #21: Non-32473 PEN + PKCS#11 Mock HSM + Envelope-Sealed Signer E2E
// ---------------------------------------------------------------------------

#[tokio::test]
async fn non_32473_pen_with_pkcs11_and_envelope_signers_verifies_with_mtc_rustls() {
    let dir = tempfile::tempdir().expect("tempdir");
    let identity = CaIdentity::new("54321.1001", "54321.1002", 2).expect("custom pen identity");
    assert!(!identity.uses_documentation_pen());

    // CA cosigner backed by MockPkcs11Session (ML-DSA-44, zero key export).
    let pkcs11_session = MockPkcs11Session::generate(MlDsaLevel::L44).expect("mock hsm");
    let pkcs11_signer =
        Pkcs11Signer::from_session(SignerRole::CaCosigner, Box::new(pkcs11_session))
            .expect("pkcs11");
    let debug_cosigner = format!("{pkcs11_signer:?}");
    let cosigner: Arc<dyn Signer> = Arc::new(pkcs11_signer);
    let cosigner_pub = cosigner.public_key().clone();

    // Log operator backed by EnvelopeSealedSigner (passphrase-PBKDF2, zeroized memory).
    let op_raw = MlDsaKey::generate(MlDsaLevel::L87).expect("operator key");
    let op_pub = op_raw.public_key().clone();
    let op_env = seal_key_with_passphrase(
        SignerRole::LogOperator,
        &op_raw,
        b"hsm-ceremony-passphrase",
        100_000,
    )
    .expect("seal");
    let env_path = dir.path().join("operator.sealed.json");
    let pass_path = dir.path().join("operator.pass");
    write_envelope_file(&env_path, &op_env).expect("write env");
    write_private_file(&pass_path, b"hsm-ceremony-passphrase\n").expect("write pass");
    let envelope_signer =
        EnvelopeSealedSigner::open_passphrase_file(SignerRole::LogOperator, &env_path, &pass_path)
            .expect("open envelope signer");
    let debug_operator = format!("{envelope_signer:?}");
    let operator: Arc<dyn Signer> = Arc::new(envelope_signer);
    assert_eq!(operator.public_key(), &op_pub);
    // Debug formatting must never leak key material or passphrases.
    assert!(!debug_cosigner.contains("PRIVATE KEY"));
    assert!(!debug_operator.contains("hsm-ceremony-passphrase"));

    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).expect("mirror");
    let mirror_pub = mirror_key.public_key().clone();
    let ra_key = MlDsaKey::generate(MlDsaLevel::L87).expect("ra");

    // Start PQ-TLS mock mirror bound to custom PEN 54321.1001 / 54321.1002 / log 2.
    let (root_pem, leaf_pem, leaf_key_pem) = self_signed_tls_server();
    let mirror_state: SharedMirror = Arc::new(Mutex::new(MockMirrorState {
        identity: identity.clone(),
        mirror_verifier: note_verifier_for(identity.mirror_cosigner_name(), &mirror_pub),
        ca_verifier: note_verifier_for(identity.ca_cosigner_name(), &cosigner_pub),
        mirror_key,
        operator_public: op_pub.clone(),
        pending_size: 0,
        pending_note: None,
        committed_size: 0,
        hashes: Vec::new(),
        landmarks_bytes: Vec::new(),
    }));
    let mirror_router = Router::new()
        .route("/mtc/mirror/add-checkpoint", post(mock_add_checkpoint))
        .route("/mtc/mirror/add-entries", post(mock_add_entries))
        .route("/mtc/mirror/sign-subtree", post(mock_sign_subtree))
        .route("/mtc/mirror/landmarks", post(mock_post_landmarks))
        .route(
            &identity.canonical_landmarks_path(),
            get(mock_get_landmarks),
        )
        .with_state(Arc::clone(&mirror_state));
    let mirror_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let mirror_addr: SocketAddr = mirror_listener.local_addr().expect("addr");
    let mirror_tls = Arc::new(
        pqtls::server_config(
            pqtls::certs_from_pem(&leaf_pem).expect("certs"),
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                pem_decode(&leaf_key_pem, "PRIVATE KEY").expect("key"),
            )),
            None,
        )
        .expect("server tls"),
    );
    let mirror_task = tokio::spawn(async move {
        let _ = arkavo_ca::http::serve_tls(mirror_listener, mirror_tls, mirror_router, 16).await;
    });
    let mirror_url = format!("https://{mirror_addr}");
    let mirror_client = MirrorClient::new(&mirror_url, Some(&root_pem)).expect("mirror client");

    let ca = CaHttp::open(CaHttpConfig {
        log_dir: dir.path().join("log"),
        database: dir.path().join("ca.db"),
        identity: identity.clone(),
        allow_documentation_pen: false,
        allow_software_signer_in_production: false,
        allow_missing_hwm_in_production: false,
        signer: Arc::clone(&cosigner),
        mirror: mirror_pub.clone(),
        clients: vec![RaClientRegistration::default_for_key(
            ra_key.public_key().clone(),
        )],
        public_origin: "https://127.0.0.1:8443".to_owned(),
        bundle_signer: Some(Arc::clone(&operator)),
        log_prefix_url: Some(format!("{mirror_url}/mtc/ca/54321.1001")),
        ca_validity: None,
        blocked_spkis: Vec::new(),
        max_active_landmarks: None,
        caa: None,
        max_mirror_lag: Some(5),
        hwm_store: None,
        allow_hwm_bootstrap: false,
        mirror_checkpoint: None,
    })
    .expect("open ca");

    // Verify public route uses /mtc/ca/54321.1001/2/landmarks and NOT /mtc/ca/32473.1001/1/landmarks.
    let (old_status, _) = oneshot_req(
        public_router(ca.clone()),
        "GET",
        "/mtc/ca/32473.1001/1/landmarks",
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(old_status, StatusCode::NOT_FOUND);
    let (new_status, _) = oneshot_req(
        public_router(ca.clone()),
        "GET",
        "/mtc/ca/54321.1001/2/landmarks",
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(new_status, StatusCode::OK);

    // Verify COSE aud rejects old 32473 audience and accepts oid/1.3.6.1.4.1.54321.1001.
    let now = now_secs();
    let (req, _csr_key) = issue_req("req-custom-pen", "prod.example.test", "http-01", now);
    let wrong_aud = sign_request(
        &ra_key,
        "ra",
        "oid/1.3.6.1.4.1.32473.1001",
        Operation::Issue,
        &req,
        now,
    )
    .expect("sign wrong aud");
    let (st, _) = oneshot_req(
        restricted_router(ca.clone()),
        "POST",
        "/v1/issue",
        Some(COSE_SIGN1_MEDIA_TYPE),
        wrong_aud,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let right_aud = sign_request(
        &ra_key,
        "ra",
        identity.cose_audience(),
        Operation::Issue,
        &req,
        now,
    )
    .expect("sign right aud");
    let (st, body) = oneshot_req(
        restricted_router(ca.clone()),
        "POST",
        "/v1/issue",
        Some(COSE_SIGN1_MEDIA_TYPE),
        right_aud,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let issued: IssueResponse = serde_json::from_slice(&body).expect("issue resp");
    assert_eq!(issued.log_number, Some(2));
    assert_eq!(issued.index, Some(0));

    // Mirror cosign + landmark allocation + publication.
    ca.publish_with_client(&mirror_client)
        .await
        .expect("mirror publish");
    let allocated = ca
        .allocate_landmark_at(now + 10)
        .await
        .expect("allocate")
        .expect("landmark 1");
    assert_eq!(allocated.number, 1);
    let latest_pub = ca
        .publish_landmarks_with_client(&mirror_client)
        .await
        .expect("publish landmarks");
    assert_eq!(latest_pub, 1);

    // Verify status returns BOTH standalone and landmark-relative MTCs under PEN 54321.1001 log 2.
    let status_body = sign_request(
        &ra_key,
        "ra",
        identity.cose_audience(),
        Operation::IssueStatus,
        &StatusRequest {
            issuance_id: issued.issuance_id.clone(),
        },
        now + 10,
    )
    .expect("sign status");
    let (st, resp_bytes) = oneshot_req(
        restricted_router(ca.clone()),
        "POST",
        "/v1/issue/status",
        Some(COSE_SIGN1_MEDIA_TYPE),
        status_body,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let status_resp: StatusResponse = serde_json::from_slice(&resp_bytes).expect("status resp");
    assert_eq!(status_resp.state, IssuanceState::Issued);
    let standalone_pem = status_resp.certificate_pem.expect("standalone pem");
    let landmark_pem = status_resp.landmark_certificate_pem.expect("landmark pem");

    let standalone_der = pem_decode(&standalone_pem, "CERTIFICATE").expect("standalone der");
    let parsed_cert = SubscriberCertificate::from_der(&standalone_der).expect("parse cert");
    assert_eq!(parsed_cert.log_number, 2);
    assert_eq!(parsed_cert.issuer.dotted(), "54321.1001");
    assert_eq!(
        parsed_cert.proof.signatures[0].cosigner_id.dotted(),
        "54321.1001"
    );
    assert_eq!(
        parsed_cert.proof.signatures[1].cosigner_id.dotted(),
        "54321.1002"
    );

    let landmark_der = pem_decode(&landmark_pem, "CERTIFICATE").expect("landmark der");
    let parsed_lm = SubscriberCertificate::from_der(&landmark_der).expect("parse lm");
    assert_eq!(parsed_lm.log_number, 2);
    assert_eq!(parsed_lm.issuer.dotted(), "54321.1001");
    assert!(parsed_lm.proof.signatures.is_empty());

    // Fetch signed trust bundle & CA cert, verify via mtc-rustls!
    let (st, bundle_cose) = oneshot_req(
        public_router(ca.clone()),
        "GET",
        "/trust/bundle.cose",
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, old_ca_pem_status_bytes) = oneshot_req(
        public_router(ca.clone()),
        "GET",
        "/trust/mtc-ca-1001.pem",
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::NOT_FOUND,
        "non-default CA ID must not expose legacy /trust/mtc-ca-1001.pem"
    );
    let _ = old_ca_pem_status_bytes;
    let (st, ca_pem_bytes) = oneshot_req(
        public_router(ca.clone()),
        "GET",
        "/trust/ca.pem",
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, trust_idx_bytes) =
        oneshot_req(public_router(ca.clone()), "GET", "/trust", None, Vec::new()).await;
    assert_eq!(st, StatusCode::OK);
    let trust_idx: serde_json::Value = serde_json::from_slice(&trust_idx_bytes).expect("trust idx");
    assert_eq!(
        trust_idx["ca_certificate_url"],
        "https://127.0.0.1:8443/trust/ca.pem"
    );
    let ca_cert = CaCertificate::from_der(
        &pem_decode(
            std::str::from_utf8(&ca_pem_bytes).expect("utf8"),
            "CERTIFICATE",
        )
        .expect("pem"),
    )
    .expect("ca cert");
    assert_eq!(ca_cert.id.dotted(), "54321.1001");
    assert_eq!(
        ca_cert.prefix_urls,
        vec![format!("{mirror_url}/mtc/ca/54321.1001")]
    );

    let verifier =
        MtcServerVerifier::from_signed_bundle(&bundle_cose, &op_pub.spki_der(), 1, UnixTime::now())
            .expect("mtc-rustls verifier accepts custom PEN + envelope-signed bundle");
    let cert_der = rustls::pki_types::CertificateDer::from(standalone_der);
    let server_name = rustls::pki_types::ServerName::try_from("prod.example.test").expect("sni");
    rustls::client::danger::ServerCertVerifier::verify_server_cert(
        &verifier,
        &cert_der,
        &[],
        &server_name,
        &[],
        UnixTime::now(),
    )
    .expect("mtc-rustls verifies PKCS#11 cosigned MTC under non-32473 PEN");

    // Also verify /healthz, /readyz, and /metrics on admin_router!
    let (st, health_bytes) = oneshot_req(
        admin_router(ca.clone()),
        "GET",
        "/healthz",
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(String::from_utf8_lossy(&health_bytes).contains("\"ok\""));

    let (st, ready_bytes) =
        oneshot_req(admin_router(ca.clone()), "GET", "/readyz", None, Vec::new()).await;
    assert_eq!(st, StatusCode::OK);
    let ready: serde_json::Value = serde_json::from_slice(&ready_bytes).expect("ready json");
    assert_eq!(ready["ready"], true);
    assert_eq!(ready["log_size"], 1);
    assert_eq!(ready["mirror_cosigned_size"], 1);
    assert_eq!(ready["mirror_lag"], 0);

    let (st, metrics_bytes) = oneshot_req(
        admin_router(ca.clone()),
        "GET",
        "/metrics",
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let metrics_text = String::from_utf8(metrics_bytes).expect("metrics utf8");
    assert!(metrics_text.contains("ca_envelope_rejected_total{reason=\"audience\"} 1"));
    assert!(metrics_text.contains("ca_log_size 1"));
    assert!(metrics_text.contains("ca_mirror_cosigned_size 1"));
    assert!(metrics_text.contains("ca_active_landmarks 1"));
    assert!(metrics_text.contains("ca_latest_landmark 1"));

    mirror_task.abort();
}

// ---------------------------------------------------------------------------
// Issue #20: Multi-RA clients, cross-RA isolation, key rotation, private namespaces
// ---------------------------------------------------------------------------

#[tokio::test]
async fn multi_ra_isolation_key_rotation_and_private_enterprise_namespaces() {
    let dir = tempfile::tempdir().expect("tempdir");
    let identity = CaIdentity::new("54321.1001", "54321.1002", 1).expect("id");

    let cosigner_path = dir.path().join("cosigner.pem");
    MlDsaKey::generate(MlDsaLevel::L44)
        .expect("cosigner")
        .write_pem_file(&cosigner_path)
        .expect("write");
    let signer =
        Arc::new(SoftwareSigner::open(SignerRole::CaCosigner, &cosigner_path).expect("open"));
    let mirror = MlDsaKey::generate(MlDsaLevel::L44)
        .expect("mirror")
        .public_key()
        .clone();

    let ra_east_old = MlDsaKey::generate(MlDsaLevel::L87).expect("ra east old");
    let ra_east_new = MlDsaKey::generate(MlDsaLevel::L87).expect("ra east new");
    let ra_west = MlDsaKey::generate(MlDsaLevel::L87).expect("ra west");

    // Reject duplicate SPKI across RA clients at startup.
    let dup_err = CaHttp::open(CaHttpConfig {
        log_dir: dir.path().join("dup-log"),
        database: dir.path().join("dup.db"),
        identity: identity.clone(),
        allow_documentation_pen: false,
        allow_software_signer_in_production: false,
        allow_missing_hwm_in_production: false,
        signer: Arc::clone(&signer) as Arc<dyn Signer>,
        mirror: mirror.clone(),
        clients: vec![
            RaClientRegistration {
                kid: Some("ra-a".to_owned()),
                public_key: ra_east_old.public_key().clone(),
                profiles: None,
                namespace_suffixes: None,
                allowed_validation_methods: None,
                private_namespace: false,
            },
            RaClientRegistration {
                kid: Some("ra-b".to_owned()),
                public_key: ra_east_old.public_key().clone(),
                profiles: None,
                namespace_suffixes: None,
                allowed_validation_methods: None,
                private_namespace: false,
            },
        ],
        public_origin: "https://127.0.0.1:8443".to_owned(),
        bundle_signer: None,
        log_prefix_url: Some("https://ca.example.internal/mtc/ca/54321.1001".to_owned()),
        ca_validity: None,
        blocked_spkis: Vec::new(),
        max_active_landmarks: None,
        caa: None,
        max_mirror_lag: None,
        hwm_store: None,
        allow_hwm_bootstrap: false,
        mirror_checkpoint: None,
    });
    assert!(dup_err.is_err(), "duplicate RA SPKI must fail closed");

    // Reject documentation PEN 32473 for non-.test private namespace without explicit opt-in.
    let doc_pen_err = CaHttp::open(CaHttpConfig {
        log_dir: dir.path().join("doc-log"),
        database: dir.path().join("doc.db"),
        identity: CaIdentity::documentation_default(),
        allow_documentation_pen: false,
        allow_software_signer_in_production: true,
        allow_missing_hwm_in_production: true,
        signer: Arc::clone(&signer) as Arc<dyn Signer>,
        mirror: mirror.clone(),
        clients: vec![RaClientRegistration {
            kid: Some("ra-priv".to_owned()),
            public_key: ra_east_old.public_key().clone(),
            profiles: None,
            namespace_suffixes: Some(vec![".corp.internal".to_owned()]),
            allowed_validation_methods: None,
            private_namespace: true,
        }],
        public_origin: "https://127.0.0.1:8443".to_owned(),
        bundle_signer: None,
        log_prefix_url: Some("https://ca.example.internal/mtc/ca/54321.1001".to_owned()),
        ca_validity: None,
        blocked_spkis: Vec::new(),
        max_active_landmarks: None,
        caa: None,
        max_mirror_lag: None,
        hwm_store: None,
        allow_hwm_bootstrap: false,
        mirror_checkpoint: None,
    });
    assert!(matches!(
        doc_pen_err,
        Err(CaHttpError::Identity(
            IdentityError::DocumentationPenDisallowed
        ))
    ));

    // Configure CAA resolver permitting ONLY app.arkavo.net, forbidding denied.arkavo.net.
    let map_resolver = MapCaaResolver::new();
    map_resolver.set(
        "app.arkavo.net",
        vec![CaaRecord {
            flags: 0,
            tag: "issue".to_owned(),
            value: b"ca.arkavo.net".to_vec(),
        }],
    );
    map_resolver.set(
        "denied.arkavo.net",
        vec![CaaRecord {
            flags: 0,
            tag: "issue".to_owned(),
            value: b";".to_vec(),
        }],
    );
    let resolver: Arc<dyn CaaResolver> = Arc::new(map_resolver);

    let ca = CaHttp::open(CaHttpConfig {
        log_dir: dir.path().join("log"),
        database: dir.path().join("ca.db"),
        identity: identity.clone(),
        allow_documentation_pen: false,
        allow_software_signer_in_production: true,
        allow_missing_hwm_in_production: true,
        signer: Arc::clone(&signer) as Arc<dyn Signer>,
        mirror,
        clients: vec![
            // Private enterprise RA (old key)
            RaClientRegistration {
                kid: Some("ra-east-2026q1".to_owned()),
                public_key: ra_east_old.public_key().clone(),
                profiles: Some(vec![Profile::MtcTlsServer]),
                namespace_suffixes: Some(vec![".corp.internal".to_owned()]),
                allowed_validation_methods: Some(vec![arkavo_ca::ValidationMethod::Dns01]),
                private_namespace: true,
            },
            // Overlapping rotation key for zero-downtime RA key rotation
            RaClientRegistration {
                kid: Some("ra-east-2026q2".to_owned()),
                public_key: ra_east_new.public_key().clone(),
                profiles: Some(vec![Profile::MtcTlsServer]),
                namespace_suffixes: Some(vec![".corp.internal".to_owned()]),
                allowed_validation_methods: Some(vec![arkavo_ca::ValidationMethod::Dns01]),
                private_namespace: true,
            },
            // Public namespace RA (requires fail-closed RFC 8659 CAA)
            RaClientRegistration {
                kid: Some("ra-west".to_owned()),
                public_key: ra_west.public_key().clone(),
                profiles: Some(vec![Profile::MtcTlsServer]),
                namespace_suffixes: Some(vec![".arkavo.net".to_owned()]),
                allowed_validation_methods: Some(vec![arkavo_ca::ValidationMethod::Http01]),
                private_namespace: false,
            },
        ],
        public_origin: "https://127.0.0.1:8443".to_owned(),
        bundle_signer: None,
        log_prefix_url: Some("https://ca.example.internal/mtc/ca/54321.1001".to_owned()),
        ca_validity: None,
        blocked_spkis: Vec::new(),
        max_active_landmarks: None,
        caa: Some(CaaConfig {
            issuer_domain: "ca.arkavo.net".to_owned(),
            resolver,
        }),
        max_mirror_lag: Some(0),
        hwm_store: None,
        allow_hwm_bootstrap: false,
        mirror_checkpoint: None,
    })
    .expect("open multi-ra ca");

    let now = now_secs();
    let aud = identity.cose_audience();

    // 1. ra-east-2026q1 issues under .corp.internal (private namespace, NO CAA verdict needed!).
    let (east_req, _) = issue_req("shared-req-id", "svc.corp.internal", "dns-01", now);
    let env_east = sign_request_with_kid(
        &ra_east_old,
        "ra-east-2026q1",
        "ra-east",
        aud,
        Operation::Issue,
        &east_req,
        now,
    )
    .expect("sign");
    let (st, body) = oneshot_req(
        restricted_router(ca.clone()),
        "POST",
        "/v1/issue",
        Some(COSE_SIGN1_MEDIA_TYPE),
        env_east,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let east_issued: IssueResponse = serde_json::from_slice(&body).expect("east resp");

    // 2. ra-east-2026q1 cannot use http-01 (scoped to dns-01 only).
    let (bad_dcv, _) = issue_req("bad-dcv", "svc2.corp.internal", "http-01", now);
    let env_bad_dcv = sign_request_with_kid(
        &ra_east_old,
        "ra-east-2026q1",
        "ra-east",
        aud,
        Operation::Issue,
        &bad_dcv,
        now,
    )
    .expect("sign");
    let (st, _) = oneshot_req(
        restricted_router(ca.clone()),
        "POST",
        "/v1/issue",
        Some(COSE_SIGN1_MEDIA_TYPE),
        env_bad_dcv,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. ra-west uses the SAME request_id ("shared-req-id") for app.arkavo.net (isolated per kid!).
    let (west_req, _) = issue_req("shared-req-id", "app.arkavo.net", "http-01", now);
    let env_west = sign_request_with_kid(
        &ra_west,
        "ra-west",
        "ra-west",
        aud,
        Operation::Issue,
        &west_req,
        now,
    )
    .expect("sign");
    let (st, body) = oneshot_req(
        restricted_router(ca.clone()),
        "POST",
        "/v1/issue",
        Some(COSE_SIGN1_MEDIA_TYPE),
        env_west,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let west_issued: IssueResponse = serde_json::from_slice(&body).expect("west resp");
    assert_ne!(east_issued.issuance_id, west_issued.issuance_id);

    // 4. Public CAA still fails closed on ra-west!
    let (denied_req, _) = issue_req("req-caa-deny", "denied.arkavo.net", "http-01", now);
    let env_denied = sign_request_with_kid(
        &ra_west,
        "ra-west",
        "ra-west",
        aud,
        Operation::Issue,
        &denied_req,
        now,
    )
    .expect("sign");
    let (st, body) = oneshot_req(
        restricted_router(ca.clone()),
        "POST",
        "/v1/issue",
        Some(COSE_SIGN1_MEDIA_TYPE),
        env_denied,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("caa-forbidden"));

    // 5. Cross-RA status query fails closed with 404 Not Found.
    let cross_status = sign_request_with_kid(
        &ra_west,
        "ra-west",
        "ra-west",
        aud,
        Operation::IssueStatus,
        &StatusRequest {
            issuance_id: east_issued.issuance_id.clone(),
        },
        now,
    )
    .expect("sign");
    let (st, _) = oneshot_req(
        restricted_router(ca.clone()),
        "POST",
        "/v1/issue/status",
        Some(COSE_SIGN1_MEDIA_TYPE),
        cross_status,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 6. Zero-downtime rotation: ra-east-2026q2 issues while ra-east-2026q1 can still read its status.
    let (rot_req, _) = issue_req("rot-req", "api.corp.internal", "dns-01", now);
    let env_rot = sign_request_with_kid(
        &ra_east_new,
        "ra-east-2026q2",
        "ra-east",
        aud,
        Operation::Issue,
        &rot_req,
        now,
    )
    .expect("sign");
    let (st, _) = oneshot_req(
        restricted_router(ca.clone()),
        "POST",
        "/v1/issue",
        Some(COSE_SIGN1_MEDIA_TYPE),
        env_rot,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);

    let own_status = sign_request_with_kid(
        &ra_east_old,
        "ra-east-2026q1",
        "ra-east",
        aud,
        Operation::IssueStatus,
        &StatusRequest {
            issuance_id: east_issued.issuance_id,
        },
        now,
    )
    .expect("sign");
    let (st, _) = oneshot_req(
        restricted_router(ca.clone()),
        "POST",
        "/v1/issue/status",
        Some(COSE_SIGN1_MEDIA_TYPE),
        own_status,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 7. Because max_mirror_lag = 0 and 3 entries are un-mirrored, /readyz returns 503!
    let (st, ready_bytes) =
        oneshot_req(admin_router(ca.clone()), "GET", "/readyz", None, Vec::new()).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    let ready: serde_json::Value = serde_json::from_slice(&ready_bytes).expect("ready");
    assert_eq!(ready["ready"], false);
    assert_eq!(ready["reason"], "mirror-lag-exceeded");
    assert_eq!(ready["mirror_lag"], 3);

    // Check policy rejection counters in /metrics.
    let (st, metrics_bytes) =
        oneshot_req(admin_router(ca), "GET", "/metrics", None, Vec::new()).await;
    assert_eq!(st, StatusCode::OK);
    let metrics = String::from_utf8(metrics_bytes).expect("metrics");
    assert!(metrics.contains("ca_policy_rejected_total{reason=\"caa-forbidden\"} 1"));
    assert!(metrics.contains("ca_policy_rejected_total{reason=\"validation-stale\"} 1"));
}

// ---------------------------------------------------------------------------
// Issue #21: Signer backend unit/integration security invariants
// ---------------------------------------------------------------------------

#[test]
fn pkcs11_and_envelope_signers_enforce_roles_errors_and_distinct_spkis() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. PKCS#11 role enforcement: ML-DSA-87 token key rejected for CaCosigner (ML-DSA-44).
    let wrong_level = MockPkcs11Session::generate(MlDsaLevel::L87).expect("mock");
    let err = Pkcs11Signer::from_session(SignerRole::CaCosigner, Box::new(wrong_level))
        .expect_err("wrong level");
    assert!(matches!(
        err,
        SignerError::Level {
            role: SignerRole::CaCosigner,
            expected: MlDsaLevel::L44,
            actual: MlDsaLevel::L87
        }
    ));

    // 2. PKCS#11 fail-closed on HSM error, truncated signature, and corrupted signature.
    let session = Arc::new(MockPkcs11Session::generate(MlDsaLevel::L44).expect("mock"));
    struct SharedMock(Arc<MockPkcs11Session>);
    impl arkavo_ca::Pkcs11Session for SharedMock {
        fn public_key(&self) -> &MlDsaPublicKey {
            self.0.public_key()
        }
        fn sign_pure_ml_dsa(&self, msg: &[u8]) -> Result<Vec<u8>, SignerError> {
            self.0.sign_pure_ml_dsa(msg)
        }
    }
    let pkcs11 = Pkcs11Signer::from_session(
        SignerRole::CaCosigner,
        Box::new(SharedMock(Arc::clone(&session))),
    )
    .expect("open");
    let ok_sig = pkcs11.sign(b"hello").expect("sign");
    pkcs11
        .public_key()
        .verify(b"hello", &ok_sig)
        .expect("verify");

    session.set_fail_sign(true);
    assert!(matches!(
        pkcs11.sign(b"hello"),
        Err(SignerError::Backend(_))
    ));
    session.set_fail_sign(false);

    session.set_truncate_sig(true);
    assert!(matches!(
        pkcs11.sign(b"hello"),
        Err(SignerError::SignatureLength)
    ));
    session.set_truncate_sig(false);

    session.set_corrupt_sig(true);
    assert!(matches!(
        pkcs11.sign(b"hello"),
        Err(SignerError::Backend(_))
    ));
    session.set_corrupt_sig(false);

    // 3. Envelope-sealed key with FileKekUnwrapper + role-swap / tamper / wrong-KEK refusals.
    let key44 = MlDsaKey::generate(MlDsaLevel::L44).expect("l44");
    let kek = [0x42u8; 32];
    let dek = [0x99u8; 32];
    let wrapped_dek =
        wrap_dek_with_kek(&kek, "arn:aws:kms:us-east-1:0000:key/test", &dek).expect("wrap");
    let env = seal_key_with_kms_dek(
        SignerRole::CaCosigner,
        &key44,
        "local-kek",
        "arn:aws:kms:us-east-1:0000:key/test",
        &dek,
        &wrapped_dek,
    )
    .expect("seal");
    let env_path = dir.path().join("ca.kms.json");
    let kek_path = dir.path().join("kek.bin");
    write_envelope_file(&env_path, &env).expect("write env");
    write_private_file(&kek_path, &kek).expect("write kek");

    let unwrapper = FileKekUnwrapper::new(kek_path);
    let sealed_signer =
        EnvelopeSealedSigner::open_with_unwrapper(SignerRole::CaCosigner, &env_path, &unwrapper)
            .expect("unseal");
    let sig = sealed_signer.sign(b"kms-sealed").expect("sign");
    sealed_signer
        .public_key()
        .verify(b"kms-sealed", &sig)
        .expect("verify");

    // Wrong role fails closed.
    assert!(
        EnvelopeSealedSigner::open_with_unwrapper(SignerRole::LogOperator, &env_path, &unwrapper)
            .is_err()
    );
    // Wrong KEK fails closed.
    let bad_kek_path = dir.path().join("bad-kek.bin");
    write_private_file(&bad_kek_path, &[0x11u8; 32]).expect("write bad kek");
    let bad_unwrapper = FileKekUnwrapper::new(bad_kek_path);
    assert!(
        EnvelopeSealedSigner::open_with_unwrapper(
            SignerRole::CaCosigner,
            &env_path,
            &bad_unwrapper
        )
        .is_err()
    );
    // Wrong passphrase fails closed.
    let pass_env = seal_key_with_passphrase(
        SignerRole::CaCosigner,
        &key44,
        b"correct-horse",
        DEFAULT_PBKDF2_ITERATIONS.min(100_000),
    )
    .expect("seal pass");
    assert!(
        EnvelopeSealedSigner::from_envelope_with_passphrase(
            SignerRole::CaCosigner,
            &pass_env,
            b"wrong-horse"
        )
        .is_err()
    );

    // 4. CommandKmsUnwrapper end-to-end (invokes a tiny sh helper returning base64 DEK).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.path().join("mock-kms.sh");
        let dek_b64 = STANDARD.encode(dek);
        std::fs::write(
            &script,
            format!("#!/bin/sh\ncat >/dev/null\necho '{dek_b64}'\n"),
        )
        .expect("write sh");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o500)).expect("chmod");
        let cmd_unwrapper =
            CommandKmsUnwrapper::new(script, Vec::new(), true).with_allow_self_owned_for_tests();
        let cmd_signer = EnvelopeSealedSigner::open_with_unwrapper(
            SignerRole::CaCosigner,
            &env_path,
            &cmd_unwrapper,
        )
        .expect("command kms unwrap");
        assert_eq!(cmd_signer.public_key(), key44.public_key());
    }

    // 5. Startup pairwise SPKI distinctness works across hardware + envelope + software signers.
    let sw_path = dir.path().join("op.pem");
    MlDsaKey::generate(MlDsaLevel::L87)
        .expect("l87")
        .write_pem_file(&sw_path)
        .expect("write");
    let sw = SoftwareSigner::open(SignerRole::LogOperator, &sw_path).expect("sw");
    let pkcs11_spki = pkcs11.public_key().spki_der();
    let sealed_spki = sealed_signer.public_key().spki_der();
    let sw_spki = sw.public_key().spki_der();
    require_distinct_spkis([
        ("pkcs11-ca", pkcs11_spki.as_slice()),
        ("envelope-ca", sealed_spki.as_slice()),
        ("software-op", sw_spki.as_slice()),
    ])
    .expect("all distinct");
}

// ---------------------------------------------------------------------------
// Issue #19: Live arkavo-ca binary with --config, --admin-listen, and SIGTERM drain
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[tokio::test]
async fn live_ca_toml_config_admin_endpoints_and_graceful_sigterm_wal_flush() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().expect("tempdir");
    let (server_root_pem, restricted_cert_pem, restricted_key_pem) = self_signed_tls_server();
    let (_server_root2, public_cert_pem, public_key_pem) = self_signed_tls_server();
    let (client_root_pem, _, _) = self_signed_tls_server();

    let cosigner_key = MlDsaKey::generate(MlDsaLevel::L44).expect("cosigner");
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).expect("mirror");
    let ra_key = MlDsaKey::generate(MlDsaLevel::L87).expect("ra");

    let cosigner_path = dir.path().join("cosigner.pem");
    cosigner_key.write_pem_file(&cosigner_path).expect("write");
    let mirror_spki_path = dir.path().join("mirror.spki.pem");
    std::fs::write(
        &mirror_spki_path,
        arkavo_ca_api::keys::pem_encode("PUBLIC KEY", &mirror_key.public_key().spki_der()),
    )
    .expect("write");
    let ra_spki_path = dir.path().join("ra.spki.pem");
    std::fs::write(
        &ra_spki_path,
        arkavo_ca_api::keys::pem_encode("PUBLIC KEY", &ra_key.public_key().spki_der()),
    )
    .expect("write");

    let restricted_cert = dir.path().join("restricted.pem");
    let restricted_key = dir.path().join("restricted.key");
    let public_cert = dir.path().join("public.pem");
    let public_key = dir.path().join("public.key");
    let client_root = dir.path().join("client-root.pem");
    let _ = server_root_pem;
    std::fs::write(&restricted_cert, restricted_cert_pem).expect("write");
    write_private_file(&restricted_key, restricted_key_pem.as_bytes()).expect("write");
    std::fs::write(&public_cert, public_cert_pem).expect("write");
    write_private_file(&public_key, public_key_pem.as_bytes()).expect("write");
    std::fs::write(&client_root, client_root_pem).expect("write");

    // Pick free ephemeral ports.
    let pick_port = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };
    let restricted_port = pick_port();
    let public_port = pick_port();
    let admin_port = pick_port();

    let log_dir = dir.path().join("log");
    let sqlite_path = dir.path().join("index.sqlite");
    let config_path = dir.path().join("ca.toml");
    let toml_text = format!(
        r#"
log_dir = "{log_dir}"
sqlite = "{sqlite}"
ca_trust_anchor_id = "54321.1001"
mirror_trust_anchor_id = "54321.1002"
log_number = 1
log_prefix = "https://ca.corp.internal/mtc/ca/54321.1001"
allow_software_signer_in_production = true
allow_missing_hwm_in_production = true
ca_cosigner = "{cosigner}"
mirror_spki = "{mirror_spki}"
restricted_listen = "127.0.0.1:{restricted_port}"
public_listen = "127.0.0.1:{public_port}"
admin_listen = "127.0.0.1:{admin_port}"
restricted_cert = "{restricted_cert}"
restricted_key = "{restricted_key}"
public_cert = "{public_cert}"
public_key = "{public_key}"
client_auth_root = "{client_root}"
shutdown_timeout_secs = 5

[[ra_clients]]
kid = "ra-prod-1"
spki = "{ra_spki}"
namespace_suffixes = [".corp.test"]
"#,
        log_dir = log_dir.display(),
        sqlite = sqlite_path.display(),
        cosigner = cosigner_path.display(),
        mirror_spki = mirror_spki_path.display(),
        restricted_cert = restricted_cert.display(),
        restricted_key = restricted_key.display(),
        public_cert = public_cert.display(),
        public_key = public_key.display(),
        client_root = client_root.display(),
        ra_spki = ra_spki_path.display(),
    );
    // The same CA outside `.test` refuses a config file that its own user can change,
    // whether the namespace comes from the file or the command line. The mode is checked
    // too, so this also holds for root.
    let refused = |text: Option<&str>, args: &[&str]| {
        use std::os::unix::fs::PermissionsExt;
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_arkavo-ca"));
        if let Some(text) = text {
            let path = dir.path().join("refused.toml");
            std::fs::write(&path, text).expect("write toml");
            command.arg("--config").arg(&path);
        }
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o775))
            .expect("chmod");
        let mut child = command
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn arkavo-ca");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while child.try_wait().expect("wait").is_none() {
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let out = child.wait_with_output().expect("output");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let production = toml_text.replace("[\".corp.test\"]", "[\".corp.internal\"]");
    let stderr = refused(
        Some(&format!("{production}private_namespace = true\n")),
        &[],
    );
    assert!(stderr.contains("parent directory must not be"), "{stderr}");
    let without_clients = toml_text.split("[[ra_clients]]").next().expect("settings");
    let stderr = refused(
        Some(&format!(
            "{without_clients}ra_client_spki = \"{}\"\n",
            ra_spki_path.display()
        )),
        &[
            "--ra-namespace-suffix",
            ".corp.internal",
            "--allow-private-namespace",
        ],
    );
    assert!(
        stderr.contains("must not be able to change the config file"),
        "{stderr}"
    );
    // So are the keys and roots it trusts, even without a config file.
    let production_args = [
        ("--log-dir", log_dir.as_path()),
        ("--sqlite", &sqlite_path),
        ("--ca-cosigner", &cosigner_path),
        ("--mirror-spki", &mirror_spki_path),
        ("--ra-client-spki", &ra_spki_path),
        ("--client-auth-root", &client_root),
        ("--restricted-cert", &restricted_cert),
        ("--restricted-key", &restricted_key),
        ("--public-cert", &public_cert),
        ("--public-key", &public_key),
    ];
    let mut args: Vec<&str> = production_args
        .iter()
        .flat_map(|(flag, path)| [*flag, path.to_str().expect("path")])
        .collect();
    args.extend([
        "--ca-trust-anchor-id",
        "54321.1001",
        "--mirror-trust-anchor-id",
        "54321.1002",
        "--log-prefix",
        "https://ca.corp.internal/mtc/ca/54321.1001",
        "--allow-software-signer-in-production",
        "--allow-missing-hwm-in-production",
        "--ra-namespace-suffix",
        ".corp.internal",
        "--allow-private-namespace",
    ]);
    let stderr = refused(None, &args);
    assert!(
        stderr.contains("must not be able to change the RA client keys"),
        "{stderr}"
    );
    std::fs::write(&config_path, toml_text).expect("write toml");

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_arkavo-ca"))
        .arg("--config")
        .arg(&config_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn arkavo-ca");

    // Wait for admin listener to come up.
    let admin_addr = format!("127.0.0.1:{admin_port}");
    let mut ready = false;
    for _ in 0..50 {
        if let Ok(mut stream) = tokio::net::TcpStream::connect(&admin_addr).await {
            stream
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .await
                .expect("write");
            let mut resp = String::new();
            stream.read_to_string(&mut resp).await.expect("read");
            if resp.contains("200 OK") && resp.contains("\"ok\"") {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "admin /healthz did not become ready");

    // Check /readyz and /metrics over live HTTP.
    for (path, needle) in [("/readyz", "\"ready\":true"), ("/metrics", "ca_log_size 0")] {
        let mut stream = tokio::net::TcpStream::connect(&admin_addr)
            .await
            .expect("connect");
        stream
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .expect("write");
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.expect("read");
        assert!(resp.contains("200 OK"), "{path}: {resp}");
        assert!(resp.contains(needle), "{path}: {resp}");
    }

    // Send SIGTERM via `/bin/kill -TERM <pid>` (workspace forbids unsafe code).
    let pid = child.id().to_string();
    let kill_status = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success());

    let exit_status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .expect("join")
        .expect("wait");
    assert!(
        exit_status.success(),
        "arkavo-ca must exit 0 on SIGTERM, got {exit_status:?}"
    );

    // Verify SQLite WAL was cleanly truncated and log + DB reopen with zero divergence!
    let wal_path = dir.path().join("index.sqlite-wal");
    if wal_path.exists() {
        let wal_len = std::fs::metadata(&wal_path).expect("wal meta").len();
        assert_eq!(
            wal_len, 0,
            "SQLite WAL should be checkpointed and truncated"
        );
    }
    let reopened_signer = SoftwareSigner::open(SignerRole::CaCosigner, &cosigner_path).expect("sw");
    let reopened = arkavo_ca::Issuer::open_with_identity(
        &log_dir,
        &reopened_signer,
        &sqlite_path,
        CaIdentity::new("54321.1001", "54321.1002", 1).expect("id"),
    )
    .expect("reopen after graceful SIGTERM");
    assert_eq!(reopened.log().size(), 0);
}

#[test]
fn missing_log_prefix_is_refused_for_non_doc_pen_or_non_test_namespace() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cosigner_path = dir.path().join("cosigner.pem");
    MlDsaKey::generate(MlDsaLevel::L44)
        .expect("cosigner")
        .write_pem_file(&cosigner_path)
        .expect("write");
    let signer: Arc<dyn Signer> =
        Arc::new(SoftwareSigner::open(SignerRole::CaCosigner, &cosigner_path).expect("open"));
    let mirror = MlDsaKey::generate(MlDsaLevel::L44)
        .expect("mirror")
        .public_key()
        .clone();
    let ra = MlDsaKey::generate(MlDsaLevel::L87)
        .expect("ra")
        .public_key()
        .clone();

    // Non-32473 PEN without explicit log_prefix_url must fail closed even on .test.
    let err = CaHttp::open(CaHttpConfig {
        log_dir: dir.path().join("log-non-doc"),
        database: dir.path().join("non-doc.db"),
        identity: CaIdentity::new("54321.1001", "54321.1002", 1).expect("id"),
        allow_documentation_pen: false,
        allow_software_signer_in_production: false,
        allow_missing_hwm_in_production: false,
        signer: Arc::clone(&signer),
        mirror: mirror.clone(),
        clients: vec![RaClientRegistration::default_for_key(ra.clone())],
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
    });
    assert!(matches!(err, Err(CaHttpError::Config(_))));

    // Non-.test private namespace with doc PEN opt-in still refuses omitted log_prefix_url.
    let err = CaHttp::open(CaHttpConfig {
        log_dir: dir.path().join("log-priv"),
        database: dir.path().join("priv.db"),
        identity: CaIdentity::documentation_default(),
        allow_documentation_pen: true,
        allow_software_signer_in_production: true,
        allow_missing_hwm_in_production: true,
        signer,
        mirror,
        clients: vec![RaClientRegistration {
            kid: Some("ra-priv".to_owned()),
            public_key: ra,
            profiles: None,
            namespace_suffixes: Some(vec![".corp.internal".to_owned()]),
            allowed_validation_methods: None,
            private_namespace: true,
        }],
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
    });
    assert!(matches!(err, Err(CaHttpError::Config(_))));
}

#[cfg(unix)]
#[tokio::test]
async fn live_ca_sigterm_cancels_stalled_mirror_request_within_bounded_timeout() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().expect("tempdir");
    let (mirror_root_pem, mirror_leaf_pem, mirror_leaf_key_pem) = self_signed_tls_server();
    let (restricted_root_pem, restricted_cert_pem, restricted_key_pem) = self_signed_tls_server();
    let (_r2, public_cert_pem, public_key_pem) = self_signed_tls_server();

    // Create a client-auth root + client leaf so we can submit a real PQ-mTLS POST /v1/issue.
    let client_root_key = KeyPair::generate_for(&PKCS_ML_DSA_87).expect("client root key");
    let mut client_root_params = CertificateParams::default();
    client_root_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    client_root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    client_root_params
        .distinguished_name
        .push(DnType::CommonName, "test-client-root");
    let client_root_cert = client_root_params
        .self_signed(&client_root_key)
        .expect("client root cert");
    let client_root_pem = client_root_cert.pem();
    let client_root_issuer = RcgenIssuer::new(client_root_params, client_root_key);
    let client_leaf_key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("client leaf key");
    let mut client_leaf_params = CertificateParams::default();
    client_leaf_params.is_ca = IsCa::NoCa;
    client_leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    client_leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    client_leaf_params
        .distinguished_name
        .push(DnType::CommonName, "test-ra-client");
    let client_leaf_cert = client_leaf_params
        .signed_by(&client_leaf_key, &client_root_issuer)
        .expect("client leaf cert");
    let client_leaf_pem = client_leaf_cert.pem();
    let client_leaf_key_pem = client_leaf_key.serialize_pem();

    // Start a deliberately stalling HTTPS mirror: accepts requests and hangs for 60 seconds.
    let stall_hit = Arc::new(tokio::sync::Notify::new());
    let stall_reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stall_hit_clone = Arc::clone(&stall_hit);
    let stall_reached_clone = Arc::clone(&stall_reached);
    let stalled_router = Router::new().fallback(move || {
        let notify = Arc::clone(&stall_hit_clone);
        let reached = Arc::clone(&stall_reached_clone);
        async move {
            reached.store(true, std::sync::atomic::Ordering::SeqCst);
            notify.notify_waiters();
            tokio::time::sleep(Duration::from_secs(60)).await;
            StatusCode::OK
        }
    });
    let mirror_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let mirror_addr = mirror_listener.local_addr().expect("addr");
    let mirror_tls = Arc::new(
        pqtls::server_config(
            pqtls::certs_from_pem(&mirror_leaf_pem).expect("certs"),
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                pem_decode(&mirror_leaf_key_pem, "PRIVATE KEY").expect("key"),
            )),
            None,
        )
        .expect("mirror tls"),
    );
    let mirror_task = tokio::spawn(async move {
        let _ = arkavo_ca::http::serve_tls(mirror_listener, mirror_tls, stalled_router, 16).await;
    });

    let cosigner_key = MlDsaKey::generate(MlDsaLevel::L44).expect("cosigner");
    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).expect("mirror");
    let ra_key = MlDsaKey::generate(MlDsaLevel::L87).expect("ra");

    let cosigner_path = dir.path().join("cosigner.pem");
    cosigner_key.write_pem_file(&cosigner_path).expect("write");
    let mirror_spki_path = dir.path().join("mirror.spki.pem");
    std::fs::write(
        &mirror_spki_path,
        arkavo_ca_api::keys::pem_encode("PUBLIC KEY", &mirror_key.public_key().spki_der()),
    )
    .expect("write");
    let ra_spki_path = dir.path().join("ra.spki.pem");
    std::fs::write(
        &ra_spki_path,
        arkavo_ca_api::keys::pem_encode("PUBLIC KEY", &ra_key.public_key().spki_der()),
    )
    .expect("write");

    let restricted_cert = dir.path().join("restricted.pem");
    let restricted_key = dir.path().join("restricted.key");
    let public_cert = dir.path().join("public.pem");
    let public_key = dir.path().join("public.key");
    let client_root = dir.path().join("client-root.pem");
    let mirror_root = dir.path().join("mirror-root.pem");
    std::fs::write(&restricted_cert, restricted_cert_pem).expect("write");
    write_private_file(&restricted_key, restricted_key_pem.as_bytes()).expect("write");
    std::fs::write(&public_cert, public_cert_pem).expect("write");
    write_private_file(&public_key, public_key_pem.as_bytes()).expect("write");
    std::fs::write(&client_root, client_root_pem).expect("write");
    std::fs::write(&mirror_root, mirror_root_pem).expect("write");

    let pick_port = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };
    let restricted_port = pick_port();
    let public_port = pick_port();
    let admin_port = pick_port();

    let log_dir = dir.path().join("log");
    let sqlite_path = dir.path().join("index.sqlite");
    let config_path = dir.path().join("ca.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
log_dir = "{log_dir}"
sqlite = "{sqlite}"
ca_trust_anchor_id = "54321.1001"
mirror_trust_anchor_id = "54321.1002"
log_number = 1
log_prefix = "https://ca.corp.internal/mtc/ca/54321.1001"
allow_software_signer_in_production = true
allow_missing_hwm_in_production = true
ca_cosigner = "{cosigner}"
mirror_spki = "{mirror_spki}"
mirror_url = "https://{mirror_addr}"
mirror_root = "{mirror_root}"
restricted_listen = "127.0.0.1:{restricted_port}"
public_listen = "127.0.0.1:{public_port}"
admin_listen = "127.0.0.1:{admin_port}"
restricted_cert = "{restricted_cert}"
restricted_key = "{restricted_key}"
public_cert = "{public_cert}"
public_key = "{public_key}"
client_auth_root = "{client_root}"
shutdown_timeout_secs = 3

[[ra_clients]]
kid = "ra-stall"
spki = "{ra_spki}"
namespace_suffixes = [".corp.test"]
"#,
            log_dir = log_dir.display(),
            sqlite = sqlite_path.display(),
            cosigner = cosigner_path.display(),
            mirror_spki = mirror_spki_path.display(),
            mirror_root = mirror_root.display(),
            restricted_cert = restricted_cert.display(),
            restricted_key = restricted_key.display(),
            public_cert = public_cert.display(),
            public_key = public_key.display(),
            client_root = client_root.display(),
            ra_spki = ra_spki_path.display(),
        ),
    )
    .expect("write toml");

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_arkavo-ca"))
        .arg("--config")
        .arg(&config_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn arkavo-ca");

    // Wait for admin listener to be ready AND mirror loop to enter the stalled request.
    let admin_addr = format!("127.0.0.1:{admin_port}");
    let mut ready = false;
    for _ in 0..50 {
        if let Ok(mut stream) = tokio::net::TcpStream::connect(&admin_addr).await {
            stream
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .await
                .expect("write");
            let mut resp = String::new();
            stream.read_to_string(&mut resp).await.expect("read");
            if resp.contains("200 OK") {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "admin listener did not come up");

    // Issue one real certificate over PQ-mTLS so the log becomes non-empty and the mirror
    // publisher actively enters an in-flight HTTPS request against the 60s stalled mirror.
    let roots = pqtls::root_store(&pqtls::certs_from_pem(&restricted_root_pem).expect("roots"))
        .expect("root store");
    let client_chain = pqtls::certs_from_pem(&client_leaf_pem).expect("client cert");
    let client_key =
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            pem_decode(&client_leaf_key_pem, "PRIVATE KEY").expect("client key"),
        ));
    let tls_cfg = Arc::new(
        pqtls::client_config(roots, Some((client_chain, client_key))).expect("client tls"),
    );
    let now = now_secs();
    let (req_body, _) = issue_req("stall-test-1", "svc.corp.test", "dns-01", now);
    let cose = sign_request_with_kid(
        &ra_key,
        "ra-stall",
        "ra-stall",
        "oid/1.3.6.1.4.1.54321.1001",
        Operation::Issue,
        &req_body,
        now,
    )
    .expect("sign cose");
    let tcp = tokio::net::TcpStream::connect(format!("127.0.0.1:{restricted_port}"))
        .await
        .expect("tcp");
    let mut tls = tokio_rustls::TlsConnector::from(tls_cfg)
        .connect(
            rustls::pki_types::ServerName::try_from("127.0.0.1").expect("sni"),
            tcp,
        )
        .await
        .expect("pq-mtls");
    let hdr = format!(
        "POST /v1/issue HTTP/1.1\r\nHost: 127.0.0.1:{restricted_port}\r\nContent-Type: {COSE_SIGN1_MEDIA_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        cose.len()
    );
    tls.write_all(hdr.as_bytes()).await.expect("write hdr");
    tls.write_all(&cose).await.expect("write body");
    tls.flush().await.expect("flush");
    let mut raw_resp = Vec::new();
    tls.read_to_end(&mut raw_resp).await.expect("read resp");
    assert!(
        String::from_utf8_lossy(&raw_resp).contains("202 Accepted"),
        "issue failed: {}",
        String::from_utf8_lossy(&raw_resp)
    );

    // Assert the mirror publisher actually reached and blocked on the stalled mock mirror!
    if !stall_reached.load(std::sync::atomic::Ordering::SeqCst) {
        tokio::time::timeout(Duration::from_secs(5), stall_hit.notified())
            .await
            .expect("mirror publisher must reach stalled mirror before SIGTERM");
    }
    assert!(
        stall_reached.load(std::sync::atomic::Ordering::SeqCst),
        "stalled mirror handler must have been entered"
    );

    let started_shutdown = std::time::Instant::now();
    let pid = child.id().to_string();
    let kill_status = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("SIGTERM");
    assert!(kill_status.success());

    let exit_status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .expect("join")
        .expect("wait");
    let elapsed = started_shutdown.elapsed();
    assert!(
        exit_status.success(),
        "arkavo-ca must exit 0 even with a stalled mirror, got {exit_status:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "graceful SIGTERM drain took {elapsed:?}, exceeding bounded shutdown"
    );

    let wal_path = dir.path().join("index.sqlite-wal");
    if wal_path.exists() {
        assert_eq!(std::fs::metadata(&wal_path).expect("meta").len(), 0);
    }
    mirror_task.abort();
}

fn self_signed_tls_client(cn: &str) -> (String, String, String) {
    let root_key = KeyPair::generate_for(&PKCS_ML_DSA_87).expect("client root key");
    let mut root_params = CertificateParams::default();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    root_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    root_params
        .distinguished_name
        .push(DnType::CommonName, format!("{cn}-root"));
    let root_cert = root_params.self_signed(&root_key).expect("root cert");
    let root_issuer = RcgenIssuer::new(root_params, root_key);

    let leaf_key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("client leaf key");
    let mut leaf_params = CertificateParams::default();
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    leaf_params.distinguished_name.push(DnType::CommonName, cn);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &root_issuer)
        .expect("client leaf cert");
    (root_cert.pem(), leaf_cert.pem(), leaf_key.serialize_pem())
}

#[tokio::test]
async fn ca_to_mirror_mtls_enforces_dedicated_client_auth_root_and_rejects_wrong_roots() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().expect("tempdir");
    let (mirror_root_pem, mirror_leaf_pem, mirror_leaf_key_pem) = self_signed_tls_server();
    let (_, restricted_leaf_pem, restricted_leaf_key_pem) = self_signed_tls_server();
    let (ra_client_root_pem, ra_client_leaf_pem, ra_client_leaf_key_pem) =
        self_signed_tls_client("ra-client");
    let (mirror_client_root_pem, mirror_client_leaf_pem, mirror_client_leaf_key_pem) =
        self_signed_tls_client("ca-mirror-client");

    // Start a PQ-mTLS mirror server that accepts ONLY clients signed by mirror_client_root_pem.
    let mirror_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let mirror_addr = mirror_listener.local_addr().expect("addr");
    let mirror_chain = pqtls::certs_from_pem(&mirror_leaf_pem).expect("mirror cert");
    let mirror_key =
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            pem_decode(&mirror_leaf_key_pem, "PRIVATE KEY").expect("mirror key"),
        ));
    let mirror_client_roots = pqtls::root_store(
        &pqtls::certs_from_pem(&mirror_client_root_pem).expect("mirror client root"),
    )
    .expect("mirror client root store");
    let mirror_tls = Arc::new(
        pqtls::server_config(mirror_chain, mirror_key, Some(mirror_client_roots))
            .expect("mirror mTLS server config"),
    );

    let landmarks_received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let landmarks_hit = Arc::new(tokio::sync::Notify::new());
    let landmarks_received_srv = Arc::clone(&landmarks_received);
    let landmarks_hit_srv = Arc::clone(&landmarks_hit);

    let mirror_task = tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(mirror_tls);
        loop {
            let Ok((tcp, _)) = mirror_listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let received = Arc::clone(&landmarks_received_srv);
            let notify = Arc::clone(&landmarks_hit_srv);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = vec![0u8; 8192];
                let Ok(n) = tls.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("POST /mtc/mirror/landmarks") {
                    received.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    notify.notify_waiters();
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                } else {
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
                let _ = tls.shutdown().await;
            });
        }
    });

    let mirror_url = format!("https://{mirror_addr}");
    let identity = CaIdentity::new("54321.1001", "54321.1002", 1).expect("identity");
    let ca_cosigner_key = MlDsaKey::generate(MlDsaLevel::L44).expect("ca cosigner");
    let mirror_cosigner_key = MlDsaKey::generate(MlDsaLevel::L44).expect("mirror cosigner");

    // 1. MirrorClient without client cert fails mTLS handshake.
    let no_mtls = MirrorClient::new(&mirror_url, Some(&mirror_root_pem)).expect("client");
    assert!(!no_mtls.has_client_auth());
    assert!(no_mtls.is_loopback());
    assert!(
        no_mtls
            .fetch_checkpoint(
                &identity,
                ca_cosigner_key.public_key(),
                mirror_cosigner_key.public_key(),
            )
            .await
            .is_err(),
        "mirror mTLS must reject client without client certificate"
    );

    // 2. MirrorClient with a client cert from the WRONG root (RA->CA client-auth-root) fails mTLS handshake.
    let wrong_client_chain = pqtls::certs_from_pem(&ra_client_leaf_pem).expect("ra leaf");
    let wrong_client_key =
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            pem_decode(&ra_client_leaf_key_pem, "PRIVATE KEY").expect("ra leaf key"),
        ));
    let wrong_mtls = MirrorClient::with_client_auth(
        &mirror_url,
        Some(&mirror_root_pem),
        Some((wrong_client_chain, wrong_client_key)),
    )
    .expect("wrong root client");
    assert!(wrong_mtls.has_client_auth());
    assert!(
        wrong_mtls
            .fetch_checkpoint(
                &identity,
                ca_cosigner_key.public_key(),
                mirror_cosigner_key.public_key(),
            )
            .await
            .is_err(),
        "mirror mTLS must reject client certificate signed by RA client-auth-root"
    );

    // 3. MirrorClient with dedicated mirror-client-auth-root cert succeeds end-to-end!
    let good_client_chain = pqtls::certs_from_pem(&mirror_client_leaf_pem).expect("ca mirror leaf");
    let good_client_key =
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            pem_decode(&mirror_client_leaf_key_pem, "PRIVATE KEY").expect("ca mirror leaf key"),
        ));
    let good_mtls = MirrorClient::with_client_auth(
        &mirror_url,
        Some(&mirror_root_pem),
        Some((good_client_chain, good_client_key)),
    )
    .expect("dedicated mirror mTLS client");
    assert!(good_mtls.has_client_auth());
    let cp = good_mtls
        .fetch_checkpoint(
            &identity,
            ca_cosigner_key.public_key(),
            mirror_cosigner_key.public_key(),
        )
        .await
        .expect("dedicated mirror mTLS must succeed (404 -> None)");
    assert!(cp.is_none());

    // 4. Exercise real arkavo-ca binary startup checks + live PQ-mTLS landmarks publish.
    let log_op_key = MlDsaKey::generate(MlDsaLevel::L87).expect("log op");
    let ra_cose_key = MlDsaKey::generate(MlDsaLevel::L87).expect("ra cose");

    let cosigner_path = dir.path().join("ca-cosigner.pem");
    let log_op_path = dir.path().join("log-op.pem");
    let mirror_spki_path = dir.path().join("mirror.spki.pem");
    let ra_spki_path = dir.path().join("ra.spki.pem");
    let restricted_cert = dir.path().join("restricted.pem");
    let restricted_key = dir.path().join("restricted.key");
    let ra_client_root = dir.path().join("ra-client-root.pem");
    let ra_client_cert = dir.path().join("ra-client.pem");
    let ra_client_key = dir.path().join("ra-client.key");
    let mirror_root = dir.path().join("mirror-root.pem");
    let mirror_client_cert = dir.path().join("ca-mirror-client.pem");
    let mirror_client_key = dir.path().join("ca-mirror-client.key");
    let mirror_server_cert = dir.path().join("mirror-server-leaf.pem");
    let mirror_server_key = dir.path().join("mirror-server-leaf.key");

    write_private_file(
        &cosigner_path,
        ca_cosigner_key.to_pkcs8_pem().expect("pem").as_bytes(),
    )
    .expect("write");
    write_private_file(
        &log_op_path,
        log_op_key.to_pkcs8_pem().expect("pem").as_bytes(),
    )
    .expect("write");
    std::fs::write(
        &mirror_spki_path,
        arkavo_ca_api::keys::pem_encode("PUBLIC KEY", &mirror_cosigner_key.public_key().spki_der()),
    )
    .expect("write");
    std::fs::write(
        &ra_spki_path,
        arkavo_ca_api::keys::pem_encode("PUBLIC KEY", &ra_cose_key.public_key().spki_der()),
    )
    .expect("write");
    std::fs::write(&restricted_cert, &restricted_leaf_pem).expect("write");
    write_private_file(&restricted_key, restricted_leaf_key_pem.as_bytes()).expect("write");
    std::fs::write(&ra_client_root, &ra_client_root_pem).expect("write");
    std::fs::write(&ra_client_cert, &ra_client_leaf_pem).expect("write");
    write_private_file(&ra_client_key, ra_client_leaf_key_pem.as_bytes()).expect("write");
    std::fs::write(&mirror_root, &mirror_root_pem).expect("write");
    std::fs::write(&mirror_client_cert, &mirror_client_leaf_pem).expect("write");
    write_private_file(&mirror_client_key, mirror_client_leaf_key_pem.as_bytes()).expect("write");
    std::fs::write(&mirror_server_cert, &mirror_leaf_pem).expect("write");
    write_private_file(&mirror_server_key, mirror_leaf_key_pem.as_bytes()).expect("write");

    let pick_port = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };

    let write_ca_cfg = |name: &str, m_cert: &std::path::Path, m_key: &std::path::Path| {
        let cfg_path = dir.path().join(name);
        let log_dir = dir.path().join(format!("log-{name}"));
        let sqlite = dir.path().join(format!("idx-{name}.sqlite"));
        let r_port = pick_port();
        let a_port = pick_port();
        std::fs::write(
            &cfg_path,
            format!(
                r#"
log_dir = "{log_dir}"
sqlite = "{sqlite}"
ca_trust_anchor_id = "54321.1001"
mirror_trust_anchor_id = "54321.1002"
log_number = 1
log_prefix = "https://ca.corp.internal/mtc/ca/54321.1001/1"
allow_software_signer_in_production = true
allow_missing_hwm_in_production = true
ca_cosigner = "{cosigner}"
bundle_signer = "{log_op}"
mirror_spki = "{mirror_spki}"
mirror_url = "{mirror_url}"
mirror_root = "{mirror_root}"
mirror_client_cert = "{m_cert}"
mirror_client_key = "{m_key}"
disable_public_listen = true
restricted_listen = "127.0.0.1:{r_port}"
admin_listen = "127.0.0.1:{a_port}"
restricted_cert = "{restricted_cert}"
restricted_key = "{restricted_key}"
client_auth_root = "{ra_client_root}"
shutdown_timeout_secs = 3

[[ra_clients]]
spki = "{ra_spki}"
namespace_suffixes = [".corp.test"]
"#,
                log_dir = log_dir.display(),
                sqlite = sqlite.display(),
                cosigner = cosigner_path.display(),
                log_op = log_op_path.display(),
                mirror_spki = mirror_spki_path.display(),
                mirror_root = mirror_root.display(),
                m_cert = m_cert.display(),
                m_key = m_key.display(),
                restricted_cert = restricted_cert.display(),
                restricted_key = restricted_key.display(),
                ra_client_root = ra_client_root.display(),
                ra_spki = ra_spki_path.display(),
            ),
        )
        .expect("write cfg");
        (cfg_path, a_port)
    };

    // Negative 4a: mirror_client_cert signed by RA client_auth_root MUST fail closed.
    let (bad_ra_root_cfg, _) = write_ca_cfg("bad-ra-root.toml", &ra_client_cert, &ra_client_key);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_arkavo-ca"))
        .args(["--config", bad_ra_root_cfg.to_str().unwrap()])
        .output()
        .expect("run");
    assert!(
        !out.status.success(),
        "must reject mirror_client_cert signed by client_auth_root"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("dedicated mirror client-auth root"),
        "unexpected stderr: {stderr}"
    );

    // Negative 4b: mirror_client_cert with serverAuth EKU / signed by mirror_root MUST fail closed.
    let (bad_srv_root_cfg, _) =
        write_ca_cfg("bad-srv-root.toml", &mirror_server_cert, &mirror_server_key);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_arkavo-ca"))
        .args(["--config", bad_srv_root_cfg.to_str().unwrap()])
        .output()
        .expect("run");
    assert!(
        !out.status.success(),
        "must reject serverAuth cert as mirror_client_cert"
    );

    // Negative 4c: mismatched mirror_client_key MUST fail closed.
    let (bad_key_cfg, _) = write_ca_cfg("bad-key.toml", &mirror_client_cert, &ra_client_key);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_arkavo-ca"))
        .args(["--config", bad_key_cfg.to_str().unwrap()])
        .output()
        .expect("run");
    assert!(
        !out.status.success(),
        "must reject mismatched mirror_client_key"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("mirror-client-key does not match mirror-client-cert"),
        "unexpected stderr: {stderr}"
    );

    // Positive 4d: valid dedicated mirror-client-auth-root cert + key publishes landmarks over PQ-mTLS!
    let (good_cfg, admin_port) =
        write_ca_cfg("good-mtls.toml", &mirror_client_cert, &mirror_client_key);
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_arkavo-ca"))
        .args(["--config", good_cfg.to_str().unwrap()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn arkavo-ca");

    // Wait for admin /healthz AND for the mirror mTLS server to receive POST /mtc/mirror/landmarks.
    let admin_addr = format!("127.0.0.1:{admin_port}");
    let mut ready = false;
    for _ in 0..50 {
        if let Ok(mut stream) = tokio::net::TcpStream::connect(&admin_addr).await {
            stream
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .await
                .expect("write");
            let mut resp = String::new();
            stream.read_to_string(&mut resp).await.expect("read");
            if resp.contains("200 OK") {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "arkavo-ca admin listener did not become healthy");

    if landmarks_received.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        tokio::time::timeout(Duration::from_secs(10), landmarks_hit.notified())
            .await
            .expect("arkavo-ca must publish landmarks over PQ-mTLS to the mirror");
    }
    assert!(
        landmarks_received.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "mirror mTLS server must receive authenticated landmarks POST from arkavo-ca"
    );

    let pid = child.id().to_string();
    let _ = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status();
    let output = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .expect("join")
        .expect("wait");
    assert!(output.status.success(), "arkavo-ca must exit 0 on SIGTERM");
    let logs = String::from_utf8_lossy(&output.stderr);
    assert!(
        logs.contains("mirror_mtls=true"),
        "expected mirror_mtls=true in startup log: {logs}"
    );
    mirror_task.abort();
}

#[test]
fn ca_outside_test_refuses_to_open_without_a_high_water_mark() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cosigner = dir.path().join("cosigner.pem");
    MlDsaKey::generate(MlDsaLevel::L44)
        .expect("ca")
        .write_pem_file(&cosigner)
        .expect("write");
    let signer: Arc<dyn Signer> =
        Arc::new(SoftwareSigner::open(SignerRole::CaCosigner, &cosigner).expect("open"));
    let mirror = MlDsaKey::generate(MlDsaLevel::L44).expect("mirror");
    let ra = MlDsaKey::generate(MlDsaLevel::L87).expect("ra");
    let open = |name: &str, suffix: &str, with_mark: bool, allow_missing: bool| {
        let store: Option<Arc<dyn arkavo_ca::HighWaterMarkStore>> = with_mark.then(|| {
            Arc::new(
                arkavo_ca::FileHighWaterMarkStore::new(dir.path().join(format!("{name}.hwm")))
                    .expect("store"),
            ) as Arc<dyn arkavo_ca::HighWaterMarkStore>
        });
        CaHttp::open(CaHttpConfig {
            log_dir: dir.path().join(name),
            database: dir.path().join(format!("{name}.db")),
            identity: CaIdentity::new("54321.1001", "54321.1002", 1).expect("id"),
            allow_documentation_pen: false,
            allow_software_signer_in_production: true,
            allow_missing_hwm_in_production: allow_missing,
            signer: Arc::clone(&signer),
            mirror: mirror.public_key().clone(),
            clients: vec![RaClientRegistration {
                kid: Some("ra".to_owned()),
                public_key: ra.public_key().clone(),
                profiles: None,
                namespace_suffixes: Some(vec![suffix.to_owned()]),
                allowed_validation_methods: None,
                private_namespace: suffix == ".corp.internal",
            }],
            public_origin: "https://127.0.0.1:8443".to_owned(),
            bundle_signer: None,
            log_prefix_url: Some("https://ca.corp.internal/mtc/ca/54321.1001".to_owned()),
            ca_validity: None,
            blocked_spkis: Vec::new(),
            max_active_landmarks: None,
            caa: None,
            max_mirror_lag: None,
            hwm_store: store,
            allow_hwm_bootstrap: false,
            mirror_checkpoint: None,
        })
    };
    let Err(CaHttpError::Config(message)) = open("refused", ".corp.internal", false, false) else {
        panic!("a missing high-water mark must be refused");
    };
    assert!(message.contains("high-water mark"), "{message}");
    assert!(
        !dir.path().join("refused").exists(),
        "no log may be created"
    );
    open("marked", ".corp.internal", true, false).expect("with a mark");
    open("unsafe", ".corp.internal", false, true).expect("explicit unsafe opt-in");
    open("lab", ".lab.test", false, false).expect(".test needs no mark");
}
