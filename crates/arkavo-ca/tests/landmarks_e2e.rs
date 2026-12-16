//! Self-contained end-to-end test covering:
//! - Issue #13: live `http-01`, `dns-01`, and `tls-alpn-01` issuance policy allowlist
//! - Issue #12: mirror cosigning, periodic landmark allocation (including idle skip),
//!   authenticated ML-DSA-87 `COSE_Sign1` `/mtc/mirror/landmarks` publication,
//!   non-empty `/landmarks` serving, `POST /v1/issue/status` returning
//!   `landmark_certificate_pem: None` then `Some(pem)`, `PLANTS-09` §7.4 verification
//!   via `verify_subtree_consistency_proof`, and a real TLS 1.3 `X25519MLKEM768` +
//!   ML-DSA-65 handshake presenting the landmark-relative MTC (0 cosignatures).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use arkavo_ca::http::{CaHttp, CaHttpConfig};
use arkavo_ca::mirror::MirrorClient;
use arkavo_ca::{
    COSIGNER_NAME, LOG_ORIGIN, MIRROR_COSIGNER_NAME, Signer, SignerRole, SoftwareSigner,
    public_router, restricted_router,
};
use arkavo_ca_api::envelope::sign_request;
use arkavo_ca_api::keys::{MlDsaKey, MlDsaLevel, MlDsaPublicKey, pem_decode};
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
use mtc::{LandmarkDocument, SubscriberCertificate};
use mtc_rustls::{MtcServerVerifier, client_config};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65, PKCS_ML_DSA_87,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, NamedGroup, ServerConfig};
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
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

struct MockMirrorState {
    mirror_key: MlDsaKey,
    mirror_verifier: SubtreeV1NoteVerifier,
    ca_verifier: SubtreeV1NoteVerifier,
    operator_public: MlDsaPublicKey,
    pending_size: u64,
    pending_note: Option<Vec<u8>>,
    committed_size: u64,
    hashes: Vec<Hash>,
    public_checkpoint: Option<Vec<u8>>,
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

struct SnapshotHashes(Vec<Hash>);

impl HashReader for SnapshotHashes {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        let mut out = Vec::with_capacity(indexes.len());
        for &index in indexes {
            let slot = usize::try_from(index).map_err(|_| TlogError::BadMath)?;
            out.push(
                self.0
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

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

async fn mock_add_checkpoint(State(state): State<SharedMirror>, body: Bytes) -> Response {
    let req = match parse_add_checkpoint_request(&body) {
        Ok(req) => req,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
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
    if text.origin() != LOG_ORIGIN {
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
    if hdr.log_origin != LOG_ORIGIN || hdr.upload_end != guard.pending_size {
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
    if guard.committed_size < guard.pending_size {
        let info = MirrorInfo {
            tree_size: guard.pending_size,
            next_entry: guard.committed_size,
            ticket: Vec::new(),
        };
        return (
            StatusCode::ACCEPTED,
            [(header::CONTENT_TYPE, MIRROR_INFO_CONTENT_TYPE)],
            info.to_body(),
        )
            .into_response();
    }
    let computed_root = tree_hash(guard.committed_size, &*guard).expect("tree root");
    if computed_root != *text.hash() {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    }
    let ts = now_secs();
    let mirror_name = KeyName::new(MIRROR_COSIGNER_NAME.to_owned()).expect("mirror name");
    let msg = build_cosigned_message(&mirror_name, ts, LOG_ORIGIN, 0, text.size(), text.hash());
    let raw_sig = guard.mirror_key.sign(&msg).expect("sign checkpoint");
    let sig_line = NoteSignature::new(
        mirror_name,
        guard.mirror_verifier.key_id(),
        checkpoint_cosignature(ts, &raw_sig),
    );
    let mut combined_sigs = pending_note.signatures().to_vec();
    combined_sigs.push(sig_line.clone());
    let dual = Note::new(pending_note.text(), &combined_sigs).expect("dual note");
    guard.public_checkpoint = Some(dual.to_bytes());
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
    if req.checkpoint.signatures().len() != 1 {
        return StatusCode::FORBIDDEN.into_response();
    }
    let list = signed_note::VerifierList::new(vec![Box::new(guard.mirror_verifier.clone())]);
    let Ok((verified, unverified)) = req.checkpoint.verify(&list) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if verified.len() != 1 || !unverified.is_empty() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let text = CheckpointText::from_bytes(req.checkpoint.text()).expect("checkpoint text");
    let Ok(subtree) = Subtree::new(req.subtree_start, req.subtree_end) else {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    };
    if verify_subtree_consistency_proof(
        &req.consistency_proof,
        text.size(),
        *text.hash(),
        &subtree,
        req.subtree_hash,
    )
    .is_err()
    {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    }
    let mirror_name = KeyName::new(MIRROR_COSIGNER_NAME.to_owned()).expect("mirror name");
    let msg = build_cosigned_message(
        &mirror_name,
        0,
        LOG_ORIGIN,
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
    let Ok(payload) = verify_landmarks(&body, LOG_ORIGIN, &guard.operator_public) else {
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

async fn mock_get_checkpoint(State(state): State<SharedMirror>) -> Response {
    let guard = state.lock().expect("lock");
    match &guard.public_checkpoint {
        Some(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            bytes.clone(),
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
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

async fn oneshot_json(
    app: Router,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(path);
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

async fn serve_tls_once(config: Arc<ServerConfig>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(stream).await;
            });
        }
    });
    addr
}

async fn tls_handshake(
    client: Arc<ClientConfig>,
    addr: SocketAddr,
    sni: &str,
) -> Result<NamedGroup, String> {
    let stream = TcpStream::connect(addr)
        .await
        .map_err(|err| err.to_string())?;
    let server_name = ServerName::try_from(sni)
        .map_err(|err| err.to_string())?
        .to_owned();
    let tls = tokio_rustls::TlsConnector::from(client)
        .connect(server_name, stream)
        .await
        .map_err(|err| format!("{err:?}"))?;
    let conn = tls.get_ref().1;
    assert_eq!(
        conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    conn.negotiated_key_exchange_group()
        .map(rustls::crypto::SupportedKxGroup::name)
        .ok_or_else(|| "missing kx group".to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn landmarks_and_dcv_methods_end_to_end_with_tls_verification() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Generate CA cosigner (ML-DSA-44), log operator (ML-DSA-87), mirror (ML-DSA-44),
    //    RA COSE client (ML-DSA-87), and PQ-TLS mirror server PKI.
    let cosigner_path = dir.path().join("cosigner.pem");
    let cosigner_key = MlDsaKey::generate(MlDsaLevel::L44).expect("cosigner");
    cosigner_key.write_pem_file(&cosigner_path).expect("write");
    let cosigner = Arc::new(
        SoftwareSigner::open(SignerRole::CaCosigner, &cosigner_path).expect("open cosigner"),
    );

    let op_path = dir.path().join("operator.pem");
    let op_key = MlDsaKey::generate(MlDsaLevel::L87).expect("operator");
    let op_spki = op_key.public_key().spki_der();
    let op_pub = op_key.public_key().clone();
    op_key.write_pem_file(&op_path).expect("write op");
    let operator =
        Arc::new(SoftwareSigner::open(SignerRole::LogOperator, &op_path).expect("open op"));

    let mirror_key = MlDsaKey::generate(MlDsaLevel::L44).expect("mirror");
    let mirror_pub = mirror_key.public_key().clone();
    let ra_key = MlDsaKey::generate(MlDsaLevel::L87).expect("ra");

    // Ephemeral PQ-TLS cert for the in-process mock mirror (`https://127.0.0.1:<port>`).
    let now_dt = time::OffsetDateTime::now_utc();
    let mut root_params = CertificateParams::default();
    root_params.not_before = now_dt - time::Duration::seconds(60);
    root_params.not_after = now_dt + time::Duration::days(1);
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    root_params
        .distinguished_name
        .push(DnType::CommonName, "e2e-mirror-root");
    let root_key = KeyPair::generate_for(&PKCS_ML_DSA_87).expect("root key");
    let root_cert = root_params.self_signed(&root_key).expect("root cert");
    let root_pem = root_cert.pem();
    let root_issuer = Issuer::new(root_params, root_key);

    let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".into()]).expect("leaf params");
    leaf_params.not_before = now_dt - time::Duration::seconds(60);
    leaf_params.not_after = now_dt + time::Duration::hours(1);
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &root_issuer)
        .expect("leaf");

    // 2. Start in-process PQ-TLS mock mirror.
    let mirror_state: SharedMirror = Arc::new(Mutex::new(MockMirrorState {
        mirror_verifier: note_verifier_for(MIRROR_COSIGNER_NAME, &mirror_pub),
        ca_verifier: note_verifier_for(COSIGNER_NAME, cosigner.public_key()),
        mirror_key,
        operator_public: op_pub,
        pending_size: 0,
        pending_note: None,
        committed_size: 0,
        hashes: Vec::new(),
        public_checkpoint: None,
        landmarks_bytes: b"0\n0 0\n".to_vec(),
    }));
    let mirror_router = Router::new()
        .route("/mtc/mirror/add-checkpoint", post(mock_add_checkpoint))
        .route("/mtc/mirror/add-entries", post(mock_add_entries))
        .route("/mtc/mirror/sign-subtree", post(mock_sign_subtree))
        .route("/mtc/mirror/landmarks", post(mock_post_landmarks))
        .route("/mtc/ca/32473.1001/1/checkpoint", get(mock_get_checkpoint))
        .route("/mtc/ca/32473.1001/1/landmarks", get(mock_get_landmarks))
        .with_state(Arc::clone(&mirror_state));

    let mirror_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mirror");
    let mirror_addr = mirror_listener.local_addr().expect("mirror addr");
    let mirror_tls = Arc::new(
        pqtls::server_config(
            vec![CertificateDer::from(leaf_cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            None,
        )
        .expect("mirror tls"),
    );
    let mirror_server = tokio::spawn(async move {
        let _ = arkavo_ca::http::serve_tls(mirror_listener, mirror_tls, mirror_router, 32).await;
    });

    let mirror_url = format!("https://{mirror_addr}");
    let mirror_client = MirrorClient::new(&mirror_url, Some(&root_pem)).expect("mirror client");

    // 3. Open CaHttp.
    let ca = CaHttp::open(CaHttpConfig {
        log_dir: dir.path().join("log"),
        database: dir.path().join("ca.db"),
        identity: arkavo_ca::CaIdentity::documentation_default(),
        allow_documentation_pen: false,
        allow_software_signer_in_production: false,
        allow_missing_hwm_in_production: false,
        signer: cosigner,
        mirror: mirror_pub,
        clients: vec![arkavo_ca::RaClientRegistration::default_for_key(
            ra_key.public_key().clone(),
        )],
        public_origin: "https://127.0.0.1:8443".to_owned(),
        bundle_signer: Some(operator),
        log_prefix_url: Some(format!("{mirror_url}/mtc/ca/32473.1001")),
        ca_validity: None,
        blocked_spkis: Vec::new(),
        max_active_landmarks: None,
        caa: None,
        max_mirror_lag: None,
        hwm_store: None,
        allow_hwm_bootstrap: false,
        mirror_checkpoint: None,
    })
    .expect("open ca");

    // 4. Submit 3 issuances exercising http-01, dns-01, and tls-alpn-01.
    let now = now_secs();
    let specs = [
        ("req-http01", "http01.example.test", "http-01"),
        ("req-dns01", "dns01.example.test", "dns-01"),
        ("req-alpn01", "alpn01.example.test", "tls-alpn-01"),
    ];
    let mut keys_and_ids = Vec::new();
    for (req_id, domain, method) in specs {
        let sub_key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("sub key");
        let mut params = CertificateParams::new(vec![domain.to_owned()]).expect("params");
        params.distinguished_name = DistinguishedName::new();
        let csr = params.serialize_request(&sub_key).expect("csr");
        let req = IssueRequest {
            request_id: req_id.to_owned(),
            profile: Profile::MtcTlsServer,
            csr: URL_SAFE_NO_PAD.encode(csr.der()),
            identifiers: vec![Identifier {
                kind: "dns".to_owned(),
                value: domain.to_owned(),
                validation: Validation {
                    method: method.to_owned(),
                    validated_at: now,
                },
            }],
            validity_hint: ValidityHint::default(),
        };
        let env = sign_request(&ra_key, "ra-1", COSIGNER_NAME, Operation::Issue, &req, now)
            .expect("sign");
        let (status, body) = oneshot_json(
            restricted_router(ca.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            env,
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "issue {method}");
        let resp: IssueResponse = serde_json::from_slice(&body).expect("issue resp");
        assert_eq!(resp.state, IssuanceState::Logged);
        keys_and_ids.push((domain.to_owned(), sub_key, resp.issuance_id));
    }

    // 5. Publish checkpoint + entries to mirror -> standalone certs issued, landmark still None.
    ca.publish_with_client(&mirror_client)
        .await
        .expect("mirror publish");
    let mut standalone_pems = Vec::new();
    for (_, _, id) in &keys_and_ids {
        let env = sign_request(
            &ra_key,
            "ra-1",
            COSIGNER_NAME,
            Operation::IssueStatus,
            &StatusRequest {
                issuance_id: id.clone(),
            },
            now_secs(),
        )
        .expect("sign status");
        let (status, body) = oneshot_json(
            restricted_router(ca.clone()),
            "POST",
            "/v1/issue/status",
            Some(COSE_SIGN1_MEDIA_TYPE),
            env,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let st: StatusResponse = serde_json::from_slice(&body).expect("status");
        assert_eq!(st.state, IssuanceState::Issued);
        let standalone = st.certificate_pem.expect("standalone pem");
        assert!(st.landmark_certificate_pem.is_none());
        standalone_pems.push(standalone);
    }
    assert_eq!(
        mirror_state
            .lock()
            .expect("lock")
            .landmarks_bytes
            .as_slice(),
        b"0\n0 0\n"
    );

    // 6. Allocate landmark 1 (tree_size = 3), confirm idle skip, and push signed /landmarks.
    let lm1 = ca
        .allocate_landmark_now()
        .await
        .expect("allocate")
        .expect("landmark 1");
    assert_eq!(lm1.number, 1);
    assert_eq!(lm1.tree_size, 3);
    assert_eq!(ca.allocate_landmark_now().await.expect("idle"), None);

    let published_num = ca
        .publish_landmarks_with_client(&mirror_client)
        .await
        .expect("publish landmarks");
    assert_eq!(published_num, 1);

    // An unauthorized key (e.g., RA COSE key) trying to publish /landmarks MUST fail closed.
    let rogue_cose = arkavo_ca_api::sign_landmarks(&ra_key, LOG_ORIGIN, b"2\n3 9999999999\n0 0\n")
        .expect("sign rogue");
    let mirror_check_router = Router::new()
        .route("/mtc/mirror/landmarks", post(mock_post_landmarks))
        .with_state(Arc::clone(&mirror_state));
    let (rogue_status, _) = oneshot_json(
        mirror_check_router,
        "POST",
        "/mtc/mirror/landmarks",
        Some(COSE_SIGN1_MEDIA_TYPE),
        rogue_cose,
    )
    .await;
    assert_eq!(rogue_status, StatusCode::UNAUTHORIZED);

    let (mirror_landmarks, mirror_checkpoint, mirror_hashes) = {
        let guard = mirror_state.lock().expect("lock");
        (
            guard.landmarks_bytes.clone(),
            guard.public_checkpoint.clone().expect("checkpoint"),
            SnapshotHashes(guard.hashes.clone()),
        )
    };
    let parsed_doc =
        LandmarkDocument::parse(&mirror_landmarks, now_secs()).expect("valid mtc-tlog");
    assert_eq!(parsed_doc.latest_landmark, 1);
    assert_eq!(parsed_doc.entries.len(), 2);
    assert_eq!(parsed_doc.entries[0].tree_size, 3);
    assert_eq!(parsed_doc.entries[1], mtc::Landmark::ZERO);

    // 7. Fetch signed trust bundle from CA public router and verify §7.4 landmark subtrees.
    let (status, bundle_cose) = oneshot_json(
        public_router(ca.clone()),
        "GET",
        "/trust/bundle.cose",
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let unix_now = UnixTime::now();
    let base_verifier = Arc::new(
        MtcServerVerifier::from_signed_bundle(&bundle_cose, &op_spki, 1, unix_now)
            .expect("base verifier"),
    );
    let landmark_verifier = Arc::new(
        base_verifier
            .with_verified_landmarks(1, &parsed_doc, &mirror_checkpoint, &mirror_hashes, unix_now)
            .expect("§7.4 landmark verifier"),
    );
    assert_eq!(landmark_verifier.trusted_subtrees().len(), 2);
    let base_client = Arc::new(client_config(Arc::clone(&base_verifier)).expect("base client"));
    let landmark_client =
        Arc::new(client_config(Arc::clone(&landmark_verifier)).expect("landmark client"));

    // 8. Query POST /v1/issue/status for all three certs -> landmark_certificate_pem is now Some,
    //    has 0 cosignatures, matches standalone serial/log_entry, fails without trusted subtrees,
    //    and succeeds over real TLS 1.3 X25519MLKEM768 + ML-DSA-65 with landmark_verifier!
    for ((domain, sub_key, id), standalone_pem) in keys_and_ids.iter().zip(&standalone_pems) {
        let env = sign_request(
            &ra_key,
            "ra-1",
            COSIGNER_NAME,
            Operation::IssueStatus,
            &StatusRequest {
                issuance_id: id.clone(),
            },
            now_secs(),
        )
        .expect("sign status");
        let (status, body) = oneshot_json(
            restricted_router(ca.clone()),
            "POST",
            "/v1/issue/status",
            Some(COSE_SIGN1_MEDIA_TYPE),
            env,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let st: StatusResponse = serde_json::from_slice(&body).expect("status");
        let lm_pem = st
            .landmark_certificate_pem
            .as_deref()
            .expect("landmark cert pem");
        let lm_der = pem_decode(lm_pem, "CERTIFICATE").expect("lm der");
        let sa_der = pem_decode(standalone_pem, "CERTIFICATE").expect("sa der");
        let lm_cert = SubscriberCertificate::from_der(&lm_der).expect("parse lm");
        let sa_cert = SubscriberCertificate::from_der(&sa_der).expect("parse sa");
        assert!(lm_cert.proof.signatures.is_empty());
        assert_eq!(sa_cert.proof.signatures.len(), 2);
        assert_eq!(lm_cert.index, sa_cert.index);
        assert_eq!(
            lm_cert
                .log_entry()
                .expect("lm entry")
                .encode()
                .expect("enc"),
            sa_cert
                .log_entry()
                .expect("sa entry")
                .encode()
                .expect("enc")
        );

        let sub_server = Arc::new(
            pqtls::server_config(
                vec![CertificateDer::from(lm_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(sub_key.serialize_der())),
                None,
            )
            .expect("sub server"),
        );
        let addr = serve_tls_once(sub_server).await;

        // Without trusted landmark subtrees, the 0-cosignature cert MUST fail closed.
        let err = tls_handshake(Arc::clone(&base_client), addr, domain)
            .await
            .expect_err("base verifier rejects landmark cert");
        assert!(err.contains("BadSignature"), "{err}");

        // With §7.4-verified landmark subtrees, real TLS 1.3 X25519MLKEM768 handshake succeeds!
        let group = tls_handshake(Arc::clone(&landmark_client), addr, domain)
            .await
            .expect("landmark tls handshake");
        assert_eq!(group, NamedGroup::X25519MLKEM768);

        // Wrong SNI still fails closed.
        let name_err = tls_handshake(Arc::clone(&landmark_client), addr, "wrong.example.test")
            .await
            .expect_err("wrong sni");
        assert!(name_err.contains("NotValidForName"), "{name_err}");
    }

    mirror_server.abort();
}
