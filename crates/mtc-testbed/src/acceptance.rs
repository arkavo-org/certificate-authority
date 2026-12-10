#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::similar_names
)]

use std::future::Future;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use arkavo_ca_api::MlDsaLevel;
use arkavo_ca_api::keys::{MlDsaKey, MlDsaPublicKey, pem_decode, pem_encode};
use arkavo_ca_api::pqtls;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use der::{Decode, Encode};
use http::{Method, Request, Response, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use instant_acme::{
    Account, AccountCredentials, BodyWrapper, BytesResponse, ChallengeType, Error, HttpClient,
    Identifier, NewAccount, NewOrder, RetryPolicy,
};
use ml_dsa::pkcs8::EncodePrivateKey;
use ml_dsa::{B32, Keypair, MlDsa44, SigningKey, VerifyingKey};
use mtc::{SubscriberCertificate, evaluate_inclusion};
use mtc_rustls::{MtcServerVerifier, client_config};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65, PKCS_ML_DSA_87,
};
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::aws_lc_rs as rustls_aws;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig, SignatureScheme};
use signed_note::{KeyName, Note, VerifierList};
use tlog_checkpoint::CheckpointText;
use tlog_core::{
    Hash, Subtree, TlogError, subtree_consistency_proof, verify_subtree_consistency_proof,
};
use tlog_cosignature::subtree_v1::SubtreeV1NoteVerifier;
use tlog_tiles::{PathElem, Tile, TileHashReader, TileReader, TlogTile};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use webpki::aws_lc_rs::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
use x509_cert::Certificate;

const ORIGIN: &str = "oid/1.3.6.1.4.1.32473.1001.0.1";
const CA_NAME: &str = "oid/1.3.6.1.4.1.32473.1001";
const MIRROR_NAME: &str = "oid/1.3.6.1.4.1.32473.1002";

static PQ_SIGNATURE_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[ML_DSA_44, ML_DSA_65, ML_DSA_87],
    mapping: &[
        (SignatureScheme::ML_DSA_44, &[ML_DSA_44]),
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
    ],
};

struct Proc {
    child: Child,
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Logs {
    activity: Arc<Mutex<String>>,
    ca: Arc<Mutex<String>>,
    ra: Arc<Mutex<String>>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mtc_example_test_enrollment() {
    let _ = rustls_aws::default_provider().install_default();
    let root = repo_root();
    let activity_bin = build_bin(
        &root.join("activity/mtc"),
        &root.join("activity/mtc/target"),
        "activity-mtc",
        "activity-mtcd",
    );
    let ra_bin = build_bin(
        &root.join("registration-authority"),
        &root.join("registration-authority/target"),
        "arkavo-ra",
        "arkavo-ra",
    );
    let ca_bin = build_bin(
        &root.join("certificate-authority"),
        &root.join("certificate-authority/target-e2e"),
        "arkavo-ca",
        "arkavo-ca",
    );

    let dir = tempfile::tempdir().expect("temp");
    let pki = bootstrap(dir.path());
    let logs = Logs {
        activity: Arc::new(Mutex::new(String::new())),
        ca: Arc::new(Mutex::new(String::new())),
        ra: Arc::new(Mutex::new(String::new())),
    };
    let mut activity = spawn(
        &activity_bin,
        &[
            "--dir",
            path_str(&pki.activity_dir),
            "--mirror-seed",
            path_str(&pki.mirror_seed),
            "--ca-public",
            path_str(&pki.ca_public),
            "--listen",
            "127.0.0.1:8701",
            "--public-listen",
            "127.0.0.1:8700",
            "--tls-cert",
            path_str(&pki.activity_cert),
            "--tls-key",
            path_str(&pki.activity_key),
        ],
        Arc::clone(&logs.activity),
    );
    wait_tcp("127.0.0.1:8700", &mut activity, "activity", &logs.activity).await;
    wait_tcp("127.0.0.1:8701", &mut activity, "activity", &logs.activity).await;

    let client_root_arg = path_str(&pki.client_root).to_owned();
    let ca_args = vec![
        "--log-dir".to_owned(),
        pki.ca_log.display().to_string(),
        "--sqlite".to_owned(),
        pki.ca_sqlite.display().to_string(),
        "--ca-cosigner".to_owned(),
        pki.cosigner.display().to_string(),
        "--mirror-spki".to_owned(),
        pki.mirror_spki.display().to_string(),
        "--ra-client-spki".to_owned(),
        pki.cose_spki.display().to_string(),
        "--bundle-signer".to_owned(),
        pki.log_operator.display().to_string(),
        "--restricted-listen".to_owned(),
        "127.0.0.1:8445".to_owned(),
        "--public-listen".to_owned(),
        "127.0.0.1:8443".to_owned(),
        "--restricted-cert".to_owned(),
        pki.ca_restricted_cert.display().to_string(),
        "--restricted-key".to_owned(),
        pki.ca_restricted_key.display().to_string(),
        "--public-cert".to_owned(),
        pki.ca_public_cert.display().to_string(),
        "--public-key".to_owned(),
        pki.ca_public_key.display().to_string(),
        "--client-auth-root".to_owned(),
        client_root_arg.clone(),
        "--mirror-url".to_owned(),
        "https://127.0.0.1:8701".to_owned(),
        "--mirror-root".to_owned(),
        pki.server_root.display().to_string(),
        "--landmark-interval-secs".to_owned(),
        "2".to_owned(),
        "--allow-short-landmark-interval".to_owned(),
    ];
    assert_eq!(flag(&ca_args, "--client-auth-root"), client_root_arg);
    assert_eq!(
        std::fs::read_to_string(&pki.client_root).expect("client root"),
        pki.client_root_pem
    );
    assert!(!pki.client_root_pem.contains(&pki.server_root_pem));
    let mut ca = spawn(
        &ca_bin,
        &ca_args.iter().map(String::as_str).collect::<Vec<_>>(),
        Arc::clone(&logs.ca),
    );
    wait_tcp("127.0.0.1:8443", &mut ca, "ca", &logs.ca).await;
    wait_tcp("127.0.0.1:8445", &mut ca, "ca", &logs.ca).await;

    let ra_args = [
        "--listen",
        "127.0.0.1:8444",
        "--external-base",
        "https://127.0.0.1:8444",
        "--sqlite",
        path_str(&pki.ra_sqlite),
        "--ca-base",
        "https://127.0.0.1:8445",
        "--cose-key",
        path_str(&pki.cose_key),
        "--server-cert",
        path_str(&pki.ra_cert),
        "--server-key",
        path_str(&pki.ra_key),
        "--ca-server-root",
        path_str(&pki.server_root),
        "--client-cert",
        path_str(&pki.ra_client_cert),
        "--client-key",
        path_str(&pki.ra_client_key),
        "--resolve",
        "mtc.example.test=127.0.0.1",
    ];
    let mut ra = spawn(&ra_bin, &ra_args, Arc::clone(&logs.ra));
    wait_tcp("127.0.0.1:8444", &mut ra, "ra", &logs.ra).await;

    let http = infra_client(&pki.server_root_pem);
    let (account, creds) = Account::builder_with_http(Box::new(PqHttp {
        client: http.clone(),
    }))
    .create(
        &NewAccount {
            contact: &["mailto:rp@example.test"],
            terms_of_service_agreed: true,
            only_return_existing: false,
        },
        "https://127.0.0.1:8444/acme/directory".to_owned(),
        None,
    )
    .await
    .unwrap_or_else(|err| panic!("account: {err}\n{}", log_text(&logs)));
    let idents = [Identifier::Dns("mtc.example.test".into())];
    let mut order = account
        .new_order(&NewOrder::new(&idents))
        .await
        .unwrap_or_else(|err| panic!("order: {err}\n{}", log_text(&logs)));
    let profile = order.state().profile.clone();
    assert_eq!(profile.as_deref(), Some("mtc"));

    {
        let mut auths = order.authorizations();
        let mut authz = auths
            .next()
            .await
            .expect("authorization")
            .expect("authorization");
        let mut chall = authz.challenge(ChallengeType::Http01).expect("http-01");
        let token = chall.token.clone();
        let key_auth = chall.key_authorization().as_str().to_string();
        serve_http01(token, key_auth.into_bytes()).await;
        chall.set_ready().await.expect("set ready");
    }

    let policy = RetryPolicy::new()
        .initial_delay(Duration::from_millis(200))
        .timeout(Duration::from_secs(60));
    order.poll_ready(&policy).await.expect("ready");
    let csr_key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("csr key");
    let mut csr_params =
        CertificateParams::new(vec!["mtc.example.test".into()]).expect("csr params");
    csr_params.distinguished_name = DistinguishedName::new();
    let csr = csr_params.serialize_request(&csr_key).expect("csr");
    order
        .finalize_csr(csr.der().as_ref())
        .await
        .expect("finalize");
    let pem = order
        .poll_certificate(&policy)
        .await
        .unwrap_or_else(|err| panic!("certificate: {err}\n{}", log_text(&logs)));
    assert_eq!(pem.matches("-----BEGIN CERTIFICATE-----").count(), 1);
    let der = pem_decode(&pem, "CERTIFICATE").expect("pem");
    let cert = SubscriberCertificate::from_der(&der).expect("subscriber");
    assert_eq!(
        cert.extensions,
        mtc::subscriber_extensions_with_aki(
            &["mtc.example.test".to_owned()],
            &mtc::TrustAnchorId::from_dotted("32473.1001").expect("ca id"),
        )
        .expect("extensions")
    );

    let bundle_bytes = fetch_bundle(&http, dir.path(), &pki).await;
    let verifier =
        Arc::new(MtcServerVerifier::from_bundle(&bundle_bytes).expect("bundle verifier"));
    let server = subscriber_server(&der, &csr_key.serialize_der());
    let addr = serve_tls(server.clone()).await;
    let mtc_client = Arc::new(client_config(Arc::clone(&verifier)).expect("mtc client"));
    let group = handshake(Arc::clone(&mtc_client), addr, "mtc.example.test")
        .await
        .unwrap_or_else(|err| panic!("handshake: {err}\n{}", log_text(&logs)));
    assert_eq!(group, NamedGroup::X25519MLKEM768);

    // Also verify the COSE_Sign1-signed trust bundle (`/trust/bundle.cose`) via
    // `MtcServerVerifier::from_signed_bundle`, plus fail-closed wrong-key,
    // rollback, and tampered-bundle checks.
    let signed_bundle = fetch_signed_bundle(&http, &pki).await;
    let now = rustls::pki_types::UnixTime::now();
    let signed_verifier = Arc::new(
        MtcServerVerifier::from_signed_bundle(&signed_bundle, &pki.log_operator_spki, 1, now)
            .expect("signed bundle verifier"),
    );
    assert_eq!(signed_verifier.bundle_sequence(), Some(1));
    let signed_client =
        Arc::new(client_config(Arc::clone(&signed_verifier)).expect("signed mtc client"));
    let signed_group = handshake(signed_client, addr, "mtc.example.test")
        .await
        .unwrap_or_else(|err| panic!("signed bundle handshake: {err}\n{}", log_text(&logs)));
    assert_eq!(signed_group, NamedGroup::X25519MLKEM768);
    assert!(
        MtcServerVerifier::from_signed_bundle(&signed_bundle, &pki.cose_spki_der, 1, now).is_err(),
        "signed bundle must reject untrusted signer key"
    );
    assert!(
        MtcServerVerifier::from_signed_bundle(&signed_bundle, &pki.log_operator_spki, 2, now)
            .is_err(),
        "signed bundle must reject sequence rollback"
    );
    let mut tampered_bundle = signed_bundle;
    if let Some(last) = tampered_bundle.last_mut() {
        *last ^= 0x01;
    }
    assert!(
        MtcServerVerifier::from_signed_bundle(&tampered_bundle, &pki.log_operator_spki, 1, now)
            .is_err(),
        "signed bundle must reject tampered COSE signature"
    );

    let cert_url = order.state().certificate.clone().expect("certificate url");
    let response = signed_empty(&http, &account, &creds, &cert_url).await;
    assert_eq!(response.status(), 200);
    assert!(
        response
            .headers()
            .get_all(http::header::LINK)
            .iter()
            .all(|value| !value
                .to_str()
                .expect("Link header")
                .contains("acme-optional-alternate"))
    );

    audit_log(&http, &cert, &pki).await;

    let flipped = flipped_cert(&cert);
    let flipped_addr = serve_tls(subscriber_server(&flipped, &csr_key.serialize_der())).await;
    let flipped_err = handshake(Arc::clone(&mtc_client), flipped_addr, "mtc.example.test")
        .await
        .expect_err("flipped inclusion proof");
    assert!(flipped_err.contains("BadSignature"), "{flipped_err}");

    let stripped = strip_mirror(&cert);
    let stripped_addr = serve_tls(subscriber_server(&stripped, &csr_key.serialize_der())).await;
    let stripped_err = handshake(Arc::clone(&mtc_client), stripped_addr, "mtc.example.test")
        .await
        .expect_err("missing mirror cosignature");
    assert!(stripped_err.contains("BadSignature"), "{stripped_err}");

    let name_err = handshake(Arc::clone(&mtc_client), addr, "other.example.test")
        .await
        .expect_err("other sni");
    assert!(name_err.contains("NotValidForName"), "{name_err}");

    let classical = Arc::new(x25519_client(Arc::clone(&verifier)));
    handshake(classical, addr, "mtc.example.test")
        .await
        .expect_err("x25519 client");

    // PLANTS-09 §7.5 revoked serial range rejects the issued serial.
    let serial = mtc::pack_serial(cert.log_number, cert.index).expect("serial");
    let mut revoked_doc: serde_json::Value =
        serde_json::from_slice(&bundle_bytes).expect("bundle json");
    revoked_doc["mtc_cas"][0]["revoked_ranges"]
        .as_array_mut()
        .expect("ranges")
        .push(serde_json::json!([
            serial.to_string(),
            (serial + 1).to_string(),
        ]));
    let revoked_verifier = Arc::new(
        MtcServerVerifier::from_bundle(&serde_json::to_vec(&revoked_doc).expect("bundle"))
            .expect("revoked verifier"),
    );
    let revoked_client = Arc::new(client_config(revoked_verifier).expect("revoked client"));
    let revoked_err = handshake(revoked_client, addr, "mtc.example.test")
        .await
        .expect_err("revoked serial range");
    assert!(revoked_err.contains("Revoked"), "{revoked_err}");

    let ca_log = logs.ca.lock().expect("ca log").clone();
    assert_eq!(ca_log.matches("issuance.issued").count(), 1, "{ca_log}");
    assert_eq!(ca_log.matches("issuance.rejected").count(), 0, "{ca_log}");

    // Exercise dns-01 / tls-alpn-01 DCV allowlist (#13), periodic landmark
    // allocation, authenticated /landmarks publication, and §7.4 landmark-relative
    // MTC TLS handshake verification (#12).
    verify_landmarks_and_p1_dcv(&http, &pki, &signed_verifier, &logs).await;

    let ca_log = logs.ca.lock().expect("ca log").clone();
    assert!(
        ca_log.matches("landmark.allocated").count() >= 1,
        "expected landmark allocation log\n{ca_log}"
    );
    assert_eq!(ca_log.matches("issuance.issued").count(), 3, "{ca_log}");
    assert_eq!(ca_log.matches("issuance.rejected").count(), 0, "{ca_log}");
    drop(activity);
    drop(ca);
    drop(ra);
}

async fn verify_landmarks_and_p1_dcv(
    http: &PqHttpsClient,
    pki: &Material,
    signed_verifier: &Arc<MtcServerVerifier>,
    logs: &Logs,
) {
    let mtls_http = infra_mtls_client(
        &pki.server_root_pem,
        &pki.ra_client_cert,
        &pki.ra_client_key,
    );
    let cose_key = MlDsaKey::load_pem_file(&pki.cose_key).expect("load cose key");
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();

    let mut issued_cases = Vec::new();
    for (req_id, domain, method) in [
        ("testbed-dns01", "dns01.example.test", "dns-01"),
        ("testbed-alpn01", "alpn01.example.test", "tls-alpn-01"),
    ] {
        let sub_key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("sub key");
        let mut params = CertificateParams::new(vec![domain.to_owned()]).expect("params");
        params.distinguished_name = DistinguishedName::new();
        let csr = params.serialize_request(&sub_key).expect("csr");
        let issue_req = arkavo_ca_api::IssueRequest {
            request_id: req_id.to_owned(),
            profile: arkavo_ca_api::Profile::MtcTlsServer,
            csr: URL_SAFE_NO_PAD.encode(csr.der()),
            identifiers: vec![arkavo_ca_api::Identifier {
                kind: "dns".to_owned(),
                value: domain.to_owned(),
                validation: arkavo_ca_api::Validation {
                    method: method.to_owned(),
                    validated_at: now_secs,
                },
            }],
            validity_hint: arkavo_ca_api::ValidityHint::default(),
        };
        let env = arkavo_ca_api::envelope::sign_request(
            &cose_key,
            "ra-1",
            CA_NAME,
            arkavo_ca_api::Operation::Issue,
            &issue_req,
            now_secs,
        )
        .expect("sign issue");
        let resp = mtls_http
            .post(
                "https://127.0.0.1:8445/v1/issue",
                arkavo_ca_api::COSE_SIGN1_MEDIA_TYPE,
                env,
            )
            .await
            .unwrap_or_else(|err| panic!("issue {method}: {err}\n{}", log_text(logs)));
        assert_eq!(resp.status(), 202, "issue {method}");
        let issued: arkavo_ca_api::IssueResponse =
            serde_json::from_slice(resp.body()).expect("issue resp");
        issued_cases.push((domain.to_owned(), sub_key, issued.issuance_id));
    }

    // Poll /v1/issue/status until both certs are issued AND covered by a landmark.
    let mut landmark_certs = Vec::new();
    for (domain, sub_key, issuance_id) in issued_cases {
        let mut got_landmark: Option<(String, String)> = None;
        for _ in 0..60 {
            let poll_now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_secs();
            let env = arkavo_ca_api::envelope::sign_request(
                &cose_key,
                "ra-1",
                CA_NAME,
                arkavo_ca_api::Operation::IssueStatus,
                &arkavo_ca_api::StatusRequest {
                    issuance_id: issuance_id.clone(),
                },
                poll_now,
            )
            .expect("sign status");
            let resp = mtls_http
                .post(
                    "https://127.0.0.1:8445/v1/issue/status",
                    arkavo_ca_api::COSE_SIGN1_MEDIA_TYPE,
                    env,
                )
                .await
                .expect("status");
            assert_eq!(resp.status(), 200);
            let st: arkavo_ca_api::StatusResponse =
                serde_json::from_slice(resp.body()).expect("status json");
            if st.state == arkavo_ca_api::IssuanceState::Issued
                && let (Some(sa), Some(lm)) = (st.certificate_pem, st.landmark_certificate_pem)
            {
                got_landmark = Some((sa, lm));
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let (sa_pem, lm_pem) = got_landmark.unwrap_or_else(|| {
            panic!(
                "timed out awaiting landmark cert for {domain}\n{}",
                log_text(logs)
            )
        });
        landmark_certs.push((domain, sub_key, sa_pem, lm_pem));
    }

    // Verify CA-signed /trust/landmarks.cose and /trust/landmarks (strict mtc-tlog@v0.2.0).
    let op_pub = MlDsaPublicKey::from_spki_der(&pki.log_operator_spki).expect("op pub");
    let raw_landmarks = get_bytes(http, "https://127.0.0.1:8443/trust/landmarks").await;
    let cose_landmarks = get_bytes(http, "https://127.0.0.1:8443/trust/landmarks.cose").await;
    let verified_landmarks = arkavo_ca_api::verify_landmarks(&cose_landmarks, ORIGIN, &op_pub)
        .expect("verify landmarks");
    assert_eq!(verified_landmarks, raw_landmarks);
    let verify_now = rustls::pki_types::UnixTime::now();
    let landmarks_doc = mtc::LandmarkDocument::parse(&verified_landmarks, verify_now.as_secs())
        .expect("parse landmarks");
    assert!(landmarks_doc.latest_landmark >= 1);
    assert!(landmarks_doc.entries[0].tree_size >= 3);

    // Check activity-mtcd's /landmarks endpoint strictly conforms to mtc-tlog@v0.2.0.
    let mirror_landmarks =
        get_bytes(http, "https://127.0.0.1:8700/mtc/ca/32473.1001/1/landmarks").await;
    let _ = mtc::LandmarkDocument::parse(&mirror_landmarks, verify_now.as_secs())
        .expect("activity /landmarks conforms to mtc-tlog@v0.2.0");

    // Verify landmark subtrees via PLANTS-09 §7.4 against live activity-mtcd checkpoint + tiles.
    let ca_checkpoint = get_bytes(
        http,
        "https://127.0.0.1:8700/mtc/ca/32473.1001/1/checkpoint",
    )
    .await;
    let note = Note::from_bytes(&ca_checkpoint).expect("note");
    let text = CheckpointText::from_bytes(note.text()).expect("checkpoint text");
    let reader = ActivityTiles {
        client: http.clone(),
        base: "https://127.0.0.1:8700/mtc/ca/32473.1001/1".to_owned(),
    };
    let hashes = TileHashReader::new(text.size(), *text.hash(), &reader);
    let landmark_verifier = Arc::new(
        signed_verifier
            .with_verified_landmarks(1, &landmarks_doc, &ca_checkpoint, &hashes, verify_now)
            .expect("§7.4 landmark verifier"),
    );
    assert!(!landmark_verifier.trusted_subtrees().is_empty());

    let no_landmark_client =
        Arc::new(client_config(Arc::clone(signed_verifier)).expect("no landmark client"));
    let landmark_client =
        Arc::new(client_config(Arc::clone(&landmark_verifier)).expect("landmark client"));

    for (domain, sub_key, sa_pem, lm_pem) in landmark_certs {
        let sa_der = pem_decode(&sa_pem, "CERTIFICATE").expect("sa der");
        let lm_der = pem_decode(&lm_pem, "CERTIFICATE").expect("lm der");
        let sa_cert = SubscriberCertificate::from_der(&sa_der).expect("sa cert");
        let lm_cert = SubscriberCertificate::from_der(&lm_der).expect("lm cert");
        assert!(lm_cert.proof.signatures.is_empty());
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

        let lm_server = subscriber_server(&lm_der, &sub_key.serialize_der());
        let lm_addr = serve_tls(lm_server).await;

        // Without §7.4 trusted subtrees, the 0-cosignature landmark cert MUST fail closed.
        let err = handshake(Arc::clone(&no_landmark_client), lm_addr, &domain)
            .await
            .expect_err("no trusted subtrees rejects landmark cert");
        assert!(err.contains("BadSignature"), "{err}");

        // With §7.4-verified landmark subtrees, TLS 1.3 X25519MLKEM768 handshake succeeds!
        let group = handshake(Arc::clone(&landmark_client), lm_addr, &domain)
            .await
            .unwrap_or_else(|err| panic!("landmark handshake {domain}: {err}\n{}", log_text(logs)));
        assert_eq!(group, NamedGroup::X25519MLKEM768);
    }
}

fn infra_mtls_client(
    server_root_pem: &str,
    client_cert: &Path,
    client_key: &Path,
) -> PqHttpsClient {
    let certs = pqtls::certs_from_pem(server_root_pem).expect("server root");
    let mut roots = RootCertStore::empty();
    for cert in &certs {
        roots.add(cert.clone()).expect("add root");
    }
    let chain = pqtls::load_certs(client_cert).expect("client cert");
    let key = pqtls::load_private_key(client_key).expect("client key");
    let config = pqtls::client_config(roots, Some((chain, key))).expect("mtls client");
    PqHttpsClient {
        tls: Arc::new(config),
    }
}

struct Material {
    server_root: PathBuf,
    server_root_pem: String,
    client_root: PathBuf,
    client_root_pem: String,
    activity_cert: PathBuf,
    activity_key: PathBuf,
    activity_dir: PathBuf,
    mirror_seed: PathBuf,
    mirror_spki: PathBuf,
    ca_public: PathBuf,
    ca_log: PathBuf,
    ca_sqlite: PathBuf,
    cosigner: PathBuf,
    log_operator: PathBuf,
    log_operator_spki: Vec<u8>,
    ca_restricted_cert: PathBuf,
    ca_restricted_key: PathBuf,
    ca_public_cert: PathBuf,
    ca_public_key: PathBuf,
    cose_spki: PathBuf,
    cose_spki_der: Vec<u8>,
    cose_key: PathBuf,
    ra_sqlite: PathBuf,
    ra_cert: PathBuf,
    ra_key: PathBuf,
    ra_client_cert: PathBuf,
    ra_client_key: PathBuf,
    ca_raw: Vec<u8>,
    mirror_raw: Vec<u8>,
}

fn bootstrap(dir: &Path) -> Material {
    let pki = dir.join("pki");
    let ca_dir = dir.join("ca");
    let activity = dir.join("activity");
    let ra = dir.join("ra");
    for path in [&pki, &ca_dir, &activity, &ra] {
        std::fs::create_dir_all(path).expect("mkdir");
    }
    let not_before = time::OffsetDateTime::now_utc()
        .checked_sub(time::Duration::seconds(60))
        .expect("not before");
    let root_after = not_before
        .checked_add(time::Duration::days(1))
        .expect("root lifetime");
    let leaf_after = not_before
        .checked_add(time::Duration::hours(1))
        .expect("leaf lifetime");

    let (server_params, server_key, server_cert) =
        root("arkavo-testbed-server-root", not_before, root_after);
    let (client_params, client_key, client_cert) =
        root("arkavo-testbed-client-root", not_before, root_after);
    let server_root_pem = server_cert.pem();
    let client_root_pem = client_cert.pem();
    let server_root = pki.join("server-root.pem");
    let client_root = pki.join("client-root.pem");
    write_public(&server_root, server_root_pem.as_bytes());
    write_private(
        &pki.join("server-root.key"),
        server_key.serialize_pem().as_bytes(),
    );
    write_public(&client_root, client_root_pem.as_bytes());
    write_private(
        &pki.join("client-root.key"),
        client_key.serialize_pem().as_bytes(),
    );

    let issuer = Issuer::new(server_params, server_key);
    let (ra_cert, ra_key) = server_leaf(&issuer, "arkavo-testbed-ra-tls", not_before, leaf_after);
    let (ca_public_cert, ca_public_key) =
        server_leaf(&issuer, "arkavo-testbed-ca-public", not_before, leaf_after);
    let (ca_restricted_cert, ca_restricted_key) = server_leaf(
        &issuer,
        "arkavo-testbed-ca-restricted",
        not_before,
        leaf_after,
    );
    let (activity_cert, activity_key) =
        server_leaf(&issuer, "arkavo-testbed-activity", not_before, leaf_after);
    let client_issuer = Issuer::new(client_params, client_key);
    let (ra_client_cert, ra_client_key) = client_leaf(&client_issuer, not_before, leaf_after);

    let ra_cert_path = pki.join("ra-server.pem");
    let ra_key_path = pki.join("ra-server.key");
    let ca_public_cert_path = pki.join("ca-public.pem");
    let ca_public_key_path = pki.join("ca-public.key");
    let ca_restricted_cert_path = pki.join("ca-restricted.pem");
    let ca_restricted_key_path = pki.join("ca-restricted.key");
    let activity_cert_path = pki.join("activity.pem");
    let activity_key_path = pki.join("activity.key");
    let ra_client_cert_path = pki.join("ra-client.pem");
    let ra_client_key_path = pki.join("ra-client.key");
    write_public(&ra_cert_path, ra_cert.pem().as_bytes());
    write_private(&ra_key_path, ra_key.serialize_pem().as_bytes());
    write_public(&ca_public_cert_path, ca_public_cert.pem().as_bytes());
    write_private(
        &ca_public_key_path,
        ca_public_key.serialize_pem().as_bytes(),
    );
    write_public(
        &ca_restricted_cert_path,
        ca_restricted_cert.pem().as_bytes(),
    );
    write_private(
        &ca_restricted_key_path,
        ca_restricted_key.serialize_pem().as_bytes(),
    );
    write_public(&activity_cert_path, activity_cert.pem().as_bytes());
    write_private(&activity_key_path, activity_key.serialize_pem().as_bytes());
    write_public(&ra_client_cert_path, ra_client_cert.pem().as_bytes());
    write_private(
        &ra_client_key_path,
        ra_client_key.serialize_pem().as_bytes(),
    );

    let cosigner = MlDsaKey::generate(MlDsaLevel::L44).expect("cosigner");
    let operator = MlDsaKey::generate(MlDsaLevel::L87).expect("log operator");
    let cose = MlDsaKey::generate(MlDsaLevel::L87).expect("cose");
    let cosigner_path = ca_dir.join("cosigner.pem");
    cosigner
        .write_pem_file(&cosigner_path)
        .expect("cosigner pem");
    let log_operator_path = ca_dir.join("log-operator.pem");
    operator
        .write_pem_file(&log_operator_path)
        .expect("operator pem");
    let cose_path = ra.join("cose.pem");
    cose.write_pem_file(&cose_path).expect("cose pem");

    let mut seed = [0u8; 32];
    SystemRandom::new().fill(&mut seed).expect("seed");
    let signing = SigningKey::<MlDsa44>::from_seed(&B32::from(seed));
    let encoded = signing.verifying_key().encode();
    let mirror_public =
        MlDsaPublicKey::from_raw(MlDsaLevel::L44, encoded.as_ref()).expect("mirror");
    let mirror_pem = pem_encode(
        "PRIVATE KEY",
        EncodePrivateKey::to_pkcs8_der(&signing)
            .expect("mirror pkcs8")
            .as_bytes(),
    );
    write_private(&activity.join("mirror.pem"), mirror_pem.as_bytes());
    let mirror_seed = activity.join("mirror.seed");
    write_private(&mirror_seed, &seed);
    let mirror_spki = activity.join("mirror.spki.pem");
    write_public(
        &mirror_spki,
        pem_encode("PUBLIC KEY", &mirror_public.spki_der()).as_bytes(),
    );
    let cose_spki = ra.join("cose.spki.pem");
    write_public(
        &cose_spki,
        pem_encode("PUBLIC KEY", &cose.public_key().spki_der()).as_bytes(),
    );
    let ca_public_raw = ca_dir.join("cosigner.raw");
    write_public(&ca_public_raw, cosigner.public_key().raw());

    let server_spki = cert_spki(&server_root_pem);
    let client_spki = cert_spki(&client_root_pem);
    let leaves = [
        cert_spki(&ra_cert.pem()),
        cert_spki(&ca_public_cert.pem()),
        cert_spki(&ca_restricted_cert.pem()),
        cert_spki(&activity_cert.pem()),
        cert_spki(&ra_client_cert.pem()),
    ];
    let cosigner_spki = cosigner.public_key().spki_der();
    let log_operator_spki = operator.public_key().spki_der();
    let mirror_spki_der = mirror_public.spki_der();
    let cose_spki_der = cose.public_key().spki_der();
    for root_spki in [&server_spki, &client_spki] {
        assert_ne!(root_spki, &cosigner_spki);
        assert_ne!(root_spki, &log_operator_spki);
        assert_ne!(root_spki, &mirror_spki_der);
        assert_ne!(root_spki, &cose_spki_der);
    }
    let mut all = vec![
        server_spki,
        client_spki,
        cosigner_spki,
        log_operator_spki.clone(),
        mirror_spki_der,
        cose_spki_der.clone(),
    ];
    all.extend(leaves);
    for (left, right) in all
        .iter()
        .enumerate()
        .flat_map(|(index, left)| all.iter().skip(index + 1).map(move |right| (left, right)))
    {
        assert_ne!(left, right);
    }

    Material {
        server_root,
        server_root_pem,
        client_root,
        client_root_pem,
        activity_cert: activity_cert_path,
        activity_key: activity_key_path,
        activity_dir: activity.join("data"),
        mirror_seed,
        mirror_spki,
        ca_public: ca_public_raw,
        ca_log: ca_dir.join("log"),
        ca_sqlite: ca_dir.join("index.sqlite"),
        cosigner: cosigner_path,
        log_operator: log_operator_path,
        log_operator_spki,
        ca_restricted_cert: ca_restricted_cert_path,
        ca_restricted_key: ca_restricted_key_path,
        ca_public_cert: ca_public_cert_path,
        ca_public_key: ca_public_key_path,
        cose_spki,
        cose_spki_der,
        cose_key: cose_path,
        ra_sqlite: ra.join("ra.sqlite"),
        ra_cert: ra_cert_path,
        ra_key: ra_key_path,
        ra_client_cert: ra_client_cert_path,
        ra_client_key: ra_client_key_path,
        ca_raw: cosigner.public_key().raw().to_vec(),
        mirror_raw: encoded.as_slice().to_vec(),
    }
}

fn root(
    cn: &str,
    not_before: time::OffsetDateTime,
    not_after: time::OffsetDateTime,
) -> (CertificateParams, KeyPair, rcgen::Certificate) {
    let key = KeyPair::generate_for(&PKCS_ML_DSA_87).expect("root key");
    let mut params = CertificateParams::default();
    params.not_before = not_before;
    params.not_after = not_after;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.distinguished_name.push(DnType::CommonName, cn);
    let cert = params.self_signed(&key).expect("root");
    (params, key, cert)
}

fn server_leaf(
    issuer: &Issuer<'_, KeyPair>,
    cn: &str,
    not_before: time::OffsetDateTime,
    not_after: time::OffsetDateTime,
) -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("leaf key");
    let mut params = CertificateParams::new(vec!["127.0.0.1".into()]).expect("leaf params");
    params.not_before = not_before;
    params.not_after = not_after;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.distinguished_name.push(DnType::CommonName, cn);
    let cert = params.signed_by(&key, issuer).expect("leaf");
    (cert, key)
}

fn client_leaf(
    issuer: &Issuer<'_, KeyPair>,
    not_before: time::OffsetDateTime,
    not_after: time::OffsetDateTime,
) -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("client key");
    let mut params = CertificateParams::default();
    params.not_before = not_before;
    params.not_after = not_after;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params
        .distinguished_name
        .push(DnType::CommonName, "arkavo-testbed-ra");
    let cert = params.signed_by(&key, issuer).expect("client leaf");
    (cert, key)
}

fn cert_spki(pem: &str) -> Vec<u8> {
    let der = pem_decode(pem, "CERTIFICATE").expect("certificate");
    let parsed = Certificate::from_der(&der).expect("x509");
    parsed
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .expect("spki")
}

async fn fetch_bundle(http: &PqHttpsClient, dir: &Path, pki: &Material) -> Vec<u8> {
    let response = http
        .get("https://127.0.0.1:8443/trust/bundle.json")
        .await
        .expect("bundle");
    assert_eq!(response.status(), 200);
    let bytes = response.into_body();
    let path = dir.join("bundle.json");
    std::fs::write(&path, &bytes).expect("write bundle");
    assert_eq!(std::fs::read(&path).expect("read bundle"), bytes);
    assert_no_root_pem_leakage(&bytes, None, pki);
    let doc: serde_json::Value = serde_json::from_slice(&bytes).expect("bundle json");
    assert!(doc.get("x509_roots_pem").is_none());
    assert!(doc["mtc_cas"][0].get("crl_urls").is_none());
    let ranges = doc["mtc_cas"][0]["revoked_ranges"]
        .as_array()
        .expect("ranges");
    assert!(
        ranges
            .iter()
            .any(|range| range == &serde_json::json!(["0", "281474976710656"]))
    );
    assert!(ranges.iter().any(|range| {
        range == &serde_json::json!(["1688849860263936", "18446744073709551616"])
    }));
    bytes
}

async fn fetch_signed_bundle(http: &PqHttpsClient, pki: &Material) -> Vec<u8> {
    let index_resp = http
        .get("https://127.0.0.1:8443/trust")
        .await
        .expect("trust index");
    assert_eq!(index_resp.status(), 200);
    let index: serde_json::Value =
        serde_json::from_slice(index_resp.body()).expect("trust index json");
    assert_eq!(
        index["signed_bundle_url"],
        "https://127.0.0.1:8443/trust/bundle.cose"
    );
    let response = http
        .get("https://127.0.0.1:8443/trust/bundle.cose")
        .await
        .expect("signed bundle");
    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(arkavo_ca_api::COSE_SIGN1_MEDIA_TYPE)
    );
    let bytes = response.into_body();
    assert!(!bytes.is_empty());
    let sign1 = <coset::CoseSign1 as coset::TaggedCborSerializable>::from_tagged_slice(&bytes)
        .expect("cose sign1");
    let payload = sign1.payload.as_deref().expect("cose payload");
    assert_no_root_pem_leakage(payload, Some(&bytes), pki);
    bytes
}

fn pem_body_compact(pem: &str) -> String {
    pem.lines()
        .filter(|line| !line.starts_with("-----"))
        .map(str::trim)
        .collect()
}

fn assert_text_clean(text: &str, forbidden_pems: &[&str], forbidden_b64: &[&str]) {
    let normalized = text.replace("\r\n", "\n");
    let compact: String = text
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    for pem in forbidden_pems {
        assert!(!normalized.contains(pem), "bundle JSON leaked root PEM");
    }
    for body in forbidden_b64 {
        assert!(
            !compact.contains(body),
            "bundle JSON leaked root certificate body"
        );
    }
}

fn assert_json_strings_clean(
    value: &serde_json::Value,
    forbidden_pems: &[&str],
    forbidden_b64: &[&str],
) {
    match value {
        serde_json::Value::String(text) => {
            assert_text_clean(text, forbidden_pems, forbidden_b64);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                assert_json_strings_clean(item, forbidden_pems, forbidden_b64);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, item) in map {
                assert_text_clean(key, forbidden_pems, forbidden_b64);
                assert_json_strings_clean(item, forbidden_pems, forbidden_b64);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

fn assert_no_root_pem_leakage(json_bytes: &[u8], raw_envelope: Option<&[u8]>, pki: &Material) {
    let server_b64 = pem_body_compact(&pki.server_root_pem);
    let client_b64 = pem_body_compact(&pki.client_root_pem);
    assert!(!server_b64.is_empty());
    assert!(!client_b64.is_empty());
    let server_der = pem_decode(&pki.server_root_pem, "CERTIFICATE").expect("server root der");
    let client_der = pem_decode(&pki.client_root_pem, "CERTIFICATE").expect("client root der");
    for blob in std::iter::once(json_bytes).chain(raw_envelope) {
        assert!(!blob.windows(server_der.len()).any(|w| w == server_der));
        assert!(!blob.windows(client_der.len()).any(|w| w == client_der));
        assert!(
            !blob
                .windows(pki.server_root_pem.len())
                .any(|w| w == pki.server_root_pem.as_bytes())
        );
        assert!(
            !blob
                .windows(pki.client_root_pem.len())
                .any(|w| w == pki.client_root_pem.as_bytes())
        );
    }
    let doc: serde_json::Value = serde_json::from_slice(json_bytes).expect("bundle payload json");
    assert_json_strings_clean(
        &doc,
        &[&pki.server_root_pem, &pki.client_root_pem],
        &[&server_b64, &client_b64],
    );
}

async fn audit_log(http: &PqHttpsClient, cert: &SubscriberCertificate, pki: &Material) {
    let origin_hash = sha256_hex(ORIGIN.as_bytes());
    let ca_url = "https://127.0.0.1:8700/mtc/ca/32473.1001/1/checkpoint";
    let monitor_url = format!("https://127.0.0.1:8700/mtc/{origin_hash}/checkpoint");
    let ca_checkpoint = get_bytes(http, ca_url).await;
    let monitor_checkpoint = get_bytes(http, &monitor_url).await;
    assert_eq!(ca_checkpoint, monitor_checkpoint);
    let note = Note::from_bytes(&ca_checkpoint).expect("note");
    let ca_key = decode_vk(&pki.ca_raw);
    let mirror_key = decode_vk(&pki.mirror_raw);
    let list = VerifierList::new(vec![
        Box::new(SubtreeV1NoteVerifier::new(
            KeyName::new(CA_NAME.to_owned()).expect("ca name"),
            ca_key,
        )),
        Box::new(SubtreeV1NoteVerifier::new(
            KeyName::new(MIRROR_NAME.to_owned()).expect("mirror name"),
            mirror_key,
        )),
    ]);
    let (verified, unverified) = note.verify(&list).expect("checkpoint signatures");
    assert_eq!(verified.len(), 2);
    assert!(unverified.is_empty());
    let text = CheckpointText::from_bytes(note.text()).expect("checkpoint text");
    assert_eq!(text.origin(), ORIGIN);
    let entry = cert
        .log_entry()
        .expect("log entry")
        .encode()
        .expect("entry");
    let leaf = cert
        .log_entry()
        .expect("log entry")
        .record_hash()
        .expect("leaf");
    let subtree_hash = evaluate_inclusion(&cert.proof, cert.index, leaf).expect("inclusion");
    let subtree = Subtree::new(cert.proof.start, cert.proof.end).expect("subtree");
    let reader = ActivityTiles {
        client: http.clone(),
        base: "https://127.0.0.1:8700/mtc/ca/32473.1001/1".to_owned(),
    };
    let hashes = TileHashReader::new(text.size(), *text.hash(), &reader);
    let proof =
        subtree_consistency_proof(text.size(), &subtree, &hashes).expect("consistency proof");
    verify_subtree_consistency_proof(&proof, text.size(), *text.hash(), &subtree, subtree_hash)
        .expect("subtree consistency");

    let full = u64::from(TlogTile::FULL_WIDTH);
    let tile_index = cert.index / full;
    let width = u32::try_from((text.size() - tile_index * full).min(full)).expect("width");
    let path = TlogTile::new(0, tile_index, width, Some(PathElem::Entries)).path();
    let tile = get_bytes(
        http,
        &format!("https://127.0.0.1:8700/mtc/ca/32473.1001/1/{path}"),
    )
    .await;
    let offset = usize::try_from(cert.index % full).expect("offset");
    assert_eq!(entry_at(&tile, offset), entry);
}

fn entry_at(tile: &[u8], offset: usize) -> Vec<u8> {
    let mut rest = tile;
    for _ in 0..offset {
        let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        rest = &rest[2 + len..];
    }
    let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
    rest[2..2 + len].to_vec()
}

struct ActivityTiles {
    client: PqHttpsClient,
    base: String,
}

impl TileReader for ActivityTiles {
    fn height(&self) -> u8 {
        TlogTile::HEIGHT
    }

    fn read_tiles(&self, tiles: &[Tile]) -> Result<Vec<Vec<u8>>, TlogError> {
        let paths: Vec<String> = tiles.iter().map(|tile| tile.path(false)).collect();
        let client = self.client.clone();
        let base = self.base.clone();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                let mut out = Vec::with_capacity(paths.len());
                for path in paths {
                    let response = client
                        .get(&format!("{base}/{path}"))
                        .await
                        .map_err(|_| TlogError::InvalidTile)?;
                    if !response.status().is_success() {
                        return Err(TlogError::InvalidTile);
                    }
                    out.push(response.into_body());
                }
                Ok(out)
            })
        })
    }

    fn save_tiles(&self, _tiles: &[Tile], _data: &[Vec<u8>]) {}
}

fn flipped_cert(cert: &SubscriberCertificate) -> Vec<u8> {
    let mut copy = cert.clone();
    let mut hash = [0x5au8; 32];
    hash[0] ^= 0x01;
    copy.proof.inclusion_proof = vec![Hash(hash)];
    copy.to_der().expect("flipped")
}

fn strip_mirror(cert: &SubscriberCertificate) -> Vec<u8> {
    let mut copy = cert.clone();
    copy.proof
        .signatures
        .retain(|signature| signature.cosigner_id.dotted() == "32473.1001");
    assert_eq!(copy.proof.signatures.len(), 1);
    copy.to_der().expect("stripped")
}

fn subscriber_server(der: &[u8], key_der: &[u8]) -> Arc<ServerConfig> {
    let chain = vec![CertificateDer::from(der.to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec()));
    Arc::new(pqtls::server_config(chain, key, None).expect("subscriber server"))
}

async fn serve_tls(config: Arc<ServerConfig>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("subscriber bind");
    let addr = listener.local_addr().expect("subscriber addr");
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

async fn handshake(
    config: Arc<ClientConfig>,
    addr: SocketAddr,
    sni: &str,
) -> Result<NamedGroup, String> {
    let connector = tokio_rustls::TlsConnector::from(config);
    let stream = TcpStream::connect(addr)
        .await
        .map_err(|err| err.to_string())?;
    let name = ServerName::try_from(sni)
        .map_err(|err| err.to_string())?
        .to_owned();
    match connector.connect(name, stream).await {
        Ok(tls) => {
            let conn = tls.get_ref().1;
            if conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
                return Err(format!("protocol {:?}", conn.protocol_version()));
            }
            conn.negotiated_key_exchange_group()
                .map(rustls::crypto::SupportedKxGroup::name)
                .ok_or_else(|| "missing group".to_owned())
        }
        Err(err) => Err(error_chain(&err)),
    }
}

fn x25519_client(verifier: Arc<MtcServerVerifier>) -> ClientConfig {
    let verifier: Arc<dyn ServerCertVerifier> = verifier;
    let base = rustls_aws::default_provider();
    let provider = CryptoProvider {
        cipher_suites: vec![
            rustls_aws::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls_aws::cipher_suite::TLS13_AES_128_GCM_SHA256,
            rustls_aws::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups: vec![rustls_aws::kx_group::X25519],
        signature_verification_algorithms: PQ_SIGNATURE_ALGORITHMS,
        ..base
    };
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth()
}

fn decode_vk(raw: &[u8]) -> VerifyingKey<MlDsa44> {
    let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa44>::try_from(raw).expect("verifying key");
    VerifyingKey::decode(&encoded)
}

async fn get_bytes(http: &PqHttpsClient, url: &str) -> Vec<u8> {
    let response = http
        .get(url)
        .await
        .unwrap_or_else(|err| panic!("{url}: {err}"));
    assert_eq!(response.status(), 200, "{url}");
    response.into_body()
}

async fn serve_http01(token: String, body: Vec<u8>) {
    let listener = TcpListener::bind("0.0.0.0:80").await.unwrap_or_else(|err| {
        panic!("bind 0.0.0.0:80: {err}");
    });
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let token = token.clone();
            let body = body.clone();
            tokio::spawn(async move {
                let _ = answer_http01(&mut stream, &token, &body).await;
            });
        }
    });
    tokio::task::yield_now().await;
}

async fn answer_http01(stream: &mut TcpStream, token: &str, body: &[u8]) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 8192 {
            return Ok(());
        }
    };
    let header = String::from_utf8_lossy(&buf[..header_end]);
    let path = header
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let expected = format!("/.well-known/acme-challenge/{token}");
    let (status, payload) = if path == expected {
        (200, body)
    } else {
        (404, &[][..])
    };
    let reason = if status == 200 { "OK" } else { "Not Found" };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.write_all(payload).await?;
    Ok(())
}

#[derive(Clone)]
struct PqHttpsClient {
    tls: Arc<ClientConfig>,
}

impl PqHttpsClient {
    async fn send(
        &self,
        method: Method,
        url: &str,
        extra_headers: &[(http::HeaderName, http::HeaderValue)],
        body: Vec<u8>,
    ) -> Result<Response<Vec<u8>>, String> {
        let uri: Uri = url.parse().map_err(|err| format!("uri {url}: {err}"))?;
        if uri.scheme_str() != Some("https") {
            return Err(format!("non-https url: {url}"));
        }
        let authority = uri
            .authority()
            .ok_or_else(|| format!("missing authority: {url}"))?;
        let raw_host = authority.host();
        let connect_host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host)
            .to_owned();
        let port_suffix = authority
            .as_str()
            .strip_prefix(raw_host)
            .ok_or_else(|| format!("invalid authority: {url}"))?;
        let port = if port_suffix.is_empty() {
            443
        } else if let Some(raw_port) = port_suffix.strip_prefix(':') {
            if raw_port.is_empty()
                || raw_port.starts_with('0')
                || !raw_port.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(format!("invalid port: {url}"));
            }
            raw_port
                .parse::<u16>()
                .map_err(|_| format!("invalid port: {url}"))?
        } else {
            return Err(format!("invalid authority: {url}"));
        };
        let path_and_query = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);

        let mut builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(http::header::HOST, authority.as_str())
            .header(http::header::CONNECTION, "close");
        if !body.is_empty() {
            builder = builder.header(http::header::CONTENT_LENGTH, body.len());
        }
        for (name, value) in extra_headers {
            builder = builder.header(name.clone(), value.clone());
        }
        let request = builder
            .body(Full::new(bytes::Bytes::from(body)))
            .map_err(|err| err.to_string())?;
        let tls = Arc::clone(&self.tls);

        tokio::time::timeout(Duration::from_secs(20), async move {
            let tcp = TcpStream::connect((connect_host.as_str(), port))
                .await
                .map_err(|err| err.to_string())?;
            let server_name = ServerName::try_from(connect_host).map_err(|err| err.to_string())?;
            let tls_stream = tokio_rustls::TlsConnector::from(tls)
                .connect(server_name, tcp)
                .await
                .map_err(|err| err.to_string())?;
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .map_err(|err| err.to_string())?;
            struct AbortOnDrop(tokio::task::JoinHandle<()>);
            impl Drop for AbortOnDrop {
                fn drop(&mut self) {
                    self.0.abort();
                }
            }
            let _conn_task = AbortOnDrop(tokio::spawn(async move {
                let _ = conn.await;
            }));
            let response = sender
                .send_request(request)
                .await
                .map_err(|err| err.to_string())?;
            let (parts, body) = response.into_parts();
            let collected = body
                .collect()
                .await
                .map_err(|err| err.to_string())?
                .to_bytes()
                .to_vec();
            Ok(Response::from_parts(parts, collected))
        })
        .await
        .map_err(|_| format!("timeout: {url}"))?
    }

    async fn get(&self, url: &str) -> Result<Response<Vec<u8>>, String> {
        self.send(Method::GET, url, &[], Vec::new()).await
    }

    async fn head(&self, url: &str) -> Result<Response<Vec<u8>>, String> {
        self.send(Method::HEAD, url, &[], Vec::new()).await
    }

    async fn post(
        &self,
        url: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<Response<Vec<u8>>, String> {
        let headers = [(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_str(content_type).map_err(|err| err.to_string())?,
        )];
        self.send(Method::POST, url, &headers, body).await
    }
}

fn infra_client(server_root_pem: &str) -> PqHttpsClient {
    let certs = pqtls::certs_from_pem(server_root_pem).expect("server root");
    let mut roots = RootCertStore::empty();
    for cert in &certs {
        roots.add(cert.clone()).expect("add root");
    }
    assert_eq!(roots.len(), 1);
    let config = pqtls::client_config(roots, None).expect("infra client");
    PqHttpsClient {
        tls: Arc::new(config),
    }
}

struct PqHttp {
    client: PqHttpsClient,
}

impl HttpClient for PqHttp {
    fn request(
        &self,
        req: http::Request<BodyWrapper<bytes::Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, Error>> + Send>> {
        let client = self.client.clone();
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            let bytes = body
                .collect()
                .await
                .unwrap_or_else(|never| match never {})
                .to_bytes();
            let mut extra = Vec::new();
            for (name, value) in &parts.headers {
                if name == http::header::HOST
                    || name == http::header::CONTENT_LENGTH
                    || name == http::header::TRANSFER_ENCODING
                    || name == http::header::CONNECTION
                {
                    continue;
                }
                extra.push((name.clone(), value.clone()));
            }
            let response = client
                .send(parts.method, &parts.uri.to_string(), &extra, bytes.to_vec())
                .await
                .map_err(|err| Error::Other(Box::new(std::io::Error::other(err))))?;
            let (resp_parts, payload) = response.into_parts();
            let mut out = Response::builder().status(resp_parts.status);
            for (name, value) in &resp_parts.headers {
                out = out.header(name.clone(), value.clone());
            }
            let response = out.body(BodyWrapper::from(payload)).map_err(Error::Http)?;
            Ok(BytesResponse::from(response))
        })
    }
}

async fn signed_empty(
    http: &PqHttpsClient,
    account: &Account,
    creds: &AccountCredentials,
    url: &str,
) -> Response<Vec<u8>> {
    let nonce_url = "https://127.0.0.1:8444/acme/new-nonce";
    let nonce_response = http.head(nonce_url).await.expect("nonce");
    assert_eq!(nonce_response.status(), 200);
    let nonce = nonce_response
        .headers()
        .get("replay-nonce")
        .and_then(|value| value.to_str().ok())
        .expect("replay-nonce")
        .to_owned();
    let protected = serde_json::json!({
        "alg": "ES256",
        "kid": account.id(),
        "nonce": nonce,
        "url": url,
    });
    let protected_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected).expect("protected"));
    let input = format!("{protected_b64}.");
    let key = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        creds.private_key().secret_pkcs8_der(),
    )
    .expect("account key");
    let signature = key
        .sign(&SystemRandom::new(), input.as_bytes())
        .expect("sign");
    let body = serde_json::json!({
        "protected": protected_b64,
        "payload": "",
        "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
    });
    http.post(
        url,
        "application/jose+json",
        serde_json::to_vec(&body).expect("body"),
    )
    .await
    .expect("certificate download")
}

fn spawn(bin: &Path, args: &[&str], log: Arc<Mutex<String>>) -> Proc {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| panic!("spawn {}: {err}", bin.display()));
    let stderr = child.stderr.take().expect("stderr");
    thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if let Ok(mut guard) = log.lock() {
                        guard.push_str(&line);
                    }
                }
            }
        }
    });
    Proc { child }
}

async fn wait_tcp(addr: &str, proc: &mut Proc, label: &str, log: &Mutex<String>) {
    for _ in 0..200 {
        if let Some(status) = proc.child.try_wait().expect("try_wait") {
            panic!("{label} exited {status}\n{}", log.lock().expect("log"));
        }
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "{label} did not listen on {addr}\n{}",
        log.lock().expect("log")
    );
}

fn build_bin(dir: &Path, target: &Path, package: &str, bin: &str) -> PathBuf {
    let output = Command::new("cargo")
        .current_dir(dir)
        .env("CARGO_TARGET_DIR", target)
        .args([
            "build",
            "--offline",
            "-p",
            package,
            "--bin",
            bin,
            "--message-format=json",
        ])
        .output()
        .unwrap_or_else(|err| panic!("cargo {bin}: {err}"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "cargo build -p {package} --bin {bin} failed\n{stderr}\n{stdout}"
    );
    let mut path = None;
    for line in stdout.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if value["reason"] != "compiler-artifact" || value["target"]["name"] != bin {
            continue;
        }
        if let Some(executable) = value["executable"].as_str() {
            path = Some(PathBuf::from(executable));
        }
    }
    path.unwrap_or_else(|| panic!("no executable for {bin}\n{stdout}"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repo root")
}

fn write_private(path: &Path, bytes: &[u8]) {
    write_mode(path, bytes, 0o600);
}

fn write_public(path: &Path, bytes: &[u8]) {
    write_mode(path, bytes, 0o644);
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .unwrap_or_else(|err| panic!("create {}: {err}", path.display()));
    file.write_all(bytes).expect("write");
    file.set_permissions(std::fs::Permissions::from_mode(mode))
        .expect("mode");
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf8 path")
}

fn flag<'a>(args: &'a [String], name: &str) -> &'a str {
    let index = args
        .iter()
        .position(|arg| arg == name)
        .unwrap_or_else(|| panic!("missing {name}"));
    args.get(index + 1)
        .map(String::as_str)
        .unwrap_or_else(|| panic!("missing {name} value"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    digest.as_ref().iter().fold(String::new(), |mut out, byte| {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn error_chain(err: &std::io::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut source = std::error::Error::source(err);
    while let Some(next) = source {
        parts.push(next.to_string());
        if let Some(tls) = next.downcast_ref::<rustls::Error>() {
            parts.push(format!("{tls:?}"));
        }
        source = std::error::Error::source(next);
    }
    parts.join(" | ")
}

fn log_text(logs: &Logs) -> String {
    format!(
        "--- activity ---\n{}\n--- ca ---\n{}\n--- ra ---\n{}",
        logs.activity.lock().expect("activity log"),
        logs.ca.lock().expect("ca log"),
        logs.ra.lock().expect("ra log"),
    )
}
