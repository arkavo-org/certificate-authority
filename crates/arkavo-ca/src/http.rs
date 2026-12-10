//! Restricted COSE API and public MTC trust endpoints.
//!
//! Request handlers leave a row `logged`. [`CaHttp::publish_once`] promotes rows the mirror accepts.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::Mutex;

use arkavo_ca_api::envelope::verify_request;
use arkavo_ca_api::keys::pem_encode;
use arkavo_ca_api::{
    COSE_SIGN1_MEDIA_TYPE, EnvelopeError, IssuanceState, IssueRequest, IssueResponse, MlDsaLevel,
    MlDsaPublicKey, Operation, PROBLEM_MEDIA_TYPE, Problem, Profile, ReplayGuard, StatusRequest,
    StatusResponse, VerifierPolicy,
};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use der::Encode;
use http::{HeaderMap, HeaderValue, StatusCode};
use serde::Serialize;

use crate::{Client, IssueError, Issuer, Signer, SignerRole};

const AUDIENCE: &str = "oid/1.3.6.1.4.1.32473.1001";
const CA_ID: &str = "32473.1001";
const MIRROR_ID: &str = "32473.1002";
const LOG_PREFIX: &str = "https://127.0.0.1:8700/mtc/ca/32473.1001";
const MIRROR_OPERATOR: &str = "Arkavo Activity; same operator; not independent";
const UNAUTHORIZED: &str = "urn:arkavo:ca:error:unauthorized";
const REPLAY: &str = "urn:arkavo:ca:error:replay";
const MALFORMED: &str = "urn:arkavo:ca:error:malformed";
const NOT_FOUND: &str = "urn:arkavo:ca:error:not-found";
const INTERNAL: &str = "urn:arkavo:ca:error:internal";

/// Why the HTTP service could not be constructed.
#[derive(Debug, thiserror::Error)]
pub enum CaHttpError {
    /// The issuance log or index could not be opened.
    #[error(transparent)]
    Issue(#[from] IssueError),
    /// The CA certificate or a trust anchor id could not be encoded.
    #[error(transparent)]
    Mtc(#[from] mtc::Error),
    /// A configured key or origin is not usable.
    #[error("{0}")]
    Config(&'static str),
}

/// Inputs for [`CaHttp::open`]. The mirror key is a public key, not a [`Signer`].
pub struct CaHttpConfig {
    /// Issuance log directory.
    pub log_dir: PathBuf,
    /// SQLite index, created mode `0600`.
    pub database: PathBuf,
    /// CA cosigner. Signs log checkpoints and covering subtrees.
    pub signer: Arc<dyn Signer>,
    /// Mirror cosigner public key. Not wrapped in [`Signer`].
    pub mirror: MlDsaPublicKey,
    /// Registered RA COSE public key. ML-DSA-87.
    pub client_key: MlDsaPublicKey,
    /// Origin used in trust URLs, without a trailing slash.
    pub public_origin: String,
}

/// Shared CA HTTP state. Cheap to clone.
#[derive(Clone)]
pub struct CaHttp {
    inner: Arc<Inner>,
}

struct Inner {
    issuer: Mutex<Issuer>,
    publish_lock: Mutex<()>,
    signer: Arc<dyn Signer>,
    mirror: MlDsaPublicKey,
    client: Client,
    client_key: MlDsaPublicKey,
    guard: ReplayGuard,
    origin: String,
    bundle_json: Vec<u8>,
    ca_pem: String,
}

impl CaHttp {
    /// Opens the log and index and builds the MTC trust bundle.
    ///
    /// # Errors
    ///
    /// Fails when the log, database, cosigner role, or trust material is unusable.
    pub fn open(config: CaHttpConfig) -> Result<Self, CaHttpError> {
        if config.signer.role() != SignerRole::CaCosigner {
            return Err(CaHttpError::Config("signer must be the CA cosigner"));
        }
        if config.mirror.level() != MlDsaLevel::L44 {
            return Err(CaHttpError::Config("mirror public key must be ML-DSA-44"));
        }
        if config.client_key.level() != MlDsaLevel::L87 {
            return Err(CaHttpError::Config("RA client key must be ML-DSA-87"));
        }
        let origin = config.public_origin.trim_end_matches('/').to_owned();
        if !origin.starts_with("https://") {
            return Err(CaHttpError::Config("public origin must be https"));
        }
        let (bundle_json, ca_pem) = trust_documents(config.signer.as_ref(), &config.mirror)?;
        let issuer = Issuer::open(&config.log_dir, config.signer.as_ref(), &config.database)?;
        let client = Client {
            kid: config.client_key.key_id(),
            profiles: vec![Profile::MtcTlsServer],
            namespace_suffix: ".test".to_owned(),
        };
        Ok(Self {
            inner: Arc::new(Inner {
                issuer: Mutex::new(issuer),
                publish_lock: Mutex::new(()),
                signer: config.signer,
                mirror: config.mirror,
                client,
                client_key: config.client_key,
                guard: ReplayGuard::default(),
                origin,
                bundle_json,
                ca_pem,
            }),
        })
    }

    /// Entries currently in the issuance log.
    ///
    /// # Errors
    ///
    /// Fails when the issuance log cannot be read.
    pub async fn log_size(&self) -> Result<u64, IssueError> {
        let issuer = self.inner.issuer.lock().await;
        Ok(issuer.log().size())
    }

    /// One mirror handshake. Releases the issuer lock across network I/O.
    ///
    /// # Errors
    ///
    /// Returns the mirror error. A failure leaves rows `logged`.
    pub async fn publish_once(
        &self,
        mirror_url: &str,
        mirror_root: Option<&str>,
    ) -> Result<(), crate::mirror::MirrorError> {
        let _publish = self.inner.publish_lock.lock().await;
        crate::mirror::publish_locked(
            &self.inner.issuer,
            self.inner.signer.as_ref(),
            &self.inner.mirror,
            mirror_url,
            mirror_root,
        )
        .await
    }
}

/// `POST /v1/issue` and `/v1/issue/status`.
pub fn restricted_router(state: CaHttp) -> Router {
    Router::new()
        .route("/v1/issue", post(issue))
        .route("/v1/issue/status", post(issue_status))
        .with_state(state)
}

/// Public MTC trust routes.
pub fn public_router(state: CaHttp) -> Router {
    Router::new()
        .route("/trust", get(trust_index))
        .route("/trust/bundle.json", get(trust_bundle))
        .route("/trust/mtc-ca-1001.pem", get(ca_pem))
        .with_state(state)
}

async fn issue(
    State(state): State<CaHttp>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    state.handle_issue(&headers, &body).await
}

async fn issue_status(
    State(state): State<CaHttp>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    state.handle_status(&headers, &body).await
}

async fn trust_index(State(state): State<CaHttp>) -> axum::response::Response {
    let origin = &state.inner.origin;
    json_response(
        StatusCode::OK,
        &TrustIndex {
            bundle_url: format!("{origin}/trust/bundle.json"),
            ca_certificate_url: format!("{origin}/trust/mtc-ca-1001.pem"),
        },
    )
}

async fn trust_bundle(State(state): State<CaHttp>) -> axum::response::Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        state.inner.bundle_json.clone(),
    )
        .into_response()
}

async fn ca_pem(State(state): State<CaHttp>) -> axum::response::Response {
    pem_response(&state.inner.ca_pem)
}

impl CaHttp {
    async fn handle_issue(&self, headers: &HeaderMap, body: &[u8]) -> axum::response::Response {
        let verified = match self.verify(headers, body, Operation::Issue) {
            Ok(verified) => verified,
            Err(response) => return response,
        };
        let request = match verified.body::<IssueRequest>() {
            Ok(request) => request,
            Err(_) => return problem(StatusCode::BAD_REQUEST, MALFORMED, Some("malformed")),
        };
        let now = match unix_now() {
            Ok(now) => now,
            Err(response) => return response,
        };
        let mut issuer = self.lock().await;
        let logged = match issuer.issue(&self.inner.client, &verified.kid, &request, now) {
            Ok(logged) => logged,
            Err(err) => return issue_problem(&err),
        };
        json_response(
            StatusCode::ACCEPTED,
            &IssueResponse {
                issuance_id: logged.issuance_id,
                state: logged.state,
                serial: logged.serial,
                log_number: Some(logged.log_number),
                index: Some(logged.index),
                retry_after: 1,
            },
        )
    }

    async fn handle_status(&self, headers: &HeaderMap, body: &[u8]) -> axum::response::Response {
        let verified = match self.verify(headers, body, Operation::IssueStatus) {
            Ok(verified) => verified,
            Err(response) => return response,
        };
        let request = match verified.body::<StatusRequest>() {
            Ok(request) => request,
            Err(_) => return problem(StatusCode::BAD_REQUEST, MALFORMED, Some("malformed")),
        };
        let issuer = self.lock().await;
        let record = match issuer.status_for_client(&verified.kid, &request.issuance_id) {
            Ok(record) => record,
            Err(err) => return issue_problem(&err),
        };
        if record.state == IssuanceState::Rejected {
            return problem(StatusCode::NOT_FOUND, NOT_FOUND, None);
        }
        let certificate_pem = if record.state == IssuanceState::Issued {
            record.certificate_pem
        } else {
            None
        };
        json_response(
            StatusCode::OK,
            &StatusResponse {
                state: record.state,
                serial: record.serial,
                certificate_pem,
                landmark_certificate_pem: None,
                not_before: Some(record.not_before),
                not_after: Some(record.not_after),
                detail: None,
            },
        )
    }

    fn verify(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        op: Operation,
    ) -> Result<arkavo_ca_api::VerifiedRequest, axum::response::Response> {
        if !is_cose(headers) {
            return Err(problem(StatusCode::UNAUTHORIZED, UNAUTHORIZED, None));
        }
        let now = unix_now()?;
        let key = &self.inner.client_key;
        verify_request(
            body,
            |kid| {
                if kid == key.key_id() {
                    Some(key.clone())
                } else {
                    None
                }
            },
            &VerifierPolicy::new(AUDIENCE),
            &self.inner.guard,
            op,
            now,
        )
        .map_err(|err| envelope_problem(&err))
    }

    async fn lock(&self) -> tokio::sync::MutexGuard<'_, Issuer> {
        self.inner.issuer.lock().await
    }
}

fn is_cose(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        == Some(COSE_SIGN1_MEDIA_TYPE)
}

fn unix_now() -> Result<u64, axum::response::Response> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None))?;
    if secs == 0 {
        return Err(problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None));
    }
    Ok(secs)
}

fn envelope_problem(err: &EnvelopeError) -> axum::response::Response {
    match err {
        EnvelopeError::Replay => problem(StatusCode::UNAUTHORIZED, REPLAY, Some("replay")),
        EnvelopeError::Malformed(_)
        | EnvelopeError::UnknownKey
        | EnvelopeError::BadSignature
        | EnvelopeError::Rejected(_)
        | EnvelopeError::Key(_) => problem(StatusCode::UNAUTHORIZED, UNAUTHORIZED, None),
    }
}

fn issue_problem(err: &IssueError) -> axum::response::Response {
    if matches!(err, IssueError::Policy { .. }) {
        tracing::warn!(
            problem_type = err.problem_type(),
            reason = err.detail().unwrap_or("policy"),
            "issuance.rejected"
        );
    }
    let status =
        StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    problem(status, err.problem_type(), err.detail())
}

fn problem(status: StatusCode, kind: &str, detail: Option<&str>) -> axum::response::Response {
    let body = Problem {
        kind: kind.to_owned(),
        title: problem_title(status).to_owned(),
        status: status.as_u16(),
        detail: detail.map(str::to_owned),
    };
    match serde_json::to_vec(&body) {
        Ok(bytes) => (
            status,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static(PROBLEM_MEDIA_TYPE),
            )],
            bytes,
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn problem_title(status: StatusCode) -> &'static str {
    match status.as_u16() {
        400 => "Malformed",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Internal Server Error",
    }
}

fn json_response(status: StatusCode, body: &impl Serialize) -> axum::response::Response {
    match serde_json::to_vec(body) {
        Ok(bytes) => (
            status,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            bytes,
        )
            .into_response(),
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None),
    }
}

fn pem_response(pem: &str) -> axum::response::Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-pem-file"),
        )],
        pem.as_bytes().to_vec(),
    )
        .into_response()
}

fn trust_documents(
    signer: &dyn Signer,
    mirror: &MlDsaPublicKey,
) -> Result<(Vec<u8>, String), CaHttpError> {
    let spki = mtc::ml_dsa_spki(mtc::MlDsaLevel::L44, signer.public_key().raw())?;
    let built = spki
        .to_der()
        .map_err(|_| CaHttpError::Config("cosigner spki"))?;
    if built != signer.public_key().spki_der() {
        return Err(CaHttpError::Config("cosigner spki mismatch"));
    }
    let not_before = cert_time(2026)?;
    let not_after = cert_time(2036)?;
    let certificate = mtc::CaCertificate {
        serial: vec![1],
        id: mtc::TrustAnchorId::from_dotted(CA_ID)?,
        not_before,
        not_after,
        spki,
        min_serial: mtc::MIN_SERIAL,
        max_serial: mtc::MAX_SERIAL,
        prefix_urls: vec![LOG_PREFIX.to_owned()],
    };
    let pem = pem_encode("CERTIFICATE", &certificate.to_der()?);
    let bundle = BundleDocument {
        version: 1,
        mtc_cas: vec![BundleCa {
            ca_id: CA_ID.to_owned(),
            hash: "sha256".to_owned(),
            ca_certificate_pem: pem.clone(),
            log_prefix_urls: vec![LOG_PREFIX.to_owned()],
            cosigners: vec![
                BundleCosigner {
                    id: CA_ID.to_owned(),
                    role: "ca".to_owned(),
                    algorithm: MlDsaLevel::L44.name().to_owned(),
                    public_key_spki_b64: STANDARD.encode(built),
                    operator: None,
                },
                BundleCosigner {
                    id: MIRROR_ID.to_owned(),
                    role: "mirror".to_owned(),
                    algorithm: MlDsaLevel::L44.name().to_owned(),
                    public_key_spki_b64: STANDARD.encode(mirror.spki_der()),
                    operator: Some(MIRROR_OPERATOR.to_owned()),
                },
            ],
            policy: BundlePolicy {
                require: vec![CA_ID.to_owned()],
                quorum: BundleQuorum {
                    min: 1,
                    of: vec![MIRROR_ID.to_owned()],
                },
            },
            revoked_ranges: vec![
                ["0".to_owned(), "281474976710656".to_owned()],
                [
                    "1688849860263936".to_owned(),
                    "18446744073709551616".to_owned(),
                ],
            ],
        }],
    };
    let json = serde_json::to_vec(&bundle).map_err(|_| CaHttpError::Config("bundle json"))?;
    Ok((json, pem))
}

fn cert_time(year: u16) -> Result<x509_cert::time::Time, CaHttpError> {
    let date =
        der::DateTime::new(year, 1, 1, 0, 0, 0).map_err(|_| CaHttpError::Config("ca time"))?;
    Ok(x509_cert::time::Time::from(date))
}

#[derive(Serialize)]
struct TrustIndex {
    bundle_url: String,
    ca_certificate_url: String,
}

#[derive(Serialize)]
struct BundleDocument {
    version: u32,
    mtc_cas: Vec<BundleCa>,
}

#[derive(Serialize)]
struct BundleCa {
    ca_id: String,
    hash: String,
    ca_certificate_pem: String,
    log_prefix_urls: Vec<String>,
    cosigners: Vec<BundleCosigner>,
    policy: BundlePolicy,
    revoked_ranges: Vec<[String; 2]>,
}

#[derive(Serialize)]
struct BundleCosigner {
    id: String,
    role: String,
    algorithm: String,
    public_key_spki_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    operator: Option<String>,
}

#[derive(Serialize)]
struct BundlePolicy {
    require: Vec<String>,
    quorum: BundleQuorum,
}

#[derive(Serialize)]
struct BundleQuorum {
    min: u32,
    of: Vec<String>,
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use arkavo_ca_api::envelope::sign_request;
    use arkavo_ca_api::keys::MlDsaKey;
    use arkavo_ca_api::pqtls::{client_config, root_store, server_config};
    use arkavo_ca_api::{Identifier, Profile, StatusRequest, Validation, ValidityHint};
    use axum::body::Body;
    use axum_server::tls_rustls::RustlsConfig;
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use http::{HeaderMap, Request, StatusCode};
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65, PKCS_ML_DSA_87,
    };
    use rustls::ClientConfig;
    use rustls::ServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use tower::ServiceExt;

    use super::*;
    use crate::{SignerRole, SoftwareSigner};

    struct Fixture {
        dir: tempfile::TempDir,
        app: CaHttp,
        ra: MlDsaKey,
        cosigner: MlDsaPublicKey,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let pem = dir.path().join("cosigner.pem");
        let signing = MlDsaKey::generate(MlDsaLevel::L44).expect("cosigner");
        signing.write_pem_file(&pem).expect("write cosigner");
        let signer = SoftwareSigner::open(SignerRole::CaCosigner, &pem).expect("open cosigner");
        let cosigner = signer.public_key().clone();
        let mirror = MlDsaKey::generate(MlDsaLevel::L44)
            .expect("mirror")
            .public_key()
            .clone();
        let ra = MlDsaKey::generate(MlDsaLevel::L87).expect("ra");
        let app = CaHttp::open(CaHttpConfig {
            log_dir: dir.path().join("log"),
            database: dir.path().join("ca.db"),
            signer: Arc::new(signer),
            mirror,
            client_key: ra.public_key().clone(),
            public_origin: "https://127.0.0.1:8443".to_owned(),
        })
        .expect("ca http");
        assert!(dir.path().join("ca.db").is_file());
        Fixture {
            dir,
            app,
            ra,
            cosigner,
        }
    }

    fn unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs()
    }

    fn csr_b64(names: &[&str]) -> String {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("ml-dsa-65");
        let owned: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        let params = CertificateParams::new(owned).expect("params");
        let csr = params.serialize_request(&key).expect("csr");
        URL_SAFE_NO_PAD.encode(csr.der())
    }

    fn issue_request(id: &str, profile: Profile, name: &str) -> IssueRequest {
        let now = unix_secs();
        IssueRequest {
            request_id: id.to_owned(),
            profile,
            csr: csr_b64(&[name]),
            identifiers: vec![Identifier {
                kind: "dns".to_owned(),
                value: name.to_owned(),
                validation: Validation {
                    method: "http-01".to_owned(),
                    validated_at: now,
                },
            }],
            validity_hint: ValidityHint::default(),
        }
    }

    fn cose(key: &MlDsaKey, op: Operation, body: &impl serde::Serialize) -> Vec<u8> {
        sign_request(key, "ra", AUDIENCE, op, body, unix_secs()).expect("sign")
    }

    async fn oneshot(
        router: Router,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> (StatusCode, HeaderMap, Bytes) {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(content_type) = content_type {
            builder = builder.header(header::CONTENT_TYPE, content_type);
        }
        let request = builder.body(Body::from(body)).expect("request");
        let response = router.oneshot(request).await.expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body");
        (status, headers, bytes)
    }

    fn content_type(headers: &HeaderMap) -> Option<&str> {
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
    }

    fn problem_of(bytes: &[u8]) -> serde_json::Value {
        serde_json::from_slice(bytes).expect("problem")
    }

    #[tokio::test]
    async fn http_unregistered_cose_key_is_unauthorized() {
        let fixture = fixture();
        let stranger = MlDsaKey::generate(MlDsaLevel::L87).expect("stranger");
        let request = issue_request("req-stranger", Profile::MtcTlsServer, "mtc.example.test");
        let (status, headers, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&stranger, Operation::Issue, &request),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(content_type(&headers), Some(PROBLEM_MEDIA_TYPE));
        let problem = problem_of(&body);
        assert_eq!(problem["type"], UNAUTHORIZED);
        assert!(
            !body
                .windows(request.csr.len())
                .any(|window| window == request.csr.as_bytes())
        );
        assert_eq!(fixture.app.log_size().await.expect("size"), 0);
    }

    #[tokio::test]
    async fn http_mtc_issue_is_logged_without_pem() {
        let fixture = fixture();
        let request = issue_request("req-ok", Profile::MtcTlsServer, "mtc.example.test");
        let (status, headers, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::Issue, &request),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(content_type(&headers), Some("application/json"));
        let issued: serde_json::Value = serde_json::from_slice(&body).expect("issue");
        assert_eq!(issued["state"], "logged");
        assert_eq!(issued["retry_after"], 1);
        assert!(issued.get("certificate_pem").is_none());
        assert!(
            issued["serial"]
                .as_str()
                .is_some_and(|serial| serial.starts_with("0x"))
        );
        let issuance_id = issued["issuance_id"].as_str().expect("id").to_owned();
        let status_body = StatusRequest { issuance_id };
        let (status, _, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue/status",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::IssueStatus, &status_body),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let polled: serde_json::Value = serde_json::from_slice(&body).expect("status");
        assert_eq!(polled["state"], "logged");
        assert_eq!(polled["serial"], issued["serial"]);
        assert!(polled.get("certificate_pem").is_none());
        assert!(
            !body
                .windows(request.csr.len())
                .any(|window| window == request.csr.as_bytes())
        );
        assert_eq!(fixture.app.log_size().await.expect("size"), 1);
    }

    #[tokio::test]
    async fn http_example_com_is_caa_unsupported_and_unknown_status_is_404() {
        let fixture = fixture();
        let before = fixture.app.log_size().await.expect("size");
        let request = issue_request("req-com", Profile::MtcTlsServer, "example.com");
        let (status, headers, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::Issue, &request),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(content_type(&headers), Some(PROBLEM_MEDIA_TYPE));
        let problem = problem_of(&body);
        assert_eq!(problem["type"], "urn:arkavo:ca:error:policy");
        assert_eq!(problem["detail"], "caa-unsupported");
        assert!(
            !body
                .windows(request.csr.len())
                .any(|window| window == request.csr.as_bytes())
        );
        let status_body = StatusRequest {
            issuance_id: "fresh-after-403".to_owned(),
        };
        let (status, _, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue/status",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::IssueStatus, &status_body),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let problem = problem_of(&body);
        assert_eq!(problem["type"], NOT_FOUND);
        assert_ne!(problem["detail"], "rejected");
        assert!(!String::from_utf8_lossy(&body).contains("rejected"));
        assert_eq!(fixture.app.log_size().await.expect("size"), before);
    }

    #[test]
    fn policy_rejection_logs_issuance_rejected() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<Vec<u8>>>);

        impl Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let buf = Capture::default();
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let policy_resp = issue_problem(&IssueError::Policy {
                detail: "caa-unsupported",
            });
            assert_eq!(policy_resp.status(), StatusCode::FORBIDDEN);
            let conflict_resp = issue_problem(&IssueError::Conflict);
            assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
        });
        let logged = String::from_utf8(
            buf.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        )
        .expect("utf8");
        assert_eq!(logged.matches("issuance.rejected").count(), 1, "{logged}");
        assert!(logged.contains("caa-unsupported"), "{logged}");
    }

    #[tokio::test]
    async fn http_trust_bundle_and_index_are_mtc_only() {
        let fixture = fixture();
        let (status, _, body) = oneshot(
            public_router(fixture.app.clone()),
            "GET",
            "/trust/bundle.json",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let bundle: serde_json::Value = serde_json::from_slice(&body).expect("bundle");
        assert_eq!(bundle["version"], 1);
        assert!(bundle.get("x509_roots_pem").is_none());
        let ca = &bundle["mtc_cas"][0];
        assert_eq!(ca["ca_id"], CA_ID);
        assert_eq!(ca["hash"], "sha256");
        assert_eq!(ca["log_prefix_urls"], serde_json::json!([LOG_PREFIX]));
        assert!(ca.get("crl_urls").is_none());
        assert_eq!(
            ca["revoked_ranges"],
            serde_json::json!([
                ["0", "281474976710656"],
                ["1688849860263936", "18446744073709551616"]
            ])
        );
        assert_eq!(ca["policy"]["require"], serde_json::json!([CA_ID]));
        assert_eq!(ca["policy"]["quorum"]["min"], 1);
        assert_eq!(ca["policy"]["quorum"]["of"], serde_json::json!([MIRROR_ID]));
        assert_eq!(ca["cosigners"][0]["role"], "ca");
        assert_eq!(ca["cosigners"][0]["algorithm"], "ML-DSA-44");
        assert!(ca["cosigners"][0].get("operator").is_none());
        assert_eq!(ca["cosigners"][1]["role"], "mirror");
        assert_eq!(ca["cosigners"][1]["id"], MIRROR_ID);
        assert_eq!(ca["cosigners"][1]["operator"], MIRROR_OPERATOR);
        let ca_spki = STANDARD
            .decode(
                ca["cosigners"][0]["public_key_spki_b64"]
                    .as_str()
                    .expect("spki"),
            )
            .expect("b64");
        assert_eq!(ca_spki, fixture.cosigner.spki_der());
        let mirror = MlDsaPublicKey::from_spki_der(
            &STANDARD
                .decode(
                    ca["cosigners"][1]["public_key_spki_b64"]
                        .as_str()
                        .expect("mirror"),
                )
                .expect("mirror b64"),
        )
        .expect("mirror key");
        assert_eq!(mirror.level(), MlDsaLevel::L44);
        assert_ne!(mirror.spki_der(), fixture.cosigner.spki_der());
        let (status, _, pem) = oneshot(
            public_router(fixture.app.clone()),
            "GET",
            "/trust/mtc-ca-1001.pem",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            pem,
            ca["ca_certificate_pem"].as_str().expect("pem").as_bytes()
        );
        let (status, _, index) = oneshot(
            public_router(fixture.app.clone()),
            "GET",
            "/trust",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let index: serde_json::Value = serde_json::from_slice(&index).expect("index");
        assert_eq!(
            index["bundle_url"],
            "https://127.0.0.1:8443/trust/bundle.json"
        );
        assert_eq!(
            index["ca_certificate_url"],
            "https://127.0.0.1:8443/trust/mtc-ca-1001.pem"
        );
        assert!(index.get("x509_roots_url").is_none());
        assert!(index.get("mtc_crl_url").is_none());
        for removed in ["/trust/x509-roots.pem", "/crl/mtc-1001.crl", "/ocsp"] {
            let (status, _, _) = oneshot(
                public_router(fixture.app.clone()),
                "GET",
                removed,
                None,
                Vec::new(),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{removed}");
        }
    }

    #[tokio::test]
    async fn http_idempotent_issue_replay_preserves_issued_state() {
        let fixture = fixture();
        let request = issue_request("req-replay", Profile::MtcTlsServer, "replay.example.test");
        let (status, _, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::Issue, &request),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let first: serde_json::Value = serde_json::from_slice(&body).expect("first");
        let id = first["issuance_id"].as_str().expect("id");
        fixture
            .app
            .lock()
            .await
            .mark_issued(id, "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
            .expect("mark issued");
        let (status, _, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::Issue, &request),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let second: serde_json::Value = serde_json::from_slice(&body).expect("second");
        assert_eq!(second["state"], "issued");
    }

    struct IssuedLeaf {
        cert: rcgen::Certificate,
        key: KeyPair,
    }

    fn test_time() -> time::OffsetDateTime {
        time::OffsetDateTime::now_utc()
    }

    fn root_issuer(
        cn: &str,
        now: time::OffsetDateTime,
    ) -> rcgen::CertifiedIssuer<'static, KeyPair> {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("root params");
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = now - time::Duration::minutes(1);
        params.not_after = now + time::Duration::days(2);
        let key = KeyPair::generate_for(&PKCS_ML_DSA_87).expect("root key");
        rcgen::CertifiedIssuer::self_signed(params, key).expect("root")
    }

    fn leaf(
        cn: &str,
        issuer: &rcgen::CertifiedIssuer<'_, KeyPair>,
        eku: ExtendedKeyUsagePurpose,
        sans: &[&str],
        now: time::OffsetDateTime,
    ) -> IssuedLeaf {
        let names: Vec<String> = sans.iter().map(|name| (*name).to_owned()).collect();
        let mut params = CertificateParams::new(names).expect("leaf params");
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![eku];
        params.use_authority_key_identifier_extension = true;
        params.not_before = now - time::Duration::minutes(1);
        params.not_after = now + time::Duration::days(2);
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("leaf key");
        let cert = params.signed_by(&key, issuer).expect("leaf");
        IssuedLeaf { cert, key }
    }

    fn cert_der(cert: &rcgen::Certificate) -> CertificateDer<'static> {
        CertificateDer::from(cert.der().to_vec())
    }

    fn key_der(key: &KeyPair) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))
    }

    struct TlsGuard {
        handle: axum_server::Handle<SocketAddr>,
        done: mpsc::Receiver<()>,
    }

    impl Drop for TlsGuard {
        fn drop(&mut self) {
            self.handle.shutdown();
            let _ = self.done.recv_timeout(Duration::from_secs(2));
        }
    }

    fn spawn_tls(listener: TcpListener, config: ServerConfig, router: Router) -> TlsGuard {
        listener.set_nonblocking(true).expect("nonblocking");
        let handle = axum_server::Handle::new();
        let thread_handle = handle.clone();
        let (tx, done) = mpsc::channel();
        let rustls = RustlsConfig::from_config(Arc::new(config));
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .expect("runtime");
            runtime.block_on(async move {
                let server = axum_server::from_tcp_rustls(listener, rustls).expect("from tcp");
                let _ = server
                    .handle(thread_handle)
                    .serve(router.into_make_service())
                    .await;
            });
            let _ = tx.send(());
        });
        TlsGuard { handle, done }
    }

    fn http_over_tls(
        addr: SocketAddr,
        config: ClientConfig,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), String> {
        let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
            .map_err(|err| err.to_string())?;
        tcp.set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|err| err.to_string())?;
        tcp.set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|err| err.to_string())?;
        let name = ServerName::try_from("127.0.0.1")
            .map_err(|_| "server name".to_owned())?
            .to_owned();
        let mut conn =
            rustls::ClientConnection::new(Arc::new(config), name).map_err(|err| err.to_string())?;
        let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
        let header = format!(
            "POST /v1/issue HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: {COSE_SIGN1_MEDIA_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        tls.write_all(header.as_bytes())
            .map_err(|err| err.to_string())?;
        tls.write_all(body).map_err(|err| err.to_string())?;
        tls.flush().map_err(|err| err.to_string())?;
        let mut buf = Vec::new();
        tls.read_to_end(&mut buf).map_err(|err| err.to_string())?;
        let text = String::from_utf8_lossy(&buf);
        let status = text
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| "status line".to_owned())?
            .parse::<u16>()
            .map_err(|err| err.to_string())?;
        Ok((status, buf))
    }

    #[test]
    fn http_mtls_accepts_only_the_client_auth_root() {
        let fixture = fixture();
        let now = test_time();
        let server_root = root_issuer("arkavo-testbed-server-root", now);
        let client_root = root_issuer("arkavo-testbed-client-root", now);
        let restricted = leaf(
            "arkavo-testbed-restricted",
            &server_root,
            ExtendedKeyUsagePurpose::ServerAuth,
            &["127.0.0.1"],
            now,
        );
        let public = leaf(
            "arkavo-testbed-public",
            &server_root,
            ExtendedKeyUsagePurpose::ServerAuth,
            &["127.0.0.1"],
            now,
        );
        let good = leaf(
            "arkavo-testbed-ra",
            &client_root,
            ExtendedKeyUsagePurpose::ClientAuth,
            &[],
            now,
        );
        let bad = leaf(
            "arkavo-testbed-wrong-client",
            &server_root,
            ExtendedKeyUsagePurpose::ClientAuth,
            &[],
            now,
        );
        let client_roots = root_store(&[cert_der(client_root.as_ref())]).expect("client roots");
        let restricted_tls = server_config(
            vec![cert_der(&restricted.cert)],
            key_der(&restricted.key),
            Some(client_roots),
        )
        .expect("restricted tls");
        let public_tls = server_config(vec![cert_der(&public.cert)], key_der(&public.key), None)
            .expect("public tls");
        let restricted_listener = TcpListener::bind("127.0.0.1:0").expect("restricted bind");
        let public_listener = TcpListener::bind("127.0.0.1:0").expect("public bind");
        let restricted_addr = restricted_listener.local_addr().expect("restricted addr");
        let _public_addr = public_listener.local_addr().expect("public addr");
        let _restricted_guard = spawn_tls(
            restricted_listener,
            restricted_tls,
            restricted_router(fixture.app.clone()),
        );
        let _public_guard = spawn_tls(
            public_listener,
            public_tls,
            public_router(fixture.app.clone()),
        );
        let server_roots = root_store(&[cert_der(server_root.as_ref())]).expect("server roots");
        let good_config = client_config(
            server_roots.clone(),
            Some((vec![cert_der(&good.cert)], key_der(&good.key))),
        )
        .expect("good client");
        let request = issue_request("req-mtls", Profile::MtcTlsServer, "mtls.example.test");
        let signed = cose(&fixture.ra, Operation::Issue, &request);
        let mut last = String::new();
        let mut posted = None;
        for _ in 0..40 {
            match http_over_tls(restricted_addr, good_config.clone(), &signed) {
                Ok(response) => {
                    posted = Some(response);
                    break;
                }
                Err(err) => {
                    last = err;
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
        let (status, raw) = posted.expect(&last);
        assert_eq!(status, 202, "{}", String::from_utf8_lossy(&raw));
        let bad_config = client_config(
            server_roots,
            Some((vec![cert_der(&bad.cert)], key_der(&bad.key))),
        )
        .expect("bad client");
        let bad_body = cose(
            &fixture.ra,
            Operation::Issue,
            &issue_request("req-mtls-bad", Profile::MtcTlsServer, "bad.example.test"),
        );
        let err = http_over_tls(restricted_addr, bad_config, &bad_body).expect_err("bad handshake");
        assert!(
            !err.to_ascii_lowercase().contains("refused"),
            "server was down: {err}"
        );
        assert!(fixture.dir.path().join("ca.db").is_file());
    }
}
