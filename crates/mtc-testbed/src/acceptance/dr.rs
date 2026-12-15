//! Release-gating disaster recovery suites from `mtc-deploy/tests/dr/README.md`,
//! run against the real `arkavo-ca` and `activity-mtcd` binaries over loopback
//! PQ-mTLS with an external file-backed high-water mark (HWM).
//!
//! - Suite 1, stale snapshot: restoring an older CA volume while the HWM and the
//!   mirror are ahead must stop the CA at startup, by each guard on its own, with
//!   no new signed state on the CA, the mirror or the HWM. Tail recovery from the
//!   mirror then restores the log, unless a landmark was allocated after the
//!   snapshot: the CA then refuses, and the log has to be retired.
//! - Suite 2, `SIGKILL` mid-issuance: killing the CA and the mirror under load must
//!   lose no acknowledged issuance and reuse no log index, and a request whose
//!   answer was lost must be safe to retry.
//! - Suite 5, CA cosigner rollover: not supported by the CA yet; pinned as refused.

use std::collections::BTreeSet;
use std::io::Read as _;
use std::process::ExitStatus;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use super::{
    Arc, CA_NAME, CertificateParams, Command, DistinguishedName, Duration, Engine as _, KeyPair,
    Logs, Material, MtcServerVerifier, Mutex, NamedGroup, Note, PKCS_ML_DSA_65, Path, PathBuf,
    PqHttpsClient, Proc, Stdio, SubscriberCertificate, URL_SAFE_NO_PAD, activity_args, audit_log,
    bootstrap, build_bin, ca_args, client_config, crash, fetch_bundle, get_bytes, handshake,
    infra_client, infra_mtls_client, log_text, path_str, pem_decode, repo_root, run_ctl,
    rustls_aws, serve_tls, spawn, stack_lock, subscriber_server, thread, wait_tcp,
};
use arkavo_ca_api::format_serial;
use arkavo_ca_api::keys::MlDsaKey;
use tlog_checkpoint::CheckpointText;

const MIRROR_MONITOR_URL: &str = "https://127.0.0.1:8700/mtc/ca/32473.1001/1";
const MIRROR_CHECKPOINT_URL: &str = "https://127.0.0.1:8700/mtc/ca/32473.1001/1/checkpoint";

struct Bins {
    activity: PathBuf,
    ca: PathBuf,
    ctl: PathBuf,
}

fn build_bins() -> Bins {
    let root = repo_root();
    Bins {
        activity: build_bin(
            &root.join("activity/mtc"),
            &root.join("activity/mtc/target"),
            "activity-mtc",
            "activity-mtcd",
        ),
        ca: build_bin(
            &root.join("certificate-authority"),
            &root.join("certificate-authority/target-e2e"),
            "arkavo-ca",
            "arkavo-ca",
        ),
        ctl: build_bin(
            &root.join("certificate-authority"),
            &root.join("certificate-authority/target-e2e"),
            "arkavo-mtc-ctl",
            "arkavo-mtc-ctl",
        ),
    }
}

/// Everything one suite needs. Daemons are started after it, so they are dropped
/// before the temporary directory and the port lock.
struct Env {
    bins: Bins,
    pki: Arc<Material>,
    hwm: PathBuf,
    logs: Logs,
    http: PqHttpsClient,
    dir: tempfile::TempDir,
    _ports: std::fs::File,
}

fn setup() -> Env {
    let ports = stack_lock();
    let _ = rustls_aws::default_provider().install_default();
    let bins = build_bins();
    let dir = tempfile::tempdir().expect("temp");
    let pki = Arc::new(bootstrap(&bins.ctl, dir.path()));
    let hwm_dir = dir.path().join("hwm");
    std::fs::create_dir_all(&hwm_dir).expect("hwm dir");
    Env {
        hwm: hwm_dir.join("ca-hwm.json"),
        logs: Logs {
            activity: Arc::new(Mutex::new(String::new())),
            ca: Arc::new(Mutex::new(String::new())),
            ra: Arc::new(Mutex::new(String::new())),
        },
        http: infra_client(&pki.server_root_pem),
        bins,
        pki,
        dir,
        _ports: ports,
    }
}

/// CA guards and landmark cadence for one start.
#[derive(Clone, Copy)]
struct Start {
    hwm: bool,
    monitor: bool,
    landmark_interval_secs: u64,
}

/// Both rollback guards, no landmarks.
const BOTH: Start = Start {
    hwm: true,
    monitor: true,
    landmark_interval_secs: 0,
};
const HWM_ONLY: Start = Start {
    monitor: false,
    ..BOTH
};
const MONITOR_ONLY: Start = Start { hwm: false, ..BOTH };
const WITH_LANDMARKS: Start = Start {
    landmark_interval_secs: 2,
    ..BOTH
};

/// Refusal reasons, one per guard, so a test can't pass through the wrong one.
const BEHIND_HWM: &str = "local log size is behind external high-water mark";
const BEHIND_MIRROR: &str = "local log size is behind mirror checkpoint";
const MIRROR_EMPTY: &str =
    "mirror monitor returned 404 Not Found but local log already has a signed checkpoint";
const LANDMARK_LOST: &str = "local landmark history rolled back past external high-water mark";

fn ca_argv(env: &Env, start: Start, extra: &[&str]) -> Vec<String> {
    let mut args = ca_args(&env.pki, start.landmark_interval_secs);
    if start.hwm {
        args.push("--hwm-file".to_owned());
        args.push(env.hwm.display().to_string());
    }
    if start.monitor {
        args.push("--mirror-monitor-url".to_owned());
        args.push(MIRROR_MONITOR_URL.to_owned());
    }
    args.extend(extra.iter().map(|arg| (*arg).to_owned()));
    args
}

async fn start_activity(env: &Env) -> Proc {
    start_activity_with(env, &[]).await
}

async fn start_activity_with(env: &Env, extra: &[&str]) -> Proc {
    let argv = activity_args(&env.pki);
    let mut args: Vec<&str> = argv.iter().map(String::as_str).collect();
    args.extend(extra);
    let log = &env.logs.activity;
    let mut proc = spawn(&env.bins.activity, &args, Arc::clone(log));
    wait_tcp("127.0.0.1:8700", &mut proc, "activity", log).await;
    wait_tcp("127.0.0.1:8701", &mut proc, "activity", log).await;
    proc
}

async fn start_ca(env: &Env, start: Start) -> Proc {
    let argv = ca_argv(env, start, &[]);
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let log = &env.logs.ca;
    let mut proc = spawn(&env.bins.ca, &args, Arc::clone(log));
    wait_tcp("127.0.0.1:8443", &mut proc, "ca", log).await;
    wait_tcp("127.0.0.1:8445", &mut proc, "ca", log).await;
    proc
}

/// Runs `arkavo-ca` expecting it to exit by itself (a refused start, or a
/// one-shot command such as `--recover-tail-from-mirror`). A CA that is still
/// running, or listening, after the deadline has not failed closed.
fn run_ca_to_exit(env: &Env, argv: &[String]) -> (ExitStatus, String) {
    let mut child = Command::new(&env.bins.ca)
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn arkavo-ca");
    // Drain both pipes while waiting: a full pipe would block the child.
    let mut stdout = child.stdout.take().expect("stdout");
    let mut stderr = child.stderr.take().expect("stderr");
    let out = thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.read_to_end(&mut bytes);
        bytes
    });
    let err = thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stderr.read_to_end(&mut bytes);
        bytes
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(50));
    };
    let mut text = String::from_utf8_lossy(&err.join().expect("stderr")).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.join().expect("stdout")));
    let status = status.unwrap_or_else(|| {
        panic!("arkavo-ca did not exit within 60s (it must fail closed or finish)\n{text}")
    });
    (status, text)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// One subscriber request. Retries must resend this exact body: the CA matches
/// `(client, request_id, body hash)`. The key later serves TLS with the MTC.
struct Prepared {
    domain: String,
    key: KeyPair,
    request: arkavo_ca_api::IssueRequest,
}

/// What the CA promised in its `202`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Ack {
    issuance_id: String,
    serial: String,
    log_number: u16,
    index: u64,
}

struct Pending {
    prepared: Prepared,
    ack: Ack,
}

struct Issued {
    domain: String,
    key: KeyPair,
    der: Vec<u8>,
    cert: SubscriberCertificate,
}

fn prepare(label: &str) -> Prepared {
    let domain = format!("{label}.dr.example.test");
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("subscriber key");
    let mut params = CertificateParams::new(vec![domain.clone()]).expect("params");
    params.distinguished_name = DistinguishedName::new();
    let csr = params.serialize_request(&key).expect("csr");
    let request = arkavo_ca_api::IssueRequest {
        request_id: format!("dr-{label}"),
        profile: arkavo_ca_api::Profile::MtcTlsServer,
        csr: URL_SAFE_NO_PAD.encode(csr.der()),
        identifiers: vec![arkavo_ca_api::Identifier {
            kind: "dns".to_owned(),
            value: domain.clone(),
            validation: arkavo_ca_api::Validation {
                method: "http-01".to_owned(),
                validated_at: now_secs(),
            },
        }],
        validity_hint: arkavo_ca_api::ValidityHint::default(),
    };
    Prepared {
        domain,
        key,
        request,
    }
}

/// Sends one issuance straight to the CA's restricted API, the way `arkavo-ra`
/// does after domain validation (COSE-signed, over RA -> CA mTLS).
///
/// `Err` means only that the transport broke, so the outcome is unknown. Any
/// complete answer other than a full `202` fails the test.
async fn send(pki: &Material, prepared: &Prepared) -> Result<Ack, String> {
    let http = infra_mtls_client(
        &pki.server_root_pem,
        &pki.ra_client_cert,
        &pki.ra_client_key,
    );
    let cose_key = MlDsaKey::load_pem_file(&pki.cose_key).expect("load cose key");
    let envelope = arkavo_ca_api::envelope::sign_request(
        &cose_key,
        "ra-1",
        CA_NAME,
        arkavo_ca_api::Operation::Issue,
        &prepared.request,
        now_secs(),
    )
    .expect("sign issue");
    let response = http
        .post(
            "https://127.0.0.1:8445/v1/issue",
            arkavo_ca_api::COSE_SIGN1_MEDIA_TYPE,
            envelope,
        )
        .await?;
    let body = String::from_utf8_lossy(response.body());
    assert_eq!(response.status(), 202, "issue {}: {body}", prepared.domain);
    let issued: arkavo_ca_api::IssueResponse = serde_json::from_slice(response.body())
        .unwrap_or_else(|err| panic!("issue {}: {err}: {body}", prepared.domain));
    Ok(Ack {
        issuance_id: issued.issuance_id,
        serial: issued.serial,
        log_number: issued.log_number.expect("202 without a log number"),
        index: issued.index.expect("202 without a log index"),
    })
}

async fn submit(env: &Env, label: &str) -> Pending {
    let prepared = prepare(label);
    let ack = send(&env.pki, &prepared)
        .await
        .unwrap_or_else(|err| panic!("submit {label}: {err}\n{}", log_text(&env.logs)));
    Pending { prepared, ack }
}

async fn issue(env: &Env, label: &str) -> Issued {
    await_issued(env, submit(env, label).await).await
}

/// Polls `/v1/issue/status` until the standalone certificate is available, and
/// checks the certificate against what the CA acknowledged.
async fn await_issued(env: &Env, pending: Pending) -> Issued {
    let pki = &env.pki;
    let logs = &env.logs;
    let Pending { prepared, ack } = pending;
    let http = infra_mtls_client(
        &pki.server_root_pem,
        &pki.ra_client_cert,
        &pki.ra_client_key,
    );
    let cose_key = MlDsaKey::load_pem_file(&pki.cose_key).expect("load cose key");
    for _ in 0..120 {
        let envelope = arkavo_ca_api::envelope::sign_request(
            &cose_key,
            "ra-1",
            CA_NAME,
            arkavo_ca_api::Operation::IssueStatus,
            &arkavo_ca_api::StatusRequest {
                issuance_id: ack.issuance_id.clone(),
            },
            now_secs(),
        )
        .expect("sign status");
        let response = http
            .post(
                "https://127.0.0.1:8445/v1/issue/status",
                arkavo_ca_api::COSE_SIGN1_MEDIA_TYPE,
                envelope,
            )
            .await
            .unwrap_or_else(|err| panic!("status {}: {err}\n{}", prepared.domain, log_text(logs)));
        assert_eq!(
            response.status(),
            200,
            "status {}: {}\n{}",
            prepared.domain,
            String::from_utf8_lossy(response.body()),
            log_text(logs)
        );
        let status: arkavo_ca_api::StatusResponse =
            serde_json::from_slice(response.body()).expect("status json");
        assert_ne!(
            status.state,
            arkavo_ca_api::IssuanceState::Rejected,
            "acknowledged issuance {} was rejected\n{}",
            prepared.domain,
            log_text(logs)
        );
        assert_eq!(status.serial, ack.serial, "serial changed");
        if status.state == arkavo_ca_api::IssuanceState::Issued
            && let Some(pem) = status.certificate_pem
        {
            let der = pem_decode(&pem, "CERTIFICATE").expect("certificate pem");
            let cert = SubscriberCertificate::from_der(&der).expect("subscriber certificate");
            assert_eq!(
                (cert.log_number, cert.index),
                (ack.log_number, ack.index),
                "{}: certificate is not the acknowledged log entry",
                prepared.domain
            );
            let serial = mtc::pack_serial(cert.log_number, cert.index).expect("serial");
            assert_eq!(format_serial(serial), ack.serial, "{}", prepared.domain);
            return Issued {
                domain: prepared.domain,
                key: prepared.key,
                der,
                cert,
            };
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!(
        "timed out waiting for {} to be issued\n{}",
        prepared.domain,
        log_text(logs)
    );
}

async fn mirror_checkpoint(http: &PqHttpsClient) -> Option<(Vec<u8>, u64)> {
    let response = http.get(MIRROR_CHECKPOINT_URL).await.ok()?;
    if response.status() != 200 {
        return None;
    }
    let body = response.body().clone();
    let note = Note::from_bytes(&body).ok()?;
    let size = CheckpointText::from_bytes(note.text()).ok()?.size();
    Some((body, size))
}

async fn wait_mirror_size(env: &Env, at_least: u64) {
    for _ in 0..120 {
        if let Some((_, size)) = mirror_checkpoint(&env.http).await
            && size >= at_least
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!(
        "mirror checkpoint never reached size {at_least}\n{}",
        log_text(&env.logs)
    );
}

/// Waits until the CA has durably signed a checkpoint covering `at_least` entries.
async fn wait_local_checkpoint(env: &Env, at_least: u64) {
    let path = env.pki.ca_log.join("checkpoint");
    for _ in 0..300 {
        if let Ok(bytes) = std::fs::read(&path)
            && let Ok(note) = Note::from_bytes(&bytes)
            && let Ok(text) = CheckpointText::from_bytes(note.text())
            && text.size() >= at_least
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "the CA never signed a checkpoint of size {at_least}\n{}",
        log_text(&env.logs)
    );
}

/// Everything durable that a CA signature would change: the CA's checkpoint and
/// its subtree signature journal, the mirror's accepted (`pending-checkpoint`) and
/// published checkpoints, and the HWM, which the CA advances before it signs.
#[derive(PartialEq, Eq)]
struct SignedState {
    ca_checkpoint: Vec<u8>,
    ca_coverage: Vec<u8>,
    mirror_pending: Vec<u8>,
    mirror_published: Vec<u8>,
    hwm: Vec<u8>,
}

impl SignedState {
    async fn read(env: &Env) -> Self {
        let file = |path: PathBuf| {
            std::fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
        };
        Self {
            ca_checkpoint: file(env.pki.ca_log.join("checkpoint")),
            ca_coverage: file(env.pki.ca_log.join("coverage.log")),
            mirror_pending: file(env.pki.activity_dir.join("pending-checkpoint")),
            mirror_published: get_bytes(&env.http, MIRROR_CHECKPOINT_URL).await,
            hwm: file(env.hwm.clone()),
        }
    }

    async fn assert_unchanged(&self, env: &Env, label: &str) {
        let now = Self::read(env).await;
        assert!(
            self.ca_checkpoint == now.ca_checkpoint,
            "{label}: CA checkpoint changed"
        );
        // Startup may truncate an uncommitted journal tail, but never add to it.
        assert!(
            self.ca_coverage.starts_with(&now.ca_coverage),
            "{label}: CA signed a subtree"
        );
        assert!(
            self.mirror_pending == now.mirror_pending,
            "{label}: mirror accepted a checkpoint"
        );
        assert!(
            self.mirror_published == now.mirror_published,
            "{label}: mirror checkpoint changed"
        );
        assert!(self.hwm == now.hwm, "{label}: HWM changed");
    }
}

/// Every certificate must verify with `mtc-rustls` against the CA's current
/// trust bundle, in a real ML-KEM TLS 1.3 handshake.
async fn verify_all(env: &Env, certs: &[Issued]) {
    let bundle = fetch_bundle(&env.http, env.dir.path(), &env.pki).await;
    let verifier = Arc::new(MtcServerVerifier::from_bundle(&bundle).expect("bundle verifier"));
    let client = Arc::new(client_config(Arc::clone(&verifier)).expect("mtc client"));
    for issued in certs {
        let addr = serve_tls(subscriber_server(&issued.der, &issued.key.serialize_der())).await;
        let group = handshake(Arc::clone(&client), addr, &issued.domain)
            .await
            .unwrap_or_else(|err| {
                panic!(
                    "handshake {}: {err}\n{}",
                    issued.domain,
                    log_text(&env.logs)
                )
            });
        assert_eq!(group, NamedGroup::X25519MLKEM768);
    }
}

fn assert_unique_indices(certs: &[Issued]) {
    let mut seen = BTreeSet::new();
    for issued in certs {
        assert!(
            seen.insert((issued.cert.log_number, issued.cert.index)),
            "duplicate log index {} ({})",
            issued.cert.index,
            issued.domain
        );
    }
}

fn ca_files(pki: &Material) -> Vec<PathBuf> {
    let mut files = vec![pki.ca_log.clone(), pki.ca_sqlite.clone()];
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = pki.ca_sqlite.clone().into_os_string();
        name.push(suffix);
        files.push(PathBuf::from(name));
    }
    files
}

/// Crash-consistent copy of the CA volume (`--log-dir` and `--sqlite`), taken
/// while the CA is stopped by `SIGKILL`, like a block-storage snapshot.
fn snapshot_ca(pki: &Material, to: &Path) {
    std::fs::create_dir_all(to).expect("snapshot dir");
    for path in ca_files(pki) {
        if path.exists() {
            copy_any(&path, &to.join(path.file_name().expect("name")));
        }
    }
}

fn restore_ca(pki: &Material, from: &Path) {
    for path in ca_files(pki) {
        if path.is_dir() {
            std::fs::remove_dir_all(&path).expect("remove live dir");
        } else if path.exists() {
            std::fs::remove_file(&path).expect("remove live file");
        }
        let saved = from.join(path.file_name().expect("name"));
        if saved.exists() {
            copy_any(&saved, &path);
        }
    }
}

fn copy_any(from: &Path, to: &Path) {
    if from.is_dir() {
        std::fs::create_dir_all(to).expect("mkdir");
        let mode = std::fs::metadata(from).expect("meta").permissions();
        std::fs::set_permissions(to, mode).expect("chmod dir");
        for entry in std::fs::read_dir(from).expect("read dir") {
            let entry = entry.expect("entry");
            copy_any(&entry.path(), &to.join(entry.file_name()));
        }
    } else {
        std::fs::copy(from, to).expect("copy file");
    }
}

/// Starts the CA, which must exit with exactly this refusal and leave no new
/// signed state behind.
async fn assert_refused(env: &Env, label: &str, argv: &[String], reason: &str) {
    let before = SignedState::read(env).await;
    let (status, output) = run_ca_to_exit(env, argv);
    eprintln!(
        "dr refusal [{label}] {status}: {}",
        output.trim().lines().last().unwrap_or("")
    );
    assert!(!status.success(), "{label}: CA did not refuse\n{output}");
    assert!(
        output.contains(reason),
        "{label}: expected {reason:?}\n{output}"
    );
    before.assert_unchanged(env, label).await;
}

/// Suite 1 (hard release blocker): stale snapshot equivocation trap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dr_stale_snapshot_refuses_start_and_recovers_tail_from_mirror() {
    let env = setup();
    let activity = start_activity(&env).await;
    let ca = start_ca(&env, BOTH).await;

    // Size M: one certificate, cosigned by the mirror.
    let first = issue(&env, "a").await;
    wait_mirror_size(&env, first.cert.index + 1).await;
    crash(vec![("ca", ca)]);
    let snapshot = env.dir.path().join("snapshot-m");
    snapshot_ca(&env.pki, &snapshot);

    // Size N > M: two more certificates.
    let ca = start_ca(&env, BOTH).await;
    let second = issue(&env, "b").await;
    let third = issue(&env, "c").await;
    wait_mirror_size(&env, third.cert.index + 1).await;
    crash(vec![("ca", ca)]);

    // Restore the size-M volume while the HWM and the mirror stay at N.
    restore_ca(&env.pki, &snapshot);
    for (label, start, extra, reason) in [
        ("hwm + mirror monitor", BOTH, &[][..], BEHIND_HWM),
        ("hwm only", HWM_ONLY, &[][..], BEHIND_HWM),
        ("mirror monitor only", MONITOR_ONLY, &[][..], BEHIND_MIRROR),
        // The one-time bootstrap opt-in must not bypass a populated HWM. The
        // mirror guard is off here, so only the HWM can refuse.
        (
            "hwm only, --allow-hwm-bootstrap",
            HWM_ONLY,
            &["--allow-hwm-bootstrap"][..],
            BEHIND_HWM,
        ),
    ] {
        assert_refused(&env, label, &ca_argv(&env, start, extra), reason).await;
    }

    // Operator recovery: pull [M, N) back from the mirror, checked against the HWM.
    let (status, output) =
        run_ca_to_exit(&env, &ca_argv(&env, BOTH, &["--recover-tail-from-mirror"]));
    assert!(status.success(), "tail recovery failed\n{output}");
    eprintln!(
        "dr tail recovery: {}",
        output.trim().lines().last().unwrap_or("")
    );

    // The recovered CA continues the same log: no index reused, all verify.
    let ca = start_ca(&env, BOTH).await;
    let fourth = issue(&env, "d").await;
    assert!(
        fourth.cert.index > third.cert.index,
        "log did not continue past N"
    );
    wait_mirror_size(&env, fourth.cert.index + 1).await;
    let all = [first, second, third, fourth];
    assert_unique_indices(&all);
    verify_all(&env, &all).await;
    audit_log(&env.http, &all[3].cert, &env.pki).await;
    drop(ca);
    drop(activity);
}

/// Suite 1, the limit of tail recovery: the mirror holds log entries but not the
/// CA's landmark history, so a snapshot older than the latest landmark can't be
/// recovered. `certificate-authority/README.md` then requires a new
/// `--log-number`. Landmarks are hourly by default, so this is the usual outcome
/// for a snapshot more than an hour old on an active log.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dr_snapshot_older_than_a_landmark_refuses_tail_recovery() {
    let env = setup();
    let activity = start_activity(&env).await;
    let ca = start_ca(&env, BOTH).await;
    let first = issue(&env, "a").await;
    wait_mirror_size(&env, first.cert.index + 1).await;
    crash(vec![("ca", ca)]);
    let snapshot = env.dir.path().join("snapshot-m");
    snapshot_ca(&env.pki, &snapshot);

    let ca = start_ca(&env, WITH_LANDMARKS).await;
    let second = issue(&env, "b").await;
    let mut latest = 0;
    for _ in 0..120 {
        let doc = get_bytes(&env.http, "https://127.0.0.1:8443/trust/landmarks").await;
        latest = mtc::LandmarkDocument::parse(&doc, now_secs())
            .expect("landmarks")
            .latest_landmark;
        if latest > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(latest > 0, "no landmark\n{}", log_text(&env.logs));
    wait_mirror_size(&env, second.cert.index + 1).await;
    crash(vec![("ca", ca)]);

    restore_ca(&env.pki, &snapshot);
    assert_refused(&env, "start", &ca_argv(&env, BOTH, &[]), BEHIND_HWM).await;
    let recover = ca_argv(&env, BOTH, &["--recover-tail-from-mirror"]);
    assert_refused(&env, "tail recovery", &recover, LANDMARK_LOST).await;
    drop(activity);
}

/// Suite 2: `SIGKILL` of the CA and the mirror while requests are in flight.
///
/// Workers submit back to back until the transport breaks, so every round has
/// acknowledged requests and one request per worker with an unknown outcome. The
/// kill lands at a different point of the CA's one-second publish cycle in each
/// round, but not at a chosen instruction: this is a smoke test, not a
/// crash-point sweep.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dr_sigkill_mid_issuance_loses_no_acknowledged_certificate() {
    const WORKERS: usize = 4;
    const ROUNDS: u32 = 3;
    const MIN_ACKED: usize = 3;
    let env = setup();
    let mut activity = start_activity(&env).await;
    let mut ca = start_ca(&env, WITH_LANDMARKS).await;
    // Warm-up: one mirror-cosigned checkpoint before the first kill. A crash
    // before the mirror has any checkpoint is a separate, deliberate refusal
    // (see `dr_mirror_down_at_genesis_is_refused_until_hwm_only_start`).
    let warm = issue(&env, "warm").await;
    wait_mirror_size(&env, warm.cert.index + 1).await;
    let mut pending = Vec::new();

    for round in 0..ROUNDS {
        let acked = Arc::new(AtomicUsize::new(0));
        let mut workers = Vec::new();
        for worker in 0..WORKERS {
            let pki = Arc::clone(&env.pki);
            let acked = Arc::clone(&acked);
            workers.push(tokio::spawn(async move {
                let mut done = Vec::new();
                loop {
                    let prepared = prepare(&format!("r{round}w{worker}n{}", done.len()));
                    match send(&pki, &prepared).await {
                        Ok(ack) => done.push(Pending { prepared, ack }),
                        Err(_) => return (done, prepared),
                    }
                    acked.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while acked.load(Ordering::SeqCst) < MIN_ACKED {
            assert!(
                Instant::now() < deadline,
                "round {round}: too few acknowledgements\n{}",
                log_text(&env.logs)
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(350) * round).await;
        crash(vec![("ca", ca), ("activity", activity)]);

        let mut unknown = Vec::new();
        let mut round_acked = Vec::new();
        for worker in workers {
            let (done, in_flight) = worker.await.expect("worker");
            round_acked.extend(done);
            unknown.push(in_flight);
        }
        activity = start_activity(&env).await;
        ca = start_ca(&env, WITH_LANDMARKS).await;

        // Retrying an acknowledged request returns the same log entry.
        let replayed = &round_acked[0];
        let again = send(&env.pki, &replayed.prepared).await.expect("replay");
        assert_eq!(again, replayed.ack, "replay got a different log entry");
        eprintln!(
            "dr_sigkill round {round}: {} acknowledged, {} unknown",
            round_acked.len(),
            unknown.len()
        );
        pending.extend(round_acked);
        // Retrying an unknown one either finds the entry or creates it.
        for prepared in unknown {
            let ack = send(&env.pki, &prepared).await.expect("retry");
            pending.push(Pending { prepared, ack });
        }
    }

    // Every acknowledged issuance completes with the serial and index it was given.
    let mut issued = vec![warm];
    for pending in pending {
        issued.push(await_issued(&env, pending).await);
    }
    // Fresh issuance still works after the crashes.
    issued.push(issue(&env, "after").await);
    assert_unique_indices(&issued);
    // Every request was retried to an answer, so no log entry is unaccounted for.
    let indices: Vec<u64> = issued.iter().map(|i| i.cert.index).collect();
    let min = *indices.iter().min().expect("issued");
    let max = *indices.iter().max().expect("issued");
    assert_eq!(
        max - min + 1,
        indices.len() as u64,
        "the log has entries that no request explains"
    );
    wait_mirror_size(&env, max + 1).await;
    verify_all(&env, &issued).await;
    let last = issued.iter().max_by_key(|i| i.cert.index).expect("last");
    audit_log(&env.http, &last.cert, &env.pki).await;
    drop(ca);
    drop(activity);
}

/// Characterization: the mirror is down while the CA signs its first
/// checkpoint, then the CA restarts. The mirror then answers 404 and has never
/// cosigned, but the CA has a signed checkpoint, and `certificate-authority`
/// deliberately treats that as a possible rollback (a 404 must not silently
/// disable the mirror check). So a restart with `--mirror-monitor-url` is
/// refused, and it stays refused until an operator starts the CA once with the
/// HWM guard alone, which lets the CA push checkpoint 1 to the mirror.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dr_mirror_down_at_genesis_is_refused_until_hwm_only_start() {
    let env = setup();
    let activity = start_activity(&env).await;
    let ca = start_ca(&env, BOTH).await;
    crash(vec![("activity", activity)]);
    let pending = submit(&env, "genesis").await;
    wait_local_checkpoint(&env, pending.ack.index + 1).await;
    crash(vec![("ca", ca)]);

    let activity = start_activity(&env).await;
    let mirror = env.http.get(MIRROR_CHECKPOINT_URL).await.expect("mirror");
    assert_eq!(mirror.status(), 404, "the mirror should have no checkpoint");
    let (status, output) = run_ca_to_exit(&env, &ca_argv(&env, BOTH, &[]));
    assert!(!status.success(), "CA started\n{output}");
    assert!(output.contains(MIRROR_EMPTY), "{output}");

    // Operator recovery: one start with the HWM guard only.
    let ca = start_ca(&env, HWM_ONLY).await;
    let issued = await_issued(&env, pending).await;
    wait_mirror_size(&env, issued.cert.index + 1).await;
    drop(ca);

    // Back to the normal configuration: the monitor check now passes.
    let ca = start_ca(&env, BOTH).await;
    verify_all(&env, &[issued]).await;
    drop(ca);
    drop(activity);
}

fn with_cosigner(mut argv: Vec<String>, cosigner: &Path) -> Vec<String> {
    let index = argv
        .iter()
        .position(|arg| arg == "--ca-cosigner")
        .expect("--ca-cosigner");
    argv[index + 1] = cosigner.display().to_string();
    argv
}

/// Suite 5, known gap: CA cosigner rollover from key A to key B. The mirror
/// side exists (`activity-mtcd --ca-public` is repeatable), but `arkavo-ca`
/// verifies its own stored checkpoint, and the mirror's, under the current key
/// only, so it refuses to start with key B on a log signed by key A, and no signed
/// state changes. When `arkavo-ca` learns retiring keys this test fails; replace it
/// with the A -> B -> refused-C rollover from `mtc-deploy/tests/dr/README.md`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dr_ca_cosigner_rollover_is_refused_until_ca_supports_retiring_keys() {
    let env = setup();
    let key_b = env.dir.path().join("cosigner-b.pem");
    let key_b_spki = env.dir.path().join("cosigner-b.spki.pem");
    run_ctl(
        &env.bins.ctl,
        &[
            "keygen",
            "--role",
            "ca-cosigner",
            "--private-out",
            path_str(&key_b),
            "--public-out",
            path_str(&key_b_spki),
        ],
    );

    // The mirror trusts both A (active) and B (incoming).
    let activity = start_activity_with(&env, &["--ca-public", path_str(&key_b_spki)]).await;
    let ca = start_ca(&env, BOTH).await;
    let first = issue(&env, "a").await;
    wait_mirror_size(&env, first.cert.index + 1).await;
    crash(vec![("ca", ca)]);

    for (label, start, reason) in [
        (
            "key B, hwm + mirror monitor",
            BOTH,
            "missing verified CA signature",
        ),
        ("key B, hwm only", HWM_ONLY, "UnverifiedNote"),
    ] {
        let argv = with_cosigner(ca_argv(&env, start, &[]), &key_b);
        assert_refused(&env, label, &argv, reason).await;
    }

    // Key A still works afterwards: the refused starts changed nothing.
    let ca = start_ca(&env, BOTH).await;
    let again = issue(&env, "again").await;
    assert_unique_indices(&[first, again]);
    drop(ca);
    drop(activity);
}
