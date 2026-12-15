//! Release-gating disaster recovery suites from `mtc-deploy/tests/dr/README.md`,
//! run against the real `arkavo-ca` and `activity-mtcd` binaries over loopback
//! PQ-mTLS with an external file-backed high-water mark (HWM).
//!
//! - Suite 1, stale snapshot: restoring an older CA volume while the HWM and the
//!   mirror are ahead must stop the CA at startup, by each guard on its own, and
//!   sign nothing. Tail recovery from the mirror then restores the log.
//! - Suite 5, CA cosigner rollover: key A to key B with both registered on the
//!   mirror, then an unregistered key C, which the mirror must refuse.
//! - Suite 2, `SIGKILL` mid-issuance: killing the CA and the mirror mid-batch must
//!   lose no acknowledged issuance and reuse no log index.

use std::collections::BTreeSet;
use std::process::ExitStatus;
use std::time::Instant;

use super::{
    Arc, CA_NAME, CertificateParams, Command, DistinguishedName, Duration, Engine as _, KeyPair,
    Logs, Material, MtcServerVerifier, Mutex, NamedGroup, Note, PKCS_ML_DSA_65, Path, PathBuf,
    PqHttpsClient, Proc, Stdio, SubscriberCertificate, URL_SAFE_NO_PAD, activity_args, audit_log,
    bootstrap, build_bin, ca_args, client_config, fetch_bundle, handshake, infra_client,
    infra_mtls_client, log_text, path_str, pem_decode, repo_root, run_ctl, rustls_aws, serve_tls,
    spawn, stack_lock, subscriber_server, wait_tcp,
};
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

fn new_logs() -> Logs {
    Logs {
        activity: Arc::new(Mutex::new(String::new())),
        ca: Arc::new(Mutex::new(String::new())),
        ra: Arc::new(Mutex::new(String::new())),
    }
}

/// CA guards selected for one start.
#[derive(Clone, Copy)]
struct Guards {
    hwm: bool,
    monitor: bool,
}

const BOTH: Guards = Guards {
    hwm: true,
    monitor: true,
};

fn ca_argv(pki: &Material, hwm: &Path, guards: Guards, extra: &[&str]) -> Vec<String> {
    let mut args = ca_args(pki);
    if guards.hwm {
        args.push("--hwm-file".to_owned());
        args.push(hwm.display().to_string());
    }
    if guards.monitor {
        args.push("--mirror-monitor-url".to_owned());
        args.push(MIRROR_MONITOR_URL.to_owned());
    }
    args.extend(extra.iter().map(|arg| (*arg).to_owned()));
    args
}

async fn start_activity(bins: &Bins, pki: &Material, logs: &Logs) -> Proc {
    let argv = activity_args(pki);
    let mut proc = spawn(
        &bins.activity,
        &argv.iter().map(String::as_str).collect::<Vec<_>>(),
        Arc::clone(&logs.activity),
    );
    wait_tcp("127.0.0.1:8700", &mut proc, "activity", &logs.activity).await;
    wait_tcp("127.0.0.1:8701", &mut proc, "activity", &logs.activity).await;
    proc
}

async fn start_ca(bins: &Bins, pki: &Material, hwm: &Path, guards: Guards, logs: &Logs) -> Proc {
    let argv = ca_argv(pki, hwm, guards, &[]);
    let mut proc = spawn(
        &bins.ca,
        &argv.iter().map(String::as_str).collect::<Vec<_>>(),
        Arc::clone(&logs.ca),
    );
    wait_tcp("127.0.0.1:8443", &mut proc, "ca", &logs.ca).await;
    wait_tcp("127.0.0.1:8445", &mut proc, "ca", &logs.ca).await;
    proc
}

/// Runs `arkavo-ca` expecting it to exit by itself (a refused start, or a
/// one-shot command such as `--recover-tail-from-mirror`). A CA that is still
/// running, or listening, after the deadline has not failed closed.
fn run_ca_to_exit(bins: &Bins, argv: &[String]) -> (ExitStatus, String) {
    let mut child = Command::new(&bins.ca)
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn arkavo-ca");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let out = child.wait_with_output().expect("ca output");
            let mut text = String::from_utf8_lossy(&out.stderr).into_owned();
            text.push_str(&String::from_utf8_lossy(&out.stdout));
            return (status, text);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let out = child.wait_with_output().expect("ca output");
            panic!(
                "arkavo-ca did not exit within 60s (it must fail closed or finish)\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// One subscriber: the key behind the CSR, so the issued MTC can serve TLS.
struct Pending {
    domain: String,
    key: KeyPair,
    issuance_id: String,
    serial: String,
    index: u64,
}

struct Issued {
    domain: String,
    key: KeyPair,
    der: Vec<u8>,
    cert: SubscriberCertificate,
}

/// Submits one issuance straight to the CA's restricted API, the way
/// `arkavo-ra` does after domain validation (COSE-signed, over RA -> CA mTLS).
async fn submit(pki: &Material, label: &str) -> Result<Pending, String> {
    let http = infra_mtls_client(
        &pki.server_root_pem,
        &pki.ra_client_cert,
        &pki.ra_client_key,
    );
    let cose_key = MlDsaKey::load_pem_file(&pki.cose_key).expect("load cose key");
    let domain = format!("{label}.dr.example.test");
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("subscriber key");
    let mut params = CertificateParams::new(vec![domain.clone()]).expect("params");
    params.distinguished_name = DistinguishedName::new();
    let csr = params.serialize_request(&key).expect("csr");
    let now = now_secs();
    let request = arkavo_ca_api::IssueRequest {
        request_id: format!("dr-{label}"),
        profile: arkavo_ca_api::Profile::MtcTlsServer,
        csr: URL_SAFE_NO_PAD.encode(csr.der()),
        identifiers: vec![arkavo_ca_api::Identifier {
            kind: "dns".to_owned(),
            value: domain.clone(),
            validation: arkavo_ca_api::Validation {
                method: "http-01".to_owned(),
                validated_at: now,
            },
        }],
        validity_hint: arkavo_ca_api::ValidityHint::default(),
    };
    let envelope = arkavo_ca_api::envelope::sign_request(
        &cose_key,
        "ra-1",
        CA_NAME,
        arkavo_ca_api::Operation::Issue,
        &request,
        now,
    )
    .expect("sign issue");
    let response = http
        .post(
            "https://127.0.0.1:8445/v1/issue",
            arkavo_ca_api::COSE_SIGN1_MEDIA_TYPE,
            envelope,
        )
        .await?;
    if response.status() != 202 {
        return Err(format!(
            "issue {label}: HTTP {} {}",
            response.status(),
            String::from_utf8_lossy(response.body())
        ));
    }
    let issued: arkavo_ca_api::IssueResponse =
        serde_json::from_slice(response.body()).map_err(|err| err.to_string())?;
    Ok(Pending {
        domain,
        key,
        issuance_id: issued.issuance_id,
        serial: issued.serial,
        index: issued.index.ok_or("issue response without log index")?,
    })
}

/// Polls `/v1/issue/status` until the standalone certificate is available.
async fn await_issued(pki: &Material, logs: &Logs, pending: Pending) -> Issued {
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
                issuance_id: pending.issuance_id.clone(),
            },
            now_secs(),
        )
        .expect("sign status");
        let Ok(response) = http
            .post(
                "https://127.0.0.1:8445/v1/issue/status",
                arkavo_ca_api::COSE_SIGN1_MEDIA_TYPE,
                envelope,
            )
            .await
        else {
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        };
        assert_eq!(
            response.status(),
            200,
            "status {}: {}\n{}",
            pending.domain,
            String::from_utf8_lossy(response.body()),
            log_text(logs)
        );
        let status: arkavo_ca_api::StatusResponse =
            serde_json::from_slice(response.body()).expect("status json");
        assert_ne!(
            status.state,
            arkavo_ca_api::IssuanceState::Rejected,
            "acknowledged issuance {} was rejected\n{}",
            pending.domain,
            log_text(logs)
        );
        assert_eq!(
            status.serial, pending.serial,
            "serial changed across restart"
        );
        if status.state == arkavo_ca_api::IssuanceState::Issued
            && let Some(pem) = status.certificate_pem
        {
            let der = pem_decode(&pem, "CERTIFICATE").expect("certificate pem");
            let cert = SubscriberCertificate::from_der(&der).expect("subscriber certificate");
            assert_eq!(
                cert.index, pending.index,
                "log index changed across restart"
            );
            return Issued {
                domain: pending.domain,
                key: pending.key,
                der,
                cert,
            };
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!(
        "timed out waiting for {} to be issued\n{}",
        pending.domain,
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

async fn wait_mirror_size(http: &PqHttpsClient, logs: &Logs, at_least: u64) -> Vec<u8> {
    for _ in 0..120 {
        if let Some((body, size)) = mirror_checkpoint(http).await
            && size >= at_least
        {
            return body;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!(
        "mirror checkpoint never reached size {at_least}\n{}",
        log_text(logs)
    );
}

/// Every certificate must verify with `mtc-rustls` against the CA's current
/// trust bundle, in a real ML-KEM TLS 1.3 handshake.
async fn verify_all(
    http: &PqHttpsClient,
    dir: &Path,
    pki: &Material,
    logs: &Logs,
    certs: &[Issued],
) {
    let bundle = fetch_bundle(http, dir, pki).await;
    let verifier = Arc::new(MtcServerVerifier::from_bundle(&bundle).expect("bundle verifier"));
    let client = Arc::new(client_config(Arc::clone(&verifier)).expect("mtc client"));
    for issued in certs {
        let addr = serve_tls(subscriber_server(&issued.der, &issued.key.serialize_der())).await;
        let group = handshake(Arc::clone(&client), addr, &issued.domain)
            .await
            .unwrap_or_else(|err| panic!("handshake {}: {err}\n{}", issued.domain, log_text(logs)));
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

fn assert_refused(label: &str, status: ExitStatus, output: &str) {
    eprintln!(
        "dr refusal [{label}] {status}: {}",
        output.trim().lines().last().unwrap_or("")
    );
    assert!(
        !status.success(),
        "{label}: CA started on a stale snapshot\n{output}"
    );
    assert!(
        output.contains("RollbackDetected"),
        "{label}: CA exited without detecting the rollback\n{output}"
    );
}

/// Suite 1 (hard release blocker): stale snapshot equivocation trap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)]
async fn dr_stale_snapshot_refuses_start_and_recovers_tail_from_mirror() {
    let _stack = stack_lock();
    let _ = rustls_aws::default_provider().install_default();
    let bins = build_bins();
    let dir = tempfile::tempdir().expect("temp");
    let pki = bootstrap(&bins.ctl, dir.path());
    let hwm_dir = dir.path().join("hwm");
    std::fs::create_dir_all(&hwm_dir).expect("hwm dir");
    let hwm = hwm_dir.join("ca-hwm.json");
    let logs = new_logs();
    let http = infra_client(&pki.server_root_pem);

    let activity = start_activity(&bins, &pki, &logs).await;
    let mut ca = start_ca(&bins, &pki, &hwm, BOTH, &logs).await;

    // Size M: one certificate, cosigned by the mirror.
    let first = await_issued(&pki, &logs, submit(&pki, "a").await.expect("submit a")).await;
    wait_mirror_size(&http, &logs, first.cert.index + 1).await;
    drop(ca);
    let snapshot = dir.path().join("snapshot-m");
    snapshot_ca(&pki, &snapshot);

    // Size N > M: two more certificates.
    ca = start_ca(&bins, &pki, &hwm, BOTH, &logs).await;
    let second = await_issued(&pki, &logs, submit(&pki, "b").await.expect("submit b")).await;
    let third = await_issued(&pki, &logs, submit(&pki, "c").await.expect("submit c")).await;
    let mirror_at_n = wait_mirror_size(&http, &logs, third.cert.index + 1).await;
    drop(ca);
    let hwm_at_n = std::fs::read(&hwm).expect("hwm written");

    // Restore the size-M volume while the HWM and the mirror stay at N.
    restore_ca(&pki, &snapshot);
    for (label, guards) in [
        ("hwm + mirror monitor", BOTH),
        (
            "hwm only",
            Guards {
                hwm: true,
                monitor: false,
            },
        ),
        (
            "mirror monitor only",
            Guards {
                hwm: false,
                monitor: true,
            },
        ),
    ] {
        let (status, output) = run_ca_to_exit(&bins, &ca_argv(&pki, &hwm, guards, &[]));
        assert_refused(label, status, &output);
        assert_eq!(
            std::fs::read(&hwm).expect("hwm"),
            hwm_at_n,
            "{label}: HWM moved"
        );
        let (mirror_now, _) = mirror_checkpoint(&http).await.expect("mirror checkpoint");
        assert_eq!(mirror_now, mirror_at_n, "{label}: a checkpoint was signed");
    }
    // The one-time bootstrap opt-in must not bypass a populated HWM.
    let (status, output) = run_ca_to_exit(
        &bins,
        &ca_argv(&pki, &hwm, BOTH, &["--allow-hwm-bootstrap"]),
    );
    assert_refused("--allow-hwm-bootstrap", status, &output);

    // Operator recovery: pull [M, N) back from the mirror, checked against the HWM.
    let (status, output) = run_ca_to_exit(
        &bins,
        &ca_argv(&pki, &hwm, BOTH, &["--recover-tail-from-mirror"]),
    );
    assert!(status.success(), "tail recovery failed\n{output}");
    eprintln!(
        "dr tail recovery: {}",
        output.trim().lines().last().unwrap_or("")
    );

    // The recovered CA continues the same log: no index reused, all verify.
    let ca = start_ca(&bins, &pki, &hwm, BOTH, &logs).await;
    let fourth = await_issued(&pki, &logs, submit(&pki, "d").await.expect("submit d")).await;
    assert!(
        fourth.cert.index > third.cert.index,
        "log did not continue past N"
    );
    wait_mirror_size(&http, &logs, fourth.cert.index + 1).await;
    eprintln!(
        "dr indices: a={} b={} c={} d={}",
        first.cert.index, second.cert.index, third.cert.index, fourth.cert.index
    );
    let all = [first, second, third, fourth];
    assert_unique_indices(&all);
    verify_all(&http, dir.path(), &pki, &logs, &all).await;
    audit_log(&http, &all[3].cert, &pki).await;
    drop(ca);
    drop(activity);
}

/// Suite 2: `SIGKILL` of the CA and the mirror in the middle of a batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)]
async fn dr_sigkill_mid_issuance_loses_no_acknowledged_certificate() {
    const BATCH: usize = 8;
    const ROUNDS: usize = 3;
    let _stack = stack_lock();
    let _ = rustls_aws::default_provider().install_default();
    let bins = build_bins();
    let dir = tempfile::tempdir().expect("temp");
    let pki = Arc::new(bootstrap(&bins.ctl, dir.path()));
    let hwm_dir = dir.path().join("hwm");
    std::fs::create_dir_all(&hwm_dir).expect("hwm dir");
    let hwm = hwm_dir.join("ca-hwm.json");
    let logs = new_logs();
    let http = infra_client(&pki.server_root_pem);

    let mut activity = start_activity(&bins, &pki, &logs).await;
    let mut ca = start_ca(&bins, &pki, &hwm, BOTH, &logs).await;
    // Warm-up: one mirror-cosigned checkpoint before the first kill. A crash
    // before the mirror has any checkpoint is a separate, deliberate refusal
    // (see `dr_mirror_down_at_genesis_is_refused_until_hwm_only_start`).
    let warm = await_issued(
        &pki,
        &logs,
        submit(&pki, "warm").await.expect("submit warm"),
    )
    .await;
    wait_mirror_size(&http, &logs, warm.cert.index + 1).await;
    let mut acknowledged = Vec::new();
    let mut lost = 0usize;

    for round in 0..ROUNDS {
        let mut tasks = Vec::new();
        for n in 0..BATCH {
            let pki = Arc::clone(&pki);
            tasks.push(tokio::spawn(async move {
                submit(&pki, &format!("r{round}n{n}")).await
            }));
        }
        // Kill both daemons once the batch is under way.
        tokio::time::sleep(Duration::from_millis(150 + 100 * round as u64)).await;
        drop(ca);
        drop(activity);
        for task in tasks {
            match task.await.expect("join") {
                Ok(pending) => acknowledged.push(pending),
                // Never acknowledged: the RA would retry with a new request.
                Err(_) => lost += 1,
            }
        }
        activity = start_activity(&bins, &pki, &logs).await;
        ca = start_ca(&bins, &pki, &hwm, BOTH, &logs).await;
    }

    // Every 202-acknowledged issuance must complete after the restarts, with the
    // serial and index it was given.
    let mut issued = vec![warm];
    for pending in acknowledged {
        issued.push(await_issued(&pki, &logs, pending).await);
    }
    // Fresh issuance still works after the crashes.
    issued.push(
        await_issued(
            &pki,
            &logs,
            submit(&pki, "after").await.expect("submit after"),
        )
        .await,
    );
    assert!(
        issued.len() > ROUNDS,
        "too few acknowledged issuances to exercise recovery ({} issued, {lost} lost)",
        issued.len()
    );
    assert_unique_indices(&issued);
    let max_index = issued.iter().map(|i| i.cert.index).max().expect("issued");
    wait_mirror_size(&http, &logs, max_index + 1).await;
    verify_all(&http, dir.path(), &pki, &logs, &issued).await;
    let last = issued.iter().max_by_key(|i| i.cert.index).expect("last");
    audit_log(&http, &last.cert, &pki).await;
    eprintln!(
        "dr_sigkill: {} issued across {ROUNDS} kill rounds, {lost} unacknowledged",
        issued.len()
    );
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
#[allow(clippy::await_holding_lock)]
async fn dr_mirror_down_at_genesis_is_refused_until_hwm_only_start() {
    let _stack = stack_lock();
    let _ = rustls_aws::default_provider().install_default();
    let bins = build_bins();
    let dir = tempfile::tempdir().expect("temp");
    let pki = bootstrap(&bins.ctl, dir.path());
    let hwm_dir = dir.path().join("hwm");
    std::fs::create_dir_all(&hwm_dir).expect("hwm dir");
    let hwm = hwm_dir.join("ca-hwm.json");
    let logs = new_logs();
    let http = infra_client(&pki.server_root_pem);

    let activity = start_activity(&bins, &pki, &logs).await;
    let ca = start_ca(&bins, &pki, &hwm, BOTH, &logs).await;
    drop(activity);
    let pending = submit(&pki, "genesis")
        .await
        .expect("submit while mirror down");
    // Let the CA sign checkpoint 1 and fail to reach the mirror.
    tokio::time::sleep(Duration::from_secs(3)).await;
    drop(ca);

    let activity = start_activity(&bins, &pki, &logs).await;
    assert!(
        mirror_checkpoint(&http).await.is_none(),
        "mirror should be empty"
    );
    let (status, output) = run_ca_to_exit(&bins, &ca_argv(&pki, &hwm, BOTH, &[]));
    assert_refused("genesis with mirror monitor", status, &output);
    assert!(output.contains("404 Not Found"), "{output}");

    // Operator recovery: one start with the HWM guard only.
    let hwm_only = Guards {
        hwm: true,
        monitor: false,
    };
    let ca = start_ca(&bins, &pki, &hwm, hwm_only, &logs).await;
    let issued = await_issued(&pki, &logs, pending).await;
    wait_mirror_size(&http, &logs, issued.cert.index + 1).await;
    drop(ca);

    // Back to the normal configuration: the monitor check now passes.
    let ca = start_ca(&bins, &pki, &hwm, BOTH, &logs).await;
    verify_all(&http, dir.path(), &pki, &logs, &[issued]).await;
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
/// only, so it refuses to start with key B on a log signed by key A. Nothing is
/// signed. When `arkavo-ca` learns retiring keys this test fails; replace it
/// with the A -> B -> refused-C rollover from `mtc-deploy/tests/dr/README.md`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)]
async fn dr_ca_cosigner_rollover_is_refused_until_ca_supports_retiring_keys() {
    let _stack = stack_lock();
    let _ = rustls_aws::default_provider().install_default();
    let bins = build_bins();
    let dir = tempfile::tempdir().expect("temp");
    let pki = bootstrap(&bins.ctl, dir.path());
    let key_b = dir.path().join("cosigner-b.pem");
    let key_b_spki = dir.path().join("cosigner-b.spki.pem");
    run_ctl(
        &bins.ctl,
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
    let hwm_dir = dir.path().join("hwm");
    std::fs::create_dir_all(&hwm_dir).expect("hwm dir");
    let hwm = hwm_dir.join("ca-hwm.json");
    let logs = new_logs();
    let http = infra_client(&pki.server_root_pem);

    // The mirror trusts both A (active) and B (incoming).
    let mut activity_argv = activity_args(&pki);
    activity_argv.push("--ca-public".to_owned());
    activity_argv.push(key_b_spki.display().to_string());
    let mut activity = spawn(
        &bins.activity,
        &activity_argv.iter().map(String::as_str).collect::<Vec<_>>(),
        Arc::clone(&logs.activity),
    );
    wait_tcp("127.0.0.1:8700", &mut activity, "activity", &logs.activity).await;
    wait_tcp("127.0.0.1:8701", &mut activity, "activity", &logs.activity).await;

    let ca = start_ca(&bins, &pki, &hwm, BOTH, &logs).await;
    let issued = await_issued(&pki, &logs, submit(&pki, "a").await.expect("submit a")).await;
    let mirror_before = wait_mirror_size(&http, &logs, issued.cert.index + 1).await;
    drop(ca);
    let hwm_before = std::fs::read(&hwm).expect("hwm written");

    for (label, guards, expected) in [
        (
            "key B, hwm + mirror monitor",
            BOTH,
            "missing verified CA signature",
        ),
        (
            "key B, hwm only",
            Guards {
                hwm: true,
                monitor: false,
            },
            "UnverifiedNote",
        ),
    ] {
        let argv = with_cosigner(ca_argv(&pki, &hwm, guards, &[]), &key_b);
        let (status, output) = run_ca_to_exit(&bins, &argv);
        eprintln!(
            "dr refusal [{label}] {status}: {}",
            output.trim().lines().last().unwrap_or("")
        );
        assert!(
            !status.success(),
            "{label}: CA started with key B\n{output}"
        );
        assert!(output.contains(expected), "{label}: {output}");
        assert_eq!(
            std::fs::read(&hwm).expect("hwm"),
            hwm_before,
            "{label}: HWM moved"
        );
        let (mirror_now, _) = mirror_checkpoint(&http).await.expect("mirror checkpoint");
        assert_eq!(
            mirror_now, mirror_before,
            "{label}: a checkpoint was signed"
        );
    }

    // Key A still works afterwards: the refused starts changed nothing.
    let ca = start_ca(&bins, &pki, &hwm, BOTH, &logs).await;
    let again = await_issued(&pki, &logs, submit(&pki, "again").await.expect("submit")).await;
    assert_unique_indices(&[issued, again]);
    drop(ca);
    drop(activity);
}
