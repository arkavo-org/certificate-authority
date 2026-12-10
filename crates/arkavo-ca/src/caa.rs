//! CAA (RFC 8659) checks for identifiers outside `.test`.
//!
//! The lookup runs before the issuer lock is taken; [`crate::Issuer`] only sees the
//! resulting [`CaaVerdicts`], so policy evaluation stays synchronous. Any lookup failure
//! is a refusal (fail closed).
//!
//! The production resolver is a minimal UDP client with RFC 1035 §4.2.2 TCP fallback on
//! truncation, adapted from the registration authority's `dns-01` resolver: random
//! transaction ids checked on every reply, connected UDP sockets, bounded compression
//! pointers and CNAME chains, per-server and overall timeouts, and `nameserver` lines
//! from `/etc/resolv.conf`. It relies on the configured upstream resolver for recursion
//! and DNSSEC validation; a bogus answer from a validating resolver is `SERVFAIL`, which
//! is a refusal here.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

/// Boxed send future returned by [`CaaResolver`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const QTYPE_CNAME: u16 = 5;
const QTYPE_OPT: u16 = 41;
const QTYPE_CAA: u16 = 257;
const QCLASS_IN: u16 = 1;
const EDNS_UDP_PAYLOAD_SIZE: u16 = 1232;

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const PER_SERVER_TIMEOUT: Duration = Duration::from_secs(2);
/// Wall-clock budget for all CAA lookups of one issuance request. Shorter than the
/// restricted API's request timeout so a slow resolver produces a policy refusal rather
/// than a gateway timeout.
pub const REQUEST_BUDGET: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_NAMES: usize = 8;
const MAX_UDP_RESPONSE: usize = 4096;
const MAX_UDP_DATAGRAMS: usize = 4;
const MAX_TCP_RESPONSE: usize = 65_535;
const MAX_RESOLV_CONF_BYTES: u64 = 64 * 1024;
const MAX_NAME_POINTERS: usize = 16;
const MAX_CNAME_DEPTH: usize = 8;

/// Property tags this CA understands (RFC 8659 §4.2–4.4). A critical property with any
/// other tag forbids issuance (RFC 8659 §4.1).
const KNOWN_TAGS: [&str; 3] = ["issue", "issuewild", "iodef"];

/// One CAA resource record (RFC 8659 §4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaaRecord {
    /// Flags octet. Bit 0 (`0x80`) is the Issuer Critical Flag.
    pub flags: u8,
    /// Property tag, lower-cased (tag matching is case-insensitive).
    pub tag: String,
    /// Property value, uninterpreted.
    pub value: Vec<u8>,
}

impl CaaRecord {
    /// Builds a record; `tag` is lower-cased.
    #[must_use]
    pub fn new(flags: u8, tag: &str, value: &[u8]) -> Self {
        Self {
            flags,
            tag: tag.to_ascii_lowercase(),
            value: value.to_vec(),
        }
    }

    /// Issuer Critical Flag.
    #[must_use]
    pub fn critical(&self) -> bool {
        self.flags & 0x80 != 0
    }
}

/// Outcome of a CAA check for one name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaaVerdict {
    /// The relevant RRset is empty, places no `issue` restriction, or names this issuer.
    Permitted,
    /// The relevant RRset does not authorize this issuer, or has an unknown critical tag.
    Forbidden,
    /// A DNS failure (timeout, `SERVFAIL`, malformed reply, failed truncation fallback).
    LookupFailed,
}

/// Per-name CAA verdicts handed to [`crate::Issuer::issue_with_caa`].
///
/// [`CaaVerdicts::disabled`] means the CA has no CAA issuer configured: every name outside
/// `.test` is refused with `caa-unsupported`, exactly as before CAA existed. When enabled,
/// a name outside `.test` without a verdict is treated as a failed lookup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaaVerdicts {
    enabled: bool,
    verdicts: BTreeMap<String, CaaVerdict>,
}

impl CaaVerdicts {
    /// No CAA issuer is configured.
    #[must_use]
    pub fn disabled() -> Self {
        Self::default()
    }

    /// CAA is configured; `verdicts` holds the results of the lookups already made.
    #[must_use]
    pub fn enabled(verdicts: impl IntoIterator<Item = (String, CaaVerdict)>) -> Self {
        Self {
            enabled: true,
            verdicts: verdicts.into_iter().collect(),
        }
    }

    /// Whether CAA checking is configured.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// The verdict for `name`, if a lookup completed.
    #[must_use]
    pub fn verdict(&self, name: &str) -> Option<CaaVerdict> {
        self.verdicts.get(name).copied()
    }
}

/// Why a CAA query failed. Every variant is a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CaaError {
    /// No upstream resolver is configured, or the query name is invalid.
    #[error("dns resolver configuration invalid")]
    Config,
    /// A query timed out.
    #[error("dns query timed out")]
    Timeout,
    /// Socket send or receive failed.
    #[error("dns transport error")]
    Network,
    /// The reply was malformed, mismatched, or still truncated.
    #[error("dns protocol error")]
    Protocol,
    /// The resolver answered with an RCODE other than `NOERROR` or `NXDOMAIN`.
    #[error("dns server failure")]
    ServFail,
}

/// One CAA query.
pub trait CaaResolver: Send + Sync {
    /// Queries CAA for `name` (no trailing dot), following CNAME aliases as a recursive
    /// resolver does (RFC 1034 §4.3.2, RFC 8659 §3). Returns the CAA RRset at the end of
    /// the alias chain; `NODATA` and `NXDOMAIN` are an empty set.
    fn query_caa<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<CaaRecord>, CaaError>>;
}

/// RFC 8659 §3: query `name`, then each parent up to but not including the root, and
/// return the first non-empty RRset. Aliases are followed for each query by the resolver;
/// the climb continues from the parent of the original name, not of an alias target.
///
/// # Errors
///
/// Any query failure ends the search with that error.
pub async fn relevant_rrset(
    resolver: &dyn CaaResolver,
    name: &str,
) -> Result<Vec<CaaRecord>, CaaError> {
    let name = normalize_qname(name)?;
    let mut current = name.as_str();
    loop {
        let set = resolver.query_caa(current).await?;
        if !set.is_empty() {
            return Ok(set);
        }
        match current.split_once('.') {
            Some((_, parent)) => current = parent,
            None => return Ok(Vec::new()),
        }
    }
}

/// Applies RFC 8659 §4 to a relevant RRset for a non-wildcard name.
///
/// Empty set: permitted. Unknown tag with the critical flag: forbidden. No `issue`
/// property: permitted (`iodef`, `issuewild` and non-critical unknown tags do not restrict
/// non-wildcard issuance). Otherwise permitted only if some `issue` value parses and its
/// issuer-domain-name equals `issuer_domain` (case-insensitive). `issue` parameters are
/// issuer-defined (§4.2); this CA defines none and ignores them.
#[must_use]
pub fn evaluate(rrset: &[CaaRecord], issuer_domain: &str) -> CaaVerdict {
    if rrset.is_empty() {
        return CaaVerdict::Permitted;
    }
    if rrset
        .iter()
        .any(|record| record.critical() && !KNOWN_TAGS.contains(&record.tag.as_str()))
    {
        return CaaVerdict::Forbidden;
    }
    let mut restricted = false;
    for record in rrset.iter().filter(|record| record.tag == "issue") {
        restricted = true;
        if let Some(Some(domain)) = issue_value_domain(&record.value)
            && domain.eq_ignore_ascii_case(issuer_domain)
        {
            return CaaVerdict::Permitted;
        }
    }
    if restricted {
        CaaVerdict::Forbidden
    } else {
        CaaVerdict::Permitted
    }
}

/// Finds the relevant RRset for `name` and evaluates it for `issuer_domain`.
pub async fn check(resolver: &dyn CaaResolver, issuer_domain: &str, name: &str) -> CaaVerdict {
    match relevant_rrset(resolver, name).await {
        Ok(rrset) => evaluate(&rrset, issuer_domain),
        Err(_) => CaaVerdict::LookupFailed,
    }
}

/// Checks every name within [`REQUEST_BUDGET`] (or `budget`), with bounded concurrency
/// and one shared query cache so common parents are asked once. Names whose check did not
/// finish are absent from the result, which policy treats as a failed lookup.
pub async fn check_all(
    resolver: Arc<dyn CaaResolver>,
    issuer_domain: &str,
    names: Vec<String>,
    budget: Duration,
) -> CaaVerdicts {
    let cached: Arc<dyn CaaResolver> = Arc::new(CachingResolver {
        inner: resolver,
        cache: Mutex::new(HashMap::new()),
    });
    let issuer: Arc<str> = Arc::from(issuer_domain);
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_NAMES));
    let mut tasks = JoinSet::new();
    for name in names {
        let resolver = Arc::clone(&cached);
        let issuer = Arc::clone(&issuer);
        let semaphore = Arc::clone(&semaphore);
        tasks.spawn(async move {
            let verdict = match semaphore.acquire_owned().await {
                Ok(_permit) => check(resolver.as_ref(), &issuer, &name).await,
                Err(_) => CaaVerdict::LookupFailed,
            };
            (name, verdict)
        });
    }
    let deadline = tokio::time::Instant::now() + budget;
    let mut verdicts = BTreeMap::new();
    loop {
        match tokio::time::timeout_at(deadline, tasks.join_next()).await {
            Ok(Some(Ok((name, verdict)))) => {
                verdicts.insert(name, verdict);
            }
            Ok(Some(Err(_))) => {}
            Ok(None) => break,
            Err(_) => {
                tasks.abort_all();
                break;
            }
        }
    }
    CaaVerdicts::enabled(verdicts)
}

type CacheSlot = Arc<tokio::sync::Mutex<Option<Result<Vec<CaaRecord>, CaaError>>>>;

/// Per-request singleflight memo of query results (successes and failures),
/// so concurrent lookups for sibling names share one upstream query per parent.
struct CachingResolver {
    inner: Arc<dyn CaaResolver>,
    cache: Mutex<HashMap<String, CacheSlot>>,
}

impl CaaResolver for CachingResolver {
    fn query_caa<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<CaaRecord>, CaaError>> {
        Box::pin(async move {
            let entry = {
                let Ok(mut cache) = self.cache.lock() else {
                    return self.inner.query_caa(name).await;
                };
                Arc::clone(
                    cache
                        .entry(name.to_owned())
                        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None))),
                )
            };
            let mut slot = entry.lock().await;
            if let Some(hit) = slot.as_ref() {
                return hit.clone();
            }
            let result = self.inner.query_caa(name).await;
            *slot = Some(result.clone());
            result
        })
    }
}

/// RFC 8659 §4.2 `issue` value. `None` when the value does not match the grammar (which
/// then authorizes no issuer); `Some(None)` when the issuer-domain-name is absent.
fn issue_value_domain(value: &[u8]) -> Option<Option<String>> {
    let n = value.len();
    let mut i = 0usize;
    let skip_wsp = |mut i: usize| {
        while i < n && matches!(value[i], b' ' | b'\t') {
            i += 1;
        }
        i
    };
    i = skip_wsp(i);
    let start = i;
    while i < n && (value[i].is_ascii_alphanumeric() || matches!(value[i], b'-' | b'.')) {
        i += 1;
    }
    let raw = &value[start..i];
    let domain = if raw.is_empty() {
        None
    } else {
        if !raw.split(|&b| b == b'.').all(grammar_label) {
            return None;
        }
        Some(String::from_utf8(raw.to_ascii_lowercase()).ok()?)
    };
    i = skip_wsp(i);
    if i == n {
        return Some(domain);
    }
    if value[i] != b';' {
        return None;
    }
    i = skip_wsp(i + 1);
    if i == n {
        return Some(domain);
    }
    loop {
        let tag_start = i;
        while i < n && (value[i].is_ascii_alphanumeric() || value[i] == b'-') {
            i += 1;
        }
        if !grammar_label(&value[tag_start..i]) {
            return None;
        }
        i = skip_wsp(i);
        if i == n || value[i] != b'=' {
            return None;
        }
        i = skip_wsp(i + 1);
        while i < n && matches!(value[i], 0x21..=0x3a | 0x3c..=0x7e) {
            i += 1;
        }
        i = skip_wsp(i);
        if i == n {
            return Some(domain);
        }
        if value[i] != b';' {
            return None;
        }
        i = skip_wsp(i + 1);
        if i == n {
            // `parameters` does not allow a trailing separator.
            return None;
        }
    }
}

/// `(ALPHA / DIGIT) *( *("-") (ALPHA / DIGIT))`.
fn grammar_label(label: &[u8]) -> bool {
    match (label.first(), label.last()) {
        (Some(first), Some(last)) => {
            first.is_ascii_alphanumeric()
                && last.is_ascii_alphanumeric()
                && label
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        }
        _ => false,
    }
}

/// Production UDP resolver with TCP fallback on truncation.
pub struct DnsCaaResolver {
    servers: Vec<SocketAddr>,
    query_timeout: Duration,
    per_server_timeout: Duration,
}

impl DnsCaaResolver {
    /// Uses the given recursive resolvers, tried in order.
    ///
    /// # Errors
    ///
    /// [`CaaError::Config`] when `servers` is empty or contains an unspecified address or port `0`.
    pub fn new(servers: Vec<SocketAddr>) -> Result<Self, CaaError> {
        if servers.is_empty()
            || servers
                .iter()
                .any(|addr| addr.port() == 0 || addr.ip().is_unspecified())
        {
            return Err(CaaError::Config);
        }
        let mut deduped = Vec::with_capacity(servers.len());
        for addr in servers {
            if !deduped.contains(&addr) {
                deduped.push(addr);
            }
        }
        Ok(Self {
            servers: deduped,
            query_timeout: QUERY_TIMEOUT,
            per_server_timeout: PER_SERVER_TIMEOUT,
        })
    }

    /// Uses the `nameserver` lines of `/etc/resolv.conf`.
    ///
    /// # Errors
    ///
    /// [`CaaError::Config`] when the file is unreadable or lists no nameserver.
    pub fn from_system_resolv_conf() -> Result<Self, CaaError> {
        Self::new(read_resolv_conf().unwrap_or_default())
    }

    /// Overrides the per-query and per-server timeouts.
    #[must_use]
    pub fn with_timeouts(mut self, per_query: Duration, per_server: Duration) -> Self {
        self.query_timeout = per_query;
        self.per_server_timeout = per_server;
        self
    }

    async fn query(&self, name: &str) -> Result<Vec<CaaRecord>, CaaError> {
        let qname = normalize_qname(name)?;
        let per_server = self.per_server_timeout.min(self.query_timeout);
        timeout(self.query_timeout, async {
            let mut last_err = CaaError::Config;
            for &server in &self.servers {
                let txid = random_txid()?;
                let query = build_caa_query(txid, &qname)?;
                match timeout(per_server, query_server(server, txid, &query, &qname)).await {
                    Ok(Ok(records)) => return Ok(records),
                    Ok(Err(err)) => last_err = err,
                    Err(_) => last_err = CaaError::Timeout,
                }
            }
            Err(last_err)
        })
        .await
        .map_err(|_| CaaError::Timeout)?
    }
}

impl CaaResolver for DnsCaaResolver {
    fn query_caa<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<CaaRecord>, CaaError>> {
        Box::pin(self.query(name))
    }
}

/// Map-backed [`CaaResolver`] for tests and local harnesses. Names without an entry are
/// `NXDOMAIN`/`NODATA` (empty). Aliases are followed like a recursive resolver.
#[derive(Default)]
pub struct MapCaaResolver {
    records: Mutex<HashMap<String, Vec<CaaRecord>>>,
    aliases: Mutex<HashMap<String, String>>,
    failures: Mutex<HashMap<String, CaaError>>,
}

impl MapCaaResolver {
    /// Empty zone.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the CAA RRset owned by `name`.
    pub fn set(&self, name: &str, records: Vec<CaaRecord>) {
        if let Ok(mut map) = self.records.lock() {
            map.insert(map_key(name), records);
        }
    }

    /// Makes `name` a CNAME for `target`.
    pub fn set_cname(&self, name: &str, target: &str) {
        if let Ok(mut map) = self.aliases.lock() {
            map.insert(map_key(name), map_key(target));
        }
    }

    /// Makes queries for `name` fail.
    pub fn fail(&self, name: &str, error: CaaError) {
        if let Ok(mut map) = self.failures.lock() {
            map.insert(map_key(name), error);
        }
    }

    fn lookup(&self, name: &str) -> Result<Vec<CaaRecord>, CaaError> {
        let mut current = map_key(name);
        for _ in 0..=MAX_CNAME_DEPTH {
            if let Some(err) = self
                .failures
                .lock()
                .map_err(|_| CaaError::Config)?
                .get(&current)
            {
                return Err(*err);
            }
            let next = self
                .aliases
                .lock()
                .map_err(|_| CaaError::Config)?
                .get(&current)
                .cloned();
            match next {
                Some(target) => current = target,
                None => {
                    return Ok(self
                        .records
                        .lock()
                        .map_err(|_| CaaError::Config)?
                        .get(&current)
                        .cloned()
                        .unwrap_or_default());
                }
            }
        }
        Err(CaaError::Protocol)
    }
}

impl CaaResolver for MapCaaResolver {
    fn query_caa<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<CaaRecord>, CaaError>> {
        let result = self.lookup(name);
        Box::pin(async move { result })
    }
}

fn map_key(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

async fn query_server(
    server: SocketAddr,
    txid: u16,
    query: &[u8],
    qname: &str,
) -> Result<Vec<CaaRecord>, CaaError> {
    let udp = exchange_udp(server, txid, query).await?;
    let packet = if is_truncated(&udp) {
        exchange_tcp(server, query).await?
    } else {
        udp
    };
    parse_caa_response(&packet, txid, qname)
}

async fn exchange_udp(server: SocketAddr, txid: u16, query: &[u8]) -> Result<Vec<u8>, CaaError> {
    let bind_addr = match server {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|_| CaaError::Network)?;
    // A connected socket only receives datagrams from `server`.
    sock.connect(server).await.map_err(|_| CaaError::Network)?;
    sock.send(query).await.map_err(|_| CaaError::Network)?;
    let mut buf = vec![0u8; MAX_UDP_RESPONSE];
    for _ in 0..MAX_UDP_DATAGRAMS {
        let n = sock.recv(&mut buf).await.map_err(|_| CaaError::Network)?;
        // Discard stray datagrams that are not a reply to this transaction.
        if n >= 12 && u16::from_be_bytes([buf[0], buf[1]]) == txid && buf[2] & 0x80 != 0 {
            buf.truncate(n);
            return Ok(buf);
        }
    }
    Err(CaaError::Protocol)
}

async fn exchange_tcp(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>, CaaError> {
    let mut stream = TcpStream::connect(server)
        .await
        .map_err(|_| CaaError::Network)?;
    let len = u16::try_from(query.len()).map_err(|_| CaaError::Config)?;
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(query);
    stream
        .write_all(&framed)
        .await
        .map_err(|_| CaaError::Network)?;
    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|_| CaaError::Network)?;
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    if !(12..=MAX_TCP_RESPONSE).contains(&resp_len) {
        return Err(CaaError::Protocol);
    }
    let mut buf = vec![0u8; resp_len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|_| CaaError::Network)?;
    Ok(buf)
}

fn is_truncated(packet: &[u8]) -> bool {
    packet.len() >= 12 && packet[2] & 0x02 != 0
}

fn random_txid() -> Result<u16, CaaError> {
    let mut bytes = [0u8; 2];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| CaaError::Config)?;
    Ok(u16::from_be_bytes(bytes))
}

fn normalize_qname(name: &str) -> Result<String, CaaError> {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(CaaError::Config);
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(CaaError::Config);
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn build_caa_query(txid: u16, qname: &str) -> Result<Vec<u8>, CaaError> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&txid.to_be_bytes());
    // QR=0, OPCODE=0, RD=1 (0x0100), AD=1 (0x0020, RFC 6840 §5.7).
    out.extend_from_slice(&0x0120u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT (EDNS0 OPT)
    encode_qname(qname, &mut out)?;
    out.extend_from_slice(&QTYPE_CAA.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    // EDNS0 OPT (RFC 6891): root owner, TYPE=41, CLASS=payload size, TTL=0, RDLEN=0.
    out.push(0x00);
    out.extend_from_slice(&QTYPE_OPT.to_be_bytes());
    out.extend_from_slice(&EDNS_UDP_PAYLOAD_SIZE.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    Ok(out)
}

fn encode_qname(qname: &str, out: &mut Vec<u8>) -> Result<(), CaaError> {
    for label in qname.split('.') {
        let len = u8::try_from(label.len()).map_err(|_| CaaError::Config)?;
        if len == 0 || len > 63 {
            return Err(CaaError::Config);
        }
        out.push(len);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0x00);
    Ok(())
}

fn be16(packet: &[u8], at: usize) -> Result<u16, CaaError> {
    match packet.get(at..at + 2) {
        Some(&[hi, lo]) => Ok(u16::from_be_bytes([hi, lo])),
        _ => Err(CaaError::Protocol),
    }
}

/// Canonical lowercase label sequence representing a DNS wire name (empty for root `.`).
type WireName = Vec<Vec<u8>>;

fn qname_labels(qname: &str) -> WireName {
    qname
        .split('.')
        .map(|label| label.as_bytes().to_ascii_lowercase())
        .collect()
}

/// Parses a reply to a CAA query for `qname`: checks the transaction id, `QR`, opcode,
/// `TC`, echoed question, and 12-bit EDNS0 RCODE (RFC 6891 §6.1.3); follows the CNAME
/// chain in the answer section from `qname`; returns the CAA records owned by the end of
/// that chain.
fn parse_caa_response(
    packet: &[u8],
    expected_txid: u16,
    qname: &str,
) -> Result<Vec<CaaRecord>, CaaError> {
    if packet.len() < 12 {
        return Err(CaaError::Protocol);
    }
    if be16(packet, 0)? != expected_txid {
        return Err(CaaError::Protocol);
    }
    let flags = be16(packet, 2)?;
    let qr = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0x0f;
    let tc = flags & 0x0200 != 0;
    let header_rcode = flags & 0x000f;
    if !qr || opcode != 0 || tc {
        return Err(CaaError::Protocol);
    }
    if be16(packet, 4)? != 1 {
        return Err(CaaError::Protocol);
    }
    let ancount = usize::from(be16(packet, 6)?);
    let nscount = usize::from(be16(packet, 8)?);
    let arcount = usize::from(be16(packet, 10)?);
    let (question, mut pos) = read_name(packet, 12)?;
    let expected_qname = qname_labels(qname);
    if question != expected_qname
        || be16(packet, pos)? != QTYPE_CAA
        || be16(packet, pos + 2)? != QCLASS_IN
    {
        return Err(CaaError::Protocol);
    }
    pos += 4;
    if header_rcode != 0 && header_rcode != 3 {
        return Err(CaaError::ServFail);
    }

    let mut cnames: Vec<(WireName, WireName)> = Vec::new();
    let mut caas: Vec<(WireName, CaaRecord)> = Vec::new();
    for _ in 0..ancount {
        let (owner, after_name) = read_name(packet, pos)?;
        let rtype = be16(packet, after_name)?;
        let rclass = be16(packet, after_name + 2)?;
        let rdlen = usize::from(be16(packet, after_name + 8)?);
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start.checked_add(rdlen).ok_or(CaaError::Protocol)?;
        let rdata = packet
            .get(rdata_start..rdata_end)
            .ok_or(CaaError::Protocol)?;
        if rclass == QCLASS_IN {
            if rtype == QTYPE_CNAME {
                let (target, end) = read_name(packet, rdata_start)?;
                if end != rdata_end || target.is_empty() {
                    return Err(CaaError::Protocol);
                }
                if let Some((_, existing)) = cnames
                    .iter()
                    .find(|(existing_owner, _)| *existing_owner == owner)
                {
                    if *existing != target {
                        return Err(CaaError::Protocol);
                    }
                } else {
                    cnames.push((owner, target));
                }
            } else if rtype == QTYPE_CAA {
                caas.push((owner, parse_caa_rdata(rdata)?));
            }
        }
        pos = rdata_end;
    }

    // Validate Authority framing so truncated replies cannot silently succeed.
    for _ in 0..nscount {
        let (_, after_name) = read_name(packet, pos)?;
        let rdlen = usize::from(be16(packet, after_name + 8)?);
        let rdata_end = after_name
            .checked_add(10)
            .and_then(|start| start.checked_add(rdlen))
            .ok_or(CaaError::Protocol)?;
        if rdata_end > packet.len() {
            return Err(CaaError::Protocol);
        }
        pos = rdata_end;
    }

    // Parse Additional section to extract any EDNS0 OPT extended RCODE (RFC 6891 §6.1.3).
    let mut seen_opt = false;
    let mut ext_rcode = 0u8;
    for _ in 0..arcount {
        let (owner, after_name) = read_name(packet, pos)?;
        let rtype = be16(packet, after_name)?;
        let rdlen = usize::from(be16(packet, after_name + 8)?);
        let rdata_end = after_name
            .checked_add(10)
            .and_then(|start| start.checked_add(rdlen))
            .ok_or(CaaError::Protocol)?;
        if rdata_end > packet.len() {
            return Err(CaaError::Protocol);
        }
        if rtype == QTYPE_OPT {
            if seen_opt || !owner.is_empty() {
                return Err(CaaError::Protocol);
            }
            seen_opt = true;
            ext_rcode = *packet.get(after_name + 4).ok_or(CaaError::Protocol)?;
        }
        pos = rdata_end;
    }

    let full_rcode = (u16::from(ext_rcode) << 4) | header_rcode;
    match full_rcode {
        0 => {}
        // NXDOMAIN: the name (or the end of its alias chain) does not exist.
        3 => {
            if !caas.is_empty() {
                return Err(CaaError::Protocol);
            }
            return Ok(Vec::new());
        }
        _ => return Err(CaaError::ServFail),
    }

    let mut target = expected_qname;
    let mut hops = 0usize;
    while let Some((_, next)) = cnames.iter().find(|(owner, _)| *owner == target) {
        hops += 1;
        if hops > MAX_CNAME_DEPTH {
            return Err(CaaError::Protocol);
        }
        target.clone_from(next);
    }
    Ok(caas
        .into_iter()
        .filter(|(owner, _)| *owner == target)
        .map(|(_, record)| record)
        .collect())
}

/// RFC 8659 §4.1 RDATA: flags, tag length, tag, value.
fn parse_caa_rdata(rdata: &[u8]) -> Result<CaaRecord, CaaError> {
    let (&flags, rest) = rdata.split_first().ok_or(CaaError::Protocol)?;
    let (&tag_len, rest) = rest.split_first().ok_or(CaaError::Protocol)?;
    let tag_len = usize::from(tag_len);
    if tag_len == 0 || tag_len > rest.len() {
        return Err(CaaError::Protocol);
    }
    let (tag, value) = rest.split_at(tag_len);
    if !tag.iter().all(u8::is_ascii_alphanumeric) {
        return Err(CaaError::Protocol);
    }
    let tag = std::str::from_utf8(tag).map_err(|_| CaaError::Protocol)?;
    Ok(CaaRecord::new(flags, tag, value))
}

/// Decompresses an RFC 1035 name into ASCII-lowercased wire labels: bounded pointer hops,
/// at most 255 wire octets including the terminating root zero octet, loop-proof.
fn read_name(packet: &[u8], start: usize) -> Result<(WireName, usize), CaaError> {
    let mut labels: WireName = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0usize;
    let mut total_len = 0usize;
    loop {
        let len_byte = *packet.get(pos).ok_or(CaaError::Protocol)?;
        if len_byte == 0 {
            return Ok((labels, end_pos.unwrap_or(pos + 1)));
        }
        match len_byte & 0xc0 {
            0xc0 => {
                let low = *packet.get(pos + 1).ok_or(CaaError::Protocol)?;
                jumps += 1;
                if jumps > MAX_NAME_POINTERS {
                    return Err(CaaError::Protocol);
                }
                let offset = usize::from(u16::from_be_bytes([len_byte & 0x3f, low]));
                if offset >= packet.len() {
                    return Err(CaaError::Protocol);
                }
                if end_pos.is_none() {
                    end_pos = Some(pos + 2);
                }
                pos = offset;
            }
            0x00 => {
                let len = usize::from(len_byte);
                let next = pos + 1 + len;
                let label = packet.get(pos + 1..next).ok_or(CaaError::Protocol)?;
                total_len = total_len.saturating_add(len + 1);
                // Including the final 0x00 root octet, RFC 1035 §2.3.4 allows at most 255 octets.
                if total_len > 254 {
                    return Err(CaaError::Protocol);
                }
                labels.push(label.to_ascii_lowercase());
                pos = next;
            }
            _ => return Err(CaaError::Protocol),
        }
    }
}

fn read_resolv_conf() -> Option<Vec<SocketAddr>> {
    let file = std::fs::File::open("/etc/resolv.conf").ok()?;
    let mut raw = String::new();
    file.take(MAX_RESOLV_CONF_BYTES)
        .read_to_string(&mut raw)
        .ok()?;
    Some(parse_resolv_conf(&raw))
}

fn parse_resolv_conf(raw: &str) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for line in raw.lines() {
        let stripped = line.split(['#', ';']).next().unwrap_or_default().trim();
        let mut parts = stripped.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(ip) = parts.next()
            && parts.next().is_none()
            && let Ok(ip) = ip.parse::<IpAddr>()
            && !ip.is_unspecified()
        {
            let addr = SocketAddr::new(ip, 53);
            if !servers.contains(&addr) {
                servers.push(addr);
            }
        }
    }
    servers
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    use super::{
        CaaError, CaaRecord, CaaResolver, CaaVerdict, DnsCaaResolver, MapCaaResolver, QCLASS_IN,
        QTYPE_CAA, QTYPE_CNAME, QTYPE_OPT, check, check_all, encode_qname, evaluate,
        issue_value_domain, parse_caa_response, parse_resolv_conf, read_name, relevant_rrset,
    };

    const ISSUER: &str = "ca.arkavo.net";

    fn issue(value: &str) -> CaaRecord {
        CaaRecord::new(0, "issue", value.as_bytes())
    }

    fn caa_rdata(flags: u8, tag: &str, value: &[u8]) -> Vec<u8> {
        let mut out = vec![flags, u8::try_from(tag.len()).unwrap_or(0)];
        out.extend_from_slice(tag.as_bytes());
        out.extend_from_slice(value);
        out
    }

    fn build_response(
        txid: u16,
        flags: u16,
        qname: &str,
        answers: &[(&str, u16, Vec<u8>)],
    ) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        out.extend_from_slice(&txid.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(
            &u16::try_from(answers.len())
                .map_err(|e| e.to_string())?
                .to_be_bytes(),
        );
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        encode_qname(qname, &mut out).map_err(|e| e.to_string())?;
        out.extend_from_slice(&QTYPE_CAA.to_be_bytes());
        out.extend_from_slice(&QCLASS_IN.to_be_bytes());
        for (owner, rtype, rdata) in answers {
            encode_qname(owner, &mut out).map_err(|e| e.to_string())?;
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&QCLASS_IN.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(
                &u16::try_from(rdata.len())
                    .map_err(|e| e.to_string())?
                    .to_be_bytes(),
            );
            out.extend_from_slice(rdata);
        }
        Ok(out)
    }

    #[test]
    fn parses_caa_rrset_and_cname_chain() -> Result<(), String> {
        let q = "www.arkavo.net";
        let mut cname = Vec::new();
        encode_qname("edge.cdn.example", &mut cname).map_err(|e| e.to_string())?;
        let resp = build_response(
            0x4242,
            0x8180,
            q,
            &[
                (q, QTYPE_CNAME, cname),
                (
                    "edge.cdn.example",
                    QTYPE_CAA,
                    caa_rdata(0, "Issue", b"ca.arkavo.net; foo=bar"),
                ),
                ("edge.cdn.example", QTYPE_CAA, caa_rdata(128, "tbs", b"x")),
                // Not on the chain: ignored.
                ("other.example", QTYPE_CAA, caa_rdata(0, "issue", b";")),
            ],
        )?;
        let got = parse_caa_response(&resp, 0x4242, q).map_err(|e| e.to_string())?;
        assert_eq!(
            got,
            vec![
                CaaRecord::new(0, "issue", b"ca.arkavo.net; foo=bar"),
                CaaRecord::new(128, "tbs", b"x"),
            ]
        );
        assert!(got[1].critical());
        assert_eq!(got[0].tag, "issue");

        // Wrong txid, truncation, SERVFAIL, REFUSED.
        assert_eq!(
            parse_caa_response(&resp, 0x0001, q),
            Err(CaaError::Protocol)
        );
        let tc = build_response(0x4242, 0x8380, q, &[])?;
        assert_eq!(parse_caa_response(&tc, 0x4242, q), Err(CaaError::Protocol));
        let servfail = build_response(0x4242, 0x8182, q, &[])?;
        assert_eq!(
            parse_caa_response(&servfail, 0x4242, q),
            Err(CaaError::ServFail)
        );
        let refused = build_response(0x4242, 0x8185, q, &[])?;
        assert_eq!(
            parse_caa_response(&refused, 0x4242, q),
            Err(CaaError::ServFail)
        );
        // NXDOMAIN and NODATA are empty.
        let nx = build_response(0x4242, 0x8183, q, &[])?;
        assert_eq!(parse_caa_response(&nx, 0x4242, q), Ok(Vec::new()));
        let nodata = build_response(0x4242, 0x8180, q, &[])?;
        assert_eq!(parse_caa_response(&nodata, 0x4242, q), Ok(Vec::new()));
        // Question mismatch.
        assert_eq!(
            parse_caa_response(&nodata, 0x4242, "other.arkavo.net"),
            Err(CaaError::Protocol)
        );
        // Malformed CAA RDATA: zero tag length, tag longer than RDATA, non-alnum tag.
        for bad in [
            vec![0u8, 0],
            vec![0u8, 9, b'i'],
            caa_rdata(0, "is-sue", b"x"),
            vec![0u8],
        ] {
            let resp = build_response(0x4242, 0x8180, q, &[(q, QTYPE_CAA, bad)])?;
            assert_eq!(
                parse_caa_response(&resp, 0x4242, q),
                Err(CaaError::Protocol)
            );
        }
        // Compression pointer loop.
        let mut looped = vec![0x42, 0x42, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        looped.extend_from_slice(&[0xc0, 0x0c, 0x01, 0x01, 0x00, 0x01]);
        assert_eq!(
            parse_caa_response(&looped, 0x4242, q),
            Err(CaaError::Protocol)
        );
        // CNAME loop.
        let mut a_to_b = Vec::new();
        encode_qname("b.arkavo.net", &mut a_to_b).map_err(|e| e.to_string())?;
        let mut b_to_a = Vec::new();
        encode_qname(q, &mut b_to_a).map_err(|e| e.to_string())?;
        let cyc = build_response(
            0x4242,
            0x8180,
            q,
            &[
                (q, QTYPE_CNAME, a_to_b),
                ("b.arkavo.net", QTYPE_CNAME, b_to_a),
            ],
        )?;
        assert_eq!(parse_caa_response(&cyc, 0x4242, q), Err(CaaError::Protocol));
        Ok(())
    }

    #[test]
    fn issue_value_grammar() {
        let cases: [(&[u8], Option<Option<&str>>); 14] = [
            (b"ca.arkavo.net", Some(Some("ca.arkavo.net"))),
            (b"  CA.Arkavo.NET  ", Some(Some("ca.arkavo.net"))),
            (b"ca.arkavo.net;", Some(Some("ca.arkavo.net"))),
            (
                b"ca.arkavo.net; accounturi=https://x/1 ; validationmethods=dns-01",
                Some(Some("ca.arkavo.net")),
            ),
            (b"ca.arkavo.net; key=", Some(Some("ca.arkavo.net"))),
            (b";", Some(None)),
            (b"", Some(None)),
            (b"  ;  ", Some(None)),
            (b"ca.arkavo.net; a=b;", None),
            (b"ca.arkavo.net a", None),
            (b"-ca.arkavo.net", None),
            (b"ca.arkavo.net.", None),
            (b"ca..arkavo.net", None),
            (b"ca.arkavo.net; =b", None),
        ];
        for (value, want) in cases {
            assert_eq!(
                issue_value_domain(value),
                want.map(|d| d.map(str::to_owned)),
                "{}",
                String::from_utf8_lossy(value)
            );
        }
    }

    #[test]
    fn evaluate_permit_deny_empty_critical() {
        assert_eq!(evaluate(&[], ISSUER), CaaVerdict::Permitted);
        assert_eq!(
            evaluate(&[issue("ca.arkavo.net")], ISSUER),
            CaaVerdict::Permitted
        );
        assert_eq!(
            evaluate(
                &[issue("letsencrypt.org"), issue("CA.ARKAVO.NET; x=y")],
                ISSUER
            ),
            CaaVerdict::Permitted
        );
        assert_eq!(
            evaluate(&[issue("letsencrypt.org")], ISSUER),
            CaaVerdict::Forbidden
        );
        assert_eq!(evaluate(&[issue(";")], ISSUER), CaaVerdict::Forbidden);
        // Malformed issue value still restricts and authorizes nobody.
        assert_eq!(
            evaluate(&[issue("ca.arkavo.net x")], ISSUER),
            CaaVerdict::Forbidden
        );
        // A suffix of the issuer domain is not the issuer domain.
        assert_eq!(
            evaluate(&[issue("arkavo.net")], ISSUER),
            CaaVerdict::Forbidden
        );
        // No issue property: iodef and issuewild do not restrict non-wildcard names.
        assert_eq!(
            evaluate(
                &[
                    CaaRecord::new(0, "iodef", b"mailto:sec@arkavo.net"),
                    CaaRecord::new(0, "issuewild", b";"),
                    CaaRecord::new(0, "future", b"x"),
                ],
                ISSUER
            ),
            CaaVerdict::Permitted
        );
        // Unknown critical tag forbids even with a permitting issue.
        assert_eq!(
            evaluate(
                &[issue("ca.arkavo.net"), CaaRecord::new(0x80, "tbs", b"x")],
                ISSUER
            ),
            CaaVerdict::Forbidden
        );
        // Known critical tag is fine.
        assert_eq!(
            evaluate(&[CaaRecord::new(0x80, "issue", b"ca.arkavo.net")], ISSUER),
            CaaVerdict::Permitted
        );
        // Other flag bits are reserved and ignored.
        assert_eq!(
            evaluate(&[CaaRecord::new(0x01, "tbs", b"x")], ISSUER),
            CaaVerdict::Permitted
        );
    }

    #[tokio::test]
    async fn tree_climb_stops_at_first_nonempty_and_follows_cname() {
        let zone = MapCaaResolver::new();
        zone.set("arkavo.net", vec![issue("ca.arkavo.net")]);
        zone.set("deny.arkavo.net", vec![issue("other-ca.example")]);
        assert_eq!(
            relevant_rrset(&zone, "a.b.arkavo.net").await,
            Ok(vec![issue("ca.arkavo.net")])
        );
        assert_eq!(
            check(&zone, ISSUER, "a.b.arkavo.net").await,
            CaaVerdict::Permitted
        );
        // Closest non-empty set wins even if a parent would permit.
        assert_eq!(
            check(&zone, ISSUER, "x.deny.arkavo.net").await,
            CaaVerdict::Forbidden
        );
        // Empty all the way up to the TLD.
        assert_eq!(relevant_rrset(&zone, "a.example.org").await, Ok(Vec::new()));
        assert_eq!(
            check(&zone, ISSUER, "a.example.org").await,
            CaaVerdict::Permitted
        );

        // CNAME: the alias target's set is the relevant set for the alias.
        zone.set("target.cdn.example", vec![issue("other-ca.example")]);
        zone.set_cname("www.arkavo.net", "target.cdn.example");
        assert_eq!(
            check(&zone, ISSUER, "www.arkavo.net").await,
            CaaVerdict::Forbidden
        );
        // An alias target with an empty set climbs the original name's parents
        // (arkavo.net permits), not the target's (cdn.example forbids).
        zone.set("cdn.example", vec![issue("other-ca.example")]);
        zone.set_cname("img.arkavo.net", "empty.cdn.example");
        assert_eq!(
            check(&zone, ISSUER, "img.arkavo.net").await,
            CaaVerdict::Permitted
        );

        // Any failure on the way up is a failed lookup.
        zone.fail("arkavo.net", CaaError::ServFail);
        assert_eq!(
            check(&zone, ISSUER, "a.b.arkavo.net").await,
            CaaVerdict::LookupFailed
        );
        zone.fail("loop.arkavo.net", CaaError::Timeout);
        assert_eq!(
            check(&zone, ISSUER, "loop.arkavo.net").await,
            CaaVerdict::LookupFailed
        );
    }

    #[tokio::test]
    async fn check_all_collects_and_times_out() {
        let zone = Arc::new(MapCaaResolver::new());
        zone.set("ok.arkavo.net", vec![issue("ca.arkavo.net")]);
        zone.set("no.arkavo.net", vec![issue("other.example")]);
        zone.fail("bad.arkavo.net", CaaError::Network);
        let verdicts = check_all(
            zone,
            ISSUER,
            vec![
                "ok.arkavo.net".to_owned(),
                "no.arkavo.net".to_owned(),
                "bad.arkavo.net".to_owned(),
            ],
            Duration::from_secs(5),
        )
        .await;
        assert!(verdicts.is_enabled());
        assert_eq!(
            verdicts.verdict("ok.arkavo.net"),
            Some(CaaVerdict::Permitted)
        );
        assert_eq!(
            verdicts.verdict("no.arkavo.net"),
            Some(CaaVerdict::Forbidden)
        );
        assert_eq!(
            verdicts.verdict("bad.arkavo.net"),
            Some(CaaVerdict::LookupFailed)
        );

        struct Hang;
        impl CaaResolver for Hang {
            fn query_caa<'a>(
                &'a self,
                _name: &'a str,
            ) -> super::BoxFuture<'a, Result<Vec<CaaRecord>, CaaError>> {
                Box::pin(std::future::pending())
            }
        }
        let verdicts = check_all(
            Arc::new(Hang),
            ISSUER,
            vec!["slow.arkavo.net".to_owned()],
            Duration::from_millis(50),
        )
        .await;
        assert!(verdicts.is_enabled());
        assert_eq!(verdicts.verdict("slow.arkavo.net"), None);
    }

    #[test]
    fn resolv_conf_and_empty_server_list() {
        let servers = parse_resolv_conf(
            "# comment\nnameserver 127.0.0.53\nnameserver 127.0.0.53\nnameserver ::1 # v6\nnameserver 0.0.0.0\nnameserver 1.1.1.1 extra\nsearch lan\nnameserver bogus\n; x\n",
        );
        assert_eq!(
            servers,
            vec![
                "127.0.0.53:53".parse::<SocketAddr>().expect("v4"),
                "[::1]:53".parse::<SocketAddr>().expect("v6"),
            ]
        );
        for bad in [
            Vec::new(),
            vec!["0.0.0.0:53".parse::<SocketAddr>().expect("unspec v4")],
            vec!["[::]:53".parse::<SocketAddr>().expect("unspec v6")],
            vec!["127.0.0.1:0".parse::<SocketAddr>().expect("port 0")],
        ] {
            assert!(matches!(DnsCaaResolver::new(bad), Err(CaaError::Config)));
        }
    }

    #[test]
    fn edns0_extended_rcode_conflicting_cname_and_wire_limits() -> Result<(), String> {
        let q = "www.arkavo.net";

        // Helper to append an EDNS0 OPT record (owner = root) to a response with ARCOUNT = 1.
        let with_opt = |flags: u16,
                        answers: &[(&str, u16, Vec<u8>)],
                        ext_rcode: u8|
         -> Result<Vec<u8>, String> {
            let mut pkt = build_response(0x4242, flags, q, answers)?;
            // ARCOUNT = 1 at bytes 10..12
            pkt[10..12].copy_from_slice(&1u16.to_be_bytes());
            pkt.push(0x00); // root owner
            pkt.extend_from_slice(&QTYPE_OPT.to_be_bytes());
            pkt.extend_from_slice(&1232u16.to_be_bytes());
            pkt.extend_from_slice(&[ext_rcode, 0, 0, 0]); // extended RCODE, version 0, flags 0
            pkt.extend_from_slice(&0u16.to_be_bytes()); // RDLEN = 0
            Ok(pkt)
        };

        // BADVERS (extended RCODE 16: header rcode 0 + ext_rcode 1) must fail closed, not NODATA.
        let badvers = with_opt(0x8180, &[], 1)?;
        assert_eq!(
            parse_caa_response(&badvers, 0x4242, q),
            Err(CaaError::ServFail)
        );
        // Extended RCODE 19 (header rcode 3 + ext_rcode 1) must fail closed, not NXDOMAIN.
        let ext19 = with_opt(0x8183, &[], 1)?;
        assert_eq!(
            parse_caa_response(&ext19, 0x4242, q),
            Err(CaaError::ServFail)
        );
        // Valid EDNS0 OPT (ext_rcode = 0) with CAA record succeeds.
        let ok_opt = with_opt(
            0x8180,
            &[(q, QTYPE_CAA, caa_rdata(0, "issue", b"ca.arkavo.net"))],
            0,
        )?;
        assert_eq!(
            parse_caa_response(&ok_opt, 0x4242, q),
            Ok(vec![issue("ca.arkavo.net")])
        );
        // Truncated Additional section (declares ARCOUNT=1 without the RR) fails with Protocol.
        let mut trunc_ar = build_response(0x4242, 0x8180, q, &[])?;
        trunc_ar[10..12].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            parse_caa_response(&trunc_ar, 0x4242, q),
            Err(CaaError::Protocol)
        );
        // NXDOMAIN with a CAA record in Answer is contradictory.
        let nx_with_caa = build_response(
            0x4242,
            0x8183,
            q,
            &[(q, QTYPE_CAA, caa_rdata(0, "issue", b"ca.arkavo.net"))],
        )?;
        assert_eq!(
            parse_caa_response(&nx_with_caa, 0x4242, q),
            Err(CaaError::Protocol)
        );

        // Conflicting duplicate CNAMEs for the same owner are rejected.
        let mut t1 = Vec::new();
        encode_qname("a.cdn.example", &mut t1).map_err(|e| e.to_string())?;
        let mut t2 = Vec::new();
        encode_qname("b.cdn.example", &mut t2).map_err(|e| e.to_string())?;
        let dup_cname = build_response(
            0x4242,
            0x8180,
            q,
            &[(q, QTYPE_CNAME, t1), (q, QTYPE_CNAME, t2)],
        )?;
        assert_eq!(
            parse_caa_response(&dup_cname, 0x4242, q),
            Err(CaaError::Protocol)
        );

        // Label-boundary spoofing: a single label "www.arkavo" + "net" must not match "www.arkavo.net".
        let mut spoof = build_response(0x4242, 0x8180, q, &[])?;
        spoof[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
        spoof.push(10);
        spoof.extend_from_slice(b"www.arkavo");
        spoof.push(3);
        spoof.extend_from_slice(b"net");
        spoof.push(0);
        spoof.extend_from_slice(&QTYPE_CAA.to_be_bytes());
        spoof.extend_from_slice(&QCLASS_IN.to_be_bytes());
        spoof.extend_from_slice(&60u32.to_be_bytes());
        let rdata = caa_rdata(0, "issue", b"ca.arkavo.net");
        spoof.extend_from_slice(
            &u16::try_from(rdata.len())
                .map_err(|e| e.to_string())?
                .to_be_bytes(),
        );
        spoof.extend_from_slice(&rdata);
        assert_eq!(parse_caa_response(&spoof, 0x4242, q), Ok(Vec::new()));

        // Wire name length: 255 octets (including root 0x00) is the RFC 1035 §2.3.4 max.
        let mut exact_255 = Vec::new();
        for _ in 0..3 {
            exact_255.push(63);
            exact_255.extend_from_slice(&[b'a'; 63]);
        }
        exact_255.push(61);
        exact_255.extend_from_slice(&[b'a'; 61]);
        exact_255.push(0);
        assert_eq!(exact_255.len(), 255);
        assert!(read_name(&exact_255, 0).is_ok());

        let mut over_256 = Vec::new();
        for _ in 0..3 {
            over_256.push(63);
            over_256.extend_from_slice(&[b'a'; 63]);
        }
        over_256.push(62);
        over_256.extend_from_slice(&[b'a'; 62]);
        over_256.push(0);
        assert_eq!(over_256.len(), 256);
        assert_eq!(read_name(&over_256, 0), Err(CaaError::Protocol));
        Ok(())
    }

    #[tokio::test]
    async fn check_all_deduplicates_concurrent_parent_queries() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingResolver {
            parent_queries: AtomicUsize,
        }

        impl CaaResolver for CountingResolver {
            fn query_caa<'a>(
                &'a self,
                name: &'a str,
            ) -> super::BoxFuture<'a, Result<Vec<CaaRecord>, CaaError>> {
                Box::pin(async move {
                    if name == "arkavo.net" {
                        self.parent_queries.fetch_add(1, Ordering::SeqCst);
                        // Hold open briefly so concurrent sibling lookups overlap in flight.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        Ok(vec![issue("ca.arkavo.net")])
                    } else {
                        Ok(Vec::new())
                    }
                })
            }
        }

        let resolver = Arc::new(CountingResolver {
            parent_queries: AtomicUsize::new(0),
        });
        let names = (0..8).map(|i| format!("s{i}.arkavo.net")).collect();
        let verdicts = check_all(
            Arc::clone(&resolver) as Arc<dyn CaaResolver>,
            ISSUER,
            names,
            Duration::from_secs(5),
        )
        .await;
        for i in 0..8 {
            assert_eq!(
                verdicts.verdict(&format!("s{i}.arkavo.net")),
                Some(CaaVerdict::Permitted)
            );
        }
        assert_eq!(resolver.parent_queries.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn udp_truncation_falls_back_to_tcp() -> Result<(), String> {
        let q = "tcp.arkavo.net";
        let tcp = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr: SocketAddr = tcp.local_addr().map_err(|e| e.to_string())?;
        let udp = UdpSocket::bind(addr).await.map_err(|e| e.to_string())?;
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = udp.recv_from(&mut buf).await
                && n >= 12
            {
                let txid = u16::from_be_bytes([buf[0], buf[1]]);
                // A stray reply with the wrong txid is discarded, then TC=1.
                if let Ok(stray) = build_response(txid ^ 0xffff, 0x8180, q, &[]) {
                    let _ = udp.send_to(&stray, peer).await;
                }
                if let Ok(trunc) = build_response(txid, 0x8380, q, &[]) {
                    let _ = udp.send_to(&trunc, peer).await;
                }
            }
        });
        let tcp_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = tcp.accept().await {
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).await.is_ok() {
                    let mut req = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
                    if stream.read_exact(&mut req).await.is_ok() && req.len() >= 12 {
                        let txid = u16::from_be_bytes([req[0], req[1]]);
                        if let Ok(resp) = build_response(
                            txid,
                            0x8180,
                            q,
                            &[(q, QTYPE_CAA, caa_rdata(0, "issue", b"ca.arkavo.net"))],
                        ) && let Ok(rlen) = u16::try_from(resp.len())
                        {
                            let mut framed = rlen.to_be_bytes().to_vec();
                            framed.extend_from_slice(&resp);
                            let _ = stream.write_all(&framed).await;
                        }
                    }
                }
            }
        });
        let resolver = DnsCaaResolver::new(vec![addr])
            .map_err(|e| e.to_string())?
            .with_timeouts(Duration::from_secs(5), Duration::from_secs(3));
        let got = resolver.query_caa(q).await.map_err(|e| e.to_string())?;
        assert_eq!(got, vec![issue("ca.arkavo.net")]);
        udp_task.abort();
        tcp_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn unreachable_server_is_a_failure() -> Result<(), String> {
        // Bind and drop a UDP socket so nothing answers on that port.
        let addr = {
            let sock = UdpSocket::bind("127.0.0.1:0")
                .await
                .map_err(|e| e.to_string())?;
            sock.local_addr().map_err(|e| e.to_string())?
        };
        let resolver = DnsCaaResolver::new(vec![addr])
            .map_err(|e| e.to_string())?
            .with_timeouts(Duration::from_millis(300), Duration::from_millis(200));
        assert!(resolver.query_caa("x.arkavo.net").await.is_err());
        assert_eq!(
            check(&resolver, ISSUER, "x.arkavo.net").await,
            CaaVerdict::LookupFailed
        );
        Ok(())
    }
}
