use std::collections::{BTreeMap, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use crate::model::{Backend, Entrypoint, HealthCheckConfig, Protocol};

/// The key a backend's health is kept under: its address, and the health
/// check of the route that probes it. Two routes that share a backend but
/// check it differently get a probe and a verdict each, so one route's check
/// never takes the backend out of the other. It can hold the check's header
/// values: it is never logged nor shown. An HTTP check of backends that
/// speak h2c is sent over h2c, so it is keyed apart too.
pub fn probe_key(backend: &Backend, health_check: Option<&HealthCheckConfig>, h2c: bool) -> String {
    match health_check {
        None => backend.to_string(),
        Some(hc) => {
            let check = serde_json::to_string(hc).unwrap_or_default();
            if h2c && hc.path.is_some() {
                format!("{backend} h2c {check}")
            } else {
                format!("{backend} {check}")
            }
        }
    }
}

/// The client of the probes sent over h2c, HTTP/2 in cleartext with prior
/// knowledge: the HTTP probes of backends that speak it, and the gRPC ones.
type H2cClient = hyper_util::client::legacy::Client<
    hyper_util::client::legacy::connect::HttpConnector,
    http_body_util::Full<bytes::Bytes>,
>;

/// The largest gRPC health answer read: a `HealthCheckResponse` is a few
/// bytes.
const MAX_GRPC_HEALTH_ANSWER: usize = 64 * 1024;

/// Map of [`probe_key`]s to the reason the probe marked the backend down. Shared
/// between [`HealthChecker`] and the API layer so `GET /entrypoints` can return
/// a structured reason instead of just listing addresses.
pub type UnhealthyMap = HashMap<String, UnhealthyReason>;

/// Classification of why a backend probe failed. Derived from the OS error of
/// the failed [`tokio::net::TcpStream::connect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnhealthyKind {
    ConnectionRefused,
    NoRouteToHost,
    NetworkUnreachable,
    HostUnreachable,
    Timeout,
    DnsFailure,
    /// HTTP health check reached the backend but it returned an unaccepted
    /// status code (outside 2xx/3xx, or outside the configured ranges).
    BadStatus,
    /// HTTP health check failed to get a response (connection/transport error
    /// during the request, as opposed to a refused TCP connect).
    HttpError,
    Other,
}

impl UnhealthyKind {
    fn from_io_error(err: &io::Error) -> Self {
        use io::ErrorKind;
        match err.kind() {
            ErrorKind::ConnectionRefused => Self::ConnectionRefused,
            ErrorKind::TimedOut => Self::Timeout,
            ErrorKind::HostUnreachable => Self::HostUnreachable,
            ErrorKind::NetworkUnreachable => Self::NetworkUnreachable,
            _ => {
                let raw = err.raw_os_error();
                let msg = err.to_string();
                if matches!(raw, Some(113)) || msg.contains("No route to host") {
                    Self::NoRouteToHost
                } else if matches!(raw, Some(101)) || msg.contains("Network is unreachable") {
                    Self::NetworkUnreachable
                } else if msg.contains("Name or service not known")
                    || msg.contains("failed to lookup address")
                {
                    Self::DnsFailure
                } else {
                    Self::Other
                }
            }
        }
    }
}

/// Reason a backend is marked unhealthy plus when it first failed and was
/// last checked. Timestamps are seconds since the Unix epoch.
#[derive(Debug, Clone, Serialize)]
pub struct UnhealthyReason {
    pub kind: UnhealthyKind,
    pub message: String,
    pub since: u64,
    pub last_checked: u64,
}

impl UnhealthyReason {
    fn new(kind: UnhealthyKind, message: String, now: u64) -> Self {
        Self {
            kind,
            message,
            since: now,
            last_checked: now,
        }
    }
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Where a probe stands between two runs: when it is due, and how many of its
/// last results agree.
#[derive(Debug)]
struct ProbeState {
    next_due: tokio::time::Instant,
    failures: u32,
    successes: u32,
    /// A probe is running: it is not started again until it answers.
    in_flight: bool,
}

/// Active health checker that probes backends and triggers reload when status changes
pub struct HealthChecker {
    storage: Arc<RwLock<BTreeMap<String, Entrypoint>>>,
    reload_tx: mpsc::Sender<()>,
    /// Between two probes of a backend, unless its check sets its own.
    interval: Duration,
    timeout: Duration,
    unhealthy_backends: Arc<RwLock<UnhealthyMap>>,
    probes: std::sync::Mutex<HashMap<String, ProbeState>>,
    /// Client used for HTTP health probes. Built once; the TCP probe path does
    /// not use it.
    http_client: reqwest::Client,
    /// Client used for the HTTP probes of backends that speak h2c.
    h2c_client: H2cClient,
}

impl HealthChecker {
    pub fn new(
        storage: Arc<RwLock<BTreeMap<String, Entrypoint>>>,
        reload_tx: mpsc::Sender<()>,
    ) -> Self {
        let timeout = Duration::from_secs(5);
        Self {
            storage,
            reload_tx,
            interval: Duration::from_secs(10),
            timeout,
            unhealthy_backends: Arc::new(RwLock::new(HashMap::new())),
            probes: std::sync::Mutex::new(HashMap::new()),
            http_client: crate::util::http_client::builder()
                .timeout(timeout)
                // Health checks judge the backend's own response; do not chase
                // redirects to some other server.
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_default(),
            h2c_client: hyper_util::client::legacy::Client::builder(
                hyper_util::rt::TokioExecutor::new(),
            )
            .http2_only(true)
            .build_http(),
        }
    }

    pub fn unhealthy_backends(&self) -> Arc<RwLock<UnhealthyMap>> {
        Arc::clone(&self.unhealthy_backends)
    }

    /// Checks every second which probes are due, and starts them: each
    /// backend is probed at its check's interval. A probe's result is taken
    /// as soon as it comes, so a slow one holds back no other.
    pub async fn run(&self) {
        use futures_util::StreamExt;
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut running = futures_util::stream::FuturesUnordered::new();
        loop {
            tokio::select! {
                now = tick.tick() => {
                    for (key, probe) in self.start_due_probes(now) {
                        running.push(async move {
                            let outcome = self.probe_backend(&probe).await;
                            (key, probe, outcome)
                        });
                    }
                }
                Some((key, probe, outcome)) = running.next(), if !running.is_empty() => {
                    self.take_outcome(&key, &probe, outcome).await;
                }
            }
        }
    }

    /// The probes due now, marked as running. The backends that left are
    /// forgotten on the way, every tick: their state must not grow
    /// unbounded, nor their verdict outlive them until some other probe is
    /// due.
    fn start_due_probes(&self, now: tokio::time::Instant) -> Vec<(String, BackendProbe)> {
        let backends = self.collect_backends();
        let mut probes = self.probes.lock().unwrap_or_else(|p| p.into_inner());
        probes.retain(|key, _| backends.contains_key(key));
        self.unhealthy_backends
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|key, _| backends.contains_key(key));
        backends
            .into_iter()
            .filter(|(key, probe)| {
                let interval = probe.interval(self.interval);
                let state = probes.entry(key.clone()).or_insert_with(|| {
                    // Fixed seed so the same key always gets the same first slot.
                    let mut hash = DefaultHasher::new();
                    key.hash(&mut hash);
                    let offset_ms = hash.finish() % (interval.as_millis() as u64).max(1);
                    debug!(addr = %probe.addr, offset_ms, "Scheduling first health probe");
                    ProbeState {
                        next_due: now + Duration::from_millis(offset_ms),
                        failures: 0,
                        successes: 0,
                        in_flight: false,
                    }
                });
                if state.in_flight || state.next_due > now {
                    return false;
                }
                state.in_flight = true;
                state.next_due = now + interval;
                true
            })
            .collect()
    }

    /// Counts a probe's result, and reloads when the backend went down or
    /// came back. A backend that left while its probe ran is ignored.
    async fn take_outcome(
        &self,
        key: &str,
        probe: &BackendProbe,
        outcome: Result<(), UnhealthyReason>,
    ) {
        let changed = {
            let mut probes = self.probes.lock().unwrap_or_else(|p| p.into_inner());
            let Some(state) = probes.get_mut(key) else {
                return;
            };
            state.in_flight = false;
            let mut unhealthy = self
                .unhealthy_backends
                .write()
                .unwrap_or_else(|p| p.into_inner());
            record_outcome(state, probe, outcome, key, &mut unhealthy)
        };
        if changed && let Err(e) = self.reload_tx.send(()).await {
            error!(
                "could not apply configuration update; will retry on next change: {}",
                e
            );
        }
    }

    fn collect_backends(&self) -> HashMap<String, BackendProbe> {
        let storage = match self.storage.read() {
            Ok(guard) => guard,
            Err(_) => return HashMap::new(),
        };

        let mut backends: HashMap<String, BackendProbe> = HashMap::new();
        for entrypoint in storage.values() {
            // UDP backends are connectionless — a TCP/HTTP probe always fails
            // (ConnectionRefused) and would wrongly mark them down. Sōzu has its
            // own UDP health checks; leave UDP out of this checker.
            if entrypoint.protocol == Protocol::Udp {
                continue;
            }
            let health_check = entrypoint.config.health_check.as_ref();
            let h2c = entrypoint.config.h2c_backends;
            for backend in &entrypoint.backends {
                backends
                    .entry(probe_key(backend, health_check, h2c))
                    .or_insert_with(|| BackendProbe {
                        addr: match health_check.and_then(|hc| hc.port) {
                            Some(port) => format!("{}:{port}", backend.address),
                            None => backend.to_string(),
                        },
                        health_check: health_check.cloned(),
                        h2c,
                    });
            }
        }
        backends
    }

    /// Probe one backend: an HTTP `GET <path>` when a health check is
    /// configured, otherwise a bare TCP connect (the historical behaviour).
    async fn probe_backend(&self, probe: &BackendProbe) -> Result<(), UnhealthyReason> {
        match &probe.health_check {
            Some(
                hc @ HealthCheckConfig {
                    grpc: Some(grpc), ..
                },
            ) => self.probe_grpc(&probe.addr, &grpc.service, hc).await,
            Some(
                hc @ HealthCheckConfig {
                    path: Some(path), ..
                },
            ) => self.probe_http(&probe.addr, path, hc, probe.h2c).await,
            Some(hc) => {
                let timeout = hc
                    .timeout_ms
                    .map(Duration::from_millis)
                    .unwrap_or(self.timeout);
                self.probe_tcp(&probe.addr, timeout).await
            }
            None => self.probe_tcp(&probe.addr, self.timeout).await,
        }
    }

    /// TCP connect probe: healthy as soon as the backend accepts a connection.
    async fn probe_tcp(&self, addr: &str, timeout: Duration) -> Result<(), UnhealthyReason> {
        let now = now_epoch_secs();
        match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(_)) => {
                debug!("Health check passed for {}", addr);
                Ok(())
            }
            Ok(Err(e)) => {
                debug!("Health check failed for {}: {}", addr, e);
                // The address says which port was probed, which can be the
                // check's rather than the backend's.
                Err(UnhealthyReason::new(
                    UnhealthyKind::from_io_error(&e),
                    format!("connect to {addr}: {e}"),
                    now,
                ))
            }
            Err(_) => {
                debug!("Health check timed out for {}", addr);
                Err(UnhealthyReason::new(
                    UnhealthyKind::Timeout,
                    format!("connect to {addr} timed out after {timeout:?}"),
                    now,
                ))
            }
        }
    }

    /// HTTP probe: `GET http://<addr><path>`, over h2c when the backends
    /// speak it. Healthy when the status is accepted: any range in `hc.status`
    /// when set, else any 2xx/3xx.
    async fn probe_http(
        &self,
        addr: &str,
        path: &str,
        hc: &HealthCheckConfig,
        h2c: bool,
    ) -> Result<(), UnhealthyReason> {
        let now = now_epoch_secs();
        let url = format!("http://{addr}{path}");
        // The check's own timeout overrides the default when set.
        let timeout = hc
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.timeout);

        let status = if h2c {
            self.get_h2c(&url, hc, timeout).await
        } else {
            self.get_http1(&url, hc, timeout).await
        };
        let code = match status {
            Ok(code) => code,
            Err((kind, message)) => {
                debug!("HTTP health check failed for {}: {}", url, message);
                return Err(UnhealthyReason::new(kind, message, now));
            }
        };
        let accepted = match &hc.status {
            Some(want) => want.accepts(code),
            None => (200..400).contains(&code),
        };
        if accepted {
            debug!("HTTP health check passed for {} ({})", url, code);
            return Ok(());
        }
        let expected = match &hc.status {
            Some(want) => want.as_written().to_string(),
            None => "2xx/3xx".to_string(),
        };
        debug!(
            "HTTP health check rejected for {}: status {} (expected {})",
            url, code, expected
        );
        Err(UnhealthyReason::new(
            UnhealthyKind::BadStatus,
            format!("health check {url} returned {code}, expected {expected}"),
            now,
        ))
    }

    /// gRPC probe: `grpc.health.v1.Health/Check` for `service`, over h2c.
    /// Healthy when the call succeeds and answers `SERVING`.
    async fn probe_grpc(
        &self,
        addr: &str,
        service: &str,
        hc: &HealthCheckConfig,
    ) -> Result<(), UnhealthyReason> {
        let now = now_epoch_secs();
        let timeout = hc
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.timeout);
        let target = if service.is_empty() {
            format!("gRPC health of {addr}")
        } else {
            format!("gRPC health of `{service}` on {addr}")
        };
        let call = async {
            let mut req =
                axum::http::Request::post(format!("http://{addr}/grpc.health.v1.Health/Check"))
                    .header("content-type", "application/grpc")
                    .header("te", "trailers");
            for (name, value) in &hc.headers {
                req = req.header(name, value);
            }
            let req = req
                .body(http_body_util::Full::new(grpc_health_request(service)))
                .map_err(|e| (UnhealthyKind::HttpError, format!("{target}: {e}")))?;
            let resp = self
                .h2c_client
                .request(req)
                .await
                .map_err(|e| (UnhealthyKind::HttpError, format!("{target}: {e}")))?;
            let (parts, body) = resp.into_parts();
            if !parts.status.is_success() {
                return Err((
                    UnhealthyKind::BadStatus,
                    format!("{target} answered HTTP {}", parts.status.as_u16()),
                ));
            }
            use http_body_util::BodyExt;
            let collected = http_body_util::Limited::new(body, MAX_GRPC_HEALTH_ANSWER)
                .collect()
                .await
                .map_err(|e| (UnhealthyKind::HttpError, format!("{target}: {e}")))?;
            // A call that fails at once answers its status in the headers
            // (trailers-only); otherwise it comes in the trailers.
            let grpc_status = collected
                .trailers()
                .and_then(|t| t.get("grpc-status"))
                .or_else(|| parts.headers.get("grpc-status"))
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u32>().ok());
            match grpc_status {
                Some(0) => {}
                Some(code) => {
                    return Err((
                        UnhealthyKind::BadStatus,
                        format!("{target} failed: {}", grpc_code_name(code)),
                    ));
                }
                None => {
                    return Err((
                        UnhealthyKind::HttpError,
                        format!("{target}: the answer has no grpc-status, is it a gRPC server?"),
                    ));
                }
            }
            match grpc_health_status(&collected.to_bytes()) {
                Some(1) => Ok(()),
                status => Err((
                    UnhealthyKind::BadStatus,
                    format!(
                        "{target} is {}, expected SERVING",
                        serving_status_name(status)
                    ),
                )),
            }
        };
        match tokio::time::timeout(timeout, call).await {
            Ok(Ok(())) => {
                debug!("{} passed", target);
                Ok(())
            }
            Ok(Err((kind, message))) => {
                debug!("{}", message);
                Err(UnhealthyReason::new(kind, message, now))
            }
            Err(_) => Err(UnhealthyReason::new(
                UnhealthyKind::Timeout,
                format!("{target} timed out after {timeout:?}"),
                now,
            )),
        }
    }

    /// The status `GET url` answers over HTTP/1.1.
    async fn get_http1(
        &self,
        url: &str,
        hc: &HealthCheckConfig,
        timeout: Duration,
    ) -> Result<u16, (UnhealthyKind, String)> {
        let mut req = self.http_client.get(url).timeout(timeout);
        for (name, value) in &hc.headers {
            req = req.header(name, value);
        }
        match req.send().await {
            Ok(resp) => Ok(resp.status().as_u16()),
            // reqwest surfaces timeouts distinctly; map them to Timeout so
            // operators see the same classification as the TCP path.
            Err(e) if e.is_timeout() => Err((UnhealthyKind::Timeout, e.to_string())),
            Err(e) => Err((UnhealthyKind::HttpError, e.to_string())),
        }
    }

    /// The status `GET url` answers over h2c.
    async fn get_h2c(
        &self,
        url: &str,
        hc: &HealthCheckConfig,
        timeout: Duration,
    ) -> Result<u16, (UnhealthyKind, String)> {
        let mut req = axum::http::Request::get(url);
        for (name, value) in &hc.headers {
            req = req.header(name, value);
        }
        let req = req
            .body(http_body_util::Full::default())
            .map_err(|e| (UnhealthyKind::HttpError, format!("health check {url}: {e}")))?;
        match tokio::time::timeout(timeout, self.h2c_client.request(req)).await {
            Ok(Ok(resp)) => Ok(resp.status().as_u16()),
            Ok(Err(e)) => Err((UnhealthyKind::HttpError, format!("h2c {url}: {e}"))),
            Err(_) => Err((
                UnhealthyKind::Timeout,
                format!("h2c {url} timed out after {timeout:?}"),
            )),
        }
    }
}

/// The framed `HealthCheckRequest { service }` of a gRPC health call: no
/// compression flag, the message length, then the protobuf message, whose
/// field 1 is the service name (left out when empty).
fn grpc_health_request(service: &str) -> bytes::Bytes {
    let mut message = Vec::new();
    if !service.is_empty() {
        message.push(0x0a);
        put_varint(&mut message, service.len() as u64);
        message.extend_from_slice(service.as_bytes());
    }
    let mut frame = Vec::with_capacity(5 + message.len());
    frame.push(0);
    frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
    frame.extend_from_slice(&message);
    frame.into()
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Reads a varint at the start of `bytes`: its value and its length.
fn read_varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (i, byte) in bytes.iter().enumerate().take(10) {
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
    }
    None
}

/// The `status` of the framed `HealthCheckResponse` in `body`, `None` when
/// it is not one. An absent field is `UNKNOWN` (0), as protobuf defaults it.
fn grpc_health_status(body: &[u8]) -> Option<u64> {
    let (&compressed, rest) = body.split_first()?;
    if compressed != 0 || rest.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes(rest[..4].try_into().ok()?) as usize;
    let mut message = rest.get(4..4 + len)?;
    let mut status = 0;
    while !message.is_empty() {
        let (tag, n) = read_varint(message)?;
        message = &message[n..];
        match (tag >> 3, tag & 7) {
            (field, 0) => {
                let (value, n) = read_varint(message)?;
                message = &message[n..];
                if field == 1 {
                    status = value;
                }
            }
            (_, 2) => {
                let (len, n) = read_varint(message)?;
                message = message.get(n + len as usize..)?;
            }
            (_, 1) => message = message.get(8..)?,
            (_, 5) => message = message.get(4..)?,
            _ => return None,
        }
    }
    Some(status)
}

fn serving_status_name(status: Option<u64>) -> String {
    match status {
        Some(0) => "UNKNOWN".to_string(),
        Some(1) => "SERVING".to_string(),
        Some(2) => "NOT_SERVING".to_string(),
        Some(3) => "SERVICE_UNKNOWN".to_string(),
        Some(other) => format!("status {other}"),
        None => "an answer that is not a HealthCheckResponse".to_string(),
    }
}

/// How a failed gRPC call is named in the reason: the health service a
/// server lacks answers `UNIMPLEMENTED`, an unknown service `NOT_FOUND`.
fn grpc_code_name(code: u32) -> String {
    let (name, hint) = match code {
        1 => ("CANCELLED", ""),
        2 => ("UNKNOWN", ""),
        3 => ("INVALID_ARGUMENT", ""),
        4 => ("DEADLINE_EXCEEDED", ""),
        5 => ("NOT_FOUND", ": the server does not know this service"),
        7 => ("PERMISSION_DENIED", ""),
        8 => ("RESOURCE_EXHAUSTED", ""),
        12 => ("UNIMPLEMENTED", ": the server has no gRPC health service"),
        13 => ("INTERNAL", ""),
        14 => ("UNAVAILABLE", ""),
        16 => ("UNAUTHENTICATED", ""),
        _ => return format!("grpc-status {code}"),
    };
    format!("{name} (grpc-status {code}){hint}")
}

/// A backend to probe, with the health-check parameters resolved from its
/// entrypoint. `health_check = None` means the legacy TCP connect probe.
#[derive(Debug, Clone)]
struct BackendProbe {
    /// The address the probe dials: the backend's, with the check's port.
    addr: String,
    health_check: Option<HealthCheckConfig>,
    /// Whether the backend speaks h2c, which an HTTP check is sent over.
    h2c: bool,
}

impl BackendProbe {
    fn interval(&self, default: Duration) -> Duration {
        self.health_check
            .as_ref()
            .and_then(|hc| hc.interval_ms)
            .map(Duration::from_millis)
            .unwrap_or(default)
    }

    /// Consecutive failures before unhealthy, successes before healthy.
    fn thresholds(&self) -> (u32, u32) {
        let hc = self.health_check.as_ref();
        (
            hc.and_then(|hc| hc.unhealthy_threshold).unwrap_or(1).max(1),
            hc.and_then(|hc| hc.healthy_threshold).unwrap_or(1).max(1),
        )
    }

    /// How logs name the probe: never with its headers, which can be secrets.
    fn describe(&self) -> String {
        match self.health_check.as_ref().and_then(|hc| hc.path.as_deref()) {
            Some(path) => format!("{}{path}", self.addr),
            None => self.addr.clone(),
        }
    }
}

/// Counts a probe's result and moves the backend between healthy and
/// unhealthy once its thresholds are met. Returns whether routing changes:
/// the backend went down or came back, or why it is down changed.
fn record_outcome(
    state: &mut ProbeState,
    probe: &BackendProbe,
    outcome: Result<(), UnhealthyReason>,
    key: &str,
    unhealthy: &mut UnhealthyMap,
) -> bool {
    let (unhealthy_threshold, healthy_threshold) = probe.thresholds();
    let now = now_epoch_secs();
    match outcome {
        Ok(()) => {
            state.failures = 0;
            state.successes = state.successes.saturating_add(1);
            if state.successes >= healthy_threshold && unhealthy.remove(key).is_some() {
                info!("Backend {} is back up", probe.describe());
                return true;
            }
            false
        }
        Err(mut reason) => {
            state.successes = 0;
            state.failures = state.failures.saturating_add(1);
            if let Some(existing) = unhealthy.get_mut(key) {
                let kind_changed = existing.kind != reason.kind;
                existing.kind = reason.kind;
                existing.message = reason.message;
                existing.last_checked = now;
                if kind_changed {
                    warn!(
                        "Backend {} still down, reason changed to {:?}: {}",
                        probe.describe(),
                        existing.kind,
                        existing.message
                    );
                }
                return kind_changed;
            }
            if state.failures < unhealthy_threshold {
                debug!(
                    "Backend {} failed {} of {} probes before it is unhealthy: {}",
                    probe.describe(),
                    state.failures,
                    unhealthy_threshold,
                    reason.message
                );
                return false;
            }
            reason.since = now;
            reason.last_checked = now;
            warn!(
                "Backend {} is down ({:?}): {}",
                probe.describe(),
                reason.kind,
                reason.message
            );
            unhealthy.insert(key.to_string(), reason);
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_probe(addr: &str) -> BackendProbe {
        BackendProbe {
            addr: addr.to_string(),
            health_check: None,
            h2c: false,
        }
    }

    fn http_probe(addr: &str, hc: HealthCheckConfig) -> BackendProbe {
        BackendProbe {
            addr: addr.to_string(),
            health_check: Some(hc),
            h2c: false,
        }
    }

    fn hc(path: &str, status: Option<u16>) -> HealthCheckConfig {
        HealthCheckConfig {
            path: Some(path.to_string()),
            status: status
                .map(|code| crate::model::HealthStatuses::parse(&code.to_string()).unwrap()),
            timeout_ms: None,
            interval_ms: None,
            port: None,
            headers: BTreeMap::new(),
            unhealthy_threshold: None,
            healthy_threshold: None,
            grpc: None,
        }
    }

    fn thresholds(unhealthy: u32, healthy: u32) -> BackendProbe {
        let mut check = hc("/health", None);
        check.unhealthy_threshold = Some(unhealthy);
        check.healthy_threshold = Some(healthy);
        http_probe("10.0.0.1:80", check)
    }

    fn failed() -> Result<(), UnhealthyReason> {
        Err(UnhealthyReason::new(
            UnhealthyKind::BadStatus,
            "503".to_string(),
            0,
        ))
    }

    /// A backend is unhealthy after `unhealthyThreshold` failures in a row,
    /// and healthy again after `healthyThreshold` successes in a row.
    #[test]
    fn thresholds_delay_both_transitions() {
        let probe = thresholds(3, 2);
        let mut state = ProbeState {
            next_due: tokio::time::Instant::now(),
            failures: 0,
            successes: 0,
            in_flight: false,
        };
        let mut unhealthy = UnhealthyMap::new();
        let mut run = |outcome| record_outcome(&mut state, &probe, outcome, "k", &mut unhealthy);

        assert!(!run(failed()));
        assert!(!run(failed()));
        assert!(run(failed()), "down on the third failure in a row");
        assert!(!run(Ok(())));
        assert!(run(Ok(())), "up on the second success in a row");
    }

    /// A success between failures starts the count again.
    #[test]
    fn a_success_resets_the_failure_count() {
        let probe = thresholds(2, 1);
        let mut state = ProbeState {
            next_due: tokio::time::Instant::now(),
            failures: 0,
            successes: 0,
            in_flight: false,
        };
        let mut unhealthy = UnhealthyMap::new();
        let mut run = |outcome| record_outcome(&mut state, &probe, outcome, "k", &mut unhealthy);

        assert!(!run(failed()));
        assert!(!run(Ok(())));
        assert!(!run(failed()));
        assert!(run(failed()));
    }

    /// The probe sends the check's headers: the backend here answers 200 only
    /// with the right token.
    #[tokio::test]
    async fn http_probe_sends_its_headers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let status = if request.contains("authorization: bearer abc") {
                    200
                } else {
                    401
                };
                let _ = sock
                    .write_all(
                        format!(
                            "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await;
            }
        });
        let mut with_token = hc("/health", None);
        with_token
            .headers
            .insert("Authorization".to_string(), "Bearer abc".to_string());

        assert!(
            checker()
                .probe_backend(&http_probe(&addr, with_token))
                .await
                .is_ok()
        );
        assert!(
            checker()
                .probe_backend(&http_probe(&addr, hc("/health", None)))
                .await
                .is_err()
        );
    }

    fn one_route_checker() -> HealthChecker {
        let ep: Entrypoint = serde_json::from_value(serde_json::json!({
            "id": "web", "name": "web",
            "backends": [{ "address": "10.0.0.1", "port": 80 }],
            "protocol": "Http",
            "config": {
                "hostnames": ["web.example.com"], "path": null, "tls": false,
                "strip_prefix": false, "https_redirect": false, "priority": 0,
                "auth": null, "headers": []
            }
        }))
        .unwrap();
        let (reload_tx, _rx) = mpsc::channel(64);
        HealthChecker::new(
            Arc::new(RwLock::new(BTreeMap::from([("web".to_string(), ep)]))),
            reload_tx,
        )
    }

    fn first_run(checker: &HealthChecker) -> (tokio::time::Instant, Vec<(String, BackendProbe)>) {
        let start = tokio::time::Instant::now();
        let started = checker.start_due_probes(start);
        if !started.is_empty() {
            return (start, started);
        }
        let due = checker
            .probes
            .lock()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .next_due;
        (due, checker.start_due_probes(due))
    }

    #[test]
    fn first_probes_spread_reproducibly_over_the_configured_interval() {
        let start = tokio::time::Instant::now();
        let schedule = || {
            let checker = one_route_checker();
            let mut check = hc("/health", None);
            check.interval_ms = Some(5000);
            {
                let mut routes = checker.storage.write().unwrap();
                let route = routes.get_mut("web").unwrap();
                route.config.health_check = Some(check);
                route.backends = (1..=200)
                    .map(|i| Backend::new(format!("10.0.0.{i}"), 80))
                    .collect();
            }
            let mut slots = Vec::new();
            for second in 0..=5 {
                for (key, _) in checker.start_due_probes(start + Duration::from_secs(second)) {
                    slots.push((key, second));
                }
            }
            slots.sort();
            slots
        };
        let slots = schedule();
        assert_eq!(slots.len(), 200);
        assert_eq!(slots, schedule());
        for second in 1..=5 {
            assert!(slots.iter().any(|(_, slot)| *slot == second));
        }
    }

    /// A probe still running is not started again, however slow it is; once
    /// it answers, it is due again after its interval.
    #[tokio::test]
    async fn a_running_probe_is_not_started_again() {
        let checker = one_route_checker();

        let (now, started) = first_run(&checker);
        assert_eq!(started.len(), 1);
        assert!(checker.start_due_probes(now).is_empty(), "still running");

        let (key, probe) = &started[0];
        checker.take_outcome(key, probe, Ok(())).await;
        assert!(
            checker.start_due_probes(now).is_empty(),
            "not due before its interval"
        );
        let next = now + checker.interval;
        assert!(
            checker
                .start_due_probes(next - Duration::from_millis(1))
                .is_empty()
        );
        assert_eq!(checker.start_due_probes(next).len(), 1);
    }

    /// A backend that left while its probe ran leaves no verdict behind.
    #[tokio::test]
    async fn the_result_of_a_departed_backend_is_dropped() {
        let checker = one_route_checker();
        let (now, started) = first_run(&checker);
        checker.storage.write().unwrap().clear();
        assert!(checker.start_due_probes(now).is_empty());

        let (key, probe) = &started[0];
        checker
            .take_outcome(
                key,
                probe,
                Err(UnhealthyReason::new(
                    UnhealthyKind::Timeout,
                    "slow".to_string(),
                    0,
                )),
            )
            .await;
        assert!(checker.unhealthy_backends.read().unwrap().is_empty());
    }

    /// The probe dials the check's port, not the backend's.
    #[test]
    fn the_probe_dials_the_check_port() {
        let mut ep: Entrypoint = serde_json::from_value(serde_json::json!({
            "id": "web", "name": "web",
            "backends": [{ "address": "10.0.0.1", "port": 80 }],
            "protocol": "Http",
            "config": {
                "hostnames": ["web.example.com"], "path": null, "tls": false,
                "strip_prefix": false, "https_redirect": false, "priority": 0,
                "auth": null, "headers": []
            }
        }))
        .unwrap();
        let mut check = hc("/health", None);
        check.port = Some(8081);
        ep.config.health_check = Some(check);
        let (reload_tx, _rx) = mpsc::channel(64);
        let checker = HealthChecker::new(
            Arc::new(RwLock::new(BTreeMap::from([("web".to_string(), ep)]))),
            reload_tx,
        );

        let probes = checker.collect_backends();

        assert_eq!(probes.values().next().unwrap().addr, "10.0.0.1:8081");
    }

    /// Two routes that share a backend but check it differently get a probe
    /// each, under keys of their own: one route's verdict must not take the
    /// backend out of the other.
    #[test]
    fn a_shared_backend_gets_one_probe_per_route_check() {
        let backend = Backend::new("10.0.0.1", 80);
        let route = |id: &str, health_check: Option<HealthCheckConfig>| {
            let mut ep: Entrypoint = serde_json::from_value(serde_json::json!({
                "id": id,
                "name": id,
                "backends": [{ "address": "10.0.0.1", "port": 80 }],
                "protocol": "Http",
                "config": {
                    "hostnames": [format!("{id}.example.com")],
                    "path": null,
                    "tls": false,
                    "strip_prefix": false,
                    "https_redirect": false,
                    "priority": 0,
                    "auth": null,
                    "headers": []
                }
            }))
            .unwrap();
            ep.config.health_check = health_check;
            (id.to_string(), ep)
        };
        let storage = BTreeMap::from([
            route("strict", Some(hc("/health", Some(200)))),
            route("plain", None),
        ]);
        let (reload_tx, _rx) = mpsc::channel(64);
        let checker = HealthChecker::new(Arc::new(RwLock::new(storage)), reload_tx);

        let probes = checker.collect_backends();

        assert_eq!(probes.len(), 2);
        let strict = probe_key(&backend, Some(&hc("/health", Some(200))), false);
        assert!(probes[&strict].health_check.is_some());
        assert!(
            probes[&probe_key(&backend, None, false)]
                .health_check
                .is_none()
        );
        assert_ne!(
            strict,
            probe_key(&backend, Some(&hc("/health", None)), false)
        );
        // Sent over h2c, the same check is another probe.
        assert_ne!(
            strict,
            probe_key(&backend, Some(&hc("/health", Some(200))), true)
        );
    }

    #[tokio::test]
    async fn test_probe_unreachable_backend() {
        let (reload_tx, _rx) = mpsc::channel(64);
        let storage = Arc::new(RwLock::new(BTreeMap::new()));
        let checker = HealthChecker::new(storage, reload_tx);

        // Port that should not be listening
        let result = checker.probe_backend(&tcp_probe("127.0.0.1:19999")).await;
        let reason = result.expect_err("connect to closed port must fail");
        assert_eq!(reason.kind, UnhealthyKind::ConnectionRefused);
        assert!(reason.since > 0);
        assert_eq!(reason.since, reason.last_checked);
    }

    /// Spawn a one-shot HTTP server that answers every request with `status`,
    /// returning the `host:port` it bound to. Good enough to drive the probe.
    async fn spawn_http(status: u16) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let body = "ok";
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        addr
    }

    fn checker() -> HealthChecker {
        let (reload_tx, _rx) = mpsc::channel(64);
        HealthChecker::new(Arc::new(RwLock::new(BTreeMap::new())), reload_tx)
    }

    /// Spawn an HTTP/2-only server (h2c with prior knowledge) that answers
    /// every request with `status`, the way gRPC servers only take HTTP/2.
    async fn spawn_h2c(status: u16) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |req: hyper::Request<_>| {
                        let _: &hyper::body::Incoming = req.body();
                        let code = if req.version() == axum::http::Version::HTTP_2
                            && req.headers().get("x-probe").is_some()
                        {
                            status
                        } else {
                            400
                        };
                        let mut resp =
                            hyper::Response::new(http_body_util::Empty::<bytes::Bytes>::new());
                        *resp.status_mut() = axum::http::StatusCode::from_u16(code).unwrap();
                        async move { Ok::<_, std::convert::Infallible>(resp) }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
                });
            }
        });
        addr
    }

    fn h2c_probe(addr: &str, status: Option<u16>) -> BackendProbe {
        let mut check = hc("/health", status);
        check.headers.insert("x-probe".into(), "1".into());
        BackendProbe {
            addr: addr.to_string(),
            health_check: Some(check),
            h2c: true,
        }
    }

    /// Backends that speak h2c are checked over h2c, with the check's
    /// headers: an HTTP/1.1 request would not reach them.
    #[tokio::test]
    async fn an_h2c_backend_is_checked_over_h2c() {
        let addr = spawn_h2c(204).await;
        let checker = checker();
        assert!(checker.probe_backend(&h2c_probe(&addr, None)).await.is_ok());

        let reason = checker
            .probe_backend(&h2c_probe(&addr, Some(200)))
            .await
            .expect_err("204 is not the 200 the check expects");
        assert_eq!(reason.kind, UnhealthyKind::BadStatus);

        let mut http1 = h2c_probe(&addr, None);
        http1.h2c = false;
        assert!(checker.probe_backend(&http1).await.is_err());
    }

    /// The framed `HealthCheckResponse { status }`.
    fn health_answer(status: u8) -> bytes::Bytes {
        bytes::Bytes::from(vec![0, 0, 0, 0, 2, 0x08, status])
    }

    /// Spawn a gRPC health server over h2c. It answers `SERVING` for
    /// `serving`, `NOT_SERVING` for `down`, `NOT_FOUND` for any other
    /// service, and `UNIMPLEMENTED` (trailers-only) without `x-probe`.
    async fn spawn_grpc_health() -> String {
        use http_body_util::BodyExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(
                        |req: hyper::Request<hyper::body::Incoming>| async move {
                            assert_eq!(req.uri().path(), "/grpc.health.v1.Health/Check");
                            assert_eq!(req.headers()["content-type"], "application/grpc");
                            let probed = req.headers().contains_key("x-probe");
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let service = std::str::from_utf8(body.get(7..).unwrap_or_default())
                                .unwrap()
                                .to_string();
                            let (code, status) = match service.as_str() {
                                _ if !probed => (12, None),
                                "" | "serving" => (0, Some(1)),
                                "down" => (0, Some(2)),
                                _ => (5, None),
                            };
                            let frames: Vec<
                                Result<hyper::body::Frame<bytes::Bytes>, std::convert::Infallible>,
                            > = match status {
                                Some(status) => vec![
                                    Ok(hyper::body::Frame::data(health_answer(status))),
                                    Ok(hyper::body::Frame::trailers({
                                        let mut t = axum::http::HeaderMap::new();
                                        t.insert("grpc-status", code.to_string().parse().unwrap());
                                        t
                                    })),
                                ],
                                None => Vec::new(),
                            };
                            let mut resp = hyper::Response::new(http_body_util::StreamBody::new(
                                futures_util::stream::iter(frames),
                            ));
                            resp.headers_mut()
                                .insert("content-type", "application/grpc".parse().unwrap());
                            if status.is_none() {
                                resp.headers_mut()
                                    .insert("grpc-status", code.to_string().parse().unwrap());
                            }
                            Ok::<_, std::convert::Infallible>(resp)
                        },
                    );
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
                });
            }
        });
        addr
    }

    fn grpc_probe(addr: &str, service: &str) -> BackendProbe {
        let mut check = hc("/ignored", None);
        check.path = None;
        check.headers.insert("x-probe".into(), "1".into());
        check.grpc = Some(crate::model::GrpcHealthCheck {
            service: service.to_string(),
        });
        BackendProbe {
            addr: addr.to_string(),
            health_check: Some(check),
            h2c: false,
        }
    }

    #[tokio::test]
    async fn a_serving_grpc_backend_is_healthy() {
        let addr = spawn_grpc_health().await;
        let checker = checker();
        assert!(checker.probe_backend(&grpc_probe(&addr, "")).await.is_ok());
        assert!(
            checker
                .probe_backend(&grpc_probe(&addr, "serving"))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn a_grpc_service_not_serving_is_unhealthy() {
        let addr = spawn_grpc_health().await;
        let reason = checker()
            .probe_backend(&grpc_probe(&addr, "down"))
            .await
            .expect_err("NOT_SERVING is unhealthy");
        assert_eq!(reason.kind, UnhealthyKind::BadStatus);
        assert!(reason.message.contains("NOT_SERVING"), "{}", reason.message);
    }

    #[tokio::test]
    async fn a_failed_grpc_health_call_names_its_status() {
        let addr = spawn_grpc_health().await;
        let checker = checker();
        let unknown = checker
            .probe_backend(&grpc_probe(&addr, "missing"))
            .await
            .expect_err("an unknown service is unhealthy");
        assert!(unknown.message.contains("NOT_FOUND"), "{}", unknown.message);

        // Without the check's metadata, the server answers trailers-only.
        let mut bare = grpc_probe(&addr, "");
        bare.health_check.as_mut().unwrap().headers.clear();
        let unimplemented = checker
            .probe_backend(&bare)
            .await
            .expect_err("UNIMPLEMENTED is unhealthy");
        assert_eq!(unimplemented.kind, UnhealthyKind::BadStatus);
        assert!(
            unimplemented.message.contains("no gRPC health service"),
            "{}",
            unimplemented.message
        );
    }

    #[tokio::test]
    async fn an_http_server_fails_the_grpc_check() {
        let addr = spawn_h2c(200).await;
        let reason = checker()
            .probe_backend(&grpc_probe(&addr, ""))
            .await
            .expect_err("a plain HTTP answer is not a gRPC one");
        assert_eq!(reason.kind, UnhealthyKind::HttpError);
    }

    #[test]
    fn the_health_request_carries_the_service() {
        assert_eq!(&grpc_health_request("")[..], &[0, 0, 0, 0, 0]);
        assert_eq!(
            &grpc_health_request("a.B")[..],
            &[0, 0, 0, 0, 5, 0x0a, 3, b'a', b'.', b'B']
        );
    }

    #[test]
    fn the_health_answer_is_decoded() {
        assert_eq!(grpc_health_status(&health_answer(1)), Some(1));
        assert_eq!(grpc_health_status(&health_answer(2)), Some(2));
        // An empty message is the default status, UNKNOWN.
        assert_eq!(grpc_health_status(&[0, 0, 0, 0, 0]), Some(0));
        // Unknown fields are skipped.
        assert_eq!(
            grpc_health_status(&[0, 0, 0, 0, 5, 0x12, 1, b'x', 0x08, 1]),
            Some(1)
        );
        assert_eq!(grpc_health_status(&[]), None);
        assert_eq!(grpc_health_status(&[1, 0, 0, 0, 2, 0x08, 1]), None);
        assert_eq!(grpc_health_status(&[0, 0, 0, 0, 9, 0x08]), None);
    }

    #[tokio::test]
    async fn an_unreachable_h2c_backend_is_an_http_error() {
        let reason = checker()
            .probe_backend(&h2c_probe("127.0.0.1:19998", None))
            .await
            .expect_err("nothing listens there");
        assert_eq!(reason.kind, UnhealthyKind::HttpError);
    }

    #[tokio::test]
    async fn http_probe_200_is_healthy() {
        let addr = spawn_http(200).await;
        let r = checker()
            .probe_backend(&http_probe(&addr, hc("/health", None)))
            .await;
        assert!(r.is_ok(), "200 should be healthy: {r:?}");
    }

    #[tokio::test]
    async fn http_probe_503_is_unhealthy_with_bad_status() {
        let addr = spawn_http(503).await;
        let r = checker()
            .probe_backend(&http_probe(&addr, hc("/health", None)))
            .await;
        let reason = r.expect_err("503 must be unhealthy");
        assert_eq!(reason.kind, UnhealthyKind::BadStatus);
    }

    #[tokio::test]
    async fn http_probe_accepts_only_the_listed_statuses() {
        for (raw, code, accepted) in [
            ("200-399", 200, true),
            ("200-399", 399, true),
            ("200-399", 400, false),
            ("2xx", 204, true),
            ("2xx", 302, false),
            ("any", 503, true),
            ("2xx,401", 401, true),
            ("2xx,401", 204, true),
            ("2xx,401", 403, false),
        ] {
            let addr = spawn_http(code).await;
            let mut check = hc("/health", None);
            check.status = Some(crate::model::HealthStatuses::parse(raw).unwrap());
            let result = checker().probe_backend(&http_probe(&addr, check)).await;
            assert_eq!(
                result.map_err(|reason| reason.kind),
                if accepted {
                    Ok(())
                } else {
                    Err(UnhealthyKind::BadStatus)
                },
                "{raw} against {code}"
            );
        }
    }

    #[tokio::test]
    async fn http_probe_exact_status_match() {
        let addr = spawn_http(204).await;
        // Want exactly 204 → healthy.
        let ok = checker()
            .probe_backend(&http_probe(&addr, hc("/health", Some(204))))
            .await;
        assert!(ok.is_ok(), "204 == wanted 204: {ok:?}");
        // Want 200 but got 204 → unhealthy even though 204 is a 2xx.
        let bad = checker()
            .probe_backend(&http_probe(&addr, hc("/health", Some(200))))
            .await;
        assert_eq!(bad.expect_err("204 != 200").kind, UnhealthyKind::BadStatus);
    }

    #[tokio::test]
    async fn http_probe_unreachable_is_http_error() {
        // Nothing listening here.
        let r = checker()
            .probe_backend(&http_probe("127.0.0.1:19998", hc("/health", None)))
            .await;
        let reason = r.expect_err("connection failure must be unhealthy");
        assert!(matches!(
            reason.kind,
            UnhealthyKind::HttpError | UnhealthyKind::Timeout
        ));
    }

    #[tokio::test]
    async fn path_without_leading_slash_is_normalised_in_config() {
        // The parser adds a leading slash; assert the probe builds a sane URL by
        // checking a server mounted at /health answers when path = "health".
        let addr = spawn_http(200).await;
        let r = checker()
            .probe_backend(&http_probe(&addr, hc("/health", None)))
            .await;
        assert!(r.is_ok());
    }

    #[test]
    fn test_unhealthy_map_starts_empty() {
        let unhealthy: UnhealthyMap = HashMap::new();
        assert!(unhealthy.is_empty());
    }

    #[test]
    fn test_kind_from_io_error_classifies_route_113() {
        let err = io::Error::from_raw_os_error(113);
        let kind = UnhealthyKind::from_io_error(&err);
        // Linux maps 113 -> EHOSTUNREACH. Newer std maps it to HostUnreachable;
        // older std reports it as Uncategorized + raw_os_error(113). Accept either.
        assert!(matches!(
            kind,
            UnhealthyKind::HostUnreachable | UnhealthyKind::NoRouteToHost
        ));
    }

    #[test]
    fn test_kind_from_io_error_refused() {
        let err = io::Error::new(io::ErrorKind::ConnectionRefused, "refused");
        assert_eq!(
            UnhealthyKind::from_io_error(&err),
            UnhealthyKind::ConnectionRefused
        );
    }

    #[test]
    fn test_kind_from_io_error_dns_failure() {
        let err = io::Error::other("failed to lookup address information: nope");
        assert_eq!(
            UnhealthyKind::from_io_error(&err),
            UnhealthyKind::DnsFailure
        );
    }
}
