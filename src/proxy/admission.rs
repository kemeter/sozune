//! What the accept loops Sōzune owns (the TCP forwarders and the TLS gate)
//! share to stay up under a connection flood.
//!
//! Both accept on a public port and splice each connection to a Sōzu worker
//! on loopback. A worker serves a bounded number of sessions (two buffers of
//! its pool each); past that it stops accepting, and an accept loop that kept
//! going would pile up connections it cannot hand over, two file descriptors
//! each, until the process runs out of them and every listener fails with it.
//! So a loop:
//!
//!   - takes a slot of its [`ConnectionLimits`] before it accepts: once they
//!     are all taken, new connections wait in the kernel backlog, holding no
//!     descriptor of ours;
//!   - refuses a source past its own share, when one is set;
//!   - gives up on a loopback connect after [`LOOPBACK_CONNECT_TIMEOUT`];
//!   - pauses after an accept error caused by exhausted resources, instead of
//!     retrying in a tight loop that only logs.
//!
//! Errors that can come once per connection are logged through a
//! [`LogThrottle`], so a flood does not turn into a flood of log lines.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// How long a connect to a worker on loopback may take. It is immediate
/// unless the worker's backlog is full, and then waiting longer only holds
/// the client's descriptor for nothing: the kernel would keep retrying the
/// handshake for about two minutes.
pub const LOOPBACK_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// How long an accept loop pauses after an error caused by exhausted
/// resources, giving connections in flight the time to close and free some.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

/// How often a throttled log line may be written.
const LOG_INTERVAL: Duration = Duration::from_secs(10);

/// The sessions a Sōzu worker serves at once with a pool of `max_buffers`:
/// each one takes a front and a back buffer.
pub fn worker_sessions(max_buffers: usize) -> usize {
    (max_buffers / 2).max(1)
}

/// The connections an accept loop takes at once: a total, and optionally a
/// share per source IP.
#[derive(Clone)]
pub struct ConnectionLimits {
    total: Arc<Semaphore>,
    per_ip: Option<PerIpLimit>,
}

impl ConnectionLimits {
    pub fn new(total: usize, per_ip: Option<usize>) -> Self {
        Self {
            total: Arc::new(Semaphore::new(total.max(1))),
            per_ip: per_ip.map(PerIpLimit::new),
        }
    }

    /// Wait for a free slot. Taken before `accept()`, so a full loop leaves
    /// new connections in the kernel backlog.
    pub async fn slot(&self) -> OwnedSemaphorePermit {
        Arc::clone(&self.total)
            .acquire_owned()
            .await
            .expect("the connection semaphore is never closed")
    }

    /// Count a connection from `ip`, or `None` when that source already has
    /// its share open.
    pub fn admit(&self, ip: IpAddr) -> Option<Admitted> {
        match &self.per_ip {
            None => Some(Admitted { _guard: None }),
            Some(limit) => limit.admit(ip).map(|guard| Admitted {
                _guard: Some(guard),
            }),
        }
    }

    #[cfg(test)]
    pub fn free_slots(&self) -> usize {
        self.total.available_permits()
    }
}

/// A connection counted against its source, until dropped.
pub struct Admitted {
    _guard: Option<PerIpGuard>,
}

#[derive(Clone)]
struct PerIpLimit {
    max: usize,
    open: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl PerIpLimit {
    fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            open: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn admit(&self, ip: IpAddr) -> Option<PerIpGuard> {
        // A poisoned map only holds counters: keep using it.
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let count = open.entry(ip).or_insert(0);
        if *count >= self.max {
            return None;
        }
        *count += 1;
        Some(PerIpGuard {
            ip,
            open: Arc::clone(&self.open),
        })
    }
}

/// Gives its source's slot back when the connection closes. The map only
/// holds sources with a connection open, so it is bounded by the total.
struct PerIpGuard {
    ip: IpAddr,
    open: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = open.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.ip);
            }
        }
    }
}

/// Connect to a worker on loopback, within [`LOOPBACK_CONNECT_TIMEOUT`].
pub async fn connect_loopback(port: u16) -> io::Result<TcpStream> {
    match tokio::time::timeout(
        LOOPBACK_CONNECT_TIMEOUT,
        TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the worker did not accept the connection in time",
        )),
    }
}

/// Whether an accept error comes from exhausted resources, which retrying at
/// once cannot fix: out of file descriptors, of socket buffers, of memory.
pub fn is_resource_exhaustion(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

/// After a failed `accept()`: pause when resources are exhausted, so the loop
/// does not spin on an error only closing connections can clear.
pub async fn pause_after_accept_error(e: &io::Error) {
    if is_resource_exhaustion(e) {
        tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
    }
}

/// Lets a log line through at most once per [`LOG_INTERVAL`], and counts the
/// ones held back meanwhile.
#[derive(Default)]
pub struct LogThrottle {
    last: Option<Instant>,
    held_back: u64,
}

impl LogThrottle {
    /// `Some(n)` when the line may be written, `n` being how many were held
    /// back since the last one; `None` when it is held back.
    pub fn allow(&mut self) -> Option<u64> {
        self.allow_at(Instant::now())
    }

    fn allow_at(&mut self, now: Instant) -> Option<u64> {
        match self.last {
            Some(last) if now.duration_since(last) < LOG_INTERVAL => {
                self.held_back += 1;
                None
            }
            _ => {
                self.last = Some(now);
                Some(std::mem::take(&mut self.held_back))
            }
        }
    }
}

/// A [`LogThrottle`] shared by the tasks of one accept loop.
pub type SharedLogThrottle = Arc<Mutex<LogThrottle>>;

/// Ask `throttle` whether a line may be written, poisoning aside.
pub fn throttled(throttle: &SharedLogThrottle) -> Option<u64> {
    throttle.lock().unwrap_or_else(|e| e.into_inner()).allow()
}

/// `" (N more since the last one)"`, or nothing when none was held back.
pub fn held_back_suffix(held_back: u64) -> String {
    if held_back == 0 {
        String::new()
    } else {
        format!(" ({held_back} more since the last one)")
    }
}

/// Raise the soft limit on open files to the hard limit.
///
/// Every connection through Sōzune holds file descriptors, two or four, and
/// the soft limit a service manager or a container runtime hands a process is
/// often 1024: a few hundred connections, then every listener fails at once.
/// The hard limit is what the process may raise it to without privileges.
pub fn raise_open_files_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit only writes the struct it is given.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        tracing::warn!(
            "could not read the open files limit: {}",
            io::Error::last_os_error()
        );
        return;
    }
    let before = limit.rlim_cur;
    if before < limit.rlim_max {
        limit.rlim_cur = limit.rlim_max;
        // SAFETY: setrlimit only reads the struct it is given.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
            tracing::warn!(
                "could not raise the open files limit from {before}: {}",
                io::Error::last_os_error()
            );
            return;
        }
        tracing::info!(
            "raised the open files limit from {before} to {}",
            limit.rlim_cur
        );
    }
    if limit.rlim_cur < 65_536 {
        tracing::warn!(
            "open files limit is {}: a connection flood can exhaust it; raise the hard limit (LimitNOFILE, ulimit -n, --ulimit nofile)",
            limit.rlim_cur
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_takes_two_buffers() {
        assert_eq!(worker_sessions(500), 250);
        assert_eq!(worker_sessions(1), 1, "never zero");
    }

    #[test]
    fn a_source_gets_its_share_and_no_more() {
        let limits = ConnectionLimits::new(100, Some(2));
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();

        let first = limits.admit(a).expect("first connection");
        let _second = limits.admit(a).expect("second connection");
        assert!(limits.admit(a).is_none(), "a third is refused");
        assert!(limits.admit(b).is_some(), "another source has its own");

        drop(first);
        assert!(limits.admit(a).is_some(), "a closed one frees its slot");
    }

    #[test]
    fn a_source_with_nothing_open_is_forgotten() {
        let limit = PerIpLimit::new(1);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        drop(limit.admit(ip).unwrap());
        assert!(limit.open.lock().unwrap().is_empty());
    }

    #[test]
    fn without_a_share_every_source_is_admitted() {
        let limits = ConnectionLimits::new(1, None);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let held: Vec<_> = (0..10).map(|_| limits.admit(ip)).collect();
        assert!(held.iter().all(Option::is_some));
    }

    #[tokio::test]
    async fn a_full_loop_waits_for_a_slot() {
        let limits = ConnectionLimits::new(1, None);
        let held = limits.slot().await;
        assert_eq!(limits.free_slots(), 0);
        let waiting = tokio::time::timeout(Duration::from_millis(50), limits.slot()).await;
        assert!(waiting.is_err(), "no slot while the only one is held");
        drop(held);
        let _again = tokio::time::timeout(Duration::from_millis(50), limits.slot())
            .await
            .expect("a slot once the held one is given back");
    }

    #[tokio::test]
    async fn a_loopback_connect_to_nothing_fails() {
        // Nothing listens on the port the test held, then released.
        let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        assert!(connect_loopback(port).await.is_err());
    }

    #[test]
    fn exhausted_resources_are_told_apart() {
        assert!(is_resource_exhaustion(&io::Error::from_raw_os_error(
            libc::EMFILE
        )));
        assert!(is_resource_exhaustion(&io::Error::from_raw_os_error(
            libc::ENFILE
        )));
        assert!(!is_resource_exhaustion(&io::Error::from_raw_os_error(
            libc::ECONNABORTED
        )));
    }

    #[test]
    fn a_throttled_line_counts_what_it_held_back() {
        let mut throttle = LogThrottle::default();
        let start = Instant::now();
        assert_eq!(throttle.allow_at(start), Some(0));
        assert_eq!(throttle.allow_at(start + Duration::from_secs(1)), None);
        assert_eq!(throttle.allow_at(start + Duration::from_secs(2)), None);
        assert_eq!(
            throttle.allow_at(start + LOG_INTERVAL + Duration::from_secs(1)),
            Some(2)
        );
    }
}
