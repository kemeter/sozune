pub mod challenge_server;
pub mod inventory;
pub mod resolver;
pub mod tls_alpn_responder;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use cheti::{AccountStore, Dns01Solver, FileAccountStore, TlsAlpn01Solver};
use instant_acme::{Account, ChallengeType, Identifier, NewAccount, NewOrder, Order, OrderStatus};
use rcgen::{CertificateParams, KeyPair};
use tokio::sync::{Notify, mpsc, oneshot};
use tracing::{debug, error, info, warn};

use crate::config::{AcmeConfig, ResolverConfig};
use crate::model::Entrypoint;

use self::challenge_server::ChallengeState;
use self::resolver::{Resolver, build_resolver};
use self::tls_alpn_responder::TlsAlpnResponder;

/// Upper bound, in days, on how early a certificate may be renewed before
/// expiry. The renewal trigger is `min(total_lifetime / 3, RENEWAL_FLOOR_DAYS)`:
/// the ratio adapts to short-lived certs, and this floor stops a long-lived cert
/// from being reissued months ahead of time. Set to 30 so the common 90-day
/// Let's Encrypt profile keeps renewing at the 30-days-left mark.
pub(crate) const RENEWAL_FLOOR_DAYS: u32 = 30;

/// Per-hostname backoff schedule applied after a failed provisioning attempt,
/// indexed by the count of consecutive failures (1st failure -> 60s, etc.).
/// A permanently broken hostname (e.g. missing DNS) settles at the last value
/// instead of being retried every cycle, which would otherwise pile up
/// Let's Encrypt authorization failures and rate-limit the whole account.
const BACKOFF_SCHEDULE: [Duration; 5] = [
    Duration::from_secs(60),
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
    Duration::from_secs(60 * 60),
    Duration::from_secs(6 * 60 * 60),
];

/// Tracks when a hostname may next be attempted after one or more failures.
struct BackoffState {
    next_attempt_at: Instant,
    consecutive_failures: u32,
}

/// Per-hostname backoff tracker. Keeps failing hostnames from being retried
/// every cycle (which would pile up Let's Encrypt authorization failures and
/// rate-limit the whole account) while letting healthy hostnames through.
#[derive(Default)]
struct Backoff {
    failures: RwLock<HashMap<String, BackoffState>>,
}

impl Backoff {
    /// Remaining backoff for a hostname, or `None` if it may be attempted now.
    fn remaining(&self, hostname: &str) -> Option<Duration> {
        let failures = self.failures.read().ok()?;
        let state = failures.get(hostname)?;
        state.next_attempt_at.checked_duration_since(Instant::now())
    }

    /// Clear any backoff state for a hostname after a successful provisioning.
    fn record_success(&self, hostname: &str) {
        if let Ok(mut failures) = self.failures.write() {
            failures.remove(hostname);
        }
    }

    /// Drop backoff state for any hostname not in `live`. Called each cycle so
    /// an entry whose hostname left the config cannot keep the renewal loop
    /// waking on an overdue, unactionable deadline.
    fn retain_hostnames(&self, live: &std::collections::HashSet<&str>) {
        if let Ok(mut failures) = self.failures.write() {
            failures.retain(|hostname, _| live.contains(hostname.as_str()));
        }
    }

    /// Shortest remaining backoff across all failing hostnames, or `None` when
    /// none is waiting. The renewal loop uses this to wake up exactly when the
    /// soonest retry is due instead of sleeping the full 12h cycle — without
    /// it, a transient first-attempt failure (e.g. the challenge route not yet
    /// in place at cold start) would strand a hostname for 12h even though its
    /// backoff said 60s.
    fn soonest_retry(&self) -> Option<Duration> {
        let failures = self.failures.read().ok()?;
        let now = Instant::now();
        failures
            .values()
            .map(|state| state.next_attempt_at.saturating_duration_since(now))
            .min()
    }

    /// Record a failed attempt and schedule the next one. When a `retry after`
    /// instant is present (Let's Encrypt rate limiting), honor it: the next
    /// attempt is deferred until at least that time, even if the backoff
    /// schedule would have been shorter.
    fn record_failure(&self, hostname: &str, retry_after_secs: Option<u64>) {
        let Ok(mut failures) = self.failures.write() else {
            return;
        };
        let now = Instant::now();
        let entry = failures
            .entry(hostname.to_string())
            .or_insert(BackoffState {
                next_attempt_at: now,
                consecutive_failures: 0,
            });
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);

        let idx = (entry.consecutive_failures as usize - 1).min(BACKOFF_SCHEDULE.len() - 1);
        let mut delay = BACKOFF_SCHEDULE[idx];

        if let Some(retry_after) = retry_after_secs {
            delay = delay.max(Duration::from_secs(retry_after));
        }

        entry.next_attempt_at = now + delay;
    }
}

/// Command sent from ACME manager to the proxy reload handler
pub struct CertCommand {
    /// Names the certificate is served for.
    pub names: Vec<String>,
    pub cert_pem: String,
    pub key_pem: String,
    pub chain: Vec<String>,
    /// Answered with whether the HTTPS worker took the certificate. Without it
    /// the sender cannot tell a delivered certificate from one that was only
    /// written to disk, and would leave the hostname unable to serve TLS until
    /// a restart reloaded the file.
    pub accepted: Option<oneshot::Sender<bool>>,
    /// What to do with the certificate.
    pub action: CertAction,
}

/// The hostnames served with a certificate from a Kubernetes Secret, by the
/// Ingress naming it in `spec.tls[].secretName`. ACME orders nothing for them.
pub type SecretHosts = Arc<RwLock<HashMap<String, Vec<String>>>>;

/// What a [`CertCommand`] asks of the HTTPS worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CertAction {
    #[default]
    Add,
    /// Swap the material the worker holds for this certificate (same leaf, a
    /// new chain or key) for the one sent.
    Replace,
    /// Take the certificate back. Only `cert_pem` is read, to find it.
    Remove,
}

/// What the certificate file on disk says about a hostname.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OnDisk {
    /// No file: the hostname has never been provisioned.
    Missing,
    /// A file whose remaining lifetime is still comfortable.
    Fresh,
    /// A file close enough to expiry that it is due for renewal.
    Expiring,
}

/// Whether the HTTPS worker actually accepted the certificate we last sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerHolds {
    Yes,
    No,
}

/// Whether a hostname needs the ACME pass to act on it.
///
/// The file on disk is not the whole state: `provision_certificate` writes it
/// before handing the material to the HTTPS worker, and that send can fail
/// without anything retrying it. Judging on the file alone leaves such a
/// hostname looking done while the worker has nothing to serve TLS with, until
/// a restart reloads every cert from disk.
fn needs_resend(on_disk: OnDisk, worker: WorkerHolds) -> bool {
    match on_disk {
        OnDisk::Missing | OnDisk::Expiring => true,
        OnDisk::Fresh => worker == WorkerHolds::No,
    }
}

pub struct AcmeManager {
    config: AcmeConfig,
    challenges: ChallengeState,
    /// Shared store the TLS-ALPN-01 challenge certificates are presented
    /// through, read by the loopback responder. Cloned from what the responder
    /// task serves, so `present`/`cleanup` here reach that listener.
    tls_alpn: TlsAlpnResponder,
    storage: Arc<RwLock<BTreeMap<String, Entrypoint>>>,
    cert_tx: mpsc::Sender<CertCommand>,
    certs_dir: PathBuf,
    notify: Arc<Notify>,
    /// Per-hostname backoff after failed provisioning attempts.
    backoff: Backoff,
    /// Hostnames whose certificate is on disk but which the HTTPS worker did
    /// not take, so the next pass sends the material again instead of reading
    /// the file and calling the hostname done.
    undelivered: Arc<Mutex<BTreeSet<String>>>,
    /// Names covered by operator-supplied certificates
    /// (`proxy.https.tls.certificates`). A hostname they cover is already
    /// served, so ordering one from ACME would only spend rate limit — and
    /// fail outright when its DNS does not point here.
    manual_names: Vec<String>,
    /// Names whose certificate a Kubernetes Secret provides.
    secret_hosts: SecretHosts,
    /// The leaf certificates the HTTPS worker took from this manager, by
    /// hostname: a renewal adds one without removing the one before.
    loaded: Arc<Mutex<BTreeMap<String, Vec<String>>>>,
    /// Hostnames whose certificate from `certs_dir` was taken back, or left
    /// out at startup, because a Secret serves them: sent again from disk
    /// once it no longer does.
    retired: Arc<Mutex<BTreeSet<String>>>,
    /// The last [`AcmeManager::follow_secret_hosts`] left work undone.
    secret_sync_pending: std::sync::atomic::AtomicBool,
}

/// How soon a certificate the worker refused while following the Secrets is
/// tried again.
const SECRET_SYNC_RETRY: Duration = Duration::from_secs(30);

impl AcmeManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: AcmeConfig,
        challenges: ChallengeState,
        tls_alpn: TlsAlpnResponder,
        storage: Arc<RwLock<BTreeMap<String, Entrypoint>>>,
        cert_tx: mpsc::Sender<CertCommand>,
        notify: Arc<Notify>,
        manual_names: Vec<String>,
        secret_hosts: SecretHosts,
    ) -> Self {
        let certs_dir = PathBuf::from(&config.certs_dir);
        Self {
            config,
            challenges,
            tls_alpn,
            storage,
            cert_tx,
            certs_dir,
            notify,
            backoff: Backoff::default(),
            undelivered: Arc::new(Mutex::new(BTreeSet::new())),
            manual_names,
            secret_hosts,
            loaded: Arc::new(Mutex::new(BTreeMap::new())),
            retired: Arc::new(Mutex::new(BTreeSet::new())),
            secret_sync_pending: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Main entry point: load existing certs, provision missing ones, then renewal loop
    pub async fn run(&self) -> anyhow::Result<()> {
        // Load existing certificates from disk
        self.load_existing_certs().await;

        // Initial provisioning
        if let Err(e) = self.provision_all().await {
            error!("Initial ACME provisioning failed: {}", e);
        }

        // Renewal loop: check every 12 hours, when notified of new entrypoints,
        // or as soon as a failing hostname's backoff is due — otherwise a
        // transient failure would wait out the full 12h before its 60s retry.
        let mut interval = tokio::time::interval(Duration::from_secs(12 * 3600));
        loop {
            // A far-future default so the branch is inert when nothing is
            // backing off; `sleep` needs a concrete duration to await.
            let mut until_retry = self
                .backoff
                .soonest_retry()
                .unwrap_or(Duration::from_secs(12 * 3600));
            // A certificate the worker refused to take back or to take again
            // while following the Secrets: soon, not at the next renewal.
            if self
                .secret_sync_pending
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                until_retry = until_retry.min(SECRET_SYNC_RETRY);
            }
            tokio::select! {
                _ = interval.tick() => {
                    info!("Running ACME renewal check");
                }
                _ = self.notify.notified() => {
                    // Small delay to let storage settle
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    info!("Running ACME check after storage update");
                }
                _ = tokio::time::sleep(until_retry) => {
                    info!("Retrying ACME provisioning after backoff");
                }
            }
            if let Err(e) = self.provision_all().await {
                error!("ACME provisioning failed: {}", e);
            }
        }
    }

    /// Scan storage for entrypoints with tls: true and provision certificates
    async fn provision_all(&self) -> anyhow::Result<()> {
        self.follow_secret_hosts().await;
        let certs = self.collect_tls_certs();
        if certs.is_empty() {
            debug!("No TLS-enabled hostnames found, skipping ACME provisioning");
            return Ok(());
        }

        info!("Found {} TLS-enabled hostname(s) to check", certs.len());

        for (hostname, resolver_name) in &certs {
            match self.needs_certificate(hostname).await {
                true => {
                    // A hostname that keeps failing (e.g. missing DNS) stays in
                    // backoff so it is not retried every cycle — that would keep
                    // the Let's Encrypt account rate-limited and starve healthy
                    // hostnames of provisioning.
                    if let Some(remaining) = self.backoff.remaining(hostname) {
                        debug!(
                            "Skipping {}: in backoff for another {}s after a prior failure",
                            hostname,
                            remaining.as_secs()
                        );
                        continue;
                    }

                    info!("Requesting certificate for {}", hostname);
                    match self
                        .provision_certificate(hostname, resolver_name.as_deref())
                        .await
                    {
                        Ok(()) => self.backoff.record_success(hostname),
                        Err(e) => {
                            let retry_after = parse_retry_after_secs(&e.to_string());
                            self.backoff.record_failure(hostname, retry_after);
                            error!("Failed to provision certificate for {}: {}", hostname, e);
                        }
                    }
                }
                false => {
                    // No longer needs a cert (already valid, or one appeared on
                    // disk since the last failure). Clear any stale backoff, or
                    // the renewal loop would wake on its overdue deadline every
                    // pass with nothing to do — a busy spin.
                    self.backoff.record_success(hostname);
                    debug!("Certificate for {} is still valid, skipping", hostname);
                }
            }
        }

        // Drop backoff entries for hostnames no longer in the config at all, so
        // a removed-then-failed hostname can't hold the loop awake forever.
        let live: std::collections::HashSet<&str> = certs.iter().map(|(h, _)| h.as_str()).collect();
        self.backoff.retain_hostnames(&live);

        Ok(())
    }

    /// Collect all unique hostnames with tls: true, paired with the first
    /// resolver name we see for each. If two entrypoints share a hostname
    /// with different resolvers, the second one is dropped with a warning —
    /// we want one cert per hostname, not duplicate ACME orders.
    fn collect_tls_certs(&self) -> Vec<(String, Option<String>)> {
        let storage = match self.storage.read() {
            Ok(guard) => guard,
            Err(e) => {
                error!(
                    "internal state corrupted (configuration store), restart required: {}",
                    e
                );
                return Vec::new();
            }
        };

        // Resolver-managed domains first: a resolver can declare `domains`
        // (e.g. a wildcard) it provisions on its own, with no entrypoint. They
        // take precedence so that an entrypoint reusing the same hostname does
        // not override the resolver binding for it.
        let mut certs = collect_resolver_managed_domains(&self.config.resolvers);

        for entrypoint in storage.values() {
            // A Gateway route is served with the certificates its listener's
            // certificateRefs name, never with one ordered here.
            if !entrypoint.config.tls
                || crate::provider::kubernetes::gateway::is_gateway_route(entrypoint)
            {
                continue;
            }
            let resolver_name = entrypoint.config.acme.as_ref().map(|a| a.resolver.clone());
            for hostname in &entrypoint.config.hostnames {
                if let Some((_, existing)) = certs.iter().find(|(h, _)| h == hostname) {
                    if existing != &resolver_name {
                        warn!(
                            "Hostname {} is claimed by multiple entrypoints with different resolvers ({:?} vs {:?}); keeping the first",
                            hostname, existing, resolver_name
                        );
                    }
                    continue;
                }
                certs.push((hostname.clone(), resolver_name.clone()));
            }
        }

        // Resolver-managed domains included: a Secret serving the name wins.
        certs.retain(|(hostname, _)| {
            let from_secret = self.served_from_secret(hostname);
            if from_secret {
                debug!(
                    "{} is served with a certificate from a Kubernetes Secret, skipping ACME",
                    hostname
                );
            }
            !from_secret
        });
        retain_uncovered(certs, &self.manual_names)
    }

    /// Whether an Ingress serves `hostname` with the certificate of a Secret.
    fn served_from_secret(&self, hostname: &str) -> bool {
        self.secret_hosts
            .read()
            .is_ok_and(|hosts| hosts.values().flatten().any(|h| h == hostname))
    }

    /// Validate that a hostname is safe to use as a directory name (no path traversal).
    /// Wildcards (`*.foo.com`) are accepted; the wildcard label must be the leftmost one.
    fn validate_hostname(hostname: &str) -> anyhow::Result<()> {
        let trailing = hostname.strip_prefix("*.").unwrap_or(hostname);
        if trailing.is_empty()
            || trailing.contains('*')
            || trailing.contains('/')
            || trailing.contains('\\')
            || trailing.contains('\0')
            || trailing == "."
            || trailing == ".."
            || trailing.contains("..")
        {
            anyhow::bail!("Invalid hostname for certificate storage: {}", hostname);
        }
        Ok(())
    }

    /// Check if a hostname needs a new certificate (missing, or past the
    /// lifetime-ratio renewal point).
    ///
    /// Renewal triggers once the remaining lifetime drops below one third of the
    /// certificate's total lifetime, capped at [`RENEWAL_FLOOR_DAYS`] so a
    /// long-lived cert isn't reissued months early. For Let's Encrypt's classic
    /// 90-day profile this is the 30-days-left mark — identical to the previous
    /// fixed threshold — while short-lived profiles (7-day, 45-day) no longer
    /// renew on every poll the moment they're issued.
    async fn needs_certificate(&self, hostname: &str) -> bool {
        if Self::validate_hostname(hostname).is_err() {
            warn!("Skipping invalid hostname: {}", hostname);
            return false;
        }

        let worker = if self.is_undelivered(hostname) {
            WorkerHolds::No
        } else {
            WorkerHolds::Yes
        };

        needs_resend(self.on_disk(hostname).await, worker)
    }

    /// What the certificate file says about a hostname, expiry included.
    async fn on_disk(&self, hostname: &str) -> OnDisk {
        let cert_path = self.certs_dir.join(path_safe(hostname)).join("cert.pem");
        if !cert_path.exists() {
            return OnDisk::Missing;
        }

        let expiring = match tokio::fs::read_to_string(&cert_path).await {
            Ok(pem_data) => cheti::needs_renewal_ratio_checked(&pem_data, RENEWAL_FLOOR_DAYS)
                .unwrap_or_else(|e| {
                    warn!(
                        "Could not parse certificate expiry, assuming renewal needed: {}",
                        e
                    );
                    true
                }),
            Err(_) => true,
        };

        if expiring {
            OnDisk::Expiring
        } else {
            OnDisk::Fresh
        }
    }

    fn is_undelivered(&self, hostname: &str) -> bool {
        self.undelivered
            .lock()
            .map(|set| set.contains(hostname))
            .unwrap_or(false)
    }

    fn mark_undelivered(&self, hostname: &str) {
        if let Ok(mut set) = self.undelivered.lock() {
            set.insert(hostname.to_string());
        }
    }

    fn mark_delivered(&self, hostname: &str) {
        if let Ok(mut set) = self.undelivered.lock() {
            set.remove(hostname);
        }
    }

    /// Provision a certificate for `hostname` using the resolver named by
    /// the entrypoint (or the legacy HTTP-01 fallback if none).
    async fn provision_certificate(
        &self,
        hostname: &str,
        resolver_name: Option<&str>,
    ) -> anyhow::Result<()> {
        Self::validate_hostname(hostname)?;

        let resolver = build_resolver(resolver_name, &self.config)?;

        if is_wildcard(hostname) && !resolver.as_ref().is_some_and(Resolver::supports_wildcard) {
            anyhow::bail!(
                "wildcard hostname `{}` requires a DNS-01 resolver; assign one via `acme.resolver` on the entrypoint",
                hostname
            );
        }

        // Ensure rustls has a crypto provider installed (needed by instant-acme/reqwest)
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // A resolver may pin its own ACME directory URL (Traefik's `caServer`),
        // which overrides the global staging/prod default — so a staging and a
        // production resolver can coexist.
        let resolver_ca = resolver_name
            .and_then(|name| self.config.resolvers.get(name))
            .and_then(|r| r.ca_server());
        let server_url = match resolver_ca {
            Some(url) => url,
            None if self.config.staging => "https://acme-staging-v02.api.letsencrypt.org/directory",
            None => PRODUCTION_DIRECTORY,
        };

        let account = self.get_or_create_account(server_url).await?;
        let identifiers = vec![Identifier::Dns(hostname.to_string())];
        let order = account.new_order(&NewOrder::new(&identifiers)).await?;

        let (cert_chain_pem, key_pem) = match resolver {
            Some(Resolver::Dns01(provider)) => self.solve_dns01(order, provider).await?,
            Some(Resolver::TlsAlpn01) => self.solve_tls_alpn01(order).await?,
            Some(Resolver::Http01) | None => self.solve_http01(order, hostname).await?,
        };

        self.save_certificate(hostname, &cert_chain_pem, &key_pem)
            .await?;

        let (cert_pem, chain) = split_pem_chain(&cert_chain_pem);
        let leaf = cert_pem.clone();
        let (accepted_tx, accepted_rx) = oneshot::channel();
        self.cert_tx
            .send(CertCommand {
                names: vec![hostname.to_string()],
                cert_pem,
                key_pem,
                chain,
                accepted: Some(accepted_tx),
                action: CertAction::Add,
            })
            .await?;

        // The certificate is on disk either way. What decides whether this
        // hostname can serve TLS is the worker taking it, so remember a refusal
        // and let the next pass send the material again — the file alone would
        // read as "done" forever.
        match accepted_rx.await {
            Ok(true) => {
                self.mark_delivered(hostname);
                self.record_loaded(hostname, leaf);
                info!("Certificate for {} provisioned successfully", hostname);
            }
            Ok(false) => {
                self.mark_undelivered(hostname);
                warn!(
                    "Certificate for {} was saved but the HTTPS worker refused it; resending on the next pass",
                    hostname
                );
            }
            Err(_) => {
                // The reload handler dropped the sender (shutting down, or the
                // channel closed). Treat it as undelivered: resending is
                // cheap and costs no ACME order, since the cert is on disk.
                self.mark_undelivered(hostname);
                debug!("No answer for {}'s certificate; will resend", hostname);
            }
        }

        Ok(())
    }

    /// HTTP-01 challenge flow: stash key auth in shared state, let
    /// `challenge_server` answer the ACME validation request, then finalize.
    async fn solve_http01(
        &self,
        mut order: Order,
        hostname: &str,
    ) -> anyhow::Result<(String, String)> {
        let mut challenge_tokens: Vec<String> = Vec::new();
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut auth_handle = result?;
            let mut challenge = auth_handle
                .challenge(ChallengeType::Http01)
                .ok_or_else(|| anyhow::anyhow!("No HTTP-01 challenge found"))?;

            let token = challenge.token.clone();
            let key_auth = challenge.key_authorization();

            {
                let mut challenges = self.challenges.write().map_err(|e| {
                    anyhow::anyhow!(
                        "internal state corrupted (ACME challenges), restart required: {}",
                        e
                    )
                })?;
                challenges.insert(token.clone(), key_auth.as_str().to_string());
            }

            debug!("Challenge token stored: {} (type: HTTP-01)", token);
            challenge_tokens.push(token);
            challenge.set_ready().await?;
        }
        let _ = authorizations;

        let ready_result = Self::poll_order_ready(&mut order).await;
        self.cleanup_challenge_tokens(&challenge_tokens);
        ready_result?;
        info!("Order for {} is ready", hostname);

        let key_pair = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![hostname.to_string()])?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        let csr = params.serialize_request(&key_pair)?;

        order.finalize_csr(csr.der()).await?;
        let cert_chain_pem = Self::poll_certificate(&mut order).await?;
        let key_pem = key_pair.serialize_pem();
        Ok((cert_chain_pem, key_pem))
    }

    /// DNS-01 challenge flow: hand the order off to cheti, which drives
    /// provider TXT records + propagation polling + finalize.
    async fn solve_dns01(
        &self,
        order: Order,
        provider: Box<dyn cheti::DnsProvider>,
    ) -> anyhow::Result<(String, String)> {
        Dns01Solver::new(provider)
            .on_cleanup_error(|name, e| {
                warn!("ACME: failed to remove the DNS-01 record for {name}: {e}");
            })
            .solve_and_finalize(order)
            .await
            .map_err(|e| anyhow::anyhow!("DNS-01 challenge failed: {e}"))
    }

    /// TLS-ALPN-01 challenge flow: hand the order off to cheti, which builds
    /// the challenge certificate and presents it through the shared responder;
    /// the loopback responder task serves it on `acme-tls/1`. The responder is
    /// cloned (a shared handle), so the certificate cheti presents here is the
    /// one that listener answers with.
    async fn solve_tls_alpn01(&self, order: Order) -> anyhow::Result<(String, String)> {
        TlsAlpn01Solver::new(self.tls_alpn.clone())
            .on_cleanup_error(|name, e| {
                warn!("ACME: failed to remove the TLS-ALPN-01 certificate for {name}: {e}");
            })
            .solve_and_finalize(order)
            .await
            .map_err(|e| anyhow::anyhow!("TLS-ALPN-01 challenge failed: {e}"))
    }

    /// Get or create an ACME account, persisted via cheti's FileAccountStore.
    ///
    /// The account is keyed by the ACME directory URL: each CA (production,
    /// staging, a third-party ACME) has its own credentials file, so switching
    /// or mixing CAs never reuses an account that belongs to a different
    /// server. The production Let's Encrypt URL keeps the historical filename
    /// (`account_credentials.json`) for backwards compatibility: see
    /// [`account_files_for`].
    async fn get_or_create_account(&self, server_url: &str) -> anyhow::Result<Account> {
        let files = account_files_for(server_url);
        for file in &files {
            match FileAccountStore::new(self.certs_dir.join(file)).load() {
                // The historical file served staging too: an account of
                // another server is not this one's.
                Ok(Some(credentials)) if !credentials_belong_to(&credentials, server_url) => {
                    info!(
                        "ACME account in {} belongs to another server, skipped",
                        file
                    );
                }
                Ok(Some(credentials)) => match account_builder(server_url)?
                    .from_credentials(credentials)
                    .await
                {
                    Ok(account) => {
                        info!("Loaded existing ACME account");
                        return Ok(account);
                    }
                    Err(e) => warn!("Failed to restore ACME account from {}: {}", file, e),
                },
                Ok(None) => {}
                Err(e) => warn!("Failed to load account credentials from {}: {}", file, e),
            }
        }
        let store = FileAccountStore::new(self.certs_dir.join(&files[0]));

        let contact = if self.config.email.is_empty() {
            vec![]
        } else {
            vec![format!("mailto:{}", self.config.email)]
        };

        let (account, credentials) = account_builder(server_url)?
            .create(
                &NewAccount {
                    contact: &contact.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                server_url.to_string(),
                None,
            )
            .await?;

        store
            .save(&credentials)
            .map_err(|e| anyhow::anyhow!("persist ACME account credentials: {e}"))?;
        info!("Created new ACME account");

        Ok(account)
    }

    /// Remove challenge tokens from shared state after order completion
    fn cleanup_challenge_tokens(&self, tokens: &[String]) {
        match self.challenges.write() {
            Ok(mut challenges) => {
                for token in tokens {
                    challenges.remove(token);
                }
                debug!("Cleaned up {} challenge token(s)", tokens.len());
            }
            Err(e) => {
                error!(
                    "internal state corrupted (ACME challenges), restart required: {}",
                    e
                );
            }
        }
    }

    /// Poll until order status becomes Ready
    async fn poll_order_ready(order: &mut instant_acme::Order) -> anyhow::Result<()> {
        let mut retries = 0;
        loop {
            let state = order.refresh().await?;
            match state.status {
                OrderStatus::Ready => return Ok(()),
                OrderStatus::Invalid => {
                    return Err(anyhow::anyhow!("Order became invalid"));
                }
                OrderStatus::Pending => {
                    retries += 1;
                    if retries > 30 {
                        return Err(anyhow::anyhow!(
                            "Order still pending after {} retries",
                            retries
                        ));
                    }
                    debug!("Order still pending, waiting... (attempt {})", retries);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                status => {
                    debug!("Order status: {:?}, waiting...", status);
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }
    }

    /// Poll until certificate is available
    async fn poll_certificate(order: &mut instant_acme::Order) -> anyhow::Result<String> {
        let mut retries = 0;
        loop {
            match order.certificate().await? {
                Some(cert) => return Ok(cert),
                None => {
                    retries += 1;
                    if retries > 30 {
                        return Err(anyhow::anyhow!(
                            "Certificate not available after {} retries",
                            retries
                        ));
                    }
                    debug!(
                        "Certificate not yet available, waiting... (attempt {})",
                        retries
                    );
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }

    /// Save certificate and key to disk
    async fn save_certificate(
        &self,
        hostname: &str,
        cert_chain_pem: &str,
        key_pem: &str,
    ) -> anyhow::Result<()> {
        let cert_dir = self.certs_dir.join(path_safe(hostname));
        tokio::fs::create_dir_all(&cert_dir).await?;

        tokio::fs::write(cert_dir.join("cert.pem"), cert_chain_pem).await?;
        write_with_restricted_permissions(&cert_dir.join("key.pem"), key_pem.as_bytes()).await?;

        info!("Certificate saved to {}", cert_dir.display());
        Ok(())
    }

    /// Load existing certificates from certs_dir and send them to Sozu
    async fn load_existing_certs(&self) {
        let certs_dir = &self.certs_dir;
        if !certs_dir.exists() {
            debug!("Certs directory does not exist, skipping load");
            return;
        }

        let mut entries = match tokio::fs::read_dir(certs_dir).await {
            Ok(entries) => entries,
            Err(e) => {
                warn!("Failed to read certs directory: {}", e);
                return;
            }
        };

        while let Ok(Some(entry)) = entries.next_entry().await {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }

            let dir_name = match path.file_name().and_then(|n| n.to_str()) {
                Some(name) => name.to_string(),
                None => continue,
            };

            // Skip ACME account credential files (one per CA directory URL:
            // `account_credentials.json` plus any `account_<slug>.json`).
            if dir_name.starts_with("account_") && dir_name.ends_with(".json") {
                continue;
            }

            let hostname = hostname_from_path(&dir_name);

            // A cached ACME certificate for a name now served from a file
            // would compete with it in the worker, and Sōzu could pick it.
            if crate::manual_certs::covered(&self.manual_names, &hostname) {
                debug!(
                    "Not loading the ACME certificate for {}: proxy.https.tls.certificates covers it",
                    hostname
                );
                continue;
            }

            // A Secret serves it: the certificate waits until it no longer
            // does.
            if self.served_from_secret(&hostname) {
                set_insert(&self.retired, &hostname);
                continue;
            }

            let cert_path = path.join("cert.pem");
            let key_path = path.join("key.pem");

            if !cert_path.exists() || !key_path.exists() {
                continue;
            }

            let cert_pem = match tokio::fs::read_to_string(&cert_path).await {
                Ok(data) => data,
                Err(e) => {
                    warn!("Failed to read cert for {}: {}", hostname, e);
                    continue;
                }
            };

            let key_pem = match tokio::fs::read_to_string(&key_path).await {
                Ok(data) => data,
                Err(e) => {
                    warn!("Failed to read key for {}: {}", hostname, e);
                    continue;
                }
            };

            // Check if cert is expired (not just expiring soon)
            if cheti::needs_renewal(&cert_pem, 0) {
                warn!("Certificate for {} is expired, skipping load", hostname);
                continue;
            }

            let (cert, chain) = split_pem_chain(&cert_pem);
            let leaf = cert.clone();
            if let Err(e) = self
                .cert_tx
                .send(CertCommand {
                    names: vec![hostname.clone()],
                    cert_pem: cert,
                    key_pem,
                    chain,
                    // Startup load: a refusal here is picked up by the first
                    // provisioning pass, which reads the same file.
                    accepted: None,
                    action: CertAction::Add,
                })
                .await
            {
                error!("Failed to send cert command for {}: {}", hostname, e);
            } else {
                self.record_loaded(&hostname, leaf);
                info!("Loaded existing certificate for {}", hostname);
            }
        }
    }

    /// Take back from the HTTPS worker the certificate of a hostname a
    /// Secret now serves, so Sōzu cannot pick it over the Secret's, and send
    /// it again from disk once no Secret serves the hostname.
    async fn follow_secret_hosts(&self) {
        let mut pending = false;
        let held: Vec<(String, Vec<String>)> = self
            .loaded
            .lock()
            .map(|l| l.iter().map(|(h, c)| (h.clone(), c.clone())).collect())
            .unwrap_or_default();
        for (hostname, leaves) in held {
            if !self.served_from_secret(&hostname) {
                continue;
            }
            // Every certificate the worker took for it, renewals included.
            let mut kept = Vec::new();
            for leaf in leaves {
                if !self.withdraw(&hostname, &leaf).await {
                    kept.push(leaf);
                }
            }
            pending |= !kept.is_empty();
            if let Ok(mut loaded) = self.loaded.lock() {
                if kept.is_empty() {
                    loaded.remove(&hostname);
                } else {
                    loaded.insert(hostname.clone(), kept);
                }
            }
            set_insert(&self.retired, &hostname);
            info!(
                "ACME certificate for {} withdrawn: a Kubernetes Secret serves it",
                hostname
            );
        }
        for hostname in set_snapshot(&self.retired) {
            if self.served_from_secret(&hostname) {
                continue;
            }
            match self.restore_from_disk(&hostname).await {
                Some(true) => {
                    set_remove(&self.retired, &hostname);
                    info!("ACME certificate for {} served again", hostname);
                }
                // Refused: tried again soon.
                Some(false) => pending = true,
                // Nothing usable on disk: the provisioning pass orders one.
                None => set_remove(&self.retired, &hostname),
            }
        }
        self.secret_sync_pending
            .store(pending, std::sync::atomic::Ordering::Relaxed);
    }

    /// Take back from the HTTPS worker the certificate `leaf`.
    async fn withdraw(&self, hostname: &str, leaf: &str) -> bool {
        let (accepted, answer) = oneshot::channel();
        let command = CertCommand {
            names: vec![hostname.to_string()],
            cert_pem: leaf.to_string(),
            key_pem: String::new(),
            chain: Vec::new(),
            accepted: Some(accepted),
            action: CertAction::Remove,
        };
        if self.cert_tx.send(command).await.is_err() {
            return false;
        }
        answer.await.unwrap_or(false)
    }

    /// Hand the HTTPS worker the certificate of `hostname` in `certs_dir`.
    /// Returns whether the worker took it, or `None` when there is no usable
    /// one on disk.
    async fn restore_from_disk(&self, hostname: &str) -> Option<bool> {
        let dir = self.certs_dir.join(path_safe(hostname));
        let cert_pem = tokio::fs::read_to_string(dir.join("cert.pem")).await.ok()?;
        let key_pem = tokio::fs::read_to_string(dir.join("key.pem")).await.ok()?;
        if cheti::needs_renewal(&cert_pem, 0) {
            return None;
        }
        let (cert, chain) = split_pem_chain(&cert_pem);
        let leaf = cert.clone();
        // Still held, its withdrawal having been refused: adding it again
        // would make the worker count it twice.
        if self
            .loaded
            .lock()
            .is_ok_and(|l| l.get(hostname).is_some_and(|leaves| leaves.contains(&leaf)))
        {
            return Some(true);
        }
        let (accepted, answer) = oneshot::channel();
        let command = CertCommand {
            names: vec![hostname.to_string()],
            cert_pem: cert,
            key_pem,
            chain,
            accepted: Some(accepted),
            action: CertAction::Add,
        };
        if self.cert_tx.send(command).await.is_err() {
            return Some(false);
        }
        let taken = answer.await.unwrap_or(false);
        if taken {
            self.record_loaded(hostname, leaf);
        }
        Some(taken)
    }

    /// Remember a leaf certificate the HTTPS worker took for `hostname`.
    fn record_loaded(&self, hostname: &str, leaf: String) {
        if let Ok(mut loaded) = self.loaded.lock() {
            let leaves = loaded.entry(hostname.to_string()).or_default();
            if !leaves.contains(&leaf) {
                leaves.push(leaf);
            }
        }
    }
}

fn set_insert(set: &Mutex<BTreeSet<String>>, hostname: &str) {
    if let Ok(mut set) = set.lock() {
        set.insert(hostname.to_string());
    }
}

fn set_remove(set: &Mutex<BTreeSet<String>>, hostname: &str) {
    if let Ok(mut set) = set.lock() {
        set.remove(hostname);
    }
}

fn set_snapshot(set: &Mutex<BTreeSet<String>>) -> Vec<String> {
    set.lock()
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default()
}

/// Write data to a file with 0600 permissions (owner read/write only)
async fn write_with_restricted_permissions(
    path: &std::path::Path,
    data: &[u8],
) -> anyhow::Result<()> {
    tokio::fs::write(path, data).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        tokio::fs::set_permissions(path, perms).await?;
    }
    Ok(())
}

fn is_wildcard(hostname: &str) -> bool {
    hostname.starts_with("*.")
}

/// Translate a hostname into a filesystem-safe directory name. `*` is not
/// portable across tools, so wildcard hostnames are stored under
/// `_wildcard_.{rest}`. Inverse of `hostname_from_path`.
fn path_safe(hostname: &str) -> String {
    if let Some(rest) = hostname.strip_prefix("*.") {
        format!("_wildcard_.{rest}")
    } else {
        hostname.to_string()
    }
}

/// Inverse of `path_safe`: recover the wildcard hostname stored under a
/// `_wildcard_.{rest}` directory.
fn hostname_from_path(dir_name: &str) -> String {
    if let Some(rest) = dir_name.strip_prefix("_wildcard_.") {
        format!("*.{rest}")
    } else {
        dir_name.to_string()
    }
}

/// Split a PEM chain into the leaf certificate and the rest of the chain
pub(crate) fn split_pem_chain(pem_chain: &str) -> (String, Vec<String>) {
    let pem_blocks: Vec<&str> = pem_chain
        .split("-----END CERTIFICATE-----")
        .filter(|s| s.contains("-----BEGIN CERTIFICATE-----"))
        .collect();

    if pem_blocks.is_empty() {
        return (pem_chain.to_string(), Vec::new());
    }

    let leaf = format!("{}-----END CERTIFICATE-----\n", pem_blocks[0].trim_start());

    let chain: Vec<String> = pem_blocks[1..]
        .iter()
        .map(|block| format!("{}-----END CERTIFICATE-----\n", block.trim_start()))
        .collect();

    (leaf, chain)
}

/// The fingerprint Sōzu knows a certificate by: the hex SHA-256 of the leaf's
/// DER, the first certificate of `cert_pem`.
pub(crate) fn certificate_fingerprint(cert_pem: &str) -> anyhow::Result<String> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    use sha2::{Digest, Sha256};
    use std::fmt::Write;

    let der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
        .map_err(|e| anyhow::anyhow!("cannot parse the certificate: {e}"))?;
    Ok(Sha256::digest(der.as_ref())
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        }))
}

/// Build an ACME account builder for `server_url`, trusting a test CA when
/// `SOZUNE_ACME_TEST_CA` points to a PEM root.
///
/// Public ACME directories (Let's Encrypt) are reached through the default
/// client, which trusts the system roots. A test CA (Pebble) serves its
/// directory over HTTPS with a self-signed root the system does not know, so
/// e2e runs set `SOZUNE_ACME_TEST_CA` to that root's PEM and every ACME call
/// goes through `builder_with_root`. Unset — which is always the case in
/// production — nothing changes.
///
/// `builder_with_root` *replaces* the whole trust store with the given root, so
/// the variable is refused against a public Let's Encrypt directory: an env var
/// leaked from a test environment must never be able to weaken trust for a real
/// CA. It only takes effect for a non-Let's-Encrypt (test) directory.
fn account_builder(server_url: &str) -> anyhow::Result<instant_acme::AccountBuilder> {
    match std::env::var("SOZUNE_ACME_TEST_CA") {
        Ok(path) if !path.is_empty() => {
            if server_url.contains("acme-v02.api.letsencrypt.org")
                || server_url.contains("acme-staging-v02.api.letsencrypt.org")
            {
                anyhow::bail!(
                    "SOZUNE_ACME_TEST_CA is set but the directory is a public Let's Encrypt \
                     endpoint ({server_url}) — refusing to replace the trust store for a real CA. \
                     Unset the variable, or point the resolver at a test directory."
                );
            }
            let builder = Account::builder_with_root(&path).map_err(|e| {
                anyhow::anyhow!("SOZUNE_ACME_TEST_CA `{path}` is not a usable PEM root: {e}")
            })?;
            warn!("ACME: trusting test CA from SOZUNE_ACME_TEST_CA=`{path}` — not for production");
            Ok(builder)
        }
        _ if crate::util::http_client::system_store_is_empty() => {
            Ok(Account::builder_with_http(Box::new(bundled_roots_client())))
        }
        _ => Ok(Account::builder()?),
    }
}

/// The ACME HTTP client of a host without CA certificates, trusting the
/// bundled Mozilla roots. Same transport as instant-acme's own client.
fn bundled_roots_client() -> hyper_util::client::legacy::Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    instant_acme::BodyWrapper<bytes::Bytes>,
> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default TLS versions")
        .with_root_certificates(crate::util::http_client::bundled_root_store())
        .with_no_client_auth();
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only()
        .enable_http1()
        .enable_http2()
        .build();
    hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build(connector)
}

/// Let's Encrypt's production directory, the default ACME server.
const PRODUCTION_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// The account file of the production directory before each CA got its own.
const LEGACY_ACCOUNT_FILE: &str = "account_credentials.json";

/// The files an ACME account for `server_url` may be stored in, the one a new
/// account is saved to first. The production directory keeps its historical
/// file, and still reads the per-CA one releases 0.14 and 0.15 wrote instead.
fn account_files_for(server_url: &str) -> Vec<String> {
    let own = account_file_for(server_url);
    if server_url == PRODUCTION_DIRECTORY {
        vec![LEGACY_ACCOUNT_FILE.to_string(), own]
    } else {
        vec![own]
    }
}

/// Whether `credentials` are an account of the ACME server at `server_url`:
/// they name its directory, or, saved by an older library, its endpoints.
fn credentials_belong_to(credentials: &instant_acme::AccountCredentials, server_url: &str) -> bool {
    let Ok(saved) = serde_json::to_value(credentials) else {
        return false;
    };
    if let Some(directory) = saved.get("directory").and_then(|d| d.as_str()) {
        return directory == server_url;
    }
    let host = |url: &str| url.split('/').nth(2).map(str::to_ascii_lowercase);
    saved
        .get("urls")
        .and_then(|urls| urls.get("newAccount"))
        .and_then(|url| url.as_str())
        .is_some_and(|url| host(url).is_some() && host(url) == host(server_url))
}

/// Credentials filename for an ACME account, derived from the directory URL so
/// each CA (production, staging, a third-party ACME) gets its own account file
/// and they never collide. The URL is reduced to a stable, filesystem-safe
/// slug.
fn account_file_for(server_url: &str) -> String {
    let slug: String = server_url
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("account_{slug}.json")
}

/// Flatten the `domains` declared on each resolver into `(hostname, resolver)`
/// pairs, deduplicating by hostname (first resolver wins). These are the certs
/// a resolver provisions on its own, with no entrypoint — typically a wildcard.
fn collect_resolver_managed_domains(
    resolvers: &HashMap<String, ResolverConfig>,
) -> Vec<(String, Option<String>)> {
    let mut certs: Vec<(String, Option<String>)> = Vec::new();
    for (resolver_name, resolver) in resolvers {
        for hostname in resolver.managed_domains() {
            if certs.iter().any(|(h, _)| h == hostname) {
                continue;
            }
            certs.push((hostname.clone(), Some(resolver_name.clone())));
        }
    }
    certs
}

/// Drop the hostnames an operator-supplied certificate already covers.
fn retain_uncovered(
    mut certs: Vec<(String, Option<String>)>,
    manual_names: &[String],
) -> Vec<(String, Option<String>)> {
    certs.retain(|(hostname, _)| {
        let covered = crate::manual_certs::covered(manual_names, hostname);
        if covered {
            debug!(
                "{} is covered by a certificate from proxy.https.tls.certificates, skipping ACME",
                hostname
            );
        }
        !covered
    });
    certs
}

/// Extract the seconds remaining until the `retry after` instant carried by a
/// Let's Encrypt `rateLimited` error message, e.g.
/// `... retry after 2026-06-27 15:48:27 UTC: see ...`.
/// Returns `None` when no such timestamp is present or it is already in the past.
///
/// The timestamp has a `YYYY-MM-DD HH:MM:SS UTC` shape, so it is parsed by hand
/// to avoid pulling a date-parsing crate into the production build (`time` is a
/// dev-dependency only, and without its `parsing` feature anyway).
fn parse_retry_after_secs(message: &str) -> Option<u64> {
    let after = message.split("retry after ").nth(1)?;
    // The instant is followed by `: see <url>` in real messages. Cut at that
    // separator instead of assuming a fixed offset, so a longer year, a missing
    // suffix, or extra surrounding text doesn't silently truncate the stamp.
    let stamp = after.split(": ").next()?.trim();
    let retry_epoch = parse_utc_stamp_to_epoch(stamp)?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;

    let remaining = retry_epoch - now;
    if remaining > 0 {
        Some(remaining as u64)
    } else {
        None
    }
}

/// Parse a `YYYY-MM-DD HH:MM:SS UTC` string into a Unix epoch (seconds).
fn parse_utc_stamp_to_epoch(stamp: &str) -> Option<i64> {
    let stamp = stamp.strip_suffix(" UTC")?;
    let (date, time) = stamp.split_once(' ')?;

    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: i64 = date_parts.next()?.parse().ok()?;
    let day: i64 = date_parts.next()?.parse().ok()?;
    // Reject any trailing field, e.g. "2026-06-27-01".
    if date_parts.next().is_some() {
        return None;
    }

    let mut time_parts = time.split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second: i64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some() {
        return None;
    }

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }

    // Days since the Unix epoch via the civil-date algorithm (Howard Hinnant).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;

    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An ACME certificate is taken back while a Kubernetes Secret serves its
    /// hostname, and handed over again from disk once it no longer does.
    #[tokio::test]
    async fn an_acme_certificate_steps_aside_for_a_secret() {
        let dir = tempfile::tempdir().unwrap();
        let host_dir = dir.path().join("a.test");
        std::fs::create_dir_all(&host_dir).unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["a.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        std::fs::write(host_dir.join("cert.pem"), cert.pem()).unwrap();
        std::fs::write(host_dir.join("key.pem"), key.serialize_pem()).unwrap();

        let config: AcmeConfig = serde_yaml::from_str(&format!(
            "enabled: true\nemail: ops@a.test\ncerts_dir: {}\n",
            dir.path().display()
        ))
        .unwrap();
        let (cert_tx, mut cert_rx) = mpsc::channel(8);
        let secret_hosts: SecretHosts = Arc::new(RwLock::new(HashMap::new()));
        let manager = AcmeManager::new(
            config,
            Arc::new(RwLock::new(HashMap::new())),
            TlsAlpnResponder::new(),
            Arc::new(RwLock::new(BTreeMap::new())),
            cert_tx,
            Arc::new(Notify::new()),
            Vec::new(),
            Arc::clone(&secret_hosts),
        );
        let worker = tokio::spawn(async move {
            let mut actions = Vec::new();
            while let Some(command) = cert_rx.recv().await {
                actions.push(command.action);
                let _ = command.accepted.unwrap().send(true);
            }
            actions
        });

        manager.record_loaded("a.test", cert.pem());
        manager.record_loaded("a.test", "renewed leaf".into());
        manager.follow_secret_hosts().await;
        // No Secret serves it: nothing to do.
        secret_hosts
            .write()
            .unwrap()
            .insert("default/web".into(), vec!["a.test".into()]);
        manager.follow_secret_hosts().await;
        assert!(manager.loaded.lock().unwrap().is_empty());
        assert_eq!(set_snapshot(&manager.retired), ["a.test"]);
        secret_hosts.write().unwrap().clear();
        manager.follow_secret_hosts().await;
        assert_eq!(manager.loaded.lock().unwrap()["a.test"].len(), 1);
        assert!(set_snapshot(&manager.retired).is_empty());

        drop(manager);
        // Both certificates the worker held are taken back.
        assert_eq!(
            worker.await.unwrap(),
            [CertAction::Remove, CertAction::Remove, CertAction::Add]
        );
    }

    /// A withdrawal the worker refuses is retried soon, and the certificate
    /// it still holds is not added a second time.
    #[tokio::test]
    async fn a_refused_withdrawal_is_retried_and_never_doubled() {
        let dir = tempfile::tempdir().unwrap();
        let host_dir = dir.path().join("a.test");
        std::fs::create_dir_all(&host_dir).unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["a.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        std::fs::write(host_dir.join("cert.pem"), cert.pem()).unwrap();
        std::fs::write(host_dir.join("key.pem"), key.serialize_pem()).unwrap();

        let config: AcmeConfig = serde_yaml::from_str(&format!(
            "enabled: true\nemail: ops@a.test\ncerts_dir: {}\n",
            dir.path().display()
        ))
        .unwrap();
        let (cert_tx, mut cert_rx) = mpsc::channel(8);
        let secret_hosts: SecretHosts = Arc::new(RwLock::new(HashMap::new()));
        let manager = AcmeManager::new(
            config,
            Arc::new(RwLock::new(HashMap::new())),
            TlsAlpnResponder::new(),
            Arc::new(RwLock::new(BTreeMap::new())),
            cert_tx,
            Arc::new(Notify::new()),
            Vec::new(),
            Arc::clone(&secret_hosts),
        );
        let worker = tokio::spawn(async move {
            let mut actions = Vec::new();
            while let Some(command) = cert_rx.recv().await {
                actions.push(command.action);
                let ok = command.action != CertAction::Remove;
                let _ = command.accepted.unwrap().send(ok);
            }
            actions
        });

        let (leaf, _) = split_pem_chain(&cert.pem());
        manager.record_loaded("a.test", leaf);
        manager.follow_secret_hosts().await;
        // No Secret serves it: nothing to do.
        secret_hosts
            .write()
            .unwrap()
            .insert("default/web".into(), vec!["a.test".into()]);
        manager.follow_secret_hosts().await;
        assert_eq!(manager.loaded.lock().unwrap()["a.test"].len(), 1);
        assert!(
            manager
                .secret_sync_pending
                .load(std::sync::atomic::Ordering::Relaxed)
        );
        secret_hosts.write().unwrap().clear();
        manager.follow_secret_hosts().await;
        assert!(set_snapshot(&manager.retired).is_empty());

        drop(manager);
        // Still held: never added again.
        assert_eq!(worker.await.unwrap(), [CertAction::Remove]);
    }

    /// A certificate on disk the HTTPS worker never accepted is not a
    /// certificate: `add_certificate` can fail after `save_certificate` has
    /// already written the file, and nothing retries the send. Because the file
    /// is there and still valid, the renewal pass judges the hostname done, so
    /// HTTPS stays broken for it until the process restarts and reloads every
    /// cert from disk.
    ///
    /// Whether the worker holds it is what decides a resend, not the file.
    #[test]
    fn a_certificate_the_worker_never_took_is_sent_again() {
        assert!(needs_resend(OnDisk::Fresh, WorkerHolds::No));
    }

    /// The ordinary case: the worker has it and the file is fresh, so the pass
    /// leaves the hostname alone rather than burning an ACME order on it.
    #[test]
    fn a_certificate_the_worker_holds_is_left_alone() {
        assert!(!needs_resend(OnDisk::Fresh, WorkerHolds::Yes));
    }

    /// An expiring certificate is renewed whoever holds it — the resend path
    /// must not shadow the renewal one.
    #[test]
    fn an_expiring_certificate_is_renewed_even_when_the_worker_holds_it() {
        assert!(needs_resend(OnDisk::Expiring, WorkerHolds::Yes));
        assert!(needs_resend(OnDisk::Expiring, WorkerHolds::No));
    }

    /// Nothing on disk means a first provision, not a resend of something that
    /// does not exist.
    #[test]
    fn a_hostname_with_no_certificate_still_needs_one() {
        assert!(needs_resend(OnDisk::Missing, WorkerHolds::No));
    }

    #[test]
    fn is_wildcard_detects_leading_star_dot() {
        assert!(is_wildcard("*.example.com"));
        assert!(!is_wildcard("example.com"));
        assert!(!is_wildcard("api.*.example.com"));
        assert!(!is_wildcard("*example.com"));
    }

    #[test]
    fn path_safe_round_trips_wildcard() {
        assert_eq!(path_safe("*.example.com"), "_wildcard_.example.com");
        assert_eq!(
            hostname_from_path("_wildcard_.example.com"),
            "*.example.com"
        );
        assert_eq!(
            hostname_from_path(&path_safe("*.deep.sub.example.com")),
            "*.deep.sub.example.com"
        );
    }

    #[test]
    fn path_safe_passes_plain_hostnames_through() {
        assert_eq!(path_safe("example.com"), "example.com");
        assert_eq!(hostname_from_path("example.com"), "example.com");
    }

    #[test]
    fn validate_hostname_accepts_wildcards_and_plain() {
        AcmeManager::validate_hostname("example.com").unwrap();
        AcmeManager::validate_hostname("*.example.com").unwrap();
        AcmeManager::validate_hostname("*.deep.sub.example.com").unwrap();
    }

    #[test]
    fn validate_hostname_rejects_path_traversal() {
        assert!(AcmeManager::validate_hostname("../etc/passwd").is_err());
        assert!(AcmeManager::validate_hostname("a/b").is_err());
        assert!(AcmeManager::validate_hostname("").is_err());
        assert!(AcmeManager::validate_hostname(".").is_err());
    }

    #[test]
    fn validate_hostname_rejects_misplaced_wildcards() {
        // Only the leftmost label may be a wildcard.
        assert!(AcmeManager::validate_hostname("api.*.example.com").is_err());
        assert!(AcmeManager::validate_hostname("*.*.example.com").is_err());
        // Bare `*.` is also invalid (no apex).
        assert!(AcmeManager::validate_hostname("*.").is_err());
    }

    #[test]
    fn parse_utc_stamp_matches_known_epochs() {
        // Reference values cross-checked against the Unix epoch.
        assert_eq!(parse_utc_stamp_to_epoch("1970-01-01 00:00:00 UTC"), Some(0));
        assert_eq!(
            parse_utc_stamp_to_epoch("2000-01-01 00:00:00 UTC"),
            Some(946_684_800)
        );
        assert_eq!(
            parse_utc_stamp_to_epoch("2026-06-27 15:48:27 UTC"),
            Some(1_782_575_307)
        );
        // Leap second is accepted (60s).
        assert_eq!(
            parse_utc_stamp_to_epoch("2016-12-31 23:59:60 UTC"),
            Some(1_483_228_800)
        );
        // Malformed input is rejected, not panicked on.
        assert_eq!(parse_utc_stamp_to_epoch("not a date"), None);
        assert_eq!(parse_utc_stamp_to_epoch("2026-13-01 00:00:00 UTC"), None);
        // Out-of-range time fields are rejected.
        assert_eq!(parse_utc_stamp_to_epoch("2026-06-27 24:00:00 UTC"), None);
        assert_eq!(parse_utc_stamp_to_epoch("2026-06-27 15:60:00 UTC"), None);
        // Extra trailing fields are rejected, not silently ignored.
        assert_eq!(parse_utc_stamp_to_epoch("2026-06-27-01 15:48:27 UTC"), None);
        assert_eq!(parse_utc_stamp_to_epoch("2026-06-27 15:48:27:99 UTC"), None);
        // Missing UTC suffix is rejected.
        assert_eq!(parse_utc_stamp_to_epoch("2026-06-27 15:48:27"), None);
    }

    #[test]
    fn parse_retry_after_is_robust_to_message_shape() {
        // Five-digit year would overflow a fixed 23-char slice; the separator
        // cut handles it (epoch far in the future -> large positive remaining).
        let secs = parse_retry_after_secs("retry after 10000-01-01 00:00:00 UTC: see x")
            .expect("five-digit year must still parse");
        assert!(secs > 0);

        // No trailing `: see ...`, just the stamp.
        assert!(parse_retry_after_secs("retry after 2099-01-01 00:00:00 UTC").is_some());

        // Surrounding whitespace around the stamp is tolerated.
        assert!(parse_retry_after_secs("retry after  2099-01-01 00:00:00 UTC : see x").is_some());

        // Garbage after the marker yields None, not a panic or bogus instant.
        assert_eq!(parse_retry_after_secs("retry after soon-ish: see x"), None);
    }

    #[test]
    fn parse_retry_after_reads_letsencrypt_rate_limit_message() {
        // A timestamp far in the future yields a large positive remaining.
        let msg = "API error: too many failed authorizations (5) for \"x.example.com\" in the \
             last 1h0m0s, retry after 2099-01-01 00:00:00 UTC: see \
             https://letsencrypt.org/docs/rate-limits/";
        let secs = parse_retry_after_secs(msg).expect("should parse a future retry-after");
        assert!(secs > 0, "expected positive remaining, got {secs}");
    }

    #[test]
    fn parse_retry_after_none_when_absent_or_past() {
        assert_eq!(parse_retry_after_secs("Order became invalid"), None);
        assert_eq!(
            parse_retry_after_secs("retry after 2000-01-01 00:00:00 UTC: see ..."),
            None
        );
    }

    #[test]
    fn backoff_schedule_progresses_and_caps() {
        // The index used in record_failure: (consecutive_failures - 1) clamped.
        let pick = |failures: u32| {
            let idx = (failures as usize - 1).min(BACKOFF_SCHEDULE.len() - 1);
            BACKOFF_SCHEDULE[idx]
        };
        assert_eq!(pick(1), Duration::from_secs(60));
        assert_eq!(pick(2), Duration::from_secs(5 * 60));
        assert_eq!(pick(5), Duration::from_secs(6 * 60 * 60));
        // Beyond the schedule length it stays capped at the last value.
        assert_eq!(pick(99), Duration::from_secs(6 * 60 * 60));
    }

    #[test]
    fn backoff_isolates_hostnames_so_a_broken_one_does_not_starve_others() {
        let backoff = Backoff::default();

        // One hostname fails; it goes into backoff.
        backoff.record_failure("broken.example.com", None);
        assert!(
            backoff.remaining("broken.example.com").is_some(),
            "a failed hostname must be in backoff"
        );

        // A sibling hostname that never failed is not affected: it may be
        // attempted right away, so it is still provisioned this cycle.
        assert_eq!(
            backoff.remaining("healthy.example.com"),
            None,
            "an unrelated hostname must not inherit a sibling's backoff"
        );
    }

    #[test]
    fn soonest_retry_reports_the_nearest_pending_backoff() {
        let backoff = Backoff::default();
        // Nothing failing → nothing to wake up for.
        assert_eq!(backoff.soonest_retry(), None);

        // One failure: the soonest retry is that hostname's first backoff step.
        backoff.record_failure("a.example.com", None);
        let one = backoff.soonest_retry().expect("a retry should be pending");
        assert!(
            one <= BACKOFF_SCHEDULE[0],
            "first retry is bounded by the 60s step"
        );

        // A second hostname fails twice, so it backs off further; the soonest
        // retry across both must still be the nearer (first) one.
        backoff.record_failure("b.example.com", None);
        backoff.record_failure("b.example.com", None);
        let soonest = backoff.soonest_retry().expect("a retry should be pending");
        assert!(
            soonest <= BACKOFF_SCHEDULE[0],
            "the loop must wake for the nearest retry, not the furthest"
        );

        // Clearing every failing hostname leaves nothing to wake for.
        backoff.record_success("a.example.com");
        backoff.record_success("b.example.com");
        assert_eq!(backoff.soonest_retry(), None);
    }

    #[test]
    fn retain_hostnames_drops_entries_no_longer_in_config() {
        // A hostname that failed, then left the config, must not keep an
        // overdue backoff entry alive — that would spin the renewal loop.
        let backoff = Backoff::default();
        backoff.record_failure("gone.example.com", None);
        backoff.record_failure("still.example.com", None);

        let live: std::collections::HashSet<&str> = ["still.example.com"].into_iter().collect();
        backoff.retain_hostnames(&live);

        assert!(backoff.remaining("still.example.com").is_some());
        assert_eq!(
            backoff.remaining("gone.example.com"),
            None,
            "a hostname dropped from config must lose its backoff entry"
        );
    }

    #[test]
    fn backoff_records_failure_then_clears_on_success() {
        let backoff = Backoff::default();

        backoff.record_failure("host.example.com", None);
        assert!(backoff.remaining("host.example.com").is_some());

        // A successful provisioning clears the backoff entry entirely.
        backoff.record_success("host.example.com");
        assert_eq!(backoff.remaining("host.example.com"), None);
    }

    #[test]
    fn backoff_honors_retry_after_over_the_schedule() {
        let backoff = Backoff::default();

        // First failure would normally back off 60s; a far-future retry-after
        // must win, deferring the next attempt well beyond the schedule value.
        let one_day = 24 * 60 * 60;
        backoff.record_failure("host.example.com", Some(one_day));
        let remaining = backoff
            .remaining("host.example.com")
            .expect("host should be in backoff");
        assert!(
            remaining > BACKOFF_SCHEDULE[0],
            "retry-after must override the shorter schedule delay, got {remaining:?}"
        );
    }

    fn dns01(domains: &[&str]) -> ResolverConfig {
        ResolverConfig::Dns01 {
            provider: crate::config::LegacyProviderConfig::Gandi {
                personal_access_token_env: "X".to_string(),
            }
            .into(),
            domains: domains.iter().map(|s| s.to_string()).collect(),
            ca_server: None,
        }
    }

    #[test]
    fn resolver_domains_are_collected_with_their_resolver() {
        let mut resolvers = HashMap::new();
        resolvers.insert("gandi".to_string(), dns01(&["*.kemeter.app"]));

        let certs = collect_resolver_managed_domains(&resolvers);
        assert_eq!(
            certs,
            vec![("*.kemeter.app".to_string(), Some("gandi".to_string()))]
        );
    }

    #[test]
    fn hostnames_covered_by_a_manual_certificate_are_skipped() {
        let certs = vec![
            ("app.example.com".to_string(), None),
            ("*.example.com".to_string(), Some("gandi".to_string())),
            ("other.org".to_string(), None),
        ];

        let kept = retain_uncovered(certs, &["*.example.com".to_string()]);

        assert_eq!(kept, vec![("other.org".to_string(), None)]);
    }

    #[test]
    fn resolver_without_domains_contributes_nothing() {
        let mut resolvers = HashMap::new();
        resolvers.insert("gandi".to_string(), dns01(&[]));
        resolvers.insert(
            "legacy".to_string(),
            ResolverConfig::Http01 { ca_server: None },
        );

        assert!(collect_resolver_managed_domains(&resolvers).is_empty());
    }

    #[test]
    fn http01_resolver_domains_are_ignored() {
        // Http01 has no `domains` field, so it can never manage a domain on its
        // own — managed_domains() is empty regardless.
        let mut resolvers = HashMap::new();
        resolvers.insert(
            "legacy".to_string(),
            ResolverConfig::Http01 { ca_server: None },
        );

        assert!(collect_resolver_managed_domains(&resolvers).is_empty());
    }

    #[test]
    fn duplicate_domain_across_resolvers_keeps_one() {
        // Same hostname declared on two resolvers: only one pairing is kept so
        // we never open two competing ACME orders for it.
        let mut resolvers = HashMap::new();
        resolvers.insert("a".to_string(), dns01(&["*.kemeter.app"]));
        resolvers.insert("b".to_string(), dns01(&["*.kemeter.app"]));

        let certs = collect_resolver_managed_domains(&resolvers);
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].0, "*.kemeter.app");
    }

    #[test]
    fn multiple_resolvers_each_contribute_their_domains() {
        let mut resolvers = HashMap::new();
        resolvers.insert("gandi".to_string(), dns01(&["*.kemeter.app"]));
        resolvers.insert("cf".to_string(), dns01(&["*.example.com"]));

        let mut hosts: Vec<String> = collect_resolver_managed_domains(&resolvers)
            .into_iter()
            .map(|(h, _)| h)
            .collect();
        hosts.sort();
        assert_eq!(hosts, vec!["*.example.com", "*.kemeter.app"]);
    }

    #[test]
    fn account_file_is_distinct_per_ca() {
        // Staging and prod must map to different account files so a switch or a
        // mix of CAs never reuses an account that belongs to another server.
        let prod = account_file_for("https://acme-v02.api.letsencrypt.org/directory");
        let staging = account_file_for("https://acme-staging-v02.api.letsencrypt.org/directory");
        assert_ne!(prod, staging);
        // Same URL is stable across calls.
        assert_eq!(
            prod,
            account_file_for("https://acme-v02.api.letsencrypt.org/directory")
        );
    }

    #[test]
    fn production_keeps_its_historical_account_file() {
        assert_eq!(
            account_files_for(PRODUCTION_DIRECTORY),
            vec![
                LEGACY_ACCOUNT_FILE.to_string(),
                account_file_for(PRODUCTION_DIRECTORY)
            ]
        );
        let staging = "https://acme-staging-v02.api.letsencrypt.org/directory";
        assert_eq!(account_files_for(staging), vec![account_file_for(staging)]);
    }

    #[test]
    fn credentials_belong_to_the_server_they_name() {
        let staging = "https://acme-staging-v02.api.letsencrypt.org/directory";
        let credentials = |saved: serde_json::Value| -> instant_acme::AccountCredentials {
            serde_json::from_value(saved).unwrap()
        };
        let with_directory = credentials(serde_json::json!({
            "id": "https://acme-staging-v02.api.letsencrypt.org/acme/acct/1",
            "key_pkcs8": "AAAA",
            "directory": staging,
        }));
        assert!(credentials_belong_to(&with_directory, staging));
        assert!(!credentials_belong_to(
            &with_directory,
            PRODUCTION_DIRECTORY
        ));
        // Saved by an older library: the endpoints instead of the directory.
        let with_urls = credentials(serde_json::json!({
            "id": "https://acme-v02.api.letsencrypt.org/acme/acct/1",
            "key_pkcs8": "AAAA",
            "urls": {
                "newNonce": "https://acme-v02.api.letsencrypt.org/acme/new-nonce",
                "newAccount": "https://acme-v02.api.letsencrypt.org/acme/new-acct",
                "newOrder": "https://acme-v02.api.letsencrypt.org/acme/new-order",
            },
        }));
        assert!(credentials_belong_to(&with_urls, PRODUCTION_DIRECTORY));
        assert!(!credentials_belong_to(&with_urls, staging));
    }

    #[test]
    fn account_file_is_filesystem_safe() {
        // No slashes, colons or other path-significant characters survive.
        let name = account_file_for("https://acme-v02.api.letsencrypt.org/directory");
        assert!(name.starts_with("account_"));
        assert!(name.ends_with(".json"));
        assert!(!name.contains('/'));
        assert!(!name.contains(':'));
    }

    #[test]
    fn ca_server_override_is_read_from_resolver() {
        let staging = "https://acme-staging-v02.api.letsencrypt.org/directory";
        let resolver = ResolverConfig::Dns01 {
            provider: crate::config::LegacyProviderConfig::Gandi {
                personal_access_token_env: "X".to_string(),
            }
            .into(),
            domains: vec![],
            ca_server: Some(staging.to_string()),
        };
        assert_eq!(resolver.ca_server(), Some(staging));

        // Absent ca_server -> None (caller falls back to the global default).
        assert_eq!(dns01(&[]).ca_server(), None);
        assert_eq!(ResolverConfig::Http01 { ca_server: None }.ca_server(), None);
    }
}
