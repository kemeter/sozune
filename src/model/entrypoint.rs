use serde::{Deserialize, Serialize};
use sozu_command_lib::basic_auth::parse_authorized_hash;
use std::collections::BTreeMap;

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct Entrypoint {
    pub id: String,
    pub backends: Vec<Backend>,
    pub name: String,
    pub protocol: Protocol,
    pub config: EntrypointConfig,
    #[serde(default)]
    pub source: Option<String>,
    /// Ids of the candidates (container, task, service…) whose labels produced
    /// this route — several when replicas were merged into it. The parser
    /// diagnostics are stored under these ids. Empty for routes that do not
    /// come from labels.
    #[serde(default)]
    pub candidates: Vec<String>,
}

impl Entrypoint {
    /// Record the candidates of a replica merged into this route.
    pub fn add_candidates(&mut self, ids: &[String]) {
        for id in ids {
            if !self.candidates.contains(id) {
                self.candidates.push(id.clone());
            }
        }
    }

    /// Whether the route answers every request itself (a permanent redirect,
    /// a 401, or a closed connection) and so needs no backend.
    pub fn answers_without_backend(&self) -> bool {
        self.config
            .redirect
            .is_some_and(RedirectPolicy::answers_without_backend)
    }
}

/// One backend instance: an address (IP or hostname), the port it listens
/// on, and an optional load-balancing weight (defaults to 100). Two backends
/// are equal by what they serve: their `share`, how their weight was worked
/// out, does not count.
#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct Backend {
    pub address: String,
    pub port: u16,
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Header edits for the requests sent to this backend and the responses
    /// it gives, on top of the route's: Gateway API's backendRef filters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<HeaderConfig>,
    /// The weight its labels declared, which `weight` is worked out from
    /// once the replicas of its route are known: see
    /// [`split_service_weights`]. Labels only.
    #[serde(skip)]
    pub share: Option<Share>,
}

/// The weight a backend's labels declared.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Share {
    /// The workload it is a replica of when the weight is that workload's
    /// as a whole (`serviceWeight`): shared by its replicas. `None` for a
    /// weight of its own.
    pub workload: Option<String>,
    pub weight: u32,
}

/// The weights of `backends`, from what their labels declared: a backend's
/// own weight as it is, a workload's (`serviceWeight`) shared by the
/// backends of that workload. A workload of `n` replicas and weight `w`
/// gives each `w × L / n`, `L` being the least common multiple of the
/// replica counts, so every workload's share is exact; a backend of its own
/// weight `w` gets `w × L`. The weights are scaled down, a backend keeping at
/// least 1, when they would pass what Sōzu takes. A weight of 0 stays 0: a
/// backup. Backends that declared nothing are left as they are.
pub fn split_service_weights(backends: &mut [Backend]) {
    if !backends
        .iter()
        .any(|b| b.share.as_ref().is_some_and(|s| s.workload.is_some()))
    {
        // Each weight is its own: as declared.
        for backend in backends.iter_mut() {
            if let Some(share) = &backend.share {
                backend.weight = share.weight;
            }
        }
        return;
    }
    let replicas = |workload: &str| {
        backends
            .iter()
            .filter(|b| {
                b.share
                    .as_ref()
                    .and_then(|s| s.workload.as_deref())
                    .is_some_and(|w| w == workload)
            })
            .count() as u128
    };
    let counts: Vec<u128> = backends
        .iter()
        .map(
            |b| match b.share.as_ref().and_then(|s| s.workload.as_deref()) {
                Some(workload) => replicas(workload),
                None => 1,
            },
        )
        .collect();
    /// Past it, the shares are scaled to it instead, exact to within one.
    const MAX_MULTIPLE: u128 = 1 << 20;
    // A backup's count changes nothing: it gets 0.
    let declared = |b: &Backend| b.share.as_ref().map_or(b.weight, |s| s.weight);
    let multiple = counts
        .iter()
        .zip(backends.iter())
        .filter(|(_, b)| declared(b) > 0)
        .map(|(n, _)| n)
        .try_fold(1u128, |l, &n| {
            let l = l / gcd(l, n) * n;
            (l <= MAX_MULTIPLE).then_some(l)
        })
        .unwrap_or(MAX_MULTIPLE);
    let mut weights: Vec<u128> = backends
        .iter()
        .zip(&counts)
        .map(|(b, &n)| {
            let declared = declared(b) as u128;
            if declared == 0 {
                0
            } else {
                (declared * multiple / n).max(1)
            }
        })
        .collect();
    let largest = weights.iter().copied().max().unwrap_or(0);
    let limit = i32::MAX as u128;
    if largest > limit {
        for w in weights.iter_mut().filter(|w| **w > 0) {
            *w = (*w * limit / largest).max(1);
        }
    }
    for (backend, weight) in backends.iter_mut().zip(weights) {
        backend.weight = weight as u32;
    }
}

fn gcd(a: u128, b: u128) -> u128 {
    if b == 0 { a } else { gcd(b, a % b) }
}

fn default_weight() -> u32 {
    100
}

impl Backend {
    pub fn new(address: impl Into<String>, port: u16) -> Self {
        Self {
            address: address.into(),
            port,
            weight: default_weight(),
            headers: Vec::new(),
            share: None,
        }
    }

    pub fn with_weight(mut self, weight: u32) -> Self {
        self.weight = weight;
        self
    }

    /// With the weight its labels declared, its own or `workload`'s.
    pub fn with_share(mut self, workload: Option<String>, weight: u32) -> Self {
        self.weight = weight;
        self.share = Some(Share { workload, weight });
        self
    }

    /// Whether it is `other`'s address and port, whatever their weights.
    pub fn same_address(&self, other: &Backend) -> bool {
        self.address == other.address && self.port == other.port
    }
}

impl PartialEq for Backend {
    fn eq(&self, other: &Self) -> bool {
        self.address == other.address
            && self.port == other.port
            && self.weight == other.weight
            && self.headers == other.headers
    }
}

impl Eq for Backend {}

impl std::hash::Hash for Backend {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.address.hash(state);
        self.port.hash(state);
        self.weight.hash(state);
        self.headers.hash(state);
    }
}

impl std::fmt::Display for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.address, self.port)
    }
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub enum Protocol {
    Http,
    Tcp,
    Udp,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Default)]
pub struct EntrypointConfig {
    pub hostnames: Vec<String>,
    pub path: Option<PathConfig>,
    pub tls: bool,
    pub strip_prefix: bool,
    #[serde(default)]
    pub add_prefix: Option<String>,
    #[serde(default)]
    pub https_redirect: bool,
    #[serde(default)]
    pub https_redirect_port: Option<u16>,
    /// Served over HTTPS alone: no frontend on the HTTP listener, not even a
    /// redirect. A Gateway route whose plain HTTP listener is on a port of its
    /// own is served over HTTPS this way.
    #[serde(default)]
    pub https_only: bool,
    #[serde(default)]
    pub redirect: Option<RedirectPolicy>,
    #[serde(default)]
    pub redirect_scheme: Option<RedirectScheme>,
    #[serde(default)]
    pub redirect_template: Option<String>,
    /// Host to write into a permanent redirect's `Location`, overriding the
    /// request host. Maps to Sōzu's `rewrite_host`. A literal value (no
    /// `$HOST[n]` / `$PATH[n]` capture) is a fixed authority.
    #[serde(default)]
    pub rewrite_host: Option<String>,
    /// Path to write into a permanent redirect's `Location`, overriding the
    /// request path. Maps to Sōzu's `rewrite_path`, same template grammar.
    #[serde(default)]
    pub rewrite_path: Option<String>,
    /// Transparent URL rewrite applied to the forwarded request (Gateway API
    /// `urlRewrite` filter). Unlike `rewrite_host` / `rewrite_path` above —
    /// which only shape a permanent redirect's `Location` — this rewrites the
    /// request the backend receives, with no redirect to the client. When
    /// set, it takes precedence over `strip_prefix` / `add_prefix`. Maps onto
    /// Sōzu's native frontend `rewrite_path` / `rewrite_host`.
    #[serde(default)]
    pub rewrite: Option<UrlRewrite>,
    /// Port to write into a permanent redirect's `Location`. Maps to Sōzu's
    /// `rewrite_port`.
    #[serde(default)]
    pub rewrite_port: Option<u16>,
    #[serde(default)]
    pub www_authenticate: Option<String>,
    pub priority: i32,
    pub auth: Option<AuthConfig>,
    #[serde(default)]
    pub forward_auth: Option<ForwardAuthConfig>,
    #[serde(default)]
    pub headers: Vec<HeaderConfig>,
    #[serde(default)]
    pub backend_timeout: Option<u64>,
    /// Milliseconds the whole request may take, from its arrival to the end
    /// of the response: the client's body, every attempt, the response body.
    #[serde(default)]
    pub request_timeout: Option<u64>,
    /// Active HTTP health check. When set, the health checker issues a
    /// `GET <path>` against each backend and judges health on the status code
    /// instead of a bare TCP connect. `None` (default) keeps the TCP probe.
    #[serde(default)]
    pub health_check: Option<HealthCheckConfig>,
    /// Retry a failed forward to the backend (connection error or timeout)
    /// up to N attempts. `None` (default) disables retries.
    #[serde(default)]
    pub retry: Option<RetryConfig>,
    /// Per-route circuit breaker. When set, a backend that fails too often is
    /// short-circuited with `503` until it recovers. `None` (default) disables.
    #[serde(default)]
    pub circuit_breaker: Option<CircuitBreakerConfig>,
    /// Replaces the error responses of the route (the backend's, or the
    /// middleware's when it cannot reach it) with a page of its own, like
    /// Traefik's `errors` middleware. `None` (default) passes them through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<BackendErrorsConfig>,
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    /// Maximum number of concurrent in-flight requests per client IP for this
    /// route. When the limit is reached, further requests from that IP are
    /// rejected with `503 Service Unavailable` until an in-flight request
    /// completes. `None` (default) disables the limiter.
    #[serde(default)]
    pub in_flight_req: Option<u64>,
    /// Load-balancing algorithm across this entrypoint's backends. Defaults to
    /// round-robin. Maps to Sōzu's `LoadBalancingAlgorithms`.
    #[serde(default)]
    pub load_balancer: LoadBalancer,
    #[serde(default)]
    pub sticky_session: bool,
    #[serde(default)]
    pub compress: bool,
    /// Speak HTTP/2 in cleartext with prior knowledge (h2c) to the backends,
    /// as gRPC servers expect, through the middleware too when the route
    /// goes through it.
    #[serde(default)]
    pub h2c_backends: bool,
    #[serde(default)]
    pub entrypoint: Option<String>,
    /// SNI hostname this TCP entrypoint matches, for TLS passthrough routing.
    /// The proxy reads the name from the ClientHello and picks a backend
    /// without terminating TLS. Accepts an exact host or a single leading
    /// `*.` wildcard label; kept separate from `hostnames` because that is an
    /// HTTP `Host` header match, a different layer with different semantics.
    /// `None` keeps the listener's legacy catch-all behaviour.
    #[serde(default)]
    pub sni: Option<String>,
    /// Terminate TLS on this TCP entrypoint, routed by its `sni`: the
    /// handshake completes on Sōzune, with the certificate the HTTPS worker
    /// holds for the name, and the backends get the plaintext.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub terminate_tls: bool,
    /// HTTP methods this entrypoint matches. Empty means any method.
    /// Methods are uppercased and validated against the standard verbs
    /// (GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS, CONNECT, TRACE).
    #[serde(default)]
    pub methods: Vec<String>,
    /// Per-entrypoint ACME settings. When `tls: true` and this is `None`,
    /// the legacy HTTP-01 fallback on `acme.challenge_port` is used.
    #[serde(default)]
    pub acme: Option<EntrypointAcmeConfig>,
    /// Names of WASM plugins (declared in `AppConfig.plugins`) to run as
    /// middleware on this entrypoint, in order.
    #[serde(default)]
    pub plugins: Vec<String>,
    /// Per-route configuration for the plugins listed in `plugins`, keyed by
    /// plugin name. Each value is a JSON object merged on top of the plugin's
    /// global `config` (from `AppConfig.plugins[name].config`) before being
    /// handed to the guest, so the same plugin can be configured differently
    /// per entrypoint (e.g. an Umami `websiteId` or a CrowdSec `lapi_key`).
    /// Built from `plugins.<name>.<key>=<value>` labels. A `BTreeMap` keeps the
    /// ordering deterministic so `PartialEq` (and thus the reload diff) is stable.
    #[serde(default)]
    pub plugin_config: BTreeMap<String, serde_json::Value>,
    /// Cluster-scoped custom HTTP answer templates, keyed by status code.
    /// Values may be inline bodies or `file://<path>` references when set
    /// from static YAML; when populated from provider labels, `file://` is
    /// refused and dropped via `error_pages::sanitize_provider_error_pages`.
    /// Overrides the listener-level defaults for this entrypoint only.
    #[serde(default)]
    pub error_pages: BTreeMap<String, String>,
    /// IP allow-list — list of IPs / CIDR ranges (IPv4 or IPv6). When
    /// non-empty, a request whose resolved client IP matches none of the
    /// entries is rejected with `403 Forbidden` before reaching auth,
    /// rate-limit, or the backend. Empty (default) disables the filter.
    /// See `ProxyConfig::trusted_proxies` for how the client IP is resolved.
    #[serde(default)]
    pub ip_allow_list: Vec<String>,
    /// Request header match conditions. When non-empty, a request is served by
    /// this entrypoint only if every listed header is present with the given
    /// value. Sōzu routes on host/path/method only, so this is enforced by a
    /// middleware that returns `404` when a condition fails.
    #[serde(default)]
    pub match_headers: Vec<MatchCondition>,
    /// Query-parameter match conditions. Same semantics as `match_headers`,
    /// against the request's query string.
    #[serde(default)]
    pub match_query: Vec<MatchCondition>,
    /// Client-IP route matcher — list of IPs / CIDR ranges (IPv4 or IPv6).
    /// When non-empty, this entrypoint serves a request only if its resolved
    /// client IP matches one of the entries; otherwise the request is rejected
    /// with `404 Not Found`, as if the route didn't match. This is a *routing*
    /// matcher (distinct from `ip_allow_list`, which is an access filter that
    /// returns `403`). The client IP is resolved exactly like the allow-list —
    /// see `ProxyConfig::trusted_proxies`.
    #[serde(default)]
    pub match_client_ip: Vec<String>,
    /// The route answers every request itself, whatever its backends, for
    /// the reason given.
    #[serde(default)]
    pub answer: Option<FixedAnswer>,
    /// Each request the route serves is copied to these too, their answers
    /// ignored.
    #[serde(default)]
    pub mirrors: Vec<Mirror>,
    /// A route serving nothing itself: its backends get a copy of each request
    /// of the route of this name, from the same provider.
    #[serde(default)]
    pub mirror_of: Option<String>,
    /// Shares of the route's requests answered with an error instead of
    /// being forwarded, as Gateway API asks for the backendRefs that cannot
    /// take them.
    #[serde(default)]
    pub failing_shares: Option<FailingShares>,
    /// Which other origins browsers let read the route's responses: Sōzune
    /// answers their preflight requests and marks the responses they get.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cors: Option<CorsConfig>,
    /// Translate the gRPC-Web calls of browsers into gRPC to the backends,
    /// and their answers back (Traefik's `grpcWeb`). Reached over h2c.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_web: Option<GrpcWebConfig>,
    /// Read the request, the response, or both, whole before passing them
    /// on, within a size (Traefik's `buffering`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffering: Option<BufferingConfig>,
    /// Path the backend receives instead of the request's, the query kept
    /// (Traefik's `replacePath`). Applied by the middleware, after Sōzu's
    /// `strip_prefix` / `add_prefix`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_path: Option<String>,
    /// Rewrite of the path the backend receives, when the regex matches it
    /// (Traefik's `replacePathRegex`). Applied after `replace_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_path_regex: Option<RegexReplacement>,
    /// Redirect of the requests whose URL matches the regex, to that URL
    /// rewritten (Traefik's `redirectRegex`). Others go on to the backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_regex: Option<RedirectRegex>,
    /// The header conditions of the routes this one outranks on its listener
    /// and could share a request with. Never configured: the proxy derives it
    /// from the whole route table before applying it.
    #[serde(skip)]
    pub outranked_headers: Vec<OutrankedHeaders>,
}

/// One set of header conditions of the routes a route outranks, with the
/// hostnames of those routes.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct OutrankedHeaders {
    pub conditions: Vec<MatchCondition>,
    pub hostnames: Vec<String>,
}

/// A route's buffering: what it reads whole before passing it on.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Default)]
pub struct BufferingConfig {
    /// The request body is read whole before the backend gets it, up to
    /// this many bytes: a larger one is answered `413`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_request_body_bytes: Option<u64>,
    /// The response body is read whole before the client gets it, up to
    /// this many bytes: a larger one is answered `500`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_response_body_bytes: Option<u64>,
}

/// A route's gRPC-Web translation.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Default)]
pub struct GrpcWebConfig {
    /// The origins whose pages may call the route (`*` for any): their
    /// preflight requests are answered, with the headers gRPC-Web needs.
    /// None: only pages of the route's own origin.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_origins: Vec<String>,
}

/// A route's CORS policy, as a Gateway API `CORS` filter states it.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Default)]
pub struct CorsConfig {
    /// `scheme://host[:port]` origins, `*` for any; a host may start with
    /// `*.`, matching any name below it.
    #[serde(default)]
    pub allow_origins: Vec<String>,
    /// Methods a cross-origin request may use, `*` for any.
    #[serde(default)]
    pub allow_methods: Vec<String>,
    /// Request headers a cross-origin request may send, `*` for any.
    #[serde(default)]
    pub allow_headers: Vec<String>,
    /// Response headers the page may read beyond the safelisted ones.
    #[serde(default)]
    pub expose_headers: Vec<String>,
    /// Whether the request may carry cookies or credentials.
    #[serde(default)]
    pub allow_credentials: bool,
    /// Seconds a browser may cache a preflight answer; 5 when unset.
    #[serde(default)]
    pub max_age: Option<u32>,
}

/// How a route's requests split between its backends and errors, by the
/// weights of the references each part stands for.
#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailingShares {
    /// The weight of the references whose pods are the route's backends.
    pub forwarded: u32,
    /// The weight of the references Sōzune cannot use: answered `500`.
    pub invalid: u32,
    /// The weight of the references with no ready pod: answered `503`.
    pub unavailable: u32,
}

/// Where a route's requests are copied to: one of `backends`, picked by
/// weight, gets each of them, or the share `fraction` says.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Default)]
pub struct Mirror {
    /// What the mirror is called in metrics and logs; unique among the
    /// route's mirrors. Unnamed mirrors are counted together, as
    /// [`UNNAMED_MIRROR`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub backends: Vec<Backend>,
    /// The share of the requests copied; all of them when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fraction: Option<MirrorFraction>,
    /// Only requests with one of these methods are copied; all of them when
    /// `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
}

/// The name unnamed mirrors are counted under, which no mirror may take.
pub const UNNAMED_MIRROR: &str = "unnamed";

/// The HTTP methods a route or a mirror can be limited to.
pub const HTTP_METHODS: &[&str] = &[
    "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE",
];

impl Mirror {
    /// What the mirror is called in metrics and logs.
    pub fn label(&self) -> &str {
        self.name.as_deref().unwrap_or(UNNAMED_MIRROR)
    }

    /// Why the mirror cannot be served, if it cannot. Served anyway, it would
    /// copy requests its configuration does not ask for.
    pub fn problem(&self) -> Option<String> {
        if self.name.as_deref() == Some(UNNAMED_MIRROR) {
            return Some(format!("the name `{UNNAMED_MIRROR}` is reserved"));
        }
        if self
            .name
            .as_deref()
            .is_some_and(|name| name.trim().is_empty())
        {
            return Some("the name is empty".to_string());
        }
        if let Some(fraction) = self.fraction {
            if fraction.denominator == 0 {
                return Some("the fraction's denominator is 0".to_string());
            }
            if fraction.numerator > fraction.denominator {
                return Some(format!(
                    "the fraction {}/{} is above 1",
                    fraction.numerator, fraction.denominator
                ));
            }
        }
        if let Some(methods) = &self.methods {
            if methods.is_empty() {
                return Some("the method list is empty, so nothing would be copied".to_string());
            }
            if let Some(unknown) = methods.iter().find(|m| {
                !HTTP_METHODS
                    .iter()
                    .any(|k| k.eq_ignore_ascii_case(m.trim()))
            }) {
                return Some(format!("`{unknown}` is not an HTTP method"));
            }
        }
        None
    }
}

/// The mirrors of a route that can be served, and each one that cannot with
/// why: a mirror refused leaves the route and its other mirrors serving.
/// Of two mirrors with the same name, the first is kept.
pub fn split_mirrors(mirrors: &[Mirror]) -> (Vec<&Mirror>, Vec<(&Mirror, String)>) {
    let mut kept: Vec<&Mirror> = Vec::new();
    let mut refused = Vec::new();
    for mirror in mirrors {
        let problem = mirror.problem().or_else(|| {
            let name = mirror.name.as_deref()?;
            kept.iter()
                .any(|k| k.name.as_deref() == Some(name))
                .then(|| format!("another mirror of the route is named `{name}`"))
        });
        match problem {
            Some(problem) => refused.push((mirror, problem)),
            None => kept.push(mirror),
        }
    }
    (kept, refused)
}

/// `numerator` requests out of every `denominator`.
#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct MirrorFraction {
    pub numerator: u32,
    pub denominator: u32,
}

/// One key/value match condition used by header and query matching. An empty
/// `value` matches on key presence alone.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct MatchCondition {
    pub key: String,
    #[serde(default)]
    pub value: String,
    /// `value` is a regular expression the whole value must match, not the
    /// value itself.
    #[serde(default)]
    pub regex: bool,
}

impl MatchCondition {
    /// Whether the condition can be served: one that is not a regex, or
    /// whose regex [`anchored_regex`] compiles.
    pub fn regex_compiles(&self) -> bool {
        !self.regex || anchored_regex(&self.value).is_some()
    }
}

/// `pattern` compiled to match a whole value, as header and query regex
/// conditions do. `None` when it does not compile as written, even if it
/// would wrapped: `a)|(?:b` becomes `^(?:a)|(?:b)$`, which takes any value
/// starting with `a`.
pub fn anchored_regex(pattern: &str) -> Option<regex::Regex> {
    regex::Regex::new(pattern).ok()?;
    // Anchored before compiling, not by checking the match's span: a
    // trailing `(?x)` comment would otherwise swallow the anchors.
    regex::Regex::new(&format!("^(?:{pattern})$")).ok()
}

impl EntrypointConfig {
    /// The status of a redirect the middleware answers instead of Sōzu: one
    /// Sōzu has no status for, or one to a fixed path, which Sōzu would send
    /// without the request's query.
    pub fn middleware_redirect_status(&self) -> Option<u16> {
        let fixed_path = self
            .rewrite_path
            .as_deref()
            .is_some_and(fixed_redirect_path);
        match self.redirect? {
            RedirectPolicy::SeeOther => Some(303),
            RedirectPolicy::TemporaryRedirect => Some(307),
            RedirectPolicy::Permanent if fixed_path => Some(301),
            RedirectPolicy::Found if fixed_path => Some(302),
            RedirectPolicy::PermanentRedirect if fixed_path => Some(308),
            _ => None,
        }
    }

    /// The first header or query regex condition that cannot be served: one
    /// naming no key, or whose regex does not compile.
    pub fn invalid_match_regex(&self) -> Option<&MatchCondition> {
        self.match_headers
            .iter()
            .chain(&self.match_query)
            .find(|c| c.regex && (c.key.is_empty() || !c.regex_compiles()))
    }

    /// The first basic-auth user whose hash Sōzu cannot read. Such a user is
    /// never authenticated, so the route stays closed: worth a warning, not
    /// a refusal.
    pub fn unrecognized_basic_auth_user(&self) -> Option<&BasicAuthUser> {
        self.auth
            .as_ref()?
            .basic
            .as_ref()?
            .iter()
            .find(|u| !u.hash_is_recognized())
    }
}

/// Why a route answers every request itself.
#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FixedAnswer {
    /// It declares backends none of which could be resolved (a kind Sōzune
    /// cannot serve, a reference not permitted, a Service that does not
    /// exist): `500`.
    InvalidBackends,
    /// The request's host belongs to a more specific listener of its
    /// Gateway, which this route is not attached to: `404`, as no route of
    /// that listener served it.
    OtherListener,
}

/// Load-balancing algorithm across an entrypoint's backends. Mirrors the
/// algorithms Sōzu's worker supports; `RoundRobin` is the default.
#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalancer {
    /// Cycle through backends in order (default).
    #[default]
    RoundRobin,
    /// Pick a backend at random.
    Random,
    /// Power-of-two-choices: sample two backends, pick the less loaded.
    PowerOfTwo,
    /// Send to the backend with the fewest active connections.
    LeastConnections,
    /// Highest-Random-Weight (rendezvous) hashing on the flow key. Flow-affine
    /// and stable under backend churn — the recommended choice for UDP.
    Hrw,
    /// Maglev consistent hashing: an O(1) lookup table, flow-affine, suited to
    /// large backend sets.
    Maglev,
}

/// Accepted HTTP statuses, parsed once when loading the check into inclusive
/// ranges. The configured form is kept so the API returns what was written:
/// a single code as an integer (`200`), anything else as its list (`"2xx,401"`).
#[derive(Debug, Clone, PartialEq)]
pub struct HealthStatuses {
    ranges: Vec<std::ops::RangeInclusive<u16>>,
    source: String,
}

impl HealthStatuses {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let items: Vec<&str> = raw.split(',').map(str::trim).collect();
        let ranges = items
            .iter()
            .map(|item| {
                let range = sozu_command_lib::config::parse_http_status_range(item)?;
                // Sōzu validates both bounds against 100..=599.
                Ok(range.start as u16..=range.end as u16)
            })
            .collect::<Result<_, &'static str>>()?;
        Ok(Self {
            ranges,
            source: items.join(","),
        })
    }

    pub fn accepts(&self, code: u16) -> bool {
        self.ranges.iter().any(|range| range.contains(&code))
    }

    /// The statuses as configured (`200`, `2xx,401`), for messages.
    pub fn as_written(&self) -> &str {
        &self.source
    }

    pub fn ranges(&self) -> Vec<String> {
        self.ranges
            .iter()
            .map(|r| format!("{}-{}", r.start(), r.end()))
            .collect()
    }
}

impl Serialize for HealthStatuses {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.source.parse::<u16>() {
            Ok(code) => serializer.serialize_u16(code),
            Err(_) => serializer.serialize_str(&self.source),
        }
    }
}

fn deserialize_health_status<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<HealthStatuses>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Input {
        Code(i64),
        List(String),
        Ranges(Vec<String>),
    }
    let raw = match Option::<Input>::deserialize(deserializer)? {
        None => return Ok(None),
        Some(Input::Code(code)) => code.to_string(),
        Some(Input::List(list)) => list,
        Some(Input::Ranges(ranges)) => ranges.join(","),
    };
    HealthStatuses::parse(&raw).map(Some).map_err(|error| {
        serde::de::Error::custom(format!("invalid health_check.status {raw:?}: {error}"))
    })
}

/// Health-check parameters for an entrypoint's backends.
///
/// With a `path`, the health checker sends `GET <path>` to each backend (over
/// plain HTTP) and considers it healthy when the response status is accepted:
/// any configured range or, by default, any `2xx`/`3xx`.
/// Without a path, it checks that the
/// backend accepts a TCP connection. With `grpc`, it calls the gRPC health
/// service instead.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct HealthCheckConfig {
    /// Request path, e.g. `/health`, of the HTTP probe. `None` probes with a
    /// TCP connect.
    #[serde(default)]
    pub path: Option<String>,
    /// Accepted HTTP statuses. `None` accepts any 2xx/3xx.
    #[serde(default, deserialize_with = "deserialize_health_status")]
    pub status: Option<HealthStatuses>,
    /// Per-check timeout in milliseconds. `None` falls back to the checker's
    /// default (5s). Lets a deliberately slow `/health` endpoint avoid being
    /// marked down at the default cutoff.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Milliseconds between two probes of a backend. `None` is the checker's
    /// default (10s).
    #[serde(default)]
    pub interval_ms: Option<u64>,
    /// Port the probe dials instead of the backend's, e.g. an admin port that
    /// serves `/health`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Request headers of the HTTP probe, e.g. `Authorization`. Their values
    /// are masked in the API.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Consecutive failed probes before the backend is unhealthy. `None` is 1.
    #[serde(default)]
    pub unhealthy_threshold: Option<u32>,
    /// Consecutive successful probes before an unhealthy backend is healthy
    /// again. `None` is 1.
    #[serde(default)]
    pub healthy_threshold: Option<u32>,
    /// Probe with the gRPC health protocol (`grpc.health.v1.Health/Check`,
    /// over h2c) instead of an HTTP `GET`: `path` and `status` do not apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc: Option<GrpcHealthCheck>,
}

/// The gRPC health check of a route's backends.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Default)]
pub struct GrpcHealthCheck {
    /// The service whose health is asked. Empty asks for the server's
    /// overall health.
    #[serde(default)]
    pub service: String,
}

/// Retry policy for forwarding a request to a backend.
///
/// Retries cover **connection-level failures and timeouts** — the backend
/// never produced a response. A response that arrives is *not* retried unless
/// its status is one of `codes`: the backend acted on the request, so a blind
/// replay could double a side effect. Without `codes`, this matches Traefik's
/// default retry semantics.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Default)]
pub struct RetryConfig {
    /// Total number of attempts (the first try plus retries). `2` means one
    /// retry. Values `<= 1` are treated as "no retry" by the parser.
    pub attempts: u32,
    /// Response statuses retried as if the backend gave no response. The
    /// last attempt's response is returned whatever its status.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub codes: Vec<u16>,
    /// Milliseconds waited before each retry. None: retries go back-to-back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff_ms: Option<u64>,
}

/// Per-route circuit-breaker tunables. The breaker trips when the recent
/// failure ratio (responses `>= 500` or transport errors) reaches `threshold`
/// over a window of at least `min_requests`, stays open for `cooldown_secs`,
/// then half-opens to probe recovery. Mirrors Traefik's defaults (50% / 10s).
#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq)]
pub struct CircuitBreakerConfig {
    /// Failure ratio in `(0.0, 1.0]` that trips the breaker.
    pub threshold: f64,
    /// Minimum recent observations before the ratio is evaluated.
    pub min_requests: u32,
    /// Seconds the breaker stays open before probing again.
    pub cooldown_secs: u64,
}

/// The error responses a route replaces, and what with: the page fetched
/// from `url` when set, else `page`. Configured by `errors.*` labels or the
/// `errors` map of an entrypoint.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Default)]
pub struct BackendErrorsConfig {
    /// The error statuses replaced, each a code (`404`) or an inclusive range
    /// (`500-599`), from `400` to `599`.
    pub status: Vec<String>,
    /// The body served instead. Inline, or a `file://` path in static config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
    /// Where the page is fetched from, with `{status}` replaced by the status
    /// and `{url}` by the request's path and query. `page`, when set, is
    /// served when the fetch fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl BackendErrorsConfig {
    /// `status` as inclusive ranges. Errs on the first entry that is not an
    /// error status (`400` to `599`) or a range of them.
    pub fn status_ranges(&self) -> Result<Vec<std::ops::RangeInclusive<u16>>, String> {
        self.status
            .iter()
            .flat_map(|entry| entry.split(','))
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                let code = |s: &str| {
                    s.trim()
                        .parse::<u16>()
                        .ok()
                        .filter(|c| (400..=599).contains(c))
                        .ok_or_else(|| {
                            format!(
                                "'{entry}' is not an error status (400 to 599) or a range of them"
                            )
                        })
                };
                match entry.split_once('-') {
                    Some((from, to)) => {
                        let (from, to) = (code(from)?, code(to)?);
                        if from > to {
                            return Err(format!("'{entry}' ends before it starts"));
                        }
                        Ok(from..=to)
                    }
                    None => code(entry).map(|c| c..=c),
                }
            })
            .collect()
    }
}

/// Selects which ACME resolver (from `acme.resolvers`) issues certs for this
/// entrypoint. Wildcard hostnames require a `dns-01` resolver.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct EntrypointAcmeConfig {
    pub resolver: String,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Eq, Hash)]
pub struct HeaderConfig {
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub direction: HeaderDirection,
    /// Add the value next to any header of the same name instead of
    /// replacing it.
    #[serde(default)]
    pub append: bool,
}

#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum HeaderDirection {
    #[default]
    Request,
    Response,
    Both,
}

#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum RedirectPolicy {
    Forward,
    Permanent,
    /// A temporary redirect, answered `302`.
    Found,
    /// A redirect to fetch with `GET`, answered `303` by the middleware.
    SeeOther,
    /// A temporary redirect keeping the method, answered `307` by the
    /// middleware.
    TemporaryRedirect,
    /// A permanent redirect keeping the method, answered `308`.
    PermanentRedirect,
    Unauthorized,
    /// Close the connection without answering, like nginx's 444.
    Close,
}

impl RedirectPolicy {
    /// Whether a route with this policy answers every request itself, and so
    /// needs no backend.
    pub fn answers_without_backend(self) -> bool {
        matches!(
            self,
            Self::Permanent
                | Self::Found
                | Self::SeeOther
                | Self::TemporaryRedirect
                | Self::PermanentRedirect
                | Self::Unauthorized
                | Self::Close
        )
    }
}

/// Whether a redirect's `rewrite_path` carries nothing of the request's: no
/// query of its own, no capture of its path or host. Sōzu then builds the
/// `Location` without the request's query, which the middleware keeps.
pub fn fixed_redirect_path(path: &str) -> bool {
    !path.contains('?') && !path.contains("$PATH[") && !path.contains("$HOST[")
}

#[derive(Deserialize, Serialize, Debug, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum RedirectScheme {
    UseSame,
    UseHttp,
    UseHttps,
}

/// A regex and what replaces its matches, `$1` / `${name}` standing for its
/// groups.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct RegexReplacement {
    pub regex: String,
    pub replacement: String,
}

/// Whether `path` can replace a request's path: it starts with `/` and holds
/// no query, fragment, space or control character.
pub fn valid_replace_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains(['?', '#'])
        && path.parse::<axum::http::uri::PathAndQuery>().is_ok()
}

/// A redirect of the requests whose URL (`scheme://host/path?query`) matches
/// `regex`, to the URL with its matches replaced by `replacement`.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct RedirectRegex {
    pub regex: String,
    pub replacement: String,
    /// `301` / `308` instead of `302` / `307`.
    #[serde(default)]
    pub permanent: bool,
}

/// Transparent URL rewrite, mapped from the Gateway API `urlRewrite` filter.
/// Either field (or both) may be set; an all-`None` value is a no-op.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct UrlRewrite {
    /// Path rewrite — full-path replacement or prefix replacement.
    #[serde(default)]
    pub path: Option<PathRewrite>,
    /// Replacement value for the request's `Host` header (literal authority).
    #[serde(default)]
    pub hostname: Option<String>,
}

/// How the request path is rewritten before it reaches the backend.
///
/// - `ReplaceFullPath(new)` — the whole path becomes `new`, regardless of the
///   request's trailing segments.
/// - `ReplacePrefixMatch(new)` — the route's matched prefix is swapped for
///   `new`, keeping any trailing segments (`/api/users` with `from=/api`,
///   `new=/v2` → `/v2/users`). The matched (old) prefix comes from the
///   entrypoint's `path` at build time; this carries only the replacement.
#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "snake_case", tag = "type", content = "value")]
pub enum PathRewrite {
    ReplaceFullPath(String),
    ReplacePrefixMatch(String),
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct RateLimitConfig {
    pub average: u64,
    pub burst: u64,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct PathConfig {
    pub rule_type: PathRuleType,
    pub value: String,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub enum PathRuleType {
    Prefix,
    Regex,
    Exact,
    /// A regular expression matched against the whole path, without the
    /// query: a Gateway API `RegularExpression` path match.
    RegexPath,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct AuthConfig {
    pub basic: Option<Vec<BasicAuthUser>>,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BasicAuthUser {
    pub username: String,
    pub password_hash: String,
}

impl BasicAuthUser {
    /// Whether the hash is one of the two forms Sōzu verifies: the lowercase
    /// hex SHA-256 of the password, or a salted `$hmac-sha256$<salt>$<mac>`.
    pub fn hash_is_recognized(&self) -> bool {
        parse_authorized_hash(&format!("{}:{}", self.username, self.password_hash)).is_some()
    }
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct ForwardAuthConfig {
    pub address: String,
    #[serde(default)]
    pub response_headers: Vec<String>,
    #[serde(default)]
    pub trust_forward_header: bool,
}

/// What a hostname taking any number of leading labels starts with, the
/// suffix following: a regex label, as Sōzu's `*.` takes exactly one.
pub const ANY_LABELS_PREFIX: &str = "/.+/.";

/// `hostname` with a leading `*.` taking one or more labels, as a Gateway API
/// wildcard does: `*.example.com` matches `a.b.example.com` too.
pub fn any_labels_wildcard(hostname: &str) -> String {
    match hostname.strip_prefix("*.") {
        Some(suffix) => format!("{ANY_LABELS_PREFIX}{suffix}"),
        None => hostname.to_string(),
    }
}

/// Why an SNI pattern cannot be used for routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniRejection {
    /// Non-ASCII: it could never match the A-label seen on the wire.
    NonAscii,
    /// A wildcard beyond a single leading `*.` label.
    BadWildcard,
    /// Contains `/`, which is not valid in a hostname — and which Sōzu's
    /// pattern trie would read as a regex segment, silently widening routing.
    Slash,
    /// An empty label: a leading, trailing, or doubled dot.
    EmptyLabel,
}

/// Validate an SNI routing pattern, returning it normalised (lowercased).
///
/// Mirrors Sōzu's `validate_sni_pattern`. Kept here rather than calling Sōzu's
/// so both entry points — Docker labels and Gateway API TLSRoutes — reject a
/// bad pattern where the operator can see it. Sōzu refuses one over the command
/// socket, where the error surfaces only at `debug!` and the route silently
/// never matches.
pub fn validate_sni(raw: &str) -> Result<String, SniRejection> {
    if !raw.is_ascii() {
        return Err(SniRejection::NonAscii);
    }
    let remainder = raw.strip_prefix("*.").unwrap_or(raw);
    if remainder.is_empty() || remainder.contains('*') {
        return Err(SniRejection::BadWildcard);
    }
    if remainder.contains('/') {
        return Err(SniRejection::Slash);
    }
    if remainder.split('.').any(|label| label.is_empty()) {
        return Err(SniRejection::EmptyLabel);
    }
    Ok(raw.to_ascii_lowercase())
}

#[cfg(test)]
mod health_status_tests {
    use super::*;

    #[test]
    fn yaml_status_accepts_codes_and_lists_and_round_trips_in_its_written_form() {
        for (raw, expected) in [
            ("204", serde_json::json!(204)),
            ("'204'", serde_json::json!(204)),
            ("'2xx, 401,500-503'", serde_json::json!("2xx,401,500-503")),
            ("any", serde_json::json!("any")),
            ("['2xx', '401']", serde_json::json!("2xx,401")),
        ] {
            let check: HealthCheckConfig =
                serde_yaml::from_str(&format!("path: /health\nstatus: {raw}")).unwrap();
            let json = serde_json::to_value(&check).unwrap();
            assert_eq!(json["status"], expected);
            assert_eq!(
                serde_json::from_value::<HealthCheckConfig>(json).unwrap(),
                check
            );
        }
    }

    #[test]
    fn invalid_yaml_status_is_rejected() {
        for raw in ["'401,600'", "999", "'6xx'", "''", "'2xx,'"] {
            assert!(
                serde_yaml::from_str::<HealthCheckConfig>(&format!("status: {raw}")).is_err(),
                "{raw} should be rejected"
            );
        }
    }

    #[test]
    fn status_ranges_are_parsed_from_every_form() {
        let check: HealthCheckConfig = serde_yaml::from_str("status: '2xx, 401'").unwrap();
        let status = check.status.unwrap();
        assert_eq!(status.ranges(), ["200-299", "401-401"]);
        assert_eq!(status.as_written(), "2xx,401");
    }
}

#[cfg(test)]
mod service_weight_tests {
    use super::*;

    /// A backend at `ip` declaring `weight`, its own or `workload`'s.
    fn declared(ip: &str, workload: Option<&str>, weight: u32) -> Backend {
        Backend::new(ip, 80).with_share(workload.map(str::to_string), weight)
    }

    fn weights(backends: &[Backend]) -> Vec<u32> {
        backends.iter().map(|b| b.weight).collect()
    }

    #[test]
    fn own_weights_stay_as_declared() {
        let mut backends = vec![declared("a", None, 90), declared("b", None, 10)];
        split_service_weights(&mut backends);
        assert_eq!(weights(&backends), [90, 10]);
    }

    /// Three stable replicas of weight 90 against one canary of 10: 90% /
    /// 10%, not 270 / 10.
    #[test]
    fn a_workload_weight_is_shared_by_its_replicas() {
        let mut backends = vec![
            declared("s1", Some("stable"), 90),
            declared("s2", Some("stable"), 90),
            declared("s3", Some("stable"), 90),
            declared("c1", Some("canary"), 10),
        ];
        split_service_weights(&mut backends);
        assert_eq!(weights(&backends), [90, 90, 90, 30]);
    }

    /// A backend of its own weight next to a workload: each counts as
    /// declared.
    #[test]
    fn own_and_workload_weights_mix() {
        let mut backends = vec![
            declared("a", None, 50),
            declared("w1", Some("w"), 100),
            declared("w2", Some("w"), 100),
        ];
        split_service_weights(&mut backends);
        let w = weights(&backends);
        // 50 against 100: the workload's replicas together weigh twice it.
        assert_eq!(w[1] + w[2], 2 * w[0]);
        assert_eq!(w[1], w[2]);
    }

    #[test]
    fn a_workload_of_weight_zero_is_a_backup() {
        let mut backends = vec![
            declared("a", Some("main"), 100),
            declared("b1", Some("spare"), 0),
            declared("b2", Some("spare"), 0),
        ];
        split_service_weights(&mut backends);
        assert_eq!(weights(&backends), [100, 0, 0]);
    }

    /// The weights are worked out from what was declared: again, or after
    /// a replica left, they are what they should be.
    #[test]
    fn splitting_again_gives_the_same_weights() {
        let mut backends = vec![
            declared("s1", Some("stable"), 90),
            declared("s2", Some("stable"), 90),
            declared("c1", Some("canary"), 10),
        ];
        split_service_weights(&mut backends);
        let first = weights(&backends);
        split_service_weights(&mut backends);
        assert_eq!(weights(&backends), first);
        backends.remove(1);
        split_service_weights(&mut backends);
        assert_eq!(weights(&backends), [90, 10]);
    }

    /// Weights past what Sōzu takes are scaled down, a backend keeping at
    /// least 1.
    #[test]
    fn large_weights_are_scaled_down() {
        let mut backends: Vec<Backend> = (0..7)
            .map(|i| declared(&format!("a{i}"), Some("a"), u32::MAX))
            .chain((0..5).map(|i| declared(&format!("b{i}"), Some("b"), 1)))
            .chain(std::iter::once(declared("c", None, 1)))
            .collect();
        split_service_weights(&mut backends);
        assert!(backends.iter().all(|b| b.weight >= 1));
        assert!(backends.iter().all(|b| b.weight <= i32::MAX as u32));
    }

    /// Backends with no declared weight (the API's, a provider's that has
    /// no labels) are left alone.
    #[test]
    fn backends_that_declared_nothing_are_left_alone() {
        let mut backends = vec![Backend::new("a", 80).with_weight(7)];
        split_service_weights(&mut backends);
        assert_eq!(weights(&backends), [7]);
    }

    #[test]
    fn the_share_does_not_count_in_equality() {
        assert_eq!(
            declared("a", Some("w"), 100),
            Backend::new("a", 80).with_weight(100)
        );
    }
}

#[cfg(test)]
mod basic_auth_tests {
    use super::*;

    fn with_users(hashes: &[&str]) -> EntrypointConfig {
        EntrypointConfig {
            auth: Some(AuthConfig {
                basic: Some(
                    hashes
                        .iter()
                        .enumerate()
                        .map(|(i, h)| BasicAuthUser {
                            username: format!("user{i}"),
                            password_hash: h.to_string(),
                        })
                        .collect(),
                ),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn both_hash_forms_are_recognized() {
        let config = with_users(&[
            "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b",
            "$hmac-sha256$000102030405060708090a0b0c0d0e0f$82982a66117194779530810abe4a7be385cb0f8c2e44eb4f39700f69846d2871",
        ]);
        assert!(config.unrecognized_basic_auth_user().is_none());
        assert!(
            EntrypointConfig::default()
                .unrecognized_basic_auth_user()
                .is_none()
        );
    }

    #[test]
    fn first_unrecognized_user_is_named() {
        let config = with_users(&[
            "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b",
            "$2y$10$abcdefghijklmnopqrstuv",
        ]);
        assert_eq!(
            config
                .unrecognized_basic_auth_user()
                .map(|u| u.username.as_str()),
            Some("user1")
        );
    }
}
