use crate::labels::Candidate;
use crate::model::Entrypoint;
use serde::{Serialize, Serializer};
use std::collections::HashMap;
use tracing::{debug, error, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warn,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticCode {
    // Errors — block routing
    E001Disabled,
    E002MissingHost,
    /// Reserved: documented in `sozune explain E003` but not yet emitted at
    /// runtime. Belongs to the Docker provider when `inspect_container`
    /// fails — surface that path before removing the variant.
    #[allow(dead_code)]
    E003InspectFailed,
    E004NoServices,
    /// Missing `entrypoint` reference on an L4 (TCP or UDP) service.
    E005MissingL4Entrypoint,
    /// Missing `port` on a UDP service. Unlike TCP/HTTP there is no sensible
    /// default for a datagram protocol, so the route is dropped rather than
    /// silently bound to the HTTP fallback port.
    E006MissingUdpPort,
    /// A `matchHeadersRegex` or `matchQueryRegex` label holds a regular
    /// expression that does not compile. The route is dropped rather than
    /// served without the condition, which would take more requests.
    E007InvalidMatchRegex,
    // Warnings — silent fallbacks today
    W001InvalidPort,
    W002InvalidPriority,
    W003InvalidTimeout,
    W004InvalidRateLimit,
    W005InvalidRedirectPolicy,
    W006InvalidRedirectScheme,
    W007MalformedBasicAuthEntry,
    W008BlockedHeader,
    W009NetworkNotFound,
    W010NoIpFellBackToLocalhost,
    W011EmptyBasicAuth,
    W012InvalidProtocol,
    W013UnknownLabel,
    W014InvalidMethod,
    W015AcmeWithoutTls,
    W016HttpsRedirectWithoutTls,
    W017RateLimitBurstBelowAverage,
    W018RouteCollision,
    W019InvalidForwardAuth,
    W020InvalidErrorPage,
    W021InvalidHealthCheck,
    W022InvalidLoadBalancer,
    W023InvalidRetry,
    W024InvalidCircuitBreaker,
    W025InvalidInFlightReq,
    /// A `plugins.<name>.<key>` label was malformed (missing sub-key or nested
    /// past the depth limit) or set on a TCP/UDP route where plugins don't run.
    W026InvalidPluginConfig,
    /// A `weight` label was not a valid non-negative integer; the backend keeps
    /// the default weight.
    W027InvalidWeight,
    /// An `sni` label was not a routable pattern (empty, non-ASCII, or a
    /// wildcard beyond a single leading `*.` label), or was set on a protocol
    /// that does not read the ClientHello. The route falls back to the
    /// listener's catch-all behaviour.
    W028InvalidSni,
    /// A TLS route names, in `acme.resolver`, a resolver that `acme.resolvers`
    /// does not declare. Every certificate order for its hostnames fails.
    W029UnknownAcmeResolver,
    /// A route's `backendTimeout` is `0` or longer than the listener's
    /// `proxy.timeouts.backend_idle` or `client_idle`: the listener cuts a
    /// request that waits that long first.
    W030BackendTimeoutBeyondListener,
    /// A `redirectHost` label is not a plain hostname, or the route's
    /// `redirect` is not `permanent`. The label is ignored.
    W031InvalidRedirectHost,
    /// A `replacePath` label is not a path, or the `replacePathRegex` labels
    /// are incomplete, their regex does not compile or their replacement is
    /// empty. The rewrite is ignored.
    W032InvalidReplacePath,
    /// The `redirectRegex` labels are incomplete, their regex does not
    /// compile or `permanent` is not a boolean. The redirect is ignored.
    W033InvalidRedirectRegex,
    /// An `errors.*` label set is unusable: `errors.status` missing or not
    /// error statuses, no page to serve, or a `file://` page. The route's
    /// errors are not replaced (or the file page is dropped).
    W034InvalidBackendErrors,
    /// A `scheme` label is neither `http` nor `h2c`. The backends are
    /// reached over HTTP/1.1.
    W035InvalidScheme,
    /// A CORS label is unusable: an origin that is not one, a `maxAge` or
    /// `allowCredentials` that does not parse, an origin regex, or a policy
    /// with no origin. That part, or the whole policy, is dropped.
    W036InvalidCors,
    /// A `buffering.*` label is unusable: a size that is not a positive
    /// number of bytes, or a Traefik option Sōzune has no use for. That
    /// option is dropped.
    W037InvalidBuffering,
    /// A route references a middleware no workload label nor static config
    /// defines, a chain refers back to itself, or a middleware sets an
    /// option that is no route option. That part is not applied.
    W038InvalidMiddleware,
    /// A mirror service's `mirrorFraction` or `mirrorMethods` label is
    /// unusable. The service mirrors nothing.
    W039InvalidMirror,
    // Info — surfaced only with --severity info
    I001PathDefaulted,
    I002PortDefaulted,
}

impl DiagnosticCode {
    pub fn as_str(self) -> &'static str {
        match self {
            DiagnosticCode::E001Disabled => "E001",
            DiagnosticCode::E002MissingHost => "E002",
            DiagnosticCode::E003InspectFailed => "E003",
            DiagnosticCode::E004NoServices => "E004",
            DiagnosticCode::E005MissingL4Entrypoint => "E005",
            DiagnosticCode::E006MissingUdpPort => "E006",
            DiagnosticCode::E007InvalidMatchRegex => "E007",
            DiagnosticCode::W001InvalidPort => "W001",
            DiagnosticCode::W002InvalidPriority => "W002",
            DiagnosticCode::W003InvalidTimeout => "W003",
            DiagnosticCode::W004InvalidRateLimit => "W004",
            DiagnosticCode::W005InvalidRedirectPolicy => "W005",
            DiagnosticCode::W006InvalidRedirectScheme => "W006",
            DiagnosticCode::W007MalformedBasicAuthEntry => "W007",
            DiagnosticCode::W008BlockedHeader => "W008",
            DiagnosticCode::W009NetworkNotFound => "W009",
            DiagnosticCode::W010NoIpFellBackToLocalhost => "W010",
            DiagnosticCode::W011EmptyBasicAuth => "W011",
            DiagnosticCode::W012InvalidProtocol => "W012",
            DiagnosticCode::W013UnknownLabel => "W013",
            DiagnosticCode::W014InvalidMethod => "W014",
            DiagnosticCode::W015AcmeWithoutTls => "W015",
            DiagnosticCode::W016HttpsRedirectWithoutTls => "W016",
            DiagnosticCode::W017RateLimitBurstBelowAverage => "W017",
            DiagnosticCode::W018RouteCollision => "W018",
            DiagnosticCode::W019InvalidForwardAuth => "W019",
            DiagnosticCode::W020InvalidErrorPage => "W020",
            DiagnosticCode::W021InvalidHealthCheck => "W021",
            DiagnosticCode::W022InvalidLoadBalancer => "W022",
            DiagnosticCode::W023InvalidRetry => "W023",
            DiagnosticCode::W024InvalidCircuitBreaker => "W024",
            DiagnosticCode::W025InvalidInFlightReq => "W025",
            DiagnosticCode::W026InvalidPluginConfig => "W026",
            DiagnosticCode::W027InvalidWeight => "W027",
            DiagnosticCode::W028InvalidSni => "W028",
            DiagnosticCode::W029UnknownAcmeResolver => "W029",
            DiagnosticCode::W030BackendTimeoutBeyondListener => "W030",
            DiagnosticCode::W031InvalidRedirectHost => "W031",
            DiagnosticCode::W032InvalidReplacePath => "W032",
            DiagnosticCode::W033InvalidRedirectRegex => "W033",
            DiagnosticCode::W034InvalidBackendErrors => "W034",
            DiagnosticCode::W035InvalidScheme => "W035",
            DiagnosticCode::W036InvalidCors => "W036",
            DiagnosticCode::W037InvalidBuffering => "W037",
            DiagnosticCode::W038InvalidMiddleware => "W038",
            DiagnosticCode::W039InvalidMirror => "W039",
            DiagnosticCode::I001PathDefaulted => "I001",
            DiagnosticCode::I002PortDefaulted => "I002",
        }
    }

    pub fn severity(self) -> Severity {
        match self.as_str().chars().next() {
            Some('E') => Severity::Error,
            Some('W') => Severity::Warn,
            _ => Severity::Info,
        }
    }

    /// Every diagnostic code, in declaration order. Keep in sync with the enum
    /// variants; used to assert exhaustive coverage (e.g. `sozune explain`).
    #[cfg(test)]
    pub fn all() -> &'static [DiagnosticCode] {
        &[
            DiagnosticCode::E001Disabled,
            DiagnosticCode::E002MissingHost,
            DiagnosticCode::E003InspectFailed,
            DiagnosticCode::E004NoServices,
            DiagnosticCode::E005MissingL4Entrypoint,
            DiagnosticCode::E006MissingUdpPort,
            DiagnosticCode::E007InvalidMatchRegex,
            DiagnosticCode::W001InvalidPort,
            DiagnosticCode::W002InvalidPriority,
            DiagnosticCode::W003InvalidTimeout,
            DiagnosticCode::W004InvalidRateLimit,
            DiagnosticCode::W005InvalidRedirectPolicy,
            DiagnosticCode::W006InvalidRedirectScheme,
            DiagnosticCode::W007MalformedBasicAuthEntry,
            DiagnosticCode::W008BlockedHeader,
            DiagnosticCode::W009NetworkNotFound,
            DiagnosticCode::W010NoIpFellBackToLocalhost,
            DiagnosticCode::W011EmptyBasicAuth,
            DiagnosticCode::W012InvalidProtocol,
            DiagnosticCode::W013UnknownLabel,
            DiagnosticCode::W014InvalidMethod,
            DiagnosticCode::W015AcmeWithoutTls,
            DiagnosticCode::W016HttpsRedirectWithoutTls,
            DiagnosticCode::W017RateLimitBurstBelowAverage,
            DiagnosticCode::W018RouteCollision,
            DiagnosticCode::W019InvalidForwardAuth,
            DiagnosticCode::W020InvalidErrorPage,
            DiagnosticCode::W021InvalidHealthCheck,
            DiagnosticCode::W022InvalidLoadBalancer,
            DiagnosticCode::W023InvalidRetry,
            DiagnosticCode::W024InvalidCircuitBreaker,
            DiagnosticCode::W025InvalidInFlightReq,
            DiagnosticCode::W026InvalidPluginConfig,
            DiagnosticCode::W027InvalidWeight,
            DiagnosticCode::W028InvalidSni,
            DiagnosticCode::W029UnknownAcmeResolver,
            DiagnosticCode::W030BackendTimeoutBeyondListener,
            DiagnosticCode::W031InvalidRedirectHost,
            DiagnosticCode::W032InvalidReplacePath,
            DiagnosticCode::W033InvalidRedirectRegex,
            DiagnosticCode::W034InvalidBackendErrors,
            DiagnosticCode::W035InvalidScheme,
            DiagnosticCode::W036InvalidCors,
            DiagnosticCode::W037InvalidBuffering,
            DiagnosticCode::W038InvalidMiddleware,
            DiagnosticCode::W039InvalidMirror,
            DiagnosticCode::I001PathDefaulted,
            DiagnosticCode::I002PortDefaulted,
        ]
    }
}

impl Serialize for DiagnosticCode {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Diagnostic {
    pub code: DiagnosticCode,
    pub label: Option<String>,
    pub value: Option<String>,
    pub message: String,
    pub hint: Option<String>,
}

impl Serialize for Diagnostic {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut len = 3; // code, severity, message
        if self.label.is_some() {
            len += 1;
        }
        if self.value.is_some() {
            len += 1;
        }
        if self.hint.is_some() {
            len += 1;
        }
        let mut m = s.serialize_map(Some(len))?;
        m.serialize_entry("code", self.code.as_str())?;
        m.serialize_entry("severity", &self.severity())?;
        m.serialize_entry("message", &self.message)?;
        if let Some(label) = &self.label {
            m.serialize_entry("label", label)?;
        }
        if let Some(value) = &self.value {
            m.serialize_entry("value", value)?;
        }
        if let Some(hint) = &self.hint {
            m.serialize_entry("hint", hint)?;
        }
        m.end()
    }
}

impl Diagnostic {
    pub fn new(code: DiagnosticCode, message: impl Into<String>) -> Self {
        Self {
            code,
            label: None,
            value: None,
            message: message.into(),
            hint: None,
        }
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    pub fn with_value(mut self, value: impl Into<String>) -> Self {
        self.value = Some(value.into());
        self
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn severity(&self) -> Severity {
        self.code.severity()
    }
}

#[derive(Debug, Default)]
pub struct ParseResult {
    pub entrypoints: HashMap<String, Entrypoint>,
    pub diagnostics: Vec<Diagnostic>,
}

impl ParseResult {
    /// Whether any diagnostic in this result is `Severity::Error`.
    /// Exercised by the parser tests; kept as part of the public API surface
    /// so test fixtures and external consumers can gate on parse errors
    /// without re-implementing the filter.
    #[allow(dead_code)]
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.severity() == Severity::Error)
    }
}

/// Emit each diagnostic at the appropriate tracing level so the runtime logs
/// match what `sozune validate` would report. Shared by every provider that
/// turns a `Candidate` into entrypoints — see `provider::{docker,swarm,nomad,kubernetes}`.
pub(crate) fn log_diagnostics(candidate: &Candidate, diagnostics: &[Diagnostic]) {
    for d in diagnostics {
        let target = format!("{}/{}", candidate.provider, candidate.display_name);
        match d.severity() {
            Severity::Error => error!(
                "[{}] {}: {} (label={})",
                target,
                d.code.as_str(),
                d.message,
                d.label.as_deref().unwrap_or("-")
            ),
            Severity::Warn => warn!(
                "[{}] {}: {} (label={}, value={:?})",
                target,
                d.code.as_str(),
                d.message,
                d.label.as_deref().unwrap_or("-"),
                d.value.as_deref().unwrap_or("")
            ),
            Severity::Info => debug!("[{}] {}: {}", target, d.code.as_str(), d.message),
        }
    }
}
