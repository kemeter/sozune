use std::collections::HashMap;

use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize, Debug, Clone, Default)]
pub struct AppConfig {
    pub providers: ProvidersConfig,
    pub api: ApiConfig,
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub acme: Option<AcmeConfig>,
    #[serde(default)]
    pub middleware: MiddlewareConfig,
    #[serde(default)]
    pub dashboard: DashboardConfig,
    /// Dedicated `/metrics` listener, independent of the API. Disabled by default.
    #[serde(default)]
    pub metrics: MetricsConfig,
    /// Logging output configuration (text vs JSON).
    #[serde(default)]
    pub log: LogConfig,
    /// Distributed tracing (OpenTelemetry OTLP export). Disabled by default.
    #[serde(default)]
    pub tracing: TracingConfig,
    /// WASM plugins declared by name. Each entry points at an http-wasm guest
    /// `.wasm`; entrypoints reference these by name to run them as middleware.
    #[serde(default)]
    pub plugins: HashMap<String, PluginConfig>,
    /// Named middlewares: route options under a name (route labels without
    /// their `sozune.<protocol>.<route>.` prefix), which the routes of every
    /// label provider reference with their `middlewares` label.
    #[serde(default, deserialize_with = "deserialize_middlewares")]
    pub middlewares: crate::labels::middlewares::Definitions,
}

/// A middleware option's value, as YAML writes it: a string, a number or a
/// boolean, kept as the label text it stands for.
#[derive(Deserialize)]
#[serde(untagged)]
enum OptionValue {
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
}

fn deserialize_middlewares<'de, D>(
    deserializer: D,
) -> Result<crate::labels::middlewares::Definitions, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw: BTreeMap<String, BTreeMap<String, OptionValue>> =
        Deserialize::deserialize(deserializer)?;
    Ok(raw
        .into_iter()
        .map(|(name, options)| {
            let options = options
                .into_iter()
                .map(|(option, value)| {
                    let value = match value {
                        OptionValue::Bool(b) => b.to_string(),
                        OptionValue::Int(i) => i.to_string(),
                        OptionValue::Float(f) => f.to_string(),
                        OptionValue::Text(t) => t,
                    };
                    (option, value)
                })
                .collect();
            (name, options)
        })
        .collect())
}

/// Distributed-tracing configuration. When `enabled`, every proxied request
/// opens an OpenTelemetry span, the incoming W3C `traceparent` is honoured as
/// the parent, an outgoing `traceparent` is injected toward the backend, and
/// spans are exported over OTLP to a collector (Jaeger, Tempo, Zipkin, …).
#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct TracingConfig {
    /// Master switch. Off by default — no spans, no exporter, zero overhead.
    #[serde(default)]
    pub enabled: bool,
    /// OTLP collector endpoint, e.g. `http://collector:4317` (gRPC) or
    /// `http://collector:4318` (HTTP). Unset, the local collector's port of
    /// the protocol; read it with `endpoint()`.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// `service.name` reported on every span.
    #[serde(default = "default_tracing_service_name")]
    pub service_name: String,
    /// Sampler. `parent_based_always_on` (default) follows the upstream
    /// decision and otherwise samples everything; `ratio:<0..1>` samples a
    /// fraction (still parent-based), e.g. `ratio:0.1`; `always_on` /
    /// `always_off` force the decision.
    #[serde(default = "default_tracing_sampler")]
    pub sampler: String,
    /// Transport, headers, TLS and resource attributes of the export.
    #[serde(flatten)]
    pub exporter: OtlpExporterConfig,
}

impl Default for TracingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: None,
            service_name: default_tracing_service_name(),
            sampler: default_tracing_sampler(),
            exporter: OtlpExporterConfig::default(),
        }
    }
}

/// How an OTLP export reaches its collector, shared by `tracing` and
/// `metrics.otlp`.
#[derive(Deserialize, Debug, Clone, PartialEq, Default)]
pub struct OtlpExporterConfig {
    /// `grpc` (default) or `http` (protobuf over HTTP).
    #[serde(default)]
    pub protocol: OtlpProtocol,
    /// Headers sent with every export, e.g. an API key for a hosted collector.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Attributes added to the resource next to `service.name`, e.g.
    /// `deployment.environment`.
    #[serde(default)]
    pub resource_attributes: BTreeMap<String, String>,
    /// TLS toward an `https://` endpoint.
    #[serde(default)]
    pub tls: ClientTlsFiles,
}

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum OtlpProtocol {
    #[default]
    Grpc,
    Http,
}

/// TLS toward a server Sōzune connects to (an OTLP collector, etcd). The
/// system and public roots are always trusted; `ca` adds one.
#[derive(Deserialize, Debug, Clone, PartialEq, Default)]
pub struct ClientTlsFiles {
    /// PEM file of the CA that signed the server's certificate.
    #[serde(default)]
    pub ca: Option<String>,
    /// PEM client certificate, for a server that requires mTLS. Needs `key`.
    #[serde(default)]
    pub cert: Option<String>,
    /// PEM private key of `cert`.
    #[serde(default)]
    pub key: Option<String>,
}

impl TracingConfig {
    /// The collector endpoint, the protocol's default when unset.
    pub fn endpoint(&self) -> String {
        self.exporter.endpoint_or_default(self.endpoint.as_deref())
    }
}

impl OtlpMetricsConfig {
    /// The collector endpoint, the protocol's default when unset.
    pub fn endpoint(&self) -> String {
        self.exporter.endpoint_or_default(self.endpoint.as_deref())
    }
}

impl OtlpExporterConfig {
    /// `configured`, or the local collector's port of the protocol: 4317 for
    /// gRPC, 4318 for HTTP.
    pub fn endpoint_or_default(&self, configured: Option<&str>) -> String {
        match (configured, self.protocol) {
            (Some(endpoint), _) => endpoint.to_string(),
            (None, OtlpProtocol::Grpc) => "http://127.0.0.1:4317".to_string(),
            (None, OtlpProtocol::Http) => "http://127.0.0.1:4318".to_string(),
        }
    }
}

fn default_tracing_service_name() -> String {
    "sozune".to_string()
}

fn default_tracing_sampler() -> String {
    "parent_based_always_on".to_string()
}

/// Logging output configuration. Controls the formatter used by the global
/// tracing subscriber — this affects *all* logs, including the per-request
/// access log (emitted on the `access` target).
#[derive(Deserialize, Debug, Clone, Default, PartialEq)]
pub struct LogConfig {
    /// `text` (default, human-readable) or `json` (one JSON object per line,
    /// machine-parseable). JSON renders structured fields like `client_ip`,
    /// `status`, and `duration_ms` as top-level keys.
    #[serde(default)]
    pub format: LogFormat,
}

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

/// Declaration of one WASM plugin artifact. The `config` blob is opaque to
/// Sōzune and handed to the guest verbatim via the http-wasm `get_config` ABI.
#[derive(Deserialize, Debug, Clone)]
pub struct PluginConfig {
    /// Filesystem path to the http-wasm guest `.wasm`.
    pub path: String,
    /// Guest-specific configuration, passed through unchanged. Serialized to
    /// JSON bytes before handing it to the guest.
    #[serde(default)]
    pub config: serde_json::Value,
    /// Hosts the plugin is allowed to reach via the outbound-HTTP extension
    /// (`http_fetch`). Empty disables network access for the plugin. Listing
    /// hosts opts the plugin into the non-standard fetch extension. These come
    /// from the operator's static config and are trusted: an operator entry may
    /// name an internal target (opt-in), and is exempt from the tenant DNS
    /// hardening applied to per-route hosts.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Config keys whose value is an outbound URL the plugin calls per route
    /// (e.g. `["umami_host"]`). The host of each such value, read from a route's
    /// merged config, is added to that route's effective allow-list so a plugin
    /// can target a tenant-configured endpoint without the operator listing every
    /// host. These are tenant-controlled, so their hosts are always subject to
    /// the internal-target guard and DNS rebinding hardening — a tenant value can
    /// never reach the internal network, whatever it points at. Listing keys here
    /// also opts the plugin into the outbound-HTTP extension.
    #[serde(default)]
    pub outbound_host_keys: Vec<String>,
    /// Request-path globs the plugin is NOT run for. A request whose path
    /// matches any pattern skips the plugin entirely — no body buffering, no
    /// guest invocation, on both the request and the response phase. Use it to
    /// keep an analytics plugin off static assets (`["*.js", "*.css", "*.map",
    /// "/assets/*"]`). Patterns are shell-style globs (`*` matches any run of
    /// characters, including `/`); matching is case-insensitive on the path only
    /// (query string excluded). Empty (default) runs the plugin for every path.
    #[serde(default)]
    pub skip_paths: Vec<String>,
    /// HTTP methods the plugin is NOT run for (e.g. `["OPTIONS", "HEAD"]`).
    /// Case-insensitive. Empty (default) runs the plugin for every method.
    #[serde(default)]
    pub skip_methods: Vec<String>,
    /// When the plugin's guest fails (a request- or response-phase error),
    /// `true` (the default) lets the request continue to the backend untouched
    /// — the failure is logged but never breaks traffic, which is what an
    /// observability plugin (analytics) wants. Set `false` for a security
    /// plugin (e.g. a WAF / CrowdSec bouncer) that must fail closed: a guest
    /// error then returns `502` and the request never reaches the backend.
    #[serde(default = "default_plugin_fail_open")]
    pub fail_open: bool,
    /// How many idle guest instances to keep and reuse across requests.
    /// `0` (the default) runs every request in a fresh instance: nothing
    /// survives between requests. A positive value lets a guest keep state —
    /// typically a cache built from its config (a compiled ruleset, a routing
    /// table) — instead of rebuilding it on every request. Only enable it for a
    /// guest written to tolerate state left by earlier requests, including
    /// requests of other routes sharing the plugin. An instance whose call
    /// fails is discarded.
    #[serde(default)]
    pub reuse_instances: usize,
}

fn default_plugin_fail_open() -> bool {
    true
}

#[derive(Deserialize, Debug, Clone)]
pub struct AcmeConfig {
    #[serde(default, deserialize_with = "deserialize_acme_enabled_with_env")]
    pub enabled: bool,
    #[serde(default, deserialize_with = "deserialize_acme_email_with_env")]
    pub email: String,
    #[serde(
        default = "default_acme_certs_dir",
        deserialize_with = "deserialize_acme_certs_dir_with_env"
    )]
    pub certs_dir: String,
    #[serde(
        default = "default_acme_staging",
        deserialize_with = "deserialize_acme_staging_with_env"
    )]
    pub staging: bool,
    #[serde(
        default = "default_acme_challenge_port",
        deserialize_with = "deserialize_acme_challenge_port_with_env"
    )]
    pub challenge_port: u16,
    /// Loopback port the TLS-ALPN-01 responder binds. The public 443 routes
    /// `acme-tls/1` handshakes here when a tls-alpn-01 resolver is configured;
    /// it is never exposed directly.
    #[serde(default = "default_acme_tls_alpn_port")]
    pub tls_alpn_port: u16,
    #[serde(default)]
    pub resolvers: HashMap<String, ResolverConfig>,
}

/// One named ACME challenge resolver. Entrypoints reference these by name.
#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(tag = "challenge", rename_all = "kebab-case")]
pub enum ResolverConfig {
    #[serde(rename = "http-01")]
    Http01 {
        /// ACME directory URL for this resolver (Traefik's `caServer`). When
        /// set, it overrides the global `staging` flag, so a staging resolver
        /// and a production resolver can coexist. Each distinct CA keeps its
        /// own ACME account on disk. Defaults to the global staging/prod URL.
        #[serde(default)]
        ca_server: Option<String>,
    },
    #[serde(rename = "dns-01")]
    Dns01 {
        provider: ProviderConfig,
        /// Hostnames the resolver provisions on its own, independently of any
        /// entrypoint. This is how a wildcard (`*.example.com`) gets issued
        /// without a placeholder route: the cert is then served by SNI for
        /// every matching subdomain. Each entry is treated exactly like an
        /// entrypoint hostname bound to this resolver.
        #[serde(default)]
        domains: Vec<String>,
        /// ACME directory URL for this resolver (Traefik's `caServer`). See
        /// the `http-01` variant for semantics.
        #[serde(default)]
        ca_server: Option<String>,
    },
    /// TLS passthrough challenge (RFC 8737): the CA validates over a TLS
    /// handshake on 443 with ALPN `acme-tls/1`, so it needs neither port 80
    /// (unlike `http-01`) nor DNS API credentials (unlike `dns-01`).
    ///
    /// Declaring a `tls-alpn-01` resolver switches the HTTPS listener to an
    /// ALPN-aware mode so the challenge can be answered without disturbing
    /// normal traffic — see the TLS docs. No listener change happens unless a
    /// resolver of this kind exists.
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn01 {
        /// ACME directory URL for this resolver (Traefik's `caServer`). See
        /// the `http-01` variant for semantics.
        #[serde(default)]
        ca_server: Option<String>,
    },
}

impl ResolverConfig {
    /// Hostnames this resolver provisions on its own (DNS-01 `domains`).
    /// Empty for HTTP-01 or a DNS-01 resolver without `domains`.
    pub fn managed_domains(&self) -> &[String] {
        match self {
            ResolverConfig::Dns01 { domains, .. } => domains,
            ResolverConfig::Http01 { .. } | ResolverConfig::TlsAlpn01 { .. } => &[],
        }
    }

    /// Explicit ACME directory URL for this resolver, if any. `None` means
    /// fall back to the global staging/prod URL.
    pub fn ca_server(&self) -> Option<&str> {
        match self {
            ResolverConfig::Http01 { ca_server }
            | ResolverConfig::Dns01 { ca_server, .. }
            | ResolverConfig::TlsAlpn01 { ca_server } => ca_server.as_deref(),
        }
    }
}

/// A DNS-01 resolver's provider: a name cheti knows (`cloudflare`,
/// `route53`, … or lego's name for it), which reads its credentials from
/// its own environment variables, as Traefik's `provider:` does. `env`
/// takes some of them from other variables instead: a second account's
/// token. Credentials are never inlined in YAML.
#[derive(Debug, Clone, PartialEq)]
pub struct ProviderConfig {
    pub name: String,
    /// A provider variable → the variable it is read from. When set, the
    /// provider reads these alone.
    pub env: BTreeMap<String, String>,
    /// A provider variable → its value, from the `type:` form, whose
    /// RFC 2136 and OVH settings were values rather than variables.
    pub values: BTreeMap<String, String>,
    /// Written in the `type:` form.
    pub legacy: bool,
}

impl ProviderConfig {
    /// The provider `name`, reading its standard variables.
    pub fn named(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            env: BTreeMap::new(),
            values: BTreeMap::new(),
            legacy: false,
        }
    }

    /// The value of provider variable `var`: from configuration, from the
    /// variable `env` names for it (`<VAR>_FILE` from that one's `_FILE`),
    /// or, without `env`, from the process's environment.
    pub fn lookup(&self, var: &str) -> Option<String> {
        if let Some(value) = self.values.get(var) {
            return Some(value.clone());
        }
        if let Some(other) = self.env.get(var) {
            return std::env::var(other).ok();
        }
        if let Some(other) = var
            .strip_suffix("_FILE")
            .and_then(|base| self.env.get(base))
        {
            return std::env::var(format!("{other}_FILE")).ok();
        }
        // With `env` (or the `type:` form), the provider reads what it
        // names alone: a variable left unset is not taken from another
        // account's under cheti's or lego's default name.
        if self.env.is_empty() && self.values.is_empty() {
            return std::env::var(var).ok();
        }
        None
    }

    /// The variables the configuration names for the provider to read, in
    /// order: none when it reads its standard ones.
    pub fn named_variables(&self) -> Vec<String> {
        self.env.values().cloned().collect()
    }
}

impl<'de> Deserialize<'de> for ProviderConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Named {
            name: String,
            #[serde(default)]
            env: BTreeMap<String, String>,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Name(String),
            Named(Named),
            Legacy(LegacyProviderConfig),
        }
        let config = match Raw::deserialize(deserializer).map_err(|_| {
            serde::de::Error::custom(
                "expected a DNS provider name (`provider: cloudflare`), or `name:` with an optional `env:` map",
            )
        })? {
            Raw::Name(name) => ProviderConfig::named(name),
            Raw::Named(Named { name, env }) => ProviderConfig {
                env,
                ..ProviderConfig::named(name)
            },
            Raw::Legacy(legacy) => legacy.into(),
        };
        let known = cheti::providers::NAMES;
        let lego = ["gandiv5", "pdns", "gcloud"];
        let lower = config.name.to_ascii_lowercase();
        if !known.contains(&lower.as_str()) && !lego.contains(&lower.as_str()) {
            return Err(serde::de::Error::custom(format!(
                "unknown DNS provider `{}`: expected one of {}",
                config.name,
                known.join(", ")
            )));
        }
        Ok(config)
    }
}

impl From<LegacyProviderConfig> for ProviderConfig {
    fn from(legacy: LegacyProviderConfig) -> Self {
        use LegacyProviderConfig as L;
        let env = |pairs: &[(&str, &String)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(var, from)| (var.to_string(), (*from).clone()))
                .collect()
        };
        let (name, env, values) = match &legacy {
            L::Cloudflare { api_token_env } => (
                "cloudflare",
                env(&[("CLOUDFLARE_API_TOKEN", api_token_env)]),
                BTreeMap::new(),
            ),
            L::Ovh {
                endpoint,
                application_key_env,
                application_secret_env,
                consumer_key_env,
            } => (
                "ovh",
                env(&[
                    ("OVH_APPLICATION_KEY", application_key_env),
                    ("OVH_APPLICATION_SECRET", application_secret_env),
                    ("OVH_CONSUMER_KEY", consumer_key_env),
                ]),
                BTreeMap::from([("OVH_ENDPOINT".to_string(), endpoint.clone())]),
            ),
            L::Gandi {
                personal_access_token_env,
            } => (
                "gandi",
                env(&[("GANDIV5_PERSONAL_ACCESS_TOKEN", personal_access_token_env)]),
                BTreeMap::new(),
            ),
            L::Scaleway { secret_key_env } => (
                "scaleway",
                env(&[("SCW_SECRET_KEY", secret_key_env)]),
                BTreeMap::new(),
            ),
            L::Desec { token_env } => {
                ("desec", env(&[("DESEC_TOKEN", token_env)]), BTreeMap::new())
            }
            L::DigitalOcean { token_env } => (
                "digitalocean",
                env(&[("DIGITALOCEAN_TOKEN", token_env)]),
                BTreeMap::new(),
            ),
            L::Hetzner { api_token_env } => (
                "hetzner",
                env(&[("HETZNER_API_TOKEN", api_token_env)]),
                BTreeMap::new(),
            ),
            L::Infomaniak { access_token_env } => (
                "infomaniak",
                env(&[("INFOMANIAK_ACCESS_TOKEN", access_token_env)]),
                BTreeMap::new(),
            ),
            L::Porkbun {
                api_key_env,
                secret_api_key_env,
            } => (
                "porkbun",
                env(&[
                    ("PORKBUN_API_KEY", api_key_env),
                    ("PORKBUN_SECRET_API_KEY", secret_api_key_env),
                ]),
                BTreeMap::new(),
            ),
            L::Rfc2136 {
                nameserver,
                tsig_key,
                tsig_secret_env,
                tsig_algorithm,
                zone,
            } => {
                let mut values = BTreeMap::from([
                    ("RFC2136_NAMESERVER".to_string(), nameserver.clone()),
                    ("RFC2136_TSIG_KEY".to_string(), tsig_key.clone()),
                ]);
                if let Some(algorithm) = tsig_algorithm {
                    values.insert("RFC2136_TSIG_ALGORITHM".to_string(), algorithm.clone());
                }
                if let Some(zone) = zone {
                    values.insert("RFC2136_ZONE".to_string(), zone.clone());
                }
                (
                    "rfc2136",
                    env(&[("RFC2136_TSIG_SECRET", tsig_secret_env)]),
                    values,
                )
            }
        };
        ProviderConfig {
            name: name.to_string(),
            env,
            values,
            legacy: true,
        }
    }
}

/// The `type:` form of a DNS-01 provider, before 0.17: each credential's
/// variable named in the config. Still read, as the [`ProviderConfig`] it
/// stands for.
#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum LegacyProviderConfig {
    Cloudflare {
        api_token_env: String,
    },
    Ovh {
        #[serde(default = "default_ovh_endpoint")]
        endpoint: String,
        application_key_env: String,
        application_secret_env: String,
        consumer_key_env: String,
    },
    Gandi {
        personal_access_token_env: String,
    },
    Scaleway {
        secret_key_env: String,
    },
    Desec {
        token_env: String,
    },
    #[serde(rename = "digitalocean")]
    DigitalOcean {
        token_env: String,
    },
    Hetzner {
        api_token_env: String,
    },
    Infomaniak {
        access_token_env: String,
    },
    Porkbun {
        api_key_env: String,
        secret_api_key_env: String,
    },
    /// RFC 2136 dynamic updates signed with TSIG, for a self-hosted
    /// authoritative server (BIND, Knot DNS, PowerDNS).
    #[serde(rename = "rfc2136")]
    Rfc2136 {
        /// `host` or `host:port` (port 53 by default).
        nameserver: String,
        tsig_key: String,
        tsig_secret_env: String,
        /// `hmac-sha256` (default), `hmac-sha384` or `hmac-sha512`.
        #[serde(default)]
        tsig_algorithm: Option<String>,
        /// Zone to update. Without it the zone is found with an SOA lookup
        /// through the system resolver, which cannot see a private zone.
        #[serde(default)]
        zone: Option<String>,
    },
}

fn default_ovh_endpoint() -> String {
    "ovh-eu".to_string()
}

#[derive(Deserialize, Debug, Default, Clone)]
pub struct ProvidersConfig {
    pub docker: Option<DockerConfig>,
    pub podman: Option<PodmanConfig>,
    pub swarm: Option<SwarmConfig>,
    pub kubernetes: Option<KubernetesConfig>,
    pub nomad: Option<NomadConfig>,
    pub consul: Option<ConsulConfig>,
    pub ring: Option<RingConfig>,
    pub etcd: Option<EtcdConfig>,
    pub redis: Option<RedisConfig>,
    pub config_file: Option<ConfigFileConfig>,
    pub http: Option<HttpProviderConfig>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct DockerConfig {
    #[serde(default, deserialize_with = "deserialize_docker_enabled_with_env")]
    pub enabled: bool,
    #[serde(
        default = "default_docker_endpoint",
        deserialize_with = "deserialize_docker_endpoint_with_env"
    )]
    pub endpoint: String,
    #[serde(
        default,
        deserialize_with = "deserialize_docker_expose_by_default_with_env"
    )]
    pub expose_by_default: bool,
}

#[derive(Deserialize, Debug, Clone)]
pub struct PodmanConfig {
    #[serde(default, deserialize_with = "deserialize_podman_enabled_with_env")]
    pub enabled: bool,
    #[serde(
        default = "default_podman_endpoint",
        deserialize_with = "deserialize_podman_endpoint_with_env"
    )]
    pub endpoint: String,
    #[serde(
        default,
        deserialize_with = "deserialize_podman_expose_by_default_with_env"
    )]
    pub expose_by_default: bool,
}

#[derive(Deserialize, Debug, Clone)]
pub struct SwarmConfig {
    #[serde(default, deserialize_with = "deserialize_swarm_enabled_with_env")]
    pub enabled: bool,
    #[serde(
        default = "default_swarm_endpoint",
        deserialize_with = "deserialize_swarm_endpoint_with_env"
    )]
    pub endpoint: String,
    #[serde(
        default,
        deserialize_with = "deserialize_swarm_expose_by_default_with_env"
    )]
    pub expose_by_default: bool,
    #[serde(default, deserialize_with = "deserialize_swarm_network_with_env")]
    pub network: String,
    #[serde(
        default = "default_swarm_refresh_interval",
        deserialize_with = "deserialize_swarm_refresh_interval_with_env"
    )]
    pub refresh_interval: u64,
}

#[derive(Deserialize, Debug, Clone)]
pub struct KubernetesConfig {
    #[serde(default, deserialize_with = "deserialize_kubernetes_enabled_with_env")]
    pub enabled: bool,
    /// Path to a kubeconfig file. Empty string means in-cluster (ServiceAccount).
    #[serde(
        default,
        deserialize_with = "deserialize_kubernetes_kubeconfig_with_env"
    )]
    pub kubeconfig: String,
    /// Restrict discovery to a single namespace. Empty string means all namespaces.
    #[serde(
        default,
        deserialize_with = "deserialize_kubernetes_namespace_with_env"
    )]
    pub namespace: String,
    /// Ingress class name to filter on (only Ingresses with this class are picked up).
    #[serde(
        default = "default_kubernetes_ingress_class",
        deserialize_with = "deserialize_kubernetes_ingress_class_with_env"
    )]
    pub ingress_class: String,
    #[serde(
        default,
        deserialize_with = "deserialize_kubernetes_expose_by_default_with_env"
    )]
    pub expose_by_default: bool,
    /// The Service, as `namespace/name`, whose load-balancer address the
    /// Ingresses Sōzune serves get in `status.loadBalancer`: Sōzune's own
    /// Service. Empty leaves their status alone.
    #[serde(default)]
    pub publish_service: String,
    /// Fixed addresses (IPs or hostnames) to write in the `status.loadBalancer`
    /// of the Ingresses Sōzune serves, instead of a Service's.
    #[serde(default)]
    pub publish_addresses: Vec<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct NomadConfig {
    #[serde(default, deserialize_with = "deserialize_nomad_enabled_with_env")]
    pub enabled: bool,
    /// Nomad HTTP API endpoint (e.g. `http://127.0.0.1:4646`).
    #[serde(
        default = "default_nomad_endpoint",
        deserialize_with = "deserialize_nomad_endpoint_with_env"
    )]
    pub endpoint: String,
    /// Optional ACL token sent as the `X-Nomad-Token` header.
    #[serde(default, deserialize_with = "deserialize_nomad_token_with_env")]
    pub token: String,
    /// Restrict discovery to a single namespace. Empty means cluster-wide.
    #[serde(default, deserialize_with = "deserialize_nomad_namespace_with_env")]
    pub namespace: String,
    /// Polling interval, in seconds.
    #[serde(
        default = "default_nomad_poll_interval",
        deserialize_with = "deserialize_nomad_poll_interval_with_env"
    )]
    pub poll_interval: u64,
    #[serde(
        default,
        deserialize_with = "deserialize_nomad_expose_by_default_with_env"
    )]
    pub expose_by_default: bool,
}

/// Ring provider configuration. Discovers services from a Ring cluster's
/// `GET /deployments` API and routes to each running instance's guest address.
#[derive(Deserialize, Debug, Clone)]
pub struct RingConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Ring HTTP API endpoint (e.g. `http://127.0.0.1:3030`).
    #[serde(default = "default_ring_endpoint")]
    pub endpoint: String,
    /// Optional PAT (scope `deployments:read`), sent as `Authorization: Bearer`.
    #[serde(default)]
    pub token: String,
    /// Polling interval, in seconds (Ring has no blocking-query mechanism).
    #[serde(default = "default_ring_poll_interval")]
    pub poll_interval: u64,
    /// Expose every running deployment even without `sozune.enable=true`.
    #[serde(default)]
    pub expose_by_default: bool,
}

fn default_ring_endpoint() -> String {
    "http://127.0.0.1:3030".to_string()
}

fn default_ring_poll_interval() -> u64 {
    10
}

impl Default for RingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: default_ring_endpoint(),
            token: String::new(),
            poll_interval: default_ring_poll_interval(),
            expose_by_default: false,
        }
    }
}

/// etcd provider configuration. Reads routes from the keys under `root_key`
/// through etcd's v3 JSON API.
#[derive(Deserialize, Debug, Clone)]
pub struct EtcdConfig {
    #[serde(default)]
    pub enabled: bool,
    /// etcd client URL (e.g. `http://127.0.0.1:2379`).
    #[serde(default = "default_etcd_endpoint")]
    pub endpoint: String,
    /// Prefix of the keys Sōzune reads, without a trailing `/`.
    #[serde(default = "default_kv_root_key")]
    pub root_key: String,
    /// User of etcd's authentication, with `password`.
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// CA and client certificate, for an `https://` endpoint.
    #[serde(default)]
    pub tls: ClientTlsFiles,
    /// Polling interval, in seconds.
    #[serde(default = "default_kv_poll_interval")]
    pub poll_interval: u64,
    /// Route every service of the tree without `sozune.enable=true`.
    #[serde(default = "default_kv_expose_by_default")]
    pub expose_by_default: bool,
}

/// Redis provider configuration. Reads routes from the string keys under
/// `root_key`.
#[derive(Deserialize, Debug, Clone)]
pub struct RedisConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Redis URL: `redis://host:port/db`, or `rediss://` for TLS.
    #[serde(default = "default_redis_endpoint")]
    pub endpoint: String,
    /// Prefix of the keys Sōzune reads, without a trailing `/`.
    #[serde(default = "default_kv_root_key")]
    pub root_key: String,
    /// ACL user; empty logs in as `default` when a password is set.
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// Database number, overriding the one of the URL.
    #[serde(default)]
    pub db: Option<i64>,
    /// CA and client certificate, for a `rediss://` endpoint.
    #[serde(default)]
    pub tls: ClientTlsFiles,
    /// Polling interval, in seconds.
    #[serde(default = "default_kv_poll_interval")]
    pub poll_interval: u64,
    /// Route every service of the tree without `sozune.enable=true`.
    #[serde(default = "default_kv_expose_by_default")]
    pub expose_by_default: bool,
}

fn default_etcd_endpoint() -> String {
    "http://127.0.0.1:2379".to_string()
}

fn default_redis_endpoint() -> String {
    "redis://127.0.0.1:6379".to_string()
}

fn default_kv_root_key() -> String {
    "sozune".to_string()
}

fn default_kv_poll_interval() -> u64 {
    5
}

/// Keys are only written to be routed, so they need no opt-in.
fn default_kv_expose_by_default() -> bool {
    true
}

impl Default for EtcdConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: default_etcd_endpoint(),
            root_key: default_kv_root_key(),
            username: String::new(),
            password: String::new(),
            tls: ClientTlsFiles::default(),
            poll_interval: default_kv_poll_interval(),
            expose_by_default: default_kv_expose_by_default(),
        }
    }
}

impl Default for RedisConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: default_redis_endpoint(),
            root_key: default_kv_root_key(),
            username: String::new(),
            password: String::new(),
            db: None,
            tls: ClientTlsFiles::default(),
            poll_interval: default_kv_poll_interval(),
            expose_by_default: default_kv_expose_by_default(),
        }
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct ConsulConfig {
    #[serde(default, deserialize_with = "deserialize_consul_enabled_with_env")]
    pub enabled: bool,
    /// Consul HTTP API endpoint (e.g. `http://127.0.0.1:8500`).
    #[serde(
        default = "default_consul_endpoint",
        deserialize_with = "deserialize_consul_endpoint_with_env"
    )]
    pub endpoint: String,
    /// Optional ACL token sent as the `X-Consul-Token` header.
    #[serde(default, deserialize_with = "deserialize_consul_token_with_env")]
    pub token: String,
    /// Restrict discovery to a single datacenter (`?dc=`). Empty means the
    /// agent's default datacenter.
    #[serde(default, deserialize_with = "deserialize_consul_datacenter_with_env")]
    pub datacenter: String,
    /// Polling interval, in seconds. Used as the `wait` bound for blocking
    /// queries.
    #[serde(
        default = "default_consul_poll_interval",
        deserialize_with = "deserialize_consul_poll_interval_with_env"
    )]
    pub poll_interval: u64,
    /// Which Consul health-check states are allowed to receive traffic.
    /// Defaults to `["passing", "warning"]` — only `critical` instances are
    /// excluded. Mirrors Traefik's `strictChecks`.
    #[serde(default = "default_consul_strict_checks")]
    pub strict_checks: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_consul_expose_by_default_with_env"
    )]
    pub expose_by_default: bool,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ApiConfig {
    #[serde(default, deserialize_with = "deserialize_api_enabled_with_env")]
    pub enabled: bool,
    #[serde(
        default = "default_api_listen_address",
        deserialize_with = "deserialize_api_listen_address_with_env"
    )]
    pub listen_address: String,
    #[serde(default)]
    pub users: Vec<ApiUser>,
    #[serde(default)]
    pub cors_origins: Vec<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ApiUser {
    pub name: String,
    pub hash: String,
    #[serde(default)]
    pub role: Role,
}

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    #[default]
    Admin,
    ReadOnly,
}

#[derive(Deserialize, Debug, Clone)]
pub struct HttpProviderConfig {
    #[serde(
        default,
        deserialize_with = "deserialize_http_provider_enabled_with_env"
    )]
    pub enabled: bool,
    #[serde(default, deserialize_with = "deserialize_http_provider_url_with_env")]
    pub url: String,
    #[serde(
        default = "default_http_provider_poll_interval",
        deserialize_with = "deserialize_http_provider_poll_interval_with_env"
    )]
    pub poll_interval: u64,
    /// Optional HTTP header sent on every poll request — e.g. for bearer
    /// tokens or shared secrets. Empty means no header is sent.
    #[serde(
        default,
        deserialize_with = "deserialize_http_provider_auth_header_with_env"
    )]
    pub auth_header: String,
    /// Value paired with `auth_header`. Empty means no header is sent.
    #[serde(
        default,
        deserialize_with = "deserialize_http_provider_auth_value_with_env"
    )]
    pub auth_value: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ConfigFileConfig {
    #[serde(default, deserialize_with = "deserialize_config_file_enabled_with_env")]
    pub enabled: bool,
    #[serde(default, deserialize_with = "deserialize_config_file_path_with_env")]
    pub path: String,
    #[serde(
        default = "default_config_file_watch",
        deserialize_with = "deserialize_config_file_watch_with_env"
    )]
    pub watch: bool,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ProxyConfig {
    pub http: HttpConfig,
    pub https: HttpsConfig,
    #[serde(default)]
    pub tcp: Vec<TcpListenerConfig>,
    #[serde(default)]
    pub udp: Vec<UdpListenerConfig>,
    /// Ports a Kubernetes Gateway listener may open when no `tcp` / `udp`
    /// entry declares its port. Empty by default: Sōzune opens none.
    #[serde(default)]
    pub gateway_ports: GatewayPortsConfig,
    #[serde(
        default = "default_max_buffers",
        deserialize_with = "deserialize_max_buffers_with_env"
    )]
    pub max_buffers: usize,
    #[serde(
        default = "default_buffer_size",
        deserialize_with = "deserialize_buffer_size_with_env"
    )]
    pub buffer_size: usize,
    #[serde(
        default = "default_startup_delay_ms",
        deserialize_with = "deserialize_startup_delay_ms_with_env"
    )]
    pub startup_delay_ms: u64,
    #[serde(
        default = "default_cluster_setup_delay_ms",
        deserialize_with = "deserialize_cluster_setup_delay_ms_with_env"
    )]
    pub cluster_setup_delay_ms: u64,
    /// Debounce window, in milliseconds, applied to reload signals. The reload
    /// is only triggered after this many ms of silence on the reload channel,
    /// each new signal resetting the timer. Coalesces bursts of container
    /// start/stop events into a single reload. Mirrors Traefik's
    /// `providersThrottleDuration` (default there: 2 s; we default to 500 ms).
    #[serde(
        default = "default_reload_debounce_ms",
        deserialize_with = "deserialize_reload_debounce_ms_with_env"
    )]
    pub reload_debounce_ms: u64,
    /// Per-worker deadline, in milliseconds, for a metrics poll round-trip. The
    /// poll runs inside the same loop that accepts traffic and applies
    /// certificates, and reads the worker reply with a *blocking* wait — so this
    /// deadline is the longest that one worker's metrics query can monopolize
    /// that loop. A silent or overwhelmed worker (e.g. a metrics reply that
    /// overflows the command channel's back buffer) would otherwise block here;
    /// keep this short so a metrics hiccup can never freeze proxying. Defaults
    /// to 200 ms (a healthy worker answers in single-digit ms).
    #[serde(
        default = "default_metrics_poll_timeout_ms",
        deserialize_with = "deserialize_metrics_poll_timeout_ms_with_env"
    )]
    pub metrics_poll_timeout_ms: u64,
    /// Maximum size, in bytes, the Sōzu command channel back buffer may grow to.
    /// The channel carries config commands and worker replies (including the
    /// metrics reply); a single frame larger than this ceiling is rejected with
    /// a "too large for back buffer capacity" error and never reaches the peer.
    /// The production incident hit the old 10000-byte ceiling once the metrics
    /// reply grew past it. Defaults to 65536, well above any realistic command
    /// or metrics frame, while still bounding memory per channel.
    #[serde(
        default = "default_command_buffer_max_bytes",
        deserialize_with = "deserialize_command_buffer_max_bytes_with_env"
    )]
    pub command_buffer_max_bytes: u64,
    /// CIDRs of reverse-proxies that sit in front of Sōzune and are trusted
    /// to set `X-Forwarded-For`. **Empty by default** — when no entry is
    /// configured, Sōzune ignores `X-Forwarded-For` entirely and treats the
    /// direct TCP peer as the client. This is the only safe default when the
    /// proxy is exposed to the internet, since `X-Forwarded-For` is
    /// attacker-controllable otherwise. Entries may be bare IPs (auto-promoted
    /// to /32 or /128) or CIDR blocks.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Connection timeouts of the HTTP and HTTPS listeners.
    #[serde(default)]
    pub timeouts: ProxyTimeouts,
}

/// Connection timeouts applied to both the HTTP and the HTTPS listener, in
/// seconds. Sōzu sets them per listener, not per route. Each absent field
/// keeps Sōzu's default; zero is refused, since Sōzu would close every
/// connection as it opens.
#[derive(Deserialize, Debug, Clone, Copy, Default, PartialEq)]
pub struct ProxyTimeouts {
    /// How long a client connection may stay silent. Sōzu's default: 60s.
    #[serde(default)]
    pub client_idle: Option<u32>,
    /// How long a backend connection may stay silent, waiting for the
    /// response included. Sōzu's default: 30s.
    #[serde(default)]
    pub backend_idle: Option<u32>,
    /// How long connecting to a backend may take. Sōzu's default: 3s.
    #[serde(default)]
    pub backend_connect: Option<u32>,
    /// How long a client may take to send a complete request. Sōzu's
    /// default: 10s.
    #[serde(default)]
    pub request: Option<u32>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct HttpConfig {
    #[serde(
        default = "default_http_port",
        deserialize_with = "deserialize_port_with_env"
    )]
    pub listen_address: u16,
    /// Listener-wide custom HTTP answer templates, keyed by status code.
    /// Values may be inline bodies or `file://<path>` references; both are
    /// resolved by Sōzu at listener-build time. Overridden per cluster
    /// via `EntrypointConfig.error_pages`.
    #[serde(
        default,
        deserialize_with = "crate::error_pages::deserialize_error_pages"
    )]
    pub error_pages: BTreeMap<String, String>,
    /// Serve HTTP/2 in cleartext to clients that open with its preface
    /// (prior knowledge), alongside HTTP/1.x. Backends are reached over
    /// HTTP/1.1, except those of a GRPCRoute. Off by default. Needs `buffer_size` of at least [`H2_MIN_BUFFER_SIZE`].
    #[serde(default)]
    pub h2c: bool,
}

/// The least buffer HTTP/2 needs: a frame of up to 16 384 bytes and its
/// 9-byte header.
pub const H2_MIN_BUFFER_SIZE: usize = 16_393;

#[derive(Deserialize, Debug, Clone)]
pub struct HttpsConfig {
    #[serde(
        default = "default_https_port",
        deserialize_with = "deserialize_https_port_with_env"
    )]
    pub listen_address: u16,
    /// See [`HttpConfig::error_pages`]. Applies to the HTTPS listener only.
    #[serde(
        default,
        deserialize_with = "crate::error_pages::deserialize_error_pages"
    )]
    pub error_pages: BTreeMap<String, String>,
    /// HTTP/2 negotiation on the TLS listener.
    #[serde(default)]
    pub http2: Http2Config,
    /// TLS protocol versions and cipher selection on the listener.
    #[serde(default)]
    pub tls: TlsOptions,
    /// Serve TLS passthrough on this port too: a connection whose SNI names a
    /// passthrough route (a TLSRoute on a `TLS` listener of this port, or a
    /// TCP route on [`HTTPS_PASSTHROUGH_LISTENER`]) is forwarded undecrypted,
    /// the others go on to the HTTPS listener. Sōzune then reads each
    /// ClientHello before handing the connection over.
    #[serde(default)]
    pub passthrough: bool,
}

/// The TCP listener serving the passthrough routes of `proxy.https` when
/// `passthrough` is on, on the HTTPS port. Its name is reserved.
pub const HTTPS_PASSTHROUGH_LISTENER: &str = "https-passthrough";

/// TLS hardening for the HTTPS listener. These are **listener-wide**: Sōzu (and
/// the TLS stack under it) applies protocol versions and ciphers at bind time,
/// so every hostname served on the port shares them — they cannot vary per
/// route. All fields default to `None`, leaving Sōzu's defaults in place.
#[derive(Deserialize, Debug, Clone, Default, PartialEq)]
pub struct TlsOptions {
    /// Lowest TLS version accepted. `None` keeps Sōzu's default. Accepts
    /// `"1.2"` or `"1.3"`. Set to `"1.3"` to refuse TLS 1.2 entirely.
    #[serde(default)]
    pub min_version: Option<String>,
    /// Highest TLS version accepted. `None` keeps Sōzu's default. Same values
    /// as `min_version`; must be `>= min_version`.
    #[serde(default)]
    pub max_version: Option<String>,
    /// Cipher suites to allow, by rustls name — both TLS 1.3 suites
    /// (`"TLS13_AES_256_GCM_SHA384"`) and TLS 1.2 suites
    /// (`"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"`) go in this one list. `None`
    /// keeps Sōzu's default set. A name Sōzu doesn't recognise is dropped with
    /// a log line; an all-unrecognised list fails the HTTPS worker at startup.
    ///
    /// Note the coupling: this is the only cipher input Sōzu reads, across both
    /// versions. Listing only TLS 1.2 suites therefore leaves no TLS 1.3 suite
    /// enabled — include the 1.3 suites you want too.
    #[serde(default)]
    pub ciphers: Option<Vec<String>>,
    /// Certificates supplied as files rather than issued by ACME — a wildcard
    /// from certbot, a purchased certificate, an internal PKI. Sōzu serves one
    /// to every handshake whose SNI its names cover; ACME skips those names.
    #[serde(default)]
    pub certificates: Vec<CertificateFile>,
    /// Client certificate authentication (mutual TLS). Absent: clients are
    /// not asked for a certificate.
    #[serde(default)]
    pub client_auth: Option<ClientAuth>,
}

/// Mutual TLS on the HTTPS listener. Like the other TLS options it is
/// listener-wide: every route on the HTTPS port shares it.
#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct ClientAuth {
    pub mode: ClientAuthMode,
    /// PEM files of the CAs a client certificate must chain to. Required
    /// unless `mode` is `none`.
    #[serde(default)]
    pub ca_files: Vec<String>,
    /// PEM certificate revocation lists, checked over the whole chain.
    #[serde(default)]
    pub crl_files: Vec<String>,
}

#[derive(Deserialize, Debug, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ClientAuthMode {
    /// No certificate is requested.
    None,
    /// A certificate is requested; a client without one is admitted, a
    /// client with one must present a valid one.
    Optional,
    /// The handshake fails unless the client presents a valid certificate.
    Required,
}

impl ClientAuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ClientAuthMode::None => "none",
            ClientAuthMode::Optional => "optional",
            ClientAuthMode::Required => "required",
        }
    }
}

/// A certificate chain and its private key, both PEM files read at startup.
#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct CertificateFile {
    /// Leaf certificate first, followed by its intermediates (`fullchain.pem`).
    pub cert_file: String,
    pub key_file: String,
}

/// HTTP/2 listener settings. Both fields default to `None`, which leaves
/// Sōzu's own defaults untouched (ALPN `["h2", "http/1.1"]`, HTTP/1.1 enabled).
#[derive(Deserialize, Debug, Clone, Default)]
pub struct Http2Config {
    /// ALPN protocols advertised on the TLS listener. `None` keeps Sōzu's
    /// default `["h2", "http/1.1"]`. Valid values: `"h2"`, `"http/1.1"`.
    #[serde(default)]
    pub alpn_protocols: Option<Vec<String>>,
    /// Disable HTTP/1.1 on the listener (h2-only). `None` keeps it enabled.
    /// Incompatible with `alpn_protocols` containing `"http/1.1"`.
    #[serde(default)]
    pub disable_http11: Option<bool>,
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct TcpListenerConfig {
    pub name: String,
    pub listen: u16,
    /// CIDRs / bare IPs allowed to connect to this listener, checked at
    /// `accept()` by the pre-accept forwarder. Empty = allow all. A bare IP is
    /// promoted to `/32` (or `/128`). Note: this is an application-level filter
    /// — for a database exposed to the internet, a kernel firewall (nftables)
    /// in front is the more robust choice; see the TCP routing docs.
    #[serde(default)]
    pub ip_allow_list: Vec<String>,
    /// Per-source connection-rate limit (anti-flood), enforced by the
    /// pre-accept forwarder. Absent = no limit.
    #[serde(default)]
    pub rate_limit: Option<TcpRateLimit>,
    /// Seconds to wait for a complete TLS ClientHello before giving up on a
    /// connection, when this listener carries SNI-routed entrypoints. Absent
    /// leaves Sōzu's default (5s). Must not exceed the global `front_timeout`.
    #[serde(default)]
    pub sni_preread_timeout: Option<u32>,
    /// Cap on the bytes buffered while looking for the ClientHello. Absent
    /// leaves Sōzu's default (16384). This bounds the hello, not the
    /// connection: whatever the client coalesced after it still reaches the
    /// backend intact.
    #[serde(default)]
    pub sni_preread_max_bytes: Option<u32>,
    /// Seconds a connection may stay silent in both directions before it is
    /// closed. Absent leaves Sōzu's defaults, under which a connection is
    /// dropped after 30s without a byte either way — too short for a database,
    /// where a slow query or a pooled connection at rest sends nothing for
    /// longer than that. Must be greater than zero: Sōzu has no "never" value.
    #[serde(default)]
    pub idle_timeout: Option<u32>,
    /// Connections the listener carries at once. Once they are all open, new
    /// ones wait in the kernel backlog until one closes. Absent = what the
    /// listener's worker can serve, `max_buffers / 2`. Must be greater than
    /// zero.
    #[serde(default)]
    pub max_connections: Option<usize>,
    /// Connections one source IP may hold open at once; a source past it has
    /// its new connections closed at `accept()`. Absent = no share per
    /// source. Must be greater than zero.
    #[serde(default)]
    pub max_connections_per_ip: Option<usize>,
}

/// Per-source connection-rate limit for a TCP listener. A token bucket: a burst
/// of `max_conns` is absorbed at once, then refills at `max_conns / per_seconds`
/// per second. Sources matching `exempt` (CIDRs / bare IPs) are never limited —
/// e.g. internal Docker ranges that open startup connection bursts.
#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct TcpRateLimit {
    pub max_conns: u32,
    pub per_seconds: u32,
    #[serde(default)]
    pub exempt: Vec<String>,
}

/// A static UDP listener. Like `TcpListenerConfig`, it is referenced by name
/// from a `udp` entrypoint's `entrypoint` field; one Sōzu worker binds one
/// listener. Datagram services (DNS, syslog, NTP, …) attach as backends.
#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct UdpListenerConfig {
    pub name: String,
    pub listen: u16,
}

/// The ports a Kubernetes Gateway listener may open on its own. A TCP, TLS or
/// UDP listener whose port no `proxy.tcp` / `proxy.udp` entry declares is
/// served when its port is listed here, and so is an HTTP or HTTPS listener on
/// a port other than `proxy.http`'s or `proxy.https`'s: Sōzune binds it once a
/// route attaches to the listener and closes it when none is left.
#[derive(Deserialize, Debug, Clone, Default, PartialEq)]
pub struct GatewayPortsConfig {
    /// Ports for HTTP listeners.
    #[serde(default)]
    pub http: Vec<PortRange>,
    /// Ports for HTTPS listeners.
    #[serde(default)]
    pub https: Vec<PortRange>,
    /// Ports for TCP and TLS listeners.
    #[serde(default)]
    pub tcp: Vec<PortRange>,
    /// Ports for UDP listeners.
    #[serde(default)]
    pub udp: Vec<PortRange>,
}

impl GatewayPortsConfig {
    pub fn allows_http(&self, port: u16) -> bool {
        self.http.iter().any(|r| r.contains(port))
    }

    pub fn allows_https(&self, port: u16) -> bool {
        self.https.iter().any(|r| r.contains(port))
    }

    pub fn allows_tcp(&self, port: u16) -> bool {
        self.tcp.iter().any(|r| r.contains(port))
    }

    pub fn allows_udp(&self, port: u16) -> bool {
        self.udp.iter().any(|r| r.contains(port))
    }
}

/// The listener a Gateway opens on a TCP port of `gateway_ports`. Its name
/// carries the port, so the proxy knows what to bind when a route refers to it.
pub fn gateway_tcp_listener(port: u16) -> String {
    format!("{GATEWAY_TCP_PREFIX}{port}")
}

/// The HTTP twin of [`gateway_tcp_listener`].
pub fn gateway_http_listener(port: u16) -> String {
    format!("{GATEWAY_HTTP_PREFIX}{port}")
}

/// The port of a listener named by [`gateway_http_listener`].
pub fn gateway_http_port(name: &str) -> Option<u16> {
    name.strip_prefix(GATEWAY_HTTP_PREFIX)?.parse().ok()
}

/// The HTTPS twin of [`gateway_tcp_listener`].
pub fn gateway_https_listener(port: u16) -> String {
    format!("{GATEWAY_HTTPS_PREFIX}{port}")
}

/// The port of a listener named by [`gateway_https_listener`].
pub fn gateway_https_port(name: &str) -> Option<u16> {
    name.strip_prefix(GATEWAY_HTTPS_PREFIX)?.parse().ok()
}

/// The UDP twin of [`gateway_tcp_listener`].
pub fn gateway_udp_listener(port: u16) -> String {
    format!("{GATEWAY_UDP_PREFIX}{port}")
}

/// The port of a listener named by [`gateway_tcp_listener`].
pub fn gateway_tcp_port(name: &str) -> Option<u16> {
    name.strip_prefix(GATEWAY_TCP_PREFIX)?.parse().ok()
}

/// The port of a listener named by [`gateway_udp_listener`].
pub fn gateway_udp_port(name: &str) -> Option<u16> {
    name.strip_prefix(GATEWAY_UDP_PREFIX)?.parse().ok()
}

const GATEWAY_HTTP_PREFIX: &str = "gateway:http:";
const GATEWAY_HTTPS_PREFIX: &str = "gateway:https:";
const GATEWAY_TCP_PREFIX: &str = "gateway:tcp:";
const GATEWAY_UDP_PREFIX: &str = "gateway:udp:";

/// A port or an inclusive range of ports, written `5432` or `"9000-9099"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

impl std::fmt::Display for PortRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

impl std::str::FromStr for PortRange {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let port = |p: &str| {
            p.trim()
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| format!("`{s}` is not a port or a range like `9000-9099`"))
        };
        let (start, end) = match s.split_once('-') {
            Some((start, end)) => (port(start)?, port(end)?),
            None => {
                let p = port(s)?;
                (p, p)
            }
        };
        if start > end {
            return Err(format!("`{s}` ends before it starts"));
        }
        Ok(Self { start, end })
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Port(u64),
            Text(String),
        }
        match Raw::deserialize(deserializer)? {
            Raw::Port(p) => p.to_string().parse(),
            Raw::Text(s) => s.parse(),
        }
        .map_err(serde::de::Error::custom)
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct DashboardConfig {
    #[serde(default, deserialize_with = "deserialize_dashboard_enabled_with_env")]
    pub enabled: bool,
    #[serde(
        default = "default_dashboard_listen_address",
        deserialize_with = "deserialize_dashboard_listen_address_with_env"
    )]
    pub listen_address: String,
}

impl Default for DashboardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_address: default_dashboard_listen_address(),
        }
    }
}

fn default_dashboard_listen_address() -> String {
    "127.0.0.1:3038".to_string()
}

/// Dedicated `/metrics` listener, independent of the API.
///
/// `/metrics` is also served by the API listener when the API is enabled, but
/// that couples scraping to running (and exposing) the admin API. This lets an
/// operator expose only Prometheus metrics — its own port, its own `enabled`
/// flag — without turning on the rest of the API.
#[derive(Deserialize, Debug, Clone)]
pub struct MetricsConfig {
    #[serde(default, deserialize_with = "deserialize_metrics_enabled_with_env")]
    pub enabled: bool,
    #[serde(
        default = "default_metrics_listen_address",
        deserialize_with = "deserialize_metrics_listen_address_with_env"
    )]
    pub listen_address: String,
    /// Push metrics to an OpenTelemetry collector over OTLP, independently of
    /// the `/metrics` listener above. Off by default.
    #[serde(default)]
    pub otlp: OtlpMetricsConfig,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_address: default_metrics_listen_address(),
            otlp: OtlpMetricsConfig::default(),
        }
    }
}

/// OTLP metrics export. When `enabled`, the metrics served on `/metrics` are
/// also pushed every `push_interval` seconds over OTLP to a collector.
#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct OtlpMetricsConfig {
    /// Master switch. Off by default — no meter provider, no exporter.
    #[serde(default)]
    pub enabled: bool,
    /// OTLP collector endpoint, e.g. `http://collector:4317` (gRPC) or
    /// `http://collector:4318` (HTTP). Unset, the local collector's port of
    /// the protocol; read it with `endpoint()`.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// `service.name` reported on every metric.
    #[serde(default = "default_tracing_service_name")]
    pub service_name: String,
    /// Seconds between two pushes.
    #[serde(default = "default_otlp_push_interval")]
    pub push_interval: u64,
    /// Transport, headers, TLS and resource attributes of the export.
    #[serde(flatten)]
    pub exporter: OtlpExporterConfig,
}

impl Default for OtlpMetricsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: None,
            service_name: default_tracing_service_name(),
            push_interval: default_otlp_push_interval(),
            exporter: OtlpExporterConfig::default(),
        }
    }
}

fn default_otlp_push_interval() -> u64 {
    10
}

fn default_metrics_listen_address() -> String {
    // 3035 API, 3036 ACME challenge, 3037 middleware, 3038 dashboard → 3039.
    "127.0.0.1:3039".to_string()
}

#[derive(Deserialize, Debug, Clone)]
pub struct MiddlewareConfig {
    #[serde(
        default = "default_middleware_port",
        deserialize_with = "deserialize_middleware_port_with_env"
    )]
    pub port: u16,
}

impl Default for MiddlewareConfig {
    fn default() -> Self {
        Self {
            port: default_middleware_port(),
        }
    }
}

fn default_docker_endpoint() -> String {
    "/var/run/docker.sock".to_string()
}

impl Default for DockerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: default_docker_endpoint(),
            expose_by_default: false,
        }
    }
}

impl Default for PodmanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: default_podman_endpoint(),
            expose_by_default: false,
        }
    }
}

impl Default for SwarmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: "/var/run/docker.sock".to_string(),
            expose_by_default: false,
            network: String::new(),
            refresh_interval: default_swarm_refresh_interval(),
        }
    }
}

fn default_swarm_refresh_interval() -> u64 {
    15
}

impl Default for KubernetesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            kubeconfig: String::new(),
            namespace: String::new(),
            ingress_class: default_kubernetes_ingress_class(),
            expose_by_default: false,
            publish_service: String::new(),
            publish_addresses: Vec::new(),
        }
    }
}

fn default_kubernetes_ingress_class() -> String {
    "sozune".to_string()
}

impl Default for NomadConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: default_nomad_endpoint(),
            token: String::new(),
            namespace: String::new(),
            poll_interval: default_nomad_poll_interval(),
            expose_by_default: false,
        }
    }
}

fn default_nomad_endpoint() -> String {
    "http://127.0.0.1:4646".to_string()
}

fn default_nomad_poll_interval() -> u64 {
    15
}

impl Default for ConsulConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: default_consul_endpoint(),
            token: String::new(),
            datacenter: String::new(),
            poll_interval: default_consul_poll_interval(),
            strict_checks: default_consul_strict_checks(),
            expose_by_default: false,
        }
    }
}

fn default_consul_endpoint() -> String {
    "http://127.0.0.1:8500".to_string()
}

fn default_consul_poll_interval() -> u64 {
    15
}

fn default_consul_strict_checks() -> Vec<String> {
    vec!["passing".to_string(), "warning".to_string()]
}

fn default_swarm_endpoint() -> String {
    "/var/run/docker.sock".to_string()
}

fn default_podman_endpoint() -> String {
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
        format!("{runtime_dir}/podman/podman.sock")
    } else {
        "/run/podman/podman.sock".to_string()
    }
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_address: default_api_listen_address(),
            users: Vec::new(),
            cors_origins: Vec::new(),
        }
    }
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            listen_address: default_http_port(),
            error_pages: BTreeMap::new(),
            h2c: false,
        }
    }
}

impl Default for HttpsConfig {
    fn default() -> Self {
        Self {
            listen_address: default_https_port(),
            error_pages: BTreeMap::new(),
            http2: Http2Config::default(),
            tls: TlsOptions::default(),
            passthrough: false,
        }
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            http: Default::default(),
            https: Default::default(),
            tcp: Vec::new(),
            udp: Vec::new(),
            gateway_ports: GatewayPortsConfig::default(),
            max_buffers: default_max_buffers(),
            buffer_size: default_buffer_size(),
            startup_delay_ms: default_startup_delay_ms(),
            cluster_setup_delay_ms: default_cluster_setup_delay_ms(),
            reload_debounce_ms: default_reload_debounce_ms(),
            metrics_poll_timeout_ms: default_metrics_poll_timeout_ms(),
            command_buffer_max_bytes: default_command_buffer_max_bytes(),
            trusted_proxies: Vec::new(),
            timeouts: ProxyTimeouts::default(),
        }
    }
}

fn default_max_buffers() -> usize {
    500
}

/// Sōzu's own default: an HTTP/2 frame of the largest size the protocol
/// starts with (16 384 bytes) and its 9-byte header fit in one buffer.
fn default_buffer_size() -> usize {
    16393
}

fn default_startup_delay_ms() -> u64 {
    1000
}

fn default_cluster_setup_delay_ms() -> u64 {
    500
}

fn default_reload_debounce_ms() -> u64 {
    500
}

pub(crate) fn default_metrics_poll_timeout_ms() -> u64 {
    200
}

pub(crate) fn default_command_buffer_max_bytes() -> u64 {
    65536
}

fn default_config_file_watch() -> bool {
    true
}

fn default_api_listen_address() -> String {
    "127.0.0.1:3035".to_string()
}

fn default_acme_certs_dir() -> String {
    "/etc/sozune/certs".to_string()
}

fn default_acme_staging() -> bool {
    true
}

fn default_acme_challenge_port() -> u16 {
    3036
}

fn default_acme_tls_alpn_port() -> u16 {
    // 3035 API, 3036 ACME challenge, 3037 middleware, 3038 dashboard, 3039 …,
    // 3040 TLS-ALPN-01 responder.
    3040
}

fn default_middleware_port() -> u16 {
    3037
}

fn default_http_provider_poll_interval() -> u64 {
    30
}

fn default_http_port() -> u16 {
    80
}

fn default_https_port() -> u16 {
    443
}

fn get_env_port<T: std::str::FromStr>(var: &str, default: T) -> T {
    std::env::var(var)
        .ok()
        .and_then(|v| v.parse::<T>().ok())
        .unwrap_or(default)
}

// Macro pour générer les fonctions de désérialisation
macro_rules! deserialize_with_env {
    ($fn_name:ident, $env_var:expr, $type:ty, $default_fn:expr) => {
        fn $fn_name<'de, D>(deserializer: D) -> Result<$type, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let value = <$type>::deserialize(deserializer).unwrap_or_else(|_| $default_fn());
            Ok(get_env_port($env_var, value))
        }
    };
    ($fn_name:ident, $env_var:expr, $type:ty, $default_value:expr, literal) => {
        fn $fn_name<'de, D>(deserializer: D) -> Result<$type, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let value = <$type>::deserialize(deserializer).unwrap_or($default_value);
            Ok(get_env_port($env_var, value))
        }
    };
}

deserialize_with_env!(
    deserialize_port_with_env,
    "SOZUNE_HTTP_PORT",
    u16,
    default_http_port
);
deserialize_with_env!(
    deserialize_https_port_with_env,
    "SOZUNE_HTTPS_PORT",
    u16,
    default_https_port
);

// Fonction spécialisée pour les booléens
fn get_env_bool(var: &str, default: bool) -> bool {
    std::env::var(var)
        .ok()
        .and_then(|v| match v.to_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Some(true),
            "false" | "0" | "no" | "off" => Some(false),
            _ => None,
        })
        .unwrap_or(default)
}

// Fonction spécialisée pour les String
fn get_env_string(var: &str, default: String) -> String {
    std::env::var(var).unwrap_or(default)
}

// Macro spécialisée pour les booléens
macro_rules! deserialize_bool_with_env {
    ($fn_name:ident, $env_var:expr, $default_value:expr) => {
        fn $fn_name<'de, D>(deserializer: D) -> Result<bool, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let value = bool::deserialize(deserializer).unwrap_or($default_value);
            Ok(get_env_bool($env_var, value))
        }
    };
}

// Macro spécialisée pour les String
macro_rules! deserialize_string_with_env {
    ($fn_name:ident, $env_var:expr, $default_fn:expr) => {
        fn $fn_name<'de, D>(deserializer: D) -> Result<String, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let value = String::deserialize(deserializer).unwrap_or_else(|_| $default_fn());
            Ok(get_env_string($env_var, value))
        }
    };
    ($fn_name:ident, $env_var:expr, $default_value:expr, literal) => {
        fn $fn_name<'de, D>(deserializer: D) -> Result<String, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let value =
                String::deserialize(deserializer).unwrap_or_else(|_| $default_value.to_string());
            Ok(get_env_string($env_var, value))
        }
    };
}

// Génération de toutes les fonctions avec les macros
deserialize_bool_with_env!(
    deserialize_docker_enabled_with_env,
    "SOZUNE_PROVIDER_DOCKER_ENABLED",
    false
);
deserialize_string_with_env!(
    deserialize_docker_endpoint_with_env,
    "SOZUNE_PROVIDER_DOCKER_ENDPOINT",
    default_docker_endpoint
);
deserialize_bool_with_env!(
    deserialize_docker_expose_by_default_with_env,
    "SOZUNE_PROVIDER_DOCKER_EXPOSE_BY_DEFAULT",
    false
);

deserialize_bool_with_env!(
    deserialize_podman_enabled_with_env,
    "SOZUNE_PROVIDER_PODMAN_ENABLED",
    false
);
deserialize_string_with_env!(
    deserialize_podman_endpoint_with_env,
    "SOZUNE_PROVIDER_PODMAN_ENDPOINT",
    default_podman_endpoint
);
deserialize_bool_with_env!(
    deserialize_podman_expose_by_default_with_env,
    "SOZUNE_PROVIDER_PODMAN_EXPOSE_BY_DEFAULT",
    false
);

deserialize_bool_with_env!(
    deserialize_swarm_enabled_with_env,
    "SOZUNE_PROVIDER_SWARM_ENABLED",
    false
);
deserialize_string_with_env!(
    deserialize_swarm_endpoint_with_env,
    "SOZUNE_PROVIDER_SWARM_ENDPOINT",
    "/var/run/docker.sock",
    literal
);
deserialize_bool_with_env!(
    deserialize_swarm_expose_by_default_with_env,
    "SOZUNE_PROVIDER_SWARM_EXPOSE_BY_DEFAULT",
    false
);
deserialize_string_with_env!(
    deserialize_swarm_network_with_env,
    "SOZUNE_PROVIDER_SWARM_NETWORK",
    "",
    literal
);
deserialize_with_env!(
    deserialize_swarm_refresh_interval_with_env,
    "SOZUNE_PROVIDER_SWARM_REFRESH_INTERVAL",
    u64,
    default_swarm_refresh_interval
);

deserialize_bool_with_env!(
    deserialize_kubernetes_enabled_with_env,
    "SOZUNE_PROVIDER_KUBERNETES_ENABLED",
    false
);
deserialize_string_with_env!(
    deserialize_kubernetes_kubeconfig_with_env,
    "SOZUNE_PROVIDER_KUBERNETES_KUBECONFIG",
    "",
    literal
);
deserialize_string_with_env!(
    deserialize_kubernetes_namespace_with_env,
    "SOZUNE_PROVIDER_KUBERNETES_NAMESPACE",
    "",
    literal
);
deserialize_string_with_env!(
    deserialize_kubernetes_ingress_class_with_env,
    "SOZUNE_PROVIDER_KUBERNETES_INGRESS_CLASS",
    default_kubernetes_ingress_class
);
deserialize_bool_with_env!(
    deserialize_kubernetes_expose_by_default_with_env,
    "SOZUNE_PROVIDER_KUBERNETES_EXPOSE_BY_DEFAULT",
    false
);

deserialize_bool_with_env!(
    deserialize_nomad_enabled_with_env,
    "SOZUNE_PROVIDER_NOMAD_ENABLED",
    false
);
deserialize_string_with_env!(
    deserialize_nomad_endpoint_with_env,
    "SOZUNE_PROVIDER_NOMAD_ENDPOINT",
    default_nomad_endpoint
);
deserialize_string_with_env!(
    deserialize_nomad_token_with_env,
    "SOZUNE_PROVIDER_NOMAD_TOKEN",
    "",
    literal
);
deserialize_string_with_env!(
    deserialize_nomad_namespace_with_env,
    "SOZUNE_PROVIDER_NOMAD_NAMESPACE",
    "",
    literal
);
deserialize_with_env!(
    deserialize_nomad_poll_interval_with_env,
    "SOZUNE_PROVIDER_NOMAD_POLL_INTERVAL",
    u64,
    default_nomad_poll_interval
);
deserialize_bool_with_env!(
    deserialize_nomad_expose_by_default_with_env,
    "SOZUNE_PROVIDER_NOMAD_EXPOSE_BY_DEFAULT",
    false
);

deserialize_bool_with_env!(
    deserialize_consul_enabled_with_env,
    "SOZUNE_PROVIDER_CONSUL_ENABLED",
    false
);
deserialize_string_with_env!(
    deserialize_consul_endpoint_with_env,
    "SOZUNE_PROVIDER_CONSUL_ENDPOINT",
    default_consul_endpoint
);
deserialize_string_with_env!(
    deserialize_consul_token_with_env,
    "SOZUNE_PROVIDER_CONSUL_TOKEN",
    "",
    literal
);
deserialize_string_with_env!(
    deserialize_consul_datacenter_with_env,
    "SOZUNE_PROVIDER_CONSUL_DATACENTER",
    "",
    literal
);
deserialize_with_env!(
    deserialize_consul_poll_interval_with_env,
    "SOZUNE_PROVIDER_CONSUL_POLL_INTERVAL",
    u64,
    default_consul_poll_interval
);
deserialize_bool_with_env!(
    deserialize_consul_expose_by_default_with_env,
    "SOZUNE_PROVIDER_CONSUL_EXPOSE_BY_DEFAULT",
    false
);

deserialize_bool_with_env!(
    deserialize_config_file_enabled_with_env,
    "SOZUNE_PROVIDER_CONFIG_FILE_ENABLED",
    false
);
deserialize_string_with_env!(
    deserialize_config_file_path_with_env,
    "SOZUNE_PROVIDER_CONFIG_FILE_PATH",
    "/etc/sozune/config.yaml",
    literal
);
deserialize_bool_with_env!(
    deserialize_config_file_watch_with_env,
    "SOZUNE_PROVIDER_CONFIG_FILE_WATCH",
    default_config_file_watch()
);

deserialize_bool_with_env!(
    deserialize_api_enabled_with_env,
    "SOZUNE_API_ENABLED",
    false
);
deserialize_string_with_env!(
    deserialize_api_listen_address_with_env,
    "SOZUNE_API_LISTEN_ADDRESS",
    default_api_listen_address
);

deserialize_with_env!(
    deserialize_max_buffers_with_env,
    "SOZUNE_PROXY_MAX_BUFFERS",
    usize,
    default_max_buffers
);
deserialize_with_env!(
    deserialize_buffer_size_with_env,
    "SOZUNE_PROXY_BUFFER_SIZE",
    usize,
    default_buffer_size
);
deserialize_with_env!(
    deserialize_startup_delay_ms_with_env,
    "SOZUNE_PROXY_STARTUP_DELAY_MS",
    u64,
    default_startup_delay_ms
);
deserialize_with_env!(
    deserialize_cluster_setup_delay_ms_with_env,
    "SOZUNE_PROXY_CLUSTER_SETUP_DELAY_MS",
    u64,
    default_cluster_setup_delay_ms
);
deserialize_with_env!(
    deserialize_reload_debounce_ms_with_env,
    "SOZUNE_PROXY_RELOAD_DEBOUNCE_MS",
    u64,
    default_reload_debounce_ms
);
deserialize_with_env!(
    deserialize_metrics_poll_timeout_ms_with_env,
    "SOZUNE_PROXY_METRICS_POLL_TIMEOUT_MS",
    u64,
    default_metrics_poll_timeout_ms
);
deserialize_with_env!(
    deserialize_command_buffer_max_bytes_with_env,
    "SOZUNE_PROXY_COMMAND_BUFFER_MAX_BYTES",
    u64,
    default_command_buffer_max_bytes
);

deserialize_bool_with_env!(
    deserialize_acme_enabled_with_env,
    "SOZUNE_ACME_ENABLED",
    false
);
deserialize_string_with_env!(
    deserialize_acme_email_with_env,
    "SOZUNE_ACME_EMAIL",
    "",
    literal
);
deserialize_string_with_env!(
    deserialize_acme_certs_dir_with_env,
    "SOZUNE_ACME_CERTS_DIR",
    default_acme_certs_dir
);
deserialize_bool_with_env!(
    deserialize_acme_staging_with_env,
    "SOZUNE_ACME_STAGING",
    true
);
deserialize_with_env!(
    deserialize_acme_challenge_port_with_env,
    "SOZUNE_ACME_CHALLENGE_PORT",
    u16,
    default_acme_challenge_port
);
deserialize_with_env!(
    deserialize_middleware_port_with_env,
    "SOZUNE_MIDDLEWARE_PORT",
    u16,
    default_middleware_port
);

deserialize_bool_with_env!(
    deserialize_http_provider_enabled_with_env,
    "SOZUNE_PROVIDER_HTTP_ENABLED",
    false
);
deserialize_string_with_env!(
    deserialize_http_provider_url_with_env,
    "SOZUNE_PROVIDER_HTTP_URL",
    "",
    literal
);
deserialize_with_env!(
    deserialize_http_provider_poll_interval_with_env,
    "SOZUNE_PROVIDER_HTTP_POLL_INTERVAL",
    u64,
    default_http_provider_poll_interval
);
deserialize_string_with_env!(
    deserialize_http_provider_auth_header_with_env,
    "SOZUNE_PROVIDER_HTTP_AUTH_HEADER",
    "",
    literal
);
deserialize_string_with_env!(
    deserialize_http_provider_auth_value_with_env,
    "SOZUNE_PROVIDER_HTTP_AUTH_VALUE",
    "",
    literal
);

deserialize_bool_with_env!(
    deserialize_dashboard_enabled_with_env,
    "SOZUNE_DASHBOARD_ENABLED",
    false
);
deserialize_string_with_env!(
    deserialize_dashboard_listen_address_with_env,
    "SOZUNE_DASHBOARD_LISTEN_ADDRESS",
    default_dashboard_listen_address
);
deserialize_bool_with_env!(
    deserialize_metrics_enabled_with_env,
    "SOZUNE_METRICS_ENABLED",
    false
);
deserialize_string_with_env!(
    deserialize_metrics_listen_address_with_env,
    "SOZUNE_METRICS_LISTEN_ADDRESS",
    default_metrics_listen_address
);

pub(crate) fn env_bool(var: &str) -> Option<bool> {
    std::env::var(var)
        .ok()
        .and_then(|v| match v.to_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Some(true),
            "false" | "0" | "no" | "off" => Some(false),
            _ => None,
        })
}

fn env_string(var: &str) -> Option<String> {
    std::env::var(var).ok()
}

fn env_parse<T: std::str::FromStr>(var: &str) -> Option<T> {
    std::env::var(var).ok().and_then(|v| v.parse::<T>().ok())
}

impl AppConfig {
    /// Apply `SOZUNE_*` environment variable overrides on top of the current
    /// config. Required for the path where no YAML file is present: the serde
    /// deserializers that normally consume env vars are bypassed entirely when
    /// `AppConfig::default()` is used directly.
    pub fn apply_env_overrides(&mut self) {
        self.providers.apply_env_overrides();
        self.api.apply_env_overrides();
        self.proxy.apply_env_overrides();
        self.middleware.apply_env_overrides();
        self.dashboard.apply_env_overrides();
        self.metrics.apply_env_overrides();
        self.log.apply_env_overrides();
        self.tracing.apply_env_overrides();

        let acme_env_present = std::env::var("SOZUNE_ACME_ENABLED").is_ok()
            || std::env::var("SOZUNE_ACME_EMAIL").is_ok()
            || std::env::var("SOZUNE_ACME_CERTS_DIR").is_ok()
            || std::env::var("SOZUNE_ACME_STAGING").is_ok()
            || std::env::var("SOZUNE_ACME_CHALLENGE_PORT").is_ok();
        if acme_env_present || self.acme.is_some() {
            let acme = self.acme.get_or_insert_with(|| AcmeConfig {
                enabled: false,
                email: String::new(),
                certs_dir: default_acme_certs_dir(),
                staging: default_acme_staging(),
                challenge_port: default_acme_challenge_port(),
                tls_alpn_port: default_acme_tls_alpn_port(),
                resolvers: HashMap::new(),
            });
            acme.apply_env_overrides();
        }
    }
}

impl ProvidersConfig {
    fn apply_env_overrides(&mut self) {
        let docker_env = std::env::var("SOZUNE_PROVIDER_DOCKER_ENABLED").is_ok()
            || std::env::var("SOZUNE_PROVIDER_DOCKER_ENDPOINT").is_ok()
            || std::env::var("SOZUNE_PROVIDER_DOCKER_EXPOSE_BY_DEFAULT").is_ok();
        if docker_env || self.docker.is_some() {
            self.docker
                .get_or_insert_with(DockerConfig::default)
                .apply_env_overrides();
        }

        let podman_env = std::env::var("SOZUNE_PROVIDER_PODMAN_ENABLED").is_ok()
            || std::env::var("SOZUNE_PROVIDER_PODMAN_ENDPOINT").is_ok()
            || std::env::var("SOZUNE_PROVIDER_PODMAN_EXPOSE_BY_DEFAULT").is_ok();
        if podman_env || self.podman.is_some() {
            self.podman
                .get_or_insert_with(PodmanConfig::default)
                .apply_env_overrides();
        }

        let swarm_env = std::env::var("SOZUNE_PROVIDER_SWARM_ENABLED").is_ok()
            || std::env::var("SOZUNE_PROVIDER_SWARM_ENDPOINT").is_ok()
            || std::env::var("SOZUNE_PROVIDER_SWARM_EXPOSE_BY_DEFAULT").is_ok()
            || std::env::var("SOZUNE_PROVIDER_SWARM_NETWORK").is_ok()
            || std::env::var("SOZUNE_PROVIDER_SWARM_REFRESH_INTERVAL").is_ok();
        if swarm_env || self.swarm.is_some() {
            self.swarm
                .get_or_insert_with(SwarmConfig::default)
                .apply_env_overrides();
        }

        let kubernetes_env = std::env::var("SOZUNE_PROVIDER_KUBERNETES_ENABLED").is_ok()
            || std::env::var("SOZUNE_PROVIDER_KUBERNETES_KUBECONFIG").is_ok()
            || std::env::var("SOZUNE_PROVIDER_KUBERNETES_NAMESPACE").is_ok()
            || std::env::var("SOZUNE_PROVIDER_KUBERNETES_INGRESS_CLASS").is_ok()
            || std::env::var("SOZUNE_PROVIDER_KUBERNETES_EXPOSE_BY_DEFAULT").is_ok()
            || std::env::var("SOZUNE_PROVIDER_KUBERNETES_PUBLISH_SERVICE").is_ok();
        if kubernetes_env || self.kubernetes.is_some() {
            self.kubernetes
                .get_or_insert_with(KubernetesConfig::default)
                .apply_env_overrides();
        }

        let nomad_env = std::env::var("SOZUNE_PROVIDER_NOMAD_ENABLED").is_ok()
            || std::env::var("SOZUNE_PROVIDER_NOMAD_ENDPOINT").is_ok()
            || std::env::var("SOZUNE_PROVIDER_NOMAD_TOKEN").is_ok()
            || std::env::var("SOZUNE_PROVIDER_NOMAD_NAMESPACE").is_ok()
            || std::env::var("SOZUNE_PROVIDER_NOMAD_POLL_INTERVAL").is_ok()
            || std::env::var("SOZUNE_PROVIDER_NOMAD_EXPOSE_BY_DEFAULT").is_ok();
        if nomad_env || self.nomad.is_some() {
            self.nomad
                .get_or_insert_with(NomadConfig::default)
                .apply_env_overrides();
        }

        let ring_env = std::env::var("SOZUNE_PROVIDER_RING_ENABLED").is_ok()
            || std::env::var("SOZUNE_PROVIDER_RING_ENDPOINT").is_ok()
            || std::env::var("SOZUNE_PROVIDER_RING_TOKEN").is_ok()
            || std::env::var("SOZUNE_PROVIDER_RING_POLL_INTERVAL").is_ok()
            || std::env::var("SOZUNE_PROVIDER_RING_EXPOSE_BY_DEFAULT").is_ok();
        if ring_env || self.ring.is_some() {
            self.ring
                .get_or_insert_with(RingConfig::default)
                .apply_env_overrides();
        }

        let etcd_env = [
            "ENABLED",
            "ENDPOINT",
            "ROOT_KEY",
            "USERNAME",
            "PASSWORD",
            "POLL_INTERVAL",
            "EXPOSE_BY_DEFAULT",
        ]
        .iter()
        .any(|v| std::env::var(format!("SOZUNE_PROVIDER_ETCD_{v}")).is_ok());
        if etcd_env || self.etcd.is_some() {
            self.etcd
                .get_or_insert_with(EtcdConfig::default)
                .apply_env_overrides();
        }

        let redis_env = [
            "ENABLED",
            "ENDPOINT",
            "ROOT_KEY",
            "USERNAME",
            "PASSWORD",
            "DB",
            "POLL_INTERVAL",
            "EXPOSE_BY_DEFAULT",
        ]
        .iter()
        .any(|v| std::env::var(format!("SOZUNE_PROVIDER_REDIS_{v}")).is_ok());
        if redis_env || self.redis.is_some() {
            self.redis
                .get_or_insert_with(RedisConfig::default)
                .apply_env_overrides();
        }

        let config_file_env = std::env::var("SOZUNE_PROVIDER_CONFIG_FILE_ENABLED").is_ok()
            || std::env::var("SOZUNE_PROVIDER_CONFIG_FILE_PATH").is_ok()
            || std::env::var("SOZUNE_PROVIDER_CONFIG_FILE_WATCH").is_ok();
        if config_file_env || self.config_file.is_some() {
            self.config_file
                .get_or_insert_with(|| ConfigFileConfig {
                    enabled: false,
                    path: String::new(),
                    watch: default_config_file_watch(),
                })
                .apply_env_overrides();
        }

        let http_env = std::env::var("SOZUNE_PROVIDER_HTTP_ENABLED").is_ok()
            || std::env::var("SOZUNE_PROVIDER_HTTP_URL").is_ok()
            || std::env::var("SOZUNE_PROVIDER_HTTP_POLL_INTERVAL").is_ok()
            || std::env::var("SOZUNE_PROVIDER_HTTP_AUTH_HEADER").is_ok()
            || std::env::var("SOZUNE_PROVIDER_HTTP_AUTH_VALUE").is_ok();
        if http_env || self.http.is_some() {
            self.http
                .get_or_insert_with(|| HttpProviderConfig {
                    enabled: false,
                    url: String::new(),
                    poll_interval: default_http_provider_poll_interval(),
                    auth_header: String::new(),
                    auth_value: String::new(),
                })
                .apply_env_overrides();
        }
    }
}

impl DockerConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_bool("SOZUNE_PROVIDER_DOCKER_ENABLED") {
            self.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_DOCKER_ENDPOINT") {
            self.endpoint = v;
        }
        if let Some(v) = env_bool("SOZUNE_PROVIDER_DOCKER_EXPOSE_BY_DEFAULT") {
            self.expose_by_default = v;
        }
    }
}

impl PodmanConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_bool("SOZUNE_PROVIDER_PODMAN_ENABLED") {
            self.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_PODMAN_ENDPOINT") {
            self.endpoint = v;
        }
        if let Some(v) = env_bool("SOZUNE_PROVIDER_PODMAN_EXPOSE_BY_DEFAULT") {
            self.expose_by_default = v;
        }
    }
}

impl SwarmConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_bool("SOZUNE_PROVIDER_SWARM_ENABLED") {
            self.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_SWARM_ENDPOINT") {
            self.endpoint = v;
        }
        if let Some(v) = env_bool("SOZUNE_PROVIDER_SWARM_EXPOSE_BY_DEFAULT") {
            self.expose_by_default = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_SWARM_NETWORK") {
            self.network = v;
        }
        if let Some(v) = env_parse::<u64>("SOZUNE_PROVIDER_SWARM_REFRESH_INTERVAL") {
            self.refresh_interval = v;
        }
    }
}

impl KubernetesConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_bool("SOZUNE_PROVIDER_KUBERNETES_ENABLED") {
            self.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_KUBERNETES_KUBECONFIG") {
            self.kubeconfig = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_KUBERNETES_NAMESPACE") {
            self.namespace = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_KUBERNETES_INGRESS_CLASS") {
            self.ingress_class = v;
        }
        if let Some(v) = env_bool("SOZUNE_PROVIDER_KUBERNETES_EXPOSE_BY_DEFAULT") {
            self.expose_by_default = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_KUBERNETES_PUBLISH_SERVICE") {
            self.publish_service = v;
        }
    }
}

impl NomadConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_bool("SOZUNE_PROVIDER_NOMAD_ENABLED") {
            self.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_NOMAD_ENDPOINT") {
            self.endpoint = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_NOMAD_TOKEN") {
            self.token = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_NOMAD_NAMESPACE") {
            self.namespace = v;
        }
        if let Some(v) = env_parse::<u64>("SOZUNE_PROVIDER_NOMAD_POLL_INTERVAL") {
            self.poll_interval = v;
        }
        if let Some(v) = env_bool("SOZUNE_PROVIDER_NOMAD_EXPOSE_BY_DEFAULT") {
            self.expose_by_default = v;
        }
    }
}

impl RingConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_bool("SOZUNE_PROVIDER_RING_ENABLED") {
            self.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_RING_ENDPOINT") {
            self.endpoint = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_RING_TOKEN") {
            self.token = v;
        }
        if let Some(v) = env_parse::<u64>("SOZUNE_PROVIDER_RING_POLL_INTERVAL") {
            self.poll_interval = v;
        }
        if let Some(v) = env_bool("SOZUNE_PROVIDER_RING_EXPOSE_BY_DEFAULT") {
            self.expose_by_default = v;
        }
    }
}

impl EtcdConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_bool("SOZUNE_PROVIDER_ETCD_ENABLED") {
            self.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_ETCD_ENDPOINT") {
            self.endpoint = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_ETCD_ROOT_KEY") {
            self.root_key = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_ETCD_USERNAME") {
            self.username = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_ETCD_PASSWORD") {
            self.password = v;
        }
        if let Some(v) = env_parse::<u64>("SOZUNE_PROVIDER_ETCD_POLL_INTERVAL") {
            self.poll_interval = v;
        }
        if let Some(v) = env_bool("SOZUNE_PROVIDER_ETCD_EXPOSE_BY_DEFAULT") {
            self.expose_by_default = v;
        }
    }
}

impl RedisConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_bool("SOZUNE_PROVIDER_REDIS_ENABLED") {
            self.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_REDIS_ENDPOINT") {
            self.endpoint = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_REDIS_ROOT_KEY") {
            self.root_key = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_REDIS_USERNAME") {
            self.username = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_REDIS_PASSWORD") {
            self.password = v;
        }
        if let Some(v) = env_parse::<i64>("SOZUNE_PROVIDER_REDIS_DB") {
            self.db = Some(v);
        }
        if let Some(v) = env_parse::<u64>("SOZUNE_PROVIDER_REDIS_POLL_INTERVAL") {
            self.poll_interval = v;
        }
        if let Some(v) = env_bool("SOZUNE_PROVIDER_REDIS_EXPOSE_BY_DEFAULT") {
            self.expose_by_default = v;
        }
    }
}

impl ConfigFileConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_bool("SOZUNE_PROVIDER_CONFIG_FILE_ENABLED") {
            self.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_CONFIG_FILE_PATH") {
            self.path = v;
        }
        if let Some(v) = env_bool("SOZUNE_PROVIDER_CONFIG_FILE_WATCH") {
            self.watch = v;
        }
    }
}

impl HttpProviderConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_bool("SOZUNE_PROVIDER_HTTP_ENABLED") {
            self.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_HTTP_URL") {
            self.url = v;
        }
        if let Some(v) = env_parse::<u64>("SOZUNE_PROVIDER_HTTP_POLL_INTERVAL") {
            self.poll_interval = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_HTTP_AUTH_HEADER") {
            self.auth_header = v;
        }
        if let Some(v) = env_string("SOZUNE_PROVIDER_HTTP_AUTH_VALUE") {
            self.auth_value = v;
        }
    }
}

impl ApiConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_bool("SOZUNE_API_ENABLED") {
            self.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_API_LISTEN_ADDRESS") {
            self.listen_address = v;
        }
    }
}

impl ProxyConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_parse::<u16>("SOZUNE_HTTP_PORT") {
            self.http.listen_address = v;
        }
        if let Some(v) = env_parse::<u16>("SOZUNE_HTTPS_PORT") {
            self.https.listen_address = v;
        }
        if let Some(v) = env_parse::<usize>("SOZUNE_PROXY_MAX_BUFFERS") {
            self.max_buffers = v;
        }
        if let Some(v) = env_parse::<usize>("SOZUNE_PROXY_BUFFER_SIZE") {
            self.buffer_size = v;
        }
        if let Some(v) = env_parse::<u64>("SOZUNE_PROXY_STARTUP_DELAY_MS") {
            self.startup_delay_ms = v;
        }
        if let Some(v) = env_parse::<u64>("SOZUNE_PROXY_CLUSTER_SETUP_DELAY_MS") {
            self.cluster_setup_delay_ms = v;
        }
        if let Some(v) = env_parse::<u64>("SOZUNE_PROXY_RELOAD_DEBOUNCE_MS") {
            self.reload_debounce_ms = v;
        }
        if let Some(v) = env_parse::<u64>("SOZUNE_PROXY_METRICS_POLL_TIMEOUT_MS") {
            self.metrics_poll_timeout_ms = v;
        }
        if let Some(v) = env_parse::<u64>("SOZUNE_PROXY_COMMAND_BUFFER_MAX_BYTES") {
            self.command_buffer_max_bytes = v;
        }
        if let Some(v) = env_parse::<u32>("SOZUNE_PROXY_TIMEOUT_CLIENT_IDLE") {
            self.timeouts.client_idle = Some(v);
        }
        if let Some(v) = env_parse::<u32>("SOZUNE_PROXY_TIMEOUT_BACKEND_IDLE") {
            self.timeouts.backend_idle = Some(v);
        }
        if let Some(v) = env_parse::<u32>("SOZUNE_PROXY_TIMEOUT_BACKEND_CONNECT") {
            self.timeouts.backend_connect = Some(v);
        }
        if let Some(v) = env_parse::<u32>("SOZUNE_PROXY_TIMEOUT_REQUEST") {
            self.timeouts.request = Some(v);
        }
    }
}

impl MiddlewareConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_parse::<u16>("SOZUNE_MIDDLEWARE_PORT") {
            self.port = v;
        }
    }
}

impl LogConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_string("SOZUNE_LOG_FORMAT") {
            match v.trim().to_ascii_lowercase().as_str() {
                "json" => self.format = LogFormat::Json,
                "text" => self.format = LogFormat::Text,
                other => {
                    // Unknown value: keep the current format. A warning here
                    // would predate tracing init, so we stay silent and let the
                    // documented default stand.
                    let _ = other;
                }
            }
        }
    }
}

impl TracingConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_bool("SOZUNE_TRACING_ENABLED") {
            self.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_TRACING_ENDPOINT") {
            self.endpoint = Some(v);
        }
        if let Some(v) = env_string("SOZUNE_TRACING_SERVICE_NAME") {
            self.service_name = v;
        }
        if let Some(v) = env_string("SOZUNE_TRACING_SAMPLER") {
            self.sampler = v;
        }
        self.exporter.apply_env_overrides("SOZUNE_TRACING");
    }
}

impl OtlpExporterConfig {
    /// Overrides from `<prefix>_PROTOCOL`, `<prefix>_HEADERS`,
    /// `<prefix>_RESOURCE_ATTRIBUTES` and `<prefix>_TLS_CA|CERT|KEY`. Headers
    /// and attributes are `key=value` pairs separated by commas, as in
    /// `OTEL_EXPORTER_OTLP_HEADERS`.
    fn apply_env_overrides(&mut self, prefix: &str) {
        if let Some(v) = env_string(&format!("{prefix}_PROTOCOL")) {
            match v.to_lowercase().as_str() {
                "grpc" => self.protocol = OtlpProtocol::Grpc,
                "http" => self.protocol = OtlpProtocol::Http,
                other => {
                    eprintln!("ignoring {prefix}_PROTOCOL={other}: expected grpc or http");
                }
            }
        }
        if let Some(v) = env_string(&format!("{prefix}_HEADERS")) {
            self.headers = parse_key_value_list(&v);
        }
        if let Some(v) = env_string(&format!("{prefix}_RESOURCE_ATTRIBUTES")) {
            self.resource_attributes = parse_key_value_list(&v);
        }
        if let Some(v) = env_string(&format!("{prefix}_TLS_CA")) {
            self.tls.ca = Some(v);
        }
        if let Some(v) = env_string(&format!("{prefix}_TLS_CERT")) {
            self.tls.cert = Some(v);
        }
        if let Some(v) = env_string(&format!("{prefix}_TLS_KEY")) {
            self.tls.key = Some(v);
        }
    }
}

/// Parse `key1=value1,key2=value2`, as `OTEL_EXPORTER_OTLP_HEADERS`: values
/// are URL-decoded, so `%2C` puts a comma in one. Entries without `=` or with
/// an empty key are skipped; keys and values are trimmed.
fn parse_key_value_list(raw: &str) -> BTreeMap<String, String> {
    raw.split(',')
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            let key = key.trim();
            if key.is_empty() {
                return None;
            }
            let value = percent_encoding::percent_decode_str(value.trim()).decode_utf8_lossy();
            Some((key.to_string(), value.into_owned()))
        })
        .collect()
}

impl DashboardConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_bool("SOZUNE_DASHBOARD_ENABLED") {
            self.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_DASHBOARD_LISTEN_ADDRESS") {
            self.listen_address = v;
        }
    }
}

impl MetricsConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_bool("SOZUNE_METRICS_ENABLED") {
            self.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_METRICS_LISTEN_ADDRESS") {
            self.listen_address = v;
        }
        if let Some(v) = env_bool("SOZUNE_METRICS_OTLP_ENABLED") {
            self.otlp.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_METRICS_OTLP_ENDPOINT") {
            self.otlp.endpoint = Some(v);
        }
        if let Some(v) = env_string("SOZUNE_METRICS_OTLP_SERVICE_NAME") {
            self.otlp.service_name = v;
        }
        if let Some(v) =
            env_string("SOZUNE_METRICS_OTLP_PUSH_INTERVAL").and_then(|v| v.parse().ok())
        {
            self.otlp.push_interval = v;
        }
        self.otlp
            .exporter
            .apply_env_overrides("SOZUNE_METRICS_OTLP");
    }
}

impl AcmeConfig {
    fn apply_env_overrides(&mut self) {
        if let Some(v) = env_bool("SOZUNE_ACME_ENABLED") {
            self.enabled = v;
        }
        if let Some(v) = env_string("SOZUNE_ACME_EMAIL") {
            self.email = v;
        }
        if let Some(v) = env_string("SOZUNE_ACME_CERTS_DIR") {
            self.certs_dir = v;
        }
        if let Some(v) = env_bool("SOZUNE_ACME_STAGING") {
            self.staging = v;
        }
        if let Some(v) = env_parse::<u16>("SOZUNE_ACME_CHALLENGE_PORT") {
            self.challenge_port = v;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_env::ENV_LOCK;

    /// RAII helper: sets `SOZUNE_*` vars on construction, removes them on drop.
    /// Use together with `ENV_LOCK` to keep tests isolated.
    struct EnvGuard {
        keys: Vec<&'static str>,
    }

    impl EnvGuard {
        fn new(vars: &[(&'static str, &str)]) -> Self {
            let keys = vars.iter().map(|(k, _)| *k).collect();
            unsafe {
                for (k, v) in vars {
                    std::env::set_var(k, v);
                }
            }
            Self { keys }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            unsafe {
                for k in &self.keys {
                    std::env::remove_var(k);
                }
            }
        }
    }

    #[test]
    fn apply_env_overrides_on_default_config_populates_optional_providers() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::new(&[
            ("SOZUNE_PROVIDER_DOCKER_ENABLED", "true"),
            ("SOZUNE_PROVIDER_DOCKER_EXPOSE_BY_DEFAULT", "false"),
            ("SOZUNE_PROVIDER_CONFIG_FILE_ENABLED", "true"),
            (
                "SOZUNE_PROVIDER_CONFIG_FILE_PATH",
                "/etc/sozune/entrypoints.yaml",
            ),
            ("SOZUNE_PROVIDER_CONFIG_FILE_WATCH", "true"),
            ("SOZUNE_HTTP_PORT", "8080"),
            ("SOZUNE_HTTPS_PORT", "8443"),
            ("SOZUNE_ACME_ENABLED", "true"),
            ("SOZUNE_ACME_EMAIL", "ops@example.com"),
            ("SOZUNE_ACME_STAGING", "false"),
            ("SOZUNE_ACME_CERTS_DIR", "/certs"),
            ("SOZUNE_API_ENABLED", "false"),
            ("SOZUNE_DASHBOARD_ENABLED", "false"),
        ]);

        let mut config = AppConfig::default();
        config.apply_env_overrides();

        let docker = config
            .providers
            .docker
            .expect("docker provider should be materialised");
        assert!(docker.enabled);
        assert!(!docker.expose_by_default);

        let cfg_file = config
            .providers
            .config_file
            .expect("config_file provider should be materialised");
        assert!(cfg_file.enabled);
        assert_eq!(cfg_file.path, "/etc/sozune/entrypoints.yaml");
        assert!(cfg_file.watch);

        assert_eq!(config.proxy.http.listen_address, 8080);
        assert_eq!(config.proxy.https.listen_address, 8443);

        let acme = config
            .acme
            .expect("acme should be materialised when SOZUNE_ACME_* is set");
        assert!(acme.enabled);
        assert_eq!(acme.email, "ops@example.com");
        assert!(!acme.staging);
        assert_eq!(acme.certs_dir, "/certs");

        assert!(!config.api.enabled);
        assert!(!config.dashboard.enabled);
    }

    #[test]
    fn apply_env_overrides_without_env_keeps_defaults() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Defensively clear anything a previous test might have leaked.
        unsafe {
            for k in [
                "SOZUNE_PROVIDER_DOCKER_ENABLED",
                "SOZUNE_PROVIDER_DOCKER_ENDPOINT",
                "SOZUNE_PROVIDER_DOCKER_EXPOSE_BY_DEFAULT",
                "SOZUNE_PROVIDER_CONFIG_FILE_ENABLED",
                "SOZUNE_PROVIDER_CONFIG_FILE_PATH",
                "SOZUNE_PROVIDER_CONFIG_FILE_WATCH",
                "SOZUNE_PROVIDER_HTTP_ENABLED",
                "SOZUNE_PROVIDER_HTTP_URL",
                "SOZUNE_PROVIDER_HTTP_POLL_INTERVAL",
                "SOZUNE_HTTP_PORT",
                "SOZUNE_HTTPS_PORT",
                "SOZUNE_ACME_ENABLED",
                "SOZUNE_ACME_EMAIL",
                "SOZUNE_ACME_STAGING",
                "SOZUNE_ACME_CERTS_DIR",
                "SOZUNE_ACME_CHALLENGE_PORT",
                "SOZUNE_API_ENABLED",
                "SOZUNE_DASHBOARD_ENABLED",
            ] {
                std::env::remove_var(k);
            }
        }

        let mut config = AppConfig::default();
        config.apply_env_overrides();

        assert!(config.providers.docker.is_none());
        assert!(config.providers.config_file.is_none());
        assert!(config.providers.http.is_none());
        assert!(config.acme.is_none());
        assert_eq!(config.proxy.http.listen_address, 80);
        assert_eq!(config.proxy.https.listen_address, 443);
    }

    #[test]
    fn apply_env_overrides_overrides_yaml_values() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::new(&[
            ("SOZUNE_HTTP_PORT", "8080"),
            ("SOZUNE_PROVIDER_DOCKER_EXPOSE_BY_DEFAULT", "true"),
            ("SOZUNE_ACME_EMAIL", "override@example.com"),
        ]);

        let yaml = r#"
providers:
  docker:
    enabled: true
    expose_by_default: false
api:
  enabled: false
  listen_address: "127.0.0.1:3035"
proxy:
  http:
    listen_address: 80
  https:
    listen_address: 443
acme:
  enabled: true
  email: yaml@example.com
"#;
        let mut config: AppConfig = serde_yaml::from_str(yaml).unwrap();
        config.apply_env_overrides();

        let docker = config.providers.docker.expect("docker present in YAML");
        assert!(docker.enabled, "yaml value preserved when no env override");
        assert!(
            docker.expose_by_default,
            "env should override yaml false → true"
        );

        assert_eq!(
            config.proxy.http.listen_address, 8080,
            "env overrides yaml port"
        );
        assert_eq!(
            config.proxy.https.listen_address, 443,
            "yaml preserved when no env"
        );

        let acme = config.acme.expect("acme present in YAML");
        assert_eq!(acme.email, "override@example.com");
        assert!(acme.enabled, "yaml-only fields untouched");
    }

    /// Static config's middlewares keep their options as the label text
    /// they stand for, whatever YAML type they are written in.
    #[test]
    fn middlewares_are_read_as_label_values() {
        let yaml = r#"
providers: {}
api:
  enabled: false
proxy:
  http:
    listen_address: 80
  https:
    listen_address: 443
middlewares:
  secure:
    headers.response.X-Frame-Options: DENY
    compress: true
    ratelimit.average: 100
"#;
        let config: AppConfig = serde_yaml::from_str(yaml).unwrap();
        let secure = &config.middlewares["secure"];
        assert_eq!(secure["headers.response.X-Frame-Options"], "DENY");
        assert_eq!(secure["compress"], "true");
        assert_eq!(secure["ratelimit.average"], "100");
    }

    #[test]
    fn omitted_keys_keep_their_defaults() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let yaml = r#"
providers:
  docker:
    enabled: true
  podman:
    enabled: true
  config_file:
    enabled: true
    path: /etc/sozune/entrypoints.yaml
api:
  enabled: true
proxy:
  http:
    listen_address: 80
  https:
    listen_address: 443
"#;
        let config: AppConfig = serde_yaml::from_str(yaml).unwrap();

        assert_eq!(config.api.listen_address, default_api_listen_address());
        let providers = config.providers;
        assert_eq!(
            providers.docker.expect("docker present").endpoint,
            default_docker_endpoint()
        );
        assert_eq!(
            providers.podman.expect("podman present").endpoint,
            default_podman_endpoint()
        );
        assert!(providers.config_file.expect("config_file present").watch);
    }

    #[test]
    fn apply_env_overrides_enables_metrics_listener_without_yaml() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::new(&[
            ("SOZUNE_METRICS_ENABLED", "true"),
            ("SOZUNE_METRICS_LISTEN_ADDRESS", "0.0.0.0:9100"),
        ]);

        // Env-only deployment: no config file, so `apply_env_overrides` is the
        // only path that can turn the metrics listener on.
        let mut config = AppConfig::default();
        assert!(!config.metrics.enabled, "disabled by default");
        config.apply_env_overrides();

        assert!(config.metrics.enabled, "env enables the metrics listener");
        assert_eq!(config.metrics.listen_address, "0.0.0.0:9100");
    }

    #[test]
    fn otlp_exporter_settings_parse_on_tracing_and_metrics() {
        let yaml = r#"
api:
  users: []
providers: {}
proxy:
  http:
    listen_address: 80
  https:
    listen_address: 443
tracing:
  enabled: true
  endpoint: "https://otlp.example.com"
  protocol: http
  headers:
    x-api-key: secret
  resource_attributes:
    deployment.environment: prod
  tls:
    ca: /etc/sozune/ca.pem
metrics:
  otlp:
    enabled: true
    protocol: grpc
    headers:
      authorization: "Bearer t"
"#;
        let config: AppConfig = serde_yaml::from_str(yaml).unwrap();
        let tracing = &config.tracing.exporter;
        assert_eq!(tracing.protocol, OtlpProtocol::Http);
        assert_eq!(tracing.headers["x-api-key"], "secret");
        assert_eq!(
            tracing.resource_attributes["deployment.environment"],
            "prod"
        );
        assert_eq!(tracing.tls.ca.as_deref(), Some("/etc/sozune/ca.pem"));
        assert_eq!(config.tracing.sampler, default_tracing_sampler());
        let metrics = &config.metrics.otlp.exporter;
        assert_eq!(metrics.protocol, OtlpProtocol::Grpc);
        assert_eq!(metrics.headers["authorization"], "Bearer t");
    }

    #[test]
    fn otlp_exporter_settings_come_from_env() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::new(&[
            ("SOZUNE_METRICS_OTLP_PROTOCOL", "http"),
            (
                "SOZUNE_METRICS_OTLP_HEADERS",
                "x-api-key=secret, dd-site = eu",
            ),
            (
                "SOZUNE_METRICS_OTLP_RESOURCE_ATTRIBUTES",
                "deployment.environment=prod",
            ),
            ("SOZUNE_METRICS_OTLP_TLS_CA", "/ca.pem"),
        ]);
        let mut config = AppConfig::default();
        config.apply_env_overrides();
        let exporter = &config.metrics.otlp.exporter;
        assert_eq!(exporter.protocol, OtlpProtocol::Http);
        assert_eq!(exporter.headers["x-api-key"], "secret");
        assert_eq!(exporter.headers["dd-site"], "eu");
        assert_eq!(
            exporter.resource_attributes["deployment.environment"],
            "prod"
        );
        assert_eq!(exporter.tls.ca.as_deref(), Some("/ca.pem"));
    }

    #[test]
    fn otlp_endpoint_defaults_to_the_protocol_port() {
        let mut cfg = TracingConfig::default();
        assert_eq!(cfg.endpoint(), "http://127.0.0.1:4317");
        cfg.exporter.protocol = OtlpProtocol::Http;
        assert_eq!(cfg.endpoint(), "http://127.0.0.1:4318");
        // An endpoint set explicitly is kept, even on the other protocol's port.
        cfg.endpoint = Some("http://127.0.0.1:4317".to_string());
        assert_eq!(cfg.endpoint(), "http://127.0.0.1:4317");
    }

    #[test]
    fn key_value_list_skips_malformed_entries() {
        let parsed = parse_key_value_list("a=1,novalue,=x, b = 2 ,c=x=y,d=Bearer%20t%2Cu");
        assert_eq!(
            parsed,
            BTreeMap::from([
                ("a".to_string(), "1".to_string()),
                ("b".to_string(), "2".to_string()),
                ("c".to_string(), "x=y".to_string()),
                ("d".to_string(), "Bearer t,u".to_string()),
            ])
        );
    }

    #[test]
    fn test_default_values() {
        assert_eq!(default_http_port(), 80);
        assert_eq!(default_https_port(), 443);
        assert_eq!(default_max_buffers(), 500);
        assert_eq!(default_buffer_size(), 16393);
        assert_eq!(default_startup_delay_ms(), 1000);
        assert_eq!(default_cluster_setup_delay_ms(), 500);
        assert_eq!(default_reload_debounce_ms(), 500);
        assert_eq!(default_metrics_poll_timeout_ms(), 200);
        assert_eq!(default_command_buffer_max_bytes(), 65536);
    }

    #[test]
    fn test_get_env_port_with_valid_env() {
        unsafe {
            std::env::set_var("TEST_PORT", "9000");
            let result = get_env_port("TEST_PORT", 8080);
            assert_eq!(result, 9000);
            std::env::remove_var("TEST_PORT");
        }
    }

    #[test]
    fn test_get_env_port_with_invalid_env() {
        unsafe {
            std::env::set_var("TEST_PORT_INVALID", "not_a_number");
            let result = get_env_port("TEST_PORT_INVALID", 8080);
            assert_eq!(result, 8080);
            std::env::remove_var("TEST_PORT_INVALID");
        }
    }

    #[test]
    fn test_get_env_port_no_env() {
        let result = get_env_port("NON_EXISTENT_PORT", 3000);
        assert_eq!(result, 3000);
    }

    #[test]
    fn test_proxy_config_deserialization() {
        // Take ENV_LOCK to avoid seeing env vars set by sibling tests; the
        // serde deserializers honour SOZUNE_* env vars even on a YAML-only path.
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            for k in [
                "SOZUNE_HTTP_PORT",
                "SOZUNE_HTTPS_PORT",
                "SOZUNE_PROXY_MAX_BUFFERS",
                "SOZUNE_PROXY_BUFFER_SIZE",
                "SOZUNE_PROXY_STARTUP_DELAY_MS",
                "SOZUNE_PROXY_CLUSTER_SETUP_DELAY_MS",
                "SOZUNE_PROXY_RELOAD_DEBOUNCE_MS",
                "SOZUNE_PROXY_METRICS_POLL_TIMEOUT_MS",
                "SOZUNE_PROXY_COMMAND_BUFFER_MAX_BYTES",
            ] {
                std::env::remove_var(k);
            }
        }

        let yaml = r#"
http:
  listen_address: 9080
https:
  listen_address: 9443
max_buffers: 1000
buffer_size: 32768
startup_delay_ms: 2000
cluster_setup_delay_ms: 1000
reload_debounce_ms: 750
metrics_poll_timeout_ms: 250
command_buffer_max_bytes: 131072
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.http.listen_address, 9080);
        assert_eq!(config.https.listen_address, 9443);
        assert_eq!(config.max_buffers, 1000);
        assert_eq!(config.buffer_size, 32768);
        assert_eq!(config.startup_delay_ms, 2000);
        assert_eq!(config.cluster_setup_delay_ms, 1000);
        assert_eq!(config.reload_debounce_ms, 750);
        assert_eq!(config.metrics_poll_timeout_ms, 250);
        assert_eq!(config.command_buffer_max_bytes, 131072);
    }

    #[test]
    fn test_udp_listeners_deserialization() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let yaml = r#"
http:
  listen_address: 80
https:
  listen_address: 443
udp:
  - name: dns
    listen: 53
  - name: syslog
    listen: 514
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.udp.len(), 2);
        assert_eq!(config.udp[0].name, "dns");
        assert_eq!(config.udp[0].listen, 53);
        assert_eq!(config.udp[1].name, "syslog");
        assert_eq!(config.udp[1].listen, 514);
    }

    #[test]
    fn test_tcp_ip_allow_list_deserialization() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let yaml = r#"
http:
  listen_address: 80
https:
  listen_address: 443
tcp:
  - name: postgres
    listen: 5432
    ip_allow_list: ["94.23.3.96", "172.16.0.0/12"]
  - name: redis
    listen: 6379
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.tcp.len(), 2);
        assert_eq!(
            config.tcp[0].ip_allow_list,
            vec!["94.23.3.96".to_string(), "172.16.0.0/12".to_string()]
        );
        // Absent ip_allow_list defaults to empty (allow all).
        assert!(config.tcp[1].ip_allow_list.is_empty());
    }

    #[test]
    fn test_tcp_rate_limit_deserialization() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let yaml = r#"
http:
  listen_address: 80
https:
  listen_address: 443
tcp:
  - name: postgres
    listen: 5432
    rate_limit:
      max_conns: 10
      per_seconds: 3
      exempt: ["172.16.0.0/12"]
  - name: redis
    listen: 6379
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        let rl = config.tcp[0]
            .rate_limit
            .as_ref()
            .expect("rate_limit present");
        assert_eq!(rl.max_conns, 10);
        assert_eq!(rl.per_seconds, 3);
        assert_eq!(rl.exempt, vec!["172.16.0.0/12".to_string()]);
        // Absent rate_limit stays None (no limit).
        assert!(config.tcp[1].rate_limit.is_none());
    }

    #[test]
    fn test_tcp_idle_timeout_deserialization() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let yaml = r#"
http:
  listen_address: 80
https:
  listen_address: 443
tcp:
  - name: postgres
    listen: 5432
    idle_timeout: 3600
  - name: redis
    listen: 6379
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.tcp[0].idle_timeout, Some(3600));
        // Absent idle_timeout stays None (Sōzu's defaults apply).
        assert!(config.tcp[1].idle_timeout.is_none());
    }

    #[test]
    fn test_tcp_connection_limits_deserialization() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let yaml = r#"
http:
  listen_address: 80
https:
  listen_address: 443
tcp:
  - name: postgres
    listen: 5432
    max_connections: 200
    max_connections_per_ip: 20
  - name: redis
    listen: 6379
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.tcp[0].max_connections, Some(200));
        assert_eq!(config.tcp[0].max_connections_per_ip, Some(20));
        // Absent: the worker's capacity, and no share per source.
        assert!(config.tcp[1].max_connections.is_none());
        assert!(config.tcp[1].max_connections_per_ip.is_none());
    }

    #[test]
    fn test_proxy_timeouts_deserialization() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let yaml = r#"
http:
  listen_address: 80
https:
  listen_address: 443
timeouts:
  client_idle: 300
  backend_idle: 120
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.timeouts.client_idle, Some(300));
        assert_eq!(config.timeouts.backend_idle, Some(120));
        // Absent fields stay None (Sōzu's defaults apply).
        assert!(config.timeouts.backend_connect.is_none());
        assert!(config.timeouts.request.is_none());
    }

    #[test]
    fn test_proxy_timeouts_env_overrides() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut config = ProxyConfig::default();
        config.timeouts.client_idle = Some(60);
        unsafe {
            std::env::set_var("SOZUNE_PROXY_TIMEOUT_CLIENT_IDLE", "300");
            std::env::set_var("SOZUNE_PROXY_TIMEOUT_BACKEND_IDLE", "120");
        }
        config.apply_env_overrides();
        unsafe {
            std::env::remove_var("SOZUNE_PROXY_TIMEOUT_CLIENT_IDLE");
            std::env::remove_var("SOZUNE_PROXY_TIMEOUT_BACKEND_IDLE");
        }
        assert_eq!(config.timeouts.client_idle, Some(300));
        assert_eq!(config.timeouts.backend_idle, Some(120));
        assert!(config.timeouts.request.is_none());
    }

    #[test]
    fn test_udp_defaults_to_empty() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let yaml = r#"
http:
  listen_address: 80
https:
  listen_address: 443
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(config.udp.is_empty());
        assert_eq!(config.gateway_ports, GatewayPortsConfig::default());
    }

    #[test]
    fn gateway_ports_take_ports_and_ranges() {
        let yaml = r#"
http:
  listen_address: 80
https:
  listen_address: 443
gateway_ports:
  tcp: [5432, "9000-9099"]
  udp: ["53"]
  https: [8443]
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        let ports = &config.gateway_ports;
        assert!(ports.allows_tcp(5432));
        assert!(ports.allows_tcp(9000));
        assert!(ports.allows_tcp(9099));
        assert!(!ports.allows_tcp(9100));
        assert!(!ports.allows_tcp(53));
        assert!(ports.allows_udp(53));
        assert!(!ports.allows_udp(5432));
        assert!(ports.allows_https(8443));
        assert!(!ports.allows_http(8443));
    }

    #[test]
    fn a_malformed_gateway_port_is_refused() {
        for bad in ["0", "\"9100-9000\"", "\"http\"", "70000", "\"1-\""] {
            let yaml = format!(
                "http:\n  listen_address: 80\nhttps:\n  listen_address: 443\ngateway_ports:\n  tcp: [{bad}]\n"
            );
            assert!(
                serde_yaml::from_str::<ProxyConfig>(&yaml).is_err(),
                "{bad} should be refused"
            );
        }
    }

    #[test]
    fn gateway_listener_names_carry_their_port() {
        assert_eq!(gateway_tcp_port(&gateway_tcp_listener(9000)), Some(9000));
        assert_eq!(gateway_udp_port(&gateway_udp_listener(53)), Some(53));
        assert_eq!(gateway_tcp_port(&gateway_udp_listener(53)), None);
        assert_eq!(gateway_tcp_port("postgres"), None);
    }

    #[test]
    fn test_podman_config_deserialization() {
        let yaml = r#"
enabled: true
endpoint: /run/podman/podman.sock
expose_by_default: true
"#;
        let config: PodmanConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(config.enabled);
        assert_eq!(config.endpoint, "/run/podman/podman.sock");
        assert!(config.expose_by_default);
    }

    #[test]
    fn test_podman_config_defaults() {
        let config = PodmanConfig::default();
        assert!(!config.enabled);
        assert!(!config.expose_by_default);
        assert!(config.endpoint.ends_with("podman.sock"));
    }

    #[test]
    fn test_kubernetes_config_deserialization() {
        let yaml = r#"
enabled: true
kubeconfig: /home/user/.kube/config
namespace: default
ingress_class: sozune
expose_by_default: false
"#;
        let config: KubernetesConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(config.enabled);
        assert_eq!(config.kubeconfig, "/home/user/.kube/config");
        assert_eq!(config.namespace, "default");
        assert_eq!(config.ingress_class, "sozune");
        assert!(!config.expose_by_default);
    }

    #[test]
    fn test_kubernetes_config_defaults() {
        let config = KubernetesConfig::default();
        assert!(!config.enabled);
        assert!(config.kubeconfig.is_empty());
        assert!(config.namespace.is_empty());
        assert_eq!(config.ingress_class, "sozune");
        assert!(!config.expose_by_default);
    }

    #[test]
    fn test_swarm_config_deserialization() {
        let yaml = r#"
enabled: true
endpoint: /var/run/docker.sock
expose_by_default: true
network: traefik-public
refresh_interval: 30
"#;
        let config: SwarmConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(config.enabled);
        assert_eq!(config.endpoint, "/var/run/docker.sock");
        assert!(config.expose_by_default);
        assert_eq!(config.network, "traefik-public");
        assert_eq!(config.refresh_interval, 30);
    }

    #[test]
    fn test_swarm_config_defaults() {
        let config = SwarmConfig::default();
        assert!(!config.enabled);
        assert!(!config.expose_by_default);
        assert_eq!(config.endpoint, "/var/run/docker.sock");
        assert!(config.network.is_empty());
        assert_eq!(config.refresh_interval, 15);
    }

    #[test]
    fn test_swarm_config_partial_yaml_uses_defaults() {
        let yaml = r#"
enabled: true
"#;
        let config: SwarmConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(config.enabled);
        assert_eq!(config.endpoint, "/var/run/docker.sock");
        assert!(!config.expose_by_default);
        assert!(config.network.is_empty());
        assert_eq!(config.refresh_interval, 15);
    }

    #[test]
    fn h2c_is_off_unless_asked_for() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let config: ProxyConfig =
            serde_yaml::from_str("http:\n  listen_address: 9080\nhttps:\n  listen_address: 9443\n")
                .unwrap();
        assert!(!config.http.h2c);
        let config: ProxyConfig = serde_yaml::from_str(
            "http:\n  listen_address: 9080\n  h2c: true\nhttps:\n  listen_address: 9443\n",
        )
        .unwrap();
        assert!(config.http.h2c);
        assert!(config.buffer_size >= H2_MIN_BUFFER_SIZE);
    }

    #[test]
    fn test_proxy_config_with_defaults() {
        // ProxyConfig deserializers read SOZUNE_* env vars; hold the shared
        // lock so a sibling test setting those vars can't bleed in here.
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let yaml = r#"
http:
  listen_address: 9080
https:
  listen_address: 9443
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.http.listen_address, 9080);
        assert_eq!(config.https.listen_address, 9443);
        // Vérifier que les valeurs par défaut sont utilisées
        assert_eq!(config.max_buffers, 500);
        assert_eq!(config.buffer_size, 16393);
        assert_eq!(config.startup_delay_ms, 1000);
        assert_eq!(config.cluster_setup_delay_ms, 500);
        assert_eq!(config.reload_debounce_ms, 500);
        assert_eq!(config.metrics_poll_timeout_ms, 200);
        assert_eq!(config.command_buffer_max_bytes, 65536);
    }

    #[test]
    fn test_proxy_config_tcp_listeners() {
        let yaml = r#"
http:
  listen_address: 80
https:
  listen_address: 443
tcp:
  - name: postgres
    listen: 5432
  - name: mysql
    listen: 3306
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.tcp.len(), 2);
        assert_eq!(config.tcp[0].name, "postgres");
        assert_eq!(config.tcp[0].listen, 5432);
        assert_eq!(config.tcp[1].name, "mysql");
        assert_eq!(config.tcp[1].listen, 3306);
    }

    #[test]
    fn test_proxy_config_tcp_defaults_to_empty() {
        let yaml = r#"
http:
  listen_address: 80
https:
  listen_address: 443
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(config.tcp.is_empty());
    }

    #[test]
    fn https_http2_defaults_to_unset() {
        let yaml = r#"
http:
  listen_address: 80
https:
  listen_address: 443
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(config.https.http2.alpn_protocols.is_none());
        assert!(config.https.http2.disable_http11.is_none());
    }

    #[test]
    fn https_http2_block_is_parsed() {
        let yaml = r#"
http:
  listen_address: 80
https:
  listen_address: 443
  http2:
    alpn_protocols: ["http/1.1"]
    disable_http11: false
"#;
        let config: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(
            config.https.http2.alpn_protocols,
            Some(vec!["http/1.1".to_string()])
        );
        assert_eq!(config.https.http2.disable_http11, Some(false));
    }

    #[test]
    fn log_format_defaults_to_text() {
        assert_eq!(LogConfig::default().format, LogFormat::Text);
        // An AppConfig with no `log:` block also defaults to text.
        let cfg: AppConfig = serde_yaml::from_str("{}").unwrap_or_default();
        assert_eq!(cfg.log.format, LogFormat::Text);
    }

    #[test]
    fn log_format_parses_json_from_yaml() {
        let cfg: LogConfig = serde_yaml::from_str("format: json").unwrap();
        assert_eq!(cfg.format, LogFormat::Json);
        let cfg: LogConfig = serde_yaml::from_str("format: text").unwrap();
        assert_eq!(cfg.format, LogFormat::Text);
    }

    #[test]
    fn log_format_env_override_wins() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = LogConfig::default();
        {
            let _env = EnvGuard::new(&[("SOZUNE_LOG_FORMAT", "json")]);
            cfg.apply_env_overrides();
        }
        assert_eq!(cfg.format, LogFormat::Json);
    }

    #[test]
    fn log_format_env_unknown_value_keeps_current() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = LogConfig {
            format: LogFormat::Json,
        };
        {
            let _env = EnvGuard::new(&[("SOZUNE_LOG_FORMAT", "garbage")]);
            cfg.apply_env_overrides();
        }
        // Unknown value must not silently flip the format.
        assert_eq!(cfg.format, LogFormat::Json);
    }

    #[test]
    fn plugin_reuse_instances_defaults_to_fresh_instances() {
        let plain: PluginConfig =
            serde_json::from_value(serde_json::json!({ "path": "/p.wasm" })).unwrap();
        assert_eq!(plain.reuse_instances, 0);

        let reused: PluginConfig =
            serde_json::from_value(serde_json::json!({ "path": "/p.wasm", "reuse_instances": 8 }))
                .unwrap();
        assert_eq!(reused.reuse_instances, 8);
    }
}
