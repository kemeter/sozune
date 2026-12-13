//! `/metrics` endpoint with two output formats negotiated via `Accept`.
//!
//! Reads the live state (entrypoint store, unhealthy backends, diagnostics,
//! Sōzu worker snapshot) and renders it in either:
//!
//! - Prometheus text exposition `version=0.0.4` (default — what Prometheus
//!   scrapers expect when no `Accept` is sent);
//! - JSON, when the client sends `Accept: application/json`. Same data,
//!   structured for direct consumption by the dashboard or any other client
//!   that prefers to skip the text-parsing step.
//!
//! No moving parts, no background aggregator — every scrape recomputes from
//! authoritative state, so values are always consistent with what the rest of
//! the API would return.
//!
//! Endpoint is intentionally unauthenticated: Prometheus scrapers default to
//! no auth and operators front the API with TLS / network ACLs anyway.

use crate::api::server::AppState;
use crate::labels::diagnostic::Severity;
use crate::model::Protocol;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use std::collections::HashMap;
use std::fmt::Write;
use tracing::error;

const PROM_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";
const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";

pub async fn metrics(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let snap = Snapshot::collect(&state);

    let (body, content_type) = if wants_json(&headers) {
        let body = serde_json::to_string(&snap).unwrap_or_else(|e| {
            error!("metrics: JSON serialization failed: {}", e);
            "{}".to_string()
        });
        (body, JSON_CONTENT_TYPE)
    } else {
        (render_prom(&snap), PROM_CONTENT_TYPE)
    };

    let mut response = (StatusCode::OK, body).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

/// Returns true when the request's `Accept` header asks for JSON. Anything
/// else — including no `Accept`, `*/*`, or the Prometheus content-type — falls
/// back to Prometheus text so existing scrapers are never surprised by a JSON
/// body.
fn wants_json(headers: &HeaderMap) -> bool {
    let Some(accept) = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    accept
        .split(',')
        .map(|part| part.split(';').next().unwrap_or("").trim())
        .any(|media| media.eq_ignore_ascii_case("application/json"))
}

/// Numeric snapshot of every metric we expose, computed once per scrape from
/// the live `AppState`. Both renderers (Prometheus text and JSON) read from
/// this struct so the two formats can never drift on values.
#[derive(Debug, Serialize)]
pub(crate) struct Snapshot {
    #[serde(rename = "static")]
    pub(crate) static_metrics: StaticMetrics,
    pub(crate) proxy: ProxyMetrics,
}

#[derive(Debug, Serialize)]
pub(crate) struct StaticMetrics {
    pub(crate) entrypoints: usize,
    pub(crate) entrypoints_by_protocol: HashMap<&'static str, usize>,
    pub(crate) entrypoints_tls: usize,
    pub(crate) backends: usize,
    pub(crate) backends_unhealthy: usize,
    pub(crate) diagnostics: DiagnosticsCounts,
    pub(crate) acme_enabled: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct DiagnosticsCounts {
    pub(crate) error: usize,
    pub(crate) warn: usize,
    pub(crate) info: usize,
}

#[derive(Debug, Serialize)]
pub(crate) struct ProxyMetrics {
    /// Unix timestamp (seconds) of the last successful Sōzu worker poll.
    /// `0` if no poll has ever succeeded.
    pub(crate) last_poll_seconds: u64,
    /// Per-key proxy counters/gauges as reported by Sōzu workers.
    pub(crate) metrics: HashMap<String, i128>,
    /// Latency histogram for requests served through the Sōzune middleware
    /// layer (measured by Sōzune itself, not polled from Sōzu). Middleware-less
    /// routes are served directly by Sōzu and not counted here. Additive
    /// field — clients that don't know it simply ignore it.
    middleware_request_duration_seconds: RequestDurationMetrics,
    /// Per-status-class response counts for the middleware layer, keyed by
    /// class (`1xx`/`2xx`/`3xx`/`4xx`/`5xx`/`other`). Same scope caveat as the
    /// latency histogram.
    middleware_requests_by_status: HashMap<&'static str, u64>,
    /// How the copies to each route's mirrors ended, one entry per route and
    /// mirror still configured or still copying.
    pub(crate) mirror_copies: Vec<crate::middleware::mirror_metrics::CopiesSnapshot>,
}

/// JSON shape of the request-latency histogram. The Prometheus renderer emits
/// the same numbers as a `histogram` (`_bucket`/`_sum`/`_count`).
#[derive(Debug, Serialize)]
struct RequestDurationMetrics {
    /// Cumulative bucket counts keyed by upper bound in seconds (stringified,
    /// e.g. `"0.005"`). The implicit `+Inf` bucket equals `count`.
    buckets: Vec<(String, u64)>,
    /// Sum of all observed request durations, in seconds.
    sum: f64,
    /// Total number of observed requests.
    count: u64,
}

impl Snapshot {
    pub(crate) fn collect(state: &AppState) -> Self {
        let (entrypoints_total, backends_total, tls_total, by_protocol) = match state.storage.read()
        {
            Ok(guard) => {
                let entrypoints = guard.len();
                let backends: usize = guard.values().map(|e| e.backends.len()).sum();
                let tls = guard.values().filter(|e| e.config.tls).count();
                let mut by_proto: HashMap<&'static str, usize> = HashMap::new();
                for ep in guard.values() {
                    let key = match ep.protocol {
                        Protocol::Http => "http",
                        Protocol::Tcp => "tcp",
                        Protocol::Udp => "udp",
                    };
                    *by_proto.entry(key).or_insert(0) += 1;
                }
                (entrypoints, backends, tls, by_proto)
            }
            Err(e) => {
                error!("metrics: storage lock poisoned: {}", e);
                (0, 0, 0, HashMap::new())
            }
        };

        let unhealthy_total = match state.unhealthy_backends.read() {
            Ok(guard) => guard.len(),
            Err(e) => {
                error!("metrics: unhealthy_backends lock poisoned: {}", e);
                0
            }
        };

        let (errors, warnings, infos) = match state.diagnostics.read() {
            Ok(guard) => {
                let mut e = 0usize;
                let mut w = 0usize;
                let mut i = 0usize;
                for diags in guard.values() {
                    for d in diags {
                        match d.severity() {
                            Severity::Error => e += 1,
                            Severity::Warn => w += 1,
                            Severity::Info => i += 1,
                        }
                    }
                }
                (e, w, i)
            }
            Err(e) => {
                error!("metrics: diagnostics lock poisoned: {}", e);
                (0, 0, 0)
            }
        };

        let proxy = ProxyMetrics::collect(state);

        Snapshot {
            static_metrics: StaticMetrics {
                entrypoints: entrypoints_total,
                entrypoints_by_protocol: by_protocol,
                entrypoints_tls: tls_total,
                backends: backends_total,
                backends_unhealthy: unhealthy_total,
                diagnostics: DiagnosticsCounts {
                    error: errors,
                    warn: warnings,
                    info: infos,
                },
                acme_enabled: state.acme_enabled,
            },
            proxy,
        }
    }
}

impl ProxyMetrics {
    fn collect(state: &AppState) -> Self {
        use crate::proxy::metrics_snapshot::MetricValue;

        // A poisoned Sōzu-snapshot lock only zeroes the *polled* values; the
        // request histogram lives in an independent atomic store, so we still
        // read and report it below.
        let snap = match state.metrics.read() {
            Ok(g) => g.clone(),
            Err(e) => {
                error!("metrics: snapshot lock poisoned: {}", e);
                crate::proxy::metrics_snapshot::MetricsSnapshot::default()
            }
        };

        let mut metrics: HashMap<String, i128> = HashMap::with_capacity(snap.proxy.len());
        for (key, value) in &snap.proxy {
            let safe = sanitize_metric_name(key);
            let v: i128 = match value {
                MetricValue::Gauge(g) => *g as i128,
                MetricValue::Count(c) => *c as i128,
                MetricValue::Time(t) => *t as i128,
            };
            metrics.insert(safe, v);
        }

        let rd = state.request_metrics.snapshot();
        let middleware_request_duration_seconds = RequestDurationMetrics {
            buckets: rd
                .buckets
                .iter()
                .map(|(bound, count)| (format_bound(*bound), *count))
                .collect(),
            sum: rd.sum_seconds,
            count: rd.count,
        };

        let middleware_requests_by_status = crate::proxy::request_metrics::STATUS_CLASS_LABELS
            .iter()
            .zip(rd.status_classes)
            .map(|(label, count)| (*label, count))
            .collect();

        ProxyMetrics {
            last_poll_seconds: snap.last_poll_unix,
            metrics,
            middleware_request_duration_seconds,
            middleware_requests_by_status,
            mirror_copies: crate::middleware::mirror_metrics::snapshot(),
        }
    }
}

/// Format a bucket bound as a stable, dot-decimal string for the `le` label
/// and JSON key, independent of locale. `0.005` → `"0.005"`.
fn format_bound(bound: f64) -> String {
    // The bounds are short decimals; `{}` renders them without trailing noise.
    format!("{bound}")
}

fn render_prom(snap: &Snapshot) -> String {
    let mut out = String::with_capacity(1024);
    let s = &snap.static_metrics;

    write_gauge(
        &mut out,
        "sozune_entrypoints",
        "Number of entrypoints currently loaded.",
        s.entrypoints,
    );

    let _ = writeln!(
        &mut out,
        "# HELP sozune_entrypoints_by_protocol Number of entrypoints per protocol."
    );
    let _ = writeln!(&mut out, "# TYPE sozune_entrypoints_by_protocol gauge");
    for (proto, count) in &s.entrypoints_by_protocol {
        let _ = writeln!(
            &mut out,
            "sozune_entrypoints_by_protocol{{protocol=\"{proto}\"}} {count}"
        );
    }

    write_gauge(
        &mut out,
        "sozune_entrypoints_tls",
        "Number of entrypoints with TLS enabled.",
        s.entrypoints_tls,
    );
    write_gauge(
        &mut out,
        "sozune_backends",
        "Total number of backends across all entrypoints.",
        s.backends,
    );
    write_gauge(
        &mut out,
        "sozune_backends_unhealthy",
        "Number of backends currently marked unhealthy by the active health check.",
        s.backends_unhealthy,
    );

    let _ = writeln!(
        &mut out,
        "# HELP sozune_diagnostics Active diagnostics by severity."
    );
    let _ = writeln!(&mut out, "# TYPE sozune_diagnostics gauge");
    let _ = writeln!(
        &mut out,
        "sozune_diagnostics{{severity=\"error\"}} {}",
        s.diagnostics.error
    );
    let _ = writeln!(
        &mut out,
        "sozune_diagnostics{{severity=\"warn\"}} {}",
        s.diagnostics.warn
    );
    let _ = writeln!(
        &mut out,
        "sozune_diagnostics{{severity=\"info\"}} {}",
        s.diagnostics.info
    );

    write_gauge(
        &mut out,
        "sozune_acme_enabled",
        "1 if ACME is enabled, 0 otherwise.",
        if s.acme_enabled { 1 } else { 0 },
    );

    write_gauge(
        &mut out,
        "sozune_proxy_last_poll_seconds",
        "Unix timestamp of the last successful Sōzu metrics poll. 0 means never.",
        snap.proxy.last_poll_seconds as usize,
    );

    if !snap.proxy.metrics.is_empty() {
        let _ = writeln!(
            &mut out,
            "# HELP sozune_proxy_metric Proxy metric forwarded from Sōzu workers (gauge or counter)."
        );
        let _ = writeln!(&mut out, "# TYPE sozune_proxy_metric untyped");
        for (key, value) in &snap.proxy.metrics {
            let _ = writeln!(&mut out, "sozune_proxy_metric{{key=\"{key}\"}} {value}");
        }
    }

    render_request_duration(&mut out, &snap.proxy.middleware_request_duration_seconds);
    render_requests_by_status(&mut out, &snap.proxy.middleware_requests_by_status);
    render_mirror_copies(&mut out, &snap.proxy.mirror_copies);

    out
}

/// Render the copies to mirrors, one series per route, mirror and outcome.
/// Emitted only once a route has a mirror.
fn render_mirror_copies(
    out: &mut String,
    copies: &[crate::middleware::mirror_metrics::CopiesSnapshot],
) {
    use crate::middleware::mirror_metrics::CopyOutcome;
    if copies.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "# HELP sozune_mirror_copies_total Copies of requests to mirrors, by route, mirror and how they ended."
    );
    let _ = writeln!(out, "# TYPE sozune_mirror_copies_total counter");
    for counts in copies {
        for outcome in CopyOutcome::ALL {
            let _ = writeln!(
                out,
                "sozune_mirror_copies_total{{route=\"{}\",mirror=\"{}\",outcome=\"{}\"}} {}",
                escape_label_value(&counts.route),
                escape_label_value(&counts.mirror),
                outcome.as_str(),
                counts.get(outcome)
            );
        }
    }
}

/// A label value as the Prometheus text format writes it: backslash, double
/// quote and line feed escaped.
fn escape_label_value(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Render the per-status-class request counter as a labelled Prometheus
/// counter. One series per class (`1xx`…`5xx`, `other`); divide a class by the
/// total for an error rate, e.g.
/// `rate(sozune_middleware_requests_total{class="5xx"}[5m])`.
fn render_requests_by_status(out: &mut String, by_status: &HashMap<&'static str, u64>) {
    let _ = writeln!(
        out,
        "# HELP sozune_middleware_requests_total Requests served through the Sōzune middleware layer, by HTTP status class."
    );
    let _ = writeln!(out, "# TYPE sozune_middleware_requests_total counter");
    // Stable label order so scrapes are deterministic.
    for class in crate::proxy::request_metrics::STATUS_CLASS_LABELS {
        let count = by_status.get(class).copied().unwrap_or(0);
        let _ = writeln!(
            out,
            "sozune_middleware_requests_total{{class=\"{class}\"}} {count}"
        );
    }
}

/// Render the middleware request-latency histogram in Prometheus exposition
/// format: cumulative `_bucket{le=…}` series (including the mandatory
/// `le="+Inf"`), then `_sum` and `_count`. Always emitted, even when empty
/// (all zeros), so the series exist from the first scrape.
///
/// The metric is named `sozune_middleware_request_duration_seconds` — not
/// `sozune_request_duration_seconds` — on purpose: it measures only requests
/// that traverse the Sōzune middleware layer (routes with auth, rate-limit,
/// matching, compression, …). Routes with no middleware are served directly by
/// the Sōzu workers and never reach this timer; their latency lives in the
/// Sōzu worker bridge instead.
fn render_request_duration(out: &mut String, rd: &RequestDurationMetrics) {
    let _ = writeln!(
        out,
        "# HELP sozune_middleware_request_duration_seconds Latency of requests served through the Sōzune middleware layer, in seconds. Middleware-less routes are served directly by Sōzu and not counted here."
    );
    let _ = writeln!(
        out,
        "# TYPE sozune_middleware_request_duration_seconds histogram"
    );
    for (bound, count) in &rd.buckets {
        let _ = writeln!(
            out,
            "sozune_middleware_request_duration_seconds_bucket{{le=\"{bound}\"}} {count}"
        );
    }
    // The `+Inf` bucket holds every observation, i.e. the total count.
    let _ = writeln!(
        out,
        "sozune_middleware_request_duration_seconds_bucket{{le=\"+Inf\"}} {}",
        rd.count
    );
    let _ = writeln!(
        out,
        "sozune_middleware_request_duration_seconds_sum {}",
        rd.sum
    );
    let _ = writeln!(
        out,
        "sozune_middleware_request_duration_seconds_count {}",
        rd.count
    );
}

fn sanitize_metric_name(key: &str) -> String {
    key.chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '_' => c,
            _ => '_',
        })
        .collect()
}

fn write_gauge(out: &mut String, name: &str, help: &str, value: usize) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} gauge");
    let _ = writeln!(out, "{name} {value}");
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::config::ApiUser;
    use crate::model::{Backend, Entrypoint, EntrypointConfig, LoadBalancer, Protocol};
    use crate::proxy::health::{UnhealthyKind, UnhealthyReason};
    use std::collections::{BTreeMap, HashMap};
    use std::sync::{Arc, RwLock};
    use tokio::sync::mpsc;

    pub(crate) fn empty_state() -> AppState {
        let (reload_tx, _) = mpsc::channel::<()>(1);
        AppState {
            storage: Arc::new(RwLock::new(BTreeMap::new())),
            reload_tx,
            users: Vec::<ApiUser>::new(),
            unhealthy_backends: Arc::new(RwLock::new(HashMap::new())),
            diagnostics: crate::diagnostics::new_store(),
            acme_enabled: false,
            providers: crate::config::ProvidersConfig::default(),
            metrics: crate::proxy::metrics_snapshot::new_store(),
            request_metrics: crate::proxy::request_metrics::new_store(),
            config: Arc::new(crate::config::AppConfig::default()),
            plugins: Arc::new(crate::middleware::PluginRegistry::new()),
            live_routes: Arc::new(RwLock::new(BTreeMap::new())),
            file_certificates: Arc::new(Vec::new()),
        }
    }

    fn make_ep(id: &str, host: &str, tls: bool, backends: usize) -> Entrypoint {
        Entrypoint {
            id: id.to_string(),
            name: id.to_string(),
            backends: (0..backends)
                .map(|i| Backend::new("10.0.0.1", 8000 + i as u16))
                .collect(),
            protocol: Protocol::Http,
            config: EntrypointConfig {
                buffering: None,
                grpc_web: None,
                terminate_tls: false,
                hostnames: vec![host.to_string()],
                path: None,
                tls,
                strip_prefix: false,
                https_redirect: false,
                https_redirect_port: None,
                https_only: false,
                redirect: None,
                redirect_scheme: None,
                redirect_template: None,
                www_authenticate: None,
                priority: 0,
                auth: None,
                headers: Vec::new(),
                backend_timeout: None,
                request_timeout: None,
                health_check: None,
                load_balancer: LoadBalancer::default(),
                retry: None,
                circuit_breaker: None,
                errors: None,
                rate_limit: None,
                in_flight_req: None,
                sticky_session: false,
                compress: false,
                h2c_backends: false,
                entrypoint: None,
                sni: None,
                methods: Vec::new(),
                add_prefix: None,
                rewrite_host: None,
                rewrite_path: None,
                rewrite: None,
                rewrite_port: None,
                forward_auth: None,
                acme: None,
                error_pages: std::collections::BTreeMap::new(),
                plugins: Vec::new(),
                plugin_config: std::collections::BTreeMap::new(),
                match_headers: Vec::new(),
                match_query: Vec::new(),
                match_client_ip: Vec::new(),
                answer: None,
                mirrors: Vec::new(),
                mirror_of: None,
                failing_shares: None,
                cors: None,
                outranked_headers: Vec::new(),
                replace_path: None,
                replace_path_regex: None,
                redirect_regex: None,
                ip_allow_list: Vec::new(),
            },
            source: Some("api".to_string()),
            candidates: Vec::new(),
        }
    }

    #[test]
    fn renders_zeros_for_empty_state() {
        let body = render_prom(&Snapshot::collect(&empty_state()));
        assert!(body.contains("sozune_entrypoints 0"));
        assert!(body.contains("sozune_backends 0"));
        assert!(body.contains("sozune_backends_unhealthy 0"));
        assert!(body.contains("sozune_acme_enabled 0"));
        assert!(body.contains("sozune_diagnostics{severity=\"error\"} 0"));
    }

    #[test]
    fn counts_entrypoints_backends_and_tls() {
        let state = empty_state();
        {
            let mut s = state.storage.write().unwrap();
            s.insert("a".into(), make_ep("a", "a.example.com", false, 2));
            s.insert("b".into(), make_ep("b", "b.example.com", true, 3));
        }
        let body = render_prom(&Snapshot::collect(&state));
        assert!(body.contains("sozune_entrypoints 2"));
        assert!(body.contains("sozune_backends 5"));
        assert!(body.contains("sozune_entrypoints_tls 1"));
        assert!(body.contains("sozune_entrypoints_by_protocol{protocol=\"http\"} 2"));
    }

    #[test]
    fn surfaces_unhealthy_backends() {
        let state = empty_state();
        state.unhealthy_backends.write().unwrap().insert(
            "10.0.0.1:8000".into(),
            UnhealthyReason {
                kind: UnhealthyKind::ConnectionRefused,
                message: "Connection refused".to_string(),
                since: 0,
                last_checked: 0,
            },
        );
        let body = render_prom(&Snapshot::collect(&state));
        assert!(body.contains("sozune_backends_unhealthy 1"));
    }

    #[test]
    fn aggregates_diagnostics_by_severity() {
        let state = empty_state();
        crate::diagnostics::set(
            &state.diagnostics,
            "ep-1",
            vec![
                crate::labels::diagnostic::Diagnostic::new(
                    crate::labels::diagnostic::DiagnosticCode::W001InvalidPort,
                    "bad port",
                ),
                crate::labels::diagnostic::Diagnostic::new(
                    crate::labels::diagnostic::DiagnosticCode::W001InvalidPort,
                    "bad port 2",
                ),
            ],
        );
        let body = render_prom(&Snapshot::collect(&state));
        assert!(body.contains("sozune_diagnostics{severity=\"warn\"} 2"));
    }

    #[test]
    fn acme_enabled_reflects_state() {
        let mut state = empty_state();
        state.acme_enabled = true;
        let body = render_prom(&Snapshot::collect(&state));
        assert!(body.contains("sozune_acme_enabled 1"));
    }

    #[test]
    fn proxy_metrics_section_present_with_zero_poll() {
        let body = render_prom(&Snapshot::collect(&empty_state()));
        assert!(body.contains("sozune_proxy_last_poll_seconds 0"));
        assert!(!body.contains("sozune_proxy_metric{"));
    }

    #[test]
    fn proxy_metrics_section_renders_polled_values() {
        use crate::proxy::metrics_snapshot::MetricValue;
        let state = empty_state();
        {
            let mut snap = state.metrics.write().unwrap();
            snap.last_poll_unix = 12345;
            snap.proxy
                .insert("http.requests".into(), MetricValue::Count(42));
            snap.proxy
                .insert("connections".into(), MetricValue::Gauge(7));
        }
        let body = render_prom(&Snapshot::collect(&state));
        assert!(body.contains("sozune_proxy_last_poll_seconds 12345"));
        assert!(body.contains("sozune_proxy_metric{key=\"http_requests\"} 42"));
        assert!(body.contains("sozune_proxy_metric{key=\"connections\"} 7"));
    }

    #[test]
    fn request_duration_histogram_present_and_zeroed_when_no_traffic() {
        let body = render_prom(&Snapshot::collect(&empty_state()));
        assert!(body.contains("# TYPE sozune_middleware_request_duration_seconds histogram"));
        assert!(body.contains("sozune_middleware_request_duration_seconds_bucket{le=\"+Inf\"} 0"));
        assert!(body.contains("sozune_middleware_request_duration_seconds_count 0"));
        assert!(body.contains("sozune_middleware_request_duration_seconds_sum 0"));
    }

    #[test]
    fn request_duration_histogram_reflects_recorded_requests() {
        use std::time::Duration;
        let state = empty_state();
        // 20ms and 200ms: 20ms lands in le>=0.025, 200ms in le>=0.25.
        state.request_metrics.record(Duration::from_millis(20), 200);
        state
            .request_metrics
            .record(Duration::from_millis(200), 200);
        let body = render_prom(&Snapshot::collect(&state));

        assert!(body.contains("sozune_middleware_request_duration_seconds_count 2"));
        // sum = 0.22s.
        assert!(body.contains("sozune_middleware_request_duration_seconds_sum 0.22"));
        // The 0.005 bucket caught neither; the +Inf bucket caught both.
        assert!(body.contains("sozune_middleware_request_duration_seconds_bucket{le=\"0.005\"} 0"));
        assert!(body.contains("sozune_middleware_request_duration_seconds_bucket{le=\"+Inf\"} 2"));
        // The 0.25 bucket caught both (0.02 and 0.2 are <= 0.25).
        assert!(body.contains("sozune_middleware_request_duration_seconds_bucket{le=\"0.25\"} 2"));
        // The 0.025 bucket caught only the fast one.
        assert!(body.contains("sozune_middleware_request_duration_seconds_bucket{le=\"0.025\"} 1"));
    }

    #[test]
    fn request_duration_present_in_json() {
        use std::time::Duration;
        let state = empty_state();
        state.request_metrics.record(Duration::from_millis(50), 200);
        let snap = Snapshot::collect(&state);
        let json = serde_json::to_value(&snap).unwrap();
        let rd = &json["proxy"]["middleware_request_duration_seconds"];
        assert_eq!(rd["count"], 1);
        assert!(rd["buckets"].is_array());
    }

    #[test]
    fn requests_by_status_counters_rendered() {
        use std::time::Duration;
        let state = empty_state();
        state.request_metrics.record(Duration::from_millis(5), 200);
        state.request_metrics.record(Duration::from_millis(5), 200);
        state.request_metrics.record(Duration::from_millis(5), 404);
        state.request_metrics.record(Duration::from_millis(5), 503);
        let body = render_prom(&Snapshot::collect(&state));
        assert!(body.contains("# TYPE sozune_middleware_requests_total counter"));
        assert!(body.contains("sozune_middleware_requests_total{class=\"2xx\"} 2"));
        assert!(body.contains("sozune_middleware_requests_total{class=\"4xx\"} 1"));
        assert!(body.contains("sozune_middleware_requests_total{class=\"5xx\"} 1"));
        assert!(body.contains("sozune_middleware_requests_total{class=\"1xx\"} 0"));
    }

    #[test]
    fn mirror_copies_rendered_per_route_mirror_and_outcome() {
        use crate::middleware::mirror_metrics::{CopyOutcome, copies_for};
        let copies = copies_for("metrics-\"web\"", "next");
        copies.count(CopyOutcome::Answered);
        copies.count(CopyOutcome::Answered);
        copies.count(CopyOutcome::Busy);
        let state = empty_state();
        let body = render_prom(&Snapshot::collect(&state));
        assert!(body.contains("# TYPE sozune_mirror_copies_total counter"));
        let series = |outcome: &str| {
            format!(
                "sozune_mirror_copies_total{{route=\"metrics-\\\"web\\\"\",mirror=\"next\",outcome=\"{outcome}\"}}"
            )
        };
        assert!(
            body.contains(&format!("{} 2", series("answered"))),
            "{body}"
        );
        assert!(body.contains(&format!("{} 1", series("busy"))));
        assert!(body.contains(&format!("{} 0", series("timeout"))));

        let json = serde_json::to_value(Snapshot::collect(&state)).unwrap();
        let entry = json["proxy"]["mirror_copies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["route"] == "metrics-\"web\"")
            .cloned()
            .expect("the route's mirror");
        assert_eq!(entry["mirror"], "next");
        assert_eq!(entry["answered"], 2);
        assert_eq!(entry["busy"], 1);
    }

    #[test]
    fn requests_by_status_present_in_json() {
        use std::time::Duration;
        let state = empty_state();
        state.request_metrics.record(Duration::from_millis(5), 500);
        let snap = Snapshot::collect(&state);
        let json = serde_json::to_value(&snap).unwrap();
        assert_eq!(json["proxy"]["middleware_requests_by_status"]["5xx"], 1);
    }

    #[test]
    fn sanitize_replaces_dots_and_dashes() {
        assert_eq!(
            sanitize_metric_name("http.requests-total"),
            "http_requests_total"
        );
        assert_eq!(sanitize_metric_name("ok_name"), "ok_name");
    }

    #[test]
    fn output_is_prometheus_text_format() {
        let body = render_prom(&Snapshot::collect(&empty_state()));
        // Each metric must be preceded by HELP and TYPE lines.
        assert!(body.contains("# HELP sozune_entrypoints"));
        assert!(body.contains("# TYPE sozune_entrypoints gauge"));
    }

    /// Prometheus client libraries reject responses whose `Content-Type` does
    /// not match the exposition format. Keep this in lockstep with
    /// `CONTENT_TYPE` — changing the header without bumping scrapers'
    /// expectations would silently break ingestion.
    #[tokio::test]
    async fn content_type_is_prometheus_text_format_004() {
        use axum::Router;
        use axum::body::Body;
        use axum::http::{Request, header};
        use axum::routing::get;
        use tower::ServiceExt;

        let app = Router::new()
            .route("/metrics", get(super::metrics))
            .with_state(empty_state());

        let response = app
            .oneshot(
                Request::get("/metrics")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        let header_value = response
            .headers()
            .get(header::CONTENT_TYPE)
            .expect("Content-Type header present")
            .to_str()
            .expect("ASCII header");
        assert_eq!(header_value, "text/plain; version=0.0.4; charset=utf-8");
    }

    /// `Accept: application/json` must return a JSON body with the right
    /// content-type. The dashboard relies on this so it can render metrics
    /// without parsing the text format.
    #[tokio::test]
    async fn accept_json_returns_json_body() {
        use axum::Router;
        use axum::body::Body;
        use axum::http::{Request, header};
        use axum::routing::get;
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let state = empty_state();
        let app = Router::new()
            .route("/metrics", get(super::metrics))
            .with_state(state);

        let response = app
            .oneshot(
                Request::get("/metrics")
                    .header(header::ACCEPT, "application/json")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json; charset=utf-8")
        );

        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("collect body")
            .to_bytes();
        let json: serde_json::Value =
            serde_json::from_slice(&bytes).expect("response body is valid JSON");

        // The top-level shape is stable contract for the dashboard.
        assert!(json["static"]["entrypoints"].is_number());
        assert!(json["static"]["backends"].is_number());
        assert!(json["static"]["diagnostics"]["error"].is_number());
        assert!(json["static"]["acme_enabled"].is_boolean());
        assert!(json["proxy"]["last_poll_seconds"].is_number());
        assert!(json["proxy"]["metrics"].is_object());
    }

    /// JSON and Prometheus must always agree on the numeric values — they read
    /// from the same `Snapshot`. This guards against future refactors that
    /// would let one format drift from the other.
    #[tokio::test]
    async fn prom_and_json_agree_on_values() {
        use axum::Router;
        use axum::body::Body;
        use axum::http::{Request, header};
        use axum::routing::get;
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let state = empty_state();
        // Seed with one unhealthy backend so the comparison covers a non-zero
        // value, not just defaults.
        state.unhealthy_backends.write().unwrap().insert(
            "10.0.0.99:80".into(),
            UnhealthyReason {
                kind: UnhealthyKind::Timeout,
                message: "timeout".into(),
                since: 0,
                last_checked: 0,
            },
        );

        let app = Router::new()
            .route("/metrics", get(super::metrics))
            .with_state(state);

        let prom_bytes = app
            .clone()
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let prom = std::str::from_utf8(&prom_bytes).unwrap().to_string();

        let json_bytes = app
            .oneshot(
                Request::get("/metrics")
                    .header(header::ACCEPT, "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&json_bytes).unwrap();

        assert!(prom.contains("sozune_backends_unhealthy 1"));
        assert_eq!(json["static"]["backends_unhealthy"], 1);
    }

    #[test]
    fn wants_json_recognizes_application_json() {
        let mut h = axum::http::HeaderMap::new();
        h.insert(
            axum::http::header::ACCEPT,
            "application/json".parse().unwrap(),
        );
        assert!(wants_json(&h));
    }

    #[test]
    fn wants_json_handles_multiple_media_types() {
        let mut h = axum::http::HeaderMap::new();
        h.insert(
            axum::http::header::ACCEPT,
            "text/html, application/json;q=0.9, */*;q=0.8"
                .parse()
                .unwrap(),
        );
        assert!(wants_json(&h));
    }

    #[test]
    fn wants_json_defaults_to_false_for_text() {
        let mut h = axum::http::HeaderMap::new();
        h.insert(axum::http::header::ACCEPT, "text/plain".parse().unwrap());
        assert!(!wants_json(&h));
    }

    #[test]
    fn wants_json_defaults_to_false_when_absent() {
        let h = axum::http::HeaderMap::new();
        assert!(!wants_json(&h));
    }
}
