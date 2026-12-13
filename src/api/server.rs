use crate::api::auth::{AuthOutcome, Identity, check};
use crate::config::{ApiConfig, ApiUser, Role};
use crate::labels::diagnostic::Diagnostic;
use crate::model::{Backend, Entrypoint, EntrypointConfig, Protocol};
use crate::proxy::health::UnhealthyMap;
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::http::{HeaderValue, Method, header};
use axum::middleware::{self as axum_middleware, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tracing::{error, info, warn};

#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<RwLock<BTreeMap<String, Entrypoint>>>,
    pub reload_tx: mpsc::Sender<()>,
    pub users: Vec<ApiUser>,
    pub unhealthy_backends: Arc<RwLock<UnhealthyMap>>,
    pub diagnostics: crate::diagnostics::DiagnosticsStore,
    pub acme_enabled: bool,
    /// Snapshot of the provider section from `config.yaml`. Read-only — used
    /// by `GET /providers` to surface which providers are configured and
    /// whether their `enabled` flag is set.
    pub providers: crate::config::ProvidersConfig,
    pub metrics: crate::proxy::metrics_snapshot::MetricsSnapshotStore,
    /// Live request-latency histogram, written by the middleware proxy handler.
    /// Same Arc as `MiddlewareAppState::request_metrics`.
    pub request_metrics: crate::proxy::request_metrics::RequestMetricsStore,
    /// Full parsed config snapshot. Shared (Arc) so we never clone the whole
    /// thing per request — `/config` reads it under no lock since the parsed
    /// config is immutable once Sōzune is up.
    pub config: Arc<crate::config::AppConfig>,
    /// The WASM plugins the proxy loaded, for the route resolver.
    pub plugins: Arc<crate::middleware::PluginRegistry>,
    /// The routes installed in Sōzu by the last reload, for the route resolver.
    pub live_routes: crate::proxy::backend::LiveRoutes,
    /// Certificates loaded from `proxy.https.tls.certificates` at startup —
    /// what the HTTPS worker serves, which the files may no longer hold.
    pub file_certificates: Arc<Vec<crate::manual_certs::ManualCertificate>>,
}

/// Build the JSON payload for an entrypoint, augmenting it with the
/// `unhealthy_backends` list (subset of `backends` that the health checker has
/// marked down, with the structured failure reason for each one) and the
/// `diagnostics` produced for this entrypoint by the label parser (empty when
/// none).
///
/// Each entry in `unhealthy_backends` is an object: `{ address, kind, message,
/// since, last_checked, in_rotation }`. Breaking change vs. previous API where
/// this field was a plain `string[]`.
///
/// Parser diagnostics are read under each id in `entrypoint.candidates`, the
/// candidates whose labels produced the route. A route from elsewhere has none:
/// its diagnostics are looked up by `entrypoint.id`, then `entrypoint.source`.
/// `runtime_lints`, found by storage key, are appended to them.
fn entrypoint_payload(
    entrypoint: &Entrypoint,
    live: Option<&Entrypoint>,
    unhealthy: &UnhealthyMap,
    diagnostics: &HashMap<String, Vec<Diagnostic>>,
    runtime_lints: Option<&Vec<Diagnostic>>,
) -> serde_json::Value {
    // In rotation is what Sōzu was given on the last reload, which the health
    // checker can be ahead of. A route not live yet gets the rule that reload
    // will apply.
    let in_rotation: Box<dyn Fn(&crate::model::Backend) -> bool> = match live {
        Some(live) => Box::new(|b| {
            live.backends
                .iter()
                .any(|l| l.address == b.address && l.port == b.port)
        }),
        None => {
            let evicted = crate::proxy::sozu::evicted_backends(entrypoint, unhealthy);
            Box::new(move |b| !evicted.contains(b))
        }
    };
    let unhealthy_for_ep: Vec<serde_json::Value> = entrypoint
        .backends
        .iter()
        .filter_map(|b| {
            let key = crate::proxy::health::probe_key(
                b,
                entrypoint.config.health_check.as_ref(),
                entrypoint.config.h2c_backends,
            );
            unhealthy.get(&key).map(|reason| {
                serde_json::json!({
                    "address": b.to_string(),
                    "kind": reason.kind,
                    "message": reason.message,
                    "since": reason.since,
                    "last_checked": reason.last_checked,
                    // False once the backend is out of rotation; true when
                    // every backend of the route is unhealthy, so all stay.
                    "in_rotation": in_rotation(b),
                })
            })
        })
        .collect();

    let mut diags_for_ep: Vec<Diagnostic> = Vec::new();
    if entrypoint.candidates.is_empty() {
        if let Some(found) = diagnostics.get(&entrypoint.id).or_else(|| {
            entrypoint
                .source
                .as_ref()
                .and_then(|s| diagnostics.get(s.as_str()))
        }) {
            diags_for_ep.extend(found.iter().cloned());
        }
    } else {
        // Replicas share their labels, so most of their diagnostics repeat.
        for diag in entrypoint
            .candidates
            .iter()
            .filter_map(|id| diagnostics.get(id))
            .flatten()
            .filter(|diag| concerns_route(diag, entrypoint))
        {
            if !diags_for_ep.contains(diag) {
                diags_for_ep.push(diag.clone());
            }
        }
    }
    diags_for_ep.extend(runtime_lints.into_iter().flatten().cloned());

    let mut value = redacted_entrypoint(entrypoint);
    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            "unhealthy_backends".to_string(),
            serde_json::json!(unhealthy_for_ep),
        );
        obj.insert("diagnostics".to_string(), serde_json::json!(diags_for_ep));
    }
    value
}

/// Whether a parser diagnostic of one of the route's candidates is about this
/// route. A candidate can declare several services: a diagnostic on
/// `sozune.http.<other>.*` belongs to that other route. One on no service
/// label (`sozune.enable`, the network, no label at all) concerns them all.
fn concerns_route(diag: &Diagnostic, entrypoint: &Entrypoint) -> bool {
    let Some(rest) = diag
        .label
        .as_deref()
        .and_then(|label| label.strip_prefix("sozune."))
    else {
        return true;
    };
    // `sozune.http.api`, missing its field, still names the `api` route.
    let mut parts = rest.splitn(3, '.');
    let (Some(protocol), Some(service)) = (parts.next(), parts.next()) else {
        return true;
    };
    let route_protocol = match entrypoint.protocol {
        Protocol::Http => "http",
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
    };
    if !["http", "tcp", "udp"].contains(&protocol) {
        return true;
    }
    protocol == route_protocol && service == entrypoint.name
}

/// Replace every leaf value in a route's `plugin_config` with `"***"` while
/// preserving the key structure, so the API never leaks tenant-supplied plugin
/// secrets but still reports which keys a route sets.
/// An entrypoint as the API shows it: without the secrets a route can carry.
/// Per-route plugin config can hold tenant secrets (e.g. a CrowdSec
/// `lapi_key`), and health check headers credentials (`Authorization`): their
/// values are masked, their keys kept, so an operator still sees *which*
/// plugins and headers a route configures.
fn redacted_entrypoint(entrypoint: &Entrypoint) -> serde_json::Value {
    let mut value = serde_json::json!(entrypoint);
    if let Some(config) = value.get_mut("config").and_then(|c| c.as_object_mut()) {
        if let Some(plugin_config) = config.get_mut("plugin_config") {
            redact_plugin_config(plugin_config);
        }
        if let Some(headers) = config
            .get_mut("health_check")
            .and_then(|hc| hc.get_mut("headers"))
        {
            redact_plugin_config(headers);
        }
    }
    value
}

fn redact_plugin_config(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                redact_plugin_config(v);
            }
        }
        serde_json::Value::Array(items) => {
            for v in items.iter_mut() {
                redact_plugin_config(v);
            }
        }
        other => *other = serde_json::Value::String("***".to_string()),
    }
}

#[derive(Deserialize)]
pub struct CreateEntrypointRequest {
    pub name: String,
    pub backends: Vec<Backend>,
    pub protocol: Protocol,
    pub config: EntrypointConfig,
}

/// Authenticate the request with HTTP Basic, then attach the resolved
/// `Identity` to request extensions so downstream handlers and the role
/// guard can read it back.
async fn auth_middleware(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    if state.users.is_empty() {
        return unauthorized("API has no users configured, refusing all requests");
    }

    let header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    match check(header, &state.users) {
        AuthOutcome::Authenticated(identity) => {
            req.extensions_mut().insert(identity);
            next.run(req).await
        }
        AuthOutcome::Invalid => {
            warn!(
                "Rejected API request with invalid credentials from {:?}",
                req.headers().get("host")
            );
            unauthorized("invalid credentials")
        }
        AuthOutcome::Missing => unauthorized("missing or invalid authorization header"),
    }
}

/// Block write methods (POST/PUT/DELETE) when the authenticated user is
/// `read-only`. Runs after `auth_middleware` so the `Identity` is always
/// present in extensions.
async fn require_admin(req: Request, next: Next) -> Response {
    let is_write = !matches!(
        req.method(),
        &Method::GET | &Method::HEAD | &Method::OPTIONS
    );
    if !is_write {
        return next.run(req).await;
    }

    let identity = req.extensions().get::<Identity>().cloned();
    match identity {
        Some(id) if id.role == Role::Admin => next.run(req).await,
        Some(id) => {
            warn!(
                "User '{}' (read-only) attempted {} {}",
                id.name,
                req.method(),
                req.uri().path()
            );
            forbidden("read-only role cannot perform this operation")
        }
        None => unauthorized("missing identity"),
    }
}

fn unauthorized(message: &str) -> Response {
    let mut response = (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({"error": message})),
    )
        .into_response();
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"sozune\""),
    );
    response
}

fn forbidden(message: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({"error": message})),
    )
        .into_response()
}

/// Every route of the API with its auth layers, without CORS. Shared by
/// `serve` and the tests, so the tests exercise the routes actually served.
fn routes(state: AppState) -> Router {
    let protected = Router::new()
        .route(
            "/entrypoints",
            get(list_entrypoints).post(create_entrypoint),
        )
        .route(
            "/entrypoints/{id}",
            get(get_entrypoint)
                .put(update_entrypoint)
                .delete(delete_entrypoint),
        )
        .route("/diagnostics", get(list_diagnostics))
        .route("/providers", get(list_providers))
        .route("/certificates", get(list_certificates))
        .route("/config", get(crate::api::config_view::config))
        .route_layer(axum_middleware::from_fn(require_admin));

    // Read-only, though a POST: describing a request to resolve takes a body.
    let read_only = Router::new()
        .route("/me", get(me))
        .route("/routes/resolve", post(resolve_route));

    let authed = protected
        .merge(read_only)
        .route_layer(axum_middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(crate::api::metrics::metrics))
        .merge(authed)
        .with_state(state)
}

/// Run the API server. The caller assembles the [`AppState`] (it owns all the
/// shared stores); `config` carries the listener address and CORS origins.
pub async fn serve(config: ApiConfig, state: AppState) -> anyhow::Result<()> {
    if state.users.is_empty() {
        anyhow::bail!(
            "API enabled but no users configured. Add at least one entry under `api.users`."
        );
    }

    let mut app = routes(state);

    let allow_origin = if config.cors_origins.is_empty() {
        AllowOrigin::any()
    } else {
        let origins: Vec<HeaderValue> = config
            .cors_origins
            .iter()
            .filter_map(|o| match HeaderValue::from_str(o) {
                Ok(v) => Some(v),
                Err(e) => {
                    warn!("Invalid CORS origin '{}': {}", o, e);
                    None
                }
            })
            .collect();
        AllowOrigin::list(origins)
    };

    let cors = CorsLayer::new()
        .allow_origin(allow_origin)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE, header::ACCEPT]);

    app = app.layer(cors);

    let addr = SocketAddr::from_str(&config.listen_address).map_err(|e| {
        anyhow::anyhow!(
            "Invalid API listen address '{}': {}",
            config.listen_address,
            e
        )
    })?;
    info!("Listening API server on {}", addr);

    axum_server::bind(addr)
        .serve(app.into_make_service())
        .await?;

    Ok(())
}

async fn health() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::OK,
        Json(serde_json::json!({"status": "ok", "service": "sozune"})),
    )
}

/// Returns the authenticated user's identity. The dashboard hits this on
/// login to validate credentials and learn its role.
/// Which route serves a request, and why. Reads the live routing state; sends
/// nothing.
async fn resolve_route(
    State(state): State<AppState>,
    Json(request): Json<crate::proxy::resolve::ResolveRequest>,
) -> Response {
    // Copied out: std locks cannot be held across the resolver's awaits.
    let internal_error = || {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "internal server error"})),
        )
            .into_response()
    };
    let storage = match state.storage.read() {
        Ok(storage) => storage.clone(),
        Err(e) => {
            error!(
                "internal state corrupted (configuration store), restart required: {}",
                e
            );
            return internal_error();
        }
    };
    let live = match state.live_routes.read() {
        Ok(live) => live.clone(),
        Err(e) => {
            error!(
                "internal state corrupted (live routes), restart required: {}",
                e
            );
            return internal_error();
        }
    };
    let unhealthy = match state.unhealthy_backends.read() {
        Ok(unhealthy) => unhealthy.clone(),
        Err(e) => {
            error!(
                "internal state corrupted (health store), restart required: {}",
                e
            );
            return internal_error();
        }
    };
    let trusted_proxies =
        crate::middleware::ip_allow_list::TrustedProxies::new(&state.config.proxy.trusted_proxies);
    // The routes as the proxy applies them, so a stored route compares equal
    // to its live copy.
    let client_certificate_port =
        crate::proxy::sozu::client_certificate_redirect_port(&state.config.proxy);
    let storage_raw = storage;
    let (storage, _) =
        crate::proxy::sozu::routes_as_applied(&storage_raw, client_certificate_port, &unhealthy);
    // Out of rotation is what the last reload left out, whatever the health
    // checker found since.
    let evicted = crate::proxy::sozu::evicted_from_live(
        &crate::proxy::sozu::require_https_for_client_certificates(
            &storage_raw,
            client_certificate_port,
        ),
        &live,
    );
    let inputs = crate::proxy::resolve::ResolveInputs {
        storage: &storage,
        live: &live,
        unhealthy: &unhealthy,
        evicted: &evicted,
        acme_enabled: state.acme_enabled,
        trusted_proxies: &trusted_proxies,
        plugins: &state.plugins,
        ports: Some(crate::proxy::resolve::ListenerPorts {
            http: state.config.proxy.http.listen_address,
            https: state.config.proxy.https.listen_address,
            gateway: &state.config.proxy.gateway_ports,
        }),
        client_certificate_required: client_certificate_port.is_some(),
        https_passthrough: state.config.proxy.https.passthrough,
    };
    match crate::proxy::resolve::resolve(&inputs, &request).await {
        Ok(resolution) => Json(resolution).into_response(),
        Err(message) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": message })),
        )
            .into_response(),
    }
}

async fn me(req: Request) -> (StatusCode, Json<serde_json::Value>) {
    let identity = req.extensions().get::<Identity>().cloned();
    match identity {
        Some(id) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "name": id.name,
                "role": match id.role {
                    Role::Admin => "admin",
                    Role::ReadOnly => "read-only",
                },
            })),
        ),
        None => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "missing identity"})),
        ),
    }
}

async fn list_entrypoints(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    let storage = match state.storage.read() {
        Ok(guard) => guard,
        Err(e) => {
            error!(
                "internal state corrupted (configuration store), restart required: {}",
                e
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "internal server error"})),
            );
        }
    };
    let unhealthy = match state.unhealthy_backends.read() {
        Ok(guard) => guard.clone(),
        Err(e) => {
            error!(
                "internal state corrupted (health tracking), restart required: {}",
                e
            );
            HashMap::new()
        }
    };
    let live = read_live_routes(&state);
    let diagnostics = read_diagnostics(&state);
    let runtime = runtime_lints(&storage, &state);
    let list: Vec<serde_json::Value> = storage
        .iter()
        .map(|(key, ep)| {
            entrypoint_payload(
                ep,
                live.get(key),
                &unhealthy,
                &diagnostics,
                runtime.get(key),
            )
        })
        .collect();
    (StatusCode::OK, Json(serde_json::json!(list)))
}

/// The routes the last reload installed, copied out of their lock. Empty when
/// it is poisoned: every route then reads as not live yet.
fn read_live_routes(state: &AppState) -> BTreeMap<String, Entrypoint> {
    match state.live_routes.read() {
        Ok(live) => live.clone(),
        Err(e) => {
            error!(
                "internal state corrupted (live routes), restart required: {}",
                e
            );
            BTreeMap::new()
        }
    }
}

/// Compute the lints that need the live storage — W018 route collisions, W029
/// unknown ACME resolvers and W030 backend timeouts the listener cuts short —
/// keyed by storage key. That key can differ
/// from `entrypoint.id` (a disambiguated duplicate) and from the candidate id
/// the parser diagnostics are stored under, so callers look these up apart.
fn runtime_lints(
    storage: &BTreeMap<String, Entrypoint>,
    state: &AppState,
) -> HashMap<String, Vec<Diagnostic>> {
    let pairs: Vec<(&str, &Entrypoint)> =
        storage.iter().map(|(id, ep)| (id.as_str(), ep)).collect();
    let file_names: Vec<String> = state
        .file_certificates
        .iter()
        .flat_map(|cert| cert.names.iter().cloned())
        .collect();
    let lints = crate::labels::lint::lint_collection(&pairs)
        .into_iter()
        .chain(crate::labels::lint::lint_unknown_resolvers(
            state.config.acme.as_ref(),
            &file_names,
            &pairs,
        ))
        .chain(crate::labels::lint::lint_backend_timeouts(
            &state.config.proxy.timeouts,
            &pairs,
        ));
    let mut out: HashMap<String, Vec<Diagnostic>> = HashMap::new();
    for (key, diag) in lints {
        out.entry(key).or_default().push(diag);
    }
    out
}

fn read_diagnostics(state: &AppState) -> HashMap<String, Vec<Diagnostic>> {
    match state.diagnostics.read() {
        Ok(guard) => guard.clone(),
        Err(e) => {
            error!(
                "internal state corrupted (diagnostics store), restart required: {}",
                e
            );
            HashMap::new()
        }
    }
}

/// `GET /diagnostics` — snapshot of every per-entrypoint diagnostic plus
/// recomputed global lints (e.g. ACME-without-TLS) and the runtime lints
/// (W018 collisions, W029 unknown resolvers) that are not stored at parse time.
async fn list_diagnostics(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    let mut grouped: HashMap<String, Vec<Diagnostic>> =
        crate::diagnostics::snapshot(&state.diagnostics)
            .into_iter()
            .collect();

    if let Ok(storage) = state.storage.read() {
        // Grouped with the parser diagnostics of the candidates that produced
        // the route, so the dashboard links them to it.
        for (key, diags) in runtime_lints(&storage, &state) {
            let owners = storage
                .get(&key)
                .map(|ep| ep.candidates.clone())
                .filter(|candidates| !candidates.is_empty())
                .unwrap_or_else(|| vec![key]);
            for owner in owners {
                grouped
                    .entry(owner)
                    .or_default()
                    .extend(diags.iter().cloned());
            }
        }
    }

    let mut total: usize = grouped.values().map(|v| v.len()).sum();
    let mut by_candidate: Vec<serde_json::Value> = grouped
        .into_iter()
        .map(|(id, diags)| {
            serde_json::json!({
                "candidate_id": id,
                "diagnostics": diags,
            })
        })
        .collect();
    // Stable order so the dashboard doesn't shuffle on every poll.
    by_candidate.sort_by(|a, b| {
        a["candidate_id"]
            .as_str()
            .unwrap_or("")
            .cmp(b["candidate_id"].as_str().unwrap_or(""))
    });

    let global = global_lints(&state);
    total += global.len();

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "total": total,
            "global": global,
            "items": by_candidate,
        })),
    )
}

/// Recompute lints that span the full entrypoint set (not attached to a
/// single candidate). Today: only `W015 ACME enabled but no entrypoint
/// declares tls=true`.
fn global_lints(state: &AppState) -> Vec<Diagnostic> {
    let storage = match state.storage.read() {
        Ok(g) => g,
        Err(e) => {
            error!(
                "internal state corrupted (configuration store), restart required: {}",
                e
            );
            return Vec::new();
        }
    };
    let eps: Vec<&Entrypoint> = storage.values().collect();
    let mut out = Vec::new();
    if let Some(d) = crate::labels::lint::lint_acme_without_tls(state.acme_enabled, &eps) {
        out.push(d);
    }
    out
}

/// Entrypoints per provider, so the dashboard can show "Docker: 5 entrypoints"
/// next to each provider row. Gateway API routes carry a source of their own
/// and count under Kubernetes; an unknown source is counted but has no row.
fn entrypoint_counts<'a>(
    entrypoints: impl Iterator<Item = &'a crate::model::Entrypoint>,
) -> HashMap<String, usize> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for ep in entrypoints {
        let source = if crate::provider::kubernetes::gateway::is_gateway_route(ep) {
            Some(crate::provider::KUBERNETES)
        } else {
            ep.source.as_deref()
        };
        if let Some(source) = source {
            *counts.entry(source.to_string()).or_insert(0) += 1;
        }
    }
    counts
}

/// Whether a provider has a block in the config, and whether it is enabled.
fn provider_state(p: &crate::config::ProvidersConfig, name: &str) -> (bool, bool) {
    match name {
        crate::provider::DOCKER => (
            p.docker.is_some(),
            p.docker.as_ref().is_some_and(|c| c.enabled),
        ),
        crate::provider::PODMAN => (
            p.podman.is_some(),
            p.podman.as_ref().is_some_and(|c| c.enabled),
        ),
        crate::provider::SWARM => (
            p.swarm.is_some(),
            p.swarm.as_ref().is_some_and(|c| c.enabled),
        ),
        crate::provider::KUBERNETES => (
            p.kubernetes.is_some(),
            p.kubernetes.as_ref().is_some_and(|c| c.enabled),
        ),
        crate::provider::NOMAD => (
            p.nomad.is_some(),
            p.nomad.as_ref().is_some_and(|c| c.enabled),
        ),
        crate::provider::CONSUL => (
            p.consul.is_some(),
            p.consul.as_ref().is_some_and(|c| c.enabled),
        ),
        crate::provider::RING => (p.ring.is_some(), p.ring.as_ref().is_some_and(|c| c.enabled)),
        crate::provider::ETCD => (p.etcd.is_some(), p.etcd.as_ref().is_some_and(|c| c.enabled)),
        crate::provider::REDIS => (
            p.redis.is_some(),
            p.redis.as_ref().is_some_and(|c| c.enabled),
        ),
        crate::provider::HTTP => (p.http.is_some(), p.http.as_ref().is_some_and(|c| c.enabled)),
        crate::provider::CONFIG => (
            p.config_file.is_some(),
            p.config_file.as_ref().is_some_and(|c| c.enabled),
        ),
        _ => (false, false),
    }
}

/// `GET /providers` — snapshot of every provider sōzune knows about, its
/// configured `enabled` flag, and how many entrypoints it currently owns in
/// the storage. Lets the dashboard render a "what's wired up?" overview
/// without inferring it from the entrypoint list.
async fn list_providers(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    let storage = match state.storage.read() {
        Ok(guard) => guard,
        Err(e) => {
            error!(
                "internal state corrupted (configuration store), restart required: {}",
                e
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "internal server error"})),
            );
        }
    };

    let counts = entrypoint_counts(storage.values());

    let p = &state.providers;
    // Iterate `provider::ALL` so the response order, and the set of names,
    // come from the same source as `Provider::name()` and `Entrypoint::source`.
    // Adding a new provider only requires registering its constant in
    // `provider/mod.rs` and matching it below.
    let items: Vec<serde_json::Value> = crate::provider::ALL
        .iter()
        .map(|&name| {
            let (configured, enabled) = provider_state(p, name);
            serde_json::json!({
                "name": name,
                "enabled": enabled,
                "configured": configured,
                "entrypoint_count": counts.get(name).copied().unwrap_or(0),
            })
        })
        .collect();

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "providers": items,
        })),
    )
}

/// List the certificates Sōzune serves, with their identity (CN/SAN),
/// validity window, lifecycle status and source: the ACME certificates under
/// `acme.certs_dir` (when ACME is enabled) and those loaded from files.
async fn list_certificates(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    let certs_dir = state
        .config
        .acme
        .as_ref()
        .filter(|acme| acme.enabled)
        .map(|acme| std::path::Path::new(&acme.certs_dir));
    let certs = crate::acme::inventory::list_served(certs_dir, &state.file_certificates).await;

    (
        StatusCode::OK,
        Json(serde_json::json!({ "certificates": certs })),
    )
}

async fn get_entrypoint(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    let storage = match state.storage.read() {
        Ok(guard) => guard,
        Err(e) => {
            error!(
                "internal state corrupted (configuration store), restart required: {}",
                e
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "internal server error"})),
            );
        }
    };
    let unhealthy = match state.unhealthy_backends.read() {
        Ok(guard) => guard.clone(),
        Err(e) => {
            error!(
                "internal state corrupted (health tracking), restart required: {}",
                e
            );
            HashMap::new()
        }
    };

    let live = read_live_routes(&state);
    let diagnostics = read_diagnostics(&state);
    let runtime = runtime_lints(&storage, &state);

    match storage.get(&id) {
        Some(entrypoint) => (
            StatusCode::OK,
            Json(entrypoint_payload(
                entrypoint,
                live.get(&id),
                &unhealthy,
                &diagnostics,
                runtime.get(&id),
            )),
        ),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "entrypoint not found"})),
        ),
    }
}

/// Reject a hostname that would match hosts the caller was never given.
///
/// The same gate the label parser and the HTTP provider apply: Sozu reads a
/// bare `*` as every host and a regex without a literal domain can match any
/// host, and frontends go in ahead of every other route. Leaving the API open would just move the
/// exploit to this door.
fn reject_unroutable_hostname(
    config: &crate::model::EntrypointConfig,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    let bad = config
        .hostnames
        .iter()
        .find(|h| !crate::labels::fields::host::is_routable_hostname(h))?;

    warn!("refusing entrypoint: `{}` is not a hostname", bad);
    Some((
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "hostname is not routable",
            "hostname": bad,
            "hint": "use a plain hostname, `*.example.com` for a wildcard, or a regex label under a fixed domain such as `/cdn[0-9]+/.example.com`",
        })),
    ))
}

/// Reject a header or query condition whose regex does not compile: served
/// without it, the route would take more requests than it asks for.
fn reject_invalid_match_regex(
    config: &crate::model::EntrypointConfig,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    let bad = config.invalid_match_regex()?;
    warn!(
        "refusing entrypoint: the regex of `{}` does not compile",
        bad.key
    );
    Some((
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "match condition regex does not compile",
            "key": bad.key,
            "regex": bad.value,
        })),
    ))
}

/// Reject a mirror that cannot be served: an unusable fraction or method
/// list, or a name taken. Left out at serving time, it would be dropped
/// without the caller knowing.
fn reject_invalid_mirror(
    config: &crate::model::EntrypointConfig,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    let (_, refused) = crate::model::split_mirrors(&config.mirrors);
    let (mirror, problem) = refused.into_iter().next()?;
    warn!(
        "refusing entrypoint: mirror `{}`: {}",
        mirror.label(),
        problem
    );
    Some((
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "invalid mirror",
            "mirror": mirror.name,
            "reason": problem,
        })),
    ))
}

/// Warn of a basic-auth user whose hash Sōzu cannot read. It is never
/// authenticated, so the route stays closed and is accepted as is.
fn warn_unrecognized_basic_auth(config: &crate::model::EntrypointConfig) {
    if let Some(user) = config.unrecognized_basic_auth_user() {
        warn!(
            "basic-auth user `{}`: the hash is neither a SHA-256 nor a salted entry, it never matches",
            user.username
        );
    }
}

async fn create_entrypoint(
    State(state): State<AppState>,
    Json(payload): Json<CreateEntrypointRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    if let Some(refusal) = reject_unroutable_hostname(&payload.config)
        .or_else(|| reject_invalid_match_regex(&payload.config))
        .or_else(|| reject_invalid_mirror(&payload.config))
    {
        return refusal;
    }
    warn_unrecognized_basic_auth(&payload.config);

    let id = uuid::Uuid::new_v4().to_string();

    let entrypoint = Entrypoint {
        id: id.clone(),
        name: payload.name,
        backends: payload.backends,
        protocol: payload.protocol,
        config: payload.config,
        source: Some("api".to_string()),
        candidates: Vec::new(),
    };

    {
        let mut storage = match state.storage.write() {
            Ok(guard) => guard,
            Err(e) => {
                error!(
                    "internal state corrupted (configuration store), restart required: {}",
                    e
                );
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": "internal server error"})),
                );
            }
        };
        storage.insert(id, entrypoint.clone());
    }

    if let Err(e) = state.reload_tx.send(()).await {
        error!(
            "could not apply configuration update; will retry on next change: {}",
            e
        );
    }

    info!("Created entrypoint: {}", entrypoint.id);
    (StatusCode::CREATED, Json(redacted_entrypoint(&entrypoint)))
}

async fn update_entrypoint(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(payload): Json<CreateEntrypointRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    if let Some(refusal) = reject_unroutable_hostname(&payload.config)
        .or_else(|| reject_invalid_match_regex(&payload.config))
        .or_else(|| reject_invalid_mirror(&payload.config))
    {
        return refusal;
    }
    warn_unrecognized_basic_auth(&payload.config);

    let stored;
    {
        let mut storage = match state.storage.write() {
            Ok(guard) => guard,
            Err(e) => {
                error!(
                    "internal state corrupted (configuration store), restart required: {}",
                    e
                );
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": "internal server error"})),
                );
            }
        };

        match storage.get(&id) {
            Some(existing) => {
                if existing.source.as_deref() != Some("api") {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(
                            serde_json::json!({"error": "cannot modify entrypoint managed by another source"}),
                        ),
                    );
                }
            }
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"error": "entrypoint not found"})),
                );
            }
        }

        let entrypoint = Entrypoint {
            id: id.clone(),
            name: payload.name,
            backends: payload.backends,
            protocol: payload.protocol,
            config: payload.config,
            source: Some("api".to_string()),
            candidates: Vec::new(),
        };
        storage.insert(id.clone(), entrypoint.clone());
        stored = entrypoint;
    }

    if let Err(e) = state.reload_tx.send(()).await {
        error!(
            "could not apply configuration update; will retry on next change: {}",
            e
        );
    }

    // Echo what was stored rather than reading the map again. The write lock is
    // released above and the send below is an await point, so a concurrent
    // DELETE can empty the entry in between — indexing it would panic and
    // poison the store for every later request.
    info!("Updated entrypoint: {}", id);
    (StatusCode::OK, Json(redacted_entrypoint(&stored)))
}

async fn delete_entrypoint(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    {
        let mut storage = match state.storage.write() {
            Ok(guard) => guard,
            Err(e) => {
                error!(
                    "internal state corrupted (configuration store), restart required: {}",
                    e
                );
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": "internal server error"})),
                );
            }
        };

        match storage.get(&id) {
            Some(existing) => {
                if existing.source.as_deref() != Some("api") {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(
                            serde_json::json!({"error": "cannot delete entrypoint managed by another source"}),
                        ),
                    );
                }
            }
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"error": "entrypoint not found"})),
                );
            }
        }

        storage.remove(&id);
    }

    if let Err(e) = state.reload_tx.send(()).await {
        error!(
            "could not apply configuration update; will retry on next change: {}",
            e
        );
    }

    info!("Deleted entrypoint: {}", id);
    (StatusCode::NO_CONTENT, Json(serde_json::json!(null)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{LoadBalancer, PathConfig, PathRuleType};
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::util::ServiceExt;

    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use sha2::Digest;

    #[test]
    fn every_known_provider_reports_its_config_block() {
        let providers: crate::config::ProvidersConfig = serde_yaml::from_str(
            r#"
docker: { enabled: true }
podman: { enabled: true }
swarm: { enabled: true }
kubernetes: { enabled: true }
nomad: { enabled: true }
consul: { enabled: true }
ring: { enabled: true }
etcd: { enabled: true }
redis: { enabled: true }
http: { enabled: true }
config_file: { enabled: true }
"#,
        )
        .unwrap();
        for name in crate::provider::ALL {
            assert_eq!(provider_state(&providers, name), (true, true), "{name}");
        }
    }

    #[test]
    fn gateway_routes_count_under_kubernetes() {
        let entrypoint = |source: &str| -> crate::model::Entrypoint {
            let mut json = sample_entrypoint_json();
            json["id"] = serde_json::json!(source);
            let mut ep: crate::model::Entrypoint = serde_json::from_value(json).unwrap();
            ep.source = Some(source.to_string());
            ep
        };
        let entrypoints = [
            entrypoint("kubernetes"),
            entrypoint("k8s-gateway-default-web-0"),
            entrypoint("k8s-gateway-tcp/default/db"),
            entrypoint("docker"),
        ];
        let counts = entrypoint_counts(entrypoints.iter());
        assert_eq!(counts.get("kubernetes"), Some(&3));
        assert_eq!(counts.get("docker"), Some(&1));
    }

    /// A health check header is often a credential: the API shows its name,
    /// never its value.
    #[test]
    fn health_check_header_values_are_masked() {
        let mut json = sample_entrypoint_json();
        json["id"] = serde_json::json!("web");
        json["config"]["health_check"] = serde_json::json!({
            "path": "/health",
            "headers": { "Authorization": "Bearer secret" }
        });
        let entrypoint: Entrypoint = serde_json::from_value(json).unwrap();

        let shown = redacted_entrypoint(&entrypoint);

        assert_eq!(
            shown["config"]["health_check"]["headers"],
            serde_json::json!({ "Authorization": "***" })
        );
        assert_eq!(shown["config"]["health_check"]["path"], "/health");
    }

    #[test]
    fn redact_plugin_config_masks_all_leaf_values() {
        // A per-route plugin secret must never survive serialization; only the
        // key structure remains, every leaf becomes "***".
        let mut value = serde_json::json!({
            "crowdsec": { "lapi_key": "super-secret", "lapi_host": "crowdsec:8080" },
            "umami": { "tracking": { "mode": "spa" }, "ids": ["a", "b"] },
        });
        redact_plugin_config(&mut value);
        assert_eq!(
            value,
            serde_json::json!({
                "crowdsec": { "lapi_key": "***", "lapi_host": "***" },
                "umami": { "tracking": { "mode": "***" }, "ids": ["***", "***"] },
            })
        );
    }

    fn hash_password(password: &str) -> String {
        let digest = sha2::Sha256::digest(password.as_bytes());
        let mut out = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    fn user(name: &str, password: &str, role: Role) -> ApiUser {
        ApiUser {
            name: name.into(),
            hash: hash_password(password),
            role,
        }
    }

    fn basic(user: &str, password: &str) -> String {
        format!("Basic {}", STANDARD.encode(format!("{user}:{password}")))
    }

    fn test_state() -> AppState {
        test_state_with_users(vec![user("admin", "admin-pass", Role::Admin)])
    }

    fn test_state_with_users(users: Vec<ApiUser>) -> AppState {
        let (reload_tx, _reload_rx) = mpsc::channel(64);
        AppState {
            storage: Arc::new(RwLock::new(BTreeMap::new())),
            reload_tx,
            users,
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

    fn test_app(state: AppState) -> Router {
        routes(state)
    }

    /// Default credential matching `test_state()`'s default admin user.
    fn admin_auth() -> String {
        basic("admin", "admin-pass")
    }

    fn sample_entrypoint_json() -> serde_json::Value {
        serde_json::json!({
            "name": "web",
            "backends": [
                { "address": "127.0.0.1", "port": 3000, "weight": 100 }
            ],
            "protocol": "Http",
            "config": {
                "hostnames": ["example.com"],
                "path": null,
                "tls": false,
                "strip_prefix": false,
                "https_redirect": false,
                "priority": 0,
                "auth": null,
                "headers": []
            }
        })
    }

    async fn body_to_json(body: Body) -> serde_json::Value {
        let bytes = body.collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn test_health() {
        let app = test_app(test_state());

        let response = app
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let json = body_to_json(response.into_body()).await;
        assert_eq!(json["status"], "ok");
    }

    #[tokio::test]
    async fn test_list_entrypoints_empty() {
        let app = test_app(test_state());

        let response = app
            .oneshot(
                Request::get("/entrypoints")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_create_entrypoint() {
        let state = test_state();
        let app = test_app(state.clone());

        let response = app
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(sample_entrypoint_json().to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);
        let json = body_to_json(response.into_body()).await;
        assert_eq!(json["name"], "web");
        assert_eq!(json["source"], "api");
        assert!(json["id"].as_str().is_some());

        let storage = state.storage.read().unwrap();
        assert_eq!(storage.len(), 1);
    }

    #[tokio::test]
    async fn test_get_entrypoint() {
        let state = test_state();
        let app = test_app(state.clone());

        // Create first
        let response = app
            .clone()
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(sample_entrypoint_json().to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let created = body_to_json(response.into_body()).await;
        let id = created["id"].as_str().unwrap();

        // Get
        let response = app
            .oneshot(
                Request::get(format!("/entrypoints/{}", id))
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let json = body_to_json(response.into_body()).await;
        assert_eq!(json["name"], "web");
    }

    #[tokio::test]
    async fn test_get_entrypoint_not_found() {
        let app = test_app(test_state());

        let response = app
            .oneshot(
                Request::get("/entrypoints/00000000-0000-0000-0000-000000000000")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_update_entrypoint() {
        let state = test_state();
        let app = test_app(state.clone());

        // Create
        let response = app
            .clone()
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(sample_entrypoint_json().to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let created = body_to_json(response.into_body()).await;
        let id = created["id"].as_str().unwrap();

        // Update
        let mut updated_json = sample_entrypoint_json();
        updated_json["name"] = serde_json::json!("web-updated");

        let response = app
            .oneshot(
                Request::put(format!("/entrypoints/{}", id))
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(updated_json.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let json = body_to_json(response.into_body()).await;
        assert_eq!(json["name"], "web-updated");
    }

    /// The update handler used to drop the write lock, await on the reload
    /// channel, then re-read the entrypoint out of the map to echo it back:
    ///
    /// ```ignore
    /// let storage = state.storage.read().unwrap();
    /// let entrypoint = &storage[&id];
    /// ```
    ///
    /// Both halves are a crash. A DELETE landing in that window removes the
    /// key, and indexing a `BTreeMap` with a missing key panics; and the
    /// `.unwrap()` was the only lock in this file that panicked on poisoning
    /// instead of answering 500 like its thirty neighbours. Either one poisons
    /// the store for good, after which every handler reports "internal state
    /// corrupted, restart required" until the process is restarted.
    ///
    /// The read was never needed — the handler already holds the value it
    /// stored. This pins that: the response must be the entrypoint that was
    /// written, produced without going back to the map.
    #[tokio::test]
    async fn update_echoes_what_it_stored_without_reading_back() {
        let state = test_state();
        let app = test_app(state.clone());

        let response = app
            .clone()
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(sample_entrypoint_json().to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let created = body_to_json(response.into_body()).await;
        let id = created["id"].as_str().unwrap().to_string();

        let mut updated_json = sample_entrypoint_json();
        updated_json["name"] = serde_json::json!("web-updated");

        let response = app
            .oneshot(
                Request::put(format!("/entrypoints/{id}"))
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(updated_json.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let json = body_to_json(response.into_body()).await;
        assert_eq!(json["name"], "web-updated");
        assert_eq!(json["id"], id.as_str());
    }

    /// The store must be readable after an update: a handler that panicked
    /// while holding the lock would poison it and take every later request
    /// with it.
    #[tokio::test]
    async fn update_leaves_the_store_usable() {
        let state = test_state();
        let app = test_app(state.clone());

        let response = app
            .clone()
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(sample_entrypoint_json().to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let created = body_to_json(response.into_body()).await;
        let id = created["id"].as_str().unwrap().to_string();

        let mut updated_json = sample_entrypoint_json();
        updated_json["name"] = serde_json::json!("web-updated");
        let _ = app
            .clone()
            .oneshot(
                Request::put(format!("/entrypoints/{id}"))
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(updated_json.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert!(
            state.storage.read().is_ok(),
            "a panic under the lock would poison the store for every later request"
        );
    }

    /// #145 refused a regex hostname from a label and from the HTTP provider,
    /// but the API was left open. Sozu reads a name containing `/` as a regex
    /// and a bare `*` as every host, and frontends go in at `RulePosition::Pre`
    /// — so one POST could put a rule in front of every legitimate route.
    #[tokio::test]
    async fn creating_an_entrypoint_refuses_a_regex_hostname() {
        let state = test_state();
        let app = test_app(state.clone());

        for bad in ["/.*/", "*", "a/b.com"] {
            let mut payload = sample_entrypoint_json();
            payload["config"]["hostnames"] = serde_json::json!([bad]);

            let response = app
                .clone()
                .oneshot(
                    Request::post("/entrypoints")
                        .header("authorization", admin_auth())
                        .header("content-type", "application/json")
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();

            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "`{bad}` must not become a route"
            );
        }
    }

    /// A header or query condition whose regex does not compile is refused,
    /// not served without it.
    #[tokio::test]
    async fn creating_an_entrypoint_refuses_an_invalid_match_regex() {
        let state = test_state();
        let app = test_app(state.clone());

        for (field, regex, status) in [
            ("match_headers", "v(1", StatusCode::BAD_REQUEST),
            ("match_query", "[0-9", StatusCode::BAD_REQUEST),
            ("match_headers", "v[0-9]+", StatusCode::CREATED),
        ] {
            let mut payload = sample_entrypoint_json();
            payload["config"][field] = serde_json::json!([
                { "key": "x-version", "value": regex, "regex": true }
            ]);
            let response = app
                .clone()
                .oneshot(
                    Request::post("/entrypoints")
                        .header("authorization", admin_auth())
                        .header("content-type", "application/json")
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{field} `{regex}`");
        }
    }

    /// A mirror that cannot be served is refused, not dropped without the
    /// caller knowing.
    #[tokio::test]
    async fn creating_an_entrypoint_refuses_an_invalid_mirror() {
        let state = test_state();
        let app = test_app(state.clone());
        let backend = serde_json::json!([{ "address": "10.0.0.9", "port": 8080 }]);

        for (mirrors, status) in [
            (
                serde_json::json!([{ "backends": backend, "fraction": { "numerator": 1, "denominator": 0 } }]),
                StatusCode::BAD_REQUEST,
            ),
            (
                serde_json::json!([{ "backends": backend, "methods": ["GET", "FETCH"] }]),
                StatusCode::BAD_REQUEST,
            ),
            (
                serde_json::json!([
                    { "name": "next", "backends": backend },
                    { "name": "next", "backends": backend }
                ]),
                StatusCode::BAD_REQUEST,
            ),
            (
                serde_json::json!([{ "name": "unnamed", "backends": backend }]),
                StatusCode::BAD_REQUEST,
            ),
            (
                serde_json::json!([{ "name": "next", "backends": backend, "methods": ["GET"] }]),
                StatusCode::CREATED,
            ),
        ] {
            let mut payload = sample_entrypoint_json();
            payload["config"]["mirrors"] = mirrors.clone();
            let response = app
                .clone()
                .oneshot(
                    Request::post("/entrypoints")
                        .header("authorization", admin_auth())
                        .header("content-type", "application/json")
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{mirrors}");
        }
    }

    /// The same door on update: an entrypoint created with a good hostname must
    /// not be able to change into a catch-all.
    #[tokio::test]
    async fn updating_an_entrypoint_refuses_a_regex_hostname() {
        let state = test_state();
        let app = test_app(state.clone());

        let response = app
            .clone()
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(sample_entrypoint_json().to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let created = body_to_json(response.into_body()).await;
        let id = created["id"].as_str().unwrap().to_string();

        let mut payload = sample_entrypoint_json();
        payload["config"]["hostnames"] = serde_json::json!(["/.*/"]);

        let response = app
            .oneshot(
                Request::put(format!("/entrypoints/{id}"))
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    /// A wildcard Sozu handles natively must still be accepted.
    #[tokio::test]
    async fn a_leading_wildcard_is_accepted_by_the_api() {
        let state = test_state();
        let app = test_app(state.clone());

        let mut payload = sample_entrypoint_json();
        payload["config"]["hostnames"] = serde_json::json!(["*.example.com"]);

        let response = app
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn test_delete_entrypoint() {
        let state = test_state();
        let app = test_app(state.clone());

        // Create
        let response = app
            .clone()
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(sample_entrypoint_json().to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let created = body_to_json(response.into_body()).await;
        let id = created["id"].as_str().unwrap();

        // Delete
        let response = app
            .oneshot(
                Request::delete(format!("/entrypoints/{}", id))
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let storage = state.storage.read().unwrap();
        assert!(storage.is_empty());
    }

    #[tokio::test]
    async fn test_cannot_modify_docker_entrypoint() {
        let state = test_state();

        // Insert a docker-managed entrypoint directly
        {
            let mut storage = state.storage.write().unwrap();
            storage.insert(
                "550e8400-e29b-41d4-a716-446655440000".to_string(),
                Entrypoint {
                    id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
                    name: "docker-service".to_string(),
                    backends: vec![Backend::new("172.17.0.2", 8080)],
                    protocol: Protocol::Http,
                    config: EntrypointConfig {
                        buffering: None,
                        grpc_web: None,
                        terminate_tls: false,
                        hostnames: vec!["docker.local".to_string()],
                        path: None,
                        tls: false,
                        strip_prefix: false,
                        add_prefix: None,
                        https_redirect: false,
                        https_redirect_port: None,
                        https_only: false,
                        redirect: None,
                        redirect_scheme: None,
                        redirect_template: None,
                        rewrite_host: None,
                        rewrite_path: None,
                        rewrite: None,
                        rewrite_port: None,
                        www_authenticate: None,
                        priority: 0,
                        auth: None,
                        forward_auth: None,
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
                        acme: None,
                        plugins: Vec::new(),
                        plugin_config: std::collections::BTreeMap::new(),
                        error_pages: std::collections::BTreeMap::new(),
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
                    source: Some("docker".to_string()),
                    candidates: Vec::new(),
                },
            );
        }

        let app = test_app(state);

        // Try to update
        let response = app
            .clone()
            .oneshot(
                Request::put("/entrypoints/550e8400-e29b-41d4-a716-446655440000")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(sample_entrypoint_json().to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        // Try to delete
        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/entrypoints/550e8400-e29b-41d4-a716-446655440000")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn missing_credentials_rejected() {
        let app = test_app(test_state());

        let response = app
            .oneshot(Request::get("/entrypoints").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            response
                .headers()
                .get("www-authenticate")
                .is_some_and(|v| v.to_str().unwrap_or("").starts_with("Basic"))
        );
    }

    #[tokio::test]
    async fn valid_credentials_accepted() {
        let app = test_app(test_state());

        let response = app
            .oneshot(
                Request::get("/entrypoints")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn invalid_password_rejected() {
        let app = test_app(test_state());

        let response = app
            .oneshot(
                Request::get("/entrypoints")
                    .header("authorization", basic("admin", "wrong"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn read_only_user_can_read() {
        let state = test_state_with_users(vec![
            user("admin", "admin-pass", Role::Admin),
            user("readonly", "ro-pass", Role::ReadOnly),
        ]);
        let app = test_app(state);

        let response = app
            .oneshot(
                Request::get("/entrypoints")
                    .header("authorization", basic("readonly", "ro-pass"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn read_only_user_cannot_write() {
        let state = test_state_with_users(vec![user("readonly", "ro-pass", Role::ReadOnly)]);
        let app = test_app(state);

        let response = app
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", basic("readonly", "ro-pass"))
                    .header("content-type", "application/json")
                    .body(Body::from(sample_entrypoint_json().to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn health_not_protected() {
        let app = test_app(test_state());

        let response = app
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn me_returns_admin_identity() {
        let app = test_app(test_state());

        let response = app
            .oneshot(
                Request::get("/me")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let json = body_to_json(response.into_body()).await;
        assert_eq!(json["name"], "admin");
        assert_eq!(json["role"], "admin");
    }

    #[tokio::test]
    async fn me_returns_read_only_identity() {
        let state = test_state_with_users(vec![user("viewer", "viewer-pass", Role::ReadOnly)]);
        let app = test_app(state);

        let response = app
            .oneshot(
                Request::get("/me")
                    .header("authorization", basic("viewer", "viewer-pass"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let json = body_to_json(response.into_body()).await;
        assert_eq!(json["name"], "viewer");
        assert_eq!(json["role"], "read-only");
    }

    /// Resolving a route reads state and changes nothing: a read-only user
    /// may do it, though it is a POST.
    #[tokio::test]
    async fn resolve_route_is_open_to_read_only_users() {
        let state = test_state_with_users(vec![user("viewer", "viewer-pass", Role::ReadOnly)]);
        let entrypoint: Entrypoint = serde_json::from_value(serde_json::json!({
            "id": "web",
            "name": "web",
            "backends": [{ "address": "10.0.0.1", "port": 80, "weight": 100 }],
            "protocol": "Http",
            "config": sample_entrypoint_json()["config"].clone()
        }))
        .unwrap();
        state
            .storage
            .write()
            .unwrap()
            .insert("web".to_string(), entrypoint.clone());
        // As a reload would, once the route reached Sōzu.
        state
            .live_routes
            .write()
            .unwrap()
            .insert("web".to_string(), entrypoint);
        let app = test_app(state);

        let response = app
            .oneshot(
                Request::post("/routes/resolve")
                    .header("authorization", basic("viewer", "viewer-pass"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "url": "http://example.com/" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let json = body_to_json(response.into_body()).await;
        assert_eq!(json["outcome"], "proxied");
        assert_eq!(json["route"]["id"], "web");
    }

    #[tokio::test]
    async fn resolve_route_requires_auth() {
        let app = test_app(test_state());

        let response = app
            .oneshot(
                Request::post("/routes/resolve")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "url": "http://example.com/" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn resolve_route_rejects_a_url_it_cannot_read() {
        let app = test_app(test_state());

        let response = app
            .oneshot(
                Request::post("/routes/resolve")
                    .header("authorization", basic("admin", "admin-pass"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "url": "ftp://example.com/" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn me_requires_auth() {
        let app = test_app(test_state());

        let response = app
            .oneshot(Request::get("/me").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    // ---- Payload validation ---------------------------------------------------

    #[tokio::test]
    async fn create_with_malformed_json_returns_400() {
        let app = test_app(test_state());

        let response = app
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from("{not valid json"))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn create_with_missing_required_field_returns_422() {
        let app = test_app(test_state());

        // Missing `name` (required)
        let payload = serde_json::json!({
            "backends": [{ "address": "127.0.0.1", "port": 3000, "weight": 100 }],
            "protocol": "Http",
            "config": {
                "hostnames": ["example.com"],
                "path": null,
                "tls": false,
                "strip_prefix": false,
                "https_redirect": false,
                "priority": 0,
                "auth": null,
                "headers": []
            }
        });

        let response = app
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn create_with_wrong_field_type_returns_422() {
        let app = test_app(test_state());

        // backends is a string instead of a list of Backend objects
        let payload = serde_json::json!({
            "name": "web",
            "backends": "127.0.0.1:3000",
            "protocol": "Http",
            "config": {
                "hostnames": ["example.com"],
                "path": null,
                "tls": false,
                "strip_prefix": false,
                "https_redirect": false,
                "priority": 0,
                "auth": null,
                "headers": []
            }
        });

        let response = app
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn create_with_empty_body_returns_415() {
        let app = test_app(test_state());

        let response = app
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        // axum returns 415 when content-type is missing on Json<...> extractor
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    // ---- Backend serialization ------------------------------------------------

    #[tokio::test]
    async fn created_entrypoint_serializes_backends_as_objects() {
        let app = test_app(test_state());

        let response = app
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(sample_entrypoint_json().to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);
        let json = body_to_json(response.into_body()).await;
        let backends = json["backends"].as_array().expect("backends array");
        assert_eq!(backends.len(), 1);
        assert_eq!(backends[0]["address"], "127.0.0.1");
        assert_eq!(backends[0]["port"], 3000);
        assert_eq!(backends[0]["weight"], 100);
    }

    // ---- unhealthy_backends ---------------------------------------------------

    #[tokio::test]
    async fn unhealthy_backends_field_lists_marked_down_addresses() {
        let state = test_state();
        // Create an entrypoint via the API.
        let app = test_app(state.clone());
        let response = app
            .clone()
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(sample_entrypoint_json().to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let id = body_to_json(response.into_body()).await["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Mark the backend down.
        state.unhealthy_backends.write().unwrap().insert(
            "127.0.0.1:3000".to_string(),
            crate::proxy::health::UnhealthyReason {
                kind: crate::proxy::health::UnhealthyKind::ConnectionRefused,
                message: "Connection refused (os error 111)".to_string(),
                since: 1000,
                last_checked: 1000,
            },
        );

        let response = app
            .oneshot(
                Request::get(format!("/entrypoints/{id}"))
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let json = body_to_json(response.into_body()).await;
        let unhealthy = json["unhealthy_backends"]
            .as_array()
            .expect("unhealthy_backends array");
        assert_eq!(unhealthy.len(), 1);
        let entry = &unhealthy[0];
        assert_eq!(entry["address"], "127.0.0.1:3000");
        assert_eq!(entry["kind"], "connection_refused");
        assert_eq!(entry["message"], "Connection refused (os error 111)");
        assert_eq!(entry["since"], 1000);
        assert_eq!(entry["last_checked"], 1000);
        // Its only backend: it stays in rotation rather than leave none.
        assert_eq!(entry["in_rotation"], true);
    }

    /// In rotation is what the last reload gave Sōzu, which the health
    /// checker can be ahead of.
    #[test]
    fn rotation_is_read_from_the_live_route() {
        let mut json = sample_entrypoint_json();
        json["id"] = serde_json::json!("web");
        let stored: Entrypoint = serde_json::from_value(json).unwrap();
        let mut two = stored.clone();
        two.backends
            .push(crate::model::Backend::new("127.0.0.2", 3000));
        let mut unhealthy = UnhealthyMap::new();
        unhealthy.insert(
            "127.0.0.2:3000".to_string(),
            crate::proxy::health::UnhealthyReason {
                kind: crate::proxy::health::UnhealthyKind::ConnectionRefused,
                message: "refused".to_string(),
                since: 0,
                last_checked: 0,
            },
        );
        let in_rotation = |live: Option<&Entrypoint>| {
            entrypoint_payload(&two, live, &unhealthy, &HashMap::new(), None)["unhealthy_backends"]
                [0]["in_rotation"]
                .clone()
        };

        // Not reloaded yet: Sōzu still has both.
        assert_eq!(in_rotation(Some(&two)), true);
        // Reloaded without it.
        assert_eq!(in_rotation(Some(&stored)), false);
        // Not live at all: the rule the reload will apply.
        assert_eq!(in_rotation(None), false);
    }

    #[tokio::test]
    async fn unhealthy_backends_field_is_empty_when_all_healthy() {
        let app = test_app(test_state());

        // Create
        let response = app
            .clone()
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(sample_entrypoint_json().to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let id = body_to_json(response.into_body()).await["id"]
            .as_str()
            .unwrap()
            .to_string();

        let response = app
            .oneshot(
                Request::get(format!("/entrypoints/{id}"))
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        let json = body_to_json(response.into_body()).await;
        let unhealthy = json["unhealthy_backends"]
            .as_array()
            .expect("unhealthy_backends array");
        assert!(unhealthy.is_empty());
    }

    // ---- List + listing semantics ---------------------------------------------

    #[tokio::test]
    async fn list_returns_all_entrypoints_regardless_of_source() {
        let state = test_state();

        // Pre-seed one Docker-sourced entrypoint that the API can't modify.
        {
            let mut storage = state.storage.write().unwrap();
            storage.insert(
                "docker-1".to_string(),
                Entrypoint {
                    id: "docker-1".to_string(),
                    name: "docker-svc".to_string(),
                    backends: vec![Backend::new("172.17.0.2", 8080)],
                    protocol: Protocol::Http,
                    config: EntrypointConfig {
                        buffering: None,
                        grpc_web: None,
                        terminate_tls: false,
                        hostnames: vec!["docker.local".to_string()],
                        path: None,
                        tls: false,
                        strip_prefix: false,
                        add_prefix: None,
                        https_redirect: false,
                        https_redirect_port: None,
                        https_only: false,
                        redirect: None,
                        redirect_scheme: None,
                        redirect_template: None,
                        rewrite_host: None,
                        rewrite_path: None,
                        rewrite: None,
                        rewrite_port: None,
                        www_authenticate: None,
                        priority: 0,
                        auth: None,
                        forward_auth: None,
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
                        acme: None,
                        plugins: Vec::new(),
                        plugin_config: std::collections::BTreeMap::new(),
                        error_pages: std::collections::BTreeMap::new(),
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
                    source: Some("docker".to_string()),
                    candidates: Vec::new(),
                },
            );
        }

        // Create one through the API too.
        let app = test_app(state);
        let _ = app
            .clone()
            .oneshot(
                Request::post("/entrypoints")
                    .header("authorization", admin_auth())
                    .header("content-type", "application/json")
                    .body(Body::from(sample_entrypoint_json().to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();

        let response = app
            .oneshot(
                Request::get("/entrypoints")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let json = body_to_json(response.into_body()).await;
        let entries = json.as_array().expect("entrypoints array");
        assert_eq!(entries.len(), 2);
        let sources: Vec<&str> = entries
            .iter()
            .map(|e| e["source"].as_str().unwrap())
            .collect();
        assert!(sources.contains(&"docker"));
        assert!(sources.contains(&"api"));
    }

    #[tokio::test]
    async fn delete_returns_404_for_unknown_id() {
        let app = test_app(test_state());

        let response = app
            .oneshot(
                Request::delete("/entrypoints/does-not-exist")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn cannot_delete_entrypoint_managed_by_another_source() {
        let state = test_state();
        {
            let mut storage = state.storage.write().unwrap();
            storage.insert(
                "docker-1".to_string(),
                Entrypoint {
                    id: "docker-1".to_string(),
                    name: "docker-svc".to_string(),
                    backends: vec![Backend::new("172.17.0.2", 8080)],
                    protocol: Protocol::Http,
                    config: EntrypointConfig {
                        buffering: None,
                        grpc_web: None,
                        terminate_tls: false,
                        hostnames: vec!["docker.local".to_string()],
                        path: None,
                        tls: false,
                        strip_prefix: false,
                        add_prefix: None,
                        https_redirect: false,
                        https_redirect_port: None,
                        https_only: false,
                        redirect: None,
                        redirect_scheme: None,
                        redirect_template: None,
                        rewrite_host: None,
                        rewrite_path: None,
                        rewrite: None,
                        rewrite_port: None,
                        www_authenticate: None,
                        priority: 0,
                        auth: None,
                        forward_auth: None,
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
                        acme: None,
                        plugins: Vec::new(),
                        plugin_config: std::collections::BTreeMap::new(),
                        error_pages: std::collections::BTreeMap::new(),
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
                    source: Some("docker".to_string()),
                    candidates: Vec::new(),
                },
            );
        }

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::delete("/entrypoints/docker-1")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    // ---- diagnostics surfacing ------------------------------------------------

    /// Build a minimal HTTP entrypoint with the given id, hostname and path.
    /// Source is set so we exercise the `entrypoint.source` lookup path used
    /// by `entrypoint_payload` to attach diagnostics keyed on candidate id.
    fn make_ep(id: &str, host: &str, path: Option<&str>, source: Option<&str>) -> Entrypoint {
        Entrypoint {
            id: id.to_string(),
            name: id.to_string(),
            backends: vec![Backend::new("10.0.0.1", 80)],
            protocol: Protocol::Http,
            config: EntrypointConfig {
                buffering: None,
                grpc_web: None,
                terminate_tls: false,
                hostnames: vec![host.to_string()],
                path: path.map(|p| PathConfig {
                    rule_type: PathRuleType::Prefix,
                    value: p.to_string(),
                }),
                tls: false,
                strip_prefix: false,
                add_prefix: None,
                https_redirect: false,
                https_redirect_port: None,
                https_only: false,
                redirect: None,
                redirect_scheme: None,
                redirect_template: None,
                rewrite_host: None,
                rewrite_path: None,
                rewrite: None,
                rewrite_port: None,
                www_authenticate: None,
                priority: 0,
                auth: None,
                forward_auth: None,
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
                acme: None,
                plugins: Vec::new(),
                plugin_config: std::collections::BTreeMap::new(),
                error_pages: std::collections::BTreeMap::new(),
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
            source: source.map(|s| s.to_string()),
            candidates: Vec::new(),
        }
    }

    fn diag_w001(label: &str, value: &str) -> Diagnostic {
        Diagnostic::new(
            crate::labels::diagnostic::DiagnosticCode::W001InvalidPort,
            "port is not a valid u16, falling back to 80",
        )
        .with_label(label)
        .with_value(value)
    }

    #[tokio::test]
    async fn diagnostics_endpoint_returns_empty_when_nothing_in_store() {
        let app = test_app(test_state());
        let response = app
            .oneshot(
                Request::get("/diagnostics")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_to_json(response.into_body()).await;
        assert_eq!(json["total"], 0);
        assert_eq!(json["global"].as_array().unwrap().len(), 0);
        assert_eq!(json["items"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn diagnostics_endpoint_groups_per_candidate() {
        let state = test_state();
        crate::diagnostics::set(
            &state.diagnostics,
            "docker-aaaa",
            vec![diag_w001("sozune.http.web.port", "abc")],
        );
        crate::diagnostics::set(
            &state.diagnostics,
            "docker-bbbb",
            vec![diag_w001("sozune.http.api.port", "xyz")],
        );

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/diagnostics")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_to_json(response.into_body()).await;
        assert_eq!(json["total"], 2);
        let items = json["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        // Items are sorted by candidate_id, see `list_diagnostics`.
        assert_eq!(items[0]["candidate_id"], "docker-aaaa");
        assert_eq!(items[1]["candidate_id"], "docker-bbbb");
    }

    #[tokio::test]
    async fn diagnostics_endpoint_serializes_severity_derived_from_code() {
        let state = test_state();
        crate::diagnostics::set(
            &state.diagnostics,
            "c1",
            vec![diag_w001("sozune.http.x.port", "abc")],
        );

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/diagnostics")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_to_json(response.into_body()).await;
        let diag = &json["items"][0]["diagnostics"][0];
        assert_eq!(diag["code"], "W001");
        assert_eq!(
            diag["severity"], "warn",
            "severity must be derived from the code prefix"
        );
        assert_eq!(diag["label"], "sozune.http.x.port");
        assert_eq!(diag["value"], "abc");
        assert!(diag["message"].as_str().unwrap().contains("port"));
    }

    #[tokio::test]
    async fn diagnostics_endpoint_includes_acme_global_when_acme_enabled_no_tls() {
        let mut state = test_state();
        state.acme_enabled = true;
        // Add an entrypoint without TLS so the global lint fires.
        state
            .storage
            .write()
            .unwrap()
            .insert("ep-1".into(), make_ep("ep-1", "example.com", None, None));

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/diagnostics")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_to_json(response.into_body()).await;
        let global = json["global"].as_array().unwrap();
        assert_eq!(global.len(), 1);
        assert_eq!(global[0]["code"], "W015");
    }

    #[tokio::test]
    async fn diagnostics_endpoint_omits_acme_global_when_at_least_one_tls_endpoint() {
        let mut state = test_state();
        state.acme_enabled = true;
        let mut tls_ep = make_ep("ep-tls", "secure.example.com", None, None);
        tls_ep.config.tls = true;
        state
            .storage
            .write()
            .unwrap()
            .insert("ep-tls".into(), tls_ep);

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/diagnostics")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_to_json(response.into_body()).await;
        assert_eq!(json["global"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn diagnostics_endpoint_flags_an_unknown_acme_resolver() {
        let mut state = test_state();
        let mut config = crate::config::AppConfig::default();
        config.acme = Some(crate::config::AcmeConfig {
            enabled: true,
            email: String::new(),
            certs_dir: String::from("/tmp"),
            staging: true,
            challenge_port: 80,
            tls_alpn_port: 3038,
            resolvers: HashMap::new(),
        });
        state.config = Arc::new(config);
        let mut tls_ep = make_ep("ep-tls", "secure.example.com", None, Some("docker"));
        tls_ep.config.tls = true;
        tls_ep.config.acme = Some(crate::model::EntrypointAcmeConfig {
            resolver: "missing".into(),
        });
        state
            .storage
            .write()
            .unwrap()
            .insert("ep-tls".into(), tls_ep);

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/diagnostics")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_to_json(response.into_body()).await;
        let items = json["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        // Under the route, not its `source`: that is the provider name.
        assert_eq!(items[0]["candidate_id"], "ep-tls");
        assert_eq!(items[0]["diagnostics"][0]["code"], "W029");
    }

    #[tokio::test]
    async fn entrypoints_flag_a_backend_timeout_the_listener_cuts_short() {
        let state = test_state();
        let mut slow = make_ep("ep-slow", "slow.example.com", None, Some("docker"));
        slow.config.backend_timeout = Some(60_000);
        state
            .storage
            .write()
            .unwrap()
            .insert("ep-slow".into(), slow);

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/entrypoints")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_to_json(response.into_body()).await;
        let codes: Vec<&str> = json[0]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|d| d["code"].as_str())
            .collect();
        assert!(codes.contains(&"W030"), "{codes:?}");
    }

    #[tokio::test]
    async fn diagnostics_endpoint_groups_runtime_lints_under_the_candidate() {
        let mut state = test_state();
        let mut config = crate::config::AppConfig::default();
        config.acme = Some(crate::config::AcmeConfig {
            enabled: true,
            email: String::new(),
            certs_dir: String::from("/tmp"),
            staging: true,
            challenge_port: 80,
            tls_alpn_port: 3038,
            resolvers: HashMap::new(),
        });
        state.config = Arc::new(config);
        let mut tls_ep = make_ep("http_app", "secure.example.com", None, Some("docker"));
        tls_ep.config.tls = true;
        tls_ep.config.acme = Some(crate::model::EntrypointAcmeConfig {
            resolver: "missing".into(),
        });
        tls_ep.candidates = vec!["container-a".into()];
        state
            .storage
            .write()
            .unwrap()
            .insert("http_app".into(), tls_ep);
        crate::diagnostics::set(
            &state.diagnostics,
            "container-a",
            vec![diag_w001("sozune.http.app.port", "abc")],
        );

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/diagnostics")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_to_json(response.into_body()).await;
        let items = json["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["candidate_id"], "container-a");
        let codes: Vec<&str> = items[0]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["code"].as_str().unwrap())
            .collect();
        assert_eq!(codes, vec!["W001", "W029"]);
    }

    #[tokio::test]
    async fn diagnostics_endpoint_surfaces_w018_collisions_on_runtime_storage() {
        let state = test_state();
        // Two entrypoints sharing the same (host, path).
        state.storage.write().unwrap().insert(
            "ep-a".into(),
            make_ep("ep-a", "collision.example.com", Some("/api"), None),
        );
        state.storage.write().unwrap().insert(
            "ep-b".into(),
            make_ep("ep-b", "collision.example.com", Some("/api"), None),
        );

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/diagnostics")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_to_json(response.into_body()).await;
        let items = json["items"].as_array().unwrap();
        // Both entrypoints should carry a W018, attributed to their entrypoint id.
        assert_eq!(items.len(), 2);
        for item in items {
            let codes: Vec<&str> = item["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| d["code"].as_str().unwrap())
                .collect();
            assert!(codes.contains(&"W018"), "expected W018 on {item:?}");
        }
    }

    #[tokio::test]
    async fn diagnostics_endpoint_requires_auth() {
        let app = test_app(test_state());
        let response = app
            .oneshot(Request::get("/diagnostics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn diagnostics_endpoint_allows_read_only_user() {
        let app = test_app(test_state_with_users(vec![user(
            "viewer",
            "viewer-pass",
            Role::ReadOnly,
        )]));
        let response = app
            .oneshot(
                Request::get("/diagnostics")
                    .header("authorization", basic("viewer", "viewer-pass"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "GET /diagnostics is a read endpoint and must be open to read-only users"
        );
    }

    /// The dashboard's Config page reads it with whatever role is signed in.
    #[tokio::test]
    async fn config_endpoint_allows_read_only_user() {
        let app = test_app(test_state_with_users(vec![user(
            "viewer",
            "viewer-pass",
            Role::ReadOnly,
        )]));
        let response = app
            .oneshot(
                Request::get("/config")
                    .header("authorization", basic("viewer", "viewer-pass"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    // ---- /providers -----------------------------------------------------------

    #[tokio::test]
    async fn providers_endpoint_lists_every_known_provider() {
        let app = test_app(test_state());
        let response = app
            .oneshot(
                Request::get("/providers")
                    .header("authorization", basic("admin", "admin-pass"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let items = json["providers"].as_array().expect("providers is an array");

        // Every provider known to sōzune must appear in the list, even when
        // not configured — the dashboard relies on the full set to show
        // "configure me" rows next to inactive providers.
        let names: Vec<&str> = items.iter().map(|p| p["name"].as_str().unwrap()).collect();
        for expected in [
            "docker",
            "podman",
            "swarm",
            "kubernetes",
            "nomad",
            "http",
            "config",
        ] {
            assert!(
                names.contains(&expected),
                "missing provider `{}` in /providers response: got {:?}",
                expected,
                names
            );
        }
    }

    #[tokio::test]
    async fn providers_endpoint_counts_entrypoints_per_source() {
        let state = test_state();
        {
            let mut storage = state.storage.write().unwrap();
            storage.insert(
                "a".into(),
                make_ep("a", "x.example.com", None, Some("docker")),
            );
            storage.insert(
                "b".into(),
                make_ep("b", "y.example.com", None, Some("docker")),
            );
            storage.insert(
                "c".into(),
                make_ep("c", "z.example.com", None, Some("nomad")),
            );
        }
        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/providers")
                    .header("authorization", basic("admin", "admin-pass"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let items = json["providers"].as_array().unwrap();
        let count_for = |name: &str| -> u64 {
            items
                .iter()
                .find(|p| p["name"] == name)
                .and_then(|p| p["entrypoint_count"].as_u64())
                .unwrap()
        };
        assert_eq!(count_for("docker"), 2);
        assert_eq!(count_for("nomad"), 1);
        assert_eq!(count_for("swarm"), 0);
    }

    #[tokio::test]
    async fn providers_endpoint_allows_read_only_user() {
        let app = test_app(test_state_with_users(vec![user(
            "viewer",
            "viewer-pass",
            Role::ReadOnly,
        )]));
        let response = app
            .oneshot(
                Request::get("/providers")
                    .header("authorization", basic("viewer", "viewer-pass"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "GET /providers is a read endpoint and must be open to read-only users"
        );
    }

    // ---- diagnostics on /entrypoints payload ----------------------------------

    #[tokio::test]
    async fn list_entrypoints_attaches_diagnostics_keyed_by_entrypoint_id() {
        let state = test_state();
        state
            .storage
            .write()
            .unwrap()
            .insert("ep-1".into(), make_ep("ep-1", "example.com", None, None));
        crate::diagnostics::set(
            &state.diagnostics,
            "ep-1",
            vec![diag_w001("sozune.http.web.port", "abc")],
        );

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/entrypoints")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_to_json(response.into_body()).await;
        let arr = json.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        let diags = arr[0]["diagnostics"].as_array().unwrap();
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0]["code"], "W001");
    }

    #[tokio::test]
    async fn list_entrypoints_falls_back_to_diagnostics_keyed_by_source() {
        // Diagnostics are stored under the candidate id; for Docker etc. the
        // entrypoint id (cluster_id) does not match the candidate id, but the
        // candidate id ends up in `entrypoint.source` indirectly. Here we
        // verify the source-based fallback.
        let state = test_state();
        state.storage.write().unwrap().insert(
            "http_web".into(),
            make_ep(
                "http_web",
                "example.com",
                None,
                Some("docker-container-aaaa"),
            ),
        );
        crate::diagnostics::set(
            &state.diagnostics,
            "docker-container-aaaa",
            vec![diag_w001("sozune.http.web.port", "abc")],
        );

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/entrypoints")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_to_json(response.into_body()).await;
        let diags = json[0]["diagnostics"].as_array().unwrap();
        assert_eq!(
            diags.len(),
            1,
            "diagnostic stored under source must be surfaced"
        );
        assert_eq!(diags[0]["code"], "W001");
    }

    #[tokio::test]
    async fn list_entrypoints_keeps_runtime_lints_on_their_own_route() {
        // Two routes sharing an id (a disambiguated duplicate) and a host+path:
        // each gets its own W018, keyed by storage key, next to the parser
        // diagnostics stored under its candidate id rather than in their place.
        let state = test_state();
        {
            let mut storage = state.storage.write().unwrap();
            storage.insert(
                "http_web".into(),
                make_ep("http_web", "example.com", None, Some("cand-a")),
            );
            storage.insert(
                "http_web-2".into(),
                make_ep("http_web", "example.com", None, Some("cand-b")),
            );
        }
        crate::diagnostics::set(
            &state.diagnostics,
            "cand-b",
            vec![diag_w001("sozune.http.web.port", "abc")],
        );

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/entrypoints")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_to_json(response.into_body()).await;
        let codes = |i: usize| -> Vec<String> {
            json[i]["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| d["code"].as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(codes(0), vec!["W018"]);
        assert_eq!(codes(1), vec!["W001", "W018"]);
    }

    #[tokio::test]
    async fn list_entrypoints_reads_diagnostics_of_every_candidate_once() {
        // A Docker route: its id and source match no diagnostics key, its
        // merged replicas' container ids do.
        let state = test_state();
        let mut ep = make_ep("web", "example.com", None, Some("docker"));
        ep.candidates = vec!["container-a".into(), "container-b".into()];
        state.storage.write().unwrap().insert("http_web".into(), ep);
        let shared = diag_w001("sozune.http.web.port", "abc");
        crate::diagnostics::set(&state.diagnostics, "container-a", vec![shared.clone()]);
        crate::diagnostics::set(
            &state.diagnostics,
            "container-b",
            vec![shared, diag_w001("sozune.http.web.port", "xyz")],
        );

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/entrypoints")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_to_json(response.into_body()).await;
        let values: Vec<&str> = json[0]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["value"].as_str().unwrap())
            .collect();
        assert_eq!(values, vec!["abc", "xyz"]);
    }

    #[tokio::test]
    async fn list_entrypoints_keeps_each_service_s_diagnostics_on_its_route() {
        // One container declaring two services: a fault on `api` is not one
        // of `web`, while a container-wide diagnostic shows on both.
        let state = test_state();
        {
            let mut storage = state.storage.write().unwrap();
            for name in ["api", "web"] {
                let mut ep = make_ep(name, &format!("{name}.example.com"), None, Some("docker"));
                ep.candidates = vec!["container-a".into()];
                storage.insert(format!("http_{name}"), ep);
            }
        }
        let mut container_wide = diag_w001("sozune.http.api.port", "abc");
        container_wide.label = None;
        crate::diagnostics::set(
            &state.diagnostics,
            "container-a",
            vec![
                diag_w001("sozune.http.api.port", "abc"),
                diag_w001("sozune.http.api", "no field"),
                container_wide,
            ],
        );

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/entrypoints")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_to_json(response.into_body()).await;
        let count = |i: usize| json[i]["diagnostics"].as_array().unwrap().len();
        assert_eq!(json[0]["name"], "api");
        assert_eq!(count(0), 3);
        assert_eq!(json[1]["name"], "web");
        assert_eq!(count(1), 1);
    }

    #[tokio::test]
    async fn list_entrypoints_diagnostics_field_is_empty_when_none() {
        let state = test_state();
        state.storage.write().unwrap().insert(
            "ep-clean".into(),
            make_ep("ep-clean", "ok.example.com", None, None),
        );

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/entrypoints")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_to_json(response.into_body()).await;
        let diags = json[0]["diagnostics"].as_array().unwrap();
        assert!(diags.is_empty());
    }

    #[tokio::test]
    async fn get_entrypoint_includes_diagnostics_field() {
        let state = test_state();
        state
            .storage
            .write()
            .unwrap()
            .insert("ep-1".into(), make_ep("ep-1", "example.com", None, None));
        crate::diagnostics::set(
            &state.diagnostics,
            "ep-1",
            vec![diag_w001("sozune.http.web.port", "abc")],
        );

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/entrypoints/ep-1")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_to_json(response.into_body()).await;
        let diags = json["diagnostics"].as_array().unwrap();
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0]["code"], "W001");
    }

    #[tokio::test]
    async fn get_entrypoint_includes_runtime_w018_collision() {
        let state = test_state();
        state.storage.write().unwrap().insert(
            "ep-a".into(),
            make_ep("ep-a", "collision.example.com", Some("/api"), None),
        );
        state.storage.write().unwrap().insert(
            "ep-b".into(),
            make_ep("ep-b", "collision.example.com", Some("/api"), None),
        );

        let app = test_app(state);
        let response = app
            .oneshot(
                Request::get("/entrypoints/ep-a")
                    .header("authorization", admin_auth())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_to_json(response.into_body()).await;
        let codes: Vec<&str> = json["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["code"].as_str().unwrap())
            .collect();
        assert!(codes.contains(&"W018"));
    }
}
