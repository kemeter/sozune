use anyhow::Context;
use clap::Parser;
use futures_util::stream::StreamExt;
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook_tokio::Signals;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use tokio::sync::{Notify, mpsc};
use tracing::{debug, error, info, warn};

use crate::cli::{Cli, Command};
use crate::config::AppConfig;

mod acme;
mod api;
mod cli;
mod config;
mod config_load;
mod dashboard;
mod diagnostics;
mod error_pages;
mod labels;
mod manual_certs;
mod metrics_otel;
mod middleware;
mod model;
mod otlp;
mod provider;
mod proxy;
mod tracing_otel;
mod util;

pub use model::*;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let config_path = cli::resolve_config_path(cli.config.as_deref());

    // Resolve enough config before installing the tracing subscriber: it is
    // global and set once, so the log format (text/JSON) and the optional OTLP
    // tracing layer have to be known up front. Env wins over YAML wins over
    // defaults. The returned guard keeps the OTLP exporter alive and flushes it
    // on drop — bind it for the whole process.
    let early_cfg = resolve_early_config(&config_path).await;
    // A subcommand's stdout is its result (`sozune route --json` is parsed by
    // scripts): its logs go to stderr. `serve` keeps logging to stdout.
    let logs_to_stderr = !matches!(cli.command, None | Some(Command::Serve));
    let _tracing_guard = init_tracing(&early_cfg.log, &early_cfg.tracing, logs_to_stderr);

    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => serve(&config_path).await,
        Command::Validate(args) => {
            let exit = cli::validate::run(args, &config_path).await?;
            std::process::exit(exit);
        }
        Command::Explain(args) => {
            let exit = cli::explain::run(args);
            std::process::exit(exit);
        }
        Command::Doctor(args) => {
            let exit = cli::doctor::run(args, &config_path).await;
            std::process::exit(exit);
        }
        Command::Route(args) => {
            let exit = cli::route::run(args, &config_path).await;
            std::process::exit(exit);
        }
        Command::HashPassword(args) => {
            let exit = cli::hash_password::run(args);
            std::process::exit(exit);
        }
    }
}

/// Built-in log levels: Sōzune and its access log at `info`, the libraries
/// it pulls in at `warn`.
const DEFAULT_LOG_DIRECTIVES: &[&str] = &[
    "sozune=info",
    "access=info",
    "bollard=warn",
    "hyper=warn",
    "hyper_util=warn",
    "rustls=warn",
    "sozu_lib=warn",
    "sozu_command_lib=warn",
    "mio=warn",
    "h2=warn",
    "kube=warn",
    "tower=warn",
    "opentelemetry=warn",
    "opentelemetry_sdk=warn",
    "opentelemetry_otlp=warn",
];

fn log_env_filter() -> tracing_subscriber::EnvFilter {
    log_filter(std::env::var("RUST_LOG").ok().as_deref())
}

/// The built-in levels, with `RUST_LOG` applied on top: a directive on one of
/// their targets (`sozune=debug`, `access=off`) replaces the built-in one.
fn log_filter(rust_log: Option<&str>) -> tracing_subscriber::EnvFilter {
    let mut filter = tracing_subscriber::EnvFilter::new(DEFAULT_LOG_DIRECTIVES.join(","));
    for directive in rust_log.unwrap_or_default().split(',') {
        let directive = directive.trim();
        if directive.is_empty() {
            continue;
        }
        match directive.parse() {
            Ok(parsed) => {
                filter = filter.add_directive(parsed);
            }
            Err(e) => {
                eprintln!("ignoring RUST_LOG directive `{directive}`: {e}");
            }
        }
    }
    filter
}

/// Install the global tracing subscriber: a fmt layer (text or JSON) plus,
/// when `tracing.enabled`, an OpenTelemetry OTLP layer. Returns the OTLP guard
/// (kept alive by the caller, flushed on drop) or `None` when tracing is off or
/// the exporter failed to build (in which case we degrade to logs-only).
fn init_tracing(
    log: &config::LogConfig,
    tracing_cfg: &config::TracingConfig,
    to_stderr: bool,
) -> Option<tracing_otel::TracingGuard> {
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;

    // The fmt layer mirrors the previous behaviour: text by default, or
    // newline-delimited JSON with flattened fields.
    let writer = if to_stderr {
        tracing_subscriber::fmt::writer::BoxMakeWriter::new(std::io::stderr)
    } else {
        tracing_subscriber::fmt::writer::BoxMakeWriter::new(std::io::stdout)
    };
    let fmt_layer = match log.format {
        config::LogFormat::Text => tracing_subscriber::fmt::layer().with_writer(writer).boxed(),
        config::LogFormat::Json => tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .json()
            .flatten_event(true)
            .boxed(),
    };

    let registry = tracing_subscriber::registry()
        .with(log_env_filter())
        .with(fmt_layer);

    if !tracing_cfg.enabled {
        registry.init();
        return None;
    }

    match tracing_otel::build_layer(tracing_cfg) {
        Ok((otel_layer, guard)) => {
            registry.with(otel_layer).init();
            info!(
                "Distributed tracing enabled, exporting OTLP to {}",
                tracing_cfg.endpoint()
            );
            Some(guard)
        }
        Err(e) => {
            // Don't crash on a bad collector endpoint — run logs-only.
            registry.init();
            error!("tracing: failed to initialise OTLP exporter, continuing without traces: {e}");
            None
        }
    }
}

/// Best-effort early config used only to set up tracing before the real config
/// is loaded and validated in `serve`. Env wins over YAML wins over defaults;
/// any read/parse error is swallowed and defaults stand (logging still works).
async fn resolve_early_config(config_path: &str) -> config::AppConfig {
    let mut cfg = if tokio::fs::try_exists(config_path).await.unwrap_or(false)
        && let Ok(content) = tokio::fs::read_to_string(config_path).await
        && let Ok(parsed) = config_load::parse_yaml(std::path::Path::new(config_path), &content)
    {
        parsed
    } else {
        config::AppConfig::default()
    };
    // Apply env overrides so SOZUNE_LOG_FORMAT / SOZUNE_TRACING_* win, exactly
    // as they will in `serve`.
    cfg.apply_env_overrides();
    cfg
}

async fn serve(config_path: &str) -> anyhow::Result<()> {
    info!("Starting Sozune proxy");
    proxy::admission::raise_open_files_limit();

    let mut config = if tokio::fs::try_exists(config_path).await.unwrap_or(false) {
        info!("Loading configuration from: {}", config_path);
        let config_content = tokio::fs::read_to_string(config_path)
            .await
            .with_context(|| format!("could not read config file at {config_path}"))?;

        config_load::parse_yaml(std::path::Path::new(config_path), &config_content)?
    } else {
        info!("Configuration file not found, using the default configuration");
        AppConfig::default()
    };
    config.apply_env_overrides();

    // Operator-supplied certificates are checked before anything starts: a
    // wrong path or a key that does not match stops startup here instead of
    // leaving the hostnames to fail their handshakes.
    let manual_certs = manual_certs::load_all(&config.proxy.https.tls.certificates)?;
    let manual_names: Vec<String> = manual_certs
        .iter()
        .flat_map(|cert| cert.names.clone())
        .collect();
    let file_certificates = Arc::new(manual_certs.clone());

    // Create empty storage - providers will populate it
    let storage = Arc::new(RwLock::new(std::collections::BTreeMap::new()));
    let storage_proxy = Arc::clone(&storage);

    // Diagnostics store, populated by providers at parse time and read by the API.
    let diagnostics_store = diagnostics::new_store();

    // Create bounded channels to prevent memory exhaustion
    let (reload_tx, reload_rx) = mpsc::channel(64);
    let (cert_tx, cert_rx) = mpsc::channel(64);

    let cert_tx_manual = cert_tx.clone();
    let cert_tx_providers = cert_tx.clone();
    let secret_hosts: acme::SecretHosts = Arc::new(RwLock::new(std::collections::HashMap::new()));
    let secret_hosts_providers = Arc::clone(&secret_hosts);
    // Fingerprints of the certificates from files, which Gateway Secrets
    // never replace or take back.
    let file_fingerprints: std::collections::HashSet<String> = manual_certs
        .iter()
        .filter_map(|c| acme::certificate_fingerprint(&c.cert_pem).ok())
        .collect();
    tokio::spawn(async move {
        for cert in manual_certs {
            if cert_tx_manual.send(cert.to_command()).await.is_err() {
                error!("Failed to send certificate {} to the proxy", cert.cert_file);
                break;
            }
            info!(
                "Loaded certificate {} for {}",
                cert.cert_file,
                cert.names.join(", ")
            );
        }
    });
    let (metrics_poll_tx, metrics_poll_rx) = mpsc::channel::<()>(8);

    // Snapshot of the latest metrics polled from Sōzu workers, shared with
    // the API metrics endpoint.
    let metrics_store = proxy::metrics_snapshot::new_store();

    // Live request-latency histogram, written by the middleware proxy handler
    // and read by the API `/metrics` endpoint. Shared (same Arc) across both.
    let request_metrics_store = proxy::request_metrics::new_store();

    // Notify ACME manager when storage changes (new TLS entrypoints)
    let acme_notify = Arc::new(Notify::new());

    // Single lookup of the (optional) enabled ACME block — used both for the
    // proxy challenge port and for the API's `acme_enabled` flag below.
    let active_acme = config.acme.as_ref().filter(|a| a.enabled);
    let acme_enabled = active_acme.is_some();
    // Not fatal: only the certificates ordered through a broken resolver
    // fail, and they would retry with backoff. Said once, here, rather than
    // discovered at each order.
    for (name, e) in active_acme
        .map(acme::resolver::unusable_resolvers)
        .unwrap_or_default()
    {
        error!(
            "ACME resolver `{}` cannot be used, certificates ordered through it will fail: {:#}",
            name, e
        );
    }
    let acme_challenge_port = active_acme.map(|a| a.challenge_port);
    // The HTTPS listener only switches to the ALPN-aware gate when a
    // tls-alpn-01 resolver is actually configured — otherwise 443 stays a
    // direct Sōzu HTTPS listener, byte-for-byte the old path.
    let tls_alpn_responder_port = active_acme
        .filter(|a| {
            a.resolvers
                .values()
                .any(|r| matches!(r, config::ResolverConfig::TlsAlpn01 { .. }))
        })
        .map(|a| a.tls_alpn_port);

    // Create middleware state shared between middleware server and proxy reload
    let middleware_state: middleware::MiddlewareState =
        Arc::new(RwLock::new(middleware::MiddlewareRouteTable::default()));
    let middleware_state_proxy = Arc::clone(&middleware_state);
    let middleware_port = config.middleware.port;

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let proxy_config = config.proxy.clone();
    let handle = tokio::runtime::Handle::current();
    let plugins = middleware::build_plugin_registry(&config.plugins, &handle);
    // Named middlewares of static config, for the routes of every label
    // provider to reference.
    crate::labels::middlewares::set_shared(config.middlewares.clone());
    // The plugins are `Arc`s: the API's copy shares them with the proxy.
    let api_plugins = Arc::new(plugins.clone());
    let live_routes: proxy::backend::LiveRoutes = Arc::new(RwLock::new(BTreeMap::new()));
    let live_routes_proxy = Arc::clone(&live_routes);
    // Build the health checker up-front so its unhealthy-backend state can be
    // shared with the proxy (which leaves those backends out of rotation), the
    // API (read by `GET /entrypoints`) and the runtime task.
    let health_checker = proxy::health::HealthChecker::new(Arc::clone(&storage), reload_tx.clone());
    let unhealthy_backends = health_checker.unhealthy_backends();
    let unhealthy_backends_proxy = Arc::clone(&unhealthy_backends);
    let (unopened_gateway_ports_tx, unopened_gateway_ports) =
        tokio::sync::watch::channel(proxy::backend::UnopenedGatewayPorts::default());
    let metrics_store_proxy = Arc::clone(&metrics_store);
    // On a thread of its own rather than the runtime's blocking pool: the
    // runtime waits for that pool when it shuts down, so a proxy that does not
    // stop would keep the process from ever exiting.
    let (proxy_done_tx, proxy_done_rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("proxy".into())
        .spawn(move || {
            let result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> anyhow::Result<()> {
                    proxy::backend::init_proxy(
                        proxy::backend::ProxyInputs {
                            storage: storage_proxy,
                            shutdown_rx,
                            reload_rx,
                            cert_rx,
                            metrics_poll_rx,
                            metrics_store: metrics_store_proxy,
                            acme_challenge_port,
                            tls_alpn_responder_port,
                            middleware_state: middleware_state_proxy,
                            middleware_port,
                            live_routes: live_routes_proxy,
                            unhealthy_backends: unhealthy_backends_proxy,
                            unopened_gateway_ports: unopened_gateway_ports_tx,
                            plugins,
                            handle,
                        },
                        &proxy_config,
                    )
                }));
            let _ = proxy_done_tx.send(result);
        })?;
    let proxy_task = async move {
        match proxy_done_rx.await {
            Ok(Ok(result)) => Ok(result),
            Ok(Err(panic)) => Err(panic
                .downcast_ref::<&str>()
                .map(|m| m.to_string())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".to_string())),
            Err(_) => Err("the proxy thread ended without a result".to_string()),
        }
    };

    // Poll Sōzu workers for metrics every 5 seconds. Drop on full channel —
    // a backed-up poller means the proxy mainloop is busy and we should not
    // pile on more work; the next tick will retry.
    let metrics_poll_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        interval.tick().await;
        loop {
            interval.tick().await;
            if metrics_poll_tx.try_send(()).is_err() {
                debug!("Metrics poll channel full or closed, skipping tick");
            }
        }
    });

    // Start provider services (Docker, etc.)
    let provider_task = tokio::spawn({
        let storage_providers = Arc::clone(&storage);
        let reload_tx_providers = reload_tx.clone();
        let acme_notify_providers = Arc::clone(&acme_notify);
        let diagnostics_providers = Arc::clone(&diagnostics_store);
        let config = config.clone();

        async move {
            provider::factory::start_services(
                &config,
                storage_providers,
                reload_tx_providers,
                acme_notify_providers,
                diagnostics_providers,
                unopened_gateway_ports,
                cert_tx_providers,
                file_fingerprints,
                secret_hosts_providers,
            )
            .await
        }
    });

    let storage_server = storage.clone();
    let api_config = config.api.clone();
    let api_state = api::server::AppState {
        storage: storage_server,
        reload_tx: reload_tx.clone(),
        users: config.api.users.clone(),
        unhealthy_backends: Arc::clone(&unhealthy_backends),
        diagnostics: Arc::clone(&diagnostics_store),
        acme_enabled,
        providers: config.providers.clone(),
        metrics: Arc::clone(&metrics_store),
        request_metrics: Arc::clone(&request_metrics_store),
        config: Arc::new(config.clone()),
        plugins: api_plugins,
        live_routes,
        file_certificates,
    };
    // OTLP metrics push. The guard lives until `serve` returns so the last
    // batch is flushed on shutdown; a bad endpoint only disables the export.
    let _otlp_metrics_guard = if config.metrics.otlp.enabled {
        match metrics_otel::start(&config.metrics.otlp, &api_state) {
            Ok(guard) => {
                info!(
                    "OTLP metrics enabled, exporting to {}",
                    config.metrics.otlp.endpoint()
                );
                Some(guard)
            }
            Err(e) => {
                error!("metrics: failed to initialise OTLP exporter, continuing without it: {e}");
                None
            }
        }
    } else {
        None
    };

    // Dedicated `/metrics` listener — independent of the API, so metrics can be
    // scraped without enabling/exposing the admin API. Reuses the same state and
    // handler; clone the state before `api_task` moves the original.
    let metrics_config = config.metrics.clone();
    let metrics_state = api_state.clone();
    let metrics_task = tokio::spawn(async move {
        if metrics_config.enabled {
            info!("Starting Metrics server");
            api::metrics_server::serve(metrics_config, metrics_state).await?;
        }

        Ok::<(), anyhow::Error>(())
    });

    let api_task = tokio::spawn(async move {
        if api_config.enabled {
            info!("Starting API server");
            api::server::serve(api_config, api_state).await?;
        }

        Ok::<(), anyhow::Error>(())
    });

    let dashboard_config = config.dashboard.clone();
    let dashboard_task = tokio::spawn(async move {
        if dashboard_config.enabled {
            info!("Starting Dashboard server");
            dashboard::server::serve(dashboard_config).await?;
        }

        Ok::<(), anyhow::Error>(())
    });

    // Start backend health checker
    let health_task = tokio::spawn(async move {
        health_checker.run().await;
        Ok::<(), anyhow::Error>(())
    });

    // Start middleware server
    let middleware_task = tokio::spawn({
        let middleware_state = Arc::clone(&middleware_state);
        let request_metrics_mw = Arc::clone(&request_metrics_store);
        async move { middleware::serve(middleware_port, middleware_state, request_metrics_mw).await }
    });

    // Start ACME module if enabled
    let acme_task = tokio::spawn({
        let storage_acme = Arc::clone(&storage);
        let config = config.clone();

        async move {
            if let Some(acme_config) = config.acme
                && acme_config.enabled
            {
                if acme_config.email.is_empty() {
                    warn!(
                        "ACME is enabled but no contact email is set; certificate provisioning will be skipped (set acme.email in the config file to enable it)"
                    );
                    return Ok(());
                }

                info!("Starting ACME certificate manager");
                for warning in acme::resolver::deprecated_providers(&acme_config) {
                    warn!("{warning}");
                }

                let challenges = Arc::new(RwLock::new(HashMap::new()));

                // Start the HTTP-01 challenge server
                let challenge_port = acme_config.challenge_port;
                let challenges_server = Arc::clone(&challenges);
                tokio::spawn(async move {
                    if let Err(e) =
                        acme::challenge_server::serve(challenge_port, challenges_server).await
                    {
                        error!("ACME challenge server failed: {:#}", e);
                    }
                });

                // Start the TLS-ALPN-01 responder on a loopback port. It always
                // runs when ACME is enabled; nothing routes `acme-tls/1` to it
                // until a tls-alpn-01 resolver flips the HTTPS listener into
                // preread mode (that wiring lives in the proxy layer).
                let tls_alpn = acme::tls_alpn_responder::TlsAlpnResponder::new();
                let tls_alpn_port = acme_config.tls_alpn_port;
                let tls_alpn_server = tls_alpn.clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        acme::tls_alpn_responder::serve(tls_alpn_port, tls_alpn_server).await
                    {
                        error!("TLS-ALPN-01 responder failed: {:#}", e);
                    }
                });

                // Run the ACME manager
                let manager = acme::AcmeManager::new(
                    acme_config,
                    challenges,
                    tls_alpn,
                    storage_acme,
                    cert_tx,
                    Arc::clone(&acme_notify),
                    manual_names,
                    secret_hosts,
                );

                if let Err(e) = manager.run().await {
                    error!("ACME manager failed: {:#}", e);
                }
            }

            Ok::<(), anyhow::Error>(())
        }
    });

    info!("Starting all servers...");

    // Signal handling for graceful shutdown
    let mut signals = Signals::new([SIGINT, SIGTERM])?;
    let signal_handle = signals.handle();

    let signal_task = tokio::spawn(async move {
        while let Some(signal) = signals.next().await {
            match signal {
                SIGINT => {
                    debug!("Received SIGINT, initiating graceful shutdown...");
                    break;
                }
                SIGTERM => {
                    debug!("Received SIGTERM, initiating graceful shutdown...");
                    break;
                }
                _ => {}
            }
        }
        Ok::<(), anyhow::Error>(())
    });

    let secondary_tasks_future = async {
        tokio::try_join!(
            api_task,
            metrics_task,
            dashboard_task,
            provider_task,
            acme_task,
            middleware_task,
            health_task
        )
    };

    tokio::pin!(proxy_task);

    tokio::select! {
        result = &mut proxy_task => {
            signal_handle.close();
            match result {
                Ok(Ok(_)) => debug!("Proxy task completed successfully"),
                // A proxy startup failure (e.g. the TLS gate can't bind
                // 443) must fail the process, not just log: the HTTPS worker has
                // already moved to loopback, so continuing would leave 443
                // unserved while the process reports success.
                Ok(Err(e)) => {
                    error!("Proxy task failed: {:#}", e);
                    return Err(e);
                }
                Err(e) => {
                    error!("Proxy task panicked: {:?}", e);
                    return Err(anyhow::anyhow!("proxy task panicked: {e}"));
                }
            }
        },
        result = secondary_tasks_future => {
            signal_handle.close();
            let (api_result, metrics_result, dashboard_result, provider_result, acme_result, middleware_result, health_result) = result?;

            match api_result {
                Ok(_) => debug!("API task completed successfully"),
                Err(e) => error!("API task failed: {:#}", e),
            }

            match metrics_result {
                Ok(_) => debug!("Metrics task completed successfully"),
                Err(e) => error!("Metrics task failed: {:#}", e),
            }

            match dashboard_result {
                Ok(_) => debug!("Dashboard task completed successfully"),
                Err(e) => error!("Dashboard task failed: {:#}", e),
            }

            match provider_result {
                Ok(_) => info!("Provider services completed successfully"),
                Err(e) => error!("Provider services failed: {:#}", e),
            }

            match acme_result {
                Ok(_) => debug!("ACME task completed successfully"),
                Err(e) => error!("ACME task failed: {:#}", e),
            }

            match middleware_result {
                Ok(_) => debug!("Middleware task completed successfully"),
                Err(e) => error!("Middleware task failed: {:#}", e),
            }

            match health_result {
                Ok(_) => debug!("Health checker completed successfully"),
                Err(e) => error!("Health checker failed: {:#}", e),
            }
        },
        _ = signal_task => {
            info!("Shutdown signal received, stopping servers...");
            signal_handle.close();
            let _ = shutdown_tx.send(());

            match tokio::time::timeout(std::time::Duration::from_secs(10), proxy_task).await {
                Ok(Ok(Ok(_))) => info!("Proxy shut down gracefully"),
                Ok(Ok(Err(e))) => error!("Proxy shut down with error: {}", e),
                Ok(Err(e)) => error!("Proxy task panicked: {:?}", e),
                Err(_) => {
                    // Don't `process::exit` here: that would skip `main`'s
                    // tracing guard drop and lose the last span batch. Returning
                    // the error unwinds cleanly so the guard flushes on the way
                    // out, then `main` reports the failure.
                    warn!("Graceful shutdown timed out");
                    metrics_poll_task.abort();
                    anyhow::bail!("graceful shutdown timed out after 10s");
                }
            }
        }
    }

    metrics_poll_task.abort();

    debug!("All tasks completed");
    Ok(())
}

#[cfg(test)]
mod log_filter_tests {
    use super::log_filter;

    fn directives(rust_log: Option<&str>) -> Vec<String> {
        log_filter(rust_log)
            .to_string()
            .split(',')
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn access_log_is_on_by_default() {
        let d = directives(None);
        assert!(d.contains(&"access=info".to_string()), "{d:?}");
        assert!(d.contains(&"sozune=info".to_string()), "{d:?}");
    }

    #[test]
    fn failed_otlp_exports_are_logged_by_default() {
        let d = directives(None);
        assert!(d.contains(&"opentelemetry_sdk=warn".to_string()), "{d:?}");
    }

    #[test]
    fn rust_log_replaces_a_built_in_target() {
        let d = directives(Some("sozune=debug, access=off"));
        assert!(d.contains(&"sozune=debug".to_string()), "{d:?}");
        assert!(!d.contains(&"sozune=info".to_string()), "{d:?}");
        assert!(d.contains(&"access=off".to_string()), "{d:?}");
        assert!(d.contains(&"hyper=warn".to_string()), "{d:?}");
    }

    #[test]
    fn invalid_rust_log_directive_is_skipped() {
        let d = directives(Some("sozune=nope,kube=info"));
        assert!(d.contains(&"sozune=info".to_string()), "{d:?}");
        assert!(d.contains(&"kube=info".to_string()), "{d:?}");
    }
}

/// Shared lock serialising every test that mutates `std::env`. Tests across
/// modules race on the global environment otherwise (and edition 2024 marks
/// `set_var`/`remove_var` `unsafe` for exactly this reason). Kept at the end of
/// the file so no non-test item follows a `#[cfg(test)]` module.
#[cfg(test)]
pub(crate) mod test_env {
    use std::sync::Mutex;
    pub(crate) static ENV_LOCK: Mutex<()> = Mutex::new(());
}
