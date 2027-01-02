//! Worker bootstrap.
//!
//! Sōzu only exposes its single-listener worker entry points under
//! `sozu_lib::{tcp,http,https}::testing::start_*_worker` — functions its own
//! rustdoc flags as "not used by Sōzu, available for example and testing
//! purposes". We run them in production, which is fragile (a `testing::` path
//! carries no stability guarantee) and, crucially, has **no UDP equivalent at
//! all** (`start_udp_worker` does not exist upstream).
//!
//! This module reassembles those bootstraps from Sōzu's *public* primitives
//! (`prebuild_server`, `Server::new`, the per-protocol `Proxy`s) so we no longer
//! call the `start_*_worker` helpers, and so we can start a UDP worker — which
//! Sōzu supports internally (`Server::new` always builds a `UdpProxy`) but never
//! exposed a launcher for.
//!
//! The HTTP, HTTPS and TCP workers get their listener through the initial state,
//! as Sōzu's own workers do, never by adding it to the proxy directly: a worker
//! whose state does not hold a listener acknowledges the removal of its
//! frontends without applying it, and then refuses to add them again.

use sozu_command_lib::proto::command::{
    ActivateListener, HttpListenerConfig, HttpsListenerConfig, InitialState, ListenerType,
    SocketAddress, TcpListenerConfig, WorkerRequest, request::RequestType,
};
use sozu_lib::testing::{Context, ProxyChannel, Server, ServerParts, prebuild_server};

/// Start a single Sōzu HTTP worker on `config`'s address, driven by `channel`.
/// Blocks on the event loop until the worker stops.
pub fn start_http_worker(
    config: HttpListenerConfig,
    channel: ProxyChannel,
    max_buffers: usize,
    buffer_size: usize,
) -> anyhow::Result<()> {
    let state = listening_state(
        config.address,
        ListenerType::Http,
        RequestType::AddHttpListener(config),
    );
    run_worker(channel, max_buffers, buffer_size, Some(state))
        .with_context(|| "Failed at creating the HTTP server")
}

/// Start a single Sōzu HTTPS worker on `config`'s address, driven by `channel`.
/// Blocks on the event loop until the worker stops.
pub fn start_https_worker(
    config: HttpsListenerConfig,
    channel: ProxyChannel,
    max_buffers: usize,
    buffer_size: usize,
) -> anyhow::Result<()> {
    let state = listening_state(
        config.address,
        ListenerType::Https,
        RequestType::add_https_listener(config),
    );
    run_worker(channel, max_buffers, buffer_size, Some(state))
        .with_context(|| "Failed at creating the HTTPS server")
}

/// Start a single Sōzu TCP worker on `config`'s address, driven by `channel`.
/// Blocks on the event loop until the worker stops.
pub fn start_tcp_worker(
    config: TcpListenerConfig,
    max_buffers: usize,
    buffer_size: usize,
    channel: ProxyChannel,
) -> anyhow::Result<()> {
    let state = listening_state(
        config.address,
        ListenerType::Tcp,
        RequestType::AddTcpListener(config),
    );
    run_worker(channel, max_buffers, buffer_size, Some(state))
        .with_context(|| "Failed at creating the TCP server")
}

/// The state of a worker that adds one listener, then binds it.
fn listening_state(address: SocketAddress, proxy: ListenerType, add: RequestType) -> InitialState {
    let activate = RequestType::ActivateListener(ActivateListener {
        address,
        proxy: proxy.into(),
        from_scm: false,
        interface: None,
    });
    InitialState {
        requests: vec![
            WorkerRequest::new("initial-add-listener".to_string(), add.into()),
            WorkerRequest::new("initial-activate-listener".to_string(), activate.into()),
        ],
    }
}

/// Start a single Sōzu UDP worker, driven by `channel`.
///
/// **Shaped differently from the TCP/HTTP/HTTPS workers**, and on purpose: Sōzu
/// has no `start_udp_worker`. Unlike the other three, this worker takes **no
/// listener config to pre-activate**: it starts a bare UDP-capable `Server` and
/// the listener is installed later, the same way
/// Sōzu does natively, by sending `AddUdpListener` + `ActivateListener` over the
/// `channel` (wired from `spawn_udp_workers`). Blocks on the event loop until stop.
pub fn start_udp_worker(
    channel: ProxyChannel,
    max_buffers: usize,
    buffer_size: usize,
) -> anyhow::Result<()> {
    run_worker(channel, max_buffers, buffer_size, None)
        .with_context(|| "Failed at creating the UDP server")
}

/// Run a worker that starts from `initial_state`. A listener that cannot be
/// added or bound is an error, before the event loop starts.
fn run_worker(
    channel: ProxyChannel,
    max_buffers: usize,
    buffer_size: usize,
    initial_state: Option<InitialState>,
) -> anyhow::Result<()> {
    let ServerParts {
        event_loop,
        registry: _,
        sessions,
        pool,
        backends,
        server_scm_socket,
        server_config,
        ..
    } = prebuild_server(max_buffers, buffer_size, true)?;

    // No proxy argument: `Server::new` constructs them all itself.
    let mut server = Server::new(
        event_loop,
        channel,
        server_scm_socket,
        sessions,
        pool,
        backends,
        None,
        None,
        None,
        server_config,
        initial_state,
        false,
    )?;
    server.run();
    Ok(())
}
