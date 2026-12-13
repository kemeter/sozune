use std::collections::{HashMap, HashSet};

use crate::labels::candidate::Candidate;
use crate::labels::catalog;
use crate::labels::diagnostic::{Diagnostic, DiagnosticCode, ParseResult};
use crate::labels::fields::{
    auth, backend_errors, buffering, core, cors, error_pages, forward_auth, headers, host,
    in_flight_req, ip_allow_list, methods, path, plugin_config, plugins, ratelimit, redirect,
    request_match, rewrite,
};
use crate::labels::network;
use crate::model::{Backend, Entrypoint, EntrypointConfig, Protocol, RedirectPolicy};

const SUPPORTED_PROTOCOLS: &[&str] = &["http", "tcp", "udp"];

pub fn parse(candidate: &Candidate) -> ParseResult {
    let mut diagnostics: Vec<Diagnostic> = Vec::new();

    if !is_enabled(candidate) {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::E001Disabled,
                "this workload has no `sozune.enable=true` label, so sozune ignores it",
            )
            .with_label("sozune.enable")
            .with_hint(
                "add the label `sozune.enable=true` to opt this workload in, or set `expose_by_default: true` in the provider config to opt every workload in by default",
            ),
        );
        return ParseResult {
            entrypoints: HashMap::new(),
            diagnostics,
        };
    }

    catalog::detect_unknown_labels(&candidate.labels, &mut diagnostics);

    // The options of the middlewares each route references, added to its
    // labels where it does not set them.
    let labels = crate::labels::middlewares::expand(&candidate.labels, &mut diagnostics);

    let services = discover_services(&labels, &mut diagnostics);
    if services.is_empty() {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::E004NoServices,
                "this workload is enabled but does not declare any service to expose",
            )
            .with_hint("add at least one label of the form `sozune.http.<service-name>.host=<your-domain>` (or `sozune.tcp.<service-name>.entrypoint=<listener>` for raw TCP)"),
        );
        return ParseResult {
            entrypoints: HashMap::new(),
            diagnostics,
        };
    }

    let backend_ip = network::resolve_ip(candidate, &mut diagnostics);

    let mut entrypoints = HashMap::new();
    for (protocol, service_name) in services {
        if let Some(entrypoint) = build_entrypoint(
            &labels,
            &protocol,
            &service_name,
            &backend_ip,
            &mut diagnostics,
        ) {
            let prefix = format!("sozune.{protocol}.{service_name}.");
            crate::labels::lint::lint_entrypoint(&entrypoint, &prefix, &mut diagnostics);
            // The weight each backend declares, kept to work its weight out
            // once the route's replicas are known: its own, or its
            // workload's to share.
            let service_weight = core::parse_service_weight(&labels, &prefix, &mut diagnostics);
            let mut entrypoint = entrypoint;
            for backend in &mut entrypoint.backends {
                let declared = service_weight.unwrap_or(backend.weight);
                let workload = service_weight.map(|_| candidate.workload());
                *backend = backend.clone().with_share(workload, declared);
            }
            let key = format!("{protocol}_{service_name}");
            entrypoints.insert(
                key,
                Entrypoint {
                    candidates: vec![candidate.id.clone()],
                    ..entrypoint
                },
            );
        }
    }

    ParseResult {
        entrypoints,
        diagnostics,
    }
}

fn is_enabled(candidate: &Candidate) -> bool {
    candidate
        .labels
        .get("sozune.enable")
        .map_or(candidate.enabled_default, |v| v == "true")
}

/// Walk all labels and collect distinct (protocol, service_name) pairs.
/// Unknown protocols (anything other than http/tcp/udp) emit `W012` and are
/// skipped.
fn discover_services(
    labels: &HashMap<String, String>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<(String, String)> {
    let mut services: HashSet<(String, String)> = HashSet::new();
    let mut unknown_protocols: HashSet<String> = HashSet::new();

    for key in labels.keys() {
        let Some(rest) = key.strip_prefix("sozune.") else {
            continue;
        };
        // Skip global labels that aren't service labels, and middleware
        // definitions.
        if matches!(rest, "enable" | "network") || rest.starts_with("middlewares.") {
            continue;
        }
        let mut parts = rest.splitn(3, '.');
        let Some(protocol) = parts.next() else {
            continue;
        };
        let Some(service) = parts.next() else {
            continue;
        };
        if parts.next().is_none() {
            // No third segment means this isn't a service label.
            continue;
        }

        if !SUPPORTED_PROTOCOLS.contains(&protocol) {
            unknown_protocols.insert(protocol.to_string());
            continue;
        }
        services.insert((protocol.to_string(), service.to_string()));
    }

    for proto in unknown_protocols {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::W012InvalidProtocol,
                format!("unsupported protocol '{proto}', labels ignored"),
            )
            .with_value(&proto)
            .with_hint(format!(
                "supported protocols: {}",
                SUPPORTED_PROTOCOLS.join(", ")
            )),
        );
    }

    let mut sorted: Vec<_> = services.into_iter().collect();
    sorted.sort();
    sorted
}

fn build_entrypoint(
    labels: &HashMap<String, String>,
    protocol: &str,
    service_name: &str,
    backend_ip: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Entrypoint> {
    // TCP and UDP are L4: no hostname, just a named listener + backends.
    if protocol == "tcp" {
        return build_l4_entrypoint(
            labels,
            "tcp",
            Protocol::Tcp,
            service_name,
            backend_ip,
            diagnostics,
        );
    }
    if protocol == "udp" {
        return build_l4_entrypoint(
            labels,
            "udp",
            Protocol::Udp,
            service_name,
            backend_ip,
            diagnostics,
        );
    }

    let prefix = format!("sozune.{protocol}.{service_name}.");

    // A mirror of another route serves no host of its own.
    let mirror_of = labels
        .get(&format!("{prefix}mirrorOf"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(target) = mirror_of {
        // Only its backend counts: it serves no route of its own, whatever
        // routing labels it carries.
        let port = core::parse_port(labels, &prefix, protocol, diagnostics);
        let backend = match core::parse_weight(labels, &prefix, diagnostics) {
            Some(weight) => Backend::new(backend_ip, port).with_weight(weight),
            None => Backend::new(backend_ip, port),
        };
        // Its share and methods ride in `mirrors`, backends left out:
        // folding it into the route it names takes them from there.
        let settings = super::fields::mirror::parse_mirror_settings(
            labels,
            &prefix,
            service_name,
            diagnostics,
        )?;
        return Some(Entrypoint {
            id: format!("{protocol}_{service_name}"),
            backends: vec![backend],
            name: service_name.to_string(),
            protocol: Protocol::Http,
            config: EntrypointConfig {
                mirror_of: Some(target),
                mirrors: vec![settings],
                ..Default::default()
            },
            source: None,
            candidates: Vec::new(),
        });
    }
    let hostnames = host::parse_hostnames(labels, &prefix, diagnostics)?;
    let port = core::parse_port(labels, &prefix, protocol, diagnostics);

    let path = if protocol == "http" {
        Some(path::parse_path(labels, &prefix, diagnostics))
    } else {
        None
    };

    let tls = core::parse_bool(labels, &format!("{prefix}tls"));
    let strip_prefix = core::parse_bool(labels, &format!("{prefix}stripPrefix"));
    let add_prefix = labels
        .get(&format!("{prefix}addPrefix"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let https_redirect = core::parse_bool(labels, &format!("{prefix}httpsRedirect"));
    let https_redirect_port = redirect::parse_https_redirect_port(labels, &prefix, diagnostics);
    let redirect = redirect::parse_redirect_policy(labels, &prefix, diagnostics);
    let redirect_scheme = redirect::parse_redirect_scheme(labels, &prefix, diagnostics);
    let redirect_template = labels.get(&format!("{prefix}redirectTemplate")).cloned();
    let mut redirect_host = redirect::parse_redirect_host(labels, &prefix, diagnostics);
    let www_authenticate = labels.get(&format!("{prefix}wwwAuthenticate")).cloned();
    let priority = core::parse_priority(labels, &prefix, diagnostics);
    let backend_timeout = core::parse_backend_timeout(labels, &prefix, diagnostics);
    let health_check = core::parse_health_check(labels, &prefix, diagnostics);
    // HTTP has no flow key, so hrw/maglev are not honored here (W022).
    let load_balancer = core::parse_load_balancer(labels, &prefix, false, diagnostics);
    let weight = core::parse_weight(labels, &prefix, diagnostics);
    let retry = core::parse_retry(labels, &prefix, diagnostics);
    let circuit_breaker = core::parse_circuit_breaker(labels, &prefix, diagnostics);
    let errors = backend_errors::parse_backend_errors(labels, &prefix, diagnostics);
    let rate_limit = ratelimit::parse_rate_limit(labels, &prefix, diagnostics);
    let in_flight_req = in_flight_req::parse_in_flight_req(labels, &prefix, diagnostics);
    let sticky_session = core::parse_bool(labels, &format!("{prefix}stickySession"));
    let compress = core::parse_bool(labels, &format!("{prefix}compress"));
    let grpc_web = core::parse_grpc_web(labels, &prefix);
    // gRPC-Web is translated to gRPC, which the backends speak over h2c.
    let h2c_backends = core::parse_scheme(labels, &prefix, diagnostics) || grpc_web.is_some();
    let acme = core::parse_acme(labels, &prefix);
    let auth = auth::parse_auth(labels, &prefix, diagnostics);
    let forward_auth = forward_auth::parse_forward_auth(labels, &prefix, diagnostics);
    let headers = headers::parse_headers(labels, &prefix, diagnostics);
    let cors = cors::parse_cors(labels, &prefix, diagnostics);
    let buffering = buffering::parse_buffering(labels, &prefix, diagnostics);
    let methods = methods::parse_methods(labels, &prefix, diagnostics);
    let plugins = plugins::parse_plugins(labels, &prefix);
    let plugin_config = plugin_config::parse_plugin_config(labels, &prefix, diagnostics);
    let parsed_error_pages = error_pages::parse_error_pages(labels, &prefix, diagnostics);
    let mut match_headers = request_match::parse_match_headers(labels, &prefix);
    match_headers.extend(request_match::parse_match_headers_regex(labels, &prefix));
    let mut match_query = request_match::parse_match_query(labels, &prefix);
    match_query.extend(request_match::parse_match_query_regex(labels, &prefix));
    // A condition left out would serve the route to more requests than it
    // asks for: the whole route goes.
    if let Some(bad) = match_headers
        .iter()
        .chain(&match_query)
        .find(|c| c.regex && (c.key.is_empty() || !c.regex_compiles()))
    {
        let field = if match_headers.contains(bad) {
            "matchHeadersRegex"
        } else {
            "matchQueryRegex"
        };
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::E007InvalidMatchRegex,
                if bad.key.is_empty() {
                    "the regex condition names no header or parameter, dropping the route"
                } else {
                    "the regular expression does not compile, dropping the route"
                },
            )
            .with_label(format!("{prefix}{field}.{}", bad.key))
            .with_value(&bad.value)
.with_hint("name the header or parameter after the dot, and fix the regex's syntax: the value must match it whole"),
        );
        return None;
    }
    let match_client_ip = request_match::parse_match_client_ip(labels, &prefix);
    let ip_allow_list = ip_allow_list::parse_ip_allow_list(labels, &prefix);
    let replace_path = rewrite::parse_replace_path(labels, &prefix, diagnostics);
    let replace_path_regex = rewrite::parse_replace_path_regex(labels, &prefix, diagnostics);
    let redirect_regex = rewrite::parse_redirect_regex(labels, &prefix, diagnostics);

    let protocol_enum = match protocol {
        "http" => Protocol::Http,
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        _ => return None,
    };

    // A redirect host only makes sense on a permanent redirect, which it
    // implies when `redirect` is absent. With `forward` it would silently
    // rewrite the Host header sent to the backend instead.
    // An unrecognised `redirect` value (W005) parses as absent: it must not
    // turn into an implied permanent redirect.
    let redirect_label_set = labels.contains_key(&format!("{prefix}redirect"));
    let redirect = match (redirect, &redirect_host) {
        (None, Some(_)) if !redirect_label_set => Some(RedirectPolicy::Permanent),
        (None, Some(host)) => {
            diagnostics.push(
                crate::labels::diagnostic::Diagnostic::new(
                    crate::labels::diagnostic::DiagnosticCode::W031InvalidRedirectHost,
                    "redirectHost needs a permanent redirect, ignoring",
                )
                .with_label(format!("{prefix}redirectHost"))
                .with_value(host)
                .with_hint("fix the redirect label, or remove it"),
            );
            redirect_host = None;
            None
        }
        (
            Some(
                policy @ (RedirectPolicy::Forward
                | RedirectPolicy::Unauthorized
                | RedirectPolicy::Close),
            ),
            Some(host),
        ) => {
            diagnostics.push(
                crate::labels::diagnostic::Diagnostic::new(
                    crate::labels::diagnostic::DiagnosticCode::W031InvalidRedirectHost,
                    "redirectHost needs a permanent redirect, ignoring",
                )
                .with_label(format!("{prefix}redirectHost"))
                .with_value(host)
                .with_hint("remove the redirect label, or set it to permanent"),
            );
            redirect_host = None;
            Some(policy)
        }
        (policy, _) => policy,
    };

    // A permanent/unauthorized/close policy answers at the frontend and never reaches
    // a backend (see proxy::sozu — "a permanent redirect never [reaches the]
    // backend"). Attaching one anyway registers a phantom backend that the health
    // checker probes forever (e.g. an alias host with no `.port` falls back to
    // `:80`, which nothing listens on) and pollutes the cluster's backend set.
    // Forwarding redirects still proxy, so they keep their backend.
    let is_pure_redirect = redirect.is_some_and(RedirectPolicy::answers_without_backend);
    let backends = if is_pure_redirect {
        Vec::new()
    } else {
        let backend = match weight {
            Some(weight) => Backend::new(backend_ip, port).with_weight(weight),
            None => Backend::new(backend_ip, port),
        };
        vec![backend]
    };

    Some(Entrypoint {
        id: format!("{protocol}_{service_name}"),
        backends,
        name: service_name.to_string(),
        protocol: protocol_enum,
        config: EntrypointConfig {
            buffering,
            grpc_web,
            hostnames,
            path,
            tls,
            strip_prefix,
            add_prefix,
            https_redirect,
            https_redirect_port,
            https_only: false,
            redirect,
            redirect_scheme,
            redirect_template,
            rewrite_host: redirect_host,
            rewrite_path: None,
            rewrite: None,
            rewrite_port: None,
            www_authenticate,
            priority,
            auth,
            forward_auth,
            headers,
            backend_timeout,
            request_timeout: None,
            health_check,
            load_balancer,
            retry,
            circuit_breaker,
            errors,
            rate_limit,
            in_flight_req,
            sticky_session,
            compress,
            h2c_backends,
            entrypoint: None,
            sni: None,
            terminate_tls: false,
            methods,
            acme,
            plugins,
            plugin_config,
            error_pages: parsed_error_pages,
            match_headers,
            match_query,
            match_client_ip,
            ip_allow_list,
            answer: None,
            mirrors: Vec::new(),
            mirror_of: None,
            failing_shares: None,
            cors,
            outranked_headers: Vec::new(),
            replace_path,
            replace_path_regex,
            redirect_regex,
        },
        source: None,
        candidates: Vec::new(),
    })
}

/// Build an L4 (TCP or UDP) entrypoint from labels. Both protocols share the
/// same shape — a named listener reference plus backends, no hostname/path — so
/// they go through one builder parameterized by `proto` (the label segment,
/// `"tcp"` / `"udp"`) and `protocol` (the model enum).
fn build_l4_entrypoint(
    labels: &HashMap<String, String>,
    proto: &str,
    protocol: Protocol,
    service_name: &str,
    backend_ip: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Entrypoint> {
    let prefix = format!("sozune.{proto}.{service_name}.");
    let entrypoint_key = format!("{prefix}entrypoint");

    // WASM plugins only run on the HTTP path. A `plugins`/`plugins.*` label on a
    // TCP/UDP route is silently dropped below, so warn once that it has no effect.
    let plugins_prefix = format!("{prefix}plugins");
    if let Some(stray) = labels
        .keys()
        .filter(|k| k.as_str() == plugins_prefix || k.starts_with(&format!("{plugins_prefix}.")))
        .min()
    {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::W026InvalidPluginConfig,
                format!(
                    "plugins are HTTP-only; '{stray}' on a {} route is ignored",
                    proto.to_uppercase()
                ),
            )
            .with_label(stray)
            .with_hint("move the plugin to an HTTP entrypoint, or remove the label"),
        );
    }

    let entrypoint_ref = match labels.get(&entrypoint_key) {
        Some(value) if !value.trim().is_empty() => value.trim().to_string(),
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::E005MissingL4Entrypoint,
                    format!("{} service requires an entrypoint reference", proto.to_uppercase()),
                )
                .with_label(&entrypoint_key)
                .with_hint(format!(
                    "set `sozune.{proto}.<name>.entrypoint=<listener-name>` matching a listener declared in `proxy.{proto}`",
                )),
            );
            return None;
        }
    };

    // UDP is a datagram protocol with no sensible default port (the HTTP 8080
    // fallback is meaningless for DNS/syslog/NTP/…), so require it explicitly and
    // drop the route when absent rather than binding the backend to a dead port.
    if proto == "udp" {
        let port_key = format!("{prefix}port");
        if !labels.contains_key(&port_key) {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::E006MissingUdpPort,
                    "UDP service requires an explicit port",
                )
                .with_label(&port_key)
                .with_hint(format!(
                    "set `sozune.udp.{service_name}.port=<backend-port>` (no default applies to datagram services)",
                )),
            );
            return None;
        }
    }

    // SNI routing reads the TLS ClientHello, which only exists on a stream.
    // Warn rather than silently drop, so a misplaced label is visible.
    let sni = match proto {
        "udp" => {
            let sni_key = format!("{prefix}sni");
            if labels.contains_key(&sni_key) {
                diagnostics.push(
                    Diagnostic::new(
                        DiagnosticCode::W028InvalidSni,
                        "sni is TCP-only; UDP carries no TLS ClientHello to read",
                    )
                    .with_label(&sni_key)
                    .with_hint("move the route to a TCP entrypoint, or remove the label"),
                );
            }
            None
        }
        _ => core::parse_sni(labels, &prefix, diagnostics),
    };

    let port = core::parse_port(labels, &prefix, proto, diagnostics);
    let priority = core::parse_priority(labels, &prefix, diagnostics);
    // Flow-affine algorithms (hrw/maglev) are only honored for UDP.
    let load_balancer = core::parse_load_balancer(labels, &prefix, proto == "udp", diagnostics);
    let weight = core::parse_weight(labels, &prefix, diagnostics);

    let backend = match weight {
        Some(weight) => Backend::new(backend_ip, port).with_weight(weight),
        None => Backend::new(backend_ip, port),
    };

    Some(Entrypoint {
        id: format!("{proto}_{service_name}"),
        backends: vec![backend],
        name: service_name.to_string(),
        protocol,
        config: EntrypointConfig {
            buffering: None,
            grpc_web: None,
            terminate_tls: false,
            hostnames: Vec::new(),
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
            priority,
            auth: None,
            forward_auth: None,
            headers: Vec::new(),
            backend_timeout: None,
            request_timeout: None,
            health_check: None,
            load_balancer,
            retry: None,
            circuit_breaker: None,
            errors: None,
            rate_limit: None,
            in_flight_req: None,
            sticky_session: false,
            compress: false,
            h2c_backends: false,
            entrypoint: Some(entrypoint_ref),
            sni,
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
        source: None,
        candidates: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::labels::candidate::NetworkInfo;

    fn candidate(labels: &[(&str, &str)], networks: Vec<NetworkInfo>) -> Candidate {
        Candidate {
            provider: "test",
            id: "container-1".into(),
            display_name: "test-container".into(),
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            networks,
            enabled_default: false,
            health: None,
        }
    }

    fn net(name: &str, ip: &str) -> NetworkInfo {
        NetworkInfo {
            name: name.into(),
            ip: Some(ip.into()),
        }
    }

    #[test]
    fn scheme_h2c_reaches_the_backends_over_h2c() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.api.host", "grpc.example.com"),
                ("sozune.http.api.scheme", "h2c"),
                ("sozune.http.web.host", "app.example.com"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        assert!(r.entrypoints["http_api"].config.h2c_backends);
        assert!(!r.entrypoints["http_web"].config.h2c_backends);
        assert!(!has_code(&r, DiagnosticCode::W013UnknownLabel));
    }

    #[test]
    fn grpc_web_translates_and_reaches_the_backends_over_h2c() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.own.host", "a.example.com"),
                ("sozune.http.own.grpcWeb", "true"),
                ("sozune.http.cross.host", "b.example.com"),
                (
                    "sozune.http.cross.grpcWeb.allowOrigins",
                    "https://app.example, https://admin.example",
                ),
                ("sozune.http.off.host", "c.example.com"),
                ("sozune.http.off.grpcWeb", "false"),
                ("sozune.http.off.grpcWeb.allowOrigins", "*"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let own = &r.entrypoints["http_own"].config;
        assert_eq!(own.grpc_web, Some(crate::model::GrpcWebConfig::default()));
        assert!(own.h2c_backends);
        let cross = &r.entrypoints["http_cross"].config;
        assert_eq!(
            cross.grpc_web.as_ref().unwrap().allow_origins,
            ["https://app.example", "https://admin.example"]
        );
        assert!(cross.h2c_backends);
        let off = &r.entrypoints["http_off"].config;
        assert!(off.grpc_web.is_none());
        assert!(!off.h2c_backends);
        assert!(!has_code(&r, DiagnosticCode::W013UnknownLabel));
    }

    #[test]
    fn cors_labels_give_the_route_a_policy_not_headers() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.api.host", "api.example.com"),
                (
                    "sozune.http.api.cors.allowOrigins",
                    "https://app.example.com",
                ),
                ("sozune.http.legacy.host", "legacy.example.com"),
                (
                    "sozune.http.legacy.headers.accessControlAllowOriginList",
                    "https://app.example.com",
                ),
                ("sozune.http.legacy.headers.X-Frame-Options", "DENY"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let api = &r.entrypoints["http_api"].config;
        assert_eq!(
            api.cors.as_ref().unwrap().allow_origins,
            ["https://app.example.com"]
        );
        let legacy = &r.entrypoints["http_legacy"].config;
        assert_eq!(
            legacy.cors.as_ref().unwrap().allow_origins,
            ["https://app.example.com"]
        );
        // Traefik's option is no header to send.
        let names: Vec<&str> = legacy.headers.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(names, ["X-Frame-Options"]);
        assert!(!has_code(&r, DiagnosticCode::W013UnknownLabel));
    }

    #[test]
    fn regex_labels_add_regex_conditions() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.web.host", "app.example.com"),
                ("sozune.http.web.matchHeaders", "X-Env:prod"),
                ("sozune.http.web.matchHeadersRegex.X-Version", "v{1,3}"),
                ("sozune.http.web.matchQueryRegex.page", "[0-9]+"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let web = r.entrypoints.get("http_web").unwrap();
        let headers: Vec<(&str, &str, bool)> = web
            .config
            .match_headers
            .iter()
            .map(|m| (m.key.as_str(), m.value.as_str(), m.regex))
            .collect();
        assert_eq!(
            headers,
            vec![("X-Env", "prod", false), ("X-Version", "v{1,3}", true)]
        );
        assert_eq!(web.config.match_query.len(), 1);
        assert!(web.config.match_query[0].regex);
        assert!(!has_code(&r, DiagnosticCode::W013UnknownLabel));
    }

    #[test]
    fn a_regex_that_does_not_compile_drops_the_route() {
        for (key, regex) in [
            ("sozune.http.web.matchQueryRegex.page", "[0-9"),
            ("sozune.http.web.matchQueryRegex.page", "a)|(?:b"),
            ("sozune.http.web.matchHeadersRegex.", "v[0-9]+"),
            ("sozune.http.web.matchQueryRegex", "[0-9]+"),
        ] {
            let c = candidate(
                &[
                    ("sozune.enable", "true"),
                    ("sozune.http.web.host", "app.example.com"),
                    (key, regex),
                ],
                vec![net("bridge", "10.0.0.1")],
            );
            let r = parse(&c);
            assert!(r.entrypoints.is_empty(), "{key}");
            assert!(has_code(&r, DiagnosticCode::E007InvalidMatchRegex), "{key}");
        }
    }

    fn has_code(result: &ParseResult, code: DiagnosticCode) -> bool {
        result.diagnostics.iter().any(|d| d.code == code)
    }

    #[test]
    fn disabled_candidate_returns_e001_and_no_entrypoints() {
        let c = candidate(&[], vec![]);
        let r = parse(&c);
        assert!(r.entrypoints.is_empty());
        assert!(has_code(&r, DiagnosticCode::E001Disabled));
    }

    #[test]
    fn explicit_disable_overrides_enabled_default() {
        let mut c = candidate(&[("sozune.enable", "false")], vec![]);
        c.enabled_default = true;
        let r = parse(&c);
        assert!(has_code(&r, DiagnosticCode::E001Disabled));
    }

    #[test]
    fn enabled_default_true_routes_without_label() {
        let mut c = candidate(
            &[("sozune.http.web.host", "example.com")],
            vec![net("bridge", "10.0.0.1")],
        );
        c.enabled_default = true;
        let r = parse(&c);
        assert_eq!(r.entrypoints.len(), 1);
        assert!(!has_code(&r, DiagnosticCode::E001Disabled));
    }

    #[test]
    fn enabled_with_no_service_labels_emits_e004() {
        let c = candidate(&[("sozune.enable", "true")], vec![]);
        let r = parse(&c);
        assert!(r.entrypoints.is_empty());
        assert!(has_code(&r, DiagnosticCode::E004NoServices));
    }

    /// A mirror of another route needs no host: it serves nothing itself.
    #[test]
    fn a_mirror_route_needs_no_host() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.web-next.mirrorOf", "web"),
                ("sozune.http.web-next.port", "8080"),
                // Routing labels are left out.
                ("sozune.http.web-next.path", "/next"),
                ("sozune.http.web-next.redirect", "permanent"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let mirror = r.entrypoints.get("http_web-next").unwrap();
        assert_eq!(mirror.config.mirror_of.as_deref(), Some("web"));
        assert!(mirror.config.hostnames.is_empty());
        assert_eq!(mirror.backends[0].port, 8080);
        assert_eq!(mirror.config.path, None);
        assert_eq!(mirror.config.redirect, None);
        assert!(!has_code(&r, DiagnosticCode::E002MissingHost));
        assert!(!has_code(&r, DiagnosticCode::W013UnknownLabel));
    }

    #[test]
    fn missing_host_emits_e002_and_drops_service() {
        let c = candidate(
            &[("sozune.enable", "true"), ("sozune.http.web.port", "8080")],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        assert!(r.entrypoints.is_empty());
        assert!(has_code(&r, DiagnosticCode::E002MissingHost));
    }

    #[test]
    fn happy_path_routes_with_no_diagnostics_above_info() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.web.host", "example.com"),
                ("sozune.http.web.port", "8080"),
                ("sozune.http.web.path", "/api"),
            ],
            vec![net("bridge", "172.18.0.4")],
        );
        let r = parse(&c);
        assert_eq!(r.entrypoints.len(), 1);
        assert!(!r.has_errors());
        let ep = r.entrypoints.get("http_web").unwrap();
        assert_eq!(ep.backends, vec![Backend::new("172.18.0.4", 8080)]);
        assert_eq!(ep.config.hostnames, vec!["example.com"]);
    }

    #[test]
    fn weight_label_sets_backend_weight() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.web.host", "example.com"),
                ("sozune.http.web.port", "8080"),
                ("sozune.http.web.weight", "90"),
            ],
            vec![net("bridge", "172.18.0.4")],
        );
        let r = parse(&c);
        let ep = r.entrypoints.get("http_web").unwrap();
        assert_eq!(
            ep.backends,
            vec![Backend::new("172.18.0.4", 8080).with_weight(90)]
        );
    }

    #[test]
    fn service_weight_is_the_workloads_to_share() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("com.docker.compose.project", "shop"),
                ("com.docker.compose.service", "stable"),
                ("sozune.http.web.host", "app.example.com"),
                ("sozune.http.web.weight", "5"),
                ("sozune.http.web.serviceWeight", "90"),
                ("sozune.http.own.host", "own.example.com"),
                ("sozune.http.own.weight", "5"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let web = &r.entrypoints["http_web"].backends[0];
        // serviceWeight wins over weight.
        assert_eq!(web.weight, 90);
        let share = web.share.as_ref().unwrap();
        assert_eq!(share.workload.as_deref(), Some("shop/stable"));
        assert_eq!(share.weight, 90);
        let own = &r.entrypoints["http_own"].backends[0];
        assert_eq!(own.share.as_ref().unwrap().workload, None);
        assert_eq!(own.weight, 5);
        assert!(!has_code(&r, DiagnosticCode::W013UnknownLabel));
    }

    #[test]
    fn a_route_gets_its_middlewares_options() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.middlewares.secure.compress", "true"),
                (
                    "sozune.middlewares.secure.headers.response.X-Frame-Options",
                    "DENY",
                ),
                ("sozune.http.web.host", "app.example.com"),
                ("sozune.http.web.middlewares", "secure"),
                ("sozune.http.plain.host", "plain.example.com"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let web = &r.entrypoints["http_web"].config;
        assert!(web.compress);
        assert_eq!(web.headers[0].name, "X-Frame-Options");
        // A route that does not reference it gets none of it.
        assert!(!r.entrypoints["http_plain"].config.compress);
        // A definition is no route of its own, nor an unknown label.
        assert_eq!(r.entrypoints.len(), 2);
        assert!(!has_code(&r, DiagnosticCode::W012InvalidProtocol));
        assert!(!has_code(&r, DiagnosticCode::W013UnknownLabel));
    }

    #[test]
    fn weight_zero_is_honoured() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.web.host", "example.com"),
                ("sozune.http.web.port", "8080"),
                ("sozune.http.web.weight", "0"),
            ],
            vec![net("bridge", "172.18.0.4")],
        );
        let r = parse(&c);
        let ep = r.entrypoints.get("http_web").unwrap();
        assert_eq!(ep.backends[0].weight, 0);
        assert!(!has_code(&r, DiagnosticCode::W027InvalidWeight));
    }

    #[test]
    fn invalid_weight_falls_back_to_default_with_w027() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.web.host", "example.com"),
                ("sozune.http.web.port", "8080"),
                ("sozune.http.web.weight", "-5"),
            ],
            vec![net("bridge", "172.18.0.4")],
        );
        let r = parse(&c);
        let ep = r.entrypoints.get("http_web").unwrap();
        // Falls back to the model default (no weight applied), still routes.
        assert_eq!(ep.backends, vec![Backend::new("172.18.0.4", 8080)]);
        assert!(has_code(&r, DiagnosticCode::W027InvalidWeight));
    }

    #[test]
    fn invalid_port_falls_back_and_still_routes_with_w001() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.web.host", "example.com"),
                ("sozune.http.web.port", "abc"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        assert_eq!(r.entrypoints.len(), 1);
        assert!(has_code(&r, DiagnosticCode::W001InvalidPort));
        assert_eq!(r.entrypoints.get("http_web").unwrap().backends[0].port, 80);
    }

    #[test]
    fn unknown_label_emits_w013_but_does_not_block_routing() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.web.host", "example.com"),
                ("sozune.http.web.timeout", "5s"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        assert_eq!(r.entrypoints.len(), 1);
        assert!(has_code(&r, DiagnosticCode::W013UnknownLabel));
    }

    #[test]
    fn unknown_protocol_emits_w012_and_is_skipped() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.ftp.legacy.host", "example.com"),
                ("sozune.http.web.host", "example.com"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        assert_eq!(r.entrypoints.len(), 1);
        assert!(r.entrypoints.contains_key("http_web"));
        assert!(has_code(&r, DiagnosticCode::W012InvalidProtocol));
    }

    #[test]
    fn no_networks_falls_back_to_localhost_with_w010() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.web.host", "example.com"),
            ],
            vec![],
        );
        let r = parse(&c);
        assert!(has_code(&r, DiagnosticCode::W010NoIpFellBackToLocalhost));
        assert_eq!(
            r.entrypoints.get("http_web").unwrap().backends,
            vec![Backend::new("127.0.0.1", 80)]
        );
    }

    #[test]
    fn multiple_services_per_candidate_each_routed() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.web.host", "web.example.com"),
                ("sozune.http.api.host", "api.example.com"),
                ("sozune.http.api.port", "9000"),
                ("sozune.tcp.db.entrypoint", "postgres"),
                ("sozune.tcp.db.port", "5432"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        assert_eq!(r.entrypoints.len(), 3);
        assert_eq!(
            r.entrypoints.get("http_api").unwrap().backends[0].port,
            9000
        );
        let tcp = r.entrypoints.get("tcp_db").unwrap();
        assert!(matches!(tcp.protocol, Protocol::Tcp));
        assert_eq!(tcp.config.entrypoint.as_deref(), Some("postgres"));
        assert_eq!(tcp.backends[0].port, 5432);
    }

    #[test]
    fn redirect_host_makes_a_permanent_redirect_to_that_host() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.old.host", "old.example.com"),
                ("sozune.http.old.redirectHost", "new.example.com"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let http = r.entrypoints.get("http_old").unwrap();
        assert_eq!(http.config.redirect, Some(RedirectPolicy::Permanent));
        assert_eq!(http.config.rewrite_host.as_deref(), Some("new.example.com"));
        assert!(http.backends.is_empty(), "a redirect reaches no backend");
    }

    /// A route that closes every connection reaches no backend, so it needs
    /// no port and registers none for the health checker to probe.
    #[test]
    fn a_close_route_has_no_backend() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.bots.host", "app.example.com"),
                ("sozune.http.bots.path", "/wp-login.php"),
                ("sozune.http.bots.redirect", "close"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let http = r.entrypoints.get("http_bots").unwrap();
        assert_eq!(http.config.redirect, Some(RedirectPolicy::Close));
        assert!(http.backends.is_empty());
        assert!(http.answers_without_backend());
    }

    #[test]
    fn redirect_host_is_ignored_on_a_close_route() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.app.host", "app.example.com"),
                ("sozune.http.app.redirect", "close"),
                ("sozune.http.app.redirectHost", "other.example.com"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let http = r.entrypoints.get("http_app").unwrap();
        assert_eq!(http.config.redirect, Some(RedirectPolicy::Close));
        assert_eq!(http.config.rewrite_host, None);
        assert!(
            r.diagnostics
                .iter()
                .any(|d| d.code
                    == crate::labels::diagnostic::DiagnosticCode::W031InvalidRedirectHost)
        );
    }

    #[test]
    fn redirect_host_is_ignored_when_the_redirect_label_is_invalid() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.app.host", "app.example.com"),
                ("sozune.http.app.redirect", "permanant"),
                ("sozune.http.app.redirectHost", "other.example.com"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let http = r.entrypoints.get("http_app").unwrap();
        assert_eq!(http.config.redirect, None);
        assert_eq!(http.config.rewrite_host, None);
    }

    #[test]
    fn redirect_host_is_ignored_on_a_forwarding_route() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.app.host", "app.example.com"),
                ("sozune.http.app.redirect", "forward"),
                ("sozune.http.app.redirectHost", "other.example.com"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let http = r.entrypoints.get("http_app").unwrap();
        assert_eq!(http.config.rewrite_host, None);
        assert!(
            r.diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::W031InvalidRedirectHost)
        );
    }

    #[test]
    fn acme_resolver_label_is_parsed() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.app.host", "app.example.com"),
                ("sozune.http.app.tls", "true"),
                ("sozune.http.app.acme.resolver", " cloudflare "),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let http = r.entrypoints.get("http_app").unwrap();
        assert_eq!(
            http.config.acme.as_ref().map(|a| a.resolver.as_str()),
            Some("cloudflare")
        );
        // Ties the route to the diagnostics stored under the candidate.
        assert_eq!(http.candidates, vec![c.id.clone()]);
        assert!(!has_code(&r, DiagnosticCode::W013UnknownLabel));
    }

    #[test]
    fn blank_acme_resolver_label_is_ignored() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.app.host", "app.example.com"),
                ("sozune.http.app.acme.resolver", "  "),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        assert!(r.entrypoints.get("http_app").unwrap().config.acme.is_none());
    }

    #[test]
    fn tcp_sni_label_is_parsed_and_lowercased() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.tcp.db.entrypoint", "postgres"),
                ("sozune.tcp.db.port", "5432"),
                ("sozune.tcp.db.sni", "DB.Example.COM"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let tcp = r.entrypoints.get("tcp_db").unwrap();
        // Lowercased to match the wire, which is what Sōzu keys the route on.
        assert_eq!(tcp.config.sni.as_deref(), Some("db.example.com"));
        assert!(!has_code(&r, DiagnosticCode::W028InvalidSni));
    }

    #[test]
    fn tcp_sni_accepts_single_leading_wildcard() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.tcp.db.entrypoint", "postgres"),
                ("sozune.tcp.db.sni", "*.example.com"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let tcp = r.entrypoints.get("tcp_db").unwrap();
        assert_eq!(tcp.config.sni.as_deref(), Some("*.example.com"));
        assert!(!has_code(&r, DiagnosticCode::W028InvalidSni));
    }

    #[test]
    fn tcp_sni_rejects_unroutable_patterns_with_w028() {
        // Each of these would either be refused by Sōzu or load and never
        // match, so they must be caught here where the operator can see it.
        for bad in [
            "*.*.example.com",   // wildcard beyond one leading label
            "foo.*.example.com", // wildcard not leading
            "*",                 // bare wildcard, no remainder
            "/regex/.example",   // `/` is a trie regex marker in Sōzu
            ".example.com",      // empty leading label
            "example..com",      // doubled dot
            "café.example.com",  // non-ASCII never matches the A-label
        ] {
            let c = candidate(
                &[
                    ("sozune.enable", "true"),
                    ("sozune.tcp.db.entrypoint", "postgres"),
                    ("sozune.tcp.db.sni", bad),
                ],
                vec![net("bridge", "10.0.0.1")],
            );
            let r = parse(&c);
            let tcp = r.entrypoints.get("tcp_db").unwrap();
            assert_eq!(tcp.config.sni, None, "`{bad}` should not yield an SNI");
            assert!(
                has_code(&r, DiagnosticCode::W028InvalidSni),
                "`{bad}` should emit W028"
            );
        }
    }

    #[test]
    fn udp_sni_label_is_rejected_with_w028() {
        // Datagrams carry no ClientHello, so an `sni` there is always a mistake.
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.udp.dns.entrypoint", "dnslistener"),
                ("sozune.udp.dns.port", "53"),
                ("sozune.udp.dns.sni", "dns.example.com"),
            ],
            vec![net("bridge", "10.0.0.7")],
        );
        let r = parse(&c);
        let udp = r.entrypoints.get("udp_dns").unwrap();
        assert_eq!(udp.config.sni, None);
        assert!(has_code(&r, DiagnosticCode::W028InvalidSni));
    }

    #[test]
    fn tcp_without_sni_label_keeps_catch_all() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.tcp.db.entrypoint", "postgres"),
                ("sozune.tcp.db.port", "5432"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        assert_eq!(r.entrypoints.get("tcp_db").unwrap().config.sni, None);
    }

    #[test]
    fn tcp_without_entrypoint_label_is_dropped_with_e005() {
        let c = candidate(
            &[("sozune.enable", "true"), ("sozune.tcp.db.port", "5432")],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        assert!(r.entrypoints.is_empty());
        assert!(has_code(&r, DiagnosticCode::E005MissingL4Entrypoint));
    }

    #[test]
    fn udp_service_needs_no_host_and_routes_as_l4() {
        // A UDP service is L4 like TCP: no `host` label required (no E002), just
        // a listener reference and a port.
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.udp.dns.entrypoint", "dnslistener"),
                ("sozune.udp.dns.port", "53"),
            ],
            vec![net("bridge", "10.0.0.7")],
        );
        let r = parse(&c);
        let udp = r.entrypoints.get("udp_dns").unwrap();
        assert!(matches!(udp.protocol, Protocol::Udp));
        assert_eq!(udp.config.entrypoint.as_deref(), Some("dnslistener"));
        assert_eq!(udp.backends[0].port, 53);
        assert!(udp.config.hostnames.is_empty());
        assert!(!has_code(&r, DiagnosticCode::E002MissingHost));
    }

    #[test]
    fn udp_without_entrypoint_label_is_dropped_with_e005() {
        let c = candidate(
            &[("sozune.enable", "true"), ("sozune.udp.dns.port", "53")],
            vec![net("bridge", "10.0.0.7")],
        );
        let r = parse(&c);
        assert!(r.entrypoints.is_empty());
        assert!(has_code(&r, DiagnosticCode::E005MissingL4Entrypoint));
    }

    #[test]
    fn udp_without_port_label_is_dropped_with_e006() {
        // Unlike TCP, a UDP service has no sensible default port, so a missing
        // `port` label drops the route (E006) instead of binding to 8080.
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.udp.dns.entrypoint", "dnslistener"),
            ],
            vec![net("bridge", "10.0.0.7")],
        );
        let r = parse(&c);
        assert!(r.entrypoints.is_empty());
        assert!(has_code(&r, DiagnosticCode::E006MissingUdpPort));
    }

    #[test]
    fn tcp_without_port_label_still_defaults() {
        // TCP keeps its existing 8080 fallback — only UDP requires an explicit
        // port. A TCP service with just an entrypoint reference still routes.
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.tcp.db.entrypoint", "dblistener"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let tcp = r.entrypoints.get("tcp_db").unwrap();
        assert_eq!(tcp.backends[0].port, 8080);
        assert!(!has_code(&r, DiagnosticCode::E006MissingUdpPort));
    }

    #[test]
    fn ip_allow_list_label_is_threaded_into_config() {
        // End-to-end: a `ipAllowList` label on the candidate must surface in
        // the resulting EntrypointConfig.ip_allow_list. A regression here is
        // what breaks the e2e suite without breaking any unit test below it.
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.api.host", "api.example.com"),
                ("sozune.http.api.ipAllowList", "10.0.0.0/8, 192.168.1.5"),
            ],
            vec![net("bridge", "172.18.0.4")],
        );
        let r = parse(&c);
        let ep = r.entrypoints.get("http_api").expect("http_api emitted");
        assert_eq!(
            ep.config.ip_allow_list,
            vec!["10.0.0.0/8".to_string(), "192.168.1.5".to_string()]
        );
    }

    #[test]
    fn match_client_ip_label_is_threaded_into_config() {
        // End-to-end: a `matchClientIP` label must surface in
        // EntrypointConfig.match_client_ip. This is the routing matcher (404),
        // distinct from the ipAllowList access filter (403) above.
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.api.host", "api.example.com"),
                ("sozune.http.api.matchClientIP", "10.0.0.0/8, 192.168.1.5"),
            ],
            vec![net("bridge", "172.18.0.4")],
        );
        let r = parse(&c);
        let ep = r.entrypoints.get("http_api").expect("http_api emitted");
        assert_eq!(
            ep.config.match_client_ip,
            vec!["10.0.0.0/8".to_string(), "192.168.1.5".to_string()]
        );
    }

    #[test]
    fn tcp_happy_path_minimal() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.tcp.echo.entrypoint", "tcpecho"),
                ("sozune.tcp.echo.port", "9000"),
            ],
            vec![net("bridge", "172.18.0.4")],
        );
        let r = parse(&c);
        assert_eq!(r.entrypoints.len(), 1);
        let ep = r.entrypoints.get("tcp_echo").unwrap();
        assert!(matches!(ep.protocol, Protocol::Tcp));
        assert_eq!(ep.config.entrypoint.as_deref(), Some("tcpecho"));
        assert_eq!(ep.backends, vec![Backend::new("172.18.0.4", 9000)]);
        assert!(ep.config.hostnames.is_empty());
    }

    #[test]
    fn preferred_network_used_when_attached() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.network", "internal"),
                ("sozune.http.web.host", "example.com"),
            ],
            vec![net("bridge", "172.18.0.4"), net("internal", "10.0.0.5")],
        );
        let r = parse(&c);
        assert_eq!(
            r.entrypoints.get("http_web").unwrap().backends,
            vec![Backend::new("10.0.0.5", 80)]
        );
    }

    #[test]
    fn add_prefix_label_is_parsed() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.web.host", "expats.example.com"),
                ("sozune.http.web.addPrefix", "/foo"),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let ep = r.entrypoints.get("http_web").expect("entrypoint");
        assert_eq!(ep.config.add_prefix.as_deref(), Some("/foo"));
    }

    #[test]
    fn empty_add_prefix_label_is_treated_as_unset() {
        let c = candidate(
            &[
                ("sozune.enable", "true"),
                ("sozune.http.web.host", "expats.example.com"),
                ("sozune.http.web.addPrefix", "  "),
            ],
            vec![net("bridge", "10.0.0.1")],
        );
        let r = parse(&c);
        let ep = r.entrypoints.get("http_web").expect("entrypoint");
        assert!(ep.config.add_prefix.is_none());
    }
}
