use clap::Args;

#[derive(Args, Debug)]
pub struct ExplainArgs {
    /// Diagnostic code to explain (e.g. E002, W009, I001).
    pub code: String,
}

pub fn run(args: ExplainArgs) -> i32 {
    let code = args.code.trim().to_uppercase();
    match lookup(&code) {
        Some(entry) => {
            print!("{}", render(entry));
            0
        }
        None => {
            eprintln!(
                "Unknown diagnostic code: {code}\nKnown codes: {}",
                all_codes().join(", ")
            );
            2
        }
    }
}

struct Entry {
    code: &'static str,
    title: &'static str,
    cause: &'static str,
    effect: &'static str,
    fix: &'static str,
    example: Option<&'static str>,
}

fn render(e: &Entry) -> String {
    let mut out = String::new();
    out.push_str(&format!("{} — {}\n", e.code, e.title));
    out.push_str(&format!("severity: {}\n\n", severity(e.code)));
    out.push_str("Cause\n");
    out.push_str(&format!("  {}\n\n", e.cause));
    out.push_str("Effect\n");
    out.push_str(&format!("  {}\n\n", e.effect));
    out.push_str("Fix\n");
    out.push_str(&format!("  {}\n", e.fix));
    if let Some(ex) = e.example {
        out.push_str("\nExample\n");
        for line in ex.lines() {
            out.push_str(&format!("  {line}\n"));
        }
    }
    out
}

/// Severity is carried by the code's prefix (`E`, `W`, `I`), the same rule
/// `DiagnosticCode::severity` applies, so the two cannot disagree.
fn severity(code: &str) -> &'static str {
    match code.chars().next() {
        Some('E') => "error",
        Some('W') => "warning",
        _ => "info",
    }
}

fn lookup(code: &str) -> Option<&'static Entry> {
    ENTRIES.iter().find(|e| e.code == code)
}

fn all_codes() -> Vec<&'static str> {
    ENTRIES.iter().map(|e| e.code).collect()
}

const ENTRIES: &[Entry] = &[
    Entry {
        code: "E001",
        title: "Routing disabled for this candidate",
        cause: "The label `sozune.enable` is missing or set to a falsey value, and the provider does not enable routing by default.",
        effect: "The candidate is silently skipped. No frontend or backend is registered.",
        fix: "Set `sozune.enable=true` on the container/service, or enable the provider's `expose_by_default` setting.",
        example: Some("docker run -l sozune.enable=true -l sozune.http.web.host=example.com nginx"),
    },
    Entry {
        code: "E002",
        title: "Missing host label",
        cause: "An HTTP entrypoint was declared but no `sozune.http.<name>.host` label was provided.",
        effect: "The entrypoint is dropped. Sōzu cannot match requests without a hostname.",
        fix: "Add a host label for the entrypoint. The hostname must be a valid DNS name.",
        example: Some("sozune.http.web.host=api.example.com"),
    },
    Entry {
        code: "E003",
        title: "Container inspection failed",
        cause: "The provider could not query the container/service runtime to read its labels or networking info (Docker socket unreachable, Kubernetes API timeout, etc.).",
        effect: "The candidate is skipped. Routing for this workload is not updated.",
        fix: "Verify the provider's connectivity. For Docker: `docker ps` should work; check socket permissions. For Kubernetes: check kubeconfig and cluster reachability.",
        example: None,
    },
    Entry {
        code: "E004",
        title: "No service declared",
        cause: "Routing is enabled for the candidate, but no `sozune.<protocol>.<name>.*` label declares a service to expose.",
        effect: "Skipped. Nothing is routed for this workload.",
        fix: "Declare at least one service: a host for HTTP, or an entrypoint for raw TCP.",
        example: Some("sozune.http.web.host=example.com"),
    },
    Entry {
        code: "E005",
        title: "Missing L4 entrypoint reference",
        cause: "An L4 (TCP or UDP) service has no `sozune.<tcp|udp>.<name>.entrypoint=<listener>` label, or the value is empty.",
        effect: "The entrypoint is dropped — Sōzune has no listener to attach the backend to.",
        fix: "Reference a listener declared under `proxy.tcp` / `proxy.udp` in the config.",
        example: Some("sozune.udp.dns.entrypoint=dns  # \"dns\" is a listener in proxy.udp"),
    },
    Entry {
        code: "E006",
        title: "Missing UDP port",
        cause: "A UDP service has no `sozune.udp.<name>.port` label. Datagram protocols have no default port to fall back to.",
        effect: "The UDP route is dropped rather than bound to the HTTP fallback port (8080).",
        fix: "Set the backend port explicitly on the UDP service.",
        example: Some("sozune.udp.dns.port=53"),
    },
    Entry {
        code: "E007",
        title: "Invalid match regex",
        cause: "A `matchHeadersRegex.<Header>` or `matchQueryRegex.<param>` label holds a regular expression that does not compile, or names no header or parameter after the dot.",
        effect: "The route is dropped: served without the condition, it would take requests it does not ask for.",
        fix: "Fix the regular expression. It must match the whole header or parameter value; `^` and `$` are implied.",
        example: Some("sozune.http.web.matchHeadersRegex.X-Version=v[0-9]+"),
    },
    Entry {
        code: "W001",
        title: "Invalid port value",
        cause: "The port label contains a value that is not an integer between 0 and 65535.",
        effect: "The invalid port is ignored. sozune falls back to the protocol's default port.",
        fix: "Set the port to an integer in [0, 65535].",
        example: Some("sozune.http.web.port=8080"),
    },
    Entry {
        code: "W002",
        title: "Invalid priority value",
        cause: "The priority label is not a valid integer.",
        effect: "Falls back to the default priority (0). Route ordering may differ from intent.",
        fix: "Use an integer. Higher values are matched first.",
        example: Some("sozune.http.web.priority=10"),
    },
    Entry {
        code: "W003",
        title: "Invalid backend timeout",
        cause: "The `backendTimeout` value is not a non-negative integer (milliseconds).",
        effect: "The default timeout (30s) applies.",
        fix: "Express the timeout in milliseconds as a non-negative integer. `0` disables the timeout.",
        example: Some("sozune.http.web.backendTimeout=30000  # 30s, or 0 to wait indefinitely"),
    },
    Entry {
        code: "W004",
        title: "Invalid rate limit configuration",
        cause: "Rate-limit fields (`average`, `burst`) are missing, malformed, or inconsistent.",
        effect: "Rate limiting is not enabled for this entrypoint.",
        fix: "Set both `ratelimit.average` (req/s) and `ratelimit.burst` (allowed peak) to positive integers.",
        example: Some("sozune.http.api.ratelimit.average=100\nsozune.http.api.ratelimit.burst=200"),
    },
    Entry {
        code: "W005",
        title: "Invalid redirect policy",
        cause: "The redirect policy value is not one of the accepted options.",
        effect: "The redirect rule is dropped.",
        fix: "Use one of: `forward`, `permanent`, `unauthorized`, `close`.",
        example: Some("sozune.http.web.redirect=permanent"),
    },
    Entry {
        code: "W006",
        title: "Invalid redirect scheme",
        cause: "The redirect scheme value is not one of the accepted options.",
        effect: "The redirect rule is dropped.",
        fix: "Use one of: `use_same`, `use_http`, `use_https`.",
        example: Some("sozune.http.web.redirectScheme=use_https"),
    },
    Entry {
        code: "W007",
        title: "Malformed basic auth entry",
        cause: "A basic-auth user entry does not match the `username:password_hash` format, or its hash is neither the lowercase hex SHA-256 of the password nor a salted `$hmac-sha256$<salt>$<mac>` entry (an htpasswd or bcrypt hash, for instance).",
        effect: "An entry without `:` is skipped. An entry with a hash in neither form is kept but never matches, so its user is always refused and the route keeps asking for credentials. Other valid users still apply.",
        fix: "Generate a salted entry with `printf '%s' \"$PASSWORD\" | sozune hash-password <user>` (add `--compose` for a Docker Compose file), or use `printf '%s' \"$PASSWORD\" | sha256sum | cut -d' ' -f1` for the unsalted form.",
        example: Some(
            "sozune.http.web.auth.basic=admin:$hmac-sha256$000102030405060708090a0b0c0d0e0f$82982a66117194779530810abe4a7be385cb0f8c2e44eb4f39700f69846d2871",
        ),
    },
    Entry {
        code: "W008",
        title: "Blocked header injection",
        cause: "A header in `headers.*` is on the protected list (Host, Connection, Content-Length, etc.) and cannot be safely overridden.",
        effect: "The header is not injected.",
        fix: "Remove the protected header from your config. If you need to set it, use a dedicated label (e.g. host rewriting).",
        example: None,
    },
    Entry {
        code: "W009",
        title: "Network not found on container",
        cause: "The configured `network` label references a Docker network the container is not attached to.",
        effect: "Falls back to another available network.",
        fix: "Attach the container to the network, or remove the `network` label to let sozune pick one.",
        example: Some("docker network connect mynet mycontainer"),
    },
    Entry {
        code: "W010",
        title: "No reachable IP, fell back to localhost",
        cause: "sozune could not determine a routable IP for the candidate from any provider network.",
        effect: "Routes resolve to 127.0.0.1, which is almost certainly wrong for a remote container.",
        fix: "Ensure the container has a network with an IP address visible from sozune (host network, shared bridge, or pod network).",
        example: None,
    },
    Entry {
        code: "W011",
        title: "Empty basic auth list",
        cause: "`auth.basic` was set but contained no usable entries after parsing.",
        effect: "Authentication is not applied. The endpoint is open.",
        fix: "Provide at least one valid `user:hash` entry, or remove the `auth.basic` label entirely.",
        example: None,
    },
    Entry {
        code: "W012",
        title: "Invalid protocol",
        cause: "The protocol segment of a label is not one of the accepted values.",
        effect: "The entrypoint is dropped.",
        fix: "Use `http`, `tcp`, or `udp` as the protocol segment.",
        example: Some("sozune.http.web.host=...  # protocol is `http`"),
    },
    Entry {
        code: "W013",
        title: "Unknown label",
        cause: "A label starting with `sozune.` does not match any known field.",
        effect: "The label is ignored. May indicate a typo.",
        fix: "Check the label spelling. See https://sozune.kemeter.io/documentation/providers/docker for the supported set. The diagnostic message often suggests a likely correction.",
        example: None,
    },
    Entry {
        code: "W014",
        title: "Invalid HTTP method",
        cause: "A method listed in `methods=...` is not a recognized HTTP verb.",
        effect: "The invalid verb is dropped. Other valid methods in the same label still apply.",
        fix: "Use one of: GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS, CONNECT, TRACE. Methods are case-insensitive (uppercased internally).",
        example: Some("sozune.http.api.methods=GET,POST,PATCH"),
    },
    Entry {
        code: "W015",
        title: "ACME enabled but no TLS entrypoint",
        cause: "`acme.enabled=true` in the configuration, but no HTTP entrypoint declares `tls=true`. ACME has nothing to provision.",
        effect: "The ACME manager runs but never requests a certificate.",
        fix: "Either disable ACME (`acme.enabled=false`) or set `sozune.http.<svc>.tls=true` on at least one entrypoint.",
        example: Some("sozune.http.web.tls=true"),
    },
    Entry {
        code: "W016",
        title: "https_redirect without tls",
        cause: "`httpsRedirect=true` was set on an entrypoint that has `tls=false`. The redirect target (HTTPS) is not configured for this hostname.",
        effect: "Clients are redirected to a port that has no TLS listener for this hostname; they get a connection error.",
        fix: "Set `tls=true` on the same entrypoint (and configure ACME or a static cert), or remove `httpsRedirect`.",
        example: Some("sozune.http.web.tls=true\nsozune.http.web.httpsRedirect=true"),
    },
    Entry {
        code: "W017",
        title: "rate_limit.burst lower than rate_limit.average",
        cause: "Token bucket configured with `burst < average`. `average` is the refill rate (requests per second) and `burst` the bucket capacity, so the bucket can never hold one second's worth of traffic.",
        effect: "Evenly spread requests still flow at `average`, but any spike larger than `burst` is rejected, so bursty clients get 429 well below the average you set.",
        fix: "Set `burst >= average`. A common pattern is `burst = 2 * average` to absorb short spikes.",
        example: Some("sozune.http.api.ratelimit.average=100\nsozune.http.api.ratelimit.burst=200"),
    },
    Entry {
        code: "W018",
        title: "Route collision (same host + path)",
        cause: "Two or more candidates declare an entrypoint matching the same `(host, path)` pair, and a request can match both: neither has header conditions Sōzu routes on, or both have such conditions a request can meet at once (`X-Env` present and `X-Env: prod`). A route with header conditions does not collide with one without: it is tried first, and the other serves the requests that fail those headers. A route with query conditions Sōzu routes on does not collide with one without, unless the latter has the higher priority; two routes with query conditions collide, since a request can repeat a parameter with each value (`?v=2&v=3`). Conditions on `Host` or `Cookie` do not count: Sōzu cannot route on them, so the route it picks answers 404 when they fail.",
        effect: "Without header conditions Sōzu routes on, only the highest-priority candidate is reachable. With them, a request matching both is served by the highest-priority candidate.",
        fix: "Use distinct hostnames or paths, or header conditions no request can meet for both (`X-Env: prod` and `X-Env: staging`). If the overlap is intentional, set `sozune.http.<svc>.priority=N` to make precedence explicit (higher wins).",
        example: Some("sozune.http.api.priority=10"),
    },
    Entry {
        code: "W019",
        title: "Invalid forwardAuth.address",
        cause: "`forwardAuth.address` was not a valid absolute URL, or used a scheme other than http/https.",
        effect: "The forward-auth middleware is disabled for this route; requests are no longer sent to the auth server and pass through unauthenticated.",
        fix: "Set `forwardAuth.address` to an absolute http/https URL pointing at the auth endpoint.",
        example: Some("sozune.http.web.forwardAuth.address=http://authelia:9091/api/verify"),
    },
    Entry {
        code: "W020",
        title: "Invalid or refused error page",
        cause: "An `errorPages.<code>` label used a status sozu does not support, or a `file://` value (refused for provider labels as non-trusted input).",
        effect: "That error page is dropped; the default response is served for the status instead.",
        fix: "Use a supported status (301, 400, 401, 404, 408, 413, 421, 429, 502, 503, 504, 507) and inline the body in the label value, or set file-backed pages in static config.",
        example: Some("sozune.http.web.errorPages.503=<h1>maintenance</h1>"),
    },
    Entry {
        code: "W021",
        title: "Invalid healthCheck field",
        cause: "A `healthCheck` setting has an invalid value: an invalid `status` list, `timeout`, `interval`, `unhealthyThreshold` or `healthyThreshold` not a positive integer, `port` outside 1–65535, or a `headers.<Name>` the probe cannot send. Or `status` or `headers` are set without `path`: the TCP probe sends no request.",
        effect: "The setting falls back to its default (2xx/3xx expected status, 5s timeout, 10s interval, thresholds of 1, the backend's port) or is ignored; the health check still runs.",
        fix: "Give `status` a comma-separated list of codes (100–599), ranges (200-399), classes (2xx) or any, `timeout` and `interval` milliseconds, the thresholds positive counts, `port` a port, and a header a token name and a single-line value. Set `healthCheck.path` for `status` and `headers`.",
        example: Some(
            "sozune.http.web.healthCheck.status=200\nsozune.http.web.healthCheck.timeout=2000",
        ),
    },
    Entry {
        code: "W022",
        title: "Invalid loadBalancer algorithm",
        cause: "`loadBalancer` was not a recognised algorithm, or a flow-affine algorithm (hrw/maglev) was requested on a protocol other than UDP.",
        effect: "The balancer falls back to round_robin for this service.",
        fix: "Use one of round_robin, random, power_of_two, least_connections; reserve hrw/maglev for `sozune.udp.*` services.",
        example: Some("sozune.http.web.loadBalancer=least_connections"),
    },
    Entry {
        code: "W023",
        title: "Invalid retry.attempts",
        cause: "`retry.attempts` was not a valid positive integer.",
        effect: "Retries are disabled for this route; a failed upstream attempt is not retried.",
        fix: "Set `retry.attempts` to the total number of attempts as an integer of 2 or more.",
        example: Some("sozune.http.web.retry.attempts=3"),
    },
    Entry {
        code: "W024",
        title: "Invalid circuitBreaker field",
        cause: "A `circuitBreaker.*` field was out of range: `threshold` outside (0, 1], or `minRequests`/`cooldown` not a positive integer.",
        effect: "The offending field falls back to its default; the breaker stays enabled with the remaining configured values.",
        fix: "Use a `threshold` ratio in (0, 1], and positive integers for `minRequests` and `cooldown` (seconds).",
        example: Some(
            "sozune.http.web.circuitBreaker.threshold=0.5\nsozune.http.web.circuitBreaker.minRequests=20",
        ),
    },
    Entry {
        code: "W025",
        title: "Invalid inFlightReq",
        cause: "`inFlightReq` was not a positive integer (it was zero, negative, or non-numeric).",
        effect: "The in-flight limiter is disabled for this route; concurrent requests per IP are unbounded.",
        fix: "Set `inFlightReq` to the max concurrent requests per IP as an integer of 1 or more.",
        example: Some("sozune.http.web.inFlightReq=10"),
    },
    Entry {
        code: "W026",
        title: "Invalid or ignored plugin config label",
        cause: "A `sozune.<proto>.<svc>.plugins.<name>.<key>` label was malformed (no sub-key, or nested past the depth limit), or was set on a TCP/UDP route where plugins do not run.",
        effect: "The plugin-config label is dropped. The plugin runs with its global config (or not at all on L4), which can silently differ from what was intended.",
        fix: "Give the label a sub-key (`plugins.<name>.<key>=<value>`), keep nesting shallow, and only set plugin config on HTTP routes.",
        example: Some("sozune.http.web.plugins.umami.websiteId=abc-123"),
    },
    Entry {
        code: "W027",
        title: "Invalid backend weight",
        cause: "A `weight` label was not a valid non-negative integer (it was negative or non-integer).",
        effect: "The backend keeps its default weight (100) and stays in rotation; the intended traffic share is not applied.",
        fix: "Set `weight` to a non-negative integer. Every load balancer honours it; a weight of 0 makes the backend a backup, used only when no other backend can serve.",
        example: Some("sozune.http.app.weight=90"),
    },
    Entry {
        code: "W028",
        title: "Invalid SNI pattern",
        cause: "An `sni` label was not a routable pattern — empty, non-ASCII, carrying a wildcard beyond a single leading `*.` label, containing `/`, or holding an empty label — or it was set on a UDP route, which has no TLS ClientHello to read.",
        effect: "The SNI is dropped and the route falls back to the listener's catch-all behaviour, so it never matches the name you intended.",
        fix: "Use an exact hostname or one leading wildcard label. Write internationalised names as punycode A-labels. On UDP, remove the label or move the route to a TCP entrypoint.",
        example: Some("sozune.tcp.db.entrypoint=postgres\nsozune.tcp.db.sni=db.example.com"),
    },
    Entry {
        code: "W029",
        title: "Unknown ACME resolver",
        cause: "A TLS route sets `acme.resolver` to a name that `acme.resolvers` in `config.yaml` does not declare — a typo, or a resolver removed from the configuration.",
        effect: "A certificate ordered for the route's hostnames through that name fails, and is retried with backoff: ACME issues no certificate for them. A hostname another route or a resolver's `domains` already claims is ordered through that resolver instead.",
        fix: "Point `acme.resolver` at a resolver declared under `acme.resolvers`, or declare it there. Remove the label to fall back to HTTP-01 on `challenge_port`.",
        example: Some("sozune.http.app.tls=true\nsozune.http.app.acme.resolver=letsencrypt"),
    },
    Entry {
        code: "W030",
        title: "Backend timeout beyond the listener",
        cause: "A route sets `backendTimeout` to `0` (no timeout) or to more than the HTTP and HTTPS listeners allow: `proxy.timeouts.backend_idle` (30s by default) closes a backend connection that sends nothing for that long, and `client_idle` (60s) a client connection left waiting.",
        effect: "A request that waits longer than the shorter of the two for its response is cut with a `504`, before `backendTimeout` is reached. Long-polling and SSE streams without keep-alive fail this way.",
        fix: "Raise `proxy.timeouts.backend_idle` and `client_idle` in `config.yaml` past the longest wait, or lower `backendTimeout` below them. For SSE, a keep-alive comment from the backend every 15-20s also keeps the connection active.",
        example: Some("sozune.http.app.backendTimeout=20000"),
    },
    Entry {
        code: "W031",
        title: "Invalid redirect host",
        cause: "A `redirectHost` label is not a plain hostname (it carries a scheme, a port, a path or a wildcard), or the route's `redirect` is `forward`, `unauthorized` or `close`.",
        effect: "The label is ignored: the route does not redirect to that host.",
        fix: "Write the bare host, e.g. `www.example.com`, and leave `redirect` unset or set it to `permanent`.",
        example: Some(
            "sozune.http.old.host=old.example.com\nsozune.http.old.redirectHost=www.example.com",
        ),
    },
    Entry {
        code: "W032",
        title: "Invalid path replacement",
        cause: "A `replacePath` label is not a path (it does not start with `/`, or holds a query, a space or a control character), or the `replacePathRegex` labels are incomplete: a `regex` without a `replacement` or the reverse, a regex that does not compile, or an empty replacement.",
        effect: "The rewrite is ignored: the backend receives the request's path unchanged.",
        fix: "Set `replacePath` to a path such as `/api/v2`, or both `replacePathRegex.regex` and a non-empty `replacePathRegex.replacement`.",
        example: Some(
            "sozune.http.app.replacePathRegex.regex=^/foo/(.*)\nsozune.http.app.replacePathRegex.replacement=/bar/$1",
        ),
    },
    Entry {
        code: "W033",
        title: "Invalid redirect regex",
        cause: "The `redirectRegex` labels are incomplete (a `regex` without a `replacement`, or `permanent` alone), the regex does not compile, or `permanent` is neither `true` nor `false`.",
        effect: "The redirect is ignored: every request goes on to the backend.",
        fix: "Set both `redirectRegex.regex` and `redirectRegex.replacement`, and `redirectRegex.permanent` to `true` or `false` if you set it.",
        example: Some(
            "sozune.http.app.redirectRegex.regex=^https?://old\\.example\\.com/(.*)\nsozune.http.app.redirectRegex.replacement=https://www.example.com/$1",
        ),
    },
    Entry {
        code: "W034",
        title: "Invalid errors pages",
        cause: "The `errors.*` labels of a route are unusable: `errors.status` is missing or lists something other than codes and ranges from 400 to 599, neither `errors.page` nor `errors.url` is set, or `errors.page` is a `file://` path.",
        effect: "The route's error responses are not replaced. A `file://` page is dropped, and the route still uses `errors.url` if it has one.",
        fix: "List the statuses and give an inline page or a URL to fetch it from. Keep on-disk pages in static config.",
        example: Some(
            "sozune.http.web.errors.status=500-599,404\nsozune.http.web.errors.page=<h1>Something went wrong</h1>",
        ),
    },
    Entry {
        code: "W035",
        title: "Invalid backend scheme",
        cause: "The `scheme` label of an HTTP route is neither `http` nor `h2c`. TLS to the backends (`https`) is not supported.",
        effect: "The label is ignored: the backends are reached over HTTP/1.1.",
        fix: "Set `scheme=h2c` for backends that speak HTTP/2 in cleartext, such as gRPC servers, or drop the label.",
        example: Some("sozune.http.api.scheme=h2c"),
    },
    Entry {
        code: "W036",
        title: "Invalid CORS label",
        cause: "A `cors.*` label, or a Traefik `headers.accessControl*` one, is unusable: an origin that is not `scheme://host[:port]`, `*` or `https://*.example.com`, a `maxAge` that is not a number of seconds, an `allowCredentials` that is neither `true` nor `false`, an origin regex (`accessControlAllowOriginListRegex`), or a policy that allows no origin.",
        effect: "The value is dropped; a policy left with no origin is dropped whole, and the route answers no preflight.",
        fix: "List the origins pages call from, with their scheme. A `*.` host stands for the names below it, in place of a regex.",
        example: Some(
            "sozune.http.api.cors.allowOrigins=https://app.example.com,https://*.example.org",
        ),
    },
    Entry {
        code: "W037",
        title: "Invalid buffering label",
        cause: "A `buffering.*` label is unusable: `maxRequestBodyBytes` or `maxResponseBodyBytes` is not a positive number of bytes, or the label is one of Traefik's that Sōzune has no use for: `retryExpression` (use `retry.*`), or `memRequestBodyBytes` / `memResponseBodyBytes` (Sōzune keeps the body in memory, up to the max).",
        effect: "The label is dropped. Without a max, that body is not buffered.",
        fix: "Give the largest body to accept, in bytes.",
        example: Some("sozune.http.upload.buffering.maxRequestBodyBytes=10485760"),
    },
    Entry {
        code: "W038",
        title: "Invalid middleware",
        cause: "A route's `middlewares` label names a middleware that neither the workload's `sozune.middlewares.<name>.*` labels nor static config's `middlewares:` define, a `chain` refers back to a middleware it is part of, or a middleware sets an option that is no route option.",
        effect: "That middleware, that part of the chain, or that option is not applied; the rest of the route is.",
        fix: "Define the middleware, break the cycle, or use the route label's name without its `sozune.<protocol>.<route>.` prefix.",
        example: Some(
            "sozune.middlewares.secure.headers.response.X-Frame-Options=DENY\nsozune.http.web.middlewares=secure",
        ),
    },
    Entry {
        code: "W039",
        title: "Invalid mirror label",
        cause: "A mirror service's `mirrorFraction` is not `N/D` with `N` at most `D` and `D` above 0, or its `mirrorMethods` lists no method or one that is not an HTTP method.",
        effect: "The service mirrors nothing: copying more requests than its labels ask for could send writes to it. The route it names keeps serving.",
        fix: "Give the share as `N/D` and the methods as a comma-separated list.",
        example: Some(
            "sozune.http.app-next.mirrorOf=app\nsozune.http.app-next.mirrorFraction=1/10\nsozune.http.app-next.mirrorMethods=GET,HEAD",
        ),
    },
    Entry {
        code: "I001",
        title: "Path defaulted",
        cause: "No `sozune.http.<name>.path` label was provided.",
        effect: "The entrypoint matches `/` (everything under the host). This is usually intended.",
        fix: "If you need narrower matching, set `sozune.http.<name>.path` (prefix, exact, or regex).",
        example: Some("sozune.http.api.path=/v1"),
    },
    Entry {
        code: "I002",
        title: "Port defaulted",
        cause: "No `sozune.<protocol>.<name>.port` label was set; sozune used the protocol default (80 for HTTP, 8080 otherwise).",
        effect: "Routing works only if the backend listens on that default port.",
        fix: "Set `sozune.<protocol>.<name>.port` to the port the backend listens on.",
        example: Some("sozune.http.web.port=8080"),
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::labels::catalog::detect_unknown_labels;
    use crate::labels::diagnostic::{DiagnosticCode, Severity};
    use std::collections::HashMap;

    #[test]
    fn every_diagnostic_code_has_an_entry() {
        for &c in DiagnosticCode::all() {
            assert!(
                lookup(c.as_str()).is_some(),
                "missing explain entry for {}",
                c.as_str()
            );
        }
    }

    #[test]
    fn every_entry_is_a_diagnostic_code() {
        let codes: Vec<&str> = DiagnosticCode::all().iter().map(|c| c.as_str()).collect();
        for e in ENTRIES {
            assert!(
                codes.contains(&e.code),
                "explain entry {} has no DiagnosticCode",
                e.code
            );
        }
    }

    #[test]
    fn severity_matches_diagnostic_code() {
        for &c in DiagnosticCode::all() {
            let expected = match c.severity() {
                Severity::Error => "error",
                Severity::Warn => "warning",
                Severity::Info => "info",
            };
            assert_eq!(severity(c.as_str()), expected, "{}", c.as_str());
        }
    }

    /// An example is meant to be copied. Every `sozune.*` label it shows must
    /// be one the parser knows, or following the fix yields a W013.
    #[test]
    fn example_labels_are_known() {
        for e in ENTRIES {
            let Some(example) = e.example else {
                continue;
            };
            let labels: HashMap<String, String> = example
                .split_whitespace()
                .filter(|t| t.starts_with("sozune."))
                .filter_map(|t| t.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let mut diagnostics = Vec::new();
            detect_unknown_labels(&labels, &mut diagnostics);
            assert!(
                diagnostics.is_empty(),
                "explain {} example uses unknown labels: {:?}",
                e.code,
                diagnostics.iter().map(|d| &d.message).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn lookup_is_case_sensitive() {
        assert!(lookup("E001").is_some());
        assert!(lookup("w013").is_none());
    }

    #[test]
    fn render_includes_sections() {
        let entry = lookup("E002").unwrap();
        let out = render(entry);
        assert!(out.contains("E002"));
        assert!(out.contains("Cause"));
        assert!(out.contains("Effect"));
        assert!(out.contains("Fix"));
        assert!(out.contains("Example"));
    }

    #[test]
    fn unknown_code_returns_nonzero() {
        let rc = run(ExplainArgs {
            code: "X999".into(),
        });
        assert_eq!(rc, 2);
    }

    #[test]
    fn known_code_returns_zero() {
        let rc = run(ExplainArgs {
            code: "e002".into(),
        });
        assert_eq!(rc, 0);
    }
}
