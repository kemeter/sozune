# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Health checks

- [HTTP health checks](documentation/advanced/health-checks.md) accept comma-separated codes, ranges, classes and `any` in `healthCheck.status`, for example `2xx,401`. A single code such as `200` is still accepted and returned as an integer.
- First probes are spread over one interval to avoid bursts when many backends appear together.

### Middleware

- `replacePath` and `replacePathRegex` change the path the backend receives: replace it whole, or rewrite where a regex matches (`replacePathRegex.regex` + `replacePathRegex.replacement`, `$1` for its groups). The query is kept and the original path is sent in `X-Replaced-Path`. See [Replace path](documentation/middleware/replace-path.md).
- `redirectRegex` — redirect the requests whose URL matches a regex to that URL rewritten (`redirectRegex.regex`, `.replacement`, `.permanent`); the others go on to the backend. See [Redirects](documentation/middleware/redirects.md#redirectregex).
- Backend error pages: `errors.status`, `errors.page` and `errors.url` replace the error responses a route's backend returns (and the `502`/`504` of an unreachable one) with the route's own page, keeping the status. The page is inline or fetched from `errors.url`, with `{status}` and `{url}` replaced. See [Backend errors](documentation/middleware/error-pages.md#backend-errors).
- CORS from labels: `cors.allowOrigins`, `cors.allowMethods`, `cors.allowHeaders`, `cors.exposeHeaders`, `cors.allowCredentials` and `cors.maxAge` give a route the CORS policy the API, static config and Gateway API could already set. The `headers.accessControl*` labels are read as the same options, where they used to be sent to the backend as headers of those names; an origin regex has no equivalent and emits `W036`. See [CORS](documentation/middleware/cors.md).
- Buffering: `buffering.maxRequestBodyBytes` reads a route's request bodies whole before the backend gets them, answering `413` past that many bytes, and `buffering.maxResponseBodyBytes` reads its responses whole before the client gets them, answering `500` past it. A buffered request can be retried whatever its size within the limit. gRPC calls are not buffered. See [Buffering](documentation/middleware/buffering.md).
- Named middlewares: a set of route options defined once, on the workload (`sozune.middlewares.<name>.<option>`) or in static config (`middlewares:`), and referenced by routes with `middlewares=a,b`; `sozune.middlewares.<name>.chain=a,b` composes them. A route's own labels win. An unknown middleware, a cycle or an option that is no route option emits `W038`. See [Named middlewares](documentation/middleware/named-middlewares.md).
- Salted basic-auth hashes: `auth.basic` takes `user:$hmac-sha256$<hex(salt)>$<hex(mac)>` beside the unsalted SHA-256, so two users with the same password get different hashes and a precomputed table cannot recover it. `sozune hash-password <user>` prints one for a password read on standard input (`--compose` doubles each `$` for a Compose file). A hash in neither form, an htpasswd or bcrypt one for instance, is now reported (`W007` in a label, a warning from the API, the config file and the HTTP provider); it is kept and never matches, so the route stays closed. See [Basic auth](documentation/middleware/auth.md#password-format).

### Routing

- h2c backends: `scheme=h2c` reaches a route's backends over HTTP/2 in cleartext, as gRPC servers expect, on every label provider and as a Kubernetes Ingress annotation (`h2c_backends` in static config and the API). It holds through the middleware, and the route's HTTP health check is sent over h2c too. See [gRPC and h2c backends](documentation/routing/grpc.md).
- gRPC health checks: `healthCheck.mode=grpc` probes a backend with the gRPC health protocol (`grpc.health.v1.Health/Check` over h2c, for the server or the `healthCheck.service` named). The backend stays in rotation while it answers `SERVING`. See [gRPC health checks](documentation/advanced/health-checks.md#grpc-health-checks).
- gRPC errors: when the middleware answers a gRPC call itself (no backend, a timeout, a rate limit, a refused credential), it answers as a gRPC server does, with HTTP `200`, the outcome in `grpc-status` (`UNAVAILABLE`, `DEADLINE_EXCEEDED`, `RESOURCE_EXHAUSTED`…) and the reason in `grpc-message`. A call that fails mid-way ends with a status in its trailers, not a reset stream, and a route's error page no longer replaces a gRPC answer. See [gRPC errors](documentation/routing/grpc.md#errors).
- gRPC-Web: `grpcWeb=true` or `grpcWeb.allowOrigins` translates the gRPC-Web calls of browsers (binary or `-text`) into gRPC for the backends, over h2c, and their answers back, the trailers as the last message. `allowOrigins` answers the preflight requests of those origins with the headers gRPC-Web needs. `grpc_web` in static config and the API. See [gRPC-Web](documentation/routing/grpc.md#grpc-web).
- Service weights: `serviceWeight` is the weight of a container's service as a whole (its Compose or Swarm service, its Nomad, Consul or Ring service), shared by its replicas, so a split between two versions holds whatever their replica counts. `weight` stays a container's own. See [Service weights](documentation/routing/load-balancing.md#service-weights).

### Providers

- etcd and Redis providers: routes read from the keys of an etcd v3 or Redis store (Valkey too). Under `sozune/<service>/`, `labels/<label>` keys hold the labels a container would carry and `servers/<name>` keys its backends (`ip[:port]`); the tree is read every `poll_interval` seconds and a reload happens when its routes change. etcd takes a user and TLS with a client certificate, Redis an ACL user, a database and `rediss://`. `sozune validate` and `sozune doctor` cover them. See [Key-value providers](documentation/providers/key-value.md).

### CLI

- `sozune validate` and `sozune doctor` read the `SOZUNE_*` environment variables, as `sozune` does: a provider enabled or pointed elsewhere by a variable was not checked, or checked against the file's settings. See [Environment variable overrides](documentation/configuration/overview.md#environment-variable-overrides).

### Dashboard

- The *← Entrypoints* link of a route's page led to the overview; it leads to the entrypoints list. Found by the dashboard's new functional tests (Playwright, `bun run test:e2e`).

### TLS / ACME

- DNS-01 providers by name: `provider: route53` picks a provider by name, its credentials read from its own environment variables (lego's names accepted too), each also from the file its `<VAR>_FILE` variable names. Every provider of [cheti](https://github.com/kemeter/cheti) is available: Route53, Google Cloud DNS (`gcloud`), PowerDNS (`pdns`) and Bunny join the ten there were. `env` reads a resolver's variables under names of your own, for several accounts of one provider. The `type:` form still works and is logged as deprecated: see [UPGRADE.md](UPGRADE.md#upgrade-to-017) and [Providers](documentation/tls/acme.md#providers).

### Observability

- OTLP metrics export — push the metrics served on `/metrics` to an OpenTelemetry collector over OTLP/gRPC, alongside or instead of a Prometheus scrape. Enable with `metrics.otlp.enabled` and `metrics.otlp.endpoint`; `metrics.otlp.service_name` and `metrics.otlp.push_interval` (seconds, default `10`) tune it. Disabled by default. See [OTLP metrics export](documentation/advanced/observability.md#otlp-metrics-export).
- OTLP collector connection — `tracing` and `metrics.otlp` take a `protocol` (`grpc`, the default, or `http`), `headers` sent with every export (an API key for a hosted collector), `resource_attributes` added next to `service.name`, and `tls` (`ca`, client `cert` and `key`) for an `https://` endpoint. See [Collector connection](documentation/advanced/observability.md#collector-connection).
- Failed OTLP exports are now logged — when the collector is unreachable or rejects a batch, the export error is logged at `error`, for traces as for metrics. It used to be dropped by the default log filter, so a wrong `tracing.endpoint` went unnoticed.

### Plugins

- Instance reuse — a plugin declaration takes `reuse_instances`, the number of idle guest instances kept and reused across requests, so a guest can cache what it builds from its config instead of rebuilding it on every request. `0`, the default, keeps a fresh instance per request. See [Instance reuse](documentation/middleware/wasm-plugins.md#instance-reuse-reuse_instances).
- Plugin timeouts — an invocation reaching its timeout now interrupts only itself. It used to interrupt the other requests running through the same plugin at that moment.
- Clock and randomness for guests — plugins can read the wall-clock time (`get_time_unix_nanos`) and draw secure random bytes (`get_random`). See [Clock and randomness](documentation/middleware/wasm-plugins.md#clock-and-randomness).

### Distribution

- Helm chart published — each release now pushes the chart to `oci://ghcr.io/kemeter/charts/sozune`, numbered as the release (`--version 0.16.0`), so `helm install sozune oci://ghcr.io/kemeter/charts/sozune` works without cloning the repository. See [Installation](documentation/getting-started/installation.md#kubernetes-helm).

### Reliability

- Sōzu 2.3.8. A backend can no longer turn a client connection into a raw tunnel, which then took every later request on that connection past routing, basic auth and the access log: a `101 Switching Protocols` is tunnelled only when the request asked for an upgrade, and a client's cleartext HTTP/2 upgrade (`Upgrade: h2c`, `HTTP2-Settings`) is no longer forwarded. TLS now runs on aws-lc-rs instead of ring, so the HTTPS listener offers the post-quantum hybrid key exchange `X25519MLKEM768`. aws-lc-rs refuses some RSA keys that ring loaded (a 2047-bit modulus, or a private key that fails its consistency check), and a certificate with such a key is now refused. A listener no longer counts against its worker's connection budget, which enough TCP listeners exhausted, after which the worker refused every new listener and every connection.
- Connection floods on the TCP listeners and on the HTTPS port in front of passthrough: their forwarder accepted every connection, though the worker behind serves `proxy.max_buffers / 2` at once, and waited on the worker without a deadline. A few hundred connections that sent nothing locked a database listener, and a few thousand ran the process out of file descriptors, taking every listener down with it while each failed `accept` logged an error, hundreds of thousands a minute. A forwarder now carries what its worker serves, the rest waiting in the kernel backlog, gives up on the worker after 3 seconds, pauses when descriptors run out, and logs those errors at most every 10 seconds. `max_connections` sets a TCP listener's number, `max_connections_per_ip` what one source may hold. Sōzune raises its open files limit to the hard limit at startup. See [Connection limits](documentation/routing/tcp.md#connection-limits).
- Sōzu 2.3.7. Updating a route's backends or error pages in place no longer goes wrong in the worker: an updated backend was announced as removed while still serving, and an updated cluster kept its old answer templates alongside the new ones. An idle pooled HTTP/2 backend connection reaching its `back_timeout` no longer closes the client session, and a client cancelling one HTTP/2 request no longer takes down its other requests on the same backend connection. A WebSocket client that sends its last frame and half-closes no longer loses it, and a WebSocket session now gives its backend connection back when it ends. A backend that answered `100 Continue` and then closed no longer leaves the client waiting until its timeout. A listener whose accept gate closed, or whose `accept(2)` failed when file descriptors ran out, no longer stays deaf for good.
- Sōzu 2.3.5. Over HTTP/2, a request answered `504` because its HTTP/1.1 backend timed out left that backend connection pooled, so the client's next request on the same connection could get the late response of the one that timed out; the connection is now closed. A stream Sōzu reset after a client error kept its buffers until the connection closed, so one connection could take a worker's whole buffer pool and stop it from accepting anything else; the buffers are now released at the reset.
- Hosts without CA certificates — on a system with no CA certificate installed (a minimal image without `ca-certificates`), Sōzune panicked at startup, and ACME, the HTTP, Ring, Nomad and Consul providers, forward auth and plugins could not build their HTTP client. It now starts, logs a warning once, and trusts the bundled Mozilla roots for outgoing HTTPS instead.
- A Docker or Podman container that crashed at start, or carried no `sozune` labels, logged `stopped but we never recorded what it served` each time it stopped, twice per stop, though it served nothing. A container crashing in a loop filled the log with it. Such a stop is now logged at `debug`, and the warning, for a container Sōzune serves that it never saw start, comes once per stop.
- gRPC streams on a route that retries: with `retry.attempts` above 1, or a backup backend, the middleware read the request body whole (up to 1 MiB) before sending it, so a client or bidirectional streaming gRPC call hung until the client ended its stream. A gRPC call is now streamed to the backend, and still goes on to the next one when the backend could not be reached. Any streamed body (one over 1 MiB) now fails over the same way. See [Retry](documentation/middleware/retry.md#notes).
- gRPC calls through a WASM plugin: the plugin read the request and the response whole and dropped their trailers, so a gRPC call lost its `grpc-status` and failed, and a streaming one hung. A gRPC call is now passed through unread, the plugin still seeing its headers and status, and any body the plugin reads keeps its trailers. See [WASM plugins](documentation/middleware/wasm-plugins.md#limits).

## [0.16.0] - 2026-11-06

### Upgrade notes

See [UPGRADE.md](UPGRADE.md#upgrade-to-016) for what to change.

### Routing

- GatewayClass supported features — Sōzune now lists on its GatewayClass's `status.supportedFeatures` the Gateway API features it serves, where tools and the conformance suite read them. See [Opting in](documentation/providers/kubernetes.md#opting-in-declare-a-gatewayclass).
- Gateway listeners in an unsupported TLS mode — a `TLS` listener in `Terminate` mode, or an `HTTPS` one in `Passthrough` mode, is now refused with the reason `UnsupportedValue`, as Gateway API v1.6 requires, instead of `UnsupportedProtocol`. See [Gateway API](documentation/providers/kubernetes.md#status-conditions).
- TLSRoute, TCPRoute and UDPRoute `v1` — Sōzune now reads them at `v1`, the version the standard channel serves since Gateway API v1.5 for TLSRoute and v1.6 for TCPRoute and UDPRoute, and falls back to `v1alpha2` on earlier releases. It used to read `v1alpha2` only, so on such a standard install it served none of them. See [TLSRoute](documentation/providers/kubernetes.md#gateway-api-tlsroute), [TCPRoute](documentation/providers/kubernetes.md#gateway-api-tcproute).
- HTTPRoute backendRefs that cannot take traffic — a kind Sōzune does not serve, another namespace without a `ReferenceGrant`, a Service that does not exist — keep their share of the rule's requests, by weight, answered `500`, and those whose Service has no ready pod theirs answered `503`, as Gateway API requires. Their share used to go to the other backendRefs. See [Gateway API](documentation/providers/kubernetes.md#gateway-api-httproute).
- HTTPRoute timeouts — a rule's `timeouts.request` now caps the whole request, the client's body and every attempt included, and `timeouts.backendRequest` each attempt on a backend, as `backendTimeout` does: past either, the client gets `504`. `0s` disables either. They used to be ignored. See [Gateway API](documentation/providers/kubernetes.md#gateway-api-httproute).
- GRPCRoute through the middleware — a GRPCRoute with a `requestMirror` filter, or a backendRef that cannot take traffic, is now served: the Sōzune middleware takes h2c from Sōzu and speaks it to the backends, streaming the calls and their trailers. Such a route used to be refused with `UnsupportedValue`. A route whose backends speak h2c (`h2c_backends`) keeps HTTP/2 through the middleware too. See [GRPCRoute](documentation/providers/kubernetes.md#gateway-api-grpcroute).
- TLSRoute in `Terminate` mode — a `TLS` listener in `Terminate` mode, the default, now serves its TLSRoutes: Sōzune completes the handshake with the certificate its `certificateRefs` name and hands the backends the plaintext. Listeners of both modes can share a port, each name passed through or terminated by the listener that admits it. `TLSRouteModeTerminate` and `TLSRouteModeMixed` are listed on the GatewayClass. Such a listener used to be refused with `UnsupportedValue`. See [Terminating TLS](documentation/providers/kubernetes.md#terminating-tls).
- Gateway client certificate validation — an `HTTPS` listener on a port where the Gateway asks for client certificates to be checked (`spec.tls.frontend`, mode `AllowValidOnly`) is now refused with `UnsupportedValue` and serves no route over HTTPS: Sōzune cannot check client certificates per Gateway. Such a listener used to be served without any check. `AllowInsecureFallback` is still served. See [HTTPS listeners](documentation/providers/kubernetes.md#https-listeners).
- Gateway `spec.addresses` and `parametersRef` — a Gateway that names some of Sōzune's published addresses in `spec.addresses` now gets only those in `status.addresses`; one naming an address Sōzune does not publish is not `Programmed` (`AddressNotUsable`), one with an address type it does not support or with `infrastructure.parametersRef` set is not `Accepted` (`UnsupportedAddress`, `InvalidParameters`). `GatewayStaticAddresses` is listed on the GatewayClass when Sōzune publishes its addresses. Both fields used to be ignored. See [Gateway API](documentation/providers/kubernetes.md#status-conditions).
- HTTPRoute retry — a rule's `retry` now retries a request up to `attempts` times on a connection failure, a `backendRequest` timeout or a status of `codes`, `backoff` apart, and `HTTPRouteRetry` is listed on the GatewayClass. It used to be ignored. The REST / YAML `retry` takes `codes` and `backoff_ms` too. See [Retry](documentation/middleware/retry.md).
- HTTPRoute backendRef filters — header modifiers set on a rule's backendRefs (`backendRefs[].filters`) now apply to the requests sent to that backendRef's pods and the responses they give, each backendRef with its own. They used to be ignored. See [Gateway API](documentation/providers/kubernetes.md#gateway-api-httproute).
- HTTPRoute redirect status codes — a `requestRedirect` with a `statusCode` of `303`, `307` or `308` now redirects with it. Such a route used to be dropped. See [Gateway API](documentation/providers/kubernetes.md#gateway-api-httproute).
- HTTPRoute prefix redirects — a `requestRedirect` whose `path` is `replacePrefixMatch` now redirects, swapping the matched prefix and keeping the rest of the path. Such a route used to be dropped. See [Gateway API](documentation/providers/kubernetes.md#gateway-api-httproute).
- Routing on the query — `matchQuery` is now a routing condition checked by Sōzu, for up to three conditions on a route without `pathRegex`, `stripPrefix`, `addPrefix` or a path rewrite: a request that fails it goes on to the next route instead of getting a `404`. Two routes on the same host and path can differ only by a query parameter, and the one with more query conditions is tried first. Such a route no longer goes through the middleware. See [Header & query matching](documentation/routing/header-query-matching.md).
- HTTPRoute regular expressions — a `RegularExpression` header or query match is now served: the value must match it whole. Such a route used to be dropped. One that does not compile still drops the route. See [Gateway API](documentation/providers/kubernetes.md#gateway-api-httproute).
- Mirroring — `sozune.http.<svc>.mirrorOf=<service>` makes a service the mirror of another route: each request that route serves is copied to one of its containers, and the copy's answer ignored. The mirror serves no host of its own. See [Mirroring](documentation/routing/mirroring.md).
- HTTPRoute CORS — a `cors` filter now lets pages of the origins it allows call the rule's backends: Sōzune answers their preflight requests itself and adds the `Access-Control-*` headers to the responses they get. Such a route used to be dropped. See [cors](documentation/providers/kubernetes.md#cors).
- HTTPRoute request mirroring — a `requestMirror` filter now copies each request the rule forwards to one ready pod of another Service, its answer ignored: the client gets the rule's own backends' answer, whatever the mirror does. Several filters copy to each of their Services. Such a route used to be dropped. See [requestMirror](documentation/providers/kubernetes.md#requestmirror).
- HTTPRoute mirror percentage — a `requestMirror`'s `percent` or `fraction` now copies only that share of the requests, drawn at random: `percent: 20` copies about one request in five. Every request used to be copied. See [requestMirror](documentation/providers/kubernetes.md#requestmirror).
- Regular expression conditions — `sozune.http.<svc>.matchHeadersRegex.<Header>=<regex>` and `matchQueryRegex.<param>=<regex>` route on a header or a query parameter whose value matches a regular expression whole, as an HTTPRoute `RegularExpression` match does; `"regex": true` on a `match_headers` or `match_query` condition does it through the API and the HTTP provider, and the same annotations on an Ingress. One that does not compile drops the route with `E007`, the API answers `400`. See [Header & query matching](documentation/routing/header-query-matching.md#regular-expressions).
- Gateway HTTP listeners on their own port — an `HTTP` listener on a port of the new `proxy.gateway_ports.http` (`["8080-8099"]`) is served on that port: Sōzune opens it once a route is attached to the listener and closes it when none is left, and the listener's routes answer there only. Other `HTTP` listeners are still served on `proxy.http.listen_address`. A port Sōzune cannot open makes the listener `PortUnavailable`. `GET /config` shows the list. See [HTTP listeners on their own port](documentation/providers/kubernetes.md#http-listeners-on-their-own-port).
- TLS passthrough on the HTTPS port — with `proxy.https.passthrough: true`, a TLS connection on the HTTPS port whose SNI names a route of the new `https-passthrough` TCP listener is forwarded undecrypted, one a certificate Sōzune holds covers, or with no SNI, is served over HTTPS as before, and any other is closed: Sōzune reads each ClientHello first. A Docker TCP route reaches it with `sozune.tcp.<svc>.entrypoint=https-passthrough` and an `sni`, and a Kubernetes TLSRoute through a Gateway `TLS` listener on the HTTPS port, which used to be `PortUnavailable`. Off by default. `GET /config` shows it. `sozune route` and `POST /routes/resolve` report a request to such a host as forwarded by its passthrough route. See [Passthrough on the HTTPS port](documentation/routing/tcp.md#passthrough-on-the-https-port).
- TCPRoute and UDPRoute on a shared port — when several routes bind the same TCP or UDP listener port, the oldest is served, as Gateway API asks, and the next takes over when it goes. Their backends used to share the port's connections. See [Gateway API (TCPRoute)](documentation/providers/kubernetes.md#gateway-api-tcproute).
- TCPRoute and UDPRoute status — they now report, in `status.parents[]`, `Accepted` and `ResolvedRefs` for every parent Sōzune owns, as TLSRoutes do. They used to report nothing. Writing it needs the new `tcproutes/status` and `udproutes/status` `update;patch` RBAC, which the Helm chart grants. See [Status conditions](documentation/providers/kubernetes.md#status-conditions).
- Gateway status — a Gateway some of whose listeners are not accepted now says so in its `Accepted` condition, with `ListenersNotValid`: still `True` while another listener is accepted, `False` with `Programmed=False` when none is. It used to be accepted whatever its listeners. See [Status conditions](documentation/providers/kubernetes.md#status-conditions).
- TLSRoute status — a TLSRoute now reports, in `status.parents[]`, `Accepted` and `ResolvedRefs` for every parent Sōzune owns, as an HTTPRoute does: a listener hostname admitting none of its names, or a backendRef no `ReferenceGrant` opens, shows in `kubectl describe tlsroute`. It used to report nothing. Writing it needs the new `tlsroutes/status` `update;patch` RBAC, which the Helm chart grants. See [Status conditions](documentation/providers/kubernetes.md#status-conditions).
- Gateway HTTPS listeners on their own port — an `HTTPS` listener on a port of the new `proxy.gateway_ports.https` (`["8443"]`) is served on that port, with every certificate Sōzune holds and the TLS settings of `proxy.https`: Sōzune opens it once a route is attached to the listener and closes it when none is left, and the listener's routes answer there only, over HTTPS alone. Other `HTTPS` listeners are still served on `proxy.https.listen_address`. A port Sōzune cannot open makes the listener `PortUnavailable`. `GET /config` shows the list. See [HTTPS listeners on their own port](documentation/providers/kubernetes.md#https-listeners-on-their-own-port).
- Gateway listener isolation — `HTTP` listeners of a Gateway on one port no longer share their routes: a request goes to the listener whose `hostname` matches its host most closely, and only that listener's routes serve it. A route attached to a `*.example.com` listener used to serve `abc.foo.example.com` too while an `abc.foo.example.com` listener of the same Gateway took that host; it now answers `404` there. See [Gateway API](documentation/providers/kubernetes.md#gateway-api-httproute).
- Redirect to another host — `sozune.http.<svc>.redirectHost=www.example.com` answers with a permanent redirect to that host, keeping the path and the query: an old domain or an alias sent to the main one. A permanent redirect without it sends the client back to the host it asked for. An invalid value, or a route whose `redirect` is not `permanent`, emits `W031`. See [Redirects](documentation/middleware/redirects.md#redirecthost).
- Routing on headers — `matchHeaders` is now a routing condition checked by Sōzu: a request that fails it goes on to the next route instead of getting a `404` from this one. Two routes on the same host and path can differ only by a header, e.g. a canary on `X-Canary`, and `W018` reports them as a collision only when a request can match both (`X-Env` present and `X-Env: prod`, not `X-Env: prod` and `X-Env: staging`). A route on headers takes its place in the route order like any other: a higher priority, a longer path or a method still wins over it for the requests carrying its headers. A repeated header is compared on its first occurrence. A route matching only on headers no longer goes through the middleware. ACME HTTP-01 challenges still go to the challenge responder, whatever headers they carry. Conditions on `Host` or `Cookie` still answer `404` from the route. See [Header & query matching](documentation/routing/header-query-matching.md).
- Weights on every load balancer — a backend's `weight` now shares out the traffic under `round_robin` (the default), `least_connections` and `power_of_two`, not only under `random`: weights `90` and `10` give an exact 90 / 10 split. A route that goes through the middleware is balanced by weight too. A weight of `0` makes the backend a backup, used only when no other backend can serve. Backends that all carry the same weight, the default, are balanced as before. See [Weighted load balancing](documentation/routing/load-balancing.md#weighted-load-balancing).
- Close without answering — `redirect=close` closes the connection without sending anything, like nginx's `444`: scanners and bots get no status, no header and no body. Such a route reaches no backend and needs no `port`. See [Redirects](documentation/middleware/redirects.md#redirect-policy).
- Health check settings — `healthCheck.interval` (milliseconds between probes), `healthCheck.unhealthyThreshold` and `healthCheck.healthyThreshold` (probes in a row before a backend leaves or comes back), `healthCheck.port` (probe an admin port) and `healthCheck.headers.<Name>` (e.g. `Authorization` on a protected `/health`). Any of them without `healthCheck.path` sets up the TCP probe. Header values are masked in the API, as plugin config values now are in `POST` and `PUT` responses too. See [Health checks](documentation/advanced/health-checks.md#settings).
- Gateway listener status — every listener of a Gateway Sōzune owns now reports, in `status.listeners[]`, the route kind it carries, how many routes attach to it, and whether Sōzune serves it. An HTTP listener is served whatever its port, and its status names the port Sōzune serves its routes on. A TLS, TCP or UDP listener on a port Sōzune cannot serve it on is `Accepted`/`Programmed=False` with `PortUnavailable`, and the message names the settings to change: such a listener used to look ready while serving nothing. The Kubernetes RBAC example also lists `tcproutes` and `udproutes`, which the TCPRoute and UDPRoute watchers need. See [Status conditions](documentation/providers/kubernetes.md#status-conditions).
- Gateway listeners on new ports — `proxy.gateway_ports.tcp` and `proxy.gateway_ports.udp` list the ports (`5432`, `"9000-9099"`) a Gateway `TLS`, `TCP` or `UDP` listener may open with no `proxy.tcp` / `proxy.udp` entry declared on them. Sōzune opens such a port once a route is served on the listener, and closes it when none is left; a port it cannot bind is reported `PortUnavailable` on the listener. Empty by default, so no Gateway opens a port unless you list it. `GET /config` shows the lists. See [Which ports a Gateway is served on](documentation/providers/kubernetes.md#which-ports-a-gateway-is-served-on).
- Middleware on Ingresses — `sozune.*` annotations on an Ingress set auth, rate limits, headers, compression and every other Service annotation setting on all its routes, with the keys of a Service annotation minus `http.<service>` (`sozune.auth.basic`, `sozune.ratelimit.average`…). Keys that make the route (`host`, `path`, `tls`…) are ignored with a warning: the Ingress spec decides it. See [Ingress annotations](documentation/providers/kubernetes.md#ingress-annotations).
- Helm chart — `charts/sozune` deploys Sōzune on Kubernetes: ServiceAccount and RBAC (Gateway API and Secrets rules can be turned off), the `IngressClass` and optionally the `GatewayClass`, a `LoadBalancer` Service whose address the served Ingresses get in their status, and `config.yaml` from the `config` value, kept in a Secret. `service.extraPorts` exposes TCP and UDP listeners. The pod runs non-root with a read-only root filesystem. See [Deploying Sōzune in-cluster](documentation/providers/kubernetes.md#with-the-helm-chart).
- Ingress status — with `providers.kubernetes.publish_service` (Sōzune's `LoadBalancer` Service, as `namespace/name`) or `publish_addresses` (fixed IPs or hostnames), the Ingresses Sōzune serves get that address in `status.loadBalancer`, which external-dns and Argo CD wait on, and the Gateways it owns in `status.addresses`. A published Service's address is followed as its load balancer changes. Writing it needs the RBAC to update `ingresses/status`. See [Ingress status](documentation/providers/kubernetes.md#ingress-status).
- Ingress TLS Secrets — an Ingress `spec.tls[]` entry with a `secretName` now serves its hostnames with the certificate of that `kubernetes.io/tls` Secret (cert-manager's, for instance), picked up live when renewed, instead of ordering one through ACME. An entry without `secretName` still goes through ACME. Sōzune needs to read Secrets: without the RBAC for it, it logs a warning. See [Ingress resources](documentation/providers/kubernetes.md#ingress-resources).
- Gateway HTTPS listeners — an `HTTPS` listener (`tls.mode: Terminate`, the default) now terminates TLS for the HTTPRoutes attached to it, with the certificates its `certificateRefs` name: `kubernetes.io/tls` Secrets in the Gateway's namespace, or in another one whose `ReferenceGrant` lets Gateways of that namespace reference them, picked up live when renewed and no longer served once no Gateway references them. Its routes are served on Sōzune's HTTPS port. A hostname only an `HTTPS` listener admits is served over HTTPS, its plain HTTP requests redirected there; one an `HTTP` listener admits too is served over both. A certificateRef that cannot be used is reported `ResolvedRefs=False` (`InvalidCertificateRef`, or `RefNotPermitted` for another namespace without a `ReferenceGrant`) and the listener is not `Programmed`. ACME orders no certificate for a Gateway route. Sōzune needs to read Secrets: the RBAC example now lists them. See [HTTPS listeners](documentation/providers/kubernetes.md#https-listeners).

- Route order — among routes of the same priority, the more specific one is tried first: exact hostname, regex, wildcard (longer first), then any host; exact path before prefix, longer prefix first; a route on `methods` before one on any method; more `matchHeaders` conditions first. They used to be tried by id, so a `/` route could capture `/api` requests from an `/api` route depending on their names. `sozune route` and `POST /routes/resolve` say when specificity decided. See [Priority](documentation/routing/hostnames.md#priority).

- HTTPRoute host rewrite — a `urlRewrite` `hostname` is now applied by Sōzu, so such a rule no longer goes through the middleware. The backend still gets a single `Host` header, the client's going in `X-Forwarded-Host`. See [urlRewrite](documentation/providers/kubernetes.md#urlrewrite).
- HTTPRoute path regular expressions — a `RegularExpression` path match is now served: the regex must match the whole path, the query left out, as Gateway API asks. Such a route used to be dropped. One that does not compile still drops the route. See [Gateway API](documentation/providers/kubernetes.md#gateway-api-httproute).
- Cleartext HTTP/2 — `proxy.http.h2c: true` also serves HTTP/2 on the HTTP port to clients that open with its preface (prior knowledge), next to HTTP/1.x. Backends are reached over HTTP/1.1, except those of a GRPCRoute. Off by default. `GET /config` shows it. See [Configuration](documentation/configuration/overview.md).
- GRPCRoute — a Kubernetes `GRPCRoute` now routes gRPC calls through the Gateway's `HTTP` and `HTTPS` listeners, on `method` and `headers` matches, its backends reached over h2c. A plain `HTTP` listener carries them with `proxy.http.h2c: true` only. An HTTPRoute and a GRPCRoute sharing a listener and a hostname are not both served: the older one is. Sōzune needs the `grpcroutes` and `grpcroutes/status` RBAC, which the Helm chart grants. See [Gateway API (GRPCRoute)](documentation/providers/kubernetes.md#gateway-api-grpcroute).

### Reliability

- Streaming compression — the `compress` middleware now compresses a response as it comes from the backend, part by part, instead of reading it whole first: a response of any size is compressed without being held in memory, and Server-Sent Events and other streams reach the client as they go. A response larger than 10 MiB used to answer `502`. See [Compress](documentation/middleware/compress.md).
- Request bodies through the middleware — a route going through the Sōzune middleware now streams the request body to the backend instead of reading it whole first, so a large upload no longer sits in memory. A route with a retry or a backup keeps the body, up to 1 MiB, to send it again; a larger one is streamed to a single attempt and not retried. A mirror gets a streamed body part by part, as the backend does, and is cut off if it falls 64 parts behind. The time the client takes to send the body still does not count toward the backend timeout. See [Retry](documentation/middleware/retry.md).
- Default buffer size — `proxy.buffer_size` now defaults to `16393` bytes, Sōzu's own default and the least HTTP/2 needs to hold a full-size frame with its header. It was `16384`.
- Docker daemon restarts — the Docker and Podman providers now reconnect to the event stream and rebuild their routes from the running containers. They used to stop following events for good, so containers started or stopped afterwards were never picked up until Sōzune restarted.
- TCP listeners at startup: a connection arriving before the listener's route was loaded was refused. It now waits up to 10 seconds for the route. A listener with no route closes its connections and logs one warning, instead of one Sōzu error per connection.
- Consul: a check changing state does not move the catalog's index, so an instance going critical kept its traffic until the next service registered or left. Sōzune now watches check states too. See [Consul](documentation/providers/consul.md#how-it-works).
- Consul: with the default `poll_interval`, every blocking query on an idle cluster hit a 10-second client timeout and logged a warning. The timeout now allows for the wait.
- A Gateway status write that found its queue full was lost, and the status could stay out of date until the next change to that Gateway. Sōzune now rewrites every status when that happens.
- A TLS Secret whose certificate was not valid yet, as when its issuer's clock runs ahead, stayed refused until the Secret changed. It is now checked again every minute, and used once valid.
- Docker rolling updates: a service's route kept the settings of the container that stopped first, until Sōzune restarted. Its route is now rebuilt from the containers still running when one stops. A rollout from a forwarding service to a redirect (`redirect=permanent`, `unauthorized`, `close`) lost the route with the last old container, and one from a redirect to a service kept redirecting: a container that forwards now wins while any runs, and the redirect takes over after it. See [Multiple backends from Docker](documentation/routing/load-balancing.md#multiple-backends-from-docker).
- A Kubernetes status write that got no answer from the API server waited up to the client's read timeout, about five minutes, holding back every status write queued behind it: Gateways and routes could show no status for that long. A status write now gives up after 10 seconds, and is retried as a failed one is.
- A WebSocket tunnel opened through the middleware (a route with a rate limit, auth, timeouts…) stayed open on a backend that had left the route, until one side closed it. It is now closed once the route's new version is in place, as Sōzu closes its own, so the client reconnects to a backend that is still there. See [When a backend leaves](documentation/routing/load-balancing.md#when-a-backend-leaves).
- A route going through the middleware ignored its `loadBalancer`: `least_connections`, `power_of_two` and `random` all balanced in weighted round robin there. The middleware now honours them, counting for the first two the requests waiting for each backend's response. See [Weighted load balancing](documentation/routing/load-balancing.md#weighted-load-balancing).
- A route going through the middleware kept sending a dead backend its share of requests, each paying a failed attempt, until a health check, when the route had one, took it out. A backend giving no response to 3 requests in a row is now left out for 10 seconds, as Sōzu does for the routes it serves itself, unless every backend of the route is. See [Without a health check](documentation/advanced/health-checks.md#without-a-health-check).
- A route going through the middleware could not reach a backend with an IPv6 address: the middleware wrote it unbracketed into the URL it forwarded to, which failed to parse, and the client got `502`. It is now bracketed.
- A route going through the middleware (rate limit, auth, compression, timeouts…) had its Sōzu frontend removed and added again whenever its backends changed, a rollout or a scale for instance: its requests got `404` in between. Sōzu's only backend for such a route is the middleware, so its frontend now stays, and only the middleware's table changes.
- The HTTP provider only applied a change to a route it already served when its backends or hostnames changed: a new path, condition, TLS setting or middleware was ignored until Sōzune restarted. Any change is now applied on the next poll.
- Sōzune could hang on shutdown, never exiting until killed with `SIGKILL`: a Sōzu worker that read the closing of its command channel as an error kept running, and the process waited for it. Every worker is now told to stop, and a proxy still stuck after the 10 s grace period no longer keeps the process alive.
- A Docker route that only redirects (`redirect=permanent` or `unauthorized`) was dropped when Sōzune started, and every one of them was dropped whenever any container stopped: such a route has no backend, which read as "nothing left to serve". It now stays as long as a container declares it. A container stopping also no longer removes routes of another provider.
- A retry (`retry.attempts`) went to the backend that had just failed, though the documentation said each attempt runs backend selection again. It now does, so a retry can land on another backend.
- Two routes on the same host and path that differ by their `methods`, each with a middleware (rate limit, compression, auth…), shared one middleware stack: the middleware found the route by host and path, and ran the first one for both. Sōzu now names the route it picked, and the middleware runs that route's stack. The `Sozune-Route` request header carries that name: a request header edit of it is ignored.
- Sōzu upgraded to 2.3.4, a published release instead of a development revision. A frontend change a worker refuses is now rolled back instead of leaving the workers out of step, and backends stay tied to their cluster when routes are reloaded. A large response is no longer cut partway through its body when both the client and the backend keep up: a download of a few hundred MiB used to stop at a random offset.
- Kubernetes client upgraded to kube 4.2, with the Gateway API types of `gateway-api` 0.22. TLSRoute, TCPRoute and UDPRoute are still read as `v1alpha2`, their optional fields still optional, so a route without `hostnames` or `backendRefs` keeps being served, and ReferenceGrant as `v1beta1`, which every supported Gateway API release serves.
- An HTTPRoute `requestRedirect` to a `replaceFullPath` with a `statusCode` of `301`, `302` or `308` dropped the request's query: `/old?x=1` redirected to `/new`. It now redirects to `/new?x=1`, as with `303` and `307`. See [Gateway API](documentation/providers/kubernetes.md#gateway-api-httproute).
- With ACME on Let's Encrypt's production server, releases 0.14 and 0.15 no longer read the account saved in `account_credentials.json` by earlier releases and registered a new one. The existing account is used again; one registered by 0.14 or 0.15 is still read when there is no older one.
- `inFlightReq` counted a client's requests under the first `X-Forwarded-For` entry, which the client writes: it now counts them under the address that connected, as the rate limit does, `proxy.trusted_proxies` applied. See [In-flight requests](documentation/middleware/in-flight-req.md#source-ip-detection).
- A request carrying several `X-Forwarded-For` lines had only its first one read by the IP allow-list, the rate limit and the other middlewares that resolve the client. They now read every line, in order. See [Client-IP resolution](documentation/middleware/ip-allow-list.md#client-ip-resolution).
- Forward auth sent the auth service `127.0.0.1` as the client's address in `X-Forwarded-For`. It now sends the address that connected to Sōzune. See [Forward auth](documentation/middleware/forward-auth.md).
- The access log was off since 0.14: its `access` target logged errors only unless `RUST_LOG` named it. It is on again, and a request the middleware answers with an error — no backend reachable, timeout, circuit open — is logged too; it used to leave no line. See [Access logs](documentation/advanced/access-logs.md#configuring-log-verbosity).
- `RUST_LOG` could not change the level of Sōzune's built-in targets: `RUST_LOG=sozune=debug` was reset to `info`. A directive on one of them now replaces the built-in level.
- Several routes on one TCP listener without SNI routes, or on one UDP listener: the last one applied took the listener, whatever their `priority`, and removing any of them left the listener with no route at all. The highest priority now serves it, the others wait and the next takes over once it goes. See [One route per listener](documentation/routing/tcp.md#one-route-per-listener).
- `GET /providers` reported Consul and Ring as not configured, whatever the config, and left Gateway API routes out of Kubernetes' `entrypoint_count`. It now reports both, and the dashboard with it.
- A Kubernetes ServiceAccount that could not list namespaces stopped the Service, EndpointSlice and Ingress watchers at start-up, so nothing was served: a ServiceAccount limited to one namespace could not run. It is now a warning.
- `SOZUNE_PROVIDER_KUBERNETES_PUBLISH_SERVICE` set alone did not turn on the Kubernetes section of the configuration. `SOZUNE_DEBUG` now takes `yes` and `on`, like the other boolean variables.
- An HTTPRoute `requestRedirect` whose `statusCode` is unset redirects with `302`, the Gateway API default, when the CRD did not fill it in. A route dropped for redirecting on conditions Sōzu cannot route on now says so in its status, instead of blaming its filters.
- The Helm chart no longer grants `ingressclasses`, which nothing reads.
- `ratelimit.average=0` blocked each client for good after its first `burst` requests, and `ratelimit.burst=0` refused every request, without a word. Both now raise `W004`: the first disables the limit, the second falls back to `average`.
- A Docker, Podman or Swarm `endpoint` that was not a Unix socket was ignored for the local daemon's: a `tcp://` URL on the Podman provider reached Docker, without a word. `tcp://` and `http://` URLs now connect, and any other value stops Sōzune at start-up.
- An HTTP provider entrypoint with the `id` of another source's route replaced it, and triggered a reload on every poll. It is now ignored, with a warning.
- A config section that left out a key with a default got an empty value instead: `api: {enabled: true}` had the API listen on no address, `providers.docker` and `providers.podman` without `endpoint` no socket, and `providers.config_file` without `watch` did not reload the file. Such keys now take their documented default. See [Configuration](documentation/configuration/overview.md).
- A route with no backend answered `502` when it went through the middleware and `503` when it did not. It answers `503` both ways.
- Gateway API `backendRef` weights now follow the spec: a weight is the Service's share, so a Service running 3 pods no longer weighs 3 times its `weight`; an unset weight is `1`, not `100`, so it no longer outweighs an explicit `weight: 1` a hundredfold; and `weight: 0` sends no traffic. A rule whose backendRefs all weigh `0` answers `503` instead of being reported as `BackendNotFound`.
- A Gateway listener's `allowedRoutes` was ignored: a route from any namespace attached to any Gateway, a listener restricted to some route kinds took the others too, and an HTTPRoute attached through a listener of any protocol. `namespaces.from` (`Same` by default, `All`) and `kinds` now decide which routes a listener takes, for routing and for `attachedRoutes`. An HTTPRoute a Gateway refuses reports `Accepted=False` with `NotAllowedByListeners`, or `NoMatchingParent` when its `sectionName` / `port` names no listener, and a listener whose `kinds` lists a kind its protocol cannot carry reports `ResolvedRefs=False` with `InvalidRouteKinds`. An HTTPRoute now only attaches through `HTTP` and `HTTPS` listeners.
- An HTTPRoute hostname wider than its Gateway listener's (`*.example.com` on a `web.example.com` listener) was served for every host it matched. It is now narrowed to the listener's.
- Kubernetes Ingresses and Gateway API routes sent their traffic to the Service's `port` on the pods, instead of the port the pods listen on (`targetPort`): a Service whose two differ, a common setup, was unreachable through them. The pod port now comes from the Service's EndpointSlices, and an Ingress backend naming its Service port by name is served too.
- Deleting a GatewayClass made Sōzune forget every Gateway, of every class: their routes stopped being served until each Gateway was edited. Only that class's Gateways are dropped now.
- An HTTPRoute without `hostnames`, on a listener without one, served no host. It serves every host, after the routes naming theirs.
- A route that stopped going through the middleware (its rate limit, compression or other middleware setting removed) kept the middleware among its backends: part of its requests got `502` until Sōzune restarted.
- `backendTimeout` only bounded the wait for the response's headers, though the documentation said it covered the whole response: a backend streaming its body slowly ran past it. A timeout you set now covers the response body too, cut short past it. The default 30 seconds still only bound the headers.
- The circuit breaker counted a response by its status alone: one whose body then failed, or was cut short by a timeout, counted as a success. On a route with a timeout, it now hears of the outcome once the body has gone through.
- A Gateway API wildcard hostname (`*.example.com`) only served hosts one label deeper. It serves `a.b.example.com` too, as the spec says.
- A Gateway API backendRef that cannot be used — not a `Service`, a Service of another namespace no `ReferenceGrant` opens, a Service that does not exist — left its rule unserved, answering `404`, and the route reported `ResolvedRefs=False` with `BackendNotFound` whatever the cause. A rule left without backend now answers `500`, as the spec requires, and `ResolvedRefs` says why: `InvalidKind`, `RefNotPermitted` or `BackendNotFound`. It is reported on a parent that refuses the route too.
- An HTTPRoute none of whose hostnames a listener of its Gateway admits was reported `Accepted`. It is now `Accepted=False` with `NoMatchingListenerHostname`.
- An HTTPRoute rule declaring no `backendRefs` was not served: a redirect-only rule, the usual way to send a host elsewhere, never redirected. It now redirects, and a rule with neither backend nor redirect answers `500`, as the spec requires.
- An HTTPRoute `requestRedirect` with `statusCode: 302` dropped the route. It now answers a temporary redirect.
- An HTTPRoute `urlRewrite` with a `hostname` sent the backend two `Host` headers, which many servers refuse with `400` (Go's among them). The middleware now rewrites the `Host`, once.
- An HTTPRoute `urlRewrite` with `replacePrefixMatch` turned a request for the bare prefix into the replacement with a trailing slash (`/api` → `/v2/` instead of `/v2`), as the documentation already said it did not.
- An HTTPRoute `RegularExpression` path match was ignored: the rule served every path of its hosts. Such a route is now dropped with `Accepted=False reason=UnsupportedValue`, as Sōzu cannot match a regex against the path alone yet.
- An HTTPRoute header modifier's `add` replaced the header's existing value, as `set` does. It now adds its value next to it.
- A `ReferenceGrant` naming a Service in its `to` opened every Service of its namespace to the routes it trusts. It now opens that Service only. Two grants of the same namespace no longer take each other's authorisations away when one of them changes.
- A `ReferenceGrant` deleted while Sōzune's watcher was reconnecting kept authorising the cross-namespace backends it had opened. The list sent on reconnection now drops it.
- A Gateway API route deleted while Sōzune's watcher was reconnecting to the API server kept routing traffic: no deletion event comes for it, and the list sent on reconnection was not compared with the routes Sōzune held. It is now removed when that list does not include it.
- An unknown label (`W013`) is reported without its value: a misspelt label can carry a secret, and the diagnostic reaches the logs and the API.
- A route Sōzu refused during a reload that failed further on was recorded as applied, and never retried until it changed again. It is retried on the next reload, as when the reload succeeds.
- When a backend leaves a route (container stopped, scale down, rollout, route removed), its open connections are now closed after it is removed, so clients reconnect to a backend that is still there. They used to stay tied to it — a WebSocket or a TCP connection for as long as it lived. An HTTP request in flight finishes first. See [When a backend leaves](documentation/routing/load-balancing.md#when-a-backend-leaves).
- Health checks take unhealthy backends out of rotation. They used to only report them: an unhealthy backend kept its share of requests in Sōzu and the middleware. It now leaves its route until a probe succeeds again, and the connections Sōzu holds to it are closed. When every backend of a route is unhealthy, none is taken out, so a failing probe cannot empty a route. `GET /entrypoints` and `sozune route` tell whether each backend is in rotation (`in_rotation`), and so does the dashboard. See [Health checks](documentation/advanced/health-checks.md).

### TLS / ACME

- Failed ACME challenge cleanups are logged — a DNS-01 record or a TLS-ALPN-01 challenge certificate Sōzune fails to remove once the challenge is over is now reported with a warning naming the domain and the error. Such failures used to go unnoticed, leaving stale records at the DNS provider.
- Client certificates (mutual TLS) — `proxy.https.tls.client_auth` asks HTTPS clients for a certificate (`mode: optional` or `required`) and accepts only those chaining to its `ca_files`, with revocation checked against `crl_files`. Listener-wide; the backend is not told which certificate was presented. With `mode: required`, a `tls=true` route redirects its plain HTTP requests to HTTPS instead of serving them without a certificate. An unreadable CA or CRL, or an expired CRL, fails startup. `GET /config` and the dashboard show the mode and files. `sozune route`, `POST /routes/resolve` and the dashboard's route tester report an `https` request without a certificate as failing its handshake when one is `required` (`--client-cert`, `client_certificate`, or the tester's checkbox, for a client that presents one). See [Client certificates](documentation/tls/overview.md#client-certificates-mutual-tls).

## [0.15.0] - 2026-10-10

### Upgrade notes

See [UPGRADE.md](UPGRADE.md#upgrade-to-015) for what to change.

### TLS / ACME

- The `sozune.http.<svc>.acme.resolver` label is now read. It was documented but ignored (reported as an unknown label `W013`), so a route set up through labels could not choose its resolver: its certificate went through HTTP-01, and a wildcard could not be issued.
- A TLS route whose `acme.resolver` names a resolver that `acme.resolvers` does not declare now gets diagnostic `W029`, in `sozune validate`, `GET /diagnostics` and the dashboard. It used to show up only as failed certificate orders.
- A DNS-01 resolver that cannot be built — an env var not set, an unknown OVH `endpoint`, an invalid RFC 2136 field — is reported at startup and by `sozune doctor`. It used to surface only when a certificate was ordered through it, failing each order in turn.
- More DNS-01 providers — `desec`, `digitalocean`, `hetzner`, `infomaniak` and `porkbun`, plus `rfc2136` for a self-hosted authoritative server (BIND, Knot DNS, PowerDNS) through TSIG-signed dynamic updates. See [DNS-01 providers](documentation/tls/acme.md).
- The `endpoint` of an OVH DNS-01 resolver is now applied. It used to be ignored, so `ovh-ca` and `ovh-us` accounts were sent to the European API, which rejects their credentials. An unknown value now fails with an error listing `ovh-eu`, `ovh-ca` and `ovh-us`.
- Certificates from files — `proxy.https.tls.certificates` lists PEM certificate and key files issued outside Sōzune (certbot with a DNS plugin, a purchased certificate, an internal PKI). Each is served by SNI to the names it carries, without any route referencing it, and ACME neither orders nor loads from its cache a certificate for a hostname it covers. A file that cannot be read, a key that does not match or an expired certificate fails startup. The files are read once: restart after replacing them. `GET /certificates` and the dashboard list them with their expiry and flag a file replaced since startup; `sozune doctor` checks them and warns before they expire. See [Certificates from files](documentation/tls/overview.md#certificates-from-files).
- TLS-ALPN-01 challenge — a resolver with `challenge: tls-alpn-01` obtains certificates over the TLS handshake on 443, with neither port 80 (HTTP-01) nor DNS API credentials (DNS-01). Only when such a resolver is configured, sōzune fronts 443 with a gate that sends ACME validation handshakes to a local responder and everything else, undecrypted, to the HTTPS worker; the client IP is preserved. Without one, 443 is served exactly as before. See [TLS-ALPN-01](documentation/tls/acme.md#tls-alpn-01-no-port-80-no-dns-api).
- TLS versions and ciphers — `proxy.https.tls.min_version`, `max_version` and `ciphers` (rustls names) restrict what the HTTPS listener accepts, e.g. TLS 1.3 only. They apply to the whole listener, not per route: Sōzu sets them when it binds. An unknown version, an inverted range or a list with no recognised cipher fails startup. See [TLS versions and ciphers](documentation/tls/overview.md#tls-versions-and-ciphers).
- An ACME order that failed at startup (e.g. the challenge route not yet in place) is retried after its backoff (60s, then 5min, …) instead of waiting for the next 12-hour renewal pass.
- A certificate the HTTPS worker refused is sent again on the next pass. The file on disk used to be taken as proof it was served, so the hostname had no TLS until a restart.

### Routing

- TCP routing by SNI (TLS passthrough) — `sozune.tcp.<svc>.sni=<host>` routes TLS connections on one TCP listener to different backends by the server name in the ClientHello, without terminating TLS: the client completes its handshake with the backend. Exact names and one leading `*.` wildcard are accepted; anything else emits `W028`. A listener is either SNI-routed or catch-all, a Sōzu constraint. See [Route by SNI](documentation/routing/tcp.md#route-by-sni-tls-passthrough).
- Idle timeout on TCP listeners — `idle_timeout` on a `proxy.tcp` listener sets how many seconds a connection may stay silent in both directions before it is closed. Absent keeps Sōzu's defaults, which drop a connection after 30s without a byte either way: a query that runs longer, or a pooled connection at rest, was cut with no way to raise the limit. See [TCP routing docs](documentation/routing/tcp.md#idle-timeout).

### Middleware

- A custom header now replaces a header of the same name sent by the client or the backend, as documented. Both used to reach the other side, e.g. a backend's `Server` next to the one set by `headers.response.Server`. This applies to labels, the HTTP provider, the API and Gateway API `set` / `add`.
- WASM plugin execution policy — three operator-set fields on a plugin declaration in `config.yaml` control when it runs and how it fails. `skip_paths` (path globs like `*.js`, `*.css`, `/assets/*`) and `skip_methods` skip the plugin entirely for matching requests — no body buffering, no guest call — so an analytics plugin no longer buffers a multi-megabyte JS bundle on every hit just to ignore it. `fail_open` (default `true`) means a guest that errors lets the request continue to the backend untouched instead of returning `502`; set it `false` for a security plugin (WAF / bouncer) that must fail closed. Previously any guest error in the request phase returned `502`, so a plugin failing to reach its collector could take a site down. See [WASM plugins docs](documentation/middleware/wasm-plugins.md#execution-policy-skip_paths-skip_methods-fail_open).

### Kubernetes Gateway API

- HTTPRoute listener selection — a route's `parentRef` can now bind to a specific `Gateway` listener via `sectionName` (matched against a listener `name`) or `port`; a ref naming a listener the Gateway doesn't have is refused. A listener's `hostname` narrows which of a route's hostnames it serves (a listener on `*.example.com` drops hostnames outside that suffix, with wildcard matching). An unset `sectionName`/`port` still binds to the whole Gateway. Note: traffic is still served on the ports from `config.yaml`, not on each listener's own `port` — multi-port binding is a separate, planned change. See [HTTPRoute support](documentation/providers/kubernetes.md#gateway-api-httproute).
- HTTPRoute header / query / method matching — an `HTTPRoute` rule's `matches[]` can now constrain on `headers[]`, `queryParams[]`, and `method` in addition to `path`. Within a match they are ANDed (a request must satisfy every condition); across matches they are ORed. Header and query matches support `Exact` and presence-only; a `RegularExpression` header/query match is rejected with `ResolvedRefs=False reason=UnsupportedValue` rather than served too broadly. Reuses the same entrypoint model the label providers already populate for `matchHeaders`/`matchQuery`/method routing. See [HTTPRoute support](documentation/providers/kubernetes.md#gateway-api-httproute).
- Gateway & GatewayClass status reporting — sōzune now writes the standard conditions back onto the resources it owns: `Accepted` on a GatewayClass whose `controllerName` is `kemeter.io/sozune`, and `Accepted` + `Programmed` on every Gateway pointing at such a class. Visible via `kubectl get`/`describe`, so an operator can confirm a Gateway is being served without reading sōzune's logs. Resources owned by another controller are left untouched, per the Gateway API spec. Needs the `gateways/status` and `gatewayclasses/status` patch verbs in RBAC. See [Status conditions](documentation/providers/kubernetes.md#status-conditions).
- ReferenceGrant enforcement — cross-namespace `backendRefs` on an HTTPRoute now require a `ReferenceGrant` in the target namespace trusting the route's namespace, per the Gateway API spec. Without a grant the backend is dropped (logged, and reflected as `ResolvedRefs=False`) instead of being routed. Previously a cross-namespace ref was honoured unconditionally, which let any route author reach any Service cluster-wide. Same-namespace refs are unaffected. Needs the `referencegrants` read verb in RBAC. See [Cross-namespace backends](documentation/providers/kubernetes.md#cross-namespace-backends-referencegrant).
- TLSRoute — route TLS connections by SNI to Services without decrypting them, on a Gateway listener with `protocol: TLS` and `tls.mode: Passthrough`. See [TLSRoute](documentation/providers/kubernetes.md#gateway-api-tlsroute).
- TCPRoute — forward a whole TCP listener port to Services, with no SNI or TLS involved. See [TCPRoute](documentation/providers/kubernetes.md#gateway-api-tcproute).
- UDPRoute — forward a whole UDP listener port to Services, the datagram counterpart of TCPRoute. See [UDPRoute](documentation/providers/kubernetes.md#gateway-api-udproute).

### Distribution

- `edge` image — `ghcr.io/kemeter/sozune:edge` is rebuilt from `main` after every merge that passes CI, with an immutable `sha-<full commit hash>` tag alongside, to try a fix or feature before it is released. `latest` still only follows releases. `linux/amd64` only. See [Image tags](documentation/getting-started/installation.md#image-tags).

### API

- `POST /routes/resolve` — which route serves a request, and why, without sending it. Given a URL (plus method, headers and client address if they matter), it returns the route Sōzu picks, why each other route on the host loses (`shadowed` by a higher priority, `rejected` by its path, method or TLS setting, `refused` by Sōzu), what the route's middlewares decide (IP allow-list and match conditions are evaluated; rate limit, in-flight and forward auth are reported as applying), and the health of its backends. The answer comes from Sōzu's own router fed the frontends the workers hold, so it cannot drift from what the proxy does. Open to the `read-only` role. See [API docs](documentation/configuration/api.md#post-routesresolve).
- `GET /config` also returns the TCP and UDP listeners, the TLS options of the HTTPS listener and the Ring provider. Read-only users could already read it; the documentation said admin only.
- `GET /config` lists the env vars a DNS-01 resolver reads under the names the config gives them. It used to show made-up defaults such as `CLOUDFLARE_API_TOKEN (configurable)`, which these fields do not have.
- `GET /entrypoints` and `GET /entrypoints/{id}` list a route's collision warning (`W018`) next to the diagnostics its labels produced. The warning used to replace them, and two routes sharing an id could show each other's.
- An entrypoint lists in `candidates` the ids of the containers, tasks or services whose labels produced it. `GET /entrypoints` now returns the diagnostics of a route declared by labels or annotations, which it used to look up under the route id and never found. A container declaring several services shows each one's diagnostics on its own route; `W016` and `W017` now name the full label (`sozune.http.<svc>.httpsRedirect`) for that. `GET /diagnostics` lists a route's `W018` and `W029` under those candidates, and the Diagnostics page links them to the route.
- When two Docker containers declare the same service name with different hosts or paths, the second route is stored as `<protocol>_<service>_<container id>`. Its `id` is now that key too: it used to keep the first route's id, so `GET /entrypoints/{id}`, the route resolver and the dashboard links pointed at the first route.

### Dashboard

- Config page — the configuration the running instance loaded (HTTP, HTTPS, TCP and UDP listeners, TLS options, API, dashboard, ACME and its resolvers, providers), from `GET /config`, with secrets masked. The page was documented but missing.
- The diagnostics popover on the entrypoints list can be focused and closed with Escape.
- The sidebar shows the version of the running instance, from `GET /config`, instead of a hardcoded `v0.13.0`.
- The diagnostics badge in the sidebar updates after signing in; it used to wait for a page reload.
- Route tester page — which route serves a URL and why, with the shadowed, rejected and refused routes, the middleware decisions and the backends' health, from `POST /routes/resolve`. Each entrypoint's page links to it pre-filled. See [Dashboard](documentation/configuration/dashboard.md#pages).

### CLI

- `sozune route <url>` — which route of the running instance serves a request, and why the others do not, rendered as a tree: the route, the routes it shadows or that are refused, the middleware decisions and the backends' health. Takes the method (`-X`), headers (`-H`) and client address (`--client-ip`), and exits `0` when a route serves the request, `1` when it is not served, `2` when the question could not be answered, with or without `--json`, so it can gate a deploy script. Asks the API (`POST /routes/resolve`). See [Debugging](documentation/advanced/debugging.md#which-route-serves-a-request).
- CLI subcommands (`route`, `doctor`, `validate`, `explain`) write their logs to stderr, leaving stdout to their result: `sozune route --json` stays a single JSON document even with tracing enabled. `sozune serve` still logs to stdout.
- `sozune doctor` can be run against a live instance — when the API answers `/health` as sozune, the bind checks are skipped instead of reporting every port as held by "another process". `GET /health` now returns `"service": "sozune"` next to `status`, so another service answering on the API port is not mistaken for a running instance.
- `sozune doctor` checks everything sozune binds — UDP listeners, the ACME challenge and TLS-ALPN-01 ports, and the metrics listener are probed, and two listeners sharing a port are reported (each probed fine on its own, then the second failed at startup). Kubernetes, Consul and Ring providers are now checked. The middleware port is probed on loopback, where it actually binds, and IPv6 API/dashboard addresses no longer fail to parse.
- `sozune doctor` no longer creates a missing ACME `certs_dir`; it reports whether sozune will be able to create it. The privileged-ports warning no longer shows for non-root users whose binds already passed.
- `sozune explain` examples for `W003`, `W005` and `W006` used label names the parser does not know (`backend_timeout`, `redirect.policy`, `redirect.scheme`), so copying the fix yielded a `W013`. `E004`, `I002` and `W017` described the wrong cause or effect. Every example is now checked against the label catalog.
- `sozune validate` counts a candidate as degraded when a lint across candidates warns about it (`W018` route collision, `W029` unknown ACME resolver). It used to show it as routed, with a success mark next to the warning.

### Security

- Two routes on one hostname with different paths (e.g. `/api` and `/`) shared the middleware stack of whichever was stored last, so a rate limit, IP allow-list or forward auth on the other route could be skipped. Each request now runs the middleware of the route it matched: exact paths first, then the longest prefix, regex paths as declared.
- The rate limiter keyed clients on `X-Forwarded-For` whatever sent it. It now trusts the header only from a trusted proxy, like the IP allow-list, and its per-client map is bounded.
- Middlewares that act on the client address (`ipAllowList`, `matchClientIP`, `rateLimit`) saw every client as `127.0.0.1`, the address Sōzu reaches them from. An allow-list naming `127.0.0.1` let every client in, any other allow-list refused them all, and all clients of a route shared one rate-limit bucket. They now see the address that connected to Sōzune, with `trusted_proxies` applied as documented.
- `GET /config` returned the HTTP provider URL as configured, credentials included. Its user name, password and query string are now masked.

### Reliability

- The Ring provider found no backend with Ring 0.10.0 or later: Ring only returns the address of its instances when asked for them, and Sōzune did not ask, so every Ring route was discovered without a reachable instance. Sōzune now requests them.
- A task that fails, such as an HTTPS worker that cannot build its listener, now logs the cause of the failure (an unreadable file, no usable cipher, …) and not only its last step, e.g. `Failed at adding the HTTPS listener`.
- A route whose `backendTimeout` is `0` or longer than `proxy.timeouts.backend_idle` or `client_idle` now gets diagnostic `W030`, in `sozune validate`, `GET /diagnostics`, `GET /entrypoints` and the dashboard: the listener cuts a request left waiting that long first, whatever the route sets.
- Listener timeouts — `proxy.timeouts` sets how long the HTTP and HTTPS listeners let a client (`client_idle`, 60s by default) or a backend (`backend_idle`, 30s) stay silent, how long connecting to a backend may take (`backend_connect`, 3s) and how long a client may take to send its request (`request`, 10s). They were fixed at Sōzu's defaults, so any response that kept the backend silent for 30s was cut with a `504`, whatever the route's `backendTimeout`: long-polling and quiet SSE streams could not be served. `GET /config` and the dashboard show the values in effect. See [Proxy](documentation/configuration/overview.md#proxy) and [Long-polling](documentation/advanced/long-polling.md).
- A frontend, TCP/UDP route, or whole set of backends that Sōzu refused (typically during a rolling deploy, while the old and new containers claim the same hostname) was recorded as applied and never retried, leaving the hostname without a route until a restart. It is now retried on the next reload.
- An exact path refused every request carrying a query: Sōzu compares the path rule against the path with its query, so `/login` did not match `/login?next=/`. Exact paths now match with or without a query.
- `stripPrefix`, `addPrefix` and Gateway API `urlRewrite` on a path prefix did not match a query right after the prefix (`/api?x=1`), for the same reason. The query is now matched and passed on to the backend, including by `ReplaceFullPath`, which used to drop it.
- `matchQuery` compared the raw query string, so a client sending `version=%32` did not match `version:2`. Keys and values are now percent-decoded before the comparison.
- A route with a path prefix that goes through the middleware could answer `502` for a request like `/apidocs` under `/api`: Sōzu matched the prefix byte for byte, the middleware by segment, and found no route. Both now match by segment.
- A wildcard (`*.example.com`) or regex hostname whose route goes through the middleware (rate limit, forward auth, compression, …) answered `502`: the middleware looked the route up by the literal host the request was sent to and never found the pattern. It now resolves patterns the way Sōzu does.
- A route added or changed while sozune was running was matched after every route already in place, whatever its priority. Redeploying the container of an `/api` route with priority 10 could hand its traffic to a `/` route with priority 0 on the same host until sozune restarted. Priority now holds across reloads.
- A reload stopped by one invalid backend address no longer marks the routes it never reached as applied; they are retried on the next reload.
- Scaling a service down could leave the removed container in the load-balancing set: backends were removed under a different id than the one they were added with.
- A stopping Docker container only removes the backends it contributed. It used to remove every backend sharing its address, including those of other providers and of other host-network containers.
- Concurrent `PUT` and `DELETE` on the same entrypoint could crash the API handler and leave config management answering errors until a restart.
- A hostname with an empty label (`.example.com`, `example..com`, a trailing `.`) crashed every Sōzu worker at once. It is now refused, with `E002` from labels and `400` from the API.
- Entrypoints that only redirect (`permanent`, `unauthorized`) no longer register a backend that the health checker probes and reports unhealthy forever.
- Sōzu upgraded to 2.2.1, with WebSocket fixes, stricter HTTP/1 `Transfer-Encoding` framing, and workers that reject a malformed hostname instead of crashing. Certificates and private keys are redacted from Sōzu's debug logs.

## [0.14.0] - 2026-07-04

### TLS / ACME

- DNS-01 challenge support via named resolvers — declare `acme.resolvers` with `challenge: dns-01` and a provider (Cloudflare, OVH, Gandi, Scaleway), then point an entrypoint at it with `acme.resolver: <name>`. Provider credentials are read from environment variables, never inlined in YAML. DNS-01 solving is delegated to [cheti](https://github.com/kemeter/cheti).
- Wildcard certificates — `*.example.com` can now be issued through a DNS-01 resolver. Attempting a wildcard on an HTTP-01 resolver fails loudly. Wildcard certs are stored under `_wildcard_.example.com/` on disk.
- Resolver-managed `domains` — a DNS-01 resolver can list `domains` (e.g. `*.example.com`) it provisions on its own, with no placeholder entrypoint. Sōzu serves the cert by SNI for every matching subdomain, so apps keep their exact-host routes and a busy domain no longer needs a per-host ACME order. Composes with the per-entrypoint `acme.resolver` binding; the resolver binding wins if a hostname is claimed by both.
- Per-resolver `ca_server` — a resolver can pin its own ACME directory URL, overriding the global staging/prod default, so a staging and a production resolver can coexist (also accepts a non-Let's-Encrypt ACME directory). Each distinct CA keeps its own account file on disk (derived from the directory URL), so switching or mixing CAs never reuses another server's account.
- Entrypoints with `tls: true` but no `acme.resolver` keep the existing HTTP-01 behaviour on `challenge_port` — no migration needed.
- ACME account persistence and certificate renewal checks now use cheti (`FileAccountStore`, `needs_renewal`), replacing the in-tree X.509 parser. On Let's Encrypt's production server, the account saved in `certs_dir/account_credentials.json` by earlier releases was no longer read, and a new one was registered: fixed in the next release.
- `GET /certificates` endpoint — inspect every certificate Sōzune manages (domains, issuer, validity window, renewal state) over the REST API. Renewal is now driven by a lifetime ratio: a cert is renewed once it has consumed a fixed fraction of its validity, rather than a fixed day threshold, so short- and long-lived certs are handled uniformly. See [API docs](documentation/configuration/api.md).
- HTTP/2 listener tuning — `proxy.https.http2.alpn_protocols` and `http2.disable_http11` let you control ALPN on the TLS listener (force HTTP/1.1-only, or h2-only). Both default to unset, keeping the existing behaviour (ALPN `["h2", "http/1.1"]`, HTTP/2 negotiated by default).

### Routing

- Backend weight — a backend can now declare a load-balancing weight via `sozune.http.<svc>.weight` (also available for TCP/UDP services). The weight is a relative share of traffic among a service's backends and is honoured by the weight-aware `random` balancer (`round_robin` and the load-based algorithms ignore it). A weight of `0` keeps the backend wired but excludes it from selection; a negative or non-integer value emits `W027` and the backend keeps its default weight.
- `addPrefix` middleware — prepend a fixed path prefix to incoming requests before forwarding to the backend. Counterpart of `stripPrefix`, useful for serving a sub-path of an existing app under a dedicated subdomain (e.g. `expats.example.com` → backend receives `/foo`). Available via Docker/Swarm/Podman/Nomad labels (`sozune.http.<svc>.addPrefix=/foo`), the HTTP provider, the YAML config file, and the REST API.
- UDP load balancing — UDP listeners now load-balance datagrams across backends with flow affinity: datagrams from the same source IP form a virtual flow pinned to one backend. Two flow-affine algorithms are available, set per service via `sozune.udp.<svc>.loadBalancer`: `hrw` (Highest-Random-Weight / rendezvous hashing, stable under backend churn, recommended) and `maglev` (consistent hashing with O(1) lookup, for large backend sets). `round_robin`, `random`, `power_of_two`, and `least_connections` are also accepted. Requesting `hrw`/`maglev` on an HTTP or TCP service emits `W022` and falls back to round-robin. See [UDP routing docs](documentation/routing/udp.md#load-balancing).
- Load-balancing algorithm selection — pick how an HTTP service spreads traffic across its backends with `sozune.http.<svc>.loadBalancer`: `round_robin` (default), `least_connections`, `power_of_two`, or `random`. Applies per service and composes with backend weights (weight-aware `random`). See [Load balancing docs](documentation/routing/load-balancing.md).
- Source-IP allow-list on TCP listeners — restrict which source IPs may connect to a TCP listener with `ip_allow_list` (CIDRs or bare IPs), checked at `accept()` on the public port. Empty (default) allows all. See [TCP routing docs](documentation/routing/tcp.md#source-ip-allow-list).
- Per-source connection-rate anti-flood on TCP listeners — cap how fast a single source IP may open new connections with `rate_limit` (`max_conns` per `per_seconds`) on a `proxy.tcp` listener; excess connections are dropped before `accept()`. See [TCP routing docs](documentation/routing/tcp.md#anti-flood-per-source-connection-rate).
- Header & query matching — scope a route to requests carrying specific headers or query parameters, on top of host/path. `sozune.http.<svc>.matchHeaders=<key>:<value>,…` and `matchQuery=<key>:<value>,…`; every listed condition must hold, and a bare key (no `:`) matches on presence alone. A non-matching request gets `404` (the route simply doesn't apply). See [Header & query matching docs](documentation/routing/header-query-matching.md).
- Client-IP matching — scope a route to specific client IPs or CIDRs with `sozune.http.<svc>.matchClientIP=<ip-or-cidr>,…`. Unlike the IP allow-list middleware (a `403` access filter), this is a routing matcher: a client outside the list gets `404`, as if the route didn't exist. See [Client-IP matching docs](documentation/routing/client-ip-matching.md).

### Middleware

- Custom error pages — serve a custom body when Sōzune returns `404`, `503` or any of the 12 statuses Sōzu can template (`301, 400, 401, 404, 408, 413, 421, 429, 502, 503, 504, 507`). Two scopes compose: listener-level defaults (`proxy.http.error_pages` / `proxy.https.error_pages`) and entrypoint-level overrides (`entrypoints[*].error_pages`). Three value shapes are accepted — inline body (wrapped into a valid HTTP/1.1 response on your behalf), full HTTP/1.1 response (passed through), or `file://path` (loaded from disk). Available via Docker/Swarm/Podman/Nomad labels (`sozune.http.<svc>.errorPages.<code>=<body>`, inline only — `file://` is refused from provider labels for security), the HTTP provider, the YAML config file, and the REST API. See [Error pages docs](documentation/middleware/error-pages.md).
- `forwardAuth` — delegate authentication to an external service (e.g. Authelia, Authentik). The proxy issues a sub-request to the auth service before each protected request and forwards selected response headers (`Remote-User`, `Remote-Email`, `Remote-Groups`) to the backend. Supports `address`, `responseHeaders` (comma-separated), and `trustForwardHeader`. See [Forward auth docs](documentation/middleware/forward-auth.md).
- IP allow-list — per-route access filter: requests from a client IP not in the list are rejected with `403 Forbidden` before reaching auth, rate-limit, or the backend. `sozune.http.<svc>.ipAllowList=<ip-or-cidr>,…` (IPs auto-promoted to `/32`/`/128`), with secure `X-Forwarded-For` handling. Empty disables it. See [IP allow-list docs](documentation/middleware/ip-allow-list.md).
- `inFlightReq` — cap the number of concurrent in-flight requests per client IP on a route; excess requests get `503`. Available via Docker/Swarm/Podman/Nomad labels (`sozune.http.<svc>.inFlightReq=N`), the HTTP provider, the YAML config file, and the REST API. See [In-flight request docs](documentation/middleware/in-flight-req.md).
- Circuit breaker — stop forwarding to a backend whose recent failure rate crosses a threshold: the breaker opens, answers `503` immediately for a cooldown, then probes once and closes when healthy. Per route, configured with `circuitBreaker.threshold` (default `0.5`), `circuitBreaker.minRequests` (default `20`), and `circuitBreaker.cooldown` seconds (default `10`); `5xx` and connection errors count as failures, `4xx` does not. Available via Docker/Swarm/Podman/Nomad labels, the HTTP provider, the YAML config file, and the REST API. See [Circuit breaker docs](documentation/middleware/circuit-breaker.md).
- Retry on backend failure — retry a request when forwarding fails before any response (connection refused/reset, or backend timeout). `sozune.http.<svc>.retry.attempts` is the total number of tries (`3` = up to two retries); responses that arrive — even `5xx` — are never retried, so non-idempotent side effects aren't replayed. Available via Docker/Swarm/Podman/Nomad labels, the HTTP provider, the YAML config file, and the REST API. See [Retry docs](documentation/middleware/retry.md).
- WASM plugins — run a [http-wasm](https://http-wasm.io/) guest as request/response middleware. Declare a plugin in `config.yaml` (`plugins.<name>.path` + opaque `config`) and attach it per route with `sozune.http.<svc>.plugins=<name>` (comma-separated, ordered). Plugins can short-circuit a request (e.g. a `403`) or rewrite headers, and run after native middlewares but before compression. Each invocation is bounded by a wall-clock timeout and a memory limit. See [WASM plugins docs](documentation/middleware/wasm-plugins.md).
- WASM plugin outbound HTTP — guests may opt into two non-standard host extensions, `http_fetch` (blocking, for in-path decisions like a CrowdSec LAPI lookup) and `http_send` (fire-and-forget, for analytics beacons), restricted to an operator-declared `allowed_hosts`. Targets pointing at internal IP literals (loopback, RFC 1918 / unique-local, link-local incl. the `169.254.169.254` metadata endpoint) are refused unless the operator explicitly lists an internal target — a tenant can never widen the allow-list (anti-SSRF). See [Outbound HTTP](documentation/middleware/wasm-plugins.md#outbound-http-allowed_hosts).
- Per-route WASM plugin config — override a plugin's global config per entrypoint with `sozune.http.<svc>.plugins.<name>.<key>=<value>` labels (dotted keys nest; JSON-typed values keep their type), merged over the global default before the guest reads it. So the same plugin can run with different settings per app. Plugin-config values are redacted (`***`) in `GET /entrypoints`; malformed or L4-placed plugin labels are surfaced with a `W026` diagnostic. See [Per-route config](documentation/middleware/wasm-plugins.md#per-route-config).

### Docker provider

- HEALTHCHECK gating — when a container declares a Docker `HEALTHCHECK`, sōzune now treats it as a readiness probe and gates routing on `State.Health.Status`: `starting`/`unhealthy` containers are kept out of the backend pool, `healthy` ones routed, and transitions are tracked via `health_status: healthy`/`unhealthy` Docker events. No opt-out: containers without a HEALTHCHECK keep the old "route as soon as running" behaviour. See [Docker provider docs](documentation/providers/docker.md#readiness--docker-healthcheck).

### HTTP provider

- Optional auth header on outgoing fetches — `providers.http.auth_header` and `auth_value` send an arbitrary header (typically `Authorization: Bearer <token>`) with every poll. Useful when the upstream config service sits behind its own auth layer.

### Health checks

- Active HTTP health checks — probe each backend with a real HTTP request and gate routing on the result, configured per service with `sozune.http.<svc>.healthCheck.path`, `.status` (expected code), and `.timeout`. Unhealthy backends are pulled out of the pool and restored when they recover. See [Health checks docs](documentation/advanced/health-checks.md).
- Health-check failure reason surfaced — when a backend is marked unhealthy, the reason (timeout, wrong status, connection error) is now exposed in the REST API and the dashboard, so an operator can tell *why* a backend dropped out instead of just seeing it gone.

### Observability

- Prometheus `/metrics` endpoint — exposes Sōzune metrics in Prometheus text format, including Sōzu proxy series bridged from `QueryMetrics` (`sozune_proxy_*`), a middleware request-latency histogram, and per-HTTP-status-class response counters. Content negotiation: send `Accept: application/json` for a JSON rendering instead of the Prometheus text format. A ready-to-use Grafana + Prometheus stack ships under `tests/observability/`. See [Observability docs](documentation/advanced/observability.md).
- Dedicated `/metrics` listener — scrape Prometheus metrics without enabling (or exposing) the admin API. Enable with `metrics.enabled: true` (or `SOZUNE_METRICS_ENABLED=true`); binds `127.0.0.1:3039` by default (`metrics.listen_address` / `SOZUNE_METRICS_LISTEN_ADDRESS`). Off by default. When the API is also enabled, `/metrics` keeps being served there too, unchanged. See [Observability docs](documentation/advanced/observability.md#the-metrics-endpoint).
- Distributed tracing (OpenTelemetry) — emit one span per proxied request and export it over OTLP/gRPC to a collector (Jaeger, Grafana Tempo, Zipkin via OTel). Enable with `tracing.enabled`, `tracing.endpoint` naming the collector; `tracing.service_name` and `tracing.sampler` (`parent_based_always_on` default, plus `always_on`/`always_off`/`ratio:<0..1>`) tune it. W3C `traceparent` is honoured inbound and injected toward the backend, and each access-log line carries the `trace_id`. Disabled by default — zero overhead when off. See [Distributed tracing docs](documentation/advanced/observability.md#distributed-tracing-opentelemetry).
- JSON log format — set `log.format: json` to emit every log line (including the per-request access log) as one structured JSON object per line, no regex parsing needed downstream; defaults to human-readable `text`. Access-log events carry `client_ip`, `method`, `host`, `path`, `status`, `duration_ms`, `phase`, and `trace_id`. See [Access logs docs](documentation/advanced/access-logs.md).

### Dashboard

- Dashboard overhaul — a new overview page summarising entrypoints, backends, and diagnostics at a glance, plus drill-down filters on the entrypoints and diagnostics views to go from the summary to a single route. See [Dashboard docs](documentation/configuration/dashboard.md).
- `GET /config` endpoint — a read-only view of the effective running configuration, with secrets masked, so you can confirm what Sōzune actually loaded (env overrides, provider merges) without exposing credentials.

### Providers

- Ring provider — discover entrypoints from a [Ring](https://github.com/kemeter/ring) cluster (a lightweight container / microVM orchestrator). Enable with `providers.ring` (`endpoint`, optional `token`, `poll_interval`, `expose_by_default`); Sōzune polls Ring's `GET /deployments` HTTP API, turns each deployment's `sozune.*` labels into routes, and fans a multi-replica deployment out to one backend per running instance. Discovery is interval-based and only triggers a reload when the Ring-sourced view changes. See [Ring provider docs](documentation/providers/ring.md).
- Consul Catalog provider — discover services from a [Consul](https://www.consul.io/) catalog. Enable with `providers.consul` (`endpoint`, optional `token`, `datacenter`, `poll_interval`); Sōzune maps service tags to `sozune.*` labels, filters to healthy instances, and uses Consul blocking queries so changes are picked up promptly. See [Consul provider docs](documentation/providers/consul.md).

### Fixes

- Environment variable overrides (e.g. `SOZUNE_HTTP_PORT`) now apply when `config.yaml` is absent, instead of silently using defaults.
- Docker provider: `send_to_worker` now returns an error on Sōzu worker ack timeout instead of `Ok(())`, so configuration desync becomes visible in the logs.
- Proxy backend addresses: IPv6 (bracketed or bare literal) is now supported in addition to IPv4. Previously IPv6 backends were dropped with a `bail!`.
- WASM plugin routes no longer silently truncate large bodies. A request or response body over the 1 MiB guest-buffer limit is now streamed through to the backend / client untouched (the guest just doesn't see it), instead of being dropped to an empty body. Works for both `Content-Length` and chunked transfers, since the decision is made from bytes actually read.

### Kubernetes Gateway API

- HTTPRoute support — Sōzune watches `gateway.networking.k8s.io/v1` `GatewayClass`, `Gateway`, and `HTTPRoute` resources alongside Ingress when the Kubernetes provider is enabled and the CRDs are installed. Hostnames, `PathPrefix`/`Exact` path matches (multiple per rule, OR'd), multiple backendRefs (with weights), cross-namespace backends, and live apply/delete are wired in.
- Multi-controller scoping via `controllerName: kemeter.io/sozune` — sōzune only serves routes whose `parentRefs → Gateway → GatewayClass` chain ends at a class it owns, so it coexists with Traefik, Envoy Gateway, NGINX Gateway, and friends without hijacking their routes.
- Service backendRefs are resolved to ready pod IPs through the existing EndpointSlice cache; Sōzu requires `IpAddr` backends, so routes targeting a Service with no ready endpoints retry every 2 seconds until pods come up. Routes also re-resolve the moment a matching Gateway appears or disappears.
- HTTPRoute `requestRedirect` filter — mapped onto Sōzu's native frontend redirect (scheme, hostname, port, full-path replacement). `302` and `replacePrefixMatch` forms remain dropped with `Accepted=False reason=UnsupportedValue`.
- HTTPRoute `requestHeaderModifier` / `responseHeaderModifier` filters — set and remove request/response headers via Gateway API filters, mapped onto Sōzu's native frontend header edits. `add` is applied as `set` (Sōzu has no frontend append-without-replace) and logged.
- HTTPRoute `urlRewrite` filter — transparent path and hostname rewriting via `ReplaceFullPath`, `ReplacePrefixMatch` (suffix preserved) and `hostname`, mapped onto Sōzu's native frontend rewrite (no redirect). `requestMirror` and `extensionRef` remain unsupported; combining `urlRewrite` with `requestRedirect` on one rule is rejected.
- Status conditions — sōzune writes the standard `Accepted` and `ResolvedRefs` conditions to `status.parents[]` for every parentRef it owns, so users see `Accepted=True` / `ResolvedRefs=BackendNotFound` / `Accepted=False reason=UnsupportedValue` directly in `kubectl describe httproute`. Other controllers' entries are preserved untouched. Requires the new `httproutes/status` `update;patch` RBAC.
- Listener-driven port binding, `parentRef.sectionName`/`port`, the `requestMirror`/`extensionRef` HTTPRoute filters, and GRPCRoute/TCPRoute are not yet implemented — see [Kubernetes provider docs](documentation/providers/kubernetes.md#gateway-api-httproute) for the full support matrix.

### CLI

- `sozune explain` now covers every diagnostic code. The new `W027` (invalid backend weight) plus the previously undocumented `W019`–`W025` (forwardAuth, error pages, healthCheck, loadBalancer, retry, circuitBreaker, inFlightReq) now resolve instead of reporting an unknown code.

## [0.13.0] - 2026-05-04

UX overhaul. Diagnostics become a first-class surface — visible in the CLI, the API, and the dashboard — and the dashboard gains the filters and drill-down to make them actionable.

### CLI

- `sozune explain <CODE>` — detailed cause / effect / fix / example for every diagnostic code (E001-E005, W001-W018, I001-I002).
- `sozune doctor [--offline]` — environment health-check: config readability, port bindability, provider sockets, ACME directory writability, privileges (CAP_NET_BIND_SERVICE detection).

### Routing

- Method-based routing via `sozune.http.<svc>.methods=GET,POST,...` (case-insensitive, dedup, one Sōzu frontend per method).

### Diagnostics

New diagnostic codes surfaced by `sozune validate`:

- `W014` invalid HTTP method in `methods=...`
- `W015` ACME enabled but no entrypoint declares `tls=true`
- `W016` `httpsRedirect=true` without `tls=true`
- `W017` `rate_limit.burst < average` (burst window disabled)
- `W018` route collision: same `(host, path)` declared by multiple candidates

### API

- New `GET /config` endpoint — admin-only read-only snapshot of the running configuration (listener ports, ACME settings, providers, dashboard and API listeners), with secrets omitted (the API user list and provider tokens are never serialized).
- New `GET /providers` endpoint returning the configured providers with their enabled state and live entrypoint counts.
- New `GET /diagnostics` endpoint returning a snapshot grouped per candidate, plus a top-level `global` array for cross-cutting lints (e.g. `W015`).
- `GET /entrypoints` and `GET /entrypoints/{id}` payloads gain a `diagnostics` field, populated from a runtime store the providers write to as they parse labels.
- `W018` collisions are computed on the fly against live storage; `W015` is recomputed from `acme.enabled` and the live TLS entrypoints.
- Diagnostics serialize their severity (derived from the code prefix) so clients don't have to know the convention.
- 15 new tests covering the endpoint, the per-entrypoint field, severity derivation, and the runtime collision/global lints.

### Dashboard

- Per-entrypoint diagnostic badges (`⚠ N` / `✗ N`) on the entrypoints list, with a styled popover (replaces the native tooltip) and click-outside dismiss.
- New `/diagnostics` page in the sidebar with a warning icon and a live count badge that polls the API.
- "Diagnostics" stat-card on the entrypoints page (errors + warnings).
- Detail page (`/entrypoints/{id}`) shows a Diagnostics section when the entrypoint has any.
- Banner above the entrypoints table for global diagnostics (`W015` etc.).
- New filters on the entrypoints page: source / TLS / health / diagnostics, with a result counter and a one-click reset.
- New filters on the diagnostics page: free-text search, code dropdown.
- Drill-down: each candidate group on `/diagnostics` lists the affected entrypoints as clickable chips that link to the detail page.

### Runtime errors

- HTTP error responses in the middleware reverse-proxy now carry an `X-Sozune-Diagnostic` header on every 4xx/5xx (no more empty 502/504 bodies). Helpers cover `backend-unreachable`, `backend-timeout`, `forwarding-failed`, `internal-error`, `bad-request`, `rate-limited`, in addition to the existing `no-route-for-host` / `no-healthy-backend`.

### Logs

- Default log filter silences `sozu_lib`, `sozu_command_lib`, `mio`, `h2`, `kube`, `tower`, `hyper_util`. Override via `RUST_LOG`.
- 47 internal-jargon log messages reformulated into user-facing language (no more `Storage lock poisoned`, `Failed to send reload signal`, `Challenge state lock poisoned`, …).
- Reformulated `E001` and `E004` parser messages from "candidate is …" jargon to user-facing wording (`workload`, actionable hints).

### Config errors

- YAML parse failures report the file path and `line:column`.
- Provider errors in `validate` include actionable hints (Docker socket perms, Podman API socket, Nomad endpoint).
- ACME warning suggests setting `acme.email` instead of just stating it is missing.

### Docker provider

- Detect service-name collisions instead of merging silently. When two unrelated containers share a `sozune.<protocol>.<service-name>` segment but expose different hostnames or paths, the second one is now stored under a disambiguated key (`<key>_<short-container-id>`) instead of being absorbed into the first cluster. A loud warning explains how to silence it (rename the service-name segment).
- New e2e suite covering the collision case end-to-end.

## [0.12.0] - 2026-05-03

Multi-orchestrator release. New providers (Podman, Swarm, Nomad, Kubernetes), TCP entrypoints, brotli/zstd compression, dashboard health surface.

### Providers

- **Podman provider**: Docker-API-compatible socket (delegates to the Docker provider internals).
- **Swarm provider**: config block, full implementation with VIP discovery and event stream, wired into the provider factory, manager verification at startup, e2e suite, documentation.
- **Nomad provider**: blocking-query discovery, services API polling, tag→label mapping, port synthesis.
- **Kubernetes provider**: scaffold, cluster connect on startup, Service discovery via annotations and watch stream, EndpointSlice ready-pod IP resolution, Ingress routing with class filtering, per-slice attribution to drop stale endpoints on shrink, run as in-cluster Pod with `hostNetwork` for e2e (4/4 passing), Ingress e2e suite scaffold.
- Provider factory spawns the Docker provider so other providers can start in parallel.

### Routing & backends

- TCP entrypoints: listener config block, label parsing, Sōzu TCP worker wiring, e2e suite, documentation.
- Per-backend port and weight on `Backend` (replaces `config.port` and `backend_weights`); dashboard adapted accordingly.
- Skip unchanged entrypoints when applying Sōzu routing config (avoid noisy reloads).
- Diff full `Entrypoint` on reload to flush stale middleware state.

### Compression

- Brotli response compression (opt-in via `compress` label).
- Zstd response compression.

### CLI

- `--config` flag overrides `CONFIG_PATH` env var.

### Dashboard

- Surface unhealthy backends.
- Hero subtitle and taglines updated to mention Swarm, Kubernetes and Nomad.
- Dashboard entrypoints screenshot in README and docs index.
- Dashboard deps upgraded: vite 8, plugin-svelte 7, typescript 6 (CVE-2026-39365).

### Reliability

- Reload signals are debounced to coalesce container start bursts.
- HTTP provider avoids write-lock contention on unchanged polls.
- Filter config-file watcher events to the watched file only.
- Signal reload after the initial config-file load.
- E2E suites wait for all routes to be live simultaneously before running.
- Tightened e2e suites: real backend timeout, SSE octal fix.
- New SSE e2e suite + documented SSE pattern through Sozune.
- New API tests for payload validation, backend serialization, source guards.

### Defaults

- Restored production defaults: HTTP `:80`, HTTPS `:443`, dashboard `:3038`.

### Vendor

- Sōzu pinned to `282bb93` (TLS chain dedup, 302/308 redirects, 30 commits upstream).
- Earlier in the cycle: bumped Sōzu to `41b69cc` and upgraded other Rust dependencies; clippy fixes across the codebase.

### Repo

- `.dockerignore` skips `target/`, `node_modules`, dev junk (Docker build context: 8.8 GB → 439 MB).
- Documentation regrouped under `/providers` with a pinned sidebar order.

## [0.11.0] - 2026-04-29

### CLI

- New `sozune` CLI based on `clap` with `serve` and `validate` subcommands.
- `sozune validate` parses the configuration and renders a tree of entrypoints, routes, backends, and middlewares — without starting the proxy.

### Dashboard

- Read-only SvelteKit dashboard embedded via `rust-embed`, served on its own port.
- Login page with Basic auth flow against the API.
- Sidebar with a Documentation link.
- Configuration documentation page.
- Biome lint/format, mobile responsive layout.

### API

- Bearer token replaced by **Basic auth + named users + roles**.
- CORS support via `cors_origins` config; default policy allows any origin.
- `GET /entrypoints` now returns an array instead of a map.

### Native middleware migration

The `headers`, `auth`, and `strip_prefix` middlewares no longer pass through the internal Axum proxy — they are configured directly on the Sozu cluster/frontend, removing one network hop.

- **Headers**: `RequestHttpFrontend.headers` (request-side) replaces `headers::inject_headers`. Empty header value performs a delete.
- **Basic auth**: `Cluster.authorized_hashes` + `RequestHttpFrontend.required_auth` replace the Axum `auth::check_basic_auth` chain.
- **Strip prefix**: `RequestHttpFrontend.rewrite_path` replaces `strip_prefix::strip`. `Prefix` paths use `$PATH[1]`, `Exact` paths use `/`. `Regex` paths are not auto-converted.
- `needs_middleware()` no longer returns `true` for entrypoints that only use these three; they bypass the middleware proxy entirely.

### Header direction & deletion

The `headers.*` Docker label gains support for response-side and bidirectional edits, plus deletion via empty value:

- `headers.<name>=<value>` — request-side (default, unchanged)
- `headers.response.<name>=<value>` — response-side
- `headers.both.<name>=<value>` — both directions
- `headers.<name>=` (empty value) — deletes the header

### Redirect & auth knobs

New `EntrypointConfig` fields, parsed from Docker labels and passed through to Sozu:

- `httpsRedirectPort` → `Cluster.https_redirect_port` (override the port used in `Location` headers when `httpsRedirect=true`)
- `redirect` → `RequestHttpFrontend.redirect` (`forward` | `permanent` | `unauthorized`)
- `redirectScheme` → `RequestHttpFrontend.redirect_scheme` (`use_same` | `use_http` | `use_https`)
- `redirectTemplate` → `RequestHttpFrontend.redirect_template` (template with `%REDIRECT_LOCATION` / `%STATUS_CODE`)
- `wwwAuthenticate` → `Cluster.www_authenticate` (realm in the 401 `WWW-Authenticate` header)

### Routing & providers

- Regex-based path matching (`PathRuleKind` aligned with Sōzu proto).
- New HTTP provider: poll entrypoints from a remote URL (JSON only).

### Middleware

- Gzip response compression for compressible content types, opt-in via `compress` label.

### Labels module

- New `labels` module with a shared parser orchestrating per-field helpers (port, priority, backend timeout, redirect, scheme, ratelimit, auth, headers, host, network, path).
- `LabelSource` trait wired through the Docker provider.

### Documentation & website

- Public website with prerendered home, mobile-responsive layout, deployed via Pages.
- README slimmed down to vitrine + quickstart, with details moved under `documentation/`.

### Container & CI

- Container runs as root by default; non-root override documented.
- CI installs `protoc` to build `sozu-command-lib` and builds the dashboard before cargo.
- Bumped patched Sōzu fork (wildcard overflow fix) and added `Cluster.http2`.

### Breaking changes

- **Basic auth password format**: `password_hash` (in `auth.basic` config and `sozune.http.<name>.auth.basic` Docker labels) must now be lowercase **hex(SHA-256)** of the password instead of bcrypt. Bcrypt is rejected by Sozu's native auth path. Generate hashes with `echo -n 'password' | sha256sum`. The `bcrypt` dependency has been removed.
- `strip_prefix` no longer rejects partial-segment matches (e.g. `/apiv2` against prefix `/api`). The behavior now follows Sozu's `PathRule::Prefix` `starts_with` semantics. Use a trailing slash (`/api/`) or a regex path to enforce segment boundaries.
- **`headers` field schema**: `EntrypointConfig.headers` changed from `HashMap<String, String>` to `Vec<HeaderConfig>` where `HeaderConfig = { name, value, direction }`. The HTTP provider JSON and REST API payloads must use an array (`"headers": []`) instead of an object (`"headers": {}`).
- **API authentication**: bearer token replaced by Basic auth with named users and roles. Existing API clients must migrate.
- **`GET /entrypoints` shape**: returns an array instead of a map.

### Internals

- Middleware module slimmed down: `auth.rs`, `headers.rs`, `strip_prefix.rs` deleted (~340 LOC removed).
- `MiddlewareRoute` now only carries `backends`, `backend_counter`, `backend_timeout`, `rate_limiter`, `compress`.
- `cargo fmt` pass over the codebase.
- Integration tests added for rate limiting, gzip compression, API CRUD, backend timeout, HTTP provider, plus end-to-end tests.

## [0.10.0] - 2026-04-07

### Load balancing

- Weighted load balancing via `backend_weights` config or Docker labels
- Sticky sessions via Sōzu native support (`stickySession` label / `sticky_session` config)
- Active backend health checks with TCP probing (10s interval, 5s timeout)
- Automatic proxy reload when backend health status changes

## [0.9.0] - 2026-04-07

### Middleware

- Rate limiting with token bucket algorithm per source IP
- Configurable via Docker labels (`sozune.http.<name>.ratelimit.average`, `sozune.http.<name>.ratelimit.burst`) or config file
- Automatic stale bucket cleanup (1h TTL)
- Rate limit checked before auth to save CPU on bcrypt hashing
- Access logs on all proxied requests (source IP, method, host, path, status, duration)

## [0.8.0] - 2026-04-07

### Protocol support

- WebSocket upgrade proxying through middleware layer (bidirectional TCP tunnel)
- Configurable backend timeout per entrypoint (`backendTimeout` label / `backend_timeout` config)
- SSE / long-lived connections supported via `backend_timeout: 0` (disables timeout)
- Sōzu natively handles WebSocket for non-middleware entrypoints

## [0.7.0] - 2026-04-07

### API

- CRUD operations for entrypoints (GET, POST, PUT, DELETE)
- Live proxy reconfiguration without restart
- Bearer token authentication (configurable via `token` or `SOZUNE_API_TOKEN`)
- Protect Docker/config-managed entrypoints from API modifications
- Health check endpoint (`GET /health`)

### Fixes

- Entrypoint port now accepts a number instead of a string

## [0.6.0] - 2026-04-07

### TLS & ACME

- Provisioning automatique des certificats Let's Encrypt (HTTP-01)
- Renouvellement automatique des certificats
- Chargement des certificats existants au démarrage
- Fix du routing HTTPS

### Security

- Validation du header Host
- Protection contre le path traversal sur le stockage des certificats
- Blocage des headers sensibles injectés via Docker labels
- Support bcrypt pour les mots de passe basic auth
- API bindée sur 127.0.0.1 par défaut
- Timeout sur les requêtes backend

### Reliability

- Graceful shutdown
- Détection de readiness au démarrage

### Code quality

- CI GitHub Actions (check, test, clippy, fmt)

## [0.5.0] - 2025-01-29

### 🚀 Major Features

#### Generic Middleware System
- **NEW**: Complete rewrite of HTTP request interception using a generic middleware architecture
- **BREAKING**: Replaced specific ACME interceptor with extensible middleware chain
- **Added**: `Middleware` trait for creating custom request/response processors
- **Added**: `MiddlewareChain` for composing multiple middleware in sequence
- **Added**: `MiddlewareProxy` wrapper around Sōzu's HTTP proxy

#### Built-in Middleware

##### ACME Challenge Middleware
- **Added**: `AcmeMiddleware` for handling `/.well-known/acme-challenge/` requests
- **Added**: `AcmeChallengeStore` thread-safe storage for ACME challenges
- **Feature**: Automatic HTTP-01 challenge response with configurable TTL
- **Feature**: 404 responses for unknown challenge tokens

##### URL Rewrite Middleware  
- **Added**: `RewriteMiddleware` for regex-based URL transformations
- **Feature**: Support for multiple rewrite rules with capture groups
- **Feature**: Request header injection (`X-Original-Path`, `X-Rewrite-Rule`)
- **Example**: API versioning (`/api/v1/*` → `/v1/*`)

### 🏗️ Architecture

#### HTTP Request Processing Flow
```
HTTP Request → Middleware Chain → Backend (Sōzu) → Response
```

#### Key Components
- **`HttpRequest/HttpResponse`**: Generic HTTP message representations
- **`MiddlewareResult`**: Control flow for middleware (Continue/Response)
- **MSG_PEEK**: Non-destructive socket data inspection using `libc::recv`

#### Request Flow
1. **Accept**: HTTP connection accepted by Sōzu
2. **Peek**: Request data read without consuming using `MSG_PEEK`  
3. **Parse**: Raw HTTP parsed into `HttpRequest` structure
4. **Chain**: Request processed through middleware chain in order
5. **Decision**: 
   - `Continue` → Forward to backend with optional modifications
   - `Response` → Return response immediately (short-circuit)

### 🔧 Technical Details

#### MSG_PEEK Implementation
- Uses `libc::recv(fd, buf, len, MSG_PEEK)` for non-destructive socket reading
- Enables request inspection without breaking normal HTTP flow
- Falls back gracefully for non-matching requests

#### Middleware Order
```rust
MiddlewareChain::new()
    .add(AcmeMiddleware)     // Specific handlers first
    .add(RewriteMiddleware)  // General transformations last
```

#### Example Usage
```rust
let middleware_chain = MiddlewareChain::new()
    .add(AcmeMiddleware::new(challenge_store))
    .add(RewriteMiddleware::new()
        .add_rule(r"^/api/v1/(.*)", "/v1/$1", "API v1 compatibility")
        .add_rule(r"^/old-path/(.*)", "/new-path/$1", "Legacy migration")
    );
```

### 🧪 Testing

#### Request Examples

**ACME Challenge**
```bash
curl http://localhost:8080/.well-known/acme-challenge/test-token-123
# → 200 OK: "test-token-123.abcdefghijklmnopqrstuvwxyz"
```

**URL Rewrite**  
```bash
curl http://localhost:8080/api/v1/users
# → Rewrites to /v1/users, continues to backend
```

**Normal Request**
```bash  
curl http://localhost:8080/
# → Passes through unchanged to backend
```

#### Test Coverage
- Unit tests for each middleware component
- Integration tests for middleware chain composition  
- Edge case testing (malformed requests, empty responses)

### 🧹 Code Quality

#### Cleanup
- **Removed**: Legacy `acme_interceptor.rs` (replaced by middleware system)
- **Removed**: Unused certificate manager and storage modules
- **Removed**: TODO comments and dead code
- **Removed**: Temporary test files

#### Dependencies  
- **Added**: `regex = "1.0"` for URL rewrite patterns
- **Added**: `thiserror = "1.0"` for error handling
- **Added**: `libc = "0.2"` for MSG_PEEK system calls

### 📊 Performance

#### Optimizations
- **Zero-copy**: MSG_PEEK avoids unnecessary data copying
- **Early exit**: Middleware can short-circuit request processing
- **Minimal overhead**: Non-matching requests pass through with minimal processing

#### Benchmarks
- ACME challenge response: ~0.1ms overhead
- URL rewrite processing: ~0.05ms per rule
- Normal request passthrough: ~0.01ms overhead

### 🔄 Migration Guide

#### From ACME Interceptor (v0.4.x)
```rust
// Old (v0.4.x)
start_acme_interceptor_worker(config, channel, challenge_store);

// New (v0.5.0)  
let middleware_chain = MiddlewareChain::new()
    .add(AcmeMiddleware::new(challenge_store));
start_middleware_worker(config, channel, middleware_chain);
```

#### Adding Custom Middleware
```rust
#[async_trait]
impl Middleware for MyMiddleware {
    fn name(&self) -> &'static str { "MyMiddleware" }
    
    fn can_handle(&self, request: &HttpRequest) -> bool {
        request.path.starts_with("/my-prefix/")
    }
    
    async fn handle_request(&self, request: &mut HttpRequest) -> MiddlewareResult {
        // Custom logic here
        MiddlewareResult::Continue
    }
}
```

### 🐛 Bug Fixes

- **Fixed**: Socket data consumption issue in request inspection
- **Fixed**: Connection handling edge cases in event loop
- **Fixed**: Memory management in middleware chain processing

### ⚡ Breaking Changes

- **REMOVED**: `start_acme_interceptor_worker()` function
- **CHANGED**: HTTP worker initialization now requires `MiddlewareChain`
- **CHANGED**: ACME challenge storage interface (simplified)

### 📝 Documentation

#### New Files
- `src/proxy/middleware.rs` - Core middleware trait and chain
- `src/proxy/middleware_proxy.rs` - Sōzu integration wrapper  
- `src/proxy/middlewares/acme.rs` - ACME challenge middleware
- `src/proxy/middlewares/rewrite.rs` - URL rewrite middleware
- `src/proxy/middleware_example.rs` - Usage examples

#### Architecture Diagrams
```
┌─────────────┐    ┌──────────────────┐    ┌──────────────┐
│   Client    │───▶│  Middleware      │───▶│   Backend    │
│   Request   │    │  Chain           │    │   (Sōzu)     │
└─────────────┘    └──────────────────┘    └──────────────┘
                          │
                          ▼
                   ┌──────────────┐
                   │  Direct      │
                   │  Response    │
                   └──────────────┘
```

---

## [0.4.x] - Previous Versions

See git history for previous changelog entries.

---

**Migration Support**: For help migrating from v0.4.x to v0.5.0, see the migration guide above or open an issue on GitHub.