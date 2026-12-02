# Sōzune threat model

## Project and scope

Sōzune is a reverse proxy built on Sōzu (`sozu-lib`). It discovers routes from providers
(Docker and Podman labels, Swarm, Kubernetes Gateway API, Consul, Nomad, Ring, Redis and other
key-value stores, HTTP, files), configures Sōzu with them, and runs an HTTP middleware server
in front of the backends for what Sōzu does not do itself. It also obtains certificates over
ACME and exposes a REST API and a dashboard.

In scope, by priority:

- `src/middleware/`: every middleware sits on the request path of untrusted clients: basic
  auth, forward auth, IP allow list, rate limit, CORS, redirect, rewrite, request matching,
  compression, gRPC and gRPC-Web, h2c, circuit breaker, error pages, WASM plugins (`wasm.rs`),
  and the proxying to backends (`proxy.rs`).
- `src/proxy/` and `src/labels/`: how routes and labels become Sōzu configuration (hostnames,
  path and regex rules, priorities, TLS settings).
- `src/acme/`: challenge server, TLS-ALPN-01 responder, certificate inventory and resolver,
  `src/manual_certs.rs`.
- `src/api/`: REST API authentication, roles and configuration views; `src/dashboard/`.
- `src/provider/`: parsing of everything a provider returns.

Out of scope: bugs in Sōzu itself (report them to the Sōzu project), `dashboard/` front-end
code, `website/`, `documentation/`, `bench/`, `charts/`, `tests/e2e/`.

## Trust boundaries

- Any Internet client is untrusted and can send arbitrary bytes to the HTTP and HTTPS
  listeners: request lines, headers, paths, query strings, bodies, HTTP/2 and gRPC frames,
  WebSocket upgrades, TLS ClientHello (SNI, ALPN), and ACME challenge requests.
- Backends are trusted to serve their own routes but must not influence other routes.
  Their responses are still parsed (compression, error pages, gRPC trailers).
- The forward auth service is trusted for its answer, but its response must be handled safely.
- Labels and provider data are written by whoever can start a container or write a key. In a
  shared platform they are less trusted than the operator: a label must not take over another
  route's hostname without the configured priority rules, or reach files on the host.
- ACME servers are remote parties.
- REST API users are untrusted beyond their role. The operator, `config.yaml` and the host are
  trusted.

## Security goals and priority areas

- A request can never reach a route or a backend that an auth middleware (basic, forward auth,
  IP allow list) should protect. Check path normalization, percent encoding, case, trailing
  dots in hosts, `Host` versus `:authority` versus SNI mismatches, header spoofing of
  `X-Forwarded-For` and friends in the IP allow list, and rewrite or redirect rules that run
  before or after auth.
- A request is sent to the backend its route selects and no other: no request smuggling or
  desync between Sōzu, the middleware server and the backend, no cross-request data exposure on
  reused connections.
- Remote clients cannot crash the process, hang it, or exhaust memory or CPU: decompression
  bombs, unbounded bodies or headers, regex costs, rate limit and circuit breaker state, WASM
  plugin limits.
- WASM plugins cannot read or write outside what the http-wasm host ABI gives them.
- ACME: no certificate is requested or served for a domain that should not get one, challenge
  responses cannot be forged or used to read files, private keys are never exposed.
- The REST API refuses unauthenticated requests and actions beyond a user's role, and does not
  leak secrets (basic auth hashes, keys, provider credentials) in configuration views.

## How to exercise it

The image has the binary built in `/src/target/debug`. Run `cargo test --locked --bin sozune`
from `/src`. Most middleware has unit tests next to its code that build a request and run it
through the chain: a reproduction in that form, or raw bytes over a loopback connection to the
middleware server, is preferred. Do not depend on external services.

## How we rate severity

- Critical: unauthenticated access to a protected route or backend for any client, remote code
  execution, private key disclosure.
- High: request smuggling or routing to the wrong backend, REST API access beyond a role,
  certificate issuance for a foreign domain.
- Medium: remote denial of service with a single client or a small amount of traffic.
- Low: hardening issues without a demonstrated impact.

## Anything to leave alone

Documented risks are out of scope: exposing the REST API, the dashboard or the metrics listener
beyond loopback without access control, and vulnerabilities in the backends Sōzune routes to.
Denial of service that needs volumetric traffic is out of scope.
