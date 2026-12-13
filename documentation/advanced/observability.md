# Observability

> Since 0.14

Sōzune exposes a Prometheus-compatible `/metrics` endpoint so any Prometheus scraper (or Grafana, VictoriaMetrics, Mimir, etc.) can ingest its state, and can push the same metrics to an OpenTelemetry collector over OTLP. A reference Grafana stack ships with the repo.

## The `/metrics` endpoint

- Path: `/metrics`, method `GET`
- Auth: **none** (Prometheus scrapers don't authenticate by default; protect the listener with TLS / network ACLs at the perimeter)
- Re-computed on every scrape from authoritative state — no background aggregator, no stale cache

`/metrics` is reachable on **two** listeners; enable whichever fits your setup:

| Listener | Default address | Enable with | Use when |
|---|---|---|---|
| **Dedicated metrics listener** | `127.0.0.1:3039` | `metrics.enabled: true` (or `SOZUNE_METRICS_ENABLED=true`) | You want metrics **without** exposing the admin API. Independent port and flag. |
| **API listener** | `127.0.0.1:3035` | `api.enabled: true` | The admin API is already running — `/metrics` is served there too, unchanged. |

The two are independent: the dedicated listener lets you scrape Prometheus while
keeping `api.enabled: false`. When both are on, `/metrics` is served on both
(same handler, same values) — existing scrapers pointed at the API port keep
working.

### Configuring the dedicated metrics listener

```yaml
metrics:
  enabled: true
  listen_address: "127.0.0.1:3039"   # default; bind 0.0.0.0 only behind an ACL
```

Environment overrides (win over YAML): `SOZUNE_METRICS_ENABLED`,
`SOZUNE_METRICS_LISTEN_ADDRESS`. Disabled by default. The address stays on
loopback by default — like the API and dashboard — so nothing is exposed until
you opt in.

### Output formats

The same endpoint serves two formats, picked by the request's `Accept` header:

| `Accept` value | Response | Use case |
|---|---|---|
| missing, `*/*`, `text/plain`, … | Prometheus text exposition `version=0.0.4` | Prometheus scrapers, `curl`, anything that reads the standard format |
| `application/json` | Structured JSON (same values, same names) | The Sōzune dashboard or any client that prefers to skip text parsing |

JSON example:

```json
{
  "static": {
    "entrypoints": 14,
    "entrypoints_by_protocol": {"http": 12, "tcp": 2},
    "entrypoints_tls": 8,
    "backends": 52,
    "backends_unhealthy": 1,
    "diagnostics": {"error": 0, "warn": 3, "info": 0},
    "acme_enabled": true
  },
  "proxy": {
    "last_poll_seconds": 1748547231,
    "metrics": {
      "connections": 14,
      "http_requests": 1042
    },
    "middleware_request_duration_seconds": {
      "buckets": [["0.005", 812], ["0.01", 970], ["0.025", 1020]],
      "sum": 7.42,
      "count": 1042
    },
    "middleware_requests_by_status": {
      "1xx": 0, "2xx": 1001, "3xx": 12, "4xx": 25, "5xx": 4, "other": 0
    }
  }
}
```

Numeric values in both formats are produced from the same in-memory snapshot, so they can never drift.

## Static gauges

| Metric | Type | Description |
|---|---|---|
| `sozune_entrypoints` | gauge | Number of entrypoints currently loaded |
| `sozune_entrypoints_by_protocol{protocol="http\|tcp\|udp"}` | gauge | Entrypoints per protocol |
| `sozune_entrypoints_tls` | gauge | Entrypoints with TLS enabled |
| `sozune_backends` | gauge | Total backends across all entrypoints |
| `sozune_backends_unhealthy` | gauge | Health checks currently failing. A backend shared by routes that check it differently counts once per failing check |
| `sozune_diagnostics{severity="error\|warn\|info"}` | gauge | Active diagnostics by severity |
| `sozune_acme_enabled` | gauge | `1` if the ACME module is enabled, `0` otherwise |

## Middleware request-latency histogram

Sōzune times every request that flows through its **middleware layer** (wall-clock, from the moment the handler receives it to the moment the response is ready) and aggregates the durations into a Prometheus **histogram**. Unlike the worker bridge below, this value is not polled — it is updated live on the request path.

| Metric | Type | Description |
|---|---|---|
| `sozune_middleware_request_duration_seconds` | histogram | Latency of requests served through the Sōzune middleware layer, in seconds. Cumulative `_bucket{le="…"}` series plus `_sum` and `_count` |

The bucket bounds (seconds) are: `0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0`, plus the mandatory `+Inf`.

Because it's a real histogram, you get percentiles for free with `histogram_quantile`:

```promql
# p95 middleware request latency over the last 5 minutes
histogram_quantile(0.95, rate(sozune_middleware_request_duration_seconds_bucket[5m]))

# average middleware request latency
rate(sozune_middleware_request_duration_seconds_sum[5m]) / rate(sozune_middleware_request_duration_seconds_count[5m])
```

### Scope — read this before relying on it

This histogram **only** covers requests that traverse the Sōzune middleware layer: routes that declare forward-auth, a rate limit, an in-flight limit, query or client-IP matching, compression, a backend timeout, retries, a circuit breaker, a mirror, CORS, an IP allow-list, or a WASM plugin. Basic auth, custom headers, strip prefix and most redirects run natively in Sōzu and do not bring a route there. Those routes are pointed at the in-process Axum handler, which is where the timing happens.

Routes with **no** middleware are served **directly by the Sōzu workers** and never reach this timer — they are *not* counted here. For their latency, use the Sōzu worker `Time` metrics surfaced through the bridge below.

So: think of this as *"how slow is my middleware path"*, not *"how slow is every request"*. On a deployment where every route uses at least one middleware, the two coincide.

**What is counted** (among middleware routes): every request, including those that end in a proxy-level error (no healthy backend, backend timeout, backend unreachable) — their latency is real and worth watching. **Not counted:** WebSocket upgrades (the tunnel lives for the whole connection, so its duration is not a request latency and would skew the distribution) and requests rejected before routing (missing/unknown Host).

The histogram is global — there are no `method`, `status`, or `host` labels, keeping cardinality flat regardless of traffic shape.

## Error rate

Alongside the latency histogram, Sōzune counts middleware-layer responses by **HTTP status class**, so you can track error rates without parsing logs.

| Metric | Type | Description |
|---|---|---|
| `sozune_middleware_requests_total{class="…"}` | counter | Responses served through the middleware layer, one series per class: `1xx`, `2xx`, `3xx`, `4xx`, `5xx`, `other` |

Proxy-level failures (no healthy backend, backend timeout, backend unreachable) count under their real status — typically `5xx` — so they show up in the error rate.

```promql
# 5xx error ratio over the last 5 minutes
sum(rate(sozune_middleware_requests_total{class="5xx"}[5m]))
  / sum(rate(sozune_middleware_requests_total[5m]))

# 4xx + 5xx request rate
sum(rate(sozune_middleware_requests_total{class=~"4xx|5xx"}[5m]))
```

Same scope as the histogram above: only requests through the middleware layer are counted.

## Mirrors

How the copies to each route's [mirrors](/documentation/routing/mirroring) ended. (since 0.17)

| Metric | Type | Description |
|---|---|---|
| `sozune_mirror_copies_total{route="…",mirror="…",outcome="…"}` | counter | One series per route, mirror and outcome: `answered` (the mirror's response headers came back, whatever their status), `error` (no backend, a connection or protocol error), `timeout`, `busy` (not sent: 1024 copies were under way already) |

`route` is the entrypoint's id, `mirror` the mirror's name (its service name with `mirrorOf`), or `unnamed` for the mirrors of a route that have none. A route's series are exported once it has a mirror, keep counting across reloads while the mirror stays configured, and are dropped once it is removed and its last copy has ended.

```promql
# Share of the copies a mirror did not answer
sum by (route, mirror) (rate(sozune_mirror_copies_total{outcome!="answered"}[5m]))
  / sum by (route, mirror) (rate(sozune_mirror_copies_total[5m]))
```

## Sōzu worker bridge

The Sōzu workers maintain their own counters and gauges (connections, HTTP requests, errors, bytes in/out, …). Sōzune polls them every **5 seconds** through the Sōzu command-channel and exposes the result alongside the static gauges.

| Metric | Type | Description |
|---|---|---|
| `sozune_proxy_last_poll_seconds` | gauge | Unix timestamp of the last successful worker poll. `0` if no poll has succeeded yet |
| `sozune_proxy_metric{key="..."}` | untyped | Worker counter or gauge as reported by Sōzu. Keys come straight from Sōzu (`connections`, `http.requests`, `http.errors_4xx`, `bytes_in`, …) |

The `{key="..."}` label is intentional: Sōzu emits a dynamic set of counters that is not known at compile time. The naming is preserved verbatim with `.` and `-` replaced by `_` so it is a valid Prometheus label value.

Cardinality is bounded — Sōzune asks Sōzu for proxy-wide metrics only (`no_clusters: true`), so the number of keys does not grow with the number of clusters.

To get a rate from a counter, use `rate()`:

```promql
rate(sozune_proxy_metric{key="http_requests"}[1m])
```

## Polling trade-off

Sōzune polls workers every 5 s; Prometheus typically scrapes every 5–15 s. Worst case the value you see in Grafana is ~10 s old. That's acceptable for the gauges and counters we expose; if you need lower latency, raise the poll frequency in code or run a sidecar that scrapes the Sōzu command-channel directly.

If `time() - sozune_proxy_last_poll_seconds` grows past ~30 s, the worker is no longer responding. Check Sōzune logs for `metrics: failed to write QueryMetrics`.

## OTLP metrics export

> Since 0.17

Sōzune can also **push** its metrics over **OTLP** to an OpenTelemetry collector (the OTel Collector, Grafana Alloy, Datadog Agent, …), for setups that collect over OTLP rather than scraping. It is independent of the `/metrics` listener: enable either, or both. Disabled by default — no exporter, nothing recorded.

```yaml
metrics:
  otlp:
    enabled: true
    endpoint: "http://127.0.0.1:4317"   # OTLP collector
    service_name: "sozune"               # service.name on every metric
    push_interval: 10                    # seconds between two pushes
```

Every field has an environment override: `SOZUNE_METRICS_OTLP_ENABLED`, `SOZUNE_METRICS_OTLP_ENDPOINT`, `SOZUNE_METRICS_OTLP_SERVICE_NAME`, `SOZUNE_METRICS_OTLP_PUSH_INTERVAL` (env wins over YAML). The transport, headers and TLS are set as for tracing, see [Collector connection](#collector-connection).

The series are the ones `/metrics` serves, under the same names, so a collector that forwards them to Prometheus feeds the same dashboards:

- the gauges (`sozune_entrypoints`, `sozune_backends`, `sozune_diagnostics`, `sozune_proxy_metric`, …), read from the live state at each push;
- `sozune_middleware_request_duration_seconds`, a histogram with the same bucket bounds as the Prometheus one;
- `sozune_middleware_requests_total`, a counter by status `class`;
- `sozune_mirror_copies_total`, a counter by `route`, `mirror` and `outcome`.

The histogram is only sent once a request has gone through the middleware layer; the counter is sent from the first push, every class at zero. If the collector is unreachable, Sōzune logs the failed push and keeps serving traffic; the next push carries the up-to-date values.

## Reference Grafana stack

The repo ships a turnkey Docker Compose stack: Prometheus + Grafana with the dashboard auto-provisioned.

```bash
docker compose -f compose.metrics.yaml up -d
```

Then open:

- Sōzune (assuming it's running on the host): `http://127.0.0.1:3039/metrics` with the dedicated metrics listener (`metrics.enabled: true`), or `http://127.0.0.1:3035/metrics` when scraping through the API
- Prometheus: `http://127.0.0.1:9090`
- Grafana: `http://127.0.0.1:3000` — login `admin` / `admin`, dashboard "Sozune Overview" auto-loaded

The stack also ships **Grafana Tempo** (a traces backend) wired as a datasource, so the same `docker compose -f compose.metrics.yaml up -d` gives you both metrics and traces. Tempo listens for OTLP/gRPC on `:4317` — point Sōzune's `tracing.endpoint` there.

The dashboard JSON, Prometheus scrape config, Tempo config, and Grafana provisioning files live under `tests/observability/`. Copy them into your own stack to ingest Sōzune in production.

## Distributed tracing (OpenTelemetry)

Beyond metrics, Sōzune can emit a **trace span per proxied request** and export it over **OTLP** to a collector (Jaeger, Grafana Tempo, Zipkin via OTel, …). Disabled by default — no spans, no exporter, zero overhead.

### Enable it

```yaml
tracing:
  enabled: true
  endpoint: "http://127.0.0.1:4317"   # OTLP collector
  service_name: "sozune"               # service.name on every span
  sampler: "parent_based_always_on"    # see below
```

Every field has an environment override: `SOZUNE_TRACING_ENABLED`, `SOZUNE_TRACING_ENDPOINT`, `SOZUNE_TRACING_SERVICE_NAME`, `SOZUNE_TRACING_SAMPLER` (env wins over YAML).

### What you get

- **One span per request** named `proxy.request`, with attributes `http.request.method`, `server.address`, `url.path`, and `http.response.status_code`.
- **W3C context propagation, both ways.** An incoming `traceparent` header is honoured as the span's parent (so Sōzune continues an upstream trace); an outgoing `traceparent` is injected toward the backend (so the backend joins the same trace).
- **Trace correlation in logs.** Each access-log line carries the `trace_id` (a `trace=` field in text, a `"trace_id"` key in JSON), so you can jump from a log line to its trace. It is `-` when tracing is off.

### Sampling

The `sampler` controls which traces are recorded:

| Value | Behaviour |
|---|---|
| `parent_based_always_on` (default) | Follow the upstream sampling decision; if there is none, sample. The right default for a proxy — if the caller is tracing, so are we. |
| `parent_based_always_off` | Follow the upstream decision; otherwise drop. |
| `always_on` / `always_off` | Force the decision regardless of parent. |
| `ratio:<0..1>` | Parent-based ratio sampling, e.g. `ratio:0.1` records ~10% of root traces. |

### Scope

Like the latency histogram and access log, only requests that traverse the Sōzune **middleware layer** produce a span — middleware-less routes are served directly by Sōzu and are not traced here.

### Try it with the demo stack

`compose.metrics.yaml` includes Tempo. With it up, set `tracing.enabled: true` and `tracing.endpoint: http://127.0.0.1:4317`, send a request through Sōzune, then open Grafana → Explore → Tempo and search recent traces.

## Collector connection

> Since 0.17

`tracing` and `metrics.otlp` reach their collector the same way, and take the same settings, each for its own export:

```yaml
tracing:
  enabled: true
  endpoint: "https://otlp.example.com"
  protocol: http                        # grpc (default) or http
  headers:                              # sent with every export
    x-api-key: "change-me"
  resource_attributes:                  # added next to service.name
    deployment.environment: prod
  tls:
    ca: /etc/sozune/otlp-ca.pem         # optional, on top of the system roots
    cert: /etc/sozune/otlp-client.pem   # optional client certificate (mTLS)
    key: /etc/sozune/otlp-client.key
```

| Field | Default | Description |
|---|---|---|
| `protocol` | `grpc` | `grpc` sends to the collector's gRPC port (4317). `http` sends protobuf over HTTP (4318). |
| `endpoint` | `http://127.0.0.1:4317` | With `http`, the default is `http://127.0.0.1:4318`, and an endpoint without a path gets the signal's (`/v1/traces`, `/v1/metrics`). An endpoint with a path is used as is. |
| `headers` | `{}` | Headers of every export, typically the API key of a hosted collector. To keep a key out of the config file, set it with `SOZUNE_TRACING_HEADERS` / `SOZUNE_METRICS_OTLP_HEADERS` instead. |
| `resource_attributes` | `{}` | Resource attributes next to `service.name`, e.g. `deployment.environment`, `service.version`. `service_name` wins over a `service.name` set here. |
| `tls.ca` | — | CA trusted for an `https://` endpoint, in addition to the system and public roots. |
| `tls.cert`, `tls.key` | — | Client certificate and its key, set together, for a collector that requires mTLS. |

An `https://` endpoint is always reached over TLS; the `tls` settings on an `http://` endpoint are refused at startup. Environment overrides take the field's name after the export's prefix, `SOZUNE_TRACING_` or `SOZUNE_METRICS_OTLP_`: `…PROTOCOL`, `…HEADERS` and `…RESOURCE_ATTRIBUTES` (both `key=value,key2=value2`, values URL-decoded as in `OTEL_EXPORTER_OTLP_HEADERS`, so `%2C` is a comma), `…TLS_CA`, `…TLS_CERT`, `…TLS_KEY`.

An exporter that can't be built (unreadable certificate, invalid header) is logged at startup and that export is turned off; Sōzune keeps serving traffic.

## What it does not do

- **No span for middleware-less routes.** Requests served directly by the Sōzu workers (no forward-auth, rate limit, etc.) never reach the Axum handler that opens the span, so they are not traced. Same boundary as the access log and the latency histogram.
- **No _per-route_ latency histograms.** Sōzune exposes one **global** histogram for the middleware path (`sozune_middleware_request_duration_seconds`, see above), but does not break it down per route, host, or method — that would explode cardinality. It also does not cover middleware-less routes (served directly by Sōzu). Sōzu's own `Histogram` and `Percentiles` worker metrics are still skipped on the bridge because their bucket bounds are not part of the protocol contract; only `Gauge`, `Count`, and `Time` worker values are forwarded.
- **No metric labels for hostnames, paths, or clusters.** Adding them would explode cardinality on large parks. Use Sōzu's per-cluster query directly if you need that granularity.
