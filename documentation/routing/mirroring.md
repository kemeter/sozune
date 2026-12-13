# Mirroring

> Since 0.16

Send a copy of a route's traffic to another service, to try a new version on real requests before it serves any. The copy's answer is thrown away: clients only ever get the route's own answer, whatever the mirror does.

## Labels

The mirror declares which route it copies, by its service name. It serves no host of its own:

```yaml
services:
  app:
    image: my/app:1.4
    labels:
      - "sozune.enable=true"
      - "sozune.http.app.host=app.example.com"

  app-next:
    image: my/app:1.5
    labels:
      - "sozune.enable=true"
      - "sozune.http.app-next.mirrorOf=app"
      - "sozune.http.app-next.port=80"
```

Each request `app` serves is copied to one container of `app-next`, picked by `weight` as for a backend, with the headers and the body `app`'s backend gets. A route can have several mirrors: each gets its own copy.

| Label | Description |
|---|---|
| `mirrorOf` | The service name of the route this service mirrors, from the same provider. The service then serves no route of its own: `host`, `path` and the other routing labels are ignored, `port` and `weight` still apply. The mirror is named after the service in metrics and logs. |
| `mirrorFraction` | The share of the requests copied, as `N/D`: `1/10` copies about one request in ten, drawn at random. Every request without it. (since 0.17) |
| `mirrorMethods` | Only requests with these methods are copied, comma-separated: `GET,HEAD`. Every method without it. (since 0.17) |

A `mirrorFraction` or `mirrorMethods` that cannot be used (`1/0`, `3/2`, `GET,FETCH`, or set but blank, as an unset deployment variable leaves it) raises `W039`, and the service mirrors nothing: copying more than its labels ask for could send writes to it. The route it names keeps serving.

When replicas of the mirror service carry different values for these labels, which one applies depends on the order the provider lists them in, and can change on a rescan. Keep them identical across replicas, and change them by replacing every replica.

## Fields

In the `mirrors` field of an entrypoint (REST API, HTTP provider, YAML config file), each entry has:

| Field | Description |
|---|---|
| `backends` | Where the copies go, one backend picked by `weight` for each copy. |
| `name` | What the mirror is called in metrics and logs, unique among the route's mirrors. `unnamed` is reserved: mirrors without a name are counted together under it. (since 0.17) |
| `fraction` | `{"numerator": 1, "denominator": 5}` copies about one request in five, drawn at random. Every request without it. |
| `methods` | `["GET", "HEAD"]` copies only these methods. Every method without it. (since 0.17) |

```yaml
mirrors:
  - name: app-next
    backends:
      - address: app-next
        port: 8080
    fraction: { numerator: 1, denominator: 10 }
    methods: [GET, HEAD]
```

A mirror whose `fraction` has a denominator of 0 or is above 1, whose `methods` is empty or names something that is not an HTTP method, or whose `name` another mirror of the route already has, is refused: the REST API answers `400`, and from a file or the HTTP provider the mirror is left out with a warning in the logs. Either way the route and its other mirrors keep serving.

## Telling a copy from a request

Each copy carries `x-sozune-mirror`, set to an id shared by the copies of one request, whatever value the client sent. A mirror can use it to turn off its side effects (mail, payments, outgoing messages) and to find the copy in its logs. (since 0.17)

Sōzune removes `x-sozune-mirror` from the requests the route's own backends get, on every route that goes through the middleware, so a client cannot make a request pass for a copy there. Routes Sōzu serves without the middleware forward the header as the client sent it, and request trailers are forwarded as they come on every route. So a backend must honour it only while it runs as a mirror, behind a switch it turns off when it starts serving traffic.

The header does not make a mirror safe to write: a `GET` can write too. A mirror should have its own database, or a copy of one, and stubbed outbound integrations.

## Behaviour

- The client's answer waits for no mirror. A mirror that is slow, down, or has no container left changes nothing for it.
- A copy gives up after the route's [`backendTimeout`](/documentation/middleware/backend-timeout), 30 s without one. At most 1024 copies are under way at once, all mirrors together: past that, a request is not copied.
- A mirrored route goes through the Sōzune middleware, which reads the whole request body before forwarding it.
- A WebSocket upgrade is not copied: the copy would open a tunnel on the mirror with nobody at the other end.
- A mirror naming a route that does not exist, or one of another provider, mirrors nothing.
- How each copy ended is counted in `sozune_mirror_copies_total{route, mirror, outcome}`: `answered` (the mirror's response headers came back, whatever their status), `error`, `timeout`, or `busy` (not sent, the 1024 copies under way). See [Observability](/documentation/advanced/observability#mirrors).

## Kubernetes

On Kubernetes, the Gateway API `requestMirror` filter does the same for an HTTPRoute. See [requestMirror](/documentation/providers/kubernetes#requestmirror).
