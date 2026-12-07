# Kubernetes provider

> Since 0.12

The Kubernetes provider discovers entrypoints from two sources — `Service` annotations and standard `Ingress` resources — and routes traffic directly to ready pod IPs. Sōzune subscribes to the Kubernetes API for near-real-time updates: scaling a Deployment, rolling a pod, or deleting a Service propagates within seconds without any restart.

This is the right provider when your workloads run on a Kubernetes cluster (kind, k3s, EKS, GKE, AKS, on-prem…) and you want a Sōzu-powered ingress for them.

## Supported versions

Sōzune supports the latest three minor versions of Kubernetes: 1.35, 1.36 and 1.37 for this release. Its end-to-end tests and the Gateway API conformance suite run on each of them.

For [Gateway API](#gateway-api-httproute), it targets v1.6.3, standard channel. It passes that release's `GATEWAY-HTTP`, `GATEWAY-GRPC` and `GATEWAY-TLS` conformance profiles except one test, `HTTPRouteMultipleGateways`: Sōzune serves every Gateway on the same addresses, so two Gateways with a listener on the same port and no hostname share their requests. It also reads the CRDs of every release from v1.2.0 on (see [Prerequisites](#prerequisites)).

## Configuration

The minimal block — Sōzune auto-discovers the cluster (in-cluster `ServiceAccount` if it runs in a Pod, otherwise `$KUBECONFIG` / `~/.kube/config`) and watches every namespace it can read.

```yaml
providers:
  kubernetes:
    enabled: true
```

All fields:

| Field | Default | Description |
|---|---|---|
| `enabled` | `false` | Enables the Kubernetes provider. |
| `kubeconfig` | *auto* | Path to a specific kubeconfig file. Omit to auto-discover (in-cluster ServiceAccount, otherwise `$KUBECONFIG` / `~/.kube/config`). |
| `namespace` | *all* | Restrict discovery to a single namespace: Services, Ingresses and the TLS Secrets their certificates come from. Gateway API resources, and the Secrets Gateway listeners name, are watched in every namespace. Omit to watch the whole cluster. |
| `ingress_class` | `sozune` | Match value for `Ingress.spec.ingressClassName`. Ingresses with a different (or missing) class are ignored. |
| `expose_by_default` | `false` | If `true`, every Service is a candidate even without a `sozune.*` annotation. |
| `publish_service` | *none* | The Service, as `namespace/name`, whose load-balancer address the Ingresses Sōzune serves get in `status.loadBalancer`, and the Gateways it owns in `status.addresses` — usually Sōzune's own `LoadBalancer` Service. Followed live (`SOZUNE_PROVIDER_KUBERNETES_PUBLISH_SERVICE`). See [Ingress status](#ingress-status). (since 0.16) |
| `publish_addresses` | `[]` | Fixed IPs or hostnames to write there instead, for a Sōzune reached without a `LoadBalancer` Service (host network, an external load balancer). Takes precedence over `publish_service`. (since 0.16) |

### Restrict to one namespace, point at a specific kubeconfig

```yaml
providers:
  kubernetes:
    enabled: true
    kubeconfig: /home/me/.kube/staging.yaml
    namespace: production
```

## How it works

Sōzune runs these watchers in parallel:

1. **Service watcher.** Every `Service` in scope is inspected. If it carries at least one `sozune.*` annotation (or `expose_by_default` is set), it becomes a candidate. The annotations are parsed by the same engine used for Docker labels, so `sozune validate` and the runtime stay in sync.
2. **EndpointSlice watcher.** Sōzune maintains a per-service cache of ready pod IPs derived from `discovery.k8s.io/v1` `EndpointSlice` objects. Each Service, Ingress or Gateway API entrypoint is populated with **all** ready pod IPs as backends, so Sōzu balances directly between pods — bypassing kube-proxy.
3. **Ingress watcher.** Standard `networking.k8s.io/v1` Ingresses with `spec.ingressClassName` matching `ingress_class` are converted into entrypoints, one per `(rule, path)`.
4. **TLS Secret watcher.** `kubernetes.io/tls` Secrets, for the certificates Ingresses and Gateway `HTTPS` listeners name (see [Ingress resources](#ingress-resources) and [HTTPS listeners](#https-listeners)). (since 0.16)

The [Gateway API](#gateway-api-httproute) resources have watchers of their own.

For a Service annotation, when the EndpointSlice cache is empty (cold-start race, ExternalName Service, or selector-less Service), Sōzune falls back to `Service.spec.clusterIP` so traffic still flows. Ingresses and Gateway API routes have no such fallback: they wait for a ready pod.

## Service annotations

Annotations follow the same schema as [Docker labels](/documentation/providers/docker). Drop the `labels:` prefix and put `sozune.*` settings under `metadata.annotations` instead:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: api
  namespace: default
  annotations:
    sozune.enable: "true"
    sozune.http.web.host: "api.example.com"
    sozune.http.web.port: "8080"
    sozune.http.web.tls: "true"
spec:
  selector:
    app: api
  ports:
    - port: 8080
      targetPort: 8080
```

Every annotation listed under [Docker labels](/documentation/providers/docker) — host, path, headers, rate limit, basic auth, redirects, sticky sessions, compression — is supported as-is on Services.

## Ingress resources

Sōzune also consumes standard `networking.k8s.io/v1` `Ingress` objects. This is the right approach when you want to use the same manifests across multiple Ingress controllers, or when you're migrating from Traefik / Nginx Ingress.

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api
  namespace: default
spec:
  ingressClassName: sozune
  rules:
    - host: api.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: api
                port:
                  number: 8080
  tls:
    - hosts:
        - api.example.com
```

- Only Ingresses with `spec.ingressClassName` matching the configured `ingress_class` are picked up. Ingresses without an `ingressClassName` are ignored.
- Each `(rule, path)` pair becomes one entrypoint. The key is `ingress_<namespace>-<name>_r<rule_idx>p<path_idx>`.
- `pathType: Prefix` and `Exact` map directly. `ImplementationSpecific` is treated as `Prefix`.
- A backend's `service.port` names the Service port, by `number` or by `name`; requests go to the port its pods listen on (its `targetPort`), as its EndpointSlices give it. A path whose Service has no ready pod has no backend, and answers `503` until one is ready.
- `spec.tls[].hosts` enables HTTPS termination for those hostnames. Without a `secretName`, ACME provisions their certificate. With one, they are served with the certificate of that `kubernetes.io/tls` Secret in the Ingress's namespace — the one cert-manager writes, for instance — picked up live when it is renewed, and ACME orders nothing for them (since 0.16). A Secret that is missing or unusable (expired, key not matching) leaves those hostnames without a certificate: their handshakes fail, and ACME does not step in. Sōzune needs to read Secrets for this (see [Minimum RBAC](#minimum-rbac)). An ACME wildcard declared in a resolver's `domains` still covers such a hostname: Sōzu then presents whichever of the two certificates expires later.
- `spec.defaultBackend` is supported as a catch-all entrypoint with no host filter.
- Backend Services must live in the **same namespace** as the Ingress (Kubernetes spec).
- Middleware (auth, rate limit, headers, compression…) goes in `sozune.*` annotations on the Ingress: see below.

### Ingress annotations

> Since 0.16

The `Ingress` API has no field for middleware, so its annotations carry it. They take the keys of a [Service annotation](#service-annotations) without the `http.<service>` part — `sozune.http.<service>.auth.basic` becomes `sozune.auth.basic` — and apply to every route of the Ingress:

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  annotations:
    sozune.auth.basic: "admin:$hmac-sha256$000102030405060708090a0b0c0d0e0f$9f40caf62ad3f9368fe600b22d55ef88695f9645bee438bc337b96053f9930f3"
    sozune.ratelimit.average: "20"
    sozune.headers.response.X-Frame-Options: DENY
    sozune.compress: "true"
spec:
  ingressClassName: sozune
  rules:
    - host: app.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web
                port:
                  number: 80
```

The route itself comes from the spec: `sozune.host`, `port`, `path`, `prefix`, `pathRegex`, `tls`, `entrypoint`, `sni` and `weight` are ignored with a `W013` warning. An unknown or malformed annotation is reported like a label, under its own name, in `GET /diagnostics`.

### Ingress status

> Since 0.16

Tools that wait on an Ingress read where it is reachable from its `status.loadBalancer`: external-dns creates its DNS records from it, Argo CD only calls an Ingress healthy once it is set. Sōzune writes it on the Ingresses it serves when `publish_service` or `publish_addresses` is set:

```yaml
providers:
  kubernetes:
    enabled: true
    publish_service: sozune/sozune   # the LoadBalancer Service in front of Sōzune
```

The Gateways Sōzune owns get the same addresses in `status.addresses`, typed `IPAddress` or `Hostname`, which external-dns reads for Gateways too. A Gateway that lists some of them in `spec.addresses` gets only those; an entry with a type and no value gets every address of that type (since 0.16). Sōzune serves every Gateway on the same addresses: `spec.addresses` cannot give a Gateway an address Sōzune does not publish.

With `publish_service`, the Ingresses get the addresses that Service's load balancer was given, updated when they change. With `publish_addresses`, they get those addresses, an IP as `ip` and anything else as `hostname`. An Ingress Sōzune stops serving keeps the status it had. Sōzune needs to update `ingresses/status` for this (see [Minimum RBAC](#minimum-rbac)).

## Deploying Sōzune in-cluster

### With the Helm chart

> Since 0.16

The chart, published with each release at `oci://ghcr.io/kemeter/charts/sozune` under the release's number (source in [`charts/sozune`](https://github.com/kemeter/sozune/tree/main/charts/sozune)), deploys Sōzune with its `ServiceAccount`, RBAC, config and a `LoadBalancer` Service:

```bash
helm install sozune oci://ghcr.io/kemeter/charts/sozune --namespace sozune --create-namespace
```

| Value | Default | What it does |
|---|---|---|
| `config` | Kubernetes provider on, HTTP on `8080`, HTTPS on `8443`, API off | Sōzune's `config.yaml`, stored in a Secret since it can hold credentials. The chart sets the provider's `ingress_class` and, with a `LoadBalancer` Service, its `publish_service`; everything else is yours. A change rolls the pods. |
| `ingressClass.create` / `ingressClass.name` | `true` / `sozune` | Creates the `IngressClass` Sōzune serves. `ingressClass.default` makes it the cluster's default. |
| `gatewayClass.create` / `gatewayClass.name` | `false` / `sozune` | Creates the `GatewayClass` (`controllerName: kemeter.io/sozune`). Needs the Gateway API CRDs. |
| `rbac.gatewayAPI` | `true` | Lets Sōzune watch the Gateway API resources and write their status. |
| `rbac.secrets` | `true` | Lets Sōzune read `kubernetes.io/tls` Secrets, for Ingress `secretName` and Gateway HTTPS listeners. |
| `service.extraPorts` | `[]` | More Service ports for TCP and UDP listeners, and HTTP and HTTPS listeners on their own port (`proxy.tcp`, `proxy.udp`, `proxy.gateway_ports`): `{name, port, targetPort, protocol}`. |
| `service.type` | `LoadBalancer` | With `LoadBalancer` and `service.publishAddress`, the Ingresses Sōzune serves get the Service's address in their status ([Ingress status](#ingress-status)). |
| `persistence.enabled` | `false` | Keeps the ACME certificates (`/etc/sozune/certs`) on a `PersistentVolumeClaim` instead of an `emptyDir`. Turn it on with ACME. |
| `image.tag` | `""` | The Sōzune image, from `ghcr.io/kemeter/sozune`. Empty runs the chart's `appVersion`, the release it comes with (`linux/amd64` and `linux/arm64`). |
| `replicaCount` | `1` | Pods. Must stay `1` with ACME: each pod keeps its own challenge tokens. With ACME or `persistence.enabled`, an upgrade stops the old pod before starting the new one. |

The pod runs as the image's `nonroot` user with a read-only root filesystem, which is why Sōzune listens on `8080` / `8443` and the Service maps `80` / `443` to them.

The `IngressClass` and `GatewayClass` are cluster-wide: a second release in the same cluster sets its own `ingressClass.name` (and `gatewayClass.name`), or `ingressClass.create=false` to serve the class the first one created.

### By hand

Run as a `Deployment` with a `ServiceAccount` bound to a `ClusterRole` that grants read access to Services, Namespaces, EndpointSlices and Ingresses, and, for the features that need them, the rules marked optional below: the status of Ingresses and Gateway API resources, the Gateway API resources, and Secrets. The Helm chart's `ClusterRole` grants all of them.

### Minimum RBAC

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: sozune
rules:
  - apiGroups: [""]
    resources: ["services", "namespaces"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["discovery.k8s.io"]
    resources: ["endpointslices"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["networking.k8s.io"]
    resources: ["ingresses"]
    verbs: ["get", "list", "watch"]
  # Optional: only needed with publish_service or publish_addresses, to write
  # the Ingresses' status.loadBalancer.
  - apiGroups: ["networking.k8s.io"]
    resources: ["ingresses/status"]
    verbs: ["update", "patch"]
  # Optional: only needed if you want Gateway API support. `grpcroutes`,
  # `tlsroutes`, `tcproutes` and `udproutes` are only consulted when their
  # CRDs are installed; without the permission Sōzune logs a warning and skips
  # that watcher.
  - apiGroups: ["gateway.networking.k8s.io"]
    resources:
      [
        "httproutes",
        "grpcroutes",
        "tlsroutes",
        "tcproutes",
        "udproutes",
        "gateways",
        "gatewayclasses",
        "referencegrants",
      ]
    verbs: ["get", "list", "watch"]
  # Optional: only needed for Gateway API status reporting (kubectl
  # describe will show sōzune's conditions: Accepted/ResolvedRefs on
  # HTTPRoutes, GRPCRoutes, TLSRoutes, TCPRoutes and UDPRoutes,
  # Accepted/Programmed on Gateways and their listeners, Accepted on
  # GatewayClasses).
  - apiGroups: ["gateway.networking.k8s.io"]
    resources:
      [
        "httproutes/status",
        "grpcroutes/status",
        "tlsroutes/status",
        "tcproutes/status",
        "udproutes/status",
        "gateways/status",
        "gatewayclasses/status",
      ]
    verbs: ["update", "patch"]
  # Optional: only needed for an Ingress `spec.tls[].secretName` and for
  # Gateway HTTPS listeners, which read their certificates from
  # `kubernetes.io/tls` Secrets. Sōzune only watches Secrets of that type;
  # without this rule it logs a warning and serves no such certificate.
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list", "watch"]
```

Sōzune lists `namespaces` at start-up to check its access: without the permission it logs a warning and goes on (since 0.16). With the Gateway API, namespaces are also watched for listeners admitting routes by namespace selector (`allowedRoutes.namespaces.from: Selector`).

### Reaching Sōzune from outside

Expose the Sōzune pod with a `Service` of type `LoadBalancer` (cloud) or `NodePort` (kind, on-prem) — the Helm chart creates one. Sōzune itself listens on the ports declared under `proxy.http.listen_address` and `proxy.https.listen_address`, those of the `proxy.tcp` and `proxy.udp` entries, and the ports of `proxy.gateway_ports` it opens for Gateway listeners.

## Running outside the cluster

Useful for local development. Sōzune uses the current context from `$KUBECONFIG` or `~/.kube/config` automatically; set `kubeconfig:` only if you need a specific file.

> **Heads up:** pod IPs (`10.244.x.x` on most clusters) are not routable from outside the cluster's CNI. Out-of-cluster Sōzune can therefore *discover* services correctly but cannot actually reach the backends. Use this mode for testing the discovery pipeline; deploy Sōzune in-cluster for real traffic.

## Gateway API (HTTPRoute)

> Since 0.14

Sōzune watches `gateway.networking.k8s.io` resources alongside Ingress. Its watchers run side by side: `GatewayClass`, `Gateway`, `Namespace` (for [`allowedRoutes`](#which-routes-a-listener-admits-allowedroutes)), `ReferenceGrant`, `HTTPRoute`, `TLSRoute`, `TCPRoute` and `UDPRoute` (see [TLSRoute](#gateway-api-tlsroute), [TCPRoute](#gateway-api-tcproute), [UDPRoute](#gateway-api-udproute)), and the TLS Secrets `HTTPS` listeners name. They are started automatically when the Kubernetes provider is enabled and the CRDs are installed; no extra configuration is required. The `TLSRoute`, `TCPRoute` and `UDPRoute` watchers exit quietly when their CRD is absent: TLSRoute is in the standard channel since Gateway API v1.5, TCPRoute and UDPRoute since v1.6, and only in the experimental one before.

### Prerequisites

```bash
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.3/standard-install.yaml
```

The standard channel of v1.6.3 has every resource and field Sōzune serves but a rule's `retry`, which only the experimental channel has (`experimental-install.yaml`). Sōzune also reads the CRDs of releases from v1.2.0 on, whose standard channel lacks some: there, a `requestRedirect` `statusCode` of `303`, `307` or `308` and a `requestMirror` `percent` or `fraction` need the experimental channel, as do the `cors` filter (v1.3.0 or later), TLSRoute before v1.5, and TCPRoute and UDPRoute before v1.6. The API server refuses a route using a field its CRDs lack.

If the CRDs are missing, Sōzune logs `HTTPRoute CRD not installed` once and skips the Gateway watchers — Ingress alone keeps working.

### Opting in: declare a GatewayClass

Sōzune only serves `HTTPRoute`s whose chain of `parentRefs → Gateway → GatewayClass` ends at a `GatewayClass` it owns. Multi-controller clusters depend on this — without it, Sōzune would hijack routes meant for Traefik, Envoy Gateway, NGINX Gateway, and friends.

Declare a `GatewayClass` whose `spec.controllerName` is **`kemeter.io/sozune`**:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: sozune
spec:
  controllerName: kemeter.io/sozune
```

Sōzune marks the class `Accepted` and lists on its `status.supportedFeatures` the Gateway API features it serves, by their conformance names: the route kinds, and the extended features whose conformance tests pass (since 0.16). Those that depend on the deployment are listed only when it provides them: GRPCRoute when a listener speaks HTTP/2 (`proxy.http.h2c`, or `h2` in the HTTPS ALPN), `GatewayAddressEmpty` and `GatewayStaticAddresses` when Sōzune publishes its addresses (`publish_service` or `publish_addresses`), `GatewayPort8080` when it serves HTTP on port 8080 (`proxy.http.listen_address` or `proxy.gateway_ports.http`), `HTTPRouteRetry` when the HTTPRoute CRD has a rule's `retry`, as Sōzune reads it at startup.

Then a `Gateway` that references it:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: gw
  namespace: default
spec:
  gatewayClassName: sozune
  listeners:
    - name: http
      port: 80
      protocol: HTTP
```

> By default a listener's `port` does not decide where its routes are served: `HTTP` listeners are served on `proxy.http.listen_address`, `HTTPS` ones on `proxy.https.listen_address`, which a Service usually maps the listener's port to. A listener on a port of `proxy.gateway_ports` is served on that port instead (see [HTTP listeners on their own port](#http-listeners-on-their-own-port)). A `parentRef` can target a specific listener with `sectionName` (matched against a listener `name`) or `port`, and a listener's `hostname` narrows which of a route's hostnames it serves.

Finally, the `HTTPRoute` references the `Gateway` via `parentRefs`:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: web
  namespace: default
spec:
  parentRefs:
    - name: gw  # same namespace; add `namespace:` for cross-ns parents
  hostnames:
    - app.example.com
  rules:
    - matches:
        - path:
            type: PathPrefix
            value: /api
      backendRefs:
        - name: api-svc
          port: 8080
          weight: 100
    - matches:
        - path:
            type: PathPrefix
            value: /
      backendRefs:
        - name: web-svc
          port: 80
```

Routes whose `parentRefs` point to a `Gateway` Sōzune does not own are silently ignored — you'll see them in `kubectl get httproute` but they will not produce any sōzune entrypoint. Routes with no `parentRefs` at all are also rejected (the Gateway API spec requires every Route to declare its parent).

### HTTPS listeners

> Since 0.16

An `HTTPS` listener terminates TLS for the HTTPRoutes attached to it, with the certificates its `tls.certificateRefs` name: `kubernetes.io/tls` Secrets in the Gateway's namespace, or in another one whose `ReferenceGrant` lets Gateways of the Gateway's namespace reference them:

```yaml
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: shared-certificates
  namespace: certificates        # where the Secret lives
spec:
  from:
    - group: gateway.networking.k8s.io
      kind: Gateway
      namespace: default         # the Gateway's namespace
  to:
    - group: ""
      kind: Secret
      name: example-com-tls      # omit to open every Secret of the namespace
```

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: gw
  namespace: default
spec:
  gatewayClassName: sozune
  listeners:
    - name: http
      port: 80
      protocol: HTTP
    - name: https
      port: 443
      protocol: HTTPS
      hostname: "*.example.com"
      tls:
        mode: Terminate   # the default
        certificateRefs:
          - name: example-com-tls   # a kubernetes.io/tls Secret
```

- Its routes are served on `proxy.https.listen_address`, as an `HTTP` listener's are on `proxy.http.listen_address`. Sōzu picks the certificate by the SNI of each handshake.
- A hostname the route's `HTTPS` listeners admit and its `HTTP` listeners do too is served over both. One only an `HTTPS` listener admits is served over HTTPS, and its plain HTTP requests are redirected there, to the listener's `port` (none in the URL for `443`).
- A Secret that is renewed, by cert-manager for instance, is picked up live. A certificate no Gateway references any more, because its Secret, listener or Gateway went away, is no longer served.
- ACME never orders a certificate for a Gateway route: its certificate comes from the Secret.
- Sōzune needs to read Secrets for this (see [Minimum RBAC](#minimum-rbac)). It only watches those of type `kubernetes.io/tls`.

A listener whose certificateRefs cannot be used says so in its status (see [Status conditions](#status-conditions)): `ResolvedRefs=False` with `InvalidCertificateRef` for a missing Secret, one of another type or kind, or one whose certificate is expired (checked every minute, so a certificate expiring unrenewed is caught) or does not match its key, and `RefNotPermitted` for a Secret in another namespace that no `ReferenceGrant` opens to the Gateway. The references that resolve are still served. A listener left with no usable certificate serves no route over HTTPS, and redirects none there: its routes come back once a Secret it names is fixed.

Client certificate validation (`spec.tls.frontend`) is not supported: Sōzu checks client certificates for a whole HTTPS port, shared by every Gateway and Ingress served there, not per Gateway. Rather than serve without the check, an `HTTPS` listener on a port where the Gateway asks for it (a `perPort` entry for that port, or else `default`, with a `validation` in mode `AllowValidOnly`, the default) is refused with `Accepted=False reason=UnsupportedValue`, like an `HTTPS` listener in `Passthrough` mode: no route attaches to it. A `validation` in mode `AllowInsecureFallback` accepts any client, and is served so. For client certificates on every HTTPS connection, see [`proxy.https.tls.client_auth`](../tls/overview.md#client-certificates-mutual-tls). (since 0.16)

### HTTP listeners on their own port

> Since 0.16

By default, every `HTTP` listener is served on `proxy.http.listen_address`, whatever its `port`: a Service maps the listener's port to it, and the listener status names the port. To serve an `HTTP` listener on its own port instead, list that port in `proxy.gateway_ports.http`:

```yaml
proxy:
  gateway_ports:
    http: ["8080-8099"]
```

A listener on such a port is served there: Sōzune opens the port once a route is attached to the listener and closes it when none is left, and the routes attached to that listener answer on that port only. Two listeners on different ports can then carry routes on the same host and path. A redirect on such a listener that keeps the scheme and names no port keeps the listener's port in its `Location`. A listed port Sōzune cannot open (another process holds it) makes the listener `Accepted=False` with `PortUnavailable` and the reason, and Sōzune tries again on the next reload. A route attached to an `HTTPS` listener on `proxy.https.listen_address` and to an `HTTP` listener on its own port is served over HTTPS there, with no redirect on the main HTTP port for the names that listener admits — and none at all when the `HTTPS` listener admits every host, as a redirect on any host would take those names too.

### HTTPS listeners on their own port

> Since 0.16

`HTTPS` listeners work the same way with `proxy.gateway_ports.https`: by default they are all served on `proxy.https.listen_address`, and one on a port listed there is served on that port instead.

```yaml
proxy:
  gateway_ports:
    https: ["8443"]
```

Sōzune opens the port once a route is attached to the listener and closes it when none is left. The port serves every certificate Sōzune holds, its listener's included, with the TLS settings of `proxy.https`. The routes attached to that listener answer there only, over HTTPS alone: their plain HTTP requests are not redirected to it. `HTTPS` listeners on one such port are isolated as `HTTP` listeners are (see `spec.hostnames` below). A listed port Sōzune cannot open makes the listener `PortUnavailable`, as for an `HTTP` listener. The ACME `TLS-ALPN-01` challenge is answered on `proxy.https.listen_address` only.

### What's supported

- The watchers above, running cluster-wide and reacting to apply/delete events live.
- Multi-controller scoping via `controllerName: kemeter.io/sozune` (above).
- `spec.hostnames` — matched against the `Host` header of incoming requests. They are narrowed by the bound listener's `hostname`: a listener serving `*.example.com` drops a route hostname outside that suffix (since 0.15). `HTTP` listeners on one port, and `HTTPS` listeners on one port of `proxy.gateway_ports.https`, are isolated: a request goes to the listener whose `hostname` matches its host most closely, and only that listener's routes serve it. A route attached to a `*.example.com` listener therefore answers `404` for `abc.foo.example.com` when another `HTTP` listener of the Gateway, on the same port, takes `abc.foo.example.com` or `*.foo.example.com` — unless the route is attached to that listener too. A route with none, on a listener with none, serves every host, after the routes naming theirs. A wildcard takes one or more labels, as the spec says: `*.example.com` serves `a.b.example.com` too, unlike a Sōzune label's `*.`.
- `backendRef.port` — the Service port; requests go to the port its pods listen on (its `targetPort`), as its EndpointSlices give it.
- `parentRef.sectionName` / `parentRef.port` — bind the route to a specific `Gateway` listener (by listener `name` or `port`). A ref naming a listener the Gateway doesn't have is refused; an unset `sectionName` and `port` bind to the whole Gateway (any listener). (since 0.15)
- Listener `allowedRoutes` — only listeners that admit the route take it (see [below](#which-routes-a-listener-admits-allowedroutes)). (since 0.16)
- `spec.rules[].matches[].path` — `PathPrefix`, `Exact` and `RegularExpression`. A `RegularExpression` path must match the whole path, the query left out: `/api/v[0-9]+` matches `/api/v2` and `/api/v2?page=2`, but not `/api/v2/users` (since 0.16). One that does not compile drops the route with `Accepted=False reason=UnsupportedValue`.
- `spec.rules[].matches[].headers[]`, `matches[].queryParams[]`, `matches[].method` — a match can additionally require specific request headers, query parameters, and/or an HTTP method. Within one match these are ANDed with the path (and with each other). Header matches are routing conditions: a request that fails them goes on to the next rule or route. Rules are tried in the order the spec gives: the longer path first, then on the same path a rule with a method, then the one with more header matches, then the one with more query matches (since 0.16). Query matches are routing conditions too, for up to three per match on a rule without a path rewrite. A request that fails a method condition, a header match on `Host` or `Cookie` (which Sōzu cannot route on), or a query match Sōzu does not route on, gets `404`. Header and query matches support `type: Exact` (the default), presence-only (empty value) and `type: RegularExpression`, which must match the whole value (since 0.16). A regex header match is routed by Sōzu like any other; a regex query match is checked by the middleware. A regular expression that does not compile drops the route with `Accepted=False reason=UnsupportedValue`. All nine standard methods are supported. (since 0.15)
- Multiple `matches` per rule — Gateway API treats them as OR, so each match becomes its own sōzune entrypoint sharing the rule's backends.
- `spec.rules[].backendRefs[]` — `Service` kind only (the default). Cross-namespace `backendRefs` (`backendRef.namespace` differs from the route's namespace) require a `ReferenceGrant` in the target namespace (see [Cross-namespace backends](#cross-namespace-backends-referencegrant) below). A backendRef that cannot be used — another kind, another namespace without a grant, a Service that does not exist — keeps its share of the rule's requests, by its weight, answered `500`, and one whose Service has no ready pod its share answered `503`, as the spec requires: `svcb` and a Service that does not exist, both of weight 1, give one `500` every other request. A rule left with no usable backendRef, or declaring none, answers `500` — unless it redirects, which needs no backend; one whose usable backendRefs have no ready pod, and with no invalid one, is not served until a pod is ready. Such a rule goes through the Sōzune middleware. The route's `ResolvedRefs` says why (see [Status conditions](#status-conditions)).
- `backendRef.filters` — `requestHeaderModifier` and `responseHeaderModifier` edit the requests sent to that backendRef's pods and the responses they give, after the rule's own filters. When every backendRef of the rule that can take traffic carries the same ones, Sōzu makes them for the whole rule; when they differ, the route goes through the middleware, which makes each backend's. Another kind of filter on a backendRef drops the route (`Accepted=False reason=UnsupportedValue`). (since 0.16)
- `backendRef.weight` — the Service's share of the rule's traffic, as the spec defines it: `weight / Σ weights`, however many pods each Service runs (a Service of 3 pods weighted 90 against one of 1 pod weighted 10 is a 90/10 split). An unset weight is `1`; a weight of `0` sends the Service no traffic, and a rule whose backendRefs all weigh `0` forwards nothing (`503`). Each pod carries an integer weight of at most 2³¹−1, so a Service cannot outweigh another by more than 2³¹−1 times the other's pod count: a ratio past that is capped.
- `spec.rules[].timeouts` — `request` caps the whole request, from its arrival to the end of the response: the middleware, the client's body, every attempt, the response body, and a WebSocket handshake but not the tunnel after it. `backendRequest` caps each attempt on a backend, its response body included and the time the client takes to send the request body left out, as [`backendTimeout`](../middleware/backend-timeout.md) does. Past either, the client gets `504`, or a response cut short once it has started. `request: 0s` sets no request timeout, `backendRequest: 0s` no backend timeout. Such a rule goes through the middleware. (since 0.16)
- `spec.rules[].retry` — a request is retried up to `attempts` times after the first try (once when unset) on a refused or dropped connection, a `backendRequest` timeout, or a response whose status is in `codes`, waiting `backoff` before each retry; the last attempt's response is returned whatever its status. Each retry goes to a pod the request has not tried yet, while one is left. `timeouts.request` bounds the attempts and the waits together. Such a rule goes through the middleware, which keeps the request body, up to 1 MiB, to send it again: a larger one is streamed to one attempt, not retried. `retry` is in the experimental channel only (see [Prerequisites](#prerequisites)). See [Retry](../middleware/retry.md). (since 0.16)
- `spec.rules[].filters[]` — `requestRedirect`, `requestHeaderModifier`, `responseHeaderModifier`, `urlRewrite`, `requestMirror`, `cors` (see [HTTPRoute filters](#httproute-filters) below). `extensionRef` is not supported yet.
- Live reconciliation — apply/update/delete of any of these resources is reflected in routing within seconds, including when the target Service's pods come up after the route was created, or when a `Gateway` appears after the routes that depend on it.
- Status reporting — Sōzune writes standard conditions back onto the resources it owns, visible via `kubectl describe` / `kubectl get`:
  - `HTTPRoute` — for every `parentRef` Sōzune owns, `status.parents[]` carries `Accepted` and `ResolvedRefs` (`controllerName: kemeter.io/sozune`). Other controllers' entries are preserved untouched.
  - `TLSRoute`, `TCPRoute` and `UDPRoute` — the same. (since 0.16)
  - `Gateway` — `status.conditions[]` carries `Accepted` and `Programmed`: whether Sōzune owns the Gateway's `GatewayClass`, and whether its listeners are accepted. (since 0.15)
  - Gateway listeners — `status.listeners[]` carries, for each listener, `Accepted`, `Programmed` and `ResolvedRefs`, its route kinds and attached routes. (since 0.16)
  - `GatewayClass` — `status.conditions[]` carries `Accepted` on classes whose `controllerName` is `kemeter.io/sozune`. (since 0.15)

### Status conditions

**HTTPRoute** (`status.parents[].conditions[]`):

| Condition | Status | Reason | When |
|---|---|---|---|
| `Accepted` | `True` (`Accepted`) | Route is in scope (parent owned), filters are OK |
| `Accepted` | `False` (`UnsupportedValue`) | Route declares unsupported filters, or a match Sōzune cannot represent (a regular expression that does not compile) |
| `Accepted` | `False` (`NotAllowedByListeners`) | The `parentRef` names a Gateway Sōzune owns, but none of the listeners it selects is an `HTTP` or `HTTPS` listener that admits the route (see [`allowedRoutes`](#which-routes-a-listener-admits-allowedroutes)) (since 0.16) |
| `Accepted` | `False` (`NoMatchingParent`) | The `parentRef`'s `sectionName` / `port` names no listener of a Gateway Sōzune owns (since 0.16) |
| `Accepted` | `False` (`NoMatchingListenerHostname`) | No listener the route binds to admits any of its `hostnames` (since 0.16) |
| `ResolvedRefs` | `True` (`ResolvedRefs`) | All backendRefs resolved to ready endpoints |
| `ResolvedRefs` | `False` (`InvalidKind`) | A backendRef is not a `Service` (since 0.16) |
| `ResolvedRefs` | `False` (`RefNotPermitted`) | A backendRef names a Service of another namespace that no `ReferenceGrant` opens to the route (since 0.16) |
| `ResolvedRefs` | `False` (`BackendNotFound`) | A backendRef names a Service that does not exist, or one or more backendRefs has no ready endpoint yet — sōzune retries every 2 s |
| `ResolvedRefs` | `False` (`UnsupportedValue`) | Route was rejected because of unsupported filters |

`ResolvedRefs` is reported for a parent that refuses the route too: it speaks of the route's backendRefs, not of the parent.

Routes whose parent is not sōzune-owned receive **no status entry** from sōzune (per Gateway API spec — implementations only report on parents they own).

**TLSRoute** (`status.parents[].conditions[]`) (since 0.16): the same conditions, minus those about filters and matches, which a TLSRoute does not have. `NotAllowedByListeners` speaks of `TLS` listeners. A route on a listener port Sōzune does not serve stays `Accepted`: the listener's status says `PortUnavailable`.

**TCPRoute**, **UDPRoute** (`status.parents[].conditions[]`) (since 0.16): likewise, without hostnames: `NotAllowedByListeners` speaks of `TCP`, or `UDP`, listeners.

**Gateway** (`status.conditions[]`) (since 0.15):

| Condition | Status | Reason | When |
|---|---|---|---|
| `Accepted` | `True` (`Accepted`) | Gateway's `gatewayClassName` points at a class sōzune owns |
| `Programmed` | `True` (`Programmed`) | Same instant as acceptance — sōzune does not stage programming |
| `Accepted` | `True` (`ListenersNotValid`) | Some of its listeners are not accepted (see the listener conditions below), others are (since 0.16) |
| `Accepted`, `Programmed` | `False` (`ListenersNotValid`, `Invalid`) | None of its listeners is accepted (since 0.16) |
| `Accepted`, `Programmed` | `False` (`UnsupportedAddress`, `Invalid`) | An entry of `spec.addresses` has a type other than `IPAddress` and `Hostname` (since 0.16) |
| `Accepted`, `Programmed` | `False` (`InvalidParameters`, `Invalid`) | `spec.infrastructure.parametersRef` is set: Sōzune takes no infrastructure parameters (since 0.16) |
| `Programmed` | `False` (`AddressNotUsable`) | An entry of `spec.addresses` is not an address Sōzune publishes, or none is published yet (since 0.16) |
| `Programmed` | `False` (`AddressNotAssigned`) | An entry of `spec.addresses` has no value and Sōzune publishes no address of its type (since 0.16) |

With `publish_service` or `publish_addresses` set, `status.addresses` carries Sōzune's address, or those of `spec.addresses` (see [Ingress status](#ingress-status)). A Gateway whose spec cannot be served as written gets none. These conditions only report: Sōzune keeps serving the Gateway's routes. `spec.infrastructure.labels` and `annotations` are ignored, as Sōzune creates no resources per Gateway. (since 0.16)

**Gateway listeners** (`status.listeners[]`), one entry per listener (since 0.16):

- `supportedKinds` — the route kind the listener carries: `HTTPRoute` for `HTTP` and `HTTPS`, `TLSRoute` for `TLS`, `TCPRoute` for `TCP`, `UDPRoute` for `UDP`; none when its `allowedRoutes.kinds` leaves that kind out.
- `attachedRoutes` — how many routes select the listener through their `parentRefs` (by `sectionName`/`port`, or all of a Gateway's listeners when neither is set) and are admitted by its `allowedRoutes` and its `hostname`, whether or not the routes are accepted.

| Condition | Status | Reason | When |
|---|---|---|---|
| `Accepted`, `Programmed` | `True` (`Accepted`, `Programmed`) | An `HTTP` listener: on a port of `proxy.gateway_ports.http`, its routes are served there; on any other, on `proxy.http.listen_address`, which a Service usually maps the listener's port to — the message names that port. An `HTTPS` listener likewise, with `proxy.gateway_ports.https` and `proxy.https.listen_address`, when its certificateRefs resolve. A `TLS`/`TCP` listener on the port of a `proxy.tcp` entry or of `proxy.gateway_ports.tcp`, a `UDP` one on the port of a `proxy.udp` entry or of `proxy.gateway_ports.udp` |
| `Accepted`, `Programmed` | `False` (`PortUnavailable`, `Invalid`) | A `TLS`, `TCP` or `UDP` listener on a port no `proxy.tcp` / `proxy.udp` entry listens on and `proxy.gateway_ports` does not list — the message names the settings to change — or a listener on a port of `proxy.gateway_ports` Sōzune could not open, with the reason |
| `ResolvedRefs` | `True` (`ResolvedRefs`) | The listener's `allowedRoutes.kinds` is unset, or only lists the kind it carries, and an `HTTPS` listener's certificateRefs all resolve |
| `ResolvedRefs` | `False` (`InvalidRouteKinds`) | `allowedRoutes.kinds` lists a kind the listener's protocol cannot carry. If it leaves out the one it can, `Programmed` is `False` (`Invalid`) too: no route attaches |
| `ResolvedRefs` | `False` (`InvalidCertificateRef`, `RefNotPermitted`) | A certificateRef of an `HTTPS` listener, or of a `TLS` one in `Terminate` mode, cannot be used (see [HTTPS listeners](#https-listeners)); `Programmed` is `False` (`Invalid`) too |
| `Accepted`, `Programmed` | `False` (`UnsupportedValue`, `Invalid`) | An `HTTPS` listener in `Passthrough` mode, which belongs on a `TLS` listener (since 0.16; `UnsupportedProtocol` before) |
| `Accepted`, `Programmed` | `False` (`UnsupportedValue`, `Invalid`) | An `HTTPS` listener on a port where the Gateway asks for client certificates to be checked (`spec.tls.frontend`, see [HTTPS listeners](#https-listeners)) (since 0.16) |
| `Accepted`, `Programmed` | `False` (`UnsupportedProtocol`, `Invalid`) | Any other protocol |

**GatewayClass** (`status.conditions[]`) (since 0.15):

| Condition | Status | Reason | When |
|---|---|---|---|
| `Accepted` | `True` (`Accepted`) | `spec.controllerName` is `kemeter.io/sozune` |

Gateways and GatewayClasses that belong to another controller receive **no status entry** from sōzune.

### Which routes a listener admits (allowedRoutes)

> Since 0.16

A listener only takes the routes its `allowedRoutes` admits, for every route kind (HTTPRoute, GRPCRoute, TLSRoute, TCPRoute, UDPRoute). An HTTPRoute or a GRPCRoute only attaches through `HTTP` and `HTTPS` listeners, a TLSRoute through `TLS` ones, a TCPRoute through `TCP` ones and a UDPRoute through `UDP` ones:

| Field | Behaviour |
|---|---|
| `namespaces.from: Same` (the default) | Routes in the Gateway's own namespace only. |
| `namespaces.from: All` | Routes in any namespace. |
| `namespaces.from: Selector` | Routes in the namespaces whose labels match `namespaces.selector` (`matchLabels` and `matchExpressions` with `In`, `NotIn`, `Exists`, `DoesNotExist`), followed live as namespaces are relabelled. A missing selector, or one with another operator, admits no route. Sōzune needs to list and watch namespaces for this (see [Minimum RBAC](#minimum-rbac)). |
| `kinds` | Only the listed route kinds (group `gateway.networking.k8s.io`). Unset or empty, the listener's protocol decides. |

A route in another namespace that names a Gateway therefore needs `from: All` on the listeners it should attach to:

```yaml
listeners:
  - name: http
    protocol: HTTP
    port: 80
    allowedRoutes:
      namespaces:
        from: All
```

A `parentRef` none of whose listeners admits the route is not served; the route reports it with `Accepted=False` (`NotAllowedByListeners`).

### Cross-namespace backends (ReferenceGrant)

> Since 0.15

An `HTTPRoute` (or a `TLSRoute`, `TCPRoute`, `UDPRoute`) may reference a `Service` in another namespace via `backendRef.namespace`. Per the Gateway API spec, the *target* namespace must opt in with a `ReferenceGrant`: without one, the reference is a potential privilege escalation (any route author could route traffic to any Service cluster-wide), so Sōzune sends it no traffic and logs a `WARN`. On an HTTPRoute, that backendRef keeps its share of the rule's requests, by its weight, answered `500` (since 0.16). Same-namespace references never need a grant.

The grant lives in the namespace that owns the `Service` and names the route's namespace as trusted:

```yaml
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: allow-frontend-routes
  namespace: backend        # the Service's namespace
spec:
  from:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      namespace: frontend   # the HTTPRoute's namespace
  to:
    - group: ""
      kind: Service
```

With this applied, an `HTTPRoute` in `frontend` may target a `Service` in `backend`. Removing the grant revokes access on the next reconcile (the route falls back to `ResolvedRefs=False` with `RefNotPermitted`, and the backendRef's share of requests is answered `500`). Grants naming a non-`Service` `to` kind (e.g. `Secret`) do not authorise backendRefs. A `to` entry with a `name` opens that Service only.

### What's not supported (yet)

- HTTPRoute filter `extensionRef`. Declaring it (or a `requestRedirect` we can't represent, or `requestRedirect` combined with `urlRewrite` on the same rule, see below) causes Sōzune to drop the entire route with a `WARN` log line and surface `Accepted=False reason=UnsupportedValue` in the route status. Routing it as if the filter weren't there would silently rewrite user intent. (`requestRedirect`, `requestHeaderModifier`, `responseHeaderModifier`, `urlRewrite`, `requestMirror` and `cors` **are** supported — see [HTTPRoute filters](#httproute-filters).)

### HTTPRoute filters

| Filter | Supported | Notes |
|---|---|---|
| `requestRedirect` | Yes | Native frontend redirect (see below) |
| `requestHeaderModifier` | Yes | `set`, `add` and `remove` map directly (see below) |
| `responseHeaderModifier` | Yes | Same as above, on the response |
| `urlRewrite` | Yes | Transparent path/host rewrite (no redirect); `ReplaceFullPath`, `ReplacePrefixMatch`, `hostname` (see below) |
| `requestMirror` | Yes | A copy of each request to another Service, its answer ignored (see below) (since 0.16) |
| `cors` | Yes | Answers preflight requests and marks the responses for the origins it allows (see below) (since 0.16) |
| `extensionRef` | No | Route dropped with `Accepted=False reason=UnsupportedValue` |

A rule may combine a header modifier with **either** a `requestRedirect` **or** a `urlRewrite` (e.g. a `requestRedirect` together with a `requestHeaderModifier`); all are honoured together. `requestRedirect` and `urlRewrite` **conflict** — one redirects the client, the other transparently rewrites the forwarded request, and both target the same frontend rewrite — so a rule carrying both is rejected. A rule carrying any unsupported filter drops the whole route.

#### requestMirror

> Since 0.16

```yaml
filters:
  - type: RequestMirror
    requestMirror:
      backendRef:
        name: app-next
        port: 8080
```

Each request the rule forwards is copied to one ready pod of `app-next`, picked by weight as for a backend. The client gets the answer of the rule's own backends: the mirror's is discarded, and a mirror that is slow, down or has no ready pod changes nothing for the client. The copy carries the request as the backend gets it, headers edited by the rule's `requestHeaderModifier` and body included. Several `requestMirror` filters copy to each of their Services. A rule that redirects forwards nothing, so it copies nothing. A WebSocket upgrade is not copied: the copy would open a tunnel on the mirror with nobody at the other end.

Such a route goes through the Sōzune middleware, which copies the request body as it forwards it, part by part: a mirror that falls 64 parts behind the backend is cut off, its copy ended with an error, rather than slow the request. A copy gives up after the rule's `backendRequest` timeout, 30 s without one, and at most 1024 copies are under way at once, all mirrors together: past that, a request is not copied, so a slow mirror cannot pile them up. A `backendRef` the route cannot use (another namespace without a `ReferenceGrant`, a Service that does not exist) makes `ResolvedRefs=False`, and is not copied to; a mirror Service with no ready pod makes it `False` with `BackendNotFound` until one is ready.

`percent: 20`, or `fraction` (`numerator: 1`, `denominator: 3`; the denominator defaults to `100`), copies only that share of the requests, each drawn at random: with `percent: 20`, about one request in five. `percent: 0` copies none. Without either, every request is copied.

#### cors

> Since 0.16

```yaml
filters:
  - type: CORS
    cors:
      allowOrigins: ["https://app.example.com", "https://*.example.org"]
      allowMethods: [GET, POST]
      allowHeaders: [x-request-id]
      exposeHeaders: [x-total-count]
      allowCredentials: true
      maxAge: 3600
```

Lets pages of other origins call the rule's backends. A preflight request (`OPTIONS` with `Origin` and `Access-Control-Request-Method`) from an allowed origin is answered `204` by Sōzune, the backend never seeing it, with the `Access-Control-Allow-*` headers and `Access-Control-Max-Age` (`5` seconds when `maxAge` is unset). Any other request from an allowed origin goes to the backend, and its response gets `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials` when `allowCredentials` is `true`, and `Access-Control-Expose-Headers`. A preflight from any other origin is answered `204` too, without them, so the browser refuses the request it asks about; any other request from such an origin, or with no `Origin`, goes to the backend and gets no CORS header.

- `allowOrigins` lists `scheme://host[:port]` origins, compared without case, a missing port being the scheme's default. `*` allows any origin, the `null` of a sandboxed page included, `https://*` any host over HTTPS on port 443, and `https://*.example.org` any name below `example.org` (`app.example.org`, `a.b.example.org`), not `example.org` itself.
- `*` in `allowMethods` or `allowHeaders` allows any; `Authorization`, which browsers want named, is added next to it when a preflight asks for it. With `allowCredentials: true`, browsers read `*` literally, so Sōzune answers with the method and headers the preflight asks for instead, with the request's own origin rather than `*`, and, for `*` in `exposeHeaders`, with the names of the headers the response carries.
- Every response to an allowed origin is marked, an error Sōzune answers itself (a failed authentication, an unreachable backend) included, so the page can read it.
- The policy is the route's alone: the backend's own `Access-Control-*` headers are replaced, or removed for an origin the policy does not allow. Every response carries `Vary: Origin`, so a cache does not serve one origin's answer to another.

Such a route goes through the Sōzune middleware. The preflight is answered before any authentication the route has: browsers send it without credentials. A preflight is an `OPTIONS` request carrying none of the request's own headers: a rule whose matches name a method other than `OPTIONS`, or a header, does not take it, so declare the `cors` filter on a rule that matches the path alone, or one with `method: OPTIONS`. A rule that redirects answers every request with its redirect, preflights included, so its `cors` filter is not applied. A rule takes one `cors` filter: one with two is dropped with `Accepted=False reason=UnsupportedValue`.

#### requestRedirect

Sōzune maps the `requestRedirect` filter onto Sōzu's native frontend redirect — no extra middleware hop — except for a `303` or `307`, and a `replaceFullPath`, which the middleware answers so the request's query is kept. A rule may declare a redirect alongside its `backendRefs`:

```yaml
rules:
  - matches:
      - path:
          type: PathPrefix
          value: /
    filters:
      - type: RequestRedirect
        requestRedirect:
          scheme: https      # http→https is the common case
          hostname: new.example.com   # optional
          port: 8443                  # optional
    backendRefs:
      - name: web-svc
        port: 80
```

| `requestRedirect` field | Mapped to | Notes |
|---|---|---|
| `scheme` (`http` / `https`) | redirect scheme | omitted → preserve the request scheme |
| `statusCode` | redirect policy | `302` (the default the CRD sets) → temporary redirect (since 0.16), `301` → permanent redirect. `303` → see other, `307` → temporary redirect keeping the method, `308` → permanent redirect keeping the method (since 0.16). Sōzu answers `301`, `302` and `308` itself, the middleware `303` and `307`, and any redirect with `replaceFullPath` |
| `hostname` | `rewrite_host` | rewrites the `Location` authority |
| `port` | `rewrite_port` | rewrites the `Location` port |
| `path.replaceFullPath` | `rewrite_path` | replaces the whole `Location` path with a fixed value, the request's query kept: `/old?x=1` → `/new?x=1` |
| `path.replacePrefixMatch` | `rewrite_path` | swaps the matched prefix in the `Location` path and keeps the rest, as [`urlRewrite`](#urlrewrite) does. On a match that is not a `PathPrefix`, the route is dropped, as the spec says (since 0.16) |

A `requestRedirect` with a `statusCode` other than `301`, `302`, `303`, `307` and `308`, or on a match with query or header conditions Sōzu cannot route on (a prefix redirect with query matches, a header match on `Host` or `Cookie`), is treated as unsupported and the whole route is dropped (`Accepted=False reason=UnsupportedValue`): Sōzu answers a redirect itself, so these conditions would not be checked.

#### urlRewrite

Unlike `requestRedirect`, the `urlRewrite` filter is **transparent**: the backend receives the rewritten request and the client sees no redirect. A path rewrite maps onto Sōzu's native frontend `rewrite_path`, and a `hostname` rewrite onto its `rewrite_host`: neither adds a middleware hop.

```yaml
rules:
  - matches:
      - path:
          type: PathPrefix
          value: /api
    filters:
      - type: URLRewrite
        urlRewrite:
          hostname: internal.svc          # optional: rewrites the Host header
          path:
            type: ReplacePrefixMatch      # or ReplaceFullPath
            replacePrefixMatch: /v2
    backendRefs:
      - name: api-svc
        port: 80
```

| `urlRewrite` field | Mapped to | Notes |
|---|---|---|
| `hostname` | `rewrite_host` | rewrites the forwarded request's `Host` header to a fixed authority, the client's going in `X-Forwarded-Host` (since 0.16: such a rule no longer goes through the middleware, unless a `requestHeaderModifier` also edits `X-Forwarded-Host`) |
| `path.replaceFullPath` | `rewrite_path` | replaces the whole request path with a fixed value, regardless of trailing segments (`/api/users` with `ReplaceFullPath: /new` → `/new`) |
| `path.replacePrefixMatch` | `rewrite_path` | swaps the matched prefix and **keeps** the trailing segments (`/api/users` with prefix `/api`, `ReplacePrefixMatch: /v2` → `/v2/users`; `/api` exactly → `/v2`). Allowed with a `PathPrefix` match only: on another, the route is dropped |

When set, `urlRewrite` takes precedence over the `strip_prefix` / `add_prefix` Service-annotation knobs. `urlRewrite` cannot be combined with `requestRedirect` on the same rule (the route is dropped).

#### requestHeaderModifier / responseHeaderModifier

Header modifiers map onto Sōzu's native frontend header edits — no extra middleware hop, unless a rule's backendRefs carry different ones (see `backendRef.filters` above). `requestHeaderModifier` edits the request before it reaches the backend; `responseHeaderModifier` edits the response on the way back.

```yaml
rules:
  - filters:
      - type: RequestHeaderModifier
        requestHeaderModifier:
          set:
            - name: X-Env
              value: prod
          remove:
            - X-Debug
      - type: ResponseHeaderModifier
        responseHeaderModifier:
          set:
            - name: X-Powered-By
              value: sozune
    backendRefs:
      - name: web-svc
        port: 80
```

| Field | Mapped to | Notes |
|---|---|---|
| `set` | header set | overwrites the header with the given value |
| `remove` | header delete | maps to an empty-value frontend edit, which deletes the header |
| `add` | header append | adds the value next to the header's existing ones, which the backend reads as `existing,added` |

A `set` or `add` with an empty value cannot be represented — Sōzu reads an empty value as a delete — so it drops the route (`Accepted=False reason=UnsupportedValue`).

### How resolution works

When an `HTTPRoute` is applied, Sōzune resolves each `backendRef` to the ready pod IPs from the matching Service's `EndpointSlice`s. Sōzu requires `IpAddr` backends and refuses cluster-DNS hostnames, so a rule none of whose backendRefs has a ready endpoint (and none of which is invalid) registers no entrypoint and is retried every 2 seconds until the endpoints appear. Once at least one ready endpoint exists the rule becomes live without any user intervention. In a rule whose other backendRefs have ready pods, a Service with none keeps its share of the requests, answered `503` (since 0.16).

## Gateway API (GRPCRoute)

> Since 0.16

A `GRPCRoute` routes gRPC calls through the same `HTTP` and `HTTPS` listeners as an HTTPRoute, with the same hostnames, `parentRefs`, `allowedRoutes`, backendRefs and status. A backendRef in another namespace needs a `ReferenceGrant` whose `from` names `GRPCRoute`: one naming `HTTPRoute` does not open the Service to GRPCRoutes. Sōzune reaches its backends over HTTP/2 in cleartext (h2c), as gRPC servers expect. An `HTTPS` listener carries GRPCRoutes when its ALPN offers `h2`, as it does by default (see [`proxy.https.http2`](/documentation/tls/overview#http2)). A plain `HTTP` listener carries GRPCRoutes only with [`proxy.http.h2c: true`](/documentation/configuration/overview), which lets clients speak HTTP/2 in cleartext there: without it, its status does not list `GRPCRoute` among its `supportedKinds`, and a GRPCRoute attached only to it is refused with `NotAllowedByListeners`.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: GRPCRoute
metadata:
  name: echo
spec:
  parentRefs:
    - name: my-gateway
  hostnames:
    - grpc.example.com
  rules:
    - matches:
        - method:
            service: echo.v1.Echo
            method: Ping
      backendRefs:
        - name: echo
          port: 8080
```

A gRPC call is a request to `/<service>/<method>`, which is what a `method` match routes on:

| `method` match | Routes |
|---|---|
| `service` and `method` | that method of that service |
| `service` alone | every method of the service |
| `method` alone | that method of any service |
| `type: RegularExpression` | `service` and `method` matched as regular expressions, a missing one matching any name |

`headers` matches (`Exact` or `RegularExpression`), and the `requestHeaderModifier` and `responseHeaderModifier` filters, work as on an HTTPRoute. Only gRPC calls are routed, `POST` requests whose `content-type` is `application/grpc`: a rule without matches takes every call, not every request. A call no rule matches gets `UNIMPLEMENTED`.

An HTTPRoute and a GRPCRoute attached to the same listener with a hostname in common are not both served: the older one is, or the first by namespace and name when they are as old, and the other is refused with `Accepted=False reason=NotAllowedByListeners` until it is the only one left. A route refused for its own reasons takes no hostname from the other.

A `requestMirror` filter, and a backendRef that cannot take traffic (a Service that does not exist, another namespace without a `ReferenceGrant`), whose share of the calls is answered with an error, are served through the Sōzune middleware, which Sōzu reaches over h2c and which reaches the backends over h2c in turn, the calls and their trailers streamed (since 0.16; such a route was refused with `UnsupportedValue` before). The `extensionRef` filter is not supported.

Writing its status needs the `grpcroutes/status` RBAC (see [Minimum RBAC](#minimum-rbac)). Without the `grpcroutes` CRD, or the permission to list them, Sōzune skips the GRPCRoute watcher.

## Gateway API (TLSRoute)

> Since 0.15

`TLSRoute` routes TLS connections to different backends by the server name in the ClientHello, **without decrypting**. The client's handshake completes with the backend, against the backend's own certificate. Use it when the backend must own its certificates: end-to-end encryption to the service, a tenant terminating its own TLS, or a protocol Sōzune does not speak.

`TLSRoute` is `v1` in the Gateway API **standard** channel since v1.5, and `v1alpha2` in the **experimental** channel of earlier releases. Sōzune reads `v1` when the CRD serves it, `v1alpha2` otherwise (since 0.16; it read `v1alpha2` only before, so it served no TLSRoute on a v1.5 or later standard install). It probes for the CRD at startup and skips the watcher when it is absent.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: tlsgw
spec:
  gatewayClassName: sozune
  listeners:
    - name: passthrough
      protocol: TLS
      port: 8443
      tls:
        mode: Passthrough
---
apiVersion: gateway.networking.k8s.io/v1  # v1alpha2 before Gateway API v1.5
kind: TLSRoute
metadata:
  name: my-passthrough
spec:
  parentRefs:
    - name: tlsgw
      sectionName: passthrough
  hostnames:
    - app.example.com
  rules:
    - backendRefs:
        - name: my-service
          port: 8443
```

### Terminating TLS

> Since 0.16

A `TLS` listener in `Terminate` mode, the default, has Sōzune complete the handshake with the certificate its `tls.certificateRefs` name, as an [`HTTPS` listener](#https-listeners) does, and hand the backends the plaintext: a TLS client reaches a backend that speaks the protocol in the clear, a database or a broker for instance. The backend gets no SNI and no client address, only the connection Sōzune opens to it, and no ALPN protocol is negotiated with the client: a protocol that needs one, such as HTTP/2 over TLS, is not served this way.

```yaml
listeners:
  - name: postgres
    protocol: TLS
    port: 5432
    hostname: db.example.com
    tls:
      mode: Terminate
      certificateRefs:
        - name: db-tls      # a kubernetes.io/tls Secret
```

A TLSRoute on it is routed by SNI like any other, then sent to one of its backends by weight, the next one tried when a backend refuses the connection. The listener's routes are served once one of its certificateRefs resolves: its status says `ResolvedRefs=False` otherwise, as for an `HTTPS` listener. Like an `HTTPS` listener, it is refused on a port where the Gateway asks for client certificates to be checked (`spec.tls.frontend`, see [HTTPS listeners](#https-listeners)). Sōzune presents the certificate it holds for the name, which is the listener's own unless another certificate Sōzune serves covers the same name.

Listeners of both modes can share a port: each name is passed through or terminated by the listener whose `hostname` admits it.

### Which ports a Gateway is served on

A Gateway listener on port `8443` is served in one of two cases:

- **A `proxy.tcp` entry listens on that port.** Sōzune binds it at startup, and the entry's settings (`ip_allow_list`, `rate_limit`, `idle_timeout`, …) apply to the Gateway's routes.
- **`proxy.gateway_ports.tcp` lists the port.** Sōzune opens it once a route is served on the listener, and closes it when no route is left. Nothing else can open a port: the list is how you choose which ones a Gateway may take. (since 0.16)

```yaml
proxy:
  tcp:
    - name: tlsgw
      listen: 8443
  # Ports a Gateway may open on its own: single ports or inclusive ranges.
  gateway_ports:
    tcp: [5432, "9000-9099"]
    udp: ["5300-5399"]
```

A declared entry wins when both apply. A port opened from `gateway_ports` has none of the entry settings: declare a `proxy.tcp` entry to filter or rate-limit it.

With `proxy.https.passthrough`, a `TLS` listener on `proxy.https.listen_address` is served too, by the passthrough listener of the HTTPS port, next to the `HTTPS` listeners there: a ClientHello naming one of its routes is forwarded undecrypted, any other is served over HTTPS (see [Passthrough on the HTTPS port](/documentation/routing/tcp#passthrough-on-the-https-port)). (since 0.16)

A `TLSRoute` on a port in neither is tracked but not served: Sōzune logs which port it wanted, and the Gateway's listener status says `PortUnavailable` (see [Status conditions](#status-conditions)). Declare the listener or list the port and the route goes live on the next reload, with no need to re-apply it. If a listed port cannot be bound, because another process holds it, the listener status says `PortUnavailable` with the reason, and Sōzune tries again on the next reload.

### What is supported

| Aspect | Behaviour |
|---|---|
| `tls.mode` | `Passthrough`, forwarded undecrypted, and `Terminate`, the default, decrypted by Sōzune (see [Terminating TLS](#terminating-tls)) (since 0.16; `Passthrough` only before). |
| `hostnames` | Each becomes one SNI route. Exact names and a single leading `*.` wildcard label, per spec. A route with no hostname takes the `hostname` of the listener it binds; when neither names one, it serves nothing: there is no name to match a ClientHello against. |
| Listener `hostname` | Intersected with the route's hostnames, exactly as for HTTPRoute. |
| `backendRefs` | Service-typed, resolved to ready pod IPs. Cross-namespace refs need a [`ReferenceGrant`](#cross-namespace-backends-referencegrant). `weight` is the Service's share, divided between its pods; unset is `1`, `0` sends no traffic. |
| `parentRefs` | `sectionName` and `port` select a listener, as for HTTPRoute, among those whose [`allowedRoutes`](#which-routes-a-listener-admits-allowedroutes) admit the route. A route may bind listeners on several ports; each serves only the names its own `hostname` admits. |
| Invalid hostnames | A name Sōzu could not route (a wildcard beyond one leading `*.` label, `/`, an empty label, non-ASCII) is dropped with a warning; the route's other names still serve. |
| Unmatched SNI | Dropped. Once a listener carries SNI routes there is no catch-all — declare a route for every name you serve. See [Route by SNI](/documentation/routing/tcp#route-by-sni-tls-passthrough). |

`TLSRoute` has no matches, filters or paths — the SNI is the whole routing decision — so none of the HTTPRoute filter machinery applies. Its status reports `Accepted` and `ResolvedRefs` as an HTTPRoute's does (see [Status conditions](#status-conditions)); writing it needs the `tlsroutes/status` RBAC. (since 0.16)

## Gateway API (TCPRoute)

> Since 0.15

`TCPRoute` forwards a whole listener port to its backends — plain TCP, no SNI, no TLS, no matching. It is the raw-TCP counterpart to TLSRoute: where TLSRoute routes by the name in the ClientHello, TCPRoute routes nothing and hands the entire connection to its backend. A port takes one route: when several TCPRoutes bind the same listener port, the oldest is served, and the others, still `Accepted`, take over in turn when it goes.

`TCPRoute` is `v1` in the Gateway API **standard** channel since v1.6, and `v1alpha2` in the **experimental** channel of earlier releases. Sōzune reads `v1` when the CRD serves it, `v1alpha2` otherwise (since 0.16). The watcher probes for the CRD and skips quietly when it is absent.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: tcpgw
spec:
  gatewayClassName: sozune
  listeners:
    - name: raw
      protocol: TCP
      port: 5432
---
apiVersion: gateway.networking.k8s.io/v1  # v1alpha2 before Gateway API v1.6
kind: TCPRoute
metadata:
  name: my-db
spec:
  parentRefs:
    - name: tcpgw
      sectionName: raw
  rules:
    - backendRefs:
        - name: postgres
          port: 5432
```

### Which ports a Gateway is served on

Exactly as for TLSRoute: the Gateway's `TCP` listener port must match a `proxy.tcp` entry in `config.yaml`, or be listed in `proxy.gateway_ports.tcp` (see [Which ports a Gateway is served on](#which-ports-a-gateway-is-served-on)). A route on any other port is tracked but not served — the listener status says `PortUnavailable` — and goes live on the next reload once the port is declared or listed.

```yaml
proxy:
  tcp:
    - name: tcpgw
      listen: 5432
```

### What is supported

| Aspect | Behaviour |
|---|---|
| Listener | `protocol: TCP` only. A `TLS` or `HTTP` listener is ignored by TCPRoutes. |
| Routing | None — the whole port goes to the backend. One rule → one entrypoint. No hostnames, matches, or filters (a TCPRoute has none). |
| `backendRefs` | Service-typed, resolved to ready pod IPs. Cross-namespace refs need a [`ReferenceGrant`](#cross-namespace-backends-referencegrant). `weight` is the Service's share, divided between its pods; unset is `1`, `0` sends no traffic. |
| `parentRefs` | `sectionName` and `port` select a listener, among those whose [`allowedRoutes`](#which-routes-a-listener-admits-allowedroutes) admit the route. A route may bind listeners on several ports; each gets its own entrypoint. |
| Status | `Accepted` and `ResolvedRefs`, as for an HTTPRoute (see [Status conditions](#status-conditions)); writing it needs the `tcproutes/status` RBAC, `udproutes/status` for a UDPRoute. (since 0.16) |

## Gateway API (UDPRoute)

> Since 0.15

`UDPRoute` is the datagram counterpart to TCPRoute: it forwards a whole UDP listener port to its backends. Same shape, same constraints — the only difference is the listener protocol (`UDP`) and that it resolves against `proxy.udp` listeners rather than `proxy.tcp`. Likewise, when several UDPRoutes bind the same listener port, the oldest is served.

`UDPRoute`, like TCPRoute, is `v1` in the standard channel since v1.6 and `v1alpha2` in the experimental channel before; Sōzune reads either (since 0.16). The watcher probes for the CRD and skips quietly when it is absent.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: udpgw
spec:
  gatewayClassName: sozune
  listeners:
    - name: dns
      protocol: UDP
      port: 53
---
apiVersion: gateway.networking.k8s.io/v1  # v1alpha2 before Gateway API v1.6
kind: UDPRoute
metadata:
  name: my-dns
spec:
  parentRefs:
    - name: udpgw
      sectionName: dns
  rules:
    - backendRefs:
        - name: coredns
          port: 53
```

The Gateway's `UDP` listener port must match a `proxy.udp` entry in `config.yaml`, or be listed in `proxy.gateway_ports.udp`, exactly as TCPRoute requires a `proxy.tcp` entry or a port of `proxy.gateway_ports.tcp`:

```yaml
proxy:
  udp:
    - name: dns
      listen: 53
```

Support is the same as TCPRoute — one catch-all entrypoint per rule, Service-typed backends, `ReferenceGrant` for cross-namespace, no hostnames or filters, the same status — on a `UDP` listener.

## ACME / Let's Encrypt

When a Service is annotated with `sozune.http.<svc>.tls=true`, or an Ingress declares `spec.tls[].hosts` in an entry without `secretName`, Sōzune provisions a certificate for the declared hostnames. A hostname served with a Secret's certificate — an Ingress `secretName`, a Gateway `HTTPS` listener's `certificateRefs` — gets none from ACME. The HTTP-01 challenge responder runs inside the Sōzune pod, so:

- Sōzune must be reachable on port 80 from the public internet for the challenge to succeed.
- `acme.certs_dir` should point to a `PersistentVolume` so issued certs survive pod restarts.

Refer to [ACME / Let's Encrypt](/documentation/tls/acme) for the full setup.

## Limitations

- **Multi-cluster.** A single Sōzune instance watches a single API server. Run one Sōzune per cluster.
- **EndpointSlice required.** Kubernetes ≥ 1.21 only — the deprecated `Endpoints` API is not consumed.
- **Cross-namespace backends not supported on Ingress.** Backends must live in the same namespace as the Ingress, per the Kubernetes spec. (HTTPRoute supports cross-namespace `backendRefs` when authorised by a [`ReferenceGrant`](#cross-namespace-backends-referencegrant).)
- **Gateway API: the `extensionRef` filter is not yet implemented.** `GatewayClass`, `Gateway`, `HTTPRoute`, `GRPCRoute`, `TLSRoute`, `TCPRoute`, `UDPRoute` and `ReferenceGrant` are supported, as are the `requestRedirect`, `requestHeaderModifier`, `responseHeaderModifier`, `urlRewrite`, `requestMirror` and `cors` filters. See the Gateway API section above for details.
- **TLSRoute, TCPRoute and UDPRoute serve on a port you allow.** The listener's port must be bound by a `proxy.tcp` / `proxy.udp` entry, or listed in `proxy.gateway_ports`, or, for a `TLS` listener, be the HTTPS port with `proxy.https.passthrough` — Sōzune opens no other port from a Gateway. See [Gateway API (TLSRoute)](#gateway-api-tlsroute) and [Gateway API (TCPRoute)](#gateway-api-tcproute).

## Environment variables

| Field | Env var |
|---|---|
| `providers.kubernetes.enabled` | `SOZUNE_PROVIDER_KUBERNETES_ENABLED` |
| `providers.kubernetes.kubeconfig` | `SOZUNE_PROVIDER_KUBERNETES_KUBECONFIG` |
| `providers.kubernetes.namespace` | `SOZUNE_PROVIDER_KUBERNETES_NAMESPACE` |
| `providers.kubernetes.ingress_class` | `SOZUNE_PROVIDER_KUBERNETES_INGRESS_CLASS` |
| `providers.kubernetes.expose_by_default` | `SOZUNE_PROVIDER_KUBERNETES_EXPOSE_BY_DEFAULT` |
| `providers.kubernetes.publish_service` | `SOZUNE_PROVIDER_KUBERNETES_PUBLISH_SERVICE` (since 0.16) |
