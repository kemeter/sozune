#!/usr/bin/env bash
#
# Functional test orchestrator for sozune.
# Builds the binary, spins up backend containers via docker compose,
# starts sozune, then runs all suite scripts in order.
#
# Requirements: docker, curl, cargo

set -euo pipefail

E2E_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$E2E_DIR/lib.sh"

AUTHELIA_CONFIG_DIR="$(mktemp -d -t sozune-authelia-XXXXXX)"
export AUTHELIA_CONFIG_DIR

# Holds the wildcard certificate served from proxy.https.tls.certificates.
TLS_CERT_DIR="$(mktemp -d -t sozune-tls-XXXXXX)"
export TLS_CERT_DIR

cleanup() {
    log "Cleaning up..."
    if [[ -n "${SOZUNE_PID:-}" ]] && kill -0 "$SOZUNE_PID" 2>/dev/null; then
        kill "$SOZUNE_PID" 2>/dev/null || true
        wait "$SOZUNE_PID" 2>/dev/null || true
    fi
    docker compose -p "$COMPOSE_PROJECT" -f "$COMPOSE_FILE" down --remove-orphans 2>/dev/null || true
    rm -f "$COMPOSE_FILE" "$CONFIG_FILE"
    rm -rf "$TLS_CERT_DIR"
    # Authelia runs as root inside the container, so cleanup needs the same.
    if [[ -d "$AUTHELIA_CONFIG_DIR" ]]; then
        docker run --rm -v "$AUTHELIA_CONFIG_DIR:/c" alpine:latest \
            sh -c 'rm -rf /c/* /c/.[!.]* 2>/dev/null || true' >/dev/null 2>&1 || true
        rmdir "$AUTHELIA_CONFIG_DIR" 2>/dev/null || true
    fi
}
trap cleanup EXIT

# -- Pre-flight cleanup --
# A previous run that was killed (timeout, Ctrl-C, crash) never fires its EXIT
# trap, leaving orphaned containers and a stray sōzune behind. Those poison the
# next run: the compose project name is reused, so stale backends linger and the
# proxy routes to the wrong instance. Purge any leftovers up front so every run
# starts from a clean slate, regardless of how the last one ended.
log "Pre-flight cleanup of any leftovers from a previous run..."
docker compose -p "$COMPOSE_PROJECT" -f "$COMPOSE_FILE" down --remove-orphans 2>/dev/null || true
# Also drop any container still carrying the functest compose-project label, in
# case the compose file path changed since the orphaned run was started.
_STALE=$(docker ps -aq --filter "label=com.docker.compose.project=$COMPOSE_PROJECT" 2>/dev/null || true)
[[ -n "$_STALE" ]] && docker rm -f $_STALE >/dev/null 2>&1 || true
# Kill a stray debug sōzune bound to the functest middleware/proxy ports.
pkill -f "$PROJECT_DIR/target/debug/sozune" 2>/dev/null || true

# -- Build --
log "Building sozune..."
cargo build --quiet --manifest-path "$PROJECT_DIR/Cargo.toml" 2>&1
SOZUNE_BIN="$PROJECT_DIR/target/debug/sozune"
if [[ ! -x "$SOZUNE_BIN" ]]; then
    echo "Build failed: $SOZUNE_BIN not found"
    exit 1
fi

# Build the e2e WASM plugin guest (skipped gracefully if the wasm target or
# rustup is unavailable; the wasm suite then reports the dependency as missing).
WASM_GUEST_DIR="$E2E_DIR/plugins/header-guest"
WASM_PLUGIN_FILE="$WASM_GUEST_DIR/target/wasm32-unknown-unknown/release/header_guest.wasm"
export WASM_PLUGIN_FILE
if rustup target list --installed 2>/dev/null | grep -q wasm32-unknown-unknown; then
    log "Building e2e WASM plugin guest..."
    cargo build --quiet --release --target wasm32-unknown-unknown \
        --manifest-path "$WASM_GUEST_DIR/Cargo.toml" 2>&1 || true
fi

# -- Config files --
log "Generating test config files..."

# A test CA signs the server certificate: recent curl and OpenSSL refuse a
# self-signed certificate that is its own CA as the server's. fullchain.pem
# holds both, and the tests trust it with --cacert.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=func-test CA" \
    -keyout "$TLS_CERT_DIR/ca.key" -out "$TLS_CERT_DIR/ca.pem" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj "/CN=func-test.localhost" \
    -keyout "$TLS_CERT_DIR/privkey.pem" -out "$TLS_CERT_DIR/server.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:*.func-test.localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' \
    > "$TLS_CERT_DIR/server.ext"
openssl x509 -req -in "$TLS_CERT_DIR/server.csr" -CA "$TLS_CERT_DIR/ca.pem" \
    -CAkey "$TLS_CERT_DIR/ca.key" -CAcreateserial -days 1 -extfile "$TLS_CERT_DIR/server.ext" \
    -out "$TLS_CERT_DIR/server.pem" >/dev/null 2>&1
cat "$TLS_CERT_DIR/server.pem" "$TLS_CERT_DIR/ca.pem" > "$TLS_CERT_DIR/fullchain.pem"

cat > "$CONFIG_FILE" <<EOF
providers:
  docker:
    enabled: true
    expose_by_default: false
  config_file:
    enabled: false

api:
  enabled: true
  listen_address: "127.0.0.1:$API_PORT"
  users:
    - name: "$API_USER"
      hash: "$API_PASSWORD_HASH"
      role: admin

proxy:
  http:
    listen_address: $HTTP_PORT
    # Cleartext HTTP/2 with prior knowledge next to HTTP/1.x (38-h2c.sh).
    h2c: true
    error_pages:
      "404": "<html><body><h1>sozune custom 404</h1></body></html>"
  https:
    listen_address: $HTTPS_PORT
    # TLS passthrough on the HTTPS port too (34-https-passthrough.sh): every
    # HTTPS test goes through the TLS gate.
    passthrough: true
    tls:
      min_version: "1.3"
      certificates:
        - cert_file: $TLS_CERT_DIR/fullchain.pem
          key_file: $TLS_CERT_DIR/privkey.pem
  tcp:
    - name: tcpecho
      listen: $TCP_ECHO_PORT
    - name: tcprr
      listen: $TCP_RR_PORT
    - name: tcpallow
      listen: $TCP_ALLOW_PORT
      ip_allow_list: ["127.0.0.1/32"]
    - name: tcpdeny
      listen: $TCP_DENY_PORT
      ip_allow_list: ["10.0.0.0/8"]
    - name: tcpflood
      listen: $TCP_FLOOD_PORT
      rate_limit:
        max_conns: 2
        per_seconds: 60
    - name: tcpsni
      listen: $TCP_SNI_PORT
      sni_preread_timeout: 5
      sni_preread_max_bytes: 16384
    - name: tcpshared
      listen: $TCP_SHARED_PORT
    - name: tcplimited
      listen: $TCP_LIMITED_PORT
      max_connections_per_ip: 1
  udp:
    - name: udpecho
      listen: $UDP_ECHO_PORT
  max_buffers: 500
  buffer_size: 16393
  startup_delay_ms: 1000
  cluster_setup_delay_ms: 200

middleware:
  port: $MIDDLEWARE_PORT

# Named middlewares every label provider's routes can reference (50).
middlewares:
  shared:
    headers.response.X-Shared: static
EOF

# Declare the WASM plugin only if its guest was built, so the rest of the suite
# still runs on systems without the wasm target.
if [[ -f "$WASM_PLUGIN_FILE" ]]; then
    cat >> "$CONFIG_FILE" <<EOF

plugins:
  headerguest:
    path: $WASM_PLUGIN_FILE
    # Declares a per-tenant outbound key so the route below exercises the
    # network-extension activation and the per-route allow-list rebuild path
    # (with_route_config) without needing a guest that actually calls out.
    outbound_host_keys: ["umami_host"]
    # Skip the plugin for JS assets: a request to *.js must not carry the
    # guest's response header, proving the plugin is bypassed entirely.
    skip_paths: ["*.js"]
EOF
fi

# -- Authelia config (mounted as a volume so $-prefixed argon2 hashes survive
#    docker-compose interpolation) --
cat > "$AUTHELIA_CONFIG_DIR/configuration.yml" <<EOF
server:
  address: "tcp://0.0.0.0:9091/"
log:
  level: warn
# The suite must not depend on the host clock or on reaching an NTP server.
ntp:
  disable_startup_check: true
identity_validation:
  reset_password:
    jwt_secret: a_very_long_jwt_secret_at_least_64_characters_long_blah_blah_blah_blah
authentication_backend:
  file:
    path: /config/users.yml
access_control:
  default_policy: deny
  rules:
    - domain: $HOST_FAUTH
      policy: one_factor
session:
  cookies:
    - domain: func-test.localhost
      authelia_url: https://$HOST_AUTHELIA
      default_redirection_url: https://$HOST_FAUTH
  secret: a_very_long_session_secret_at_least_64_characters_long_blah_blah_blah_blah
  expiration: 1h
  inactivity: 5m
storage:
  encryption_key: another_very_long_encryption_key_at_least_64_characters_long_blah_blah
  local:
    path: /config/db.sqlite3
notifier:
  filesystem:
    filename: /config/notifications.txt
EOF

# argon2id hash of "alicepass". Generated once with:
#   docker run --rm authelia/authelia:latest \
#     authelia crypto hash generate argon2 --password 'alicepass'
cat > "$AUTHELIA_CONFIG_DIR/users.yml" <<'USERS_EOF'
users:
  alice:
    disabled: false
    displayname: "Alice"
    password: "$argon2id$v=19$m=65536,t=3,p=4$1Jn+sBXzxE3Rm+uYmtWTVg$mvYLvk5lHWYCBKRh5eXjQ2QSOM5EoImMtzKD7U4ixmc"
    email: alice@func-test.localhost
    groups:
      - admins
USERS_EOF

cat > "$COMPOSE_FILE" <<EOF
services:
  svca:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svca.host=$HOST_A"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svcb:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcb.host=$HOST_B"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-tls:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svctls.host=$HOST_TLS"
      - "sozune.http.svctls.tls=true"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-auth:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcauth.host=$HOST_AUTH"
      - "sozune.http.svcauth.auth.basic=admin:2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b,bob:\$\$hmac-sha256\$\$000102030405060708090a0b0c0d0e0f\$\$82982a66117194779530810abe4a7be385cb0f8c2e44eb4f39700f69846d2871"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-headers:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcheaders.host=$HOST_HEADERS"
      - "sozune.http.svcheaders.headers.X-Custom-Test=hello-sozune"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-wasm:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcwasm.host=$HOST_WASM"
      - "sozune.http.svcwasm.plugins=headerguest"
      # Per-tenant outbound host: a public URL that must be accepted and merged
      # into this route's effective allow-list without breaking routing.
      - "sozune.http.svcwasm.plugins.headerguest.umami_host=https://umami.alpacode.io"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-headers-response:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcheadresp.host=$HOST_HEADERS_RESPONSE"
      - "sozune.http.svcheadresp.headers.response.X-Powered-By=sozune"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-headers-both:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcheadboth.host=$HOST_HEADERS_BOTH"
      - "sozune.http.svcheadboth.headers.both.X-Trace=tracevalue"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-headers-delete:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcheaddel.host=$HOST_HEADERS_DELETE"
      - "sozune.http.svcheaddel.headers.User-Agent="
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-strip:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcstrip.host=$HOST_STRIP"
      - "sozune.http.svcstrip.path=/api"
      - "sozune.http.svcstrip.stripPrefix=true"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-add-prefix:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcaddprefix.host=$HOST_ADD_PREFIX"
      - "sozune.http.svcaddprefix.addPrefix=/foo"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-redirect:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcredirect.host=$HOST_REDIRECT"
      - "sozune.http.svcredirect.httpsRedirect=true"
      # Same container, a second route that closes every connection.
      - "sozune.http.svcclose.host=$HOST_CLOSE"
      - "sozune.http.svcclose.redirect=close"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-ratelimit:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcratelimit.host=$HOST_RATELIMIT"
      - "sozune.http.svcratelimit.ratelimit.average=5"
      - "sozune.http.svcratelimit.ratelimit.burst=3"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-inflight:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcinflight.host=$HOST_INFLIGHT"
      - "sozune.http.svcinflight.inFlightReq=2"
      # Generous backend timeout so the slow "?wait=" probe requests below
      # actually hold their in-flight slots instead of being cut at the 2s
      # default — otherwise the slots free before the over-limit probe lands.
      - "sozune.http.svcinflight.backendTimeout=10000"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-compress:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svccompress.host=$HOST_COMPRESS"
      - "sozune.http.svccompress.compress=true"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-timeout:
    image: kennethreitz/httpbin
    labels:
      - "sozune.enable=true"
      - "sozune.http.svctimeout.host=$HOST_TIMEOUT"
      - "sozune.http.svctimeout.backendTimeout=2000"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-regex:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcregex.host=$HOST_REGEX"
      - "sozune.http.svcregex.pathRegex=/users/[0-9]+"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-mixed:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcmixed.host=$HOST_MIXED_SUFFIX,*.$HOST_MIXED_SUFFIX"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-hostregex:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svchostregex.host=/cdn[0-9]+/.$HOST_HOSTREGEX_SUFFIX"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-ws:
    image: jmalloc/echo-server
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcws.host=$HOST_WS"
      - "sozune.http.svcws.port=8080"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-sse:
    image: dunglas/mercure:v0.16
    environment:
      SERVER_NAME: ":80"
      MERCURE_PUBLISHER_JWT_KEY: "!ChangeThisMercureHubJWTSecretKey!"
      MERCURE_SUBSCRIBER_JWT_KEY: "!ChangeThisMercureHubJWTSecretKey!"
      MERCURE_EXTRA_DIRECTIVES: |
        cors_origins *
        anonymous
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcsse.host=$HOST_SSE"
      - "sozune.http.svcsse.port=80"
      - "sozune.http.svcsse.backendTimeout=0"
      - "sozune.http.svcssegz.host=$HOST_SSE_GZ"
      - "sozune.http.svcssegz.port=80"
      - "sozune.http.svcssegz.backendTimeout=0"
      - "sozune.http.svcssegz.compress=true"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  authelia:
    image: authelia/authelia:latest
    # Map 9091 onto the host so sozune (running on the host, not inside the
    # compose network) can reach Authelia's verify endpoint directly.
    ports:
      - "127.0.0.1:$AUTHELIA_HOST_PORT:9091"
    volumes:
      - "$AUTHELIA_CONFIG_DIR:/config"
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcauthelia.host=$HOST_AUTHELIA"
      - "sozune.http.svcauthelia.port=9091"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-errorpages:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcerrorpages.host=$HOST_ERRORPAGES"
      - "sozune.http.svcerrorpages.errorPages.503=<html>cluster maintenance</html>"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-match:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcmatch.host=$HOST_MATCH"
      - "sozune.http.svcmatch.matchHeaders=X-Env:prod"
      - "sozune.http.svcmatch.matchQuery=version:2"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  # Same host and path: the X-Canary header picks the second one.
  svc-canary-stable:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: stable
    labels:
      - "sozune.enable=true"
      - "sozune.http.canarystable.host=$HOST_CANARY"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-canary:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: canary
    labels:
      - "sozune.enable=true"
      - "sozune.http.canary.host=$HOST_CANARY"
      - "sozune.http.canary.matchHeaders=X-Canary"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  # Same host and path: an X-Version header matching v[0-9]+ whole picks the
  # second one.
  svc-header-regex-stable:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: regexstable
    labels:
      - "sozune.enable=true"
      - "sozune.http.regexstable.host=$HOST_MATCH_REGEX"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-header-regex:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: regexversion
    labels:
      - "sozune.enable=true"
      - "sozune.http.regexversion.host=$HOST_MATCH_REGEX"
      - "sozune.http.regexversion.matchHeadersRegex.X-Version=v[0-9]+"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  # svc-mirror-shadow gets a copy of each GET of svc-mirrored, and logs its
  # request line and its x-sozune-mirror header.
  # whoami: "POST /health" with a status sets what "GET /health" answers.
  # Its errors are replaced by a page of the route's (40-backend-error-pages.sh).
  svc-backend-errors:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.backenderrors.host=$HOST_BACKEND_ERRORS"
      - "sozune.http.backenderrors.errors.status=500-599,404"
      - "sozune.http.backenderrors.errors.page=<html>sozune backend error page</html>"
      - "sozune.http.backenderrorsurl.host=$HOST_BACKEND_ERRORS_URL"
      - "sozune.http.backenderrorsurl.errors.status=503"
      - "sozune.http.backenderrorsurl.errors.url=http://127.0.0.1:$ERROR_PAGES_HOST_PORT/{status}?from={url}"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  # Serves the pages of backenderrorsurl: whoami echoes the request line.
  svc-error-pages-server:
    image: traefik/whoami
    ports:
      - "127.0.0.1:$ERROR_PAGES_HOST_PORT:80"

  # An nginx that speaks HTTP/1.1 and h2c, and answers its protocol: its
  # /health is only healthy over HTTP/2. Routes with scheme=h2c reach it
  # over h2c (41-h2c-backends.sh).
  svc-h2c:
    image: nginx:1.27-alpine
    configs:
      - source: h2c-nginx
        target: /etc/nginx/conf.d/default.conf
    labels:
      - "sozune.enable=true"
      - "sozune.http.h2c.host=$HOST_H2C"
      - "sozune.http.h2c.scheme=h2c"
      - "sozune.http.h2cmw.host=$HOST_H2C_MW"
      - "sozune.http.h2cmw.scheme=h2c"
      - "sozune.http.h2cmw.headers.X-Through=middleware"
      - "sozune.http.h2ccheck.host=$HOST_H2C_CHECK"
      - "sozune.http.h2ccheck.scheme=h2c"
      - "sozune.http.h2ccheck.healthCheck.path=/health"
      - "sozune.http.h2ccheck.healthCheck.interval=1000"
      - "sozune.http.h2ccheckhttp1.host=$HOST_H2C_CHECK_HTTP1"
      - "sozune.http.h2ccheckhttp1.healthCheck.path=/health"
      - "sozune.http.h2ccheckhttp1.healthCheck.interval=1000"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  # A gRPC server (h2c on 9000), called through Sōzune by grpcurl.
  svc-grpc:
    image: moul/grpcbin:latest
    labels:
      - "sozune.enable=true"
      - "sozune.http.grpc.host=$HOST_GRPC"
      - "sozune.http.grpc.port=9000"
      - "sozune.http.grpc.scheme=h2c"
      - "sozune.http.grpchcnone.host=$HOST_GRPC_HC_NONE"
      - "sozune.http.grpchcnone.port=9000"
      - "sozune.http.grpchcnone.scheme=h2c"
      - "sozune.http.grpchcnone.healthCheck.mode=grpc"
      - "sozune.http.grpchcnone.healthCheck.interval=1000"
      - "sozune.http.grpcretry.host=$HOST_GRPC_RETRY"
      - "sozune.http.grpcretry.port=9000"
      - "sozune.http.grpcretry.scheme=h2c"
      - "sozune.http.grpcretry.retry.attempts=2"
      - "sozune.http.grpcwasm.host=$HOST_GRPC_WASM"
      - "sozune.http.grpcwasm.port=9000"
      - "sozune.http.grpcwasm.scheme=h2c"
      - "sozune.http.grpcwasm.plugins=headerguest"
      # Nothing listens on 9999: the middleware (there for the retry)
      # answers the call itself.
      - "sozune.http.grpcdown.host=$HOST_GRPC_DOWN"
      - "sozune.http.grpcdown.port=9999"
      - "sozune.http.grpcdown.scheme=h2c"
      - "sozune.http.grpcdown.retry.attempts=2"
      - "sozune.http.grpclimited.host=$HOST_GRPC_LIMITED"
      - "sozune.http.grpclimited.port=9000"
      - "sozune.http.grpclimited.scheme=h2c"
      - "sozune.http.grpclimited.ratelimit.average=1"
      - "sozune.http.grpclimited.ratelimit.burst=2"
      - "sozune.http.grpcweb.host=$HOST_GRPC_WEB"
      - "sozune.http.grpcweb.port=9000"
      - "sozune.http.grpcweb.grpcWeb.allowOrigins=https://app.example"
      - "sozune.http.grpcwebdown.host=$HOST_GRPC_WEB_DOWN"
      - "sozune.http.grpcwebdown.port=9999"
      - "sozune.http.grpcwebdown.grpcWeb=true"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  # CORS from labels (47-cors-labels.sh): Sōzune's names on cors, Traefik's
  # headers.accessControl* ones on corstraefik.
  svc-cors:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.cors.host=$HOST_CORS"
      - "sozune.http.cors.cors.allowOrigins=https://app.example"
      - "sozune.http.cors.cors.allowMethods=GET,POST"
      - "sozune.http.cors.cors.allowHeaders=x-request-id"
      - "sozune.http.cors.cors.exposeHeaders=x-total-count"
      - "sozune.http.cors.cors.maxAge=600"
      - "sozune.http.corstraefik.host=$HOST_CORS_TRAEFIK"
      - "sozune.http.corstraefik.headers.accessControlAllowOriginList=https://app.example"
      - "sozune.http.corstraefik.headers.accessControlAllowMethods=GET"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  # Buffering (48-buffering.sh): bufferreq takes request bodies of at most
  # 1000 bytes, bufferresp answers of at most 50 (whoami's are longer).
  svc-buffer:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.bufferreq.host=$HOST_BUFFER_REQ"
      - "sozune.http.bufferreq.buffering.maxRequestBodyBytes=1000"
      - "sozune.http.bufferresp.host=$HOST_BUFFER_RESP"
      - "sozune.http.bufferresp.buffering.maxResponseBodyBytes=50"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  # serviceWeight (49-service-weight.sh): two replicas of stable and one of
  # canary, each service weighing 1: canary takes half, not a third.
  svc-sw-stable:
    image: traefik/whoami
    environment:
      - WHOAMI_NAME=stable
    deploy:
      replicas: 2
    labels:
      - "sozune.enable=true"
      - "sozune.http.sw.host=$HOST_SERVICE_WEIGHT"
      - "sozune.http.sw.serviceWeight=1"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-sw-canary:
    image: traefik/whoami
    environment:
      - WHOAMI_NAME=canary
    labels:
      - "sozune.enable=true"
      - "sozune.http.sw.host=$HOST_SERVICE_WEIGHT"
      - "sozune.http.sw.serviceWeight=1"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  # Named middlewares (50-middlewares.sh): one from static config, one
  # defined here, chained; a route's own label wins over a middleware's.
  svc-middlewares:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.middlewares.local.headers.response.X-Local=container"
      - "sozune.middlewares.both.chain=shared,local"
      - "sozune.http.mwchain.host=$HOST_MW_CHAIN"
      - "sozune.http.mwchain.middlewares=both"
      - "sozune.http.mwown.host=$HOST_MW_OWN"
      - "sozune.http.mwown.middlewares=shared"
      - "sozune.http.mwown.headers.response.X-Shared=own"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  # etcd serves the gRPC health service on its client port: SERVING
  # (42-grpc-health-checks.sh). grpcbin above has none (UNIMPLEMENTED).
  svc-etcd:
    image: quay.io/coreos/etcd:v3.5.17
    command:
      - etcd
      - --listen-client-urls=http://0.0.0.0:2379
      - --advertise-client-urls=http://127.0.0.1:2379
    labels:
      - "sozune.enable=true"
      - "sozune.http.grpchc.host=$HOST_GRPC_HC"
      - "sozune.http.grpchc.port=2379"
      - "sozune.http.grpchc.scheme=h2c"
      - "sozune.http.grpchc.healthCheck.mode=grpc"
      - "sozune.http.grpchc.healthCheck.interval=1000"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-mirrored:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.mirrored.host=$HOST_MIRROR"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-mirror-shadow:
    image: alpine
    configs:
      - source: mirror-shadow
        target: /shadow.sh
    command:
      - sh
      - -c
      - "i() { apk add --no-cache socat >/dev/null 2>&1; }; { i || { sleep 2; i; } || { sleep 5; i; }; } &&
         exec socat TCP-LISTEN:8080,fork,reuseaddr SYSTEM:'sh /shadow.sh'"
    labels:
      - "sozune.enable=true"
      - "sozune.http.mirroredshadow.mirrorOf=mirrored"
      - "sozune.http.mirroredshadow.port=8080"
      - "sozune.http.mirroredshadow.mirrorMethods=GET"
      - "sozune.http.mirroredshadow.mirrorFraction=1/1"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-query-regex:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.queryregex.host=$HOST_QUERY_REGEX"
      - "sozune.http.queryregex.matchQueryRegex.page=[0-9]+"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-ipallow:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcipallow.host=$HOST_IPALLOW"
      - "sozune.http.svcipallow.ipAllowList=127.0.0.1,10.0.0.0/8"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-ipallow-deny:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcipallowdeny.host=$HOST_IPALLOW_DENY"
      - "sozune.http.svcipallowdeny.ipAllowList=203.0.113.0/24"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-clientip:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcclientip.host=$HOST_CLIENTIP"
      - "sozune.http.svcclientip.matchClientIP=127.0.0.1,::1"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-clientip-deny:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcclientipdeny.host=$HOST_CLIENTIP_DENY"
      - "sozune.http.svcclientipdeny.matchClientIP=10.0.0.0/8"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  # Key-value providers (51-kv-providers.sh): svc-etcd above and svc-redis
  # hold routes whose servers are the two whoami below, which carry no
  # label. svc-valkey is read by sozune validate.
  svc-redis:
    image: redis:7-alpine

  svc-valkey:
    image: valkey/valkey:8-alpine

  svc-kv-a:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: kv-a

  svc-kv-b:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: kv-b

  svc-weight-heavy:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: heavy
    labels:
      - "sozune.enable=true"
      - "sozune.http.weighted.host=$HOST_WEIGHT"
      - "sozune.http.weighted.weight=3"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-weight-light:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: light
    labels:
      - "sozune.enable=true"
      - "sozune.http.weighted.host=$HOST_WEIGHT"
      - "sozune.http.weighted.weight=1"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-weight-mwheavy:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: mwheavy
    labels:
      - "sozune.enable=true"
      - "sozune.http.weightedmw.host=$HOST_WEIGHT_MW"
      - "sozune.http.weightedmw.weight=3"
      - "sozune.http.weightedmw.compress=true"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-weight-mwlight:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: mwlight
    labels:
      - "sozune.enable=true"
      - "sozune.http.weightedmw.host=$HOST_WEIGHT_MW"
      - "sozune.http.weightedmw.weight=1"
      - "sozune.http.weightedmw.compress=true"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-weight-primary:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: primary
    labels:
      - "sozune.enable=true"
      - "sozune.http.withbackup.host=$HOST_BACKUP"
      - "sozune.http.withbackup.weight=100"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-weight-backup:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: backup
    labels:
      - "sozune.enable=true"
      - "sozune.http.withbackup.host=$HOST_BACKUP"
      - "sozune.http.withbackup.weight=0"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-failover-dead:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: dead
    labels:
      - "sozune.enable=true"
      - "sozune.http.failover.host=$HOST_FAILOVER"
      # Nothing listens on 81: every connection is refused.
      - "sozune.http.failover.port=81"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-failover-spare:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: spare
    labels:
      - "sozune.enable=true"
      - "sozune.http.failover.host=$HOST_FAILOVER"
      - "sozune.http.failover.weight=0"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-failovermw-dead:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: dead
    labels:
      - "sozune.enable=true"
      - "sozune.http.failovermw.host=$HOST_FAILOVER_MW"
      # Nothing listens on 81: every connection is refused.
      - "sozune.http.failovermw.port=81"
      - "sozune.http.failovermw.compress=true"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-failovermw-spare:
    image: traefik/whoami
    environment:
      WHOAMI_NAME: spare
    labels:
      - "sozune.enable=true"
      - "sozune.http.failovermw.host=$HOST_FAILOVER_MW"
      - "sozune.http.failovermw.weight=0"
      - "sozune.http.failovermw.compress=true"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-lb:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svclb.host=$HOST_LB"
      - "sozune.http.svclb.loadBalancer=least_connections"
  svc-retry:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcretry.host=$HOST_RETRY"
      - "sozune.http.svcretry.retry.attempts=3"
  svc-cb:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svccb.host=$HOST_CB"
      - "sozune.http.svccb.circuitBreaker.threshold=0.5"
      - "sozune.http.svccb.circuitBreaker.minRequests=10"
      - "sozune.http.svccb.circuitBreaker.cooldown=5"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-fauth:
    image: traefik/whoami
    labels:
      - "sozune.enable=true"
      - "sozune.http.svcfauth.host=$HOST_FAUTH"
      - "sozune.http.svcfauth.forwardAuth.address=http://127.0.0.1:$AUTHELIA_HOST_PORT/api/verify?rd=https://$HOST_AUTHELIA"
      - "sozune.http.svcfauth.forwardAuth.responseHeaders=Remote-User,Remote-Groups,Remote-Name,Remote-Email"
      - "sozune.http.svcfauth.forwardAuth.trustForwardHeader=true"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-tcpecho:
    image: alpine/socat
    command: ["TCP-LISTEN:9000,fork,reuseaddr", "EXEC:cat"]
    labels:
      - "sozune.enable=true"
      - "sozune.tcp.tcpecho.entrypoint=tcpecho"
      - "sozune.tcp.tcpecho.port=9000"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-tcprr-a:
    image: alpine/socat
    command: ["TCP-LISTEN:9000,fork,reuseaddr", "SYSTEM:'echo backend-a'"]
    labels:
      - "sozune.enable=true"
      - "sozune.tcp.tcprr.entrypoint=tcprr"
      - "sozune.tcp.tcprr.port=9000"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-tcprr-b:
    image: alpine/socat
    command: ["TCP-LISTEN:9000,fork,reuseaddr", "SYSTEM:'echo backend-b'"]
    labels:
      - "sozune.enable=true"
      - "sozune.tcp.tcprr.entrypoint=tcprr"
      - "sozune.tcp.tcprr.port=9000"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-udpecho:
    image: alpine/socat
    command: ["UDP-LISTEN:9000,fork,reuseaddr", "EXEC:cat"]
    labels:
      - "sozune.enable=true"
      - "sozune.udp.udpecho.entrypoint=udpecho"
      - "sozune.udp.udpecho.port=9000"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-tcpallow:
    image: alpine/socat
    command: ["TCP-LISTEN:9000,fork,reuseaddr", "EXEC:cat"]
    labels:
      - "sozune.enable=true"
      - "sozune.tcp.tcpallow.entrypoint=tcpallow"
      - "sozune.tcp.tcpallow.port=9000"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-tcpdeny:
    image: alpine/socat
    command: ["TCP-LISTEN:9000,fork,reuseaddr", "EXEC:cat"]
    labels:
      - "sozune.enable=true"
      - "sozune.tcp.tcpdeny.entrypoint=tcpdeny"
      - "sozune.tcp.tcpdeny.port=9000"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-tcpflood:
    image: alpine/socat
    command: ["TCP-LISTEN:9000,fork,reuseaddr", "EXEC:cat"]
    labels:
      - "sozune.enable=true"
      - "sozune.tcp.tcpflood.entrypoint=tcpflood"
      - "sozune.tcp.tcpflood.port=9000"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-tcplimited:
    image: alpine/socat
    command: ["TCP-LISTEN:9000,fork,reuseaddr", "EXEC:cat"]
    labels:
      - "sozune.enable=true"
      - "sozune.tcp.tcplimited.entrypoint=tcplimited"
      - "sozune.tcp.tcplimited.port=9000"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  # SNI passthrough: both terminate TLS themselves with their own self-signed
  # cert and announce which one answered. Sōzune only reads the ClientHello to
  # pick between them — it never decrypts. Certs are built at boot so no key
  # material is written to the repo.
  svc-sni-alpha:
    image: alpine
    command:
      - sh
      - -c
      - "i() { apk add --no-cache socat openssl >/dev/null 2>&1; }; { i || { sleep 2; i; } || { sleep 5; i; }; } &&
         openssl req -x509 -newkey rsa:2048 -keyout /tmp/k.pem -out /tmp/c.pem
           -days 1 -nodes -subj /CN=alpha.sni.test >/dev/null 2>&1 &&
         exec socat OPENSSL-LISTEN:9000,cert=/tmp/c.pem,key=/tmp/k.pem,verify=0,fork,reuseaddr
           SYSTEM:'echo sni-backend-alpha'"
    labels:
      - "sozune.enable=true"
      - "sozune.tcp.snialpha.entrypoint=tcpsni"
      - "sozune.tcp.snialpha.port=9000"
      - "sozune.tcp.snialpha.sni=alpha.sni.test"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-sni-beta:
    image: alpine
    command:
      - sh
      - -c
      - "i() { apk add --no-cache socat openssl >/dev/null 2>&1; }; { i || { sleep 2; i; } || { sleep 5; i; }; } &&
         openssl req -x509 -newkey rsa:2048 -keyout /tmp/k.pem -out /tmp/c.pem
           -days 1 -nodes -subj /CN=beta.sni.test >/dev/null 2>&1 &&
         exec socat OPENSSL-LISTEN:9000,cert=/tmp/c.pem,key=/tmp/k.pem,verify=0,fork,reuseaddr
           SYSTEM:'echo sni-backend-beta'"
    labels:
      - "sozune.enable=true"
      - "sozune.tcp.snibeta.entrypoint=tcpsni"
      - "sozune.tcp.snibeta.port=9000"
      - "sozune.tcp.snibeta.sni=beta.sni.test"
      - "sozune.network=${COMPOSE_PROJECT}_default"

  svc-sni-https:
    image: alpine
    command:
      - sh
      - -c
      - "i() { apk add --no-cache socat openssl >/dev/null 2>&1; }; { i || { sleep 2; i; } || { sleep 5; i; }; } &&
         openssl req -x509 -newkey rsa:2048 -keyout /tmp/k.pem -out /tmp/c.pem
           -days 1 -nodes -subj /CN=https.sni.test >/dev/null 2>&1 &&
         exec socat OPENSSL-LISTEN:9000,cert=/tmp/c.pem,key=/tmp/k.pem,verify=0,fork,reuseaddr
           SYSTEM:'echo sni-backend-https'"
    labels:
      - "sozune.enable=true"
      - "sozune.tcp.snihttps.entrypoint=https-passthrough"
      - "sozune.tcp.snihttps.port=9000"
      - "sozune.tcp.snihttps.sni=https.sni.test"
      - "sozune.network=${COMPOSE_PROJECT}_default"

configs:
  # Logs a request's line and its x-sozune-mirror header, then answers 200.
  # Read line by line, to the blank line ending the headers: sed would read
  # past it and wait on a kept-alive connection.
  mirror-shadow:
    content: |
      read -r request
      echo "\$\$request" >&2
      while IFS= read -r line; do
        case "\$\$line" in
          ''|?) break ;;
          x-sozune-mirror:*) echo "\$\$line" >&2 ;;
        esac
      done
      printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 0\\r\\n\\r\\n'
  h2c-nginx:
    content: |
      server {
          listen 80;
          http2 on;
          location = /health {
              if (\$\$server_protocol = HTTP/2.0) { return 204; }
              return 505;
          }
          location / { return 200 "\$\$server_protocol \$\$request_uri\n"; }
      }
EOF

# -- Start backends --
log "Starting test containers..."
docker compose -p "$COMPOSE_PROJECT" -f "$COMPOSE_FILE" up -d --wait --wait-timeout 90

# -- Start sozune --
log "Starting sozune (HTTP on :$HTTP_PORT, HTTPS on :$HTTPS_PORT)..."
# The key-value stores are reached at their container address, known once
# they run.
container_ip() {
    docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' \
        "$(docker compose -p "$COMPOSE_PROJECT" -f "$COMPOSE_FILE" ps -q "$1")"
}
ETCD_IP=$(container_ip svc-etcd)
REDIS_IP=$(container_ip svc-redis)
export ETCD_IP REDIS_IP
CONFIG_PATH="$CONFIG_FILE" RUST_LOG=sozune=debug \
    SOZUNE_PROVIDER_ETCD_ENABLED=true \
    SOZUNE_PROVIDER_ETCD_ENDPOINT="http://$ETCD_IP:2379" \
    SOZUNE_PROVIDER_ETCD_POLL_INTERVAL=1 \
    SOZUNE_PROVIDER_REDIS_ENABLED=true \
    SOZUNE_PROVIDER_REDIS_ENDPOINT="redis://$REDIS_IP:6379" \
    SOZUNE_PROVIDER_REDIS_POLL_INTERVAL=1 \
    "$SOZUNE_BIN" &
SOZUNE_PID=$!
sleep "$STARTUP_DELAY"

if ! kill -0 "$SOZUNE_PID" 2>/dev/null; then
    fail "sozune process died on startup"
    exit 1
fi

log "Waiting for routes to propagate..."
# When the suite starts, Sozune is still emitting reload events triggered
# by individual Docker container `start` events. A naïve sleep, or even
# a per-host wait that returns as soon as the FIRST host responds, races
# against in-flight reloads — a route that was 200 a moment ago may be
# briefly 404 again as Sozune re-applies a cluster.
#
# We require every test host to respond non-404 SIMULTANEOUSLY in the
# same poll cycle. Any 404 restarts the cycle, capped at ~30s total.
declare -A WAIT_PATHS=(
    ["$HOST_A"]="/"
    ["$HOST_B"]="/"
    ["$HOST_AUTH"]="/"
    ["$HOST_HEADERS"]="/"
    ["$HOST_HEADERS_RESPONSE"]="/"
    ["$HOST_HEADERS_BOTH"]="/"
    ["$HOST_HEADERS_DELETE"]="/"
    ["$HOST_STRIP"]="/api"
    ["$HOST_ADD_PREFIX"]="/"
    ["$HOST_REDIRECT"]="/"
    ["$HOST_RATELIMIT"]="/"
    ["$HOST_INFLIGHT"]="/"
    ["$HOST_COMPRESS"]="/"
    ["$HOST_TIMEOUT"]="/"
    ["$HOST_REGEX"]="/users/0"
    ["$HOST_ERRORPAGES"]="/"
    ["$HOST_WS"]="/"
    ["$HOST_SSE"]="/.well-known/mercure?topic=ready"
    ["$HOST_IPALLOW"]="/"
    ["$HOST_CLIENTIP"]="/"
    ["$HOST_LB"]="/"
    ["$HOST_RETRY"]="/"
    ["$HOST_CB"]="/"
)
ready=0
for _ in $(seq 1 60); do
    all_ok=1
    for host in "${!WAIT_PATHS[@]}"; do
        path="${WAIT_PATHS[$host]}"
        status=$(curl -s -o /dev/null -w "%{http_code}" --max-time 2 \
            -H "Host: $host" "http://127.0.0.1:$HTTP_PORT$path" 2>/dev/null || echo "000")
        if [[ "$status" == "404" ]] || [[ "$status" == "000" ]]; then
            all_ok=0
            break
        fi
    done
    if [[ "$all_ok" == "1" ]]; then
        ready=1
        break
    fi
    sleep 0.5
done
if [[ "$ready" != "1" ]]; then
    fail "not all routes reached non-404 within 30s — Sozune did not finish reloading"
    exit 1
fi

# -- Run suites --
for suite in "$E2E_DIR"/[0-9][0-9]-*.sh; do
    echo ""
    source "$suite"
done

# -- Summary --
echo ""
echo "=============================="
echo -e "  ${GREEN}Passed: $PASSED${NC}  ${RED}Failed: $FAILED${NC}  ${YELLOW}Skipped: $SKIPPED${NC}"
echo "=============================="

# Extended suites with heavier prerequisites (separate orchestrators).
# Not run by default — list them so a contributor knows they exist.
echo ""
echo "Extended suites (run separately, require extra setup):"
echo "  - bash tests/e2e/swarm/run-swarm.sh           (needs: docker swarm init)"
echo "  - bash tests/e2e/swarm-multinode/run-multinode.sh  (needs: multi-node swarm)"
echo "  - bash tests/e2e/nomad/run-nomad.sh           (needs: nomad agent + docker driver)"
echo "  - bash tests/e2e/k8s/run-k8s.sh               (needs: kind + kubectl)"

if [[ $FAILED -gt 0 ]]; then
    exit 1
fi
