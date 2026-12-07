#!/usr/bin/env bash
# Middleware: basic auth, header injection, strip prefix, HTTPS redirect, close,
# rate limiting, gzip compression, backend timeout.
# Sourced by run-all.sh.

log "[02] Middleware: basic auth"

if wait_for_status "http://127.0.0.1:$HTTP_PORT/" "$HOST_AUTH" "401"; then
    pass "basic auth returns 401 without credentials"
else
    fail "basic auth did NOT return 401 without credentials"
fi

# Each case: the credentials sent, the status they get, what they are. bob's
# hash is salted (`$hmac-sha256$<salt>$<mac>` for hunter2), admin's is not.
while read -r credentials expected what; do
    status=$(curl -s -o /dev/null -w "%{http_code}" --max-time 2 \
        -H "Host: $HOST_AUTH" -u "$credentials" \
        "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null || echo "000")
    if [[ "$status" == "$expected" ]]; then
        pass "basic auth returns $expected with $what"
    else
        fail "basic auth returned $status instead of $expected with $what"
    fi
done <<'CASES'
admin:wrong 401 wrong credentials
admin:secret 200 correct credentials
bob:hunter2 200 credentials matching a salted hash
bob:secret 401 a wrong password for a salted hash
CASES

log "[02] Middleware: custom headers injection"

header_body=$(curl -s --max-time 2 \
    -H "Host: $HOST_HEADERS" \
    "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null || echo "")
if echo "$header_body" | grep -qi "X-Custom-Test: hello-sozune"; then
    pass "custom header X-Custom-Test injected and visible in backend"
else
    fail "custom header X-Custom-Test NOT found in backend response"
fi

override_body=$(curl -s --max-time 2 \
    -H "Host: $HOST_HEADERS" \
    -H "X-Custom-Test: from-client" \
    "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null || echo "")
if echo "$override_body" | grep -qi "X-Custom-Test: from-client"; then
    fail "custom header X-Custom-Test kept the client value next to the label one"
elif echo "$override_body" | grep -qi "X-Custom-Test: hello-sozune"; then
    pass "custom header X-Custom-Test replaces the client value"
else
    fail "custom header X-Custom-Test missing when the client sends its own"
fi

log "[02] Middleware: response-side header injection"

response_headers=$(curl -s -D - -o /dev/null --max-time 2 \
    -H "Host: $HOST_HEADERS_RESPONSE" \
    "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null || echo "")
if echo "$response_headers" | grep -qi "^X-Powered-By: sozune"; then
    pass "response header X-Powered-By added to client response"
else
    fail "response header X-Powered-By NOT found in client response"
fi

both_body=$(curl -s -D /tmp/sozune-both-headers --max-time 2 \
    -H "Host: $HOST_HEADERS_BOTH" \
    "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null || echo "")
if grep -qi "^X-Trace: tracevalue" /tmp/sozune-both-headers 2>/dev/null; then
    pass "both-direction header X-Trace visible in client response"
else
    fail "both-direction header X-Trace NOT found in client response"
fi
if printf '%s\n' "$both_body" | grep -qi "^X-Trace: tracevalue"; then
    pass "both-direction header X-Trace also forwarded to backend"
else
    fail "both-direction header X-Trace NOT forwarded to backend"
fi
rm -f /tmp/sozune-both-headers

log "[02] Middleware: header delete"

delete_body=$(curl -s --max-time 2 \
    -H "Host: $HOST_HEADERS_DELETE" \
    -H "User-Agent: should-be-deleted/1.0" \
    "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null || echo "")
if echo "$delete_body" | grep -qi "User-Agent: should-be-deleted"; then
    fail "header delete: User-Agent leaked through to backend"
else
    pass "header delete: User-Agent removed before reaching backend"
fi

log "[02] Middleware: strip prefix"

strip_body=$(curl -s --max-time 2 \
    -H "Host: $HOST_STRIP" \
    "http://127.0.0.1:$HTTP_PORT/api/info" 2>/dev/null || echo "")
if echo "$strip_body" | grep -q "GET /info"; then
    pass "strip prefix: /api/info -> backend received /info"
else
    fail "strip prefix: backend did not receive /info, got: $(echo "$strip_body" | grep -i 'GET ' | head -1)"
fi

strip_root_body=$(curl -s --max-time 2 \
    -H "Host: $HOST_STRIP" \
    "http://127.0.0.1:$HTTP_PORT/api" 2>/dev/null || echo "")
if echo "$strip_root_body" | grep -q "GET /"; then
    pass "strip prefix: /api -> backend received /"
else
    fail "strip prefix: backend did not receive /, got: $(echo "$strip_root_body" | grep -i 'GET ' | head -1)"
fi

# Sōzu matches and rewrites the path with its query: a query right after the
# prefix must still match, and the query must reach the backend.
strip_query_body=$(curl -s --max-time 2 \
    -H "Host: $HOST_STRIP" \
    "http://127.0.0.1:$HTTP_PORT/api?x=1" 2>/dev/null || echo "")
if echo "$strip_query_body" | grep -q "GET /?x=1"; then
    pass "strip prefix: /api?x=1 -> backend received /?x=1"
else
    fail "strip prefix: /api?x=1 did not reach the backend as /?x=1, got: $(echo "$strip_query_body" | grep -i 'GET ' | head -1)"
fi

strip_sub_query_body=$(curl -s --max-time 2 \
    -H "Host: $HOST_STRIP" \
    "http://127.0.0.1:$HTTP_PORT/api/info?x=1" 2>/dev/null || echo "")
if echo "$strip_sub_query_body" | grep -q "GET /info?x=1"; then
    pass "strip prefix: /api/info?x=1 -> backend received /info?x=1"
else
    fail "strip prefix: /api/info?x=1 did not reach the backend as /info?x=1, got: $(echo "$strip_sub_query_body" | grep -i 'GET ' | head -1)"
fi

log "[02] Middleware: add prefix"

add_prefix_root_body=$(curl -s --max-time 2 \
    -H "Host: $HOST_ADD_PREFIX" \
    "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null || echo "")
if echo "$add_prefix_root_body" | grep -q "GET /foo"; then
    pass "add prefix: / -> backend received /foo"
else
    fail "add prefix: backend did not receive /foo, got: $(echo "$add_prefix_root_body" | grep -i 'GET ' | head -1)"
fi

add_prefix_sub_body=$(curl -s --max-time 2 \
    -H "Host: $HOST_ADD_PREFIX" \
    "http://127.0.0.1:$HTTP_PORT/bar" 2>/dev/null || echo "")
if echo "$add_prefix_sub_body" | grep -q "GET /foo/bar"; then
    pass "add prefix: /bar -> backend received /foo/bar"
else
    fail "add prefix: backend did not receive /foo/bar, got: $(echo "$add_prefix_sub_body" | grep -i 'GET ' | head -1)"
fi

log "[02] Middleware: HTTPS redirect"

redirect_status=$(curl -s -o /dev/null -w "%{http_code}" --max-time 2 \
    -H "Host: $HOST_REDIRECT" \
    "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null || echo "000")
if [[ "$redirect_status" == "301" ]]; then
    pass "HTTPS redirect returns 301"
else
    fail "HTTPS redirect returned $redirect_status instead of 301"
fi

log "[02] Middleware: redirect=close answers nothing"

# curl exits 52 on an empty reply: the connection closed without a status
# line. Until the route is installed, Sōzu answers 404 instead.
close_exit=0
for _ in $(seq 1 20); do
    close_exit=0
    curl -s -o /dev/null --max-time 2 -H "Host: $HOST_CLOSE" "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null \
        || close_exit=$?
    [[ "$close_exit" == "52" ]] && break
    sleep 0.5
done
if [[ "$close_exit" == "52" ]]; then
    pass "redirect=close closes the connection without a response"
else
    fail "redirect=close: curl exited $close_exit, expected 52 (empty reply)"
fi

log "[02] Middleware: rate limiting"

wait_for_status "http://127.0.0.1:$HTTP_PORT/" "$HOST_RATELIMIT" "200" || true

# Twice the burst at once: sent one after another, a slow host lets the
# bucket refill between them.
rl_out=$(mktemp)
rl_pids=()
for _ in $(seq 1 6); do
    curl -s -o /dev/null -w "%{http_code}\n" --max-time 2 \
        -H "Host: $HOST_RATELIMIT" "http://127.0.0.1:$HTTP_PORT/" >>"$rl_out" 2>/dev/null &
    rl_pids+=($!)
done
# Not a bare `wait`: Sōzune runs in the background of the same shell.
wait "${rl_pids[@]}" 2>/dev/null || true
rl_limited=$(grep -c '^429$' "$rl_out" || true)
if [[ "$rl_limited" -ge 1 ]]; then
    pass "rate limiting returns 429 after burst exceeded ($rl_limited/6)"
else
    fail "rate limiting returned no 429 for twice the burst: $(sort "$rl_out" | uniq -c | tr '\n' ' ')"
fi
rm -f "$rl_out"

log "[02] Middleware: gzip compression"

wait_for_status "http://127.0.0.1:$HTTP_PORT/" "$HOST_COMPRESS" "200" || true

compress_encoding=$(curl -s -D - -o /dev/null --max-time 2 \
    -H "Host: $HOST_COMPRESS" \
    -H "Accept-Encoding: gzip" \
    "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null | grep -i "content-encoding" || echo "")
if echo "$compress_encoding" | grep -qi "gzip"; then
    pass "gzip compression: response has Content-Encoding: gzip"
else
    fail "gzip compression: no Content-Encoding: gzip header found"
fi

no_compress_encoding=$(curl -s -D - -o /dev/null --max-time 2 \
    -H "Host: $HOST_COMPRESS" \
    "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null | grep -i "content-encoding" || echo "")
if echo "$no_compress_encoding" | grep -qi "gzip"; then
    fail "gzip compression: response compressed without Accept-Encoding"
else
    pass "gzip compression: no compression without Accept-Encoding"
fi

log "[02] Middleware: the route header stays between Sōzu and the middleware"

# whoami echoes the request it receives. A client value must not reach the
# backend either: Sōzu replaces it, and the middleware drops it.
route_body=$(curl -s --max-time 2 \
    -H "Host: $HOST_COMPRESS" -H "Sozune-Route: forged" \
    "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null || echo "")
if [[ -n "$route_body" ]] && ! echo "$route_body" | grep -qi "^Sozune-Route:"; then
    pass "the backend does not receive the Sozune-Route header"
else
    fail "the backend received a Sozune-Route header (or no answer)"
fi

log "[02] Middleware: brotli compression"

br_only_encoding=$(curl -s -D - -o /dev/null --max-time 2 \
    -H "Host: $HOST_COMPRESS" \
    -H "Accept-Encoding: br" \
    "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null | grep -i "content-encoding" || echo "")
if echo "$br_only_encoding" | grep -qi "br"; then
    pass "brotli compression: response has Content-Encoding: br"
else
    fail "brotli compression: no Content-Encoding: br header found"
fi

br_pref_encoding=$(curl -s -D - -o /dev/null --max-time 2 \
    -H "Host: $HOST_COMPRESS" \
    -H "Accept-Encoding: gzip, br" \
    "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null | grep -i "content-encoding" || echo "")
if echo "$br_pref_encoding" | grep -qi "br"; then
    pass "brotli compression: preferred over gzip when both accepted"
else
    fail "brotli compression: gzip used instead of brotli ($br_pref_encoding)"
fi

log "[02] Middleware: zstd compression"

zstd_only_encoding=$(curl -s -D - -o /dev/null --max-time 2 \
    -H "Host: $HOST_COMPRESS" \
    -H "Accept-Encoding: zstd" \
    "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null | grep -i "content-encoding" || echo "")
if echo "$zstd_only_encoding" | grep -qi "zstd"; then
    pass "zstd compression: response has Content-Encoding: zstd"
else
    fail "zstd compression: no Content-Encoding: zstd header found"
fi

zstd_pref_encoding=$(curl -s -D - -o /dev/null --max-time 2 \
    -H "Host: $HOST_COMPRESS" \
    -H "Accept-Encoding: gzip, br, zstd" \
    "http://127.0.0.1:$HTTP_PORT/" 2>/dev/null | grep -i "content-encoding" || echo "")
if echo "$zstd_pref_encoding" | grep -qi "zstd"; then
    pass "zstd compression: preferred when all three accepted"
else
    fail "zstd compression: not preferred over br/gzip ($zstd_pref_encoding)"
fi

log "[02] Middleware: backend timeout"

wait_for_status "http://127.0.0.1:$HTTP_PORT/" "$HOST_TIMEOUT" "200" || true

# Happy path: /get returns instantly, well under the 2s timeout.
timeout_status=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 \
    -H "Host: $HOST_TIMEOUT" \
    "http://127.0.0.1:$HTTP_PORT/get" 2>/dev/null || echo "000")
if [[ "$timeout_status" == "200" ]]; then
    pass "backend timeout: normal request succeeds within timeout"
else
    fail "backend timeout: normal request returned $timeout_status instead of 200"
fi

# Slow path: /delay/5 sleeps 5s, well past the 2s backendTimeout. The
# middleware proxy must abort and surface 504 Gateway Timeout.
slow_status=$(curl -s -o /dev/null -w "%{http_code}" --max-time 8 \
    -H "Host: $HOST_TIMEOUT" \
    "http://127.0.0.1:$HTTP_PORT/delay/5" 2>/dev/null || echo "000")
if [[ "$slow_status" == "504" ]]; then
    pass "backend timeout: slow request (5s) aborted with 504 after 2s timeout"
else
    fail "backend timeout: slow request returned $slow_status instead of 504"
fi
