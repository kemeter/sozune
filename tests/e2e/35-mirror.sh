#!/usr/bin/env bash
# Mirroring: svc-mirror-shadow declares `mirrorOf=mirrored` and
# `mirrorMethods=GET`. Each GET svc-mirrored serves is copied to it, its
# answer ignored, and it logs the request line and the x-sozune-mirror header
# it got. svc-mirrored (whoami) echoes the headers it got in its answer.
# Sourced by run-all.sh.

log "[35] Mirror: a route's requests are copied to its mirror"

shadow_logs() {
    # Captured whole: under `pipefail`, `grep -q` quitting early would fail
    # the pipeline when `docker compose logs` is still writing.
    docker compose -p "$COMPOSE_PROJECT" -f "$COMPOSE_FILE" logs svc-mirror-shadow 2>/dev/null || true
}

marker="mirror-check-$RANDOM$RANDOM"
body=$(curl -s --max-time 3 -H "Host: $HOST_MIRROR" -H "X-Sozune-Mirror: spoofed" \
    "http://127.0.0.1:$HTTP_PORT/$marker" 2>/dev/null || echo "")
if grep -q "GET /$marker" <<<"$body"; then
    pass "the mirrored route answers with its own backend"
else
    fail "the mirrored route did not answer with its own backend: $body"
fi
if grep -qi "x-sozune-mirror" <<<"$body"; then
    fail "the route's backend got the client's x-sozune-mirror header"
else
    pass "the client's x-sozune-mirror header does not reach the route's backend"
fi

copied=""
for _ in $(seq 1 "$MAX_RETRIES"); do
    logs=$(shadow_logs)
    if grep -q "GET /$marker" <<<"$logs"; then
        copied="$logs"
        break
    fi
    sleep 1
done
if [[ -n "$copied" ]]; then
    pass "the mirror got a copy of the request"
else
    fail "the mirror never got GET /$marker"
fi
# The line after the copy's request line is its x-sozune-mirror header.
mark=$(grep -A1 "GET /$marker" <<<"$copied" | grep -io "x-sozune-mirror: [0-9a-f-]*" | head -1 || true)
if [[ "$mark" =~ x-sozune-mirror:\ [0-9a-f]{8}-[0-9a-f]{4}- ]]; then
    pass "the copy is marked with its own id, not the client's value"
else
    fail "the copy's x-sozune-mirror header is '$mark', expected a request id"
fi

post_marker="mirror-post-$RANDOM$RANDOM"
post_status=$(curl -s -o /dev/null -w "%{http_code}" --max-time 3 -X POST -d "x=1" \
    -H "Host: $HOST_MIRROR" "http://127.0.0.1:$HTTP_PORT/$post_marker" 2>/dev/null || echo "000")
get_marker="mirror-after-$RANDOM$RANDOM"
curl -s -o /dev/null --max-time 3 -H "Host: $HOST_MIRROR" \
    "http://127.0.0.1:$HTTP_PORT/$get_marker" >/dev/null 2>&1 || true
# The GET's copy arriving tells the copies have gone out; a copy of the
# POST, spawned on its own, gets a moment more to land before it is ruled
# out.
logs=""
get_copied=false
for _ in $(seq 1 "$MAX_RETRIES"); do
    logs=$(shadow_logs)
    if grep -q "GET /$get_marker" <<<"$logs"; then
        get_copied=true
        break
    fi
    sleep 1
done
sleep 1
logs=$(shadow_logs)
if [ "$post_status" != "200" ]; then
    fail "the POST got $post_status from the primary, expected 200"
elif ! $get_copied; then
    fail "the GET sent after the POST was never copied, so the filter went untested"
elif grep -q "/$post_marker" <<<"$logs"; then
    fail "a POST was copied to a mirror limited to GET"
else
    pass "a POST is not copied to a mirror limited to GET"
fi

metrics=$(curl -s --max-time 3 "http://127.0.0.1:$API_PORT/metrics" 2>/dev/null || echo "")
if grep -Eq 'sozune_mirror_copies_total\{route="[^"]*mirrored",mirror="mirroredshadow",outcome="answered"\} [1-9]' <<<"$metrics"; then
    pass "the copies are counted in sozune_mirror_copies_total"
else
    fail "sozune_mirror_copies_total does not count the mirror's answered copies"
fi
