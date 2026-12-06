#!/usr/bin/env bash
# TCP routing by SNI, in TLS passthrough.
#
# Two backends share one listener port and terminate TLS themselves with their
# own self-signed certs. Sōzune reads the name from the ClientHello and picks
# between them without ever decrypting — so the handshake the client completes
# is with the backend, not the proxy.
#
# Sourced by run-all.sh.

log "[26] TCP SNI: routing two backends on one port"

if ! command -v openssl >/dev/null 2>&1; then
    skip "TCP SNI: openssl not available"
    return 0
fi

if ! wait_for_tcp_open "127.0.0.1" "$TCP_SNI_PORT"; then
    fail "SNI listener on $TCP_SNI_PORT never opened"
    return 0
fi
pass "SNI listener on $TCP_SNI_PORT is open"

# The backends install packages and build a cert on first boot, which takes
# longer than the socat-only services, and longer still on a busy host. Give
# the TLS path a minute to come up.
sni_ready=0
sni_deadline=$((SECONDS + 60))
while [[ $SECONDS -lt $sni_deadline ]]; do
    if [[ "$(tls_sni_probe "127.0.0.1" "$TCP_SNI_PORT" "alpha.sni.test")" == *"sni-backend-alpha"* ]]; then
        sni_ready=1
        break
    fi
    sleep 1
done

if [[ $sni_ready -ne 1 ]]; then
    fail "alpha.sni.test never reached its backend through the SNI listener"
    return 0
fi
pass "alpha.sni.test routes to its own backend"

log "[26] TCP SNI: a different name on the same port reaches a different backend"

# Its own backend, which boots on its own time: alpha answering says nothing
# about it.
beta=""
for _ in $(seq 1 30); do
    beta=$(tls_sni_probe "127.0.0.1" "$TCP_SNI_PORT" "beta.sni.test")
    [[ "$beta" == *"sni-backend-beta"* ]] && break
    sleep 1
done
if [[ "$beta" == *"sni-backend-beta"* ]]; then
    pass "beta.sni.test routes to its own backend on the same port"
else
    fail "beta.sni.test did not reach its backend (got: '$beta')"
fi

log "[26] TCP SNI: an unmatched name is refused, not misrouted"

# Sōzu has no catch-all once a listener carries SNI routes, so an unknown name
# is dropped. The failure that matters is not "refused" but "answered by the
# wrong backend", which would mean the SNI was ignored.
unknown=$(tls_sni_probe "127.0.0.1" "$TCP_SNI_PORT" "nope.sni.test")
if [[ "$unknown" == *"sni-backend-"* ]]; then
    fail "unmatched SNI was routed to a backend (got: '$unknown')"
else
    pass "unmatched SNI reaches no backend"
fi

log "[26] TCP SNI: passthrough leaves TLS termination to the backend"

# The cert must be the backend's own. If Sōzune were terminating, the subject
# would be whatever the proxy serves instead.
subject=$(tls_subject_until "127.0.0.1" "$TCP_SNI_PORT" "alpha.sni.test" "alpha.sni.test")

if [[ "$subject" == *"alpha.sni.test"* ]]; then
    pass "client negotiates TLS with the backend's own certificate"
else
    fail "unexpected certificate subject through passthrough (got: '$subject')"
fi

log "[26] TCP SNI: a PostgreSQL SSLRequest is not routable by name"

# libpq's default negotiation opens with an 8-byte SSLRequest (length 8, code
# 80877103) and waits for the server's 'S' before sending its ClientHello. The
# listener expects a ClientHello first, so it sends no 'S' and closes the
# connection as soon as it reads those bytes, well before sni_preread_timeout
# (5s here) would.
pg_start=$(date +%s%N)
# Not nc: it keeps waiting after the server closes, which would hide when the
# listener drops the connection. cat returns at end of stream.
pg_reply=$(exec 8<>"/dev/tcp/127.0.0.1/$TCP_SNI_PORT"
    printf '\x00\x00\x00\x08\x04\xd2\x16\x2f' >&8
    timeout 15 cat <&8 2>/dev/null | od -An -tx1 | tr -d ' \n') || true
pg_elapsed_ms=$((($(date +%s%N) - pg_start) / 1000000))
log "[26] SSLRequest: reply '${pg_reply}', connection closed after ${pg_elapsed_ms} ms"

if [[ -z "$pg_reply" ]]; then
    pass "an SSLRequest gets no answer from the SNI listener"
else
    fail "an SSLRequest got an answer through the SNI listener (got: '$pg_reply')"
fi
if [[ $pg_elapsed_ms -lt 2000 ]]; then
    pass "the SSLRequest connection is closed at once, not held until the preread timeout"
else
    fail "the SSLRequest connection closed after ${pg_elapsed_ms} ms, not at once"
fi
