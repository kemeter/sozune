#!/usr/bin/env bash
# TCP connection limits: tcplimited allows one open connection per source IP.
# The e2e client connects from 127.0.0.1, so while it holds one connection
# open, the next is closed at accept() without reaching the backend.
# Sourced by run-all.sh.

log "[52] TCP connection limits: a source past its share is refused"

if wait_for_tcp_open "127.0.0.1" "$TCP_LIMITED_PORT"; then
    pass "TCP listener with a per-source share on $TCP_LIMITED_PORT is open"
else
    fail "TCP listener on $TCP_LIMITED_PORT did not open"
fi

# The probe above holds the only share until the proxy has closed it.
sleep 0.5

# Hold one connection open and make sure it is served.
exec 7<>"/dev/tcp/127.0.0.1/$TCP_LIMITED_PORT"
printf 'held\n' >&7
held_reply=""
read -r -t 3 held_reply <&7 || true
if [[ "$held_reply" == "held" ]]; then
    pass "the first connection of the source is served"
else
    fail "the held connection got no echo (got: '$held_reply')"
fi

second_reply=$(tcp_send "127.0.0.1" "$TCP_LIMITED_PORT" "second")
if [[ "$second_reply" != *"second"* ]]; then
    pass "a second connection while the first is open is refused"
else
    fail "a second connection was served past the share (got: '$second_reply')"
fi

# Closing the held connection gives the source its share back.
exec 7>&-
sleep 0.5
third_reply=$(tcp_send "127.0.0.1" "$TCP_LIMITED_PORT" "third")
if [[ "$third_reply" == *"third"* ]]; then
    pass "a closed connection gives the source its share back"
else
    fail "no connection was served after the held one closed (got: '$third_reply')"
fi
