#!/bin/sh
set -eu

cd /data

if [ ! -f /data/wgcf-account.toml ]; then
    echo "Registering Cloudflare WARP account via wgcf..."
    ok=0
    for attempt in 1 2 3; do
        if wgcf register --accept-tos >/dev/null; then
            ok=1
            break
        fi
        echo "wgcf register attempt ${attempt}/3 failed; retrying in 3s..." >&2
        sleep 3
    done
    if [ "$ok" -ne 1 ]; then
        echo "wgcf register failed after 3 attempts" >&2
        exit 1
    fi
fi

if [ ! -f /data/wgcf-profile.conf ]; then
    echo "Generating WireGuard profile via wgcf..."
    wgcf generate --keepalive >/dev/null
fi

PRIVATE_KEY=$(awk -F' = ' '$1=="PrivateKey" {print $2; exit}' /data/wgcf-profile.conf)
ADDRESSES=$(awk -F' = ' '$1=="Address" {out = out ? out ", " $2 : $2} END {print out}' /data/wgcf-profile.conf)
MTU_VAL=$(awk -F' = ' '$1=="MTU" {print $2; exit}' /data/wgcf-profile.conf)
PUBLIC_KEY=$(awk -F' = ' '$1=="PublicKey" {print $2; exit}' /data/wgcf-profile.conf)
ALLOWED_IPS=$(awk -F' = ' '$1=="AllowedIPs" {out = out ? out ", " $2 : $2} END {print out}' /data/wgcf-profile.conf)
KEEPALIVE=$(awk -F' = ' '$1=="PersistentKeepalive" {print $2; exit}' /data/wgcf-profile.conf)

ENDPOINT_IPV4=$(getent ahostsv4 engage.cloudflareclient.com 2>/dev/null | awk 'NR==1 {print $1}' || true)
if [ -z "$ENDPOINT_IPV4" ]; then
    ENDPOINT_IPV4="162.159.192.1"
fi

cat > /data/wireproxy.conf <<EOF
[Interface]
PrivateKey = ${PRIVATE_KEY}
Address = ${ADDRESSES}
DNS = 1.1.1.1
MTU = ${MTU_VAL:-1280}
CheckAlive = 1.1.1.1
CheckAliveInterval = 10

[Peer]
PublicKey = ${PUBLIC_KEY}
AllowedIPs = ${ALLOWED_IPS:-0.0.0.0/0, ::/0}
Endpoint = ${ENDPOINT_IPV4}:2408
PersistentKeepalive = ${KEEPALIVE:-25}

[Socks5]
BindAddress = 0.0.0.0:1080

[Resolve]
ResolveStrategy = ${WIREPROXY_RESOLVE_STRATEGY:-auto}
EOF
chmod 600 /data/wireproxy.conf

wireproxy -n -c /data/wireproxy.conf

wireproxy -c /data/wireproxy.conf -i 127.0.0.1:9080 &
WP_PID=$!

shutdown_handler() {
    kill -TERM "$WP_PID" 2>/dev/null || true
    wait "$WP_PID" 2>/dev/null || true
    exit 0
}
trap shutdown_handler TERM INT

INTERVAL="${WATCHDOG_INTERVAL_SEC:-30}"
FAILS=0
TICK=0

sleep 10 &
wait $! || true

while true; do
    if ! kill -0 "$WP_PID" 2>/dev/null; then
        echo "wireproxy process exited unexpectedly" >&2
        wait "$WP_PID" 2>/dev/null || true
        exit 1
    fi

    TICK=$((TICK + 1))
    CHECK_OK=1
    if ! curl -fsS --max-time 5 http://127.0.0.1:9080/readyz >/dev/null 2>&1; then
        CHECK_OK=0
    elif [ "$TICK" -eq 1 ] || [ $((TICK % 10)) -eq 0 ]; then
        if ! curl -fsS --max-time 8 --proxy socks5h://127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null | grep -q "warp=on"; then
            CHECK_OK=0
        fi
    fi

    if [ "$CHECK_OK" -eq 1 ]; then
        FAILS=0
    else
        FAILS=$((FAILS + 1))
        echo "wireproxy watchdog check failed (${FAILS}/3)" >&2
        if [ "$FAILS" -ge 3 ]; then
            echo "wireproxy watchdog threshold reached; restarting container..." >&2
            kill -TERM "$WP_PID" 2>/dev/null || true
            wait "$WP_PID" 2>/dev/null || true
            exit 1
        fi
    fi

    sleep "$INTERVAL" &
    wait $! || true
done
