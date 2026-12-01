#!/bin/sh
# Run from the checkout as the user whose Python has the test dependencies.
set -eu
python=${1:?usage: sh tests/interop/tcp_contention.sh /absolute/path/to/python}
uid=$(id -u)
gid=$(id -g)
if [ "$uid" = 0 ]; then
    # Minimal Linux test hosts may only have a root login.
    uid=$(id -u nobody)
    gid=$(id -g nobody)
fi

for scenario in control delay-A delay-B loss-A loss-B; do
    sudo unshare --net sh -eu -s -- "$scenario" "$uid" "$gid" "$python" "$HOME" "${LD_LIBRARY_PATH:-}" <<'NAMESPACE'
scenario=$1
echo "=== TCP contention: $scenario ==="
ip link set lo mtu 1500 up
a=19771
b=19772
case "$scenario" in
    *-A) target=$a ;;
    *-B) target=$b ;;
    control) target=0 ;;
esac

# All forward data shares one FIFO/token bucket. Return traffic bypasses it;
# delaying just the selected receiver's ACKs adds RTT without a second rate cap.
tc qdisc add dev lo root handle 1: prio bands 3 priomap 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2
tc qdisc add dev lo parent 1:3 handle 30: tbf rate 8mbit burst 1600 latency 1s
for port in "$a" "$b"; do
    band=1
    if [ "$scenario" = "delay-A" ] || [ "$scenario" = "delay-B" ]; then
        if [ "$port" = "$target" ]; then
            tc qdisc add dev lo parent 1:2 handle 20: netem delay 40ms
            band=2
        fi
    fi
    tc filter add dev lo parent 1: protocol ip prio "$band" u32 \
        match ip protocol 6 0xff match ip sport "$port" 0xffff flowid "1:$band"
done
case "$scenario" in
    loss-*)
        tc qdisc add dev lo handle ffff: ingress
        tc filter add dev lo parent ffff: protocol ip prio 1 u32 \
            match ip protocol 6 0xff match ip dport "$target" 0xffff action pass random determ drop 97
        ;;
esac

setpriv --reuid="$2" --regid="$3" --init-groups --no-new-privs \
    env HOME="$5" LD_LIBRARY_PATH="$6" PYTAPS_TCP_PATH_PORTS="$a,$b" \
    PYTAPS_TCP_LINK_BPS=8000000 PYTAPS_TCP_SCENARIO="$scenario" \
    "$4" -m pytest -p no:cacheprovider -q -s -W error tests/test_group_bandwidth.py::test_independent_tcp_group_receiver_goodput

# A misclassified or bypassed flow must not yield a nominal impairment pass.
stats=$(tc -s qdisc show dev lo)
printf '%s\n' "$stats"
printf '%s\n' "$stats" | grep -A1 '^qdisc tbf 30:' | grep -Eq 'overlimits [1-9][0-9]*'
case "$scenario" in
    delay-*) printf '%s\n' "$stats" | grep -A1 '^qdisc netem 20:' | grep -Eq '[1-9][0-9]* pkt' ;;
    loss-*)
        drops=$(tc -s filter show dev lo parent ffff:)
        printf '%s\n' "$drops"
        printf '%s\n' "$drops" | grep -Eq 'dropped [1-9][0-9]*'
        ;;
esac
if [ "$scenario" = delay-A ]; then
    setpriv --reuid="$2" --regid="$3" --init-groups --no-new-privs \
        env HOME="$5" LD_LIBRARY_PATH="$6" PYTAPS_TCP_RTT_PORTS="$a,$b" \
        "$4" -m pytest -p no:cacheprovider -q -s -W error tests/test_tcp_metrics.py::test_netem_delay_visible_in_kernel_rtt
fi
NAMESPACE
done
