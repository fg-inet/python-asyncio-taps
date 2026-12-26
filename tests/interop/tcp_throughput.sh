#!/bin/sh
# Two shaped paths. Only the asymmetric minimum-rate control shapes both directions.
set -eu
python=${1:?usage: sh tests/interop/tcp_throughput.sh /absolute/path/to/python}
uid=$(id -u)
gid=$(id -g)
if [ "$uid" = 0 ]; then
    uid=$(id -u nobody)
    gid=$(id -g nobody)
fi

sudo unshare --net sh -eu -s -- "$python" "$uid" "$gid" "$HOME" "${LD_LIBRARY_PATH:-}" <<'NAMESPACE'
ip link set lo mtu 1500 up
tc qdisc add dev lo root handle 1: prio bands 3 priomap 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2
tc qdisc add dev lo parent 1:1 handle 10: tbf rate 4mbit burst 3000 latency 200ms
tc qdisc add dev lo parent 1:2 handle 20: tbf rate 12mbit burst 3000 latency 200ms
tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip protocol 6 0xff match ip dport 19771 0xffff flowid 1:1
tc filter add dev lo parent 1: protocol ip prio 2 u32 match ip protocol 6 0xff match ip dport 19772 0xffff flowid 1:2
setpriv --reuid="$2" --regid="$3" --init-groups --no-new-privs \
    env HOME="$4" LD_LIBRARY_PATH="$5" PYTAPS_TCP_RATE_PORTS=19771,19772 \
    "$1" -m pytest -p no:cacheprovider -q -rfP --show-capture=stdout -W error \
    tests/test_tcp_metrics.py::test_backlogged_send_estimate_tracks_receiver_goodput
stats=$(tc -s qdisc show dev lo)
for handle in 10 20; do
    printf '%s\n' "$stats" | grep -A1 "^qdisc tbf $handle:" | grep -Eq 'overlimits [1-9][0-9]*'
done
overlimits() {
    sed -n "/^qdisc tbf $1:/{n;s/.*overlimits \([0-9]*\).*/\1/p;}"
}
# The independent server sends to the active receiver's ephemeral port.
# Classify by server source port so the ACK direction still bypasses shaping.
tc filter add dev lo parent 1: protocol ip prio 5 u32 match ip protocol 6 0xff match ip sport 19773 0xffff flowid 1:1
tc filter add dev lo parent 1: protocol ip prio 6 u32 match ip protocol 6 0xff match ip sport 19774 0xffff flowid 1:2
setpriv --reuid="$2" --regid="$3" --init-groups --no-new-privs \
    env HOME="$4" LD_LIBRARY_PATH="$5" PYTAPS_TCP_SOURCE_PORTS=19773,19774 \
    "$1" -m pytest -p no:cacheprovider -q -rfP --tb=short --show-capture=stdout -W error \
    tests/test_tcp_metrics.py::test_active_clone_receive_estimate_on_shaped_links
after_active=$(tc -s qdisc show dev lo)
for handle in 10 20; do
    test "$(printf '%s\n' "$after_active" | overlimits "$handle")" -gt "$(printf '%s\n' "$stats" | overlimits "$handle")"
done
# Two TCP peers on the same host, with opposite upload/download capacities.
tc filter add dev lo parent 1: protocol ip prio 7 u32 match ip protocol 6 0xff match ip dport 19775 0xffff flowid 1:1
tc filter add dev lo parent 1: protocol ip prio 8 u32 match ip protocol 6 0xff match ip sport 19775 0xffff flowid 1:2
tc filter add dev lo parent 1: protocol ip prio 9 u32 match ip protocol 6 0xff match ip dport 19776 0xffff flowid 1:2
tc filter add dev lo parent 1: protocol ip prio 10 u32 match ip protocol 6 0xff match ip sport 19776 0xffff flowid 1:1
setpriv --reuid="$2" --regid="$3" --init-groups --no-new-privs \
    env HOME="$4" LD_LIBRARY_PATH="$5" PYTAPS_MIN_RATE_PORTS=19775,19776 \
    "$1" -m pytest -p no:cacheprovider -q -rfP --tb=short --show-capture=stdout -W error \
    tests/test_tcp_metrics.py::test_minimum_rate_selection_on_asymmetric_paths
after_rates=$(tc -s qdisc show dev lo)
for handle in 10 20; do
    test "$(printf '%s\n' "$after_rates" | overlimits "$handle")" -gt "$(printf '%s\n' "$after_active" | overlimits "$handle")"
done
tc filter add dev lo parent 1: protocol ip prio 3 u32 match ip protocol 17 0xff match ip dport 19771 0xffff flowid 1:1
tc filter add dev lo parent 1: protocol ip prio 4 u32 match ip protocol 17 0xff match ip dport 19772 0xffff flowid 1:2
setpriv --reuid="$2" --regid="$3" --init-groups --no-new-privs \
    env HOME="$4" LD_LIBRARY_PATH="$5" PYTAPS_QUIC_RATE_PORTS=19771,19772 \
    "$1" -m pytest -p no:cacheprovider -q -rfP --show-capture=stdout -W error \
    tests/test_group_bandwidth.py::test_quic_cloned_stream_send_estimate_on_shaped_links
new_stats=$(tc -s qdisc show dev lo)
for handle in 10 20; do
    test "$(printf '%s\n' "$new_stats" | overlimits "$handle")" -gt "$(printf '%s\n' "$after_rates" | overlimits "$handle")"
done

receive_control() {
    protocol=$1
    scenario=$2
    shift 2
    case "$protocol" in
        quic) suite=tests/test_group_bandwidth.py::test_mixed_quic_receive_estimate; selection=$scenario ;;
        udp) suite=tests/test_udp_throughput.py::test_udp_receive_estimate_on_shaped_links; selection=udp ;;
    esac
    printf 'Control: %s receive %s\n' "$protocol" "$scenario"
    before=$(tc -s qdisc show dev lo)
    setpriv --reuid="$2" --regid="$3" --init-groups --no-new-privs \
        env HOME="$4" LD_LIBRARY_PATH="$5" PYTAPS_QUIC_RECV_PORTS=19771,19772 \
        PYTAPS_UDP_RECV_PORTS=19771,19772 PYTAPS_UDP_SCENARIO="$scenario" \
        "$1" -m pytest -p no:cacheprovider -q -rfP --tb=short --show-capture=stdout -W error \
        "$suite" -k "$selection"
    after=$(tc -s qdisc show dev lo)
    for handle in 10 20; do
        test "$(printf '%s\n' "$after" | overlimits "$handle")" -gt "$(printf '%s\n' "$before" | overlimits "$handle")"
    done
}
receive_control quic clear "$@"
receive_control udp clear "$@"

# Preserve both token buckets and the unshaped reverse path. Only forward
# UDP packets to the two shaped ports are eligible for deterministic loss.
tc qdisc add dev lo handle ffff: ingress
for port in 19771 19772; do
    tc filter add dev lo parent ffff: protocol ip prio "$port" u32 \
        match ip protocol 17 0xff match ip dport "$port" 0xffff action pass random determ drop 97
done
setpriv --reuid="$2" --regid="$3" --init-groups --no-new-privs \
    env HOME="$4" LD_LIBRARY_PATH="$5" PYTAPS_QUIC_LOSS_PORTS=19771,19772 \
    "$1" -m pytest -p no:cacheprovider -q -rfP --show-capture=stdout -W error \
    tests/test_group_bandwidth.py::test_mixed_quic_delivery_estimate_under_loss
loss_stats=$(tc -s qdisc show dev lo)
for handle in 10 20; do
    test "$(printf '%s\n' "$loss_stats" | overlimits "$handle")" -gt "$(printf '%s\n' "$new_stats" | overlimits "$handle")"
done
for port in 19771 19772; do
    tc -s filter show dev lo parent ffff: pref "$port" | grep -Eq 'dropped [1-9][0-9]*'
done
drops() {
    tc -s filter show dev lo parent ffff: pref "$1" | sed -n 's/.*(dropped \([0-9]*\),.*/\1/p'
}
slow_drops=$(drops 19771)
fast_drops=$(drops 19772)
receive_control quic loss "$@"
printf 'Control: receive loss filter deltas: %s to %s; %s to %s\n' "$slow_drops" "$(drops 19771)" "$fast_drops" "$(drops 19772)"
test "$(drops 19771)" -gt "$slow_drops"
test "$(drops 19772)" -gt "$fast_drops"
slow_drops=$(drops 19771)
fast_drops=$(drops 19772)
receive_control udp loss "$@"
printf 'Control: UDP loss filter deltas: %s to %s; %s to %s\n' "$slow_drops" "$(drops 19771)" "$fast_drops" "$(drops 19772)"
test "$(drops 19771)" -gt "$slow_drops"
test "$(drops 19772)" -gt "$fast_drops"
printf 'Control: receive cap, buffer and handover\n'
setpriv --reuid="$2" --regid="$3" --init-groups --no-new-privs \
    env HOME="$4" LD_LIBRARY_PATH="$5" PYTAPS_QUIC_RECV_PORTS=19771,19772 \
    "$1" -m pytest -p no:cacheprovider -q --tb=short -W error tests/test_quic_integration.py::test_quic_ingress_controls_on_handover
NAMESPACE
