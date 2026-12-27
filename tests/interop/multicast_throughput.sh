#!/bin/sh
# Two UDP publishers on the same source IP, shaped independently by source port.
set -eu
python=${1:?usage: sh tests/interop/multicast_throughput.sh /absolute/path/to/python}
uid=$(id -u)
gid=$(id -g)
if [ "$uid" = 0 ]; then
    uid=$(id -u nobody)
    gid=$(id -g nobody)
fi

sudo unshare --net --mount --propagation private --pid --fork --mount-proc sh -eu -s -- \
    "$python" "$uid" "$gid" "$HOME" "${LD_LIBRARY_PATH:-}" "${PYTHONPATH:-}" <<'NAMESPACE'
# The namespace names and both ends of the wire disappear on exit, even on failure.
mount -t tmpfs tmpfs /run
ip netns add publishers
ip netns attach receiver "$$"
ip link set lo up
ip -n publishers link set lo up
ip link add rx1 type veth peer name tx1 netns publishers
ip link set rx1 up
ip -n publishers link set tx1 up
ip addr add 192.0.2.1/24 dev rx1
ip -6 addr add 2001:db8:1::1/64 dev rx1 nodad
ip -n publishers addr add 192.0.2.2/24 dev tx1
ip -n publishers -6 addr add 2001:db8:1::2/64 dev tx1 nodad
ip -n publishers route add 224.0.0.0/4 dev tx1
ip -n publishers -6 route replace ff00::/8 dev tx1

tx() {
    ip netns exec publishers tc "$@"
}
for scenario in clear loss; do
    tx qdisc add dev tx1 root handle 1: prio bands 3 priomap 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2
    tx qdisc add dev tx1 parent 1:1 handle 10: tbf rate 4mbit burst 3000 latency 200ms
    tx qdisc add dev tx1 parent 1:2 handle 20: tbf rate 12mbit burst 3000 latency 200ms
    if [ "$scenario" = loss ]; then
        tc qdisc add dev rx1 handle ffff: ingress
    fi
    for band in 1 2; do
        for protocol in ip ipv6; do
            tx filter add dev tx1 parent 1: protocol "$protocol" flower \
                ip_proto udp src_port "1977$band" classid "1:$band"
            if [ "$scenario" = loss ]; then
                tc filter add dev rx1 parent ffff: protocol "$protocol" flower \
                    ip_proto udp src_port "1977$band" action pass random determ drop 97
            fi
        done
    done
    # Create sockets in the publisher namespace, then run all repository
    # code unprivileged in the receiving namespace with those inherited FDs.
    ip netns exec publishers /usr/bin/python3 -I -S - "$@" "$scenario" <<'SOCKETS'
import os
import socket
import sys

python, uid, gid, home, library_path, python_path, scenario = sys.argv[1:]
peers = []
for family, address, key in [(socket.AF_INET, "192.0.2.2", "PYTAPS_MC4_FDS"),
                             (socket.AF_INET6, "2001:db8:1::2", "PYTAPS_MC6_FDS")]:
    handles = []
    for port in (19771, 19772):
        peer = socket.socket(family, socket.SOCK_DGRAM)
        peer.bind((address, port))
        if family == socket.AF_INET:
            peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(address))
            peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
        else:
            peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, socket.if_nametoindex("tx1"))
            peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
        peer.set_inheritable(True)
        handles.append(str(peer.fileno()))
        peers.append(peer)
    os.environ[key] = ",".join(handles)
os.execvp("nsenter", ["nsenter", "--net=/run/netns/receiver", "--",
                      "setpriv", "--reuid=" + uid, "--regid=" + gid, "--init-groups", "--no-new-privs",
                      "env", "HOME=" + home, "LD_LIBRARY_PATH=" + library_path, "PYTHONPATH=" + python_path,
                      "PYTAPS_MC_SCENARIO=" + scenario, python, "-B", "-m", "pytest", "-p", "no:cacheprovider",
                      "-q", "-rfP", "--tb=short", "--show-capture=stdout", "-W", "error",
                      "tests/test_multicast_throughput.py::test_multicast_receive_on_shaped_links"])
SOCKETS
    stats=$(tx -s qdisc show dev tx1)
    for handle in 10 20; do
        printf '%s\n' "$stats" | grep -A1 "^qdisc tbf $handle:" | grep -Eq 'dropped 0, overlimits [1-9][0-9]*'
    done
    if [ "$scenario" = loss ]; then
        drops=$(tc -s filter show dev rx1 parent ffff: | grep -E 'dropped [1-9][0-9]*,')
        printf '%s\n' "$drops"
        test "$(printf '%s\n' "$drops" | wc -l)" -eq 4
    fi
    tx qdisc del dev tx1 root
done
NAMESPACE
