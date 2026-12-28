#!/bin/sh
# A single relay IP reached over two independent links. No host routing changes.
set -eu
python=${1:?expected Python executable}
scenario=${2:-handover}
uid=$(id -u)
gid=$(id -g)
if [ "$uid" -eq 0 ]; then
    uid=65534
    gid=65534
    set --
else
    set -- sudo
fi
"$@" unshare --net --mount --propagation private --pid --fork --mount-proc sh -eu -s -- \
    "$python" "$uid" "$gid" "${PYTHONPATH:-}" "${LD_LIBRARY_PATH:-}" "$scenario" <<'NAMESPACE'
mount -t tmpfs -o mode=0755 tmpfs /run
ip netns attach clients "$$"
ip netns add relay
ip link set lo up
ip -n relay link set lo up
ip -n relay addr add 203.0.113.1/32 dev lo
ip -n relay -6 addr add 2001:db8:3::1/128 dev lo nodad
for side in alpha beta; do
    if [ "$side" = alpha ]; then v4=192.0.2; v6=2001:db8:1; metric=100
    else v4=198.51.100; v6=2001:db8:2; metric=200
    fi
    ip link add "$side" type veth peer name "p$side" netns relay
    ip link set "$side" up
    ip -n relay link set "p$side" up
    ip addr add "$v4.2/24" dev "$side"
    ip -6 addr add "$v6::2/64" dev "$side" nodad
    ip -n relay addr add "$v4.1/24" dev "p$side"
    ip -n relay -6 addr add "$v6::1/64" dev "p$side" nodad
    ip route add 203.0.113.1/32 via "$v4.1" dev "$side" metric "$metric"
    ip -6 route add 2001:db8:3::1/128 via "$v6::1" dev "$side" metric "$metric"
    sysctl -qw "net.ipv4.conf.$side.rp_filter=0"
done
sysctl -qw net.ipv4.conf.all.rp_filter=0
ip addr add 192.0.2.3/24 dev alpha
ip -6 addr add 2001:db8:1::3/64 dev alpha nodad
# Keep the relay's static IPv6 address when exercising a carrier loss.
ip netns exec relay sysctl -qw net.ipv6.conf.palpha.keep_addr_on_down=1 net.ipv6.conf.palpha.accept_dad=0
if [ "$6" != handover ]; then
    for side in alpha beta; do
        if [ "$side" = alpha ]; then rate=4; delay=3
        else rate=12; delay=22
        fi
        tc qdisc add dev "$side" root handle 1: tbf rate "${rate}mbit" burst 6000 latency 200ms
        tc qdisc add dev "$side" parent 1:1 handle 10: netem delay "${delay}ms" limit 200
    done
    if [ "$6" = loss ]; then
        ip netns exec relay tc qdisc add dev pbeta handle ffff: ingress
        for protocol in ip ipv6; do
            ip netns exec relay tc filter add dev pbeta parent ffff: protocol "$protocol" u32 \
                match u32 0 0 action pass random determ drop 67
        done
    fi
fi
# Pass the peer sockets back to the client namespace before dropping privileges.
ip netns exec relay /usr/bin/python3 -I -S - "$@" <<'RELAY'
import os
import socket
import subprocess
import sys

python, uid, gid, path, libs, scenario = sys.argv[1:]
client, controller = socket.socketpair()
if os.fork() == 0:
    # Remain in the isolated relay namespace. Only fixed link transitions
    # are available to the unprivileged client, never arbitrary commands.
    client.close()
    while action := controller.recv(1):
        state = {b"D": "down", b"U": "up"}[action]
        subprocess.run(["ip", "link", "set", "palpha", state], check=True)
        controller.sendall(b"K")
    os._exit(0)
controller.close()
client.set_inheritable(True)
sockets = []
env = [f"PYTAPS_POOL_LINK={client.fileno()}", f"PYTAPS_POOL_SCENARIO={scenario}"]
for family, host, version in [(socket.AF_INET, "203.0.113.1", 4), (socket.AF_INET6, "2001:db8:3::1", 6)]:
    for purpose in ("HANDOVER", "POOL_tcp", "POOL_tls-tcp", "POOL_udp", "POOL_quic"):
        kind = socket.SOCK_STREAM if purpose.endswith("tcp") else socket.SOCK_DGRAM
        sock = socket.socket(family, kind)
        sock.bind((host, 0))
        sock.set_inheritable(True)
        sockets.append(sock)
        env.append(f"PYTAPS_{purpose}_{version}={sock.fileno()}")
    if scenario == "handover":
        # Two listeners on different relay addresses, on the same port.
        pair = ("192.0.2.1", "198.51.100.1") if version == 4 else ("2001:db8:1::1", "2001:db8:2::1")
        for protocol in ("tcp", "tls-tcp", "udp", "quic"):
            kind = socket.SOCK_STREAM if protocol.endswith("tcp") else socket.SOCK_DGRAM
            port = 0
            for index, address in enumerate(pair):
                sock = socket.socket(family, kind)
                sock.bind((address, port))
                port = sock.getsockname()[1]
                sock.set_inheritable(True)
                sockets.append(sock)
                env.append(f"PYTAPS_PAIR_{protocol}_{version}_{index}={sock.fileno()}")
tests = (["tests/test_quic_handover.py", "tests/test_pool_handover.py"]
         if scenario == "handover" else ["tests/test_pool_links.py", "-s"])
os.execvp("nsenter", ["nsenter", "--net=/run/netns/clients", "--", "setpriv",
                      "--reuid=" + uid, "--regid=" + gid, "--clear-groups", "--no-new-privs",
                      "env", "PYTHONPATH=" + path, "LD_LIBRARY_PATH=" + libs, *env,
                      python, "-B", "-m", "pytest", "-p", "no:cacheprovider", "-q",
                      "-W", "error", "--tb=short", "--show-capture=no", *tests])
RELAY
if [ "$6" != handover ]; then
    for side in alpha beta; do
        tc -s qdisc show dev "$side" | grep -A1 '^qdisc tbf 1:' | grep -Eq 'overlimits [1-9][0-9]*'
    done
    if [ "$6" = loss ]; then
        for protocol in ip ipv6; do
            ip netns exec relay tc -s filter show dev pbeta parent ffff: protocol "$protocol" | grep -Eq 'dropped [1-9][0-9]*'
        done
    fi
fi
NAMESPACE
