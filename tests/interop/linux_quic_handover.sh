#!/bin/sh
# A single relay IP reached over two independent links. No host routing changes.
set -eu
python=${1:?expected Python executable}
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
    "$python" "$uid" "$gid" "${PYTHONPATH:-}" "${LD_LIBRARY_PATH:-}" <<'NAMESPACE'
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
# Pass the two relay sockets back to the client namespace before dropping privileges.
ip netns exec relay /usr/bin/python3 -I -S - "$@" <<'RELAY'
import os
import socket
import sys

python, uid, gid, path, libs = sys.argv[1:]
sockets = []
env = []
for family, host, version in [(socket.AF_INET, "203.0.113.1", 4), (socket.AF_INET6, "2001:db8:3::1", 6)]:
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.bind((host, 0))
    sock.set_inheritable(True)
    sockets.append(sock)
    env.append(f"PYTAPS_HANDOVER_{version}={sock.fileno()}")
os.execvp("nsenter", ["nsenter", "--net=/run/netns/clients", "--", "setpriv",
                      "--reuid=" + uid, "--regid=" + gid, "--clear-groups", "--no-new-privs",
                      "env", "PYTHONPATH=" + path, "LD_LIBRARY_PATH=" + libs, *env,
                      python, "-B", "-m", "pytest", "-p", "no:cacheprovider", "-q",
                      "-W", "error", "--tb=short", "--show-capture=no", "tests/test_quic_handover.py"])
RELAY
NAMESPACE
