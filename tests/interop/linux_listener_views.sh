#!/bin/sh
# Two links with identical address space and one shared listener port.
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
ip netns attach listeners "$$"
ip netns add peers
ip link set lo up
ip -n peers link set lo up
for side in work home; do
    ip link add "$side" type veth peer name "p$side" netns peers
    ip link set "$side" up
    ip -n peers link set "p$side" up
    ip addr add 192.0.2.1/24 dev "$side"
    ip -n peers addr add 192.0.2.2/24 dev "p$side"
    ip -6 addr add 2001:db8::1/64 dev "$side" nodad
    ip -n peers -6 addr add 2001:db8::2/64 dev "p$side" nodad
    sysctl -qw "net.ipv4.conf.$side.rp_filter=0"
    ip netns exec peers sysctl -qw "net.ipv4.conf.p$side.rp_filter=0"
done
sysctl -qw net.ipv4.conf.all.rp_filter=0
ip netns exec peers sysctl -qw net.ipv4.conf.all.rp_filter=0
# Pass peer sockets back into the listener namespace, then drop privileges.
ip netns exec peers /usr/bin/python3 -I -S - "$@" <<'PEERS'
import os
import socket
import sys

python, uid, gid, path, libs = sys.argv[1:]
sockets = []
env = []
for family, address in [(socket.AF_INET, "192.0.2.2"), (socket.AF_INET6, "2001:db8::2")]:
    for protocol in ("tcp", "tls-tcp", "udp", "quic"):
        pair = []
        for side in ("work", "home"):
            kind = socket.SOCK_STREAM if protocol in ("tcp", "tls-tcp") else socket.SOCK_DGRAM
            sock = socket.socket(family, kind)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ("p" + side).encode() + b"\0")
            sock.bind((address, 0))
            sock.set_inheritable(True)
            sockets.append(sock)
            pair.append(str(sock.fileno()))
        env.append(f"PYTAPS_PEERS_{family.value}_{protocol}=" + ",".join(pair))
os.execvp("nsenter", ["nsenter", "--net=/run/netns/listeners", "--", "setpriv",
                      "--reuid=" + uid, "--regid=" + gid, "--clear-groups", "--no-new-privs",
                      "env", "PYTAPS_LISTENER_LINKS=1", "PYTHONPATH=" + path, "LD_LIBRARY_PATH=" + libs,
                      *env, python, "-B", "-m", "pytest", "-p", "no:cacheprovider", "-q",
                      "-W", "error", "--tb=short", "--show-capture=no",
                      "tests/test_listener_views.py", "-k", "overlapping_links"])
PEERS
NAMESPACE
