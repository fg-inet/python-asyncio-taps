#!/bin/sh
# A single private veth with one router and two provisioning domains.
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
ip netns add router
ip netns attach client "$$"
ip link set lo up
ip -n router link set lo up
ip link add client0 type veth peer name router0 netns router
sysctl -qw net.ipv6.conf.client0.accept_ra=0
ip link set client0 addrgenmode none up
ip -n router link set router0 addrgenmode none up
ip addr add 192.0.2.1/24 dev client0
ip -n router addr add 192.0.2.53/24 dev router0
ip -6 addr add fe80::2/64 dev client0 nodad
ip -n router -6 addr add fe80::1/64 dev router0 nodad
for n in 1 2; do
    ip -6 addr add "fd00:$n::1/64" dev client0 nodad
    ip -n router -6 addr add "fd00:$n::53/64" dev router0 nodad
done
# Create the peer sockets before returning to the client namespace.
ip netns exec router /usr/bin/python3 -I -S - "$@" <<'PEERS'
import os
import socket
import sys

python, uid, gid, path, libs = sys.argv[1:]
index = socket.if_nametoindex("router0")
sender = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
sender.bind(("fe80::1", 0, 0, index))
sender.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
sender.connect(("fe80::2", 0, 0, index))
sockets = [sender]
for n in (1, 2):
    peer = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    peer.bind((f"fd00:{n}::53", 53))
    sockets.append(peer)
link = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
link.bind(("fe80::1", 53, 0, index))
sockets.append(link)
for sock in sockets:
    sock.set_inheritable(True)
fds = ",".join(str(sock.fileno()) for sock in sockets)
v4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
v4.bind(("192.0.2.53", 53))
v4.set_inheritable(True)
https = []
for address in ("fd00:1::53", "fd00:2::53", "192.0.2.53"):
    sock = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM)
    sock.bind((address, 443))
    sock.listen()
    sock.set_inheritable(True)
    https.append(sock)
web = ",".join(str(sock.fileno()) for sock in https)
os.execvp("nsenter", ["nsenter", "--net=/run/netns/client", "--", "setpriv",
                      "--reuid=" + uid, "--regid=" + gid, "--clear-groups", "--no-new-privs",
                      "--inh-caps=+net_raw", "--ambient-caps=+net_raw", "env", "PYTAPS_RA_FDS=" + fds,
                      "PYTAPS_DHCP4_FD=" + str(v4.fileno()),
                      "PYTAPS_PVD_HTTPS=" + web,
                      "PYTHONPATH=" + path, "LD_LIBRARY_PATH=" + libs, python, "-B", "-m", "pytest",
                      "-p", "no:cacheprovider", "-q", "--tb=short", "-W", "error",
                      "tests/test_router_advertisement.py", "tests/test_dhcp.py", "tests/test_pvd_https.py"])
PEERS
NAMESPACE
