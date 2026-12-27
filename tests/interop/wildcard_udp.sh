#!/bin/sh
# Give an unprivileged PyTAPS listener two real, distinguishable ingress NICs.
set -eu
python=${1:?expected Python executable}
uid=$(id -u)
gid=$(id -g)
mode=${2:-}
if [ "$uid" -eq 0 ]; then
    uid=65534
    gid=65534
    set --
else
    set -- sudo
fi
"$@" unshare --net --mount --propagation private --pid --fork --mount-proc sh -eu -s -- \
    "$python" "$uid" "$gid" "$HOME" "${LD_LIBRARY_PATH:-}" "$mode" "${PYTHONPATH:-}" <<'NAMESPACE'
# Named namespaces and veths are private to this test, including on failure.
mount -t tmpfs -o mode=0755 tmpfs /run
ip netns add publishers
ip netns attach receiver "$$"
ip link set lo up
if [ "$6" = --multicast-views ]; then
    ip link set lo multicast on
    ip -6 route add local ff02::fb/128 dev lo
fi
ip -n publishers link set lo up
ip -n publishers addr add 192.0.2.254/32 dev lo
ip -n publishers -6 addr add 2001:db8::ff/128 dev lo nodad
sysctl -qw net.ipv4.conf.all.rp_filter=0
for n in 1 2; do
    nic=rx$n
    tx=tx$n
    case $n in
        1) v4=192.0.2.1; dns=192.0.2.2 ;;
        2) v4=198.51.100.1; dns=198.51.100.2 ;;
    esac
    v6=2001:db8:$n::1
    ip link add "$nic" type veth peer name "$tx" netns publishers
    mac=02:00:00:00:01:0$n
    ip link set "$nic" address "$mac"
    ip link set "$nic" up
    ip -n publishers link set "$tx" up
    ip addr add "$v4/32" dev "$nic"
    ip -n publishers addr add "$dns/32" dev "$tx"
    ip route add "$dns/32" dev "$nic" src "$v4"
    ip -6 addr add "$v6/128" dev "$nic" nodad
    ip -n publishers -6 addr add "2001:db8:$n::2/128" dev "$tx" nodad
    sysctl -qw "net.ipv4.conf.$nic.rp_filter=0"
    ip -n publishers route add "$v4/32" dev "$tx" src 192.0.2.254
    ip -n publishers -6 route add "$v6/128" dev "$tx" src 2001:db8::ff
    ip -n publishers neigh replace "$v4" lladdr "$mac" nud permanent dev "$tx"
    ip -n publishers -6 neigh replace "$v6" lladdr "$mac" nud permanent dev "$tx"
done
ip route add 192.0.2.254/32 dev rx1
ip -6 route add 2001:db8::ff/128 dev rx1

if [ "$6" = --resolved ]; then
    # The PID namespace tears down both daemons and the controller on exit.
    mkdir -p /run/dbus
    install -d -o systemd-resolve -g systemd-resolve /run/systemd/resolve
    dbus-daemon --system --fork
    /usr/lib/systemd/systemd-resolved &
    for attempt in $(seq 1 50); do
        resolvectl status rx2 >/dev/null 2>&1 && break
        sleep .1
    done
    resolvectl dns rx1 192.0.2.2:15353
    resolvectl domain rx1 '~.'
    resolvectl dns rx2 198.51.100.2:15353
    resolvectl domain rx2 '~split.test'
    for nic in rx1 rx2; do
        resolvectl dnsovertls "$nic" no
        resolvectl dnssec "$nic" no
    done
    resolvectl default-route rx2 no
    # The unprivileged test may request only these fixed DNS transitions.
    mkfifo /run/change-vpn /run/changed-vpn
    chown "$2:$3" /run/change-vpn /run/changed-vpn
    (
        exec 3<>/run/change-vpn 4<>/run/changed-vpn
        while read -r request <&3; do
            case "$request" in
                switch) server=198.51.100.2:15354 ;;
                remove) server='' ;;
                dot)
                    if ! resolvectl dnsovertls rx2 yes; then echo failed >&4; continue; fi
                    server='198.51.100.2:15353#localhost' ;;
                *) exit 2 ;;
            esac
            if resolvectl dns rx2 "$server"; then echo ok >&4; else echo failed >&4; fi
        done
    ) &
fi

# A socket keeps its creation namespace across exec. Open the four sender
# sockets there, return to the receiver namespace and drop privileges before
# importing the repository or running pytest. No privileged pytest fixture.
ip netns exec publishers /usr/bin/python3 -I -S - "$@" <<'SOCKETS'
import os
import socket
import struct
import sys

python, uid, gid, home, library_path, mode, path = sys.argv[1:]
peers = []
for family, address, key in [(socket.AF_INET, "192.0.2.254", "PYTAPS_WILDCARD4_FDS"),
                             (socket.AF_INET6, "2001:db8::ff", "PYTAPS_WILDCARD6_FDS")]:
    handles = []
    for _ in range(2):
        peer = socket.socket(family, socket.SOCK_DGRAM)
        peer.bind((address, 0))
        peer.set_inheritable(True)
        handles.append(str(peer.fileno()))
        peers.append(peer)
    os.environ[key] = ",".join(handles)
dns_fds = []
for address in ("192.0.2.2", "198.51.100.2"):
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((address, 15353 if mode == "--resolved" else 0))
    server.set_inheritable(True)
    dns_fds.append(str(server.fileno()))
    peers.append(server)
os.environ["PYTAPS_DNS_FDS"] = ",".join(dns_fds)
for version, family in [(4, socket.AF_INET), (6, socket.AF_INET6)]:
    handles = []
    for n, ip in enumerate(("192.0.2.2", "198.51.100.2"), 1):
        interface = f"tx{n}"
        idx = socket.if_nametoindex(interface)
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0")
        if version == 4:
            sock.bind(("0.0.0.0", 5353))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                            socket.inet_aton("224.0.0.251") + socket.inet_aton(ip))
        else:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind(("::", 5353))
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP,
                            socket.inet_pton(family, "ff02::fb") + struct.pack("=I", idx))
        sock.set_inheritable(True)
        handles.append(str(sock.fileno()))
        peers.append(sock)
    os.environ[f"PYTAPS_MDNS{version}_FDS"] = ",".join(handles)
extra = []
if mode == "--resolved":
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("198.51.100.2", 15354))
    server.set_inheritable(True)
    os.environ["PYTAPS_DNS_NEXT_FD"] = str(server.fileno())
    extra.append("tests/test_scoped_dns.py::test_resolved_vpn_on_wire")
    tls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tls.bind(("198.51.100.2", 15353))
    tls.listen()
    tls.set_inheritable(True)
    os.environ["PYTAPS_DOT_FD"] = str(tls.fileno())
    peers.append(tls)
    extra.append("tests/test_dns_tls.py::test_resolved_dot_on_wire")
    extra.append("tests/test_dns_https.py::test_explicit_doh_vpn_on_wire")
report = "-rfP"
tests = ["tests/test_udp_wildcard_throughput.py::test_wildcard_two_ingress_interfaces",
         "tests/test_scoped_dns.py::test_two_network_dns_views_on_wire",
         "tests/test_dns_sd.py::test_two_link_wire_isolation",
         "tests/test_racing_limits.py::test_bounded_gather_on_two_interfaces", *extra]
if mode == "--multicast-views":
    report = "-rs"
    tests = ["tests/test_multicast_views.py", "tests/test_dns_sd.py"]
os.execvp("nsenter", ["nsenter", "--net=/run/netns/receiver", "--",
                      "setpriv", "--reuid=" + uid, "--regid=" + gid, "--clear-groups", "--no-new-privs",
                      "env", "HOME=" + home, "LD_LIBRARY_PATH=" + library_path, "PYTHONPATH=" + path,
                      python, "-B", "-m", "pytest", "-p", "no:cacheprovider", "-q", report, "--tb=short",
                      "--show-capture=stdout", "-W", "error", *tests])
SOCKETS
NAMESPACE
