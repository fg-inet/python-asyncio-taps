#!/bin/sh
# No host routing, DNS, forwarding or firewall changes. The PID namespace
# tears down the translator even if pytest is interrupted.
set -eu
python=${1:?expected Python executable}
tayga=${2:-/usr/sbin/tayga}
uid=$(id -u)
gid=$(id -g)
if [ "$uid" -eq 0 ]; then
    uid=65534
    gid=65534
    set --
else
    set -- sudo
fi
"$@" unshare --net --pid --fork --mount-proc sh -eu -s -- \
    "$python" "$tayga" "$uid" "$gid" "${PYTHONPATH:-}" "${LD_LIBRARY_PATH:-}" <<'NAMESPACE'
ip link set lo up
ip -6 addr add 2001:db8:64:1::1/128 dev lo nodad
ip link add server4 type dummy
ip link set server4 up
ip addr add 198.51.100.2/32 dev server4
ip link add stall type dummy
ip link set stall up
ip -6 route add 2001:db8:64:9::/64 dev stall
"$2" --config tests/interop/tayga.conf --nodetach &
pid=$!
for i in $(seq 1 50); do
    ip link show nat64 >/dev/null 2>&1 && break
    kill -0 "$pid"
    sleep .05
done
ip link set nat64 up
ip -6 route add 2001:db8:64:2::/96 dev nat64
ip route add 192.0.2.1/32 dev nat64
# Count the outbound request on both sides of translation. Whole-device
# counters also include unrelated link-local IPv6 control traffic.
tc qdisc add dev nat64 clsact
tc filter add dev nat64 egress protocol ipv6 flower skip_hw \
    src_ip 2001:db8:64:1::1 dst_ip 2001:db8:64:2::/96 action pass
tc filter add dev nat64 ingress protocol ip flower skip_hw \
    src_ip 192.0.2.1 dst_ip 198.51.100.2 action pass
setpriv --reuid="$3" --regid="$4" --clear-groups --no-new-privs \
    env PYTAPS_NAT64=1 PYTHONPATH="$5" LD_LIBRARY_PATH="$6" \
    "$1" -B -m pytest -p no:cacheprovider -q -W error --tb=short -rP \
    --show-capture=stdout tests/test_nat64.py
NAMESPACE
