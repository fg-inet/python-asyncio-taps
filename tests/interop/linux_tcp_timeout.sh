#!/bin/sh
# Run pytest as the invoking user in a temporary loopback-only namespace.
# Only the scoped tc operations in the ACK-loss tests need sudo.
set -eu
python=${1:?expected Python executable}
sudo unshare --net sh -eu -s -- "$python" "$(id -u)" "$(id -g)" "$HOME" "${LD_LIBRARY_PATH:-}" <<'NAMESPACE'
test ! /proc/self/ns/net -ef /proc/1/ns/net
ip link set lo up
tc qdisc add dev lo handle ffff: ingress
setpriv --reuid="$2" --regid="$3" --init-groups \
    env HOME="$4" LD_LIBRARY_PATH="$5" PYTAPS_TCP_ACK_LOSS="$(readlink /proc/self/ns/net)" \
    "$1" -m pytest -p no:cacheprovider -q -rfP --tb=short --show-capture=stdout -W error tests/test_tcp_timeout.py
NAMESPACE
