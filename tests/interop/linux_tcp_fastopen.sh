#!/bin/sh
# A new network namespace starts with no cached cookies. Never modify host policy.
set -eu
python=${1:?expected Python executable}
capture_dir=$(mktemp -d "$RUNNER_TEMP/tfo.XXXXXX")
install -m 0700 "$(command -v tcpdump)" "$capture_dir/tcpdump"
sudo setcap cap_net_raw=ep "$capture_dir/tcpdump"
sudo unshare --net sh -eu -s -- "$python" "$(id -u)" "$(id -g)" "$HOME" "${LD_LIBRARY_PATH:-}" "$capture_dir" <<'NAMESPACE'
test ! /proc/self/ns/net -ef /proc/1/ns/net
ip link set lo mtu 1500 up
sysctl -qw net.ipv4.tcp_fastopen=3
setpriv --reuid="$2" --regid="$3" --init-groups \
    env HOME="$4" LD_LIBRARY_PATH="$5" PATH="$6:$PATH" PYTAPS_TCP_FASTOPEN_WIRE=1 PYTAPS_REQUIRE_TCP_CAPTURE=1 \
    "$1" -m pytest -p no:cacheprovider -q -rfP --tb=short --show-capture=stdout -W error tests/test_tcp_fastopen.py
NAMESPACE
