#!/bin/sh
# Generate real RFC 8981 addresses without modifying a host interface or sysctl.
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
"$@" unshare --net --pid --fork --mount-proc sh -eu -s -- \
    "$python" "$uid" "$gid" "${PYTHONPATH:-}" "${LD_LIBRARY_PATH:-}" <<'NAMESPACE'
ip link set lo up
ip link add taps6 type dummy
sysctl -qw net.ipv6.conf.taps6.use_tempaddr=2 net.ipv6.conf.taps6.accept_dad=0
ip link set taps6 up
ip -6 addr add 2001:db8:500::1/64 dev taps6 mngtmpaddr nodad
ip -6 addr add 2001:db8:501::1/64 dev taps6 mngtmpaddr nodad preferred_lft 8 valid_lft 12
ip -6 addr show dev taps6
setpriv --reuid="$2" --regid="$3" --clear-groups --no-new-privs \
    env PYTAPS_TEMP_INTERFACE=taps6 PYTHONPATH="$4" LD_LIBRARY_PATH="$5" \
    "$1" -B -m pytest -p no:cacheprovider -q -W error --tb=short \
    --show-capture=no tests/test_temporary_ipv6.py
NAMESPACE
