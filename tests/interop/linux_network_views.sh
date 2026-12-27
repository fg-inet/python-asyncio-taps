#!/bin/sh
# Keep the routing-policy control entirely inside a disposable namespace.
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
# Filter on egress, including device-bound traffic to a local destination.
tc qdisc add dev lo clsact
tc filter add dev lo egress protocol ip pref 1 handle 42 fw action drop
# Linux 5.17+ accepts SO_MARK with CAP_NET_RAW. No NET_ADMIN in pytest.
setpriv --reuid="$2" --regid="$3" --clear-groups --no-new-privs \
    --inh-caps=+net_raw --ambient-caps=+net_raw \
    env PYTAPS_VIEW_MARKS=1 PYTHONPATH="$4" LD_LIBRARY_PATH="$5" \
    "$1" -B -m pytest -p no:cacheprovider -q -W error --tb=short \
    --show-capture=no tests/test_network_views.py tests/test_path_types.py tests/test_listener_views.py
tc -s filter show dev lo egress
tc -s filter show dev lo egress | grep -Eq 'dropped [1-9][0-9]*'
NAMESPACE
