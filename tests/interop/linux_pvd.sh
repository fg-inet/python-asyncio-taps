#!/bin/sh
# A private bus publishes NetworkManager records; the DNS packets use real sockets.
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
for n in 1 53 54 55; do
    ip address add "192.0.2.$n/32" dev lo
done
sysctl -qw net.ipv4.ip_unprivileged_port_start=53
setpriv --reuid="$2" --regid="$3" --clear-groups --no-new-privs \
    env -u XDG_RUNTIME_DIR PYTAPS_PVD_BUS=1 PYTHONPATH="$4" LD_LIBRARY_PATH="$5" \
    dbus-run-session -- sh -ec '
        export DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS"
        exec "$1" -B -m pytest -p no:cacheprovider -q -W error --tb=short tests/test_pvd.py \
            tests/test_dhcp.py::test_linux_bus_lease_replacement
    ' sh "$1"
NAMESPACE
