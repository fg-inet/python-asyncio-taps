#!/bin/sh
# PF is host-wide: never install these loopback rules on a developer machine.
set -eu
test "$(uname -s)" = Darwin
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
anchor=com.apple/pytaps-timeout
pipe=19785
case "$1" in
    drop)
        case "$2" in
            127.0.0.1) family=inet ;;
            ::1) family=inet6 ;;
            *) exit 2 ;;
        esac
        test "$3" -gt 1024 && test "$3" -lt 65536 || exit 2
        # Match only the established client's ephemeral port. The other
        # member of the Connection Group uses a different TCP socket.
        echo "dummynet out quick on lo0 $family proto tcp from $2 to $2 port $3 pipe $pipe" |
            sudo -n pfctl -a "$anchor" -f -
        exit ;;
    restore)
        exec sudo -n pfctl -a "$anchor" -F all ;;
esac
token=$(sudo -n pfctl -E 2>&1 | awk '/Token/ {print $NF}')
test -n "$token"
cleanup() {
    sudo -n pfctl -a "$anchor" -F all || :
    sudo -n dnctl pipe delete "$pipe" || :
    sudo -n pfctl -X "$token"
}
trap cleanup EXIT
sudo -n dnctl pipe "$pipe" config plr 1
PYTAPS_DARWIN_ACK_LOSS=1 "$1" -m pytest -q -rfP --tb=short --show-capture=stdout -W error tests/test_tcp_timeout.py
