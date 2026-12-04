#!/bin/sh
# PF is host-wide: reserve this kernel-shaping test for a disposable macOS VM.
set -eu
test "$(uname -s)" = Darwin
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
if [ "${1:-}" = --loss ]; then
    case "$2" in
        19771) bw=4Mbit/s ;;
        19772) bw=12Mbit/s ;;
        *) exit 2 ;;
    esac
    case "$3" in
        on) plr=1 ;;
        off) plr=0 ;;
        *) exit 2 ;;
    esac
    exec sudo -n dnctl pipe "$2" config bw "$bw" queue 50 plr "$plr"
fi
python=${1:?expected Python executable}
anchor=com.apple/pytaps-receive
token=$(sudo pfctl -E 2>&1 | awk '/Token/ {print $NF}')
test -n "$token"
monitor=
cleanup() {
    if [ -n "$monitor" ]; then kill "$monitor" 2>/dev/null || :; fi
    sudo pfctl -a "$anchor" -F all
    sudo dnctl pipe delete 19771
    sudo dnctl pipe delete 19772
    sudo pfctl -X "$token"
}
trap cleanup EXIT
sudo dnctl pipe 19771 config bw 4Mbit/s queue 50
sudo dnctl pipe 19772 config bw 12Mbit/s queue 50
sudo pfctl -a "$anchor" -f - <<'RULES'
dummynet out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port 19771 pipe 19771
dummynet out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port 19772 pipe 19772
dummynet out quick on lo0 inet proto tcp from 127.0.0.1 port 19773 to 127.0.0.1 pipe 19771
dummynet out quick on lo0 inet proto tcp from 127.0.0.1 port 19774 to 127.0.0.1 pipe 19772
RULES
# Dummynet can expire an idle flow queue between tests. Keep snapshots
# while both profiles run rather than relying on the last idle snapshot.
stats=$(mktemp "${RUNNER_TEMP:?}/darwin-pipes.XXXXXX")
(
    while :; do
        sudo dnctl pipe show
        sleep 1
    done
) > "$stats" &
monitor=$!
PYTAPS_DARWIN_SEND_PORTS=19771,19772 PYTAPS_DARWIN_TCP_SINK_PORTS=19771,19772 PYTAPS_DARWIN_TCP_SOURCE_PORTS=19773,19774 \
    "$python" -m pytest -q -rfP --tb=short --show-capture=stdout -W error tests/test_tcp_metrics.py tests/test_darwin_send.py
kill "$monitor"
wait "$monitor" || :
monitor=
for pipe in 19771 19772; do
    # Tot_pkt/bytes, queued packets/bytes and drops are the last five columns.
    bytes=$(awk -v pipe="$pipe" '/^[0-9]+:/ {ours=($1 == pipe ":")}
        ours && /\// && NF >= 7 && $NF ~ /^[0-9]+$/ {if ($(NF-3)+0 > peak) peak=$(NF-3)+0}
        END {print peak+0}' "$stats")
    printf 'Darwin pipe %s observed bytes: %s\n' "$pipe" "$bytes"
    if [ "$bytes" -le 1000000 ]; then
        head -40 "$stats"
        exit 1
    fi
done
