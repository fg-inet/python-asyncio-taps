#!/bin/sh
# PF is host-wide: reserve this kernel-shaping test for a disposable macOS VM.
set -eu
test "$(uname -s)" = Darwin
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
python=${1:?expected Python executable}
anchor=com.apple/pytaps-receive
token=$(sudo pfctl -E 2>&1 | awk '/Token/ {print $NF}')
test -n "$token"
cleanup() {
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
PYTAPS_DARWIN_TCP_SINK_PORTS=19771,19772 PYTAPS_DARWIN_TCP_SOURCE_PORTS=19773,19774 \
    "$python" -m pytest -q -rfP --tb=short --show-capture=stdout -W error tests/test_tcp_metrics.py
for pipe in 19771 19772; do
    stats=$(sudo dnctl pipe show "$pipe")
    printf '%s\n' "$stats"
    # Tot_pkt/bytes, queued packets/bytes and drops are the last five columns.
    printf '%s\n' "$stats" | awk '/^[[:space:]]*[0-9]+[[:space:]]/ && $(NF-3) > 1000000 {used=1} END {exit !used}'
done
