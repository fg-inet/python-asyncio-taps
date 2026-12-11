#!/bin/sh
# Exercise the actual default and scoped resolver tables only on a disposable VM.
set -eu
test "$(uname -s)" = Darwin
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
python=${1:?expected Python executable}
sc=/usr/sbin/scutil
primary=$(printf 'show State:/Network/Global/IPv4\n' | "$sc" | awk '$1=="PrimaryService" {print $3}')
test -n "$primary"
vpn=$(/usr/bin/uuidgen)
key=Setup:/Network/Service/$primary/DNS
backup=State:/PyTAPS/$vpn/PrimaryDNS
nic=
peer=
had_dns=false
if printf 'show %s\n' "$key" | "$sc" | grep -q '<dictionary>'; then
    printf 'get %s\nset %s\n' "$key" "$backup" | sudo -n "$sc"
    printf 'show %s\n' "$backup" | "$sc" | grep -q '<dictionary>'
    had_dns=true
fi
cleanup() {
    if "$had_dns"; then
        printf 'get %s\nset %s\nremove %s\n' "$backup" "$key" "$backup"
    else
        printf 'remove %s\n' "$key"
    fi | sudo -n "$sc"
    printf 'remove State:/Network/Service/%s/DNS\nremove State:/Network/Service/%s/IPv4\nremove State:/Network/Service/%s\n' "$vpn" "$vpn" "$vpn" | sudo -n "$sc"
    if [ -n "$nic" ]; then sudo -n /sbin/ifconfig "$nic" destroy; fi
    if [ -n "$peer" ]; then sudo -n /sbin/ifconfig "$peer" destroy; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
nic=$(sudo -n /sbin/ifconfig feth create)
peer=$(sudo -n /sbin/ifconfig feth create)
sudo -n /sbin/ifconfig "$nic" peer "$peer"
sudo -n /sbin/ifconfig "$nic" inet 192.0.2.249/30 up
sudo -n /sbin/ifconfig "$peer" inet 192.0.2.250/30 up
# Configd requires a routable service to publish scoped DNS. Keep its
# default route scoped to the virtual link, never the runner's primary path.
printf 'd.init\nd.add PrimaryRank Scoped\nset State:/Network/Service/%s\nd.init\nd.add InterfaceName %s\nd.add Addresses * 192.0.2.249\nd.add SubnetMasks * 255.255.255.252\nd.add Router 192.0.2.250\nset State:/Network/Service/%s/IPv4\n' \
    "$vpn" "$nic" "$vpn" | sudo -n "$sc"
PYTAPS_DARWIN_DNS_PRIMARY="$key" PYTAPS_DARWIN_DNS_VPN="$vpn" PYTAPS_DARWIN_DNS_IF="$nic" \
    "$python" -m pytest -q -rfP --tb=short --show-capture=stdout -W error tests/test_darwin_dns_wire.py
