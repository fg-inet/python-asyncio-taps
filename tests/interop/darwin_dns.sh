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
alias_ip=192.0.2.253
if /sbin/ifconfig lo0 | grep -Fq "inet $alias_ip "; then exit 1; fi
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
    printf 'remove State:/Network/Service/%s/DNS\nremove State:/Network/Service/%s/IPv4\n' "$vpn" "$vpn" | sudo -n "$sc"
    sudo -n /sbin/ifconfig lo0 -alias "$alias_ip"
}
sudo -n /sbin/ifconfig lo0 alias "$alias_ip" 255.255.255.255
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
printf 'd.init\nd.add InterfaceName lo0\nd.add Addresses * %s\nd.add SubnetMasks * 255.255.255.255\nset State:/Network/Service/%s/IPv4\n' \
    "$alias_ip" "$vpn" | sudo -n "$sc"
PYTAPS_DARWIN_DNS_PRIMARY="$key" PYTAPS_DARWIN_DNS_VPN="$vpn" \
    "$python" -m pytest -q -rfP --tb=short --show-capture=stdout -W error tests/test_darwin_dns_wire.py
