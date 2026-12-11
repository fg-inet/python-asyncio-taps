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
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
# A utun far end has its own packet queue, unlike an address also owned by
# the local TCP/IP stack. Only open the device and configure its route as root.
sudo -n /usr/bin/python3 -I -S - "$python" "$key" "$vpn" "$(id -u)" "$(id -g)" "$HOME" <<'TUNNEL'
import os
import pwd
import socket
import subprocess
import sys

python, primary, service, uid, gid, home = sys.argv[1:]
tun = socket.socket(socket.AF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
tun.connect("com.apple.net.utun_control")
nic = tun.getsockopt(socket.SYSPROTO_CONTROL, 2, 64).split(b"\0")[0].decode()
subprocess.run(["/sbin/ifconfig", nic, "inet", "192.0.2.249", "192.0.2.250", "up"], check=True)
subprocess.run(["/usr/sbin/scutil"], input=(
    f"d.init\nd.add PrimaryRank Scoped\nset State:/Network/Service/{service}\n"
    f"d.init\nd.add InterfaceName {nic}\nd.add Addresses * 192.0.2.249\nd.add DestAddresses * 192.0.2.250\n"
    f"d.add Router 192.0.2.250\nset State:/Network/Service/{service}/IPv4\n"), text=True, check=True)
tun.set_inheritable(True)
user = pwd.getpwuid(int(uid)).pw_name
os.initgroups(user, int(gid))
os.setgid(int(gid))
os.setuid(int(uid))
assert os.getuid() != 0
os.environ.update(HOME=home, USER=user, LOGNAME=user, GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted",
                  PYTAPS_DARWIN_DNS_PRIMARY=primary, PYTAPS_DARWIN_DNS_VPN=service,
                  PYTAPS_DARWIN_DNS_IF=nic, PYTAPS_DNS_TUN=str(tun.fileno()))
os.execv(python, [python, "-m", "pytest", "-q", "-rfP", "--tb=short", "--show-capture=stdout",
                  "-W", "error", "tests/test_darwin_dns_wire.py"])
TUNNEL
