#!/bin/sh
# Never provision a tunnel or inject an RA on a developer's Mac.
set -eu
test "$(uname -s)" = Darwin
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
python=${1:?expected Python executable}
sudo -n /usr/bin/python3 -I -S - "$python" "$(id -u)" "$(id -g)" "$HOME" <<'TUNNEL'
import os
import pwd
import socket
import subprocess
import sys

python, uid, gid, home = sys.argv[1:]
tun = socket.socket(socket.AF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
tun.connect("com.apple.net.utun_control")
nic = tun.getsockopt(socket.SYSPROTO_CONTROL, 2, 64).split(b"\0")[0].decode()
for n in (1, 2):
    subprocess.run(["/sbin/ifconfig", nic, "inet6", f"fd00:{n}::1", "prefixlen", "64", "alias", "up"],
                   check=True)
receiver = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
for sock in (receiver, tun):
    sock.set_inheritable(True)
user = pwd.getpwuid(int(uid)).pw_name
os.initgroups(user, int(gid))
os.setgid(int(gid))
os.setuid(int(uid))
assert os.getuid() != 0
os.environ.update(HOME=home, USER=user, LOGNAME=user, PYTAPS_RA_TUN=nic,
                  PYTAPS_RA_RECEIVE=str(receiver.fileno()), PYTAPS_RA_INJECT=str(tun.fileno()))
os.execv(python, [python, "-m", "pytest", "-q", "--tb=short", "-W", "error",
                  "tests/test_router_advertisement.py::test_darwin_on_wire"])
TUNNEL
