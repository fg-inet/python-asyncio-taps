"""Opt-in STUN Binding checks on a signaled UDP path; not an ICE agent."""
import binascii
import hmac
import ipaddress
import os
import socket
import struct

from . import stun


_INTEGRITY_SHA256 = 0x001C
_COOKIE = struct.pack("!I", stun.MAGIC_COOKIE)


def _fingerprint(message):
    checksum = binascii.crc32(stun._with_length(message, 8)) ^ 0x5354554E
    return stun._attribute(stun.ATTR_FINGERPRINT, struct.pack("!I", checksum))


def _signed(kind, txid, body, key):
    message = struct.pack("!HHI12s", kind, 0, stun.MAGIC_COOKIE, txid) + body
    mac = hmac.digest(key, stun._with_length(message, 36), "sha256")
    message += stun._attribute(_INTEGRITY_SHA256, mac)
    return stun._with_length(message + _fingerprint(message), 0)


def _authenticated_attributes(data, key):
    """Return only attributes covered by a full MESSAGE-INTEGRITY-SHA256."""
    if len(data) != 20 + int.from_bytes(data[2:4], "big"):
        return None
    attrs = {}
    offset = 20
    while offset + 4 <= len(data):
        kind, length = struct.unpack_from("!HH", data, offset)
        end = offset + 4 + length
        padded = end + (-length % 4)
        if padded > len(data) or kind in attrs:
            return None
        value = data[offset + 4:end]
        if kind == _INTEGRITY_SHA256:
            if length != 32:
                return None
            expected = hmac.digest(key, stun._with_length(data[:offset], 36), "sha256")
            if not hmac.compare_digest(value, expected):
                return None
            if padded != len(data) and data[padded:] != _fingerprint(data[:padded]):
                return None
            return attrs
        if kind == stun.ATTR_FINGERPRINT or (kind < 0x8000 and kind not in (
            stun.ATTR_USERNAME, stun.ATTR_MAPPED_ADDRESS, stun.ATTR_XOR_MAPPED_ADDRESS,
        )):
            # Do not acknowledge an unnegotiated comprehension-required extension.
            return None
        attrs[kind] = value
        offset = padded
    return None


def _mapped_value(addr, txid):
    ip = ipaddress.ip_address(addr[0])
    mask = _COOKIE + txid
    return struct.pack("!BBH", 0, 1 if ip.version == 4 else 2, addr[1] ^ (stun.MAGIC_COOKIE >> 16)) + bytes(
        a ^ b for a, b in zip(ip.packed, mask)
    )


class PeerCheck:
    def __init__(self, credentials):
        self.username, self.key = credentials
        self.txid = None
        self.timer = None

    def start(self, loop, send, addr):
        self.stop()
        self.txid = os.urandom(12)
        packet = _signed(stun.BINDING_REQUEST, self.txid, stun._attribute(stun.ATTR_USERNAME, self.username), self.key)

        def attempt(left, delay):
            self.timer = None
            try:
                send(packet, addr)
            except OSError:
                pass  # Another candidate or an inbound Message may still succeed.
            if left > 1:
                self.timer = loop.call_later(delay, attempt, left - 1, delay * 2)

        attempt(stun.DEFAULT_ATTEMPTS, stun.DEFAULT_INITIAL_RTO)

    def stop(self):
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        self.txid = None

    def consume(self, data, addr, send):
        # Only the explicitly agreed peer reserves the STUN wire namespace.
        if len(data) < 8 or data[0] & 0xC0 or data[4:8] != _COOKIE:
            return False
        if len(data) < 20:
            return True
        kind = int.from_bytes(data[:2], "big")
        txid = data[8:20]
        if kind == stun.BINDING_REQUEST and send is not None:
            attrs = _authenticated_attributes(data, self.key)
            if attrs is not None and attrs.get(stun.ATTR_USERNAME) == self.username:
                body = stun._attribute(stun.ATTR_XOR_MAPPED_ADDRESS, _mapped_value(addr, txid))
                try:
                    send(_signed(stun.BINDING_SUCCESS, txid, body, self.key), addr)
                except OSError:
                    pass
        elif kind == stun.BINDING_SUCCESS and txid == self.txid:
            attrs = _authenticated_attributes(data, self.key)
            if attrs is not None:
                try:
                    stun.reflexive_address(attrs, txid)
                except stun.StunError:
                    pass
                else:
                    self.stop()
        return True


def peer_checks(endpoints, local):
    """Only address-family-compatible, concrete unicast tuples can be probed."""
    checks = {}
    family = ipaddress.ip_address(local[0]).version
    for endpoint in endpoints:
        creds = getattr(endpoint, "_rendezvous_check", None)
        if not creds or endpoint.protocol not in (None, "udp") or not endpoint.address or endpoint.is_multicast:
            continue
        ip = ipaddress.ip_address(endpoint.address)
        port = endpoint.effective_port("udp")
        effective = getattr(ip, "ipv4_mapped", None) or ip
        if (not port or ip.version != family or effective.is_unspecified or effective.is_multicast
                or str(effective) == "255.255.255.255"):
            continue
        addr = (str(ip), port)
        if family == 6:
            scope = 0
            if ip.is_link_local:
                interface = endpoint.interface
                try:
                    scope = local[3]
                    if interface:
                        scope = int(interface) if interface.isdecimal() else socket.if_nametoindex(interface)
                except OSError:
                    continue
                if not scope or (local[3] and scope != local[3]):
                    continue
            addr += (0, scope)
        checks.setdefault(addr, PeerCheck(creds))
    return checks
