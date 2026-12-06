"""Ethernet / VLAN / IPv4 / IPv6 / TCP / UDP header parsing."""
import socket
import struct
from dataclasses import dataclass
from typing import Optional, Tuple

from .util import ParseError

ETH_IPV4 = 0x0800
ETH_IPV6 = 0x86DD
ETH_VLAN_TYPES = (0x8100, 0x88A8, 0x9100)  # 802.1Q, 802.1ad (QinQ), legacy QinQ

PROTO_TCP = 6
PROTO_UDP = 17

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10

_IPV6_SKIPPABLE_EXT = (0, 43, 60)  # hop-by-hop, routing, destination options
_IPV6_FRAGMENT = 44


@dataclass
class ParsedPacket:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    ip_version: int
    payload: bytes = b""
    tcp_flags: int = 0
    tcp_seq: int = 0
    has_l4: bool = True

    def flow_key(self) -> Tuple:
        """Direction-independent 5-tuple: both directions map to the same key."""
        a = (self.src_ip, self.src_port)
        b = (self.dst_ip, self.dst_port)
        return (a, b, self.protocol) if a <= b else (b, a, self.protocol)


def parse_packet(data: bytes) -> Optional[ParsedPacket]:
    """Parse a raw Ethernet frame.

    Returns None for non-IP frames (ARP, LLDP, ...). Raises ParseError if an IP
    packet is truncated or malformed.
    """
    if len(data) < 14:
        raise ParseError("short ethernet frame")
    ethertype = int.from_bytes(data[12:14], "big")
    off = 14
    while ethertype in ETH_VLAN_TYPES:
        if len(data) < off + 4:
            raise ParseError("short vlan tag")
        ethertype = int.from_bytes(data[off + 2:off + 4], "big")
        off += 4
    if ethertype == ETH_IPV4:
        return _parse_ipv4(data, off)
    if ethertype == ETH_IPV6:
        return _parse_ipv6(data, off)
    return None


def _parse_ipv4(data: bytes, off: int) -> ParsedPacket:
    if len(data) < off + 20:
        raise ParseError("short ipv4 header")
    vihl = data[off]
    ihl = (vihl & 0x0F) * 4
    if (vihl >> 4) != 4 or ihl < 20 or len(data) < off + ihl:
        raise ParseError("bad ipv4 header")
    total_len = int.from_bytes(data[off + 2:off + 4], "big")
    frag_offset = int.from_bytes(data[off + 6:off + 8], "big") & 0x1FFF
    proto = data[off + 9]
    src = socket.inet_ntoa(data[off + 12:off + 16])
    dst = socket.inet_ntoa(data[off + 16:off + 20])
    # Trim Ethernet padding using the IP total length (0 happens with TSO captures).
    end = min(off + total_len, len(data)) if total_len >= ihl else len(data)
    if frag_offset != 0:  # non-first fragment: no L4 header to read
        return ParsedPacket(src, dst, 0, 0, proto, 4, has_l4=False)
    return _parse_l4(src, dst, proto, data[off + ihl:end], 4)


def _parse_ipv6(data: bytes, off: int) -> ParsedPacket:
    if len(data) < off + 40:
        raise ParseError("short ipv6 header")
    if (data[off] >> 4) != 6:
        raise ParseError("bad ipv6 header")
    payload_len = int.from_bytes(data[off + 4:off + 6], "big")
    nxt = data[off + 6]
    src = socket.inet_ntop(socket.AF_INET6, data[off + 8:off + 24])
    dst = socket.inet_ntop(socket.AF_INET6, data[off + 24:off + 40])
    end = min(off + 40 + payload_len, len(data)) if payload_len else len(data)
    pos = off + 40
    while nxt in _IPV6_SKIPPABLE_EXT:
        if pos + 2 > end:
            raise ParseError("short ipv6 extension header")
        ext_next = data[pos]
        pos += (data[pos + 1] + 1) * 8
        nxt = ext_next
    if nxt == _IPV6_FRAGMENT:
        return ParsedPacket(src, dst, 0, 0, nxt, 6, has_l4=False)
    if pos > end:
        raise ParseError("ipv6 extension headers overrun packet")
    return _parse_l4(src, dst, nxt, data[pos:end], 6)


def _parse_l4(src: str, dst: str, proto: int, l4: bytes, version: int) -> ParsedPacket:
    if proto == PROTO_TCP:
        if len(l4) < 20:
            raise ParseError("short tcp header")
        sport, dport, seq = struct.unpack("!HHI", l4[:8])
        doff = (l4[12] >> 4) * 4
        if doff < 20 or doff > len(l4):
            raise ParseError("bad tcp data offset")
        return ParsedPacket(src, dst, sport, dport, proto, version,
                            payload=l4[doff:], tcp_flags=l4[13], tcp_seq=seq)
    if proto == PROTO_UDP:
        if len(l4) < 8:
            raise ParseError("short udp header")
        sport, dport, length = struct.unpack("!HHH", l4[:6])
        payload = l4[8:length] if 8 <= length <= len(l4) else l4[8:]
        return ParsedPacket(src, dst, sport, dport, proto, version, payload=payload)
    return ParsedPacket(src, dst, 0, 0, proto, version, has_l4=False)
