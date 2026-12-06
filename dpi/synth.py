"""Synthetic packet builder used by the test suite and generate_test_pcap.py.

Builds valid Ethernet/IPv4/IPv6/TCP/UDP frames (with correct checksums, so the
resulting capture also opens cleanly in Wireshark) and TLS/HTTP/DNS payloads.
"""
import socket
import struct
from typing import List, Optional, Tuple

from .pcap_io import PcapWriter, RawPacket

CLIENT_MAC = bytes.fromhex("001122334455")
SERVER_MAC = bytes.fromhex("aabbccddeeff")

SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01


# ------------------------------------------------------------------ checksums
def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum((data[i] << 8) + data[i + 1] for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _addr(ip: str) -> bytes:
    return socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip)


def _l4_checksum(src: str, dst: str, proto: int, segment: bytes) -> int:
    if ":" in src:
        pseudo = _addr(src) + _addr(dst) + struct.pack("!I3xB", len(segment), proto)
    else:
        pseudo = _addr(src) + _addr(dst) + struct.pack("!xBH", proto, len(segment))
    return _checksum(pseudo + segment)


# --------------------------------------------------------------- frame builders
def ethernet(payload: bytes, ethertype: int, src_mac: bytes = CLIENT_MAC,
             dst_mac: bytes = SERVER_MAC, vlan: Optional[int] = None) -> bytes:
    header = dst_mac + src_mac
    if vlan is not None:
        header += struct.pack("!HH", 0x8100, vlan)
    return header + struct.pack("!H", ethertype) + payload


def ip_packet(src: str, dst: str, proto: int, l4: bytes, ident: int = 1) -> Tuple[bytes, int]:
    """Wrap an L4 segment in IPv4 or IPv6; returns (packet, ethertype)."""
    if ":" in src:
        header = struct.pack("!IHBB", 0x60000000, len(l4), proto, 64) + _addr(src) + _addr(dst)
        return header + l4, 0x86DD
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), ident, 0, 64, proto, 0,
                         _addr(src), _addr(dst))
    header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
    return header + l4, 0x0800


def tcp_segment(src: str, dst: str, sport: int, dport: int, seq: int, ack: int,
                flags: int, payload: bytes = b"") -> bytes:
    header = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                         5 << 4, flags, 65535, 0, 0)
    cs = _l4_checksum(src, dst, 6, header + payload)
    return header[:16] + struct.pack("!H", cs) + header[18:] + payload


def udp_datagram(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    header = struct.pack("!HHHH", sport, dport, length, 0)
    cs = _l4_checksum(src, dst, 17, header + payload) or 0xFFFF
    return header[:6] + struct.pack("!H", cs) + payload


def tcp_frame(src, dst, sport, dport, seq, ack, flags, payload=b"", vlan=None, reverse=False) -> bytes:
    pkt, et = ip_packet(src, dst, 6, tcp_segment(src, dst, sport, dport, seq, ack, flags, payload))
    macs = (SERVER_MAC, CLIENT_MAC) if reverse else (CLIENT_MAC, SERVER_MAC)
    return ethernet(pkt, et, macs[0], macs[1], vlan)


def udp_frame(src, dst, sport, dport, payload) -> bytes:
    pkt, et = ip_packet(src, dst, 17, udp_datagram(src, dst, sport, dport, payload))
    return ethernet(pkt, et)


# ------------------------------------------------------------------- payloads
def client_hello(sni: str, padding: int = 0) -> bytes:
    """A syntactically valid TLS 1.3-style ClientHello record carrying an SNI."""
    name = sni.encode()
    entry = b"\x00" + struct.pack("!H", len(name)) + name
    sni_list = struct.pack("!H", len(entry)) + entry
    exts = struct.pack("!HH", 0, len(sni_list)) + sni_list                 # server_name
    exts += struct.pack("!HH", 43, 3) + b"\x02\x03\x04"                    # supported_versions
    exts += struct.pack("!HH", 10, 4) + struct.pack("!HH", 2, 0x001D)      # supported_groups
    if padding:
        exts += struct.pack("!HH", 21, padding) + b"\x00" * padding        # padding
    body = (b"\x03\x03" + bytes(range(32)) + b"\x20" + bytes(32)
            + struct.pack("!H", 6) + b"\x13\x01\x13\x02\xc0\x2b" + b"\x01\x00"
            + struct.pack("!H", len(exts)) + exts)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def http_request(host: str, path: str = "/") -> bytes:
    return (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: demo\r\n"
            f"Accept: */*\r\n\r\n").encode()


def dns_query(name: str, txid: int = 0x1234) -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


# ------------------------------------------------------------------- sessions
def tcp_session(client: str, server: str, sport: int, dport: int, first_payload: bytes,
                split_at: Optional[int] = None, vlan: Optional[int] = None) -> List[bytes]:
    """SYN, SYN-ACK, ACK, request (optionally split in two segments), reply, ACK, FIN."""
    c_isn, s_isn = 1000, 5000
    f = []
    f.append(tcp_frame(client, server, sport, dport, c_isn, 0, SYN, vlan=vlan))
    f.append(tcp_frame(server, client, dport, sport, s_isn, c_isn + 1, SYN | ACK, vlan=vlan, reverse=True))
    f.append(tcp_frame(client, server, sport, dport, c_isn + 1, s_isn + 1, ACK, vlan=vlan))
    seq = c_isn + 1
    parts = [first_payload] if split_at is None else [first_payload[:split_at], first_payload[split_at:]]
    for part in parts:
        f.append(tcp_frame(client, server, sport, dport, seq, s_isn + 1, PSH | ACK, part, vlan=vlan))
        seq += len(part)
    f.append(tcp_frame(server, client, dport, sport, s_isn + 1, seq, PSH | ACK, b"\x17\x03\x03\x00\x05hello",
                       vlan=vlan, reverse=True))
    f.append(tcp_frame(client, server, sport, dport, seq, s_isn + 12, ACK, vlan=vlan))
    f.append(tcp_frame(client, server, sport, dport, seq, s_isn + 12, FIN | ACK, vlan=vlan))
    return f


def build_demo_capture() -> List[bytes]:
    """A varied capture that exercises every feature of the engine."""
    c1, c2 = "192.168.1.100", "192.168.1.50"
    frames: List[bytes] = []
    frames += tcp_session(c1, "142.250.80.46", 50001, 443, client_hello("www.youtube.com"))
    frames += tcp_session(c1, "157.240.22.35", 50002, 443, client_hello("www.facebook.com"))
    frames += tcp_session(c1, "142.250.80.4", 50003, 443, client_hello("www.google.com"))
    # ClientHello split across two TCP segments -> needs reassembly
    big = client_hello("api.github.com", padding=1200)
    frames += tcp_session(c1, "140.82.112.5", 50004, 443, big, split_at=700)
    frames += tcp_session(c2, "35.186.224.25", 50005, 443, client_hello("open.spotify.com"))
    # look-alike domain: must NOT be classified as YouTube
    frames += tcp_session(c1, "203.0.113.9", 50006, 443, client_hello("notyoutube.com"))
    frames += tcp_session(c1, "93.184.216.34", 50007, 80, http_request("example.com"))
    frames += tcp_session(c1, "104.244.42.1", 50008, 443, client_hello("twitter.com"), vlan=100)
    frames += tcp_session(c1, "161.117.70.1", 50009, 443, client_hello("www.tiktok.com"))
    # DNS lookups
    frames.append(udp_frame(c1, "8.8.8.8", 40001, 53, dns_query("www.youtube.com")))
    frames.append(udp_frame(c1, "8.8.8.8", 40002, 53, dns_query("www.tiktok.com")))
    # QUIC-looking UDP/443 (classified by port only)
    frames.append(udp_frame(c1, "142.250.80.46", 40003, 443, b"\xc3" + bytes(range(60))))
    # IPv6 TLS flow
    frames += tcp_session("2001:db8::100", "2001:db8::443", 50010, 443, client_hello("www.netflix.com"))
    # ARP (non-IP) frame
    frames.append(ethernet(bytes(28), 0x0806, dst_mac=b"\xff" * 6))
    return frames


def write_pcap(path: str, frames: List[bytes], start_ts: float = 1_700_000_000.0) -> None:
    with PcapWriter(path) as w:
        for i, data in enumerate(frames):
            ts = start_ts + i * 0.001
            w.write(RawPacket(int(ts), int((ts % 1) * 1_000_000), len(data), data))
