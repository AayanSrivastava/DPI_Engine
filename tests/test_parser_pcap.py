import struct

import pytest

from dpi.parser import parse_packet
from dpi.pcap_io import PcapError, PcapReader, PcapWriter, RawPacket
from dpi.synth import (ACK, PSH, build_demo_capture, ethernet, tcp_frame, udp_frame, write_pcap)
from dpi.util import ParseError


def test_parse_ipv4_tcp():
    frame = tcp_frame("10.0.0.1", "10.0.0.2", 1234, 443, 777, 0, PSH | ACK, b"data")
    p = parse_packet(frame)
    assert (p.src_ip, p.dst_ip, p.src_port, p.dst_port) == ("10.0.0.1", "10.0.0.2", 1234, 443)
    assert p.protocol == 6 and p.tcp_seq == 777 and p.payload == b"data" and p.ip_version == 4


def test_parse_vlan_ipv6_and_udp():
    p = parse_packet(tcp_frame("10.0.0.1", "10.0.0.2", 1, 2, 0, 0, ACK, vlan=42))
    assert p.src_ip == "10.0.0.1"
    p6 = parse_packet(tcp_frame("2001:db8::1", "2001:db8::2", 1, 443, 0, 0, ACK, b"x"))
    assert p6.ip_version == 6 and p6.dst_port == 443 and p6.payload == b"x"
    pu = parse_packet(udp_frame("10.0.0.1", "8.8.8.8", 5000, 53, b"q"))
    assert pu.protocol == 17 and pu.payload == b"q"


def test_ethernet_padding_is_trimmed():
    frame = udp_frame("10.0.0.1", "8.8.8.8", 5000, 53, b"q") + b"\x00" * 10
    assert parse_packet(frame).payload == b"q"


def test_flow_key_is_direction_independent():
    a = parse_packet(tcp_frame("10.0.0.1", "10.0.0.2", 1234, 443, 0, 0, ACK))
    b = parse_packet(tcp_frame("10.0.0.2", "10.0.0.1", 443, 1234, 0, 0, ACK))
    assert a.flow_key() == b.flow_key()


def test_non_ip_returns_none_and_truncated_raises():
    assert parse_packet(ethernet(bytes(28), 0x0806)) is None
    good = tcp_frame("10.0.0.1", "10.0.0.2", 1, 2, 0, 0, ACK)
    for cut in (5, 20, 30, 40):
        with pytest.raises(ParseError):
            parse_packet(good[:cut])


def test_pcap_roundtrip(tmp_path):
    path = str(tmp_path / "a.pcap")
    frames = build_demo_capture()
    write_pcap(path, frames)
    with PcapReader(path) as r:
        assert [p.data for p in r] == frames
        assert not r.truncated


def test_pcap_rejects_bad_files(tmp_path):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a pcap file at all, definitely")
    with pytest.raises(PcapError):
        PcapReader(str(bad))
    ng = tmp_path / "x.pcapng"
    ng.write_bytes(struct.pack("<I", 0x0A0D0D0A) + bytes(40))
    with pytest.raises(PcapError, match="pcapng"):
        PcapReader(str(ng))
    short = tmp_path / "short.pcap"
    short.write_bytes(b"\xd4\xc3\xb2\xa1")
    with pytest.raises(PcapError):
        PcapReader(str(short))


def test_truncated_trailing_packet_is_tolerated(tmp_path):
    path = tmp_path / "t.pcap"
    write_pcap(str(path), build_demo_capture())
    path.write_bytes(path.read_bytes()[:-5])
    with PcapReader(str(path)) as r:
        n = sum(1 for _ in r)
        assert r.truncated and n == len(build_demo_capture()) - 1
