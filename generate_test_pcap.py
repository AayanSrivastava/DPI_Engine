#!/usr/bin/env python3
"""Generate test_dpi.pcap: a synthetic capture with TLS, HTTP, DNS, QUIC, IPv6, VLAN and ARP."""
import sys

from dpi.synth import build_demo_capture, write_pcap

if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "test_dpi.pcap"
    frames = build_demo_capture()
    write_pcap(out, frames)
    print(f"wrote {len(frames)} packets to {out}")
