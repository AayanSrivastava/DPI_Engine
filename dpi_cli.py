#!/usr/bin/env python3
"""Command-line interface for the DPI engine."""
import argparse
import json
import sys


from dpi.classifier import known_apps
from dpi.engine import process_capture
from dpi.pcap_io import PcapError
from dpi.report import format_text
from dpi.rules import RuleSet, normalize_ip


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        description="Deep Packet Inspection: classify traffic in a PCAP and optionally filter it.")
    p.add_argument("input", help="input .pcap file")
    p.add_argument("output", nargs="?", help="output .pcap with blocked flows removed (optional)")
    p.add_argument("--block-app", action="append", default=[], metavar="APP",
                   help="block an application, e.g. YouTube (repeatable)")
    p.add_argument("--block-ip", action="append", default=[], metavar="IP",
                   help="block all traffic to/from an IP address (repeatable)")
    p.add_argument("--block-domain", action="append", default=[], metavar="DOMAIN",
                   help="block a domain and its subdomains, e.g. tiktok.com (repeatable)")
    p.add_argument("--workers", type=int, default=1,
                   help="worker processes (default 1 = streaming, low memory)")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    args = p.parse_args(argv)

    for ip in args.block_ip:
        try:
            normalize_ip(ip)
        except ValueError:
            p.error(f"invalid IP address: {ip}")
    known = {a.lower() for a in known_apps()}
    for app in args.block_app:
        if app.lower() not in known:
            print(f"warning: '{app}' is not a known application name "
                  f"(known: {', '.join(known_apps())})", file=sys.stderr)

    rules = RuleSet.build(args.block_ip, args.block_app, args.block_domain)
    try:
        report = process_capture(args.input, args.output, rules, args.workers)
    except (PcapError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2) if args.json else format_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
