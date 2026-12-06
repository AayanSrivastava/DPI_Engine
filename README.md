# DPI Engine (Python)

An offline Deep Packet Inspection tool in pure Python (standard library only).
It reads a `.pcap`, tracks flows, identifies the application from the TLS SNI,
HTTP `Host` header or DNS query name, applies block rules, writes a filtered
`.pcap` and prints a report.

Requires Python 3.9+ . `pytest` is only needed to run the tests (`python3 -m pip install pytest`).

To Execute:
==============

```bash
python3 generate_test_pcap.py                  # creates test_dpi.pcap (synthetic traffic)
python3 dpi_cli.py test_dpi.pcap               # analyse only
python3 dpi_cli.py test_dpi.pcap out.pcap \
    --block-app YouTube --block-domain tiktok.com --block-ip 192.168.1.50
python3 dpi_cli.py test_dpi.pcap out.pcap --workers 4   # parallel
python3 dpi_cli.py test_dpi.pcap --json                 # machine-readable report
python3 -m pytest                                       # 31 tests
```

## Layout

| File | Purpose |
|---|---|
| `dpi/pcap_io.py` | Read/write classic pcap (both byte orders, ns timestamps) |
| `dpi/parser.py` | Ethernet, VLAN/QinQ, IPv4, IPv6, TCP, UDP parsing |
| `dpi/extractors.py` | TLS SNI, HTTP Host, DNS query extractors (FOUND / NEED_MORE / NO_MATCH) |
| `dpi/classifier.py` | Domain-suffix to application signatures |
| `dpi/rules.py` | Block rules by IP, app, domain |
| `dpi/flow.py` | Flow table, TCP reassembly, classify-then-block logic |
| `dpi/engine.py` | Streaming mode and multi-process sharding |
| `dpi/report.py` | Text and JSON report |
| `dpi/synth.py` | Builds synthetic packets (also used by the tests) |
| `dpi_cli.py` | Command-line interface |

## How a packet flows

1. Read the packet from the pcap and parse Ethernet (+VLAN), then IPv4/IPv6, then TCP/UDP.
2. Build a **direction-independent 5-tuple** key so both directions share one flow.
3. IP block rules are checked when the flow is created, so even the SYN is dropped.
4. For client-to-server data, buffer the TCP stream (reassembling out-of-order and
   split segments) until a TLS ClientHello or HTTP request is complete, then
   extract the hostname. UDP/53 is parsed as a DNS query; UDP/443 is labelled QUIC.
5. Map the hostname to an application, then check app and domain rules.
6. If blocked, drop this packet and every later packet of the flow; otherwise forward.

  
## Resume bullet (only keep what you actually build and can explain)

> **PCAP Traffic Classifier** | Python, pytest
> - Built a flow-tracking DPI tool that parses Ethernet/IPv4/IPv6/TCP/UDP, reassembles TCP streams and classifies applications from TLS SNI, HTTP Host and DNS, with rule-based filtering.
> - Wrote a 31-test pytest suite (fuzzing, reassembly, single- vs multi-process equivalence). Based on an open-source DPI design; rewritten in Python and extended.

## Credits
Based on the open-source DPI design in perryvegehan/Packet_analyzer, rewritten in Python and extended (TCP reassembly, IPv6/VLAN, suffix-based domain matching, parallel sharding, tests).
