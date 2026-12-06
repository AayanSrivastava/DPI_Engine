# DPI Engine (Python)

An offline Deep Packet Inspection tool in pure Python (standard library only).
It reads a `.pcap`, tracks flows, identifies the application from the TLS SNI,
HTTP `Host` header or DNS query name, applies block rules, writes a filtered
`.pcap` and prints a report.

Requires Python 3.9+ (on macOS use `python3`). `pytest` is only needed to run the tests (`python3 -m pip install pytest`).

## Quick start

```bash
python3 generate_test_pcap.py                  # creates test_dpi.pcap (synthetic traffic)
python3 dpi_cli.py test_dpi.pcap               # analyse only
python3 dpi_cli.py test_dpi.pcap out.pcap \
    --block-app YouTube --block-domain tiktok.com --block-ip 192.168.1.50
python3 dpi_cli.py test_dpi.pcap out.pcap --workers 4   # parallel
python3 dpi_cli.py test_dpi.pcap --json                 # machine-readable report
python3 -m pytest                                       # 31 tests
```

Use a real capture by saving one from Wireshark as classic **pcap** (not pcapng).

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

## Improvements over the common tutorial version

- **Whole-label domain matching.** `notyoutube.com` is not YouTube (no substring matching).
- **TCP reassembly** for ClientHellos that span several segments (post-quantum hellos are large).
- **IPv6, VLAN and QinQ** support.
- **Bounds-checked parsing.** Malformed or hostile packets cannot crash the engine
  (the test suite fuzzes the extractors with thousands of random and mutated inputs).
- **Single-level sharding** by crc32 of the flow key for parallel mode, so work is
  spread across workers and flow state stays local. (Two-level modulo hashing
  correlates the two choices and leaves workers idle.)
- **Streaming mode** for low memory; parallel mode loads the capture into memory.
- IP rules apply from packet one; domain rules also cover DNS query names.
- pcapng and unsupported link types give a clear error instead of garbage.

## Known limitations

- Offline only; there is no live capture.
- QUIC/HTTP3 and Encrypted ClientHello hide the hostname, so QUIC is labelled by port only.
- A ClientHello split across several TLS *records* is not handled (rare).
- IP fragments after the first are not reassembled.
- Packets before the ClientHello (the TCP handshake) are forwarded; the flow is
  blocked from the ClientHello onward.
- Flow state is kept in memory for the whole run and never expires.
- The application signature list is small. Extend `SIGNATURES` in `dpi/classifier.py`.

## Ideas to make it your own

- Flow timeouts and a flow-table size cap.
- A JSON/YAML rules file loaded at startup.
- JA3/JA4 TLS fingerprinting, or QUIC Initial-packet decryption to recover the SNI.
- Live capture with a raw socket or Scapy's `sniff()`.
- A GitLab/GitHub Actions workflow that runs the tests on every push.

## Resume bullet (only keep what you actually build and can explain)

> **PCAP Traffic Classifier** | Python, pytest
> - Built a flow-tracking DPI tool that parses Ethernet/IPv4/IPv6/TCP/UDP, reassembles TCP streams and classifies applications from TLS SNI, HTTP Host and DNS, with rule-based filtering.
> - Wrote a 31-test pytest suite (fuzzing, reassembly, single- vs multi-process equivalence). Based on an open-source DPI design; rewritten in Python and extended.

## Interview questions this project prepares you for

- What is a 5-tuple, and why is the flow key made direction-independent?
- Why is the SNI visible in an HTTPS connection? What breaks it (ECH, QUIC)?
- Why must a TCP stream be reassembled before parsing a ClientHello?
- Why substring matching is dangerous, and what suffix matching fixes.
- How do you shard flows across workers without sharing state?
- How do you keep a parser safe against malformed input?

## Credits
Based on the open-source DPI design in perryvegehan/Packet_analyzer, rewritten in Python and extended (TCP reassembly, IPv6/VLAN, suffix-based domain matching, parallel sharding, tests).
