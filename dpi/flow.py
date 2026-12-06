"""Flow tracking, TCP stream reassembly and per-flow classification/blocking."""
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .classifier import classify_domain
from .extractors import Status, extract_dns_query, extract_http_host, extract_tls_sni
from .parser import PROTO_TCP, PROTO_UDP, TCP_ACK, TCP_SYN, ParsedPacket, parse_packet
from .rules import RuleSet
from .util import ParseError

SEQ_MASK = 0xFFFFFFFF
MAX_STREAM_BYTES = 16 * 1024   # stop buffering a client stream after this much

COUNTER_KEYS = ("total_packets", "total_bytes", "tcp", "udp", "other_ip",
                "non_ip", "malformed", "forwarded", "dropped")

Endpoint = Tuple[str, int]


@dataclass
class Flow:
    client: Endpoint
    server: Endpoint
    protocol: int
    app: Optional[str] = None
    domain: Optional[str] = None
    classified: bool = False
    blocked: bool = False
    block_reason: Optional[str] = None
    packets: int = 0
    byte_count: int = 0
    dropped: int = 0
    # TCP reassembly state (client -> server direction only)
    base_seq: Optional[int] = None
    segments: Dict[int, bytes] = field(default_factory=dict)

    def add_segment(self, seq: int, payload: bytes) -> Optional[bytes]:
        """Store a client segment; return the contiguous stream so far.

        Returns None once the stream grows beyond MAX_STREAM_BYTES (give up).
        Handles out-of-order arrival and overlapping retransmissions.
        """
        rel = (seq - self.base_seq) & SEQ_MASK
        if rel < 0x80000000:                          # ignore data before the stream start
            if rel + len(payload) > MAX_STREAM_BYTES:
                return None
            old = self.segments.get(rel)
            if old is None or len(payload) > len(old):
                self.segments[rel] = payload
        return self._assemble()

    def _assemble(self) -> bytes:
        buf = bytearray()
        cur = 0
        for off in sorted(self.segments):
            if off > cur:                              # gap: wait for the missing segment
                break
            data = self.segments[off]
            end = off + len(data)
            if end > cur:
                buf += data[cur - off:]
                cur = end
        return bytes(buf)

    def fallback_app(self) -> Optional[str]:
        port = self.server[1]
        if self.protocol == PROTO_TCP:
            return {443: "HTTPS", 80: "HTTP", 53: "DNS"}.get(port)
        if self.protocol == PROTO_UDP:
            return {443: "QUIC", 53: "DNS"}.get(port)
        return None

    def summary(self) -> dict:
        def fmt(ep: Endpoint) -> str:
            return f"[{ep[0]}]:{ep[1]}" if ":" in ep[0] else f"{ep[0]}:{ep[1]}"
        proto = {PROTO_TCP: "TCP", PROTO_UDP: "UDP"}.get(self.protocol, f"proto-{self.protocol}")
        return {
            "client": fmt(self.client), "server": fmt(self.server), "protocol": proto,
            "app": self.app or self.fallback_app() or "Unknown",
            "domain": self.domain, "packets": self.packets, "bytes": self.byte_count,
            "dropped": self.dropped, "blocked": self.blocked, "block_reason": self.block_reason,
        }


class FlowTable:
    """Processes packets one at a time and decides: forward (True) or drop (False)."""

    def __init__(self, rules: Optional[RuleSet] = None):
        self.rules = rules or RuleSet()
        self.flows: Dict[Tuple, Flow] = {}
        self.counters = Counter({k: 0 for k in COUNTER_KEYS})

    # ------------------------------------------------------------------ public
    def handle(self, data: bytes) -> bool:
        c = self.counters
        c["total_packets"] += 1
        c["total_bytes"] += len(data)
        try:
            pkt = parse_packet(data)
        except ParseError:
            c["malformed"] += 1
            c["forwarded"] += 1
            return True
        if pkt is None:
            c["non_ip"] += 1
            c["forwarded"] += 1
            return True

        if pkt.protocol == PROTO_TCP:
            c["tcp"] += 1
        elif pkt.protocol == PROTO_UDP:
            c["udp"] += 1
        else:
            c["other_ip"] += 1

        flow, from_client = self._lookup(pkt)
        flow.packets += 1
        flow.byte_count += len(data)

        if not flow.blocked and not flow.classified and from_client and pkt.has_l4:
            self._classify(flow, pkt)

        if flow.blocked:
            flow.dropped += 1
            c["dropped"] += 1
            return False
        c["forwarded"] += 1
        return True

    def summaries(self) -> List[dict]:
        return [f.summary() for f in self.flows.values()]

    # ----------------------------------------------------------------- helpers
    def _lookup(self, pkt: ParsedPacket) -> Tuple[Flow, bool]:
        key = pkt.flow_key()
        flow = self.flows.get(key)
        src = (pkt.src_ip, pkt.src_port)
        dst = (pkt.dst_ip, pkt.dst_port)
        if flow is None:
            client, server = src, dst
            # Joined mid-handshake: a SYN-ACK travels server -> client.
            if pkt.protocol == PROTO_TCP and pkt.tcp_flags & TCP_SYN and pkt.tcp_flags & TCP_ACK:
                client, server = dst, src
            flow = Flow(client=client, server=server, protocol=pkt.protocol)
            reason = self.rules.ip_reason(pkt.src_ip, pkt.dst_ip)
            if reason:                                   # IP rules apply from the very first packet
                flow.blocked, flow.block_reason, flow.classified = True, reason, True
            self.flows[key] = flow
        return flow, src == flow.client

    def _classify(self, flow: Flow, pkt: ParsedPacket) -> None:
        if pkt.protocol == PROTO_TCP:
            self._classify_tcp(flow, pkt)
        elif pkt.protocol == PROTO_UDP:
            self._classify_udp(flow, pkt)
        else:
            self._give_up(flow)

    def _classify_tcp(self, flow: Flow, pkt: ParsedPacket) -> None:
        if pkt.tcp_flags & TCP_SYN and not pkt.tcp_flags & TCP_ACK:
            flow.base_seq = (pkt.tcp_seq + 1) & SEQ_MASK   # first data byte follows the SYN
            return
        if not pkt.payload:
            return
        if flow.base_seq is None:                          # SYN not captured
            flow.base_seq = pkt.tcp_seq
        stream = flow.add_segment(pkt.tcp_seq, pkt.payload)
        if stream is None:
            self._give_up(flow)
            return
        if not stream:
            return                                         # waiting for the first segment
        tls = extract_tls_sni(stream)
        if tls.status is Status.FOUND:
            self._set_domain(flow, tls.value, default_app="HTTPS")
            return
        if tls.status is Status.NEED_MORE:
            return
        http = extract_http_host(stream)
        if http.status is Status.FOUND:
            self._set_domain(flow, http.value, default_app="HTTP")
        elif http.status is Status.NO_MATCH:
            self._give_up(flow)

    def _classify_udp(self, flow: Flow, pkt: ParsedPacket) -> None:
        if not pkt.payload:
            return
        if pkt.dst_port == 53:
            dns = extract_dns_query(pkt.payload)
            if dns.status is Status.FOUND:
                flow.app, flow.domain = "DNS", dns.value
                self._finish(flow)
            else:
                self._give_up(flow)
        elif pkt.dst_port == 443:                          # QUIC is encrypted; label by port only
            flow.app = "QUIC"
            self._finish(flow)
        else:
            self._give_up(flow)

    def _set_domain(self, flow: Flow, domain: str, default_app: str) -> None:
        flow.domain = domain
        flow.app = classify_domain(domain) or default_app
        self._finish(flow)

    def _give_up(self, flow: Flow) -> None:
        flow.app = flow.app or flow.fallback_app()
        self._finish(flow)

    def _finish(self, flow: Flow) -> None:
        flow.classified = True
        flow.segments.clear()
        reason = self.rules.match(flow.app, flow.domain)
        if reason:
            flow.blocked, flow.block_reason = True, reason
