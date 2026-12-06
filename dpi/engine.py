"""Run the DPI pipeline over a capture, single-process or sharded across processes.

Parallel design (and why it differs from a 2-level load-balancer/fast-path scheme):
packets are sharded ONCE by crc32 of the direction-independent 5-tuple, so every
packet of a flow (both directions) lands in the same worker and flow state stays
local. Hashing twice with the same modulus would correlate the two choices and
leave some workers idle.
"""
import zlib
from concurrent.futures import ProcessPoolExecutor
from typing import List, Optional, Tuple

from .flow import COUNTER_KEYS, FlowTable
from .parser import parse_packet
from .pcap_io import PcapReader, PcapWriter
from .report import build_report
from .rules import RuleSet
from .util import ParseError


def shard_for(data: bytes, workers: int) -> int:
    """Deterministic worker index for a packet (same across processes and runs)."""
    try:
        pkt = parse_packet(data)
    except ParseError:
        return 0
    if pkt is None:
        return 0
    return zlib.crc32(repr(pkt.flow_key()).encode()) % workers


def _run_shard(args: Tuple[List[Tuple[int, bytes]], RuleSet]):
    items, rules = args
    table = FlowTable(rules)
    dropped = [idx for idx, data in items if not table.handle(data)]
    return dropped, dict(table.counters), table.summaries()


def process_capture(in_path: str, out_path: Optional[str] = None,
                    rules: Optional[RuleSet] = None, workers: int = 1) -> dict:
    """Analyse `in_path`, optionally write forwarded packets to `out_path`; return a report."""
    rules = rules or RuleSet()
    workers = max(1, workers)
    if workers == 1:
        return _process_streaming(in_path, out_path, rules)
    return _process_parallel(in_path, out_path, rules, workers)


def _process_streaming(in_path, out_path, rules) -> dict:
    table = FlowTable(rules)
    with PcapReader(in_path) as reader:
        writer = PcapWriter(out_path, reader.snaplen, nanosecond=reader.nanosecond) if out_path else None
        try:
            for pkt in reader:
                if table.handle(pkt.data) and writer:
                    writer.write(pkt)
        finally:
            if writer:
                writer.close()
    return build_report(table.counters, table.summaries(), workers=1)


def _process_parallel(in_path, out_path, rules, workers) -> dict:
    with PcapReader(in_path) as reader:
        packets = list(reader)
        snaplen, nanosecond = reader.snaplen, reader.nanosecond

    shards: List[List[Tuple[int, bytes]]] = [[] for _ in range(workers)]
    for idx, pkt in enumerate(packets):
        shards[shard_for(pkt.data, workers)].append((idx, pkt.data))

    with ProcessPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_run_shard, [(items, rules) for items in shards]))

    dropped_idx = set()
    counters = {k: 0 for k in COUNTER_KEYS}
    summaries: List[dict] = []
    for dropped, shard_counters, shard_summaries in results:
        dropped_idx.update(dropped)
        for k, v in shard_counters.items():
            counters[k] += v
        summaries.extend(shard_summaries)

    if out_path:
        with PcapWriter(out_path, snaplen, nanosecond=nanosecond) as writer:
            for idx, pkt in enumerate(packets):
                if idx not in dropped_idx:
                    writer.write(pkt)
    return build_report(counters, summaries, workers=workers)
