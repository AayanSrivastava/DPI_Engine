import pytest

from dpi.engine import process_capture
from dpi.pcap_io import PcapReader
from dpi.rules import RuleSet
from dpi.synth import build_demo_capture, write_pcap


@pytest.fixture(scope="module")
def capture(tmp_path_factory):
    path = str(tmp_path_factory.mktemp("cap") / "demo.pcap")
    frames = build_demo_capture()
    write_pcap(path, frames)
    return path, len(frames)


def apps_of(report):
    return {row["app"]: row for row in report["apps"]}


def flow_for(report, server_fragment):
    return next(f for f in report["blocked_flows"] if server_fragment in f["server"] or
                server_fragment == f["domain"])


def test_baseline_classification(capture):
    path, n = capture
    rep = process_capture(path)
    c = rep["counters"]
    assert c["total_packets"] == n and c["forwarded"] == n and c["dropped"] == 0
    assert c["non_ip"] == 1 and c["malformed"] == 0
    apps = apps_of(rep)
    for name in ("YouTube", "Facebook", "Google", "GitHub", "Spotify", "Twitter",
                 "Netflix", "TikTok", "HTTP", "QUIC", "DNS"):
        assert name in apps, name


def test_split_client_hello_is_reassembled(capture):
    rep = process_capture(capture[0])
    domains = {(d["domain"], d["app"]) for d in rep["domains"]}
    assert ("api.github.com", "GitHub") in domains


def test_lookalike_domain_not_classified_as_youtube(capture):
    rep = process_capture(capture[0])
    domains = {(d["domain"], d["app"]) for d in rep["domains"]}
    assert ("notyoutube.com", "HTTPS") in domains
    assert ("notyoutube.com", "YouTube") not in domains


def test_block_app_drops_flow_after_client_hello(capture, tmp_path):
    path, n = capture
    out = str(tmp_path / "out.pcap")
    rep = process_capture(path, out, RuleSet.build(apps=["YouTube"]))
    assert [f["app"] for f in rep["blocked_flows"]] == ["YouTube"]
    f = rep["blocked_flows"][0]
    # 3-way handshake is forwarded; ClientHello and everything after it is dropped
    assert f["packets"] == 7 and f["dropped"] == 4
    with PcapReader(out) as r:
        assert sum(1 for _ in r) == n - 4


def test_block_ip_drops_whole_flow_from_first_packet(capture):
    rep = process_capture(capture[0], rules=RuleSet.build(ips=["192.168.1.50"]))
    assert len(rep["blocked_flows"]) == 1
    f = rep["blocked_flows"][0]
    assert f["dropped"] == f["packets"] == 7
    assert f["block_reason"] == "ip:192.168.1.50"


def test_block_ipv6_address(capture):
    rep = process_capture(capture[0], rules=RuleSet.build(ips=["2001:db8::443"]))
    assert len(rep["blocked_flows"]) == 1
    assert rep["blocked_flows"][0]["dropped"] == 7


def test_block_domain_covers_tls_and_dns(capture):
    rep = process_capture(capture[0], rules=RuleSet.build(domains=["tiktok.com"]))
    reasons = {(f["app"], f["block_reason"]) for f in rep["blocked_flows"]}
    assert reasons == {("TikTok", "domain:tiktok.com"), ("DNS", "domain:tiktok.com")}


def test_lookalike_not_blocked_by_domain_rule(capture):
    rep = process_capture(capture[0], rules=RuleSet.build(domains=["youtube.com"]))
    blocked_domains = {f["domain"] for f in rep["blocked_flows"]}
    assert "notyoutube.com" not in blocked_domains
    assert "www.youtube.com" in blocked_domains


def test_parallel_matches_single_process(capture, tmp_path):
    path, _ = capture
    rules = RuleSet.build(ips=["192.168.1.50"], apps=["YouTube"], domains=["tiktok.com"])
    out1, out4 = str(tmp_path / "one.pcap"), str(tmp_path / "four.pcap")
    single = process_capture(path, out1, rules, workers=1)
    multi = process_capture(path, out4, rules, workers=4)
    assert single["counters"] == multi["counters"]
    assert single["apps"] == multi["apps"]
    assert single["blocked_flows"] == multi["blocked_flows"]
    assert open(out1, "rb").read() == open(out4, "rb").read()
