from dpi.classifier import classify_domain, domain_matches
from dpi.rules import RuleSet


def test_suffix_classification():
    assert classify_domain("www.youtube.com") == "YouTube"
    assert classify_domain("rr3---sn-abc.googlevideo.com") == "YouTube"
    assert classify_domain("youtube.com") == "YouTube"
    assert classify_domain("open.spotify.com") == "Spotify"
    assert classify_domain("example.org") is None


def test_lookalike_domains_are_not_matched():
    assert classify_domain("notyoutube.com") is None
    assert classify_domain("youtube.com.evil.example") is None
    assert classify_domain("fakegithub.com") is None


def test_domain_matches_rules():
    assert domain_matches("www.tiktok.com", "tiktok.com")
    assert domain_matches("tiktok.com", "tiktok.com")
    assert domain_matches("www.tiktok.com", "*.tiktok.com")
    assert domain_matches("www.tiktok.com", "tiktok")           # bare label
    assert not domain_matches("nottiktok.com", "tiktok.com")
    assert not domain_matches("nottiktok.com", "tiktok")
    assert not domain_matches("a.com", "")


def test_ruleset_matching():
    rules = RuleSet.build(ips=["192.168.1.50", "2001:DB8:0::1"], apps=["YouTube"], domains=["tiktok.com"])
    assert rules.ip_reason("10.0.0.1", "192.168.1.50") == "ip:192.168.1.50"
    assert rules.ip_reason("2001:db8::1") == "ip:2001:db8::1"      # normalised form
    assert rules.ip_reason("10.0.0.1") is None
    assert rules.match("YouTube", None) == "app:YouTube"
    assert rules.match("youtube", None) == "app:youtube"           # case-insensitive
    assert rules.match("HTTPS", "www.tiktok.com") == "domain:tiktok.com"
    assert rules.match("HTTPS", "example.com") is None
    assert RuleSet().empty
