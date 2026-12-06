import random

from dpi.extractors import (Result, Status, extract_dns_query, extract_http_host,
                            extract_tls_sni)
from dpi.synth import client_hello, dns_query, http_request


def test_tls_sni_found():
    r = extract_tls_sni(client_hello("www.youtube.com"))
    assert r.status is Status.FOUND and r.value == "www.youtube.com"


def test_tls_sni_is_lowercased():
    assert extract_tls_sni(client_hello("WWW.Example.COM")).value == "www.example.com"


def test_every_truncated_prefix_asks_for_more_data():
    hello = client_hello("www.youtube.com", padding=300)
    for n in range(1, len(hello)):
        assert extract_tls_sni(hello[:n]).status is Status.NEED_MORE, n
    assert extract_tls_sni(hello).status is Status.FOUND


def test_tls_rejects_non_tls():
    assert extract_tls_sni(b"GET / HTTP/1.1\r\n").status is Status.NO_MATCH
    assert extract_tls_sni(b"\x17\x03\x03\x00\x05hello").status is Status.NO_MATCH


def test_tls_clienthello_without_sni_is_no_match():
    hello = bytearray(client_hello("a.com"))
    # corrupt the SNI extension type (0x0000 -> 0xffff) so it is no longer an SNI
    idx = hello.find(b"\x00\x00\x00\x0a\x00\x08\x00\x00\x05a.com")
    assert idx != -1
    hello[idx:idx + 2] = b"\xff\xff"
    assert extract_tls_sni(bytes(hello)).status is Status.NO_MATCH


def test_extractors_never_crash_on_garbage():
    rng = random.Random(1234)
    valid = client_hello("www.youtube.com", padding=50)
    for _ in range(3000):
        blob = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 120)))
        for fn in (extract_tls_sni, extract_http_host, extract_dns_query):
            assert isinstance(fn(blob), Result)
        mutated = bytearray(valid)
        for _ in range(rng.randint(1, 6)):
            mutated[rng.randrange(len(mutated))] = rng.getrandbits(8)
        assert isinstance(extract_tls_sni(bytes(mutated)), Result)


def test_http_host_variants():
    assert extract_http_host(http_request("example.com")).value == "example.com"
    assert extract_http_host(b"GET / HTTP/1.1\r\nHOST: Example.com:8080\r\n\r\n").value == "example.com"
    assert extract_http_host(b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n").value == "2001:db8::1"


def test_http_incomplete_and_invalid():
    assert extract_http_host(b"GE").status is Status.NEED_MORE
    assert extract_http_host(b"GET / HTTP/1.1\r\nHost: exam").status is Status.NEED_MORE
    assert extract_http_host(b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n").status is Status.NO_MATCH
    assert extract_http_host(b"\x16\x03\x01").status is Status.NO_MATCH


def test_dns_query():
    assert extract_dns_query(dns_query("www.tiktok.com")).value == "www.tiktok.com"


def test_dns_response_and_compression_pointer_rejected():
    response = bytearray(dns_query("a.com"))
    response[2] |= 0x80                       # QR bit -> this is a response
    assert extract_dns_query(bytes(response)).status is Status.NO_MATCH
    pointer = dns_query("a.com")[:12] + b"\xc0\x0c" + b"\x00\x01\x00\x01"
    assert extract_dns_query(pointer).status is Status.NO_MATCH
    assert extract_dns_query(b"\x00").status is Status.NO_MATCH
