"""Application-layer extractors: TLS SNI, HTTP Host, DNS query name.

Each extractor returns a Result with one of three statuses:
  FOUND     -> value holds the extracted hostname
  NEED_MORE -> data looks right so far but is incomplete (wait for more TCP data)
  NO_MATCH  -> this is not the protocol, or it is malformed
"""
import re
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from .util import ParseError, Reader


class Status(Enum):
    FOUND = "found"
    NEED_MORE = "need_more"
    NO_MATCH = "no_match"


@dataclass(frozen=True)
class Result:
    status: Status
    value: Optional[str] = None


NEED_MORE = Result(Status.NEED_MORE)
NO_MATCH = Result(Status.NO_MATCH)


def _found(value: str) -> Result:
    return Result(Status.FOUND, value)


_HOST_RE = re.compile(r"^[a-z0-9_.:-]{1,253}$")  # ":" allows IPv6 literals in Host headers


def _clean_host(raw: str) -> Optional[str]:
    host = raw.strip().lower().rstrip(".")
    return host if host and _HOST_RE.match(host) else None


# --------------------------------------------------------------------------- TLS
def extract_tls_sni(data: bytes) -> Result:
    """Extract the SNI from a (possibly partial) TLS ClientHello byte stream."""
    if not data:
        return NEED_MORE
    if data[0] != 0x16:                       # not a TLS handshake record
        return NO_MATCH
    if len(data) < 6:
        return NEED_MORE
    if data[1] != 3 or data[2] > 4:           # record version 3.0 .. 3.4
        return NO_MATCH
    record_len = int.from_bytes(data[3:5], "big")
    if record_len == 0 or record_len > 16640:
        return NO_MATCH
    if data[5] != 0x01:                       # handshake type must be ClientHello
        return NO_MATCH
    if len(data) < 5 + record_len:            # ClientHello spans multiple TCP segments
        return NEED_MORE
    try:
        return _parse_client_hello(data[5:5 + record_len])
    except ParseError:
        return NO_MATCH


def _parse_client_hello(record: bytes) -> Result:
    r = Reader(record)
    if r.u8() != 0x01:
        return NO_MATCH
    hs_len = r.u24()
    if hs_len > r.remaining:                  # handshake split across records: unsupported
        return NO_MATCH
    body = Reader(r.take(hs_len))
    body.skip(2 + 32)                         # client_version + random
    body.skip(body.u8())                      # session id
    body.skip(body.u16())                     # cipher suites
    body.skip(body.u8())                      # compression methods
    if body.remaining == 0:                   # no extensions -> no SNI
        return NO_MATCH
    exts = Reader(body.take(body.u16()))
    while exts.remaining >= 4:
        ext_type = exts.u16()
        ext_data = exts.take(exts.u16())
        if ext_type == 0x0000:                # server_name
            return _parse_sni_extension(ext_data)
    return NO_MATCH


def _parse_sni_extension(data: bytes) -> Result:
    r = Reader(data)
    names = Reader(r.take(r.u16()))
    while names.remaining >= 3:
        name_type = names.u8()
        name = names.take(names.u16())
        if name_type == 0:                    # host_name
            host = _clean_host(name.decode("ascii", errors="ignore"))
            return _found(host) if host else NO_MATCH
    return NO_MATCH


# -------------------------------------------------------------------------- HTTP
_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ",
                 b"OPTIONS ", b"PATCH ", b"CONNECT ")
_MAX_HTTP_HEADERS = 8192


def extract_http_host(data: bytes) -> Result:
    """Extract the Host header from an HTTP/1.x request."""
    if not data:
        return NEED_MORE
    if not data.startswith(_HTTP_METHODS):
        if len(data) < 8 and any(m.startswith(data) for m in _HTTP_METHODS):
            return NEED_MORE
        return NO_MATCH
    end = data.find(b"\r\n\r\n")
    complete = end != -1
    block = data[:end] if complete else data
    lines = block.split(b"\r\n")
    if not complete:
        lines = lines[:-1]                    # last line may be cut off mid-header
    for line in lines[1:]:
        if line[:5].lower() == b"host:":
            value = line[5:].decode("ascii", errors="ignore").strip()
            host = value[1:value.find("]")] if value.startswith("[") else value.split(":")[0]
            clean = _clean_host(host)
            return _found(clean) if clean else NO_MATCH
    if complete or len(data) >= _MAX_HTTP_HEADERS:
        return NO_MATCH
    return NEED_MORE


# --------------------------------------------------------------------------- DNS
def extract_dns_query(payload: bytes) -> Result:
    """Extract the first question name from a DNS query (UDP payload)."""
    try:
        r = Reader(payload)
        r.skip(2)                             # transaction id
        flags = r.u16()
        if flags & 0x8000:                    # QR=1 means response, not a query
            return NO_MATCH
        qdcount = r.u16()
        r.skip(6)                             # ancount, nscount, arcount
        if qdcount < 1:
            return NO_MATCH
        labels = []
        total = 0
        while True:
            n = r.u8()
            if n == 0:
                break
            if n & 0xC0:                      # compression pointers don't appear in questions
                return NO_MATCH
            labels.append(r.take(n).decode("ascii", errors="ignore"))
            total += n + 1
            if total > 253:
                return NO_MATCH
        host = _clean_host(".".join(labels))
        return _found(host) if host else NO_MATCH
    except ParseError:
        return NO_MATCH
