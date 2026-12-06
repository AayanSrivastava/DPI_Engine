"""Classic libpcap file reader/writer (not pcapng)."""
import struct
from dataclasses import dataclass
from typing import Iterator, Optional

MAGIC_US = 0xA1B2C3D4
MAGIC_NS = 0xA1B23C4D
PCAPNG_MAGIC = 0x0A0D0D0A
LINKTYPE_ETHERNET = 1
MAX_RECORD = 16 * 1024 * 1024  # sanity limit for a single captured packet


class PcapError(Exception):
    pass


@dataclass
class RawPacket:
    ts_sec: int
    ts_frac: int      # microseconds (or nanoseconds if the file is nanosecond-format)
    orig_len: int
    data: bytes


class PcapReader:
    """Iterate packets from a .pcap file. Handles both byte orders and ns timestamps."""

    def __init__(self, path: str):
        self._f = open(path, "rb")
        self.truncated = False
        try:
            self._read_global_header()
        except Exception:
            self._f.close()
            raise

    def _read_global_header(self) -> None:
        hdr = self._f.read(24)
        if len(hdr) < 24:
            raise PcapError("file too short to be a pcap capture")
        magic_le = struct.unpack("<I", hdr[:4])[0]
        magic_be = struct.unpack(">I", hdr[:4])[0]
        if magic_le == PCAPNG_MAGIC:
            raise PcapError("pcapng is not supported; convert it with: "
                            "editcap -F pcap in.pcapng out.pcap")
        if magic_le in (MAGIC_US, MAGIC_NS):
            self._endian, magic = "<", magic_le
        elif magic_be in (MAGIC_US, MAGIC_NS):
            self._endian, magic = ">", magic_be
        else:
            raise PcapError("not a pcap file (bad magic number)")
        self.nanosecond = magic == MAGIC_NS
        (self.version_major, self.version_minor, _tz, _sigfigs,
         self.snaplen, network) = struct.unpack(self._endian + "HHiIII", hdr[4:])
        self.linktype = network & 0x0FFFFFFF
        if self.linktype != LINKTYPE_ETHERNET:
            raise PcapError(f"unsupported link type {self.linktype}; only Ethernet (1) is supported")

    def __iter__(self) -> Iterator[RawPacket]:
        rec = struct.Struct(self._endian + "IIII")
        while True:
            h = self._f.read(16)
            if not h:
                return
            if len(h) < 16:
                self.truncated = True
                return
            ts_sec, ts_frac, incl_len, orig_len = rec.unpack(h)
            if incl_len > MAX_RECORD:
                raise PcapError("corrupt pcap: packet record too large")
            data = self._f.read(incl_len)
            if len(data) < incl_len:
                self.truncated = True
                return
            yield RawPacket(ts_sec, ts_frac, orig_len, data)

    def close(self) -> None:
        self._f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class PcapWriter:
    """Write packets in classic pcap format (little-endian)."""

    def __init__(self, path: str, snaplen: int = 65535,
                 linktype: int = LINKTYPE_ETHERNET, nanosecond: bool = False):
        self._f = open(path, "wb")
        magic = MAGIC_NS if nanosecond else MAGIC_US
        self._f.write(struct.pack("<IHHiIII", magic, 2, 4, 0, 0, snaplen, linktype))

    def write(self, pkt: RawPacket) -> None:
        self._f.write(struct.pack("<IIII", pkt.ts_sec, pkt.ts_frac, len(pkt.data), pkt.orig_len))
        self._f.write(pkt.data)

    def close(self) -> None:
        self._f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
