"""Small helpers shared by the parsers."""


class ParseError(Exception):
    """Raised when bytes on the wire are truncated or malformed."""


class Reader:
    """Bounds-checked big-endian byte reader.

    Every read raises ParseError instead of IndexError, so a malformed packet
    can never crash the engine -- it just fails to classify.
    """

    __slots__ = ("data", "pos")

    def __init__(self, data: bytes, pos: int = 0):
        self.data = data
        self.pos = pos

    @property
    def remaining(self) -> int:
        return len(self.data) - self.pos

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ParseError("truncated data")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def skip(self, n: int) -> None:
        if n < 0 or self.pos + n > len(self.data):
            raise ParseError("truncated data")
        self.pos += n

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u24(self) -> int:
        return int.from_bytes(self.take(3), "big")
