"""A DER reader that remembers where every element started.

Every finding this project reports carries a byte offset, so the reader has to
keep offsets rather than handing back bare values. It is deliberately minimal:
definite-length TLVs, no BER (a certificate is DER by definition), no implicit
tag games beyond the two places X.509 actually uses them.
"""

from __future__ import annotations

from dataclasses import dataclass

# No real OID arc needs more than a few digits. The ceiling exists because a
# base-128 continuation run of a few thousand bytes drives the accumulated
# integer past CPython's int-to-str digit limit, where str() raises ValueError
# -- an exception type the certificate parser never expected.
_MAX_ARC = 10 ** 40

TAG_BOOLEAN = 0x01
TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQUENCE = 0x30
TAG_SET = 0x31

# Character string types a certificate can carry in a Name or a URI.
STRING_TAGS = {
    0x0C: "utf-8",  # UTF8String
    0x13: "ascii",  # PrintableString
    0x16: "ascii",  # IA5String
    0x14: "latin-1",  # T61String / TeletexString
    0x1E: "utf-16-be",  # BMPString
    0x1A: "ascii",  # VisibleString
}


class DerError(ValueError):
    """The bytes are not the DER the caller expected."""


@dataclass
class Tlv:
    """One TLV. ``start`` is the offset of the identifier octet."""

    tag: int
    start: int
    header_len: int
    content: bytes

    @property
    def end(self) -> int:
        return self.start + self.header_len + len(self.content)

    @property
    def content_start(self) -> int:
        return self.start + self.header_len

    def hex(self, limit: int = 24) -> str:
        shown = self.content[:limit]
        text = shown.hex()
        if len(self.content) > limit:
            text += f"... (+{len(self.content) - limit} bytes)"
        return text


def read_tlv(buf: bytes, offset: int = 0) -> Tlv:
    """Read one TLV at ``offset``."""
    if offset >= len(buf):
        raise DerError(f"truncated: no identifier octet at {offset}")
    tag = buf[offset]
    if tag & 0x1F == 0x1F:
        raise DerError(f"high-tag-number form at {offset} is not used by X.509")
    pos = offset + 1
    if pos >= len(buf):
        raise DerError(f"truncated: no length octet at {pos}")
    first = buf[pos]
    pos += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise DerError(f"indefinite length at {offset}: BER, not DER")
    elif first == 0xFF:
        raise DerError(f"reserved length octet at {offset}")
    else:
        count = first & 0x7F
        if count > 4:
            raise DerError(f"length at {offset} is {count} octets: too large to be real")
        if pos + count > len(buf):
            raise DerError(f"truncated: length at {offset} runs past the buffer")
        if buf[pos] == 0:
            # DER (X.690 8.1.3.5): the long form uses the fewest octets
            # possible; a leading zero byte is how BER sneaks in.
            raise DerError(f"length at {offset} has a leading zero octet: not minimal DER")
        length = int.from_bytes(buf[pos : pos + count], "big")
        pos += count
        if length < 0x80:
            raise DerError(f"length at {offset} is {length}: long form below 128 is not minimal DER")
    if pos + length > len(buf):
        raise DerError(f"truncated: element at {offset} claims {length} bytes, {len(buf) - pos} remain")
    return Tlv(tag=tag, start=offset, header_len=pos - offset, content=buf[pos : pos + length])


def children(buf: bytes, tlv: Tlv) -> list[Tlv]:
    """The TLVs directly inside a constructed element."""
    if not tlv.tag & 0x20:
        raise DerError(f"element at {tlv.start} is primitive and has no children")
    out: list[Tlv] = []
    pos = tlv.content_start
    while pos < tlv.end:
        item = read_tlv(buf, pos)
        out.append(item)
        pos = item.end
    return out


def read_boolean(tlv: Tlv) -> bool:
    if tlv.tag != TAG_BOOLEAN or len(tlv.content) != 1:
        raise DerError(f"not a boolean at {tlv.start}")
    if tlv.content[0] not in (0x00, 0xFF):
        # X.690 8.2.2: DER encodes TRUE as 0xFF and FALSE as 0x00, nothing
        # else. OpenSSL rejects a 0x01 boolean outright, so we do too.
        raise DerError(f"boolean at {tlv.start} is 0x{tlv.content[0]:02x}: DER allows only 00 or FF")
    return tlv.content[0] == 0xFF


def read_integer(tlv: Tlv) -> int:
    if tlv.tag != TAG_INTEGER or not tlv.content:
        raise DerError(f"not an integer at {tlv.start}")
    if len(tlv.content) > 1:
        head, second = tlv.content[0], tlv.content[1]
        # X.690 8.3.2: the encoding must be the shortest that preserves the
        # sign - a leading 00/FF is only legal when the next byte's top bit
        # would otherwise flip the sign.
        if head == 0x00 and second < 0x80:
            raise DerError(f"integer at {tlv.start} has a redundant leading zero: not minimal DER")
        if head == 0xFF and second >= 0x80:
            raise DerError(f"integer at {tlv.start} has a redundant leading 0xFF: not minimal DER")
    return int.from_bytes(tlv.content, "big", signed=True)


def read_oid(tlv: Tlv) -> str:
    if tlv.tag != TAG_OID or not tlv.content:
        raise DerError(f"not an OID at {tlv.start}")
    data = tlv.content
    # The first subidentifier (40*X + Y) is itself base-128: for X=2 and a
    # large Y it reaches 40*2+999 = 1079 (the example arc 2.999), which takes
    # two octets. Reading only data[0] decoded 2.999.1 as 3.16.55.1.
    idx = 0
    first = 0
    while True:
        if idx >= len(data):
            raise DerError(f"OID at {tlv.start} ends mid-subidentifier")
        byte = data[idx]
        idx += 1
        first = (first << 7) | (byte & 0x7F)
        if not byte & 0x80:
            break
        # A continuation byte can be repeated for as long as the attacker
        # likes. Past a handful of arcs the integer grows beyond CPython's
        # int-str conversion limit, where str() raises ValueError -- which
        # is not a DerError, so it escaped the CLI as a traceback.
        if first > _MAX_ARC:
            raise DerError(f"OID at {tlv.start} has an implausibly large arc")
    # X.660 caps the first arc at 2, so 1079 must split as 2.999, never 26.39.
    arc0 = 0 if first < 40 else (1 if first < 80 else 2)
    parts = [str(arc0), str(first - 40 * arc0)]
    value = 0
    started = False
    for byte in data[idx:]:
        value = (value << 7) | (byte & 0x7F)
        started = True
        if value > _MAX_ARC:
            raise DerError(f"OID at {tlv.start} has an implausibly large arc")
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
            started = False
    if started:
        raise DerError(f"OID at {tlv.start} ends mid-subidentifier")
    return ".".join(parts)


def read_string(tlv: Tlv) -> str:
    if tlv.tag in STRING_TAGS:
        return tlv.content.decode(STRING_TAGS[tlv.tag], errors="replace")
    raise DerError(f"not a string at {tlv.start}: tag 0x{tlv.tag:02x}")


def read_utc_or_generalized(tlv: Tlv) -> str:
    """The raw time text. Callers turn it into a datetime and report failures."""
    if tlv.tag == 0x17:  # UTCTime
        return tlv.content.decode("ascii", errors="replace")
    if tlv.tag == 0x18:  # GeneralizedTime
        return tlv.content.decode("ascii", errors="replace")
    raise DerError(f"not a time at {tlv.start}: tag 0x{tlv.tag:02x}")


def read_bit_string(tlv: Tlv) -> tuple[int, bytes]:
    """(unused bits, payload)."""
    if tlv.tag != TAG_BIT_STRING or not tlv.content:
        raise DerError(f"not a bit string at {tlv.start}")
    unused = tlv.content[0]
    if unused > 7:
        # X.690 8.6.2.2: the initial octet counts 0-7 unused bits in the
        # final octet; 8+ would mean a whole octet that does not exist.
        raise DerError(f"bit string at {tlv.start} says {unused} unused bits: at most 7")
    if unused and len(tlv.content) == 1:
        raise DerError(f"bit string at {tlv.start} says {unused} unused bits but has no content octet")
    return unused, tlv.content[1:]
