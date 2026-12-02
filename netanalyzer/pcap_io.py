"""Read and write .pcap files and read .pcapng files (what Wireshark saves by default)."""
import struct
from typing import Iterator, List, Tuple

Record = Tuple[float, bytes, int]  # (timestamp, raw bytes, linktype)


class PcapError(Exception):
    pass


def write_pcap(path: str, records, linktype: int = 1) -> None:
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for ts, data in records:
            sec = int(ts)
            fh.write(struct.pack("<IIII", sec, int((ts - sec) * 1_000_000), len(data), len(data)))
            fh.write(data)


def read_capture(path: str) -> Iterator[Record]:
    with open(path, "rb") as fh:
        blob = fh.read()
    if len(blob) < 12:
        raise PcapError("File is too small to be a capture file.")
    magic = blob[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _read_pcapng(blob)
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        yield from _read_pcap(blob, magic)
    else:
        raise PcapError("Not a pcap/pcapng file (unknown magic number).")


def _read_pcap(blob, magic) -> Iterator[Record]:
    little = magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    e = "<" if little else ">"
    linktype = struct.unpack(e + "I", blob[20:24])[0] & 0x0FFFFFFF
    off, div = 24, 1e9 if nano else 1e6
    while off + 16 <= len(blob):
        sec, frac, incl, _orig = struct.unpack(e + "IIII", blob[off:off + 16])
        off += 16
        data = blob[off:off + incl]
        off += incl
        yield sec + frac / div, data, linktype


def _read_pcapng(blob) -> Iterator[Record]:
    e = "<" if blob[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
    interfaces: List[Tuple[int, float]] = []  # (linktype, seconds per tick)
    off = 0
    while off + 12 <= len(blob):
        btype, blen = struct.unpack(e + "II", blob[off:off + 8])
        if blen < 12 or off + blen > len(blob):
            break
        body = blob[off + 8:off + blen - 4]
        if btype == 1:  # Interface Description Block
            linktype = struct.unpack(e + "H", body[:2])[0]
            interfaces.append((linktype, _tsresol(body[8:], e)))
        elif btype == 6 and interfaces:  # Enhanced Packet Block
            iface, hi, lo, cap, _orig = struct.unpack(e + "IIIII", body[:20])
            linktype, res = interfaces[min(iface, len(interfaces) - 1)]
            yield ((hi << 32 | lo) * res, body[20:20 + cap], linktype)
        off += blen


def _tsresol(options: bytes, e: str) -> float:
    off = 0
    while off + 4 <= len(options):
        code, length = struct.unpack(e + "HH", options[off:off + 4])
        if code == 0:
            break
        if code == 9 and length >= 1:
            v = options[off + 4]
            return 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
        off += 4 + ((length + 3) // 4) * 4
    return 1e-6
