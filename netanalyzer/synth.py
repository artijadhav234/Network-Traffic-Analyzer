"""Builders for synthetic (but well-formed, correctly check-summed) packets.

Used by the bundled demo capture and by the unit tests.
"""
import socket
import struct

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


def mac(text: str) -> bytes:
    return bytes(int(x, 16) for x in text.split(":"))


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def eth(payload: bytes, src_mac="aa:bb:cc:00:00:01", dst_mac="aa:bb:cc:00:00:02", ethertype=0x0800) -> bytes:
    return mac(dst_mac) + mac(src_mac) + struct.pack("!H", ethertype) + payload


def ip4(src, dst, proto, payload, ttl=64, ident=1) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0x4000, ttl, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return hdr[:10] + struct.pack("!H", checksum(hdr)) + hdr[12:] + payload


def _l4_sum(src, dst, proto, seg):
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, proto, len(seg))
    return checksum(pseudo + seg)


def tcp(src, dst, sport, dport, flags, seq=0, ack=0, payload=b"", win=64240, ttl=64) -> bytes:
    seg = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, win, 0, 0) + payload
    seg = seg[:16] + struct.pack("!H", _l4_sum(src, dst, 6, seg)) + seg[18:]
    return ip4(src, dst, 6, seg, ttl)


def udp(src, dst, sport, dport, payload=b"", ttl=64) -> bytes:
    seg = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    seg = seg[:6] + struct.pack("!H", _l4_sum(src, dst, 17, seg) or 0xFFFF) + seg[8:]
    return ip4(src, dst, 17, seg, ttl)


def ipv6_udp(src, dst, sport, dport, payload=b"") -> bytes:
    s, d = socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)
    seg = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ck = checksum(s + d + struct.pack("!IxxxB", len(seg), 17) + seg) or 0xFFFF
    seg = seg[:6] + struct.pack("!H", ck) + seg[8:]
    return struct.pack("!IHBB", 6 << 28, len(seg), 17, 64) + s + d + seg


def icmp_echo(src, dst, reply=False, ident=1, seq=1, ttl=64) -> bytes:
    body = struct.pack("!BBHHH", 0 if reply else 8, 0, 0, ident, seq) + b"abcdefghijklmnop"
    body = body[:2] + struct.pack("!H", checksum(body)) + body[4:]
    return ip4(src, dst, 1, body, ttl)


def arp(op, smac, sip, tmac, tip) -> bytes:
    body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, mac(smac), socket.inet_aton(sip), mac(tmac), socket.inet_aton(tip))
    return eth(body, smac, "ff:ff:ff:ff:ff:ff" if op == 1 else tmac, 0x0806)


def encode_name(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def dns_query(txid, name, qtype=1) -> bytes:
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + encode_name(name) + struct.pack("!HH", qtype, 1)


def dns_response(txid, name, qtype, answers=(), rcode=0) -> bytes:
    """answers: iterable of (rtype, rdata_bytes, ttl)."""
    out = struct.pack("!HHHHHH", txid, 0x8180 | rcode, 1, len(answers), 0, 0)
    out += encode_name(name) + struct.pack("!HH", qtype, 1)
    for rtype, rdata, ttl in answers:
        out += b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata  # 0xC00C = pointer to question name
    return out


def http_request(method, path, host, extra=None) -> bytes:
    headers = {"Host": host, "User-Agent": "curl/8.4.0", "Accept": "*/*", **(extra or {})}
    return (f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n").encode()


def http_response(status=200, reason="OK", body=b"<html>ok</html>", content_type="text/html") -> bytes:
    return (f"HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {len(body)}\r\n"
            f"Server: nginx\r\n\r\n").encode() + body


def tls_client_hello(sni: str) -> bytes:
    name = sni.encode()
    ext = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    body = (b"\x03\x03" + bytes(32) + b"\x00" + struct.pack("!H", 4) + b"\x13\x01\x13\x02" + b"\x01\x00"
            + struct.pack("!H", len(ext)) + ext)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def tls_server_hello() -> bytes:
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x13\x01" + b"\x00"
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def tls_app_data(n=120) -> bytes:
    return b"\x17\x03\x03" + struct.pack("!H", n) + bytes(range(n % 256)) .ljust(n, b"\x5a")
