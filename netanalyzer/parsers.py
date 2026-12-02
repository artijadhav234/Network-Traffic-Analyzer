"""Packet dissectors written from scratch with `struct` (no third-party libraries).

Layers handled: Ethernet (+VLAN), Linux cooked (SLL), BSD loopback, raw IP,
ARP, IPv4, IPv6, ICMP/ICMPv6, TCP, UDP, DNS, HTTP/1.x and TLS (SNI).
"""
import ipaddress
import socket
import struct
from dataclasses import dataclass
from typing import Optional

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113

FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80
_FLAG_ORDER = [(SYN, "SYN"), (ACK, "ACK"), (FIN, "FIN"), (RST, "RST"), (PSH, "PSH"),
               (URG, "URG"), (ECE, "ECE"), (CWR, "CWR")]

DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
ICMP_TYPES = {0: "Echo reply", 3: "Destination unreachable", 8: "Echo request", 11: "Time exceeded"}
ICMP6_TYPES = {1: "Destination unreachable", 128: "Echo request", 129: "Echo reply",
               133: "Router solicitation", 134: "Router advertisement",
               135: "Neighbor solicitation", 136: "Neighbor advertisement"}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ")
TLS_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}


@dataclass
class Packet:
    index: int = 0
    timestamp: float = 0.0
    length: int = 0
    eth_src: str = ""
    eth_dst: str = ""
    l3: str = ""            # IPv4 / IPv6 / ARP
    src_ip: str = ""
    dst_ip: str = ""
    ttl: int = 0
    transport: str = ""     # TCP / UDP / ICMP / ICMPv6
    src_port: int = 0
    dst_port: int = 0
    tcp_flags: str = ""
    flag_bits: int = 0
    seq: int = 0
    ack: int = 0
    window: int = 0
    payload_len: int = 0
    app: str = ""           # DNS / HTTP / TLS
    dns: Optional[dict] = None
    http: Optional[dict] = None
    tls: Optional[dict] = None
    icmp_type: Optional[int] = None
    arp_op: int = 0
    info: str = ""
    error: str = ""

    @property
    def protocol(self) -> str:
        return self.app or self.transport or self.l3 or "OTHER"

    @property
    def src(self) -> str:
        return f"{self.src_ip}:{self.src_port}" if self.src_port else self.src_ip

    @property
    def dst(self) -> str:
        return f"{self.dst_ip}:{self.dst_port}" if self.dst_port else self.dst_ip


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def parse_packet(data: bytes, linktype: int = LINKTYPE_ETHERNET, timestamp: float = 0.0, index: int = 0) -> Packet:
    """Dissect one raw packet. Never raises: malformed data is flagged in `.error`."""
    pkt = Packet(index=index, timestamp=timestamp, length=len(data))
    try:
        _parse_link(pkt, data, linktype)
    except (struct.error, IndexError, ValueError) as exc:
        pkt.error = f"malformed packet: {exc}"
        pkt.info = pkt.info or pkt.error
    return pkt


def _parse_link(pkt, data, linktype):
    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            raise ValueError("short Ethernet frame")
        pkt.eth_dst, pkt.eth_src = _mac(data[0:6]), _mac(data[6:12])
        ethertype, off = struct.unpack("!H", data[12:14])[0], 14
        while ethertype in (0x8100, 0x88A8):  # VLAN tags
            ethertype = struct.unpack("!H", data[off + 2:off + 4])[0]
            off += 4
        _parse_l3(pkt, ethertype, data[off:])
    elif linktype == LINKTYPE_LINUX_SLL:
        _parse_l3(pkt, struct.unpack("!H", data[14:16])[0], data[16:])
    elif linktype == LINKTYPE_NULL:
        _parse_ip_by_version(pkt, data[4:])
    elif linktype in (LINKTYPE_RAW, 12, 228, 229):
        _parse_ip_by_version(pkt, data)
    else:
        raise ValueError(f"unsupported link type {linktype}")


def _parse_ip_by_version(pkt, data):
    version = data[0] >> 4
    _parse_l3(pkt, 0x0800 if version == 4 else 0x86DD if version == 6 else 0, data)


def _parse_l3(pkt, ethertype, data):
    if ethertype == 0x0800:
        _parse_ipv4(pkt, data)
    elif ethertype == 0x86DD:
        _parse_ipv6(pkt, data)
    elif ethertype == 0x0806:
        _parse_arp(pkt, data)
    else:
        pkt.info = f"Unknown ethertype 0x{ethertype:04x}"


def _parse_arp(pkt, d):
    _htype, _ptype, _hl, _pl, op = struct.unpack("!HHBBH", d[:8])
    smac, sip, tmac, tip = _mac(d[8:14]), socket.inet_ntoa(d[14:18]), _mac(d[18:24]), socket.inet_ntoa(d[24:28])
    pkt.l3, pkt.arp_op, pkt.src_ip, pkt.dst_ip = "ARP", op, sip, tip
    pkt.info = f"Who has {tip}? Tell {sip}" if op == 1 else f"{sip} is at {smac}" if op == 2 else f"ARP op {op}"


def _parse_ipv4(pkt, d):
    ver_ihl, _tos, total, _ident, frag, ttl, proto, _ck = struct.unpack("!BBHHHBBH", d[:12])
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(d) < ihl:
        raise ValueError("bad IPv4 header")
    pkt.l3, pkt.ttl = "IPv4", ttl
    pkt.src_ip, pkt.dst_ip = socket.inet_ntoa(d[12:16]), socket.inet_ntoa(d[16:20])
    end = min(total, len(d)) if total >= ihl else len(d)  # trims Ethernet padding
    payload = d[ihl:end]
    if frag & 0x1FFF:
        pkt.payload_len = len(payload)
        pkt.info = f"IPv4 fragment (offset {(frag & 0x1FFF) * 8})"
        return
    _parse_l4(pkt, proto, payload)


def _parse_ipv6(pkt, d):
    _vtc, plen, nxt, hlim = struct.unpack("!IHBB", d[:8])
    pkt.l3, pkt.ttl = "IPv6", hlim
    pkt.src_ip = ipaddress.IPv6Address(d[8:24]).compressed
    pkt.dst_ip = ipaddress.IPv6Address(d[24:40]).compressed
    payload = d[40:40 + plen] if plen else d[40:]
    while nxt in (0, 43, 60):  # hop-by-hop, routing, destination options
        if len(payload) < 8:
            raise ValueError("truncated IPv6 extension header")
        nxt, hl = payload[0], (payload[1] + 1) * 8
        payload = payload[hl:]
    if nxt == 44:
        pkt.info = "IPv6 fragment"
        return
    _parse_l4(pkt, nxt, payload)


def _parse_l4(pkt, proto, p):
    pkt.payload_len = len(p)
    if proto == 6:
        _parse_tcp(pkt, p)
    elif proto == 17:
        _parse_udp(pkt, p)
    elif proto in (1, 58):
        _parse_icmp(pkt, p, v6=proto == 58)
    else:
        pkt.transport = f"IP-{proto}"
        pkt.info = f"IP protocol {proto}"


def _parse_icmp(pkt, p, v6):
    pkt.transport = "ICMPv6" if v6 else "ICMP"
    pkt.icmp_type, code = p[0], p[1]
    names = ICMP6_TYPES if v6 else ICMP_TYPES
    pkt.info = f"{names.get(p[0], 'Type ' + str(p[0]))} (code {code})"


def _parse_tcp(pkt, p):
    sport, dport, seq, ack, off_flags, win = struct.unpack("!HHIIHH", p[:16])
    hlen = (off_flags >> 12) * 4
    if hlen < 20 or len(p) < hlen:
        raise ValueError("bad TCP header")
    flags = off_flags & 0xFF
    payload = p[hlen:]
    pkt.transport, pkt.src_port, pkt.dst_port = "TCP", sport, dport
    pkt.seq, pkt.ack, pkt.window, pkt.flag_bits = seq, ack, win, flags
    pkt.tcp_flags = ",".join(n for bit, n in _FLAG_ORDER if flags & bit)
    pkt.payload_len = len(payload)
    pkt.info = f"{sport} → {dport} [{pkt.tcp_flags}] Seq={seq} Ack={ack} Win={win} Len={len(payload)}"
    if payload:
        _parse_app(pkt, payload, tcp=True)


def _parse_udp(pkt, p):
    sport, dport, length, _ck = struct.unpack("!HHHH", p[:8])
    payload = p[8:length] if 8 <= length <= len(p) else p[8:]
    pkt.transport, pkt.src_port, pkt.dst_port = "UDP", sport, dport
    pkt.payload_len = len(payload)
    pkt.info = f"{sport} → {dport} Len={len(payload)}"
    if payload:
        _parse_app(pkt, payload, tcp=False)


def _parse_app(pkt, payload, tcp):
    if {pkt.src_port, pkt.dst_port} & {53, 5353}:
        data = payload
        if tcp and len(payload) > 2 and int.from_bytes(payload[:2], "big") == len(payload) - 2:
            data = payload[2:]  # DNS over TCP has a 2-byte length prefix
        dns = parse_dns(data)
        if dns:
            pkt.app, pkt.dns = "DNS", dns
            q = dns["questions"][0] if dns["questions"] else {"name": "?", "type": "?"}
            if dns["is_response"]:
                answers = ", ".join(a["data"] for a in dns["answers"]) or dns["rcode_name"]
                pkt.info = f"Response {q['type']} {q['name']} → {answers}"
            else:
                pkt.info = f"Query {q['type']} {q['name']}"
        return
    if not tcp:
        return
    http = parse_http(payload)
    if http:
        pkt.app, pkt.http = "HTTP", http
        pkt.info = (f"{http['method']} {http['path']} (Host: {http['host']})" if http["kind"] == "request"
                    else f"{http['status']} {http['reason']}")
        return
    tls = parse_tls(payload)
    if tls:
        pkt.app, pkt.tls = "TLS", tls
        pkt.info = tls["summary"]


# ---------------------------------------------------------------- DNS

def _read_name(data, off):
    labels, end, hops = [], None, 0
    while True:
        if off >= len(data):
            raise ValueError("truncated DNS name")
        n = data[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:  # compression pointer
            if end is None:
                end = off + 2
            off = ((n & 0x3F) << 8) | data[off + 1]
            hops += 1
            if hops > 20:
                raise ValueError("DNS compression loop")
            continue
        labels.append(data[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    return ".".join(labels), (end if end is not None else off)


def parse_dns(data: bytes) -> Optional[dict]:
    if len(data) < 12:
        return None
    txid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    if (flags >> 11) & 0xF > 5 or qd > 10 or an > 60:
        return None  # not plausibly DNS
    result = {"id": txid, "is_response": bool(flags >> 15), "rcode": flags & 0xF,
              "rcode_name": DNS_RCODES.get(flags & 0xF, str(flags & 0xF)), "questions": [], "answers": []}
    off = 12
    try:
        for _ in range(qd):
            name, off = _read_name(data, off)
            qtype, _qclass = struct.unpack("!HH", data[off:off + 4])
            off += 4
            result["questions"].append({"name": name, "type": DNS_TYPES.get(qtype, str(qtype))})
        for _ in range(an):
            name, off = _read_name(data, off)
            rtype, _cls, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            rdata = data[off:off + rdlen]
            result["answers"].append({"name": name, "type": DNS_TYPES.get(rtype, str(rtype)),
                                      "ttl": ttl, "data": _dns_rdata(data, off, rtype, rdata)})
            off += rdlen
    except (struct.error, ValueError, IndexError):
        pass  # keep whatever was parsed
    return result


def _dns_rdata(msg, off, rtype, rdata):
    if rtype == 1 and len(rdata) == 4:
        return socket.inet_ntoa(rdata)
    if rtype == 28 and len(rdata) == 16:
        return ipaddress.IPv6Address(rdata).compressed
    if rtype in (2, 5, 12):
        return _read_name(msg, off)[0]
    if rtype == 15 and len(rdata) > 2:
        return f"{struct.unpack('!H', rdata[:2])[0]} {_read_name(msg, off + 2)[0]}"
    if rtype == 16:
        out, i = [], 0
        while i < len(rdata):
            out.append(rdata[i + 1:i + 1 + rdata[i]].decode("utf-8", "replace"))
            i += 1 + rdata[i]
        return " ".join(out)
    return f"<{len(rdata)} bytes>"


# ---------------------------------------------------------------- HTTP

def parse_http(payload: bytes) -> Optional[dict]:
    if not (payload.startswith(HTTP_METHODS) or payload.startswith(b"HTTP/1.")):
        return None
    head = payload.split(b"\r\n\r\n", 1)[0][:8192].decode("latin-1")
    lines = head.split("\r\n")
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    first = lines[0]
    if first.startswith("HTTP/"):
        parts = first.split(" ", 2)
        try:
            status = int(parts[1])
        except (IndexError, ValueError):
            return None
        return {"kind": "response", "version": parts[0], "status": status,
                "reason": parts[2] if len(parts) > 2 else "", "content_type": headers.get("content-type", ""),
                "content_length": headers.get("content-length", ""), "server": headers.get("server", "")}
    parts = first.split(" ")
    if len(parts) < 3:
        return None
    return {"kind": "request", "method": parts[0], "path": parts[1], "version": parts[2],
            "host": headers.get("host", ""), "user_agent": headers.get("user-agent", ""),
            # only records *that* credentials were sent, never their value
            "has_auth_header": "authorization" in headers or "proxy-authorization" in headers}


# ---------------------------------------------------------------- TLS

def parse_tls(p: bytes) -> Optional[dict]:
    if len(p) < 5 or p[0] not in (0x14, 0x15, 0x16, 0x17) or p[1] != 3 or p[2] > 4:
        return None
    version = TLS_VERSIONS.get(int.from_bytes(p[1:3], "big"), "TLS")
    out = {"sni": "", "version": version, "summary": ""}
    if p[0] == 0x17:
        out["summary"] = f"{version} Application Data (encrypted)"
    elif p[0] == 0x15:
        out["summary"] = f"{version} Alert"
    elif p[0] == 0x14:
        out["summary"] = f"{version} Change Cipher Spec"
    elif len(p) > 5 and p[5] == 1:
        out["sni"] = _tls_sni(p) or ""
        out["summary"] = f"{version} ClientHello" + (f" SNI={out['sni']}" if out["sni"] else "")
    elif len(p) > 5 and p[5] == 2:
        out["summary"] = f"{version} ServerHello"
    else:
        out["summary"] = f"{version} Handshake"
    return out


def _tls_sni(p: bytes) -> Optional[str]:
    try:
        off = 5 + 4 + 2 + 32                      # record hdr, handshake hdr, version, random
        off += 1 + p[off]                          # session id
        off += 2 + int.from_bytes(p[off:off + 2], "big")   # cipher suites
        off += 1 + p[off]                          # compression methods
        end = off + 2 + int.from_bytes(p[off:off + 2], "big")
        off += 2
        while off + 4 <= min(end, len(p)):
            etype, elen = struct.unpack("!HH", p[off:off + 4])
            off += 4
            if etype == 0 and elen >= 5:
                nlen = int.from_bytes(p[off + 3:off + 5], "big")
                return p[off + 5:off + 5 + nlen].decode("ascii", "replace")
            off += elen
    except (IndexError, struct.error):
        pass
    return None
