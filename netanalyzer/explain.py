"""Plain-English description of what each packet is doing (for learning)."""
from .parsers import ACK, FIN, PSH, RST, SYN, Packet


def describe(p: Packet) -> str:
    if p.error:
        return "This packet is damaged or truncated, so it can't be fully decoded."
    if p.l3 == "ARP":
        if p.arp_op == 1:
            return f"{p.src_ip} asks everyone on the local network: \"who owns {p.dst_ip}?\" (ARP maps an IP address to a hardware MAC address)."
        return f"{p.src_ip} answers the ARP question: \"I am {p.eth_src}\"."
    if p.transport in ("ICMP", "ICMPv6"):
        return f"{p.src_ip} → {p.dst_ip}: {p.info} (ICMP carries diagnostics such as ping)."
    if p.dns:
        d, q = p.dns, (p.dns["questions"] or [{"name": "?", "type": "?"}])[0]
        if not d["is_response"]:
            return f"{p.src_ip} asks DNS server {p.dst_ip} to translate the name {q['name']} ({q['type']} record) into an address."
        if d["rcode_name"] == "NXDOMAIN":
            return f"DNS server {p.src_ip} replies that {q['name']} does not exist (NXDOMAIN)."
        ans = ", ".join(a["data"] for a in d["answers"]) or "no records"
        return f"DNS server {p.src_ip} answers: {q['name']} is {ans}."
    if p.http:
        h = p.http
        if h["kind"] == "request":
            extra = " It carries an Authorization header, which is readable by anyone on the path!" if h["has_auth_header"] else " This is unencrypted, so anyone on the path can read it."
            return f"{p.src_ip} sends an HTTP {h['method']} request for {h['path']} to {h['host'] or p.dst_ip}.{extra}"
        return f"The web server replies with HTTP status {h['status']} {h['reason']}" + (f" ({h['content_type']})." if h["content_type"] else ".")
    if p.tls:
        t = p.tls
        if "ClientHello" in t["summary"]:
            return (f"{p.src_ip} starts an encrypted {t['version']} session with {t['sni'] or p.dst_ip}. "
                    "The server name (SNI) is visible; everything after the handshake is encrypted.")
        if "ServerHello" in t["summary"]:
            return f"{p.src_ip} accepts the {t['version']} session and agrees on encryption settings."
        return f"{p.src_ip} sends {t['summary']}; the content can't be read."
    if p.transport == "TCP":
        f = p.flag_bits
        target = f"{p.dst_ip}:{p.dst_port}"
        if f & SYN and not f & ACK:
            return f"{p.src_ip} asks to open a TCP connection to {target} (handshake step 1: SYN)."
        if f & SYN and f & ACK:
            return f"{p.src_ip} accepts the connection request (handshake step 2: SYN-ACK)."
        if f & RST:
            return f"{p.src_ip} abruptly rejects or tears down the connection (RST)."
        if f & FIN:
            return f"{p.src_ip} finishes sending and politely closes its side of the connection (FIN)."
        if p.payload_len:
            return f"{p.src_ip} sends {p.payload_len} bytes of data to {target}" + (" and asks the receiver to pass it up immediately (PSH)." if f & PSH else ".")
        return f"{p.src_ip} acknowledges data received from {p.dst_ip} (ACK; also handshake step 3 if it follows a SYN-ACK)."
    if p.transport == "UDP":
        return f"{p.src_ip} sends a {p.payload_len}-byte UDP datagram to {p.dst}. UDP has no handshake or delivery guarantee."
    return f"{p.l3 or 'Unknown'} packet from {p.src_ip or p.eth_src} to {p.dst_ip or p.eth_dst}."
