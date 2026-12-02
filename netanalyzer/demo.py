"""Builds a realistic demo capture so the tool can be tried without root or real traffic."""
from . import synth as s
from .pcap_io import write_pcap

CLIENT, GATEWAY, WEB, GOOGLE = "192.168.1.10", "192.168.1.1", "93.184.216.34", "142.250.77.14"
INTERNAL, SCANNER, NTP = "192.168.1.50", "198.51.100.23", "162.159.200.1"
CM, GM, SM = "aa:bb:cc:00:00:10", "aa:bb:cc:00:00:01", "de:ad:be:ef:00:99"
BASE = 1_700_000_000.0


def _frames():
    out, t = [], [BASE]

    def add(ip_bytes, from_client=True, dt=0.01, ethertype=0x0800):
        t[0] += dt
        src, dst = (CM, GM) if from_client else (GM, CM)
        out.append((t[0], s.eth(ip_bytes, src, dst, ethertype)))

    def raw(frame, dt=0.01):
        t[0] += dt
        out.append((t[0], frame))

    def dns(name, qtype, answers, port, rcode=0, txid=0x1000):
        add(s.udp(CLIENT, GATEWAY, port, 53, s.dns_query(txid, name, qtype)))
        add(s.udp(GATEWAY, CLIENT, 53, port, s.dns_response(txid, name, qtype, answers, rcode)), False, 0.02)

    def handshake(server, sport, dport):
        add(s.tcp(CLIENT, server, sport, dport, s.SYN, 1000))
        add(s.tcp(server, CLIENT, dport, sport, s.SYN | s.ACK, 5000, 1001), False, 0.02)
        add(s.tcp(CLIENT, server, sport, dport, s.ACK, 1001, 5001))

    # 1. ARP: find the gateway
    raw(s.arp(1, CM, CLIENT, "00:00:00:00:00:00", GATEWAY))
    raw(s.arp(2, GM, GATEWAY, CM, CLIENT))

    # 2. DNS + plain HTTP to example.com
    dns("example.com", 1, [(1, bytes([93, 184, 216, 34]), 300)], 53012)
    handshake(WEB, 49152, 80)
    req = s.http_request("GET", "/index.html", "example.com")
    add(s.tcp(CLIENT, WEB, 49152, 80, s.PSH | s.ACK, 1001, 5001, req))
    add(s.tcp(WEB, CLIENT, 80, 49152, s.ACK, 5001, 1001 + len(req)), False, 0.02)
    resp = s.http_response(200, "OK", b"<html><body>Example Domain</body></html>")
    add(s.tcp(WEB, CLIENT, 80, 49152, s.PSH | s.ACK, 5001, 1001 + len(req), resp), False, 0.02)
    add(s.tcp(CLIENT, WEB, 49152, 80, s.FIN | s.ACK, 1001 + len(req), 5001 + len(resp)))
    add(s.tcp(WEB, CLIENT, 80, 49152, s.FIN | s.ACK, 5001 + len(resp), 1002 + len(req)), False, 0.02)
    add(s.tcp(CLIENT, WEB, 49152, 80, s.ACK, 1002 + len(req), 5002 + len(resp)))

    # 3. HTTPS to google.com (TLS handshake, SNI visible)
    dns("google.com", 1, [(1, bytes([142, 250, 77, 14]), 120)], 53013, txid=0x1001)
    handshake(GOOGLE, 49153, 443)
    ch = s.tls_client_hello("google.com")
    add(s.tcp(CLIENT, GOOGLE, 49153, 443, s.PSH | s.ACK, 1001, 5001, ch))
    sh = s.tls_server_hello()
    add(s.tcp(GOOGLE, CLIENT, 443, 49153, s.PSH | s.ACK, 5001, 1001 + len(ch), sh), False, 0.03)
    add(s.tcp(CLIENT, GOOGLE, 49153, 443, s.PSH | s.ACK, 1001 + len(ch), 5001 + len(sh), s.tls_app_data(180)))
    add(s.tcp(GOOGLE, CLIENT, 443, 49153, s.PSH | s.ACK, 5001 + len(sh), 1181 + len(ch), s.tls_app_data(1200)), False, 0.03)

    # 4. Failed DNS lookups
    for i in range(3):
        dns(f"tracker{i}.invalid-domain.example", 1, [], 53020 + i, rcode=3, txid=0x2000 + i)

    # 5. Ping + NTP
    add(s.icmp_echo(CLIENT, WEB, False, 7, 1))
    add(s.icmp_echo(WEB, CLIENT, True, 7, 1, ttl=56), False, 0.03)
    add(s.udp(CLIENT, NTP, 51000, 123, b"\x1b" + bytes(47)))
    add(s.udp(NTP, CLIENT, 123, 51000, b"\x1c" + bytes(47)), False, 0.02)

    # 6. Plain HTTP with an Authorization header on the internal network
    handshake(INTERNAL, 49160, 8080)
    areq = s.http_request("GET", "/admin", "intranet.local:8080", {"Authorization": "Basic ZGVtbzpkZW1v"})
    add(s.tcp(CLIENT, INTERNAL, 49160, 8080, s.PSH | s.ACK, 1001, 5001, areq))
    add(s.tcp(INTERNAL, CLIENT, 8080, 49160, s.PSH | s.ACK, 5001, 1001 + len(areq), s.http_response(200, "OK", b"admin panel", "text/plain")), False, 0.02)

    # 7. An outside host SYN-scans the client
    for port in range(20, 41):
        add(s.tcp(SCANNER, CLIENT, 40000 + port, port, s.SYN, 777), False, 0.002)
        if port == 22:
            add(s.tcp(CLIENT, SCANNER, port, 40000 + port, s.SYN | s.ACK, 9000, 778), True, 0.001)
            add(s.tcp(SCANNER, CLIENT, 40000 + port, port, s.RST, 778), False, 0.001)
        else:
            add(s.tcp(CLIENT, SCANNER, port, 40000 + port, s.RST | s.ACK, 0, 778), True, 0.001)
    return out


def demo_records():
    """Yield (timestamp, bytes, linktype) like a capture-file reader does."""
    for ts, data in _frames():
        yield ts, data, 1


def write_demo_pcap(path):
    write_pcap(path, _frames())


if __name__ == "__main__":
    import sys
    write_demo_pcap(sys.argv[1] if len(sys.argv) > 1 else "samples/demo.pcap")
