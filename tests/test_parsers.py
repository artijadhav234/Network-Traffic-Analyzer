import struct
import unittest

from netanalyzer import synth as s
from netanalyzer.parsers import ACK, SYN, parse_dns, parse_packet

C, S = "10.0.0.5", "93.184.216.34"


def frame(ip, **kw):
    return s.eth(ip, **kw)


class TestParsers(unittest.TestCase):
    def test_tcp_syn(self):
        p = parse_packet(frame(s.tcp(C, S, 50000, 80, s.SYN, seq=42)))
        self.assertEqual((p.l3, p.transport, p.protocol), ("IPv4", "TCP", "TCP"))
        self.assertEqual((p.src_ip, p.dst_ip, p.src_port, p.dst_port), (C, S, 50000, 80))
        self.assertEqual(p.tcp_flags, "SYN")
        self.assertEqual(p.seq, 42)
        self.assertEqual(p.eth_src, "aa:bb:cc:00:00:01")

    def test_tcp_flags_combo(self):
        p = parse_packet(frame(s.tcp(S, C, 80, 50000, s.SYN | s.ACK)))
        self.assertEqual(p.tcp_flags, "SYN,ACK")
        self.assertTrue(p.flag_bits & SYN and p.flag_bits & ACK)

    def test_udp_and_ethernet_padding_is_trimmed(self):
        p = parse_packet(frame(s.udp(C, S, 5000, 9999, b"hi")) + b"\x00" * 10)
        self.assertEqual((p.transport, p.payload_len), ("UDP", 2))

    def test_dns_query_and_response(self):
        q = parse_packet(frame(s.udp(C, "8.8.8.8", 5353 + 1, 53, s.dns_query(7, "example.com"))))
        self.assertEqual((q.app, q.dns["is_response"]), ("DNS", False))
        self.assertEqual(q.dns["questions"][0], {"name": "example.com", "type": "A"})
        r = parse_packet(frame(s.udp("8.8.8.8", C, 53, 5354, s.dns_response(7, "example.com", 1, [(1, bytes([1, 2, 3, 4]), 60)]))))
        self.assertEqual(r.dns["answers"][0]["data"], "1.2.3.4")
        self.assertIn("1.2.3.4", r.info)

    def test_dns_nxdomain_and_cname(self):
        r = parse_dns(s.dns_response(1, "nope.example", 1, [], rcode=3))
        self.assertEqual(r["rcode_name"], "NXDOMAIN")
        c = parse_dns(s.dns_response(1, "www.example", 5, [(5, s.encode_name("example.com"), 30)]))
        self.assertEqual(c["answers"][0]["data"], "example.com")

    def test_dns_compression_loop_does_not_hang(self):
        evil = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + b"\x00\x01\x00\x01"
        self.assertEqual(parse_dns(evil)["questions"], [])  # parsed safely, no infinite loop

    def test_http_request_and_response(self):
        req = parse_packet(frame(s.tcp(C, S, 50000, 80, s.PSH | s.ACK, payload=s.http_request("GET", "/a?b=1", "example.com"))))
        self.assertEqual((req.app, req.http["method"], req.http["path"], req.http["host"]), ("HTTP", "GET", "/a?b=1", "example.com"))
        self.assertFalse(req.http["has_auth_header"])
        res = parse_packet(frame(s.tcp(S, C, 80, 50000, s.PSH | s.ACK, payload=s.http_response(404, "Not Found"))))
        self.assertEqual((res.http["status"], res.http["reason"]), (404, "Not Found"))

    def test_http_auth_flag_never_stores_secret(self):
        p = parse_packet(frame(s.tcp(C, S, 50000, 8080, s.PSH | s.ACK, payload=s.http_request("GET", "/", "h", {"Authorization": "Basic c2VjcmV0"}))))
        self.assertTrue(p.http["has_auth_header"])
        self.assertNotIn("c2VjcmV0", str(p.http))

    def test_tls_client_hello_sni(self):
        p = parse_packet(frame(s.tcp(C, S, 50000, 443, s.PSH | s.ACK, payload=s.tls_client_hello("secure.example.org"))))
        self.assertEqual((p.app, p.tls["sni"]), ("TLS", "secure.example.org"))
        self.assertIn("ClientHello", p.info)
        self.assertEqual(parse_packet(frame(s.tcp(S, C, 443, 50000, s.ACK, payload=s.tls_app_data()))).tls["summary"], "TLS 1.2 Application Data (encrypted)")

    def test_icmp_echo(self):
        p = parse_packet(frame(s.icmp_echo(C, S)))
        self.assertEqual((p.protocol, p.icmp_type, p.info), ("ICMP", 8, "Echo request (code 0)"))

    def test_arp(self):
        p = parse_packet(s.arp(1, "aa:bb:cc:00:00:10", "10.0.0.5", "00:00:00:00:00:00", "10.0.0.1"))
        self.assertEqual((p.protocol, p.src_ip, p.dst_ip, p.arp_op), ("ARP", "10.0.0.5", "10.0.0.1", 1))

    def test_ipv6_udp(self):
        p = parse_packet(frame(s.ipv6_udp("2001:db8::1", "2001:db8::2", 1111, 2222, b"x"), ethertype=0x86DD))
        self.assertEqual((p.l3, p.src_ip, p.dst_ip, p.transport, p.dst_port), ("IPv6", "2001:db8::1", "2001:db8::2", "UDP", 2222))

    def test_vlan_tag(self):
        ip = s.udp(C, S, 1, 2, b"v")
        vlan = s.mac("aa:bb:cc:00:00:02") + s.mac("aa:bb:cc:00:00:01") + struct.pack("!HHH", 0x8100, 5, 0x0800) + ip
        self.assertEqual(parse_packet(vlan).transport, "UDP")

    def test_raw_ip_and_linux_cooked(self):
        ip = s.tcp(C, S, 1, 2, s.SYN)
        self.assertEqual(parse_packet(ip, linktype=101).transport, "TCP")
        sll = b"\x00" * 14 + struct.pack("!H", 0x0800) + ip
        self.assertEqual(parse_packet(sll, linktype=113).dst_ip, S)

    def test_truncated_and_garbage_packets_never_raise(self):
        good = frame(s.tcp(C, S, 1, 2, s.SYN))
        for n in range(0, len(good)):
            parse_packet(good[:n])
        for junk in (b"", b"\xff" * 5, bytes(range(200))):
            self.assertIsNotNone(parse_packet(junk))
        self.assertTrue(parse_packet(b"\x00" * 6).error)


if __name__ == "__main__":
    unittest.main()
