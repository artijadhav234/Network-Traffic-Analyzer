import contextlib
import io
import json
import os
import tempfile
import unittest

from netanalyzer import synth as s
from netanalyzer.analyzer import TrafficAnalyzer
from netanalyzer.cli import main
from netanalyzer.demo import demo_records
from netanalyzer.explain import describe
from netanalyzer.filters import Filter
from netanalyzer.parsers import parse_packet


def analyze(records):
    a = TrafficAnalyzer()
    pkts = [parse_packet(d, lt, ts, i) for i, (ts, d, lt) in enumerate(records, 1)]
    for p in pkts:
        a.add(p)
    return a, pkts


class TestAnalyzer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a, cls.pkts = analyze(list(demo_records()))
        cls.sum = cls.a.summary(20)

    def test_overview(self):
        self.assertEqual(self.sum["overview"]["packets"], 80)
        self.assertGreater(self.sum["overview"]["duration_s"], 0)

    def test_protocol_mix(self):
        p = self.sum["protocols"]
        self.assertEqual((p["DNS"], p["HTTP"], p["TLS"], p["ARP"], p["ICMP"]), (10, 4, 4, 2, 2))

    def test_dns_findings(self):
        self.assertEqual(self.sum["dns"]["resolved"]["example.com"], ["93.184.216.34"])
        self.assertEqual(len(self.sum["dns"]["nxdomain"]), 3)

    def test_http_and_tls(self):
        self.assertEqual(len(self.sum["http"]["requests"]), 2)
        self.assertEqual(self.sum["http"]["status_codes"], {"200 OK": 2})
        self.assertEqual(self.sum["tls_sni"], [("google.com", 1)])

    def test_tcp_flow_states(self):
        states = {c["b"]: c["state"] for c in self.a.conversations(100) if c["proto"] == "TCP"}
        self.assertEqual(states["93.184.216.34:80"], "CLOSED (FIN)")
        self.assertEqual(states["142.250.77.14:443"], "ESTABLISHED")
        self.assertEqual(states["192.168.1.10:22"], "RESET")

    def test_alerts(self):
        titles = [a["title"] for a in self.sum["alerts"]]
        self.assertIn("Possible port scan", titles)
        self.assertIn("Credentials sent over unencrypted HTTP", titles)
        self.assertNotIn("Cleartext protocol in use: Telnet", titles)  # scan probes carry no data
        self.assertEqual(self.sum["alerts"][0]["severity"], "HIGH")

    def test_clean_traffic_has_no_alerts(self):
        recs = [(1.0, s.eth(s.udp("10.0.0.1", "10.0.0.2", 1, 2, b"x")), 1)]
        self.assertEqual(analyze(recs)[0].summary()["alerts"], [])

    def test_empty_capture(self):
        self.assertEqual(TrafficAnalyzer().summary()["overview"]["packets"], 0)

    def test_filters(self):
        f = lambda **kw: [p for p in self.pkts if Filter(**kw).matches(p)]
        self.assertEqual(len(f(proto="dns")), 10)
        self.assertEqual(len(f(proto="tcp", port=80)), 9)
        self.assertEqual(len(f(ip="192.168.1.50")), 5)
        self.assertEqual(len(f(proto="udp", ip="162.159.200.1")), 2)

    def test_explain_every_packet(self):
        for p in self.pkts:
            self.assertTrue(describe(p))
        syn = next(p for p in self.pkts if p.tcp_flags == "SYN")
        self.assertIn("SYN", describe(syn))


class TestCli(unittest.TestCase):
    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main(list(argv))
        return code, out.getvalue()

    def test_demo_report(self):
        code, out = self.run_cli("demo")
        self.assertEqual(code, 0)
        for section in ("OVERVIEW", "CONVERSATIONS", "SECURITY FINDINGS", "Possible port scan"):
            self.assertIn(section, out)

    def test_json_csv_and_pcap_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            pcap, js, cs = (os.path.join(d, n) for n in ("d.pcap", "s.json", "p.csv"))
            self.run_cli("demo", "--write", pcap, "--quiet")
            code, _ = self.run_cli("analyze", pcap, "--quiet", "--json", js, "--csv", cs)
            self.assertEqual(code, 0)
            with open(js) as fh:
                self.assertEqual(json.load(fh)["overview"]["packets"], 80)
            with open(cs) as fh:
                self.assertEqual(len(fh.read().strip().splitlines()), 81)

    def test_packet_listing_with_filter(self):
        _, out = self.run_cli("demo", "--quiet", "--packets", "--proto", "http")
        self.assertEqual(len([l for l in out.splitlines() if l.strip()]), 4)

    def test_missing_file_returns_error(self):
        code, _ = self.run_cli("analyze", "/no/such/file.pcap")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
