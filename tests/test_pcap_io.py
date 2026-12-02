import os
import struct
import tempfile
import unittest

from netanalyzer import synth as s
from netanalyzer.pcap_io import PcapError, read_capture, write_pcap


def make_pcapng(packets, big_endian=False):
    e = ">" if big_endian else "<"

    def block(btype, body):
        body += b"\0" * (-len(body) % 4)
        return struct.pack(e + "II", btype, len(body) + 12) + body + struct.pack(e + "I", len(body) + 12)

    shb = block(0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(1, struct.pack(e + "HHI", 1, 0, 65535) + struct.pack(e + "HHB", 9, 1, 6) + b"\0" * 3 + struct.pack(e + "HH", 0, 0))
    out = shb + idb
    for ts, data in packets:
        t = int(ts * 1_000_000)
        out += block(6, struct.pack(e + "IIIII", 0, t >> 32, t & 0xFFFFFFFF, len(data), len(data)) + data)
    return out


class TestPcap(unittest.TestCase):
    def setUp(self):
        self.pkts = [(1700000000.25, s.eth(s.udp("1.1.1.1", "2.2.2.2", 1, 2, b"a"))),
                     (1700000001.5, s.eth(s.tcp("1.1.1.1", "2.2.2.2", 1, 2, s.SYN)))]
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def path(self, name):
        return os.path.join(self.dir.name, name)

    def test_pcap_roundtrip(self):
        write_pcap(self.path("a.pcap"), self.pkts)
        got = list(read_capture(self.path("a.pcap")))
        self.assertEqual([d for _, d, _ in got], [d for _, d in self.pkts])
        self.assertAlmostEqual(got[0][0], 1700000000.25, places=5)
        self.assertEqual(got[0][2], 1)

    def test_big_endian_pcap(self):
        data = self.pkts[0][1]
        blob = struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack(">IIII", 10, 500000, len(data), len(data)) + data
        with open(self.path("be.pcap"), "wb") as fh:
            fh.write(blob)
        (ts, d, lt), = list(read_capture(self.path("be.pcap")))
        self.assertEqual((ts, d, lt), (10.5, data, 1))

    def test_pcapng(self):
        for big in (False, True):
            with open(self.path("n.pcapng"), "wb") as fh:
                fh.write(make_pcapng(self.pkts, big))
            got = list(read_capture(self.path("n.pcapng")))
            self.assertEqual(len(got), 2)
            self.assertEqual(got[1][1], self.pkts[1][1])
            self.assertAlmostEqual(got[1][0], 1700000001.5, places=5)

    def test_rejects_non_capture_files(self):
        with open(self.path("x.txt"), "wb") as fh:
            fh.write(b"this is not a pcap file at all")
        with self.assertRaises(PcapError):
            list(read_capture(self.path("x.txt")))


if __name__ == "__main__":
    unittest.main()
