"""Command-line interface: capture, analyze, demo."""
import argparse
import sys

from . import __version__
from .analyzer import TrafficAnalyzer
from .capture import CaptureError, capture_live
from .demo import demo_records, write_demo_pcap
from .explain import describe
from .filters import Filter
from .parsers import parse_packet
from .pcap_io import PcapError, read_capture, write_pcap
from .report import packet_line, render_text, write_csv, write_json


def _common(p):
    g = p.add_argument_group("filters")
    g.add_argument("--proto", help="tcp, udp, dns, http, tls, icmp, arp, ipv4, ipv6")
    g.add_argument("--ip", help="only packets to/from this IP address")
    g.add_argument("--port", type=int, help="only packets using this port")
    o = p.add_argument_group("output")
    o.add_argument("--packets", action="store_true", help="print one line per packet")
    o.add_argument("--explain", action="store_true", help="explain each packet in plain English")
    o.add_argument("--top", type=int, default=10, help="rows per table (default 10)")
    o.add_argument("--json", metavar="FILE", help="write the summary as JSON")
    o.add_argument("--csv", metavar="FILE", help="write all packets as CSV")
    o.add_argument("--quiet", action="store_true", help="skip the statistics report")


def build_parser():
    p = argparse.ArgumentParser(prog="netanalyzer", description="Capture and analyze network traffic (TCP, UDP, DNS, HTTP, TLS).")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("capture", help="capture live traffic (needs root on Linux)")
    c.add_argument("-i", "--interface", help="interface name, e.g. eth0, wlan0, lo")
    c.add_argument("-c", "--count", type=int, default=0, help="stop after N packets")
    c.add_argument("-t", "--timeout", type=float, help="stop after N seconds")
    c.add_argument("-w", "--write", metavar="FILE.pcap", help="save the capture to a pcap file")
    _common(c)

    a = sub.add_parser("analyze", help="analyze a .pcap / .pcapng file")
    a.add_argument("file")
    _common(a)

    d = sub.add_parser("demo", help="analyze the built-in demo traffic (no root needed)")
    d.add_argument("--write", metavar="FILE.pcap", help="also save the demo traffic as a pcap")
    _common(d)
    return p


def _emit(pkt, t0, args):
    print(packet_line(pkt, t0))
    if args.explain:
        print(f"       ↳ {describe(pkt)}")


def _finish(packets, args):
    analyzer = TrafficAnalyzer()
    for pkt in packets:
        analyzer.add(pkt)
    summary = analyzer.summary(args.top)
    if not args.quiet:
        print(render_text(summary, args.top))
    if args.json:
        write_json(args.json, summary)
        print(f"\nSummary written to {args.json}")
    if args.csv:
        write_csv(args.csv, packets)
        print(f"Packets written to {args.csv}")


def _analyze_records(records, args):
    flt, packets, t0 = Filter.from_args(args), [], None
    for i, (ts, data, linktype) in enumerate(records, 1):
        pkt = parse_packet(data, linktype, ts, i)
        if not flt.matches(pkt):
            continue
        t0 = ts if t0 is None else t0
        packets.append(pkt)
        if args.packets or args.explain:
            _emit(pkt, t0, args)
    _finish(packets, args)


def _run_capture(args):
    flt, packets, raw, state = Filter.from_args(args), [], [], {"t0": None, "n": 0}

    def on_packet(ts, data, linktype):
        state["n"] += 1
        raw.append((ts, data))
        pkt = parse_packet(data, linktype, ts, state["n"])
        if not flt.matches(pkt):
            return
        state["t0"] = ts if state["t0"] is None else state["t0"]
        packets.append(pkt)
        if args.packets or args.explain:
            _emit(pkt, state["t0"], args)

    print("Capturing... press Ctrl+C to stop.", file=sys.stderr)
    capture_live(on_packet, args.interface, args.count, args.timeout)
    if args.write:
        write_pcap(args.write, raw)
        print(f"Saved {len(raw)} packets to {args.write}", file=sys.stderr)
    _finish(packets, args)


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "capture":
            _run_capture(args)
        elif args.command == "analyze":
            _analyze_records(read_capture(args.file), args)
        else:
            if args.write:
                write_demo_pcap(args.write)
                print(f"Demo capture saved to {args.write}", file=sys.stderr)
            _analyze_records(demo_records(), args)
    except (CaptureError, PcapError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0
    return 0
