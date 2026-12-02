"""Text, JSON and CSV output."""
import csv
import json
from datetime import datetime, timezone

BAR = "█"


def _table(headers, rows):
    rows = [[str(c) for c in r] for r in rows]
    widths = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h) for i, h in enumerate(headers)]
    line = "  ".join(h.ljust(w) for h, w in zip(headers, widths))
    out = [line, "  ".join("─" * w for w in widths)]
    out += ["  ".join(c.ljust(w) for c, w in zip(r, widths)) for r in rows]
    return "\n".join("  " + l for l in out)


def _h(title):
    return f"\n{title}\n{'═' * len(title)}"


def _bar(value, maximum, width=24):
    return BAR * max(1, round(value / maximum * width)) if maximum else ""


def human_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def packet_line(pkt, t0):
    rel = pkt.timestamp - t0
    return (f"{pkt.index:>5}  {rel:>9.6f}  {pkt.src:<22} → {pkt.dst or pkt.eth_dst:<22} "
            f"{pkt.protocol:<6} {pkt.length:>5}  {pkt.info}")


def render_text(s, top=10):
    o = s["overview"]
    out = [_h("OVERVIEW")]
    start = ""
    out.append(f"  Packets: {o['packets']}   Bytes: {human_bytes(o['bytes'])}   Duration: {o['duration_s']}s"
               f"   Avg size: {o['avg_packet_size']} B   Rate: {o['packets_per_s']} pkt/s   Conversations: {o['conversations']}")
    if not o["packets"]:
        return "\n".join(out + ["\n  No packets matched."])

    out.append(_h("PROTOCOL DISTRIBUTION"))
    mx = max(s["protocols"].values())
    out.append(_table(["Protocol", "Packets", "Share", ""],
                      [(p, c, f"{c / o['packets'] * 100:.1f}%", _bar(c, mx)) for p, c in s["protocols"].items()]))

    out.append(_h("SOURCE & DESTINATION IP ADDRESSES"))
    out.append("  Top sources (who is sending):")
    out.append(_table(["IP", "Packets"], s["top_sources"]))
    out.append("\n  Top destinations (who is receiving):")
    out.append(_table(["IP", "Packets"], s["top_destinations"]))
    out.append("\n  Top talkers by data volume (sent + received):")
    out.append(_table(["IP", "Volume"], [(ip, human_bytes(b)) for ip, b in s["top_talkers_by_bytes"]]))

    out.append(_h("CONVERSATIONS (flows)"))
    out.append(_table(["Proto", "Endpoint A", "Endpoint B", "Pkts", "A→B", "B→A", "Bytes", "Dur(s)", "State", "App"],
                      [(c["proto"], c["a"], c["b"], c["packets"], c["a_to_b"], c["b_to_a"], c["bytes"],
                        f"{c['duration']:.3f}", c["state"], ",".join(c["apps"]) or "-") for c in s["conversations"]]))

    out.append(_h("TOP SERVICE PORTS"))
    out.append(_table(["Proto", "Port", "Service", "Packets"], [(p["proto"], p["port"], p["service"], p["packets"]) for p in s["top_ports"]]))

    if s["tcp"]:
        t = s["tcp"]
        out.append(_h("TCP HEALTH"))
        out.append(f"  SYN: {t.get('SYN', 0)}   SYN-ACK: {t.get('SYN-ACK', 0)}   FIN: {t.get('FIN', 0)}   RST: {t.get('RST', 0)}   packets: {t.get('packets', 0)}")

    d = s["dns"]
    if d["top_queries"] or d["nxdomain"]:
        out.append(_h("DNS"))
        out.append(_table(["Query", "Count"], d["top_queries"]))
        if d["resolved"]:
            out.append("\n  Resolved:")
            out.append(_table(["Name", "Addresses"], [(k, ", ".join(v)) for k, v in d["resolved"].items()]))
        if d["nxdomain"]:
            out.append(f"\n  Non-existent domains (NXDOMAIN): {', '.join(d['nxdomain'])}")

    h = s["http"]
    if h["requests"] or h["status_codes"]:
        out.append(_h("HTTP (unencrypted)"))
        out.append(_table(["Client", "Server", "Method", "Host", "Path"], [(r["client"], r["server"], r["method"], r["host"], r["path"]) for r in h["requests"]]))
        if h["status_codes"]:
            out.append("\n  Responses: " + ", ".join(f"{k} ×{v}" for k, v in h["status_codes"].items()))
        if h["user_agents"]:
            out.append("  User agents: " + "; ".join(f"{k} ×{v}" for k, v in h["user_agents"]))

    if s["tls_sni"]:
        out.append(_h("TLS / HTTPS SERVER NAMES (SNI)"))
        out.append(_table(["Server name", "Handshakes"], s["tls_sni"]))
    if s["icmp"]:
        out.append(_h("ICMP"))
        out.append("  " + ", ".join(f"{k} ×{v}" for k, v in s["icmp"].items()))

    out.append(_h("SECURITY FINDINGS"))
    if s["alerts"]:
        out += [f"  [{a['severity']}] {a['title']}\n         {a['detail']}" for a in s["alerts"]]
    else:
        out.append("  Nothing suspicious detected.")
    return "\n".join(out)


def write_json(path, summary):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, default=list)


def write_csv(path, packets):
    cols = ["index", "time_utc", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "length", "tcp_flags", "info"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        for p in packets:
            ts = datetime.fromtimestamp(p.timestamp, tz=timezone.utc).isoformat(timespec="microseconds")
            w.writerow([p.index, ts, p.src_ip, p.src_port or "", p.dst_ip, p.dst_port or "", p.protocol, p.length, p.tcp_flags, p.info])
