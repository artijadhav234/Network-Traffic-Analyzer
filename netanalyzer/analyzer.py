"""Aggregates parsed packets into statistics, conversations and security findings."""
from collections import Counter, defaultdict

from .parsers import ACK, FIN, RST, SYN, Packet

SERVICES = {20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP",
            68: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP", 443: "HTTPS", 445: "SMB",
            993: "IMAPS", 3306: "MySQL", 3389: "RDP", 5353: "mDNS", 5432: "PostgreSQL",
            8080: "HTTP-alt", 8443: "HTTPS-alt"}
SCAN_THRESHOLD = 15
NXDOMAIN_THRESHOLD = 10


def service_port(pkt: Packet) -> int:
    if pkt.dst_port in SERVICES:
        return pkt.dst_port
    if pkt.src_port in SERVICES:
        return pkt.src_port
    return pkt.dst_port


class TrafficAnalyzer:
    def __init__(self):
        self.total_packets = 0
        self.total_bytes = 0
        self.first_ts = self.last_ts = None
        self.protocols, self.transports = Counter(), Counter()
        self.src_packets, self.dst_packets = Counter(), Counter()
        self.bytes_sent, self.bytes_received = Counter(), Counter()
        self.ports = Counter()
        self.flows = {}
        self.dns_queries, self.nxdomain = Counter(), Counter()
        self.dns_resolved = defaultdict(set)
        self.http_requests, self.http_status = [], Counter()
        self.user_agents, self.sni = Counter(), Counter()
        self.icmp = Counter()
        self.tcp = Counter()
        self.cleartext = Counter()  # TCP data packets on telnet/FTP ports
        self._syn_targets = defaultdict(set)
        self._auth_requests = []
        self.malformed = 0

    # ------------------------------------------------------------ ingest
    def add(self, pkt: Packet) -> None:
        self.total_packets += 1
        self.total_bytes += pkt.length
        self.first_ts = pkt.timestamp if self.first_ts is None else min(self.first_ts, pkt.timestamp)
        self.last_ts = pkt.timestamp if self.last_ts is None else max(self.last_ts, pkt.timestamp)
        self.protocols[pkt.protocol] += 1
        if pkt.error:
            self.malformed += 1
        if pkt.transport:
            self.transports[pkt.transport] += 1
        if pkt.src_ip:
            self.src_packets[pkt.src_ip] += 1
            self.dst_packets[pkt.dst_ip] += 1
            self.bytes_sent[pkt.src_ip] += pkt.length
            self.bytes_received[pkt.dst_ip] += pkt.length
        if pkt.transport in ("TCP", "UDP"):
            self.ports[(pkt.transport, service_port(pkt))] += 1
            self._update_flow(pkt)
        if pkt.transport in ("ICMP", "ICMPv6"):
            self.icmp[pkt.info.split(" (")[0]] += 1
        if pkt.transport == "TCP":
            self._count_tcp(pkt)
            if pkt.payload_len and service_port(pkt) in (21, 23):
                self.cleartext[service_port(pkt)] += 1
        if pkt.dns:
            self._add_dns(pkt)
        if pkt.http:
            self._add_http(pkt)
        if pkt.tls and pkt.tls["sni"]:
            self.sni[pkt.tls["sni"]] += 1

    def _count_tcp(self, pkt):
        f = pkt.flag_bits
        if f & SYN and not f & ACK:
            self.tcp["SYN"] += 1
            self._syn_targets[pkt.src_ip].add((pkt.dst_ip, pkt.dst_port))
        elif f & SYN and f & ACK:
            self.tcp["SYN-ACK"] += 1
        if f & FIN:
            self.tcp["FIN"] += 1
        if f & RST:
            self.tcp["RST"] += 1
        self.tcp["packets"] += 1

    def _update_flow(self, pkt):
        a, b = (pkt.src_ip, pkt.src_port), (pkt.dst_ip, pkt.dst_port)
        key = (pkt.transport,) + tuple(sorted([a, b]))
        flow = self.flows.get(key)
        if flow is None:
            flow = self.flows[key] = {"proto": pkt.transport, "a": a, "b": b, "packets": 0, "bytes": 0,
                                      "a_to_b": 0, "b_to_a": 0, "first": pkt.timestamp, "last": pkt.timestamp,
                                      "syn": False, "synack": False, "established": False, "fin": False,
                                      "rst": False, "apps": set()}
        flow["packets"] += 1
        flow["bytes"] += pkt.length
        flow["a_to_b" if a == flow["a"] else "b_to_a"] += 1
        flow["last"] = max(flow["last"], pkt.timestamp)
        if pkt.app:
            flow["apps"].add(pkt.app)
        if pkt.transport == "TCP":
            f = pkt.flag_bits
            if f & SYN and not f & ACK:
                flow["syn"] = True
            elif f & SYN and f & ACK:
                flow["synack"] = True
            elif f & ACK and flow["synack"] and not f & (SYN | FIN | RST):
                flow["established"] = True
            flow["fin"] |= bool(f & FIN)
            flow["rst"] |= bool(f & RST)

    def _add_dns(self, pkt):
        d = pkt.dns
        for q in d["questions"]:
            if not d["is_response"]:
                self.dns_queries[f"{q['name']} ({q['type']})"] += 1
        if d["is_response"]:
            if d["rcode_name"] == "NXDOMAIN" and d["questions"]:
                self.nxdomain[d["questions"][0]["name"]] += 1
            for ans in d["answers"]:
                if ans["type"] in ("A", "AAAA", "CNAME"):
                    self.dns_resolved[ans["name"]].add(ans["data"])

    def _add_http(self, pkt):
        h = pkt.http
        if h["kind"] == "request":
            if len(self.http_requests) < 1000:
                self.http_requests.append({"client": pkt.src_ip, "server": pkt.dst, "method": h["method"],
                                           "host": h["host"], "path": h["path"]})
            if h["user_agent"]:
                self.user_agents[h["user_agent"]] += 1
            if h["has_auth_header"]:
                self._auth_requests.append(f"{pkt.src_ip} → {pkt.dst} ({h['host'] or 'unknown host'}{h['path']})")
        else:
            self.http_status[f"{h['status']} {h['reason']}".strip()] += 1

    # ------------------------------------------------------------ results
    @staticmethod
    def _tcp_state(f):
        if f["rst"]:
            return "RESET" if f["syn"] and not f["established"] else "ESTABLISHED, then RESET"
        if f["established"]:
            return "CLOSED (FIN)" if f["fin"] else "ESTABLISHED"
        if f["syn"] and f["synack"]:
            return "HANDSHAKE INCOMPLETE"
        if f["syn"]:
            return "SYN SENT (no reply)"
        return "MID-STREAM (handshake not captured)"

    def conversations(self, top=10):
        rows = []
        for f in self.flows.values():
            rows.append({"proto": f["proto"], "a": f"{f['a'][0]}:{f['a'][1]}", "b": f"{f['b'][0]}:{f['b'][1]}",
                         "packets": f["packets"], "bytes": f["bytes"], "a_to_b": f["a_to_b"], "b_to_a": f["b_to_a"],
                         "duration": round(f["last"] - f["first"], 6), "apps": sorted(f["apps"]),
                         "state": self._tcp_state(f) if f["proto"] == "TCP" else "-"})
        rows.sort(key=lambda r: (-r["bytes"], r["a"]))
        return rows[:top]

    def alerts(self):
        found = []
        for src, targets in sorted(self._syn_targets.items()):
            if len(targets) >= SCAN_THRESHOLD:
                found.append({"severity": "HIGH", "title": "Possible port scan",
                              "detail": f"{src} sent SYN probes to {len(targets)} different host/port targets."})
        for item in self._auth_requests:
            found.append({"severity": "HIGH", "title": "Credentials sent over unencrypted HTTP",
                          "detail": f"HTTP Authorization header seen: {item}. Anyone on the path can read it."})
        for port, name in ((23, "Telnet"), (21, "FTP")):
            if self.cleartext.get(port):
                found.append({"severity": "MEDIUM", "title": f"Cleartext protocol in use: {name}",
                              "detail": f"{self.cleartext[port]} data packets on TCP/{port}. Prefer SSH/SFTP."})
        if sum(self.nxdomain.values()) >= NXDOMAIN_THRESHOLD:
            found.append({"severity": "MEDIUM", "title": "Many failed DNS lookups",
                          "detail": f"{sum(self.nxdomain.values())} NXDOMAIN responses (possible malware/DGA or misconfiguration)."})
        if self.tcp["packets"] >= 10 and self.tcp["RST"] / self.tcp["packets"] > 0.2:
            found.append({"severity": "LOW", "title": "High TCP reset rate",
                          "detail": f"{self.tcp['RST']} of {self.tcp['packets']} TCP packets are RST."})
        if self.http_requests and not self._auth_requests:
            found.append({"severity": "LOW", "title": "Unencrypted HTTP traffic",
                          "detail": f"{len(self.http_requests)} plain HTTP request(s) observed; content is readable on the wire."})
        if self.malformed:
            found.append({"severity": "LOW", "title": "Malformed packets", "detail": f"{self.malformed} packet(s) could not be fully parsed."})
        order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        return sorted(found, key=lambda a: order[a["severity"]])

    def summary(self, top=10):
        duration = (self.last_ts - self.first_ts) if self.total_packets else 0.0
        talkers = Counter()
        for ip in set(self.bytes_sent) | set(self.bytes_received):
            talkers[ip] = self.bytes_sent[ip] + self.bytes_received[ip]
        return {
            "overview": {"packets": self.total_packets, "bytes": self.total_bytes,
                         "duration_s": round(duration, 6),
                         "avg_packet_size": round(self.total_bytes / self.total_packets, 1) if self.total_packets else 0,
                         "packets_per_s": round(self.total_packets / duration, 1) if duration else 0,
                         "conversations": len(self.flows)},
            "protocols": dict(self.protocols.most_common()),
            "top_sources": self.src_packets.most_common(top),
            "top_destinations": self.dst_packets.most_common(top),
            "top_talkers_by_bytes": talkers.most_common(top),
            "top_ports": [{"proto": p, "port": n, "service": SERVICES.get(n, "-"), "packets": c}
                          for (p, n), c in self.ports.most_common(top)],
            "conversations": self.conversations(top),
            "tcp": dict(self.tcp),
            "dns": {"top_queries": self.dns_queries.most_common(top),
                    "resolved": {k: sorted(v) for k, v in list(self.dns_resolved.items())[:top]},
                    "nxdomain": dict(self.nxdomain)},
            "http": {"requests": self.http_requests[:top], "status_codes": dict(self.http_status),
                     "user_agents": self.user_agents.most_common(5)},
            "tls_sni": self.sni.most_common(top),
            "icmp": dict(self.icmp),
            "alerts": self.alerts(),
        }
