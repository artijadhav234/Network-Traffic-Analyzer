# 🔍 Network Traffic Analyzer

A packet capture and analysis tool written in **pure Python (standard library only)**. It captures live network traffic or reads `.pcap` / `.pcapng` files, decodes **Ethernet, ARP, IPv4/IPv6, ICMP, TCP, UDP, DNS, HTTP and TLS**, and turns the raw packets into something you can understand: who is talking to whom, which services are used, and what looks suspicious.

> The packet dissectors are written from scratch with `struct`, so you can read exactly how each protocol is decoded. That makes this a good project for learning how networks work.

## Features

| Goal | What the tool does |
|---|---|
| **Capture network packets** | Live capture from any interface (Linux raw sockets; Scapy fallback on Windows/macOS), save to `.pcap`, or read existing `.pcap`/`.pcapng` files |
| **Analyze TCP, UDP, DNS, HTTP** | Flags, sequence numbers, ports, TCP handshake state; DNS queries, answers and NXDOMAIN; HTTP methods, hosts, paths, status codes, user agents; TLS server names (SNI) |
| **Identify source & destination IPs** | Top sources, destinations and talkers by volume, plus per-conversation (flow) statistics |
| **Understand packet communication** | `--explain` describes every packet in plain English; flows show whether a TCP connection was established, closed or reset |
| **Spot problems** | Port-scan detection, credentials sent over plain HTTP, Telnet/FTP use, many failed DNS lookups, high reset rates |

Also included: protocol filters (`--proto`, `--ip`, `--port`), JSON and CSV export, a built-in **demo capture** (no root needed), 33 unit tests and CI.

## Quick start

Requires **Python 3.8+**. No packages need installing.

```bash
git clone https://github.com/<artijadhav234>/network-traffic-analyzer.git
cd network-traffic-analyzer

python -m netanalyzer demo                  # full report on built-in demo traffic
python -m netanalyzer demo --packets --explain --port 80   # watch a TCP handshake + HTTP request, explained
```

Optionally install it as a command: `pip install .` then run `netanalyzer ...`.

### Analyze a capture file
```bash
python -m netanalyzer analyze samples/demo.pcap
python -m netanalyzer analyze mytraffic.pcapng --proto dns --packets
python -m netanalyzer analyze mytraffic.pcap --json report.json --csv packets.csv --quiet
```

### Capture live traffic (Linux, needs root)
```bash
sudo python -m netanalyzer capture -i eth0 -c 200 -w capture.pcap
sudo python -m netanalyzer capture -i wlan0 -t 30 --packets --explain --proto tcp
```
On Windows/macOS, either `pip install scapy` (plus [Npcap](https://npcap.com) on Windows) and run the same command, or capture with Wireshark/tcpdump and use `analyze` on the saved file.

> ⚠️ Only capture on networks you own or have permission to monitor. Capture files can contain sensitive data, which is why `*.pcap` is in `.gitignore`.

### All options
```
netanalyzer {capture,analyze,demo} [options]

filters:  --proto tcp|udp|dns|http|tls|icmp|arp|ipv4|ipv6   --ip ADDR   --port N
output:   --packets   --explain   --top N   --json FILE   --csv FILE   --quiet
capture:  -i INTERFACE   -c COUNT   -t SECONDS   -w FILE.pcap
```

## Sample output

```text
OVERVIEW
════════
  Packets: 80   Bytes: 6.5 KB   Duration: 0.614s   Avg size: 82.8 B   Rate: 130.3 pkt/s   Conversations: 30

PROTOCOL DISTRIBUTION
═════════════════════
  Protocol  Packets  Share
  ────────  ───────  ─────
  TCP       56       70.0%  ████████████████████████
  DNS       10       12.5%  ████
  HTTP      4        5.0%   ██
  TLS       4        5.0%   ██

CONVERSATIONS (flows)
═════════════════════
  Proto  Endpoint A           Endpoint B         Pkts  A→B  B→A  Bytes  State         App
  ─────  ───────────────────  ─────────────────  ────  ───  ───  ─────  ────────────  ────
  TCP    192.168.1.10:49153   142.250.77.14:443  7     4    3    1888   ESTABLISHED   TLS
  TCP    192.168.1.10:49152   93.184.216.34:80   9     5    4    689    CLOSED (FIN)  HTTP
  TCP    198.51.100.23:40022  192.168.1.10:22    3     2    1    162    RESET         -

SECURITY FINDINGS
═════════════════
  [HIGH] Possible port scan
         198.51.100.23 sent SYN probes to 21 different host/port targets.
  [HIGH] Credentials sent over unencrypted HTTP
         HTTP Authorization header seen: 192.168.1.10 → 192.168.1.50:8080 (intranet.local:8080/admin).
  [LOW] High TCP reset rate
         21 of 64 TCP packets are RST.
```

`--packets --explain` turns raw packets into a story:

```text
    5   0.000000  192.168.1.10:49152  → 93.184.216.34:80   TCP   54  49152 → 80 [SYN] Seq=1000 Ack=0 ...
       ↳ 192.168.1.10 asks to open a TCP connection to 93.184.216.34:80 (handshake step 1: SYN).
    6   0.020000  93.184.216.34:80    → 192.168.1.10:49152 TCP   54  80 → 49152 [SYN,ACK] Seq=5000 ...
       ↳ 93.184.216.34 accepts the connection request (handshake step 2: SYN-ACK).
    7   0.030000  192.168.1.10:49152  → 93.184.216.34:80   TCP   54  49152 → 80 [ACK] Seq=1001 ...
       ↳ 192.168.1.10 acknowledges data received from 93.184.216.34 (ACK; also handshake step 3 ...).
    8   0.040000  192.168.1.10:49152  → 93.184.216.34:80   HTTP 138  GET /index.html (Host: example.com)
       ↳ 192.168.1.10 sends an HTTP GET request for /index.html to example.com. This is unencrypted ...
```

## Understanding packet communication

Every packet is a set of nested envelopes. The analyzer opens them from the outside in:

```
┌ Ethernet ── MAC addresses (who on the local network)
│ ┌ IP ────── source & destination IP addresses (who on the internet), TTL
│ │ ┌ TCP/UDP ── source & destination ports (which program/service), flags
│ │ │ ┌ Application ── DNS / HTTP / TLS payload
```

**Source and destination:** the IP header carries both addresses. Ports tell you the service: a client uses a random high port (e.g. `49152`) and connects to a well-known server port (`80` HTTP, `443` HTTPS, `53` DNS).

**TCP three-way handshake**, which opens a reliable connection:
```
Client ──SYN──────────▶ Server     "can we talk?"
Client ◀─────SYN-ACK─── Server     "yes, ready"
Client ──ACK──────────▶ Server     "great, starting" → data flows → FIN / FIN-ACK to close
```
A `RST` means the connection was refused or aborted. Many SYNs to many ports with only RSTs coming back is what a **port scan** looks like, which is exactly what the analyzer flags.

**DNS** is usually one UDP exchange: `Query A example.com → Response example.com = 93.184.216.34`. An `NXDOMAIN` reply means "that name doesn't exist".

**HTTP vs HTTPS:** plain HTTP is fully readable on the wire (method, host, path, headers). For HTTPS only the TLS handshake is visible, including the server name (SNI); everything after is encrypted. The tool reports *that* an `Authorization` header was sent but never stores its value.

## How it works

```
 capture.py ─┐                       ┌─▶ analyzer.py ──▶ report.py (text / JSON / CSV)
 pcap_io.py ─┼─▶ raw bytes ─▶ parsers.py ─▶ Packet ─┤
 demo.py    ─┘                       └─▶ explain.py (plain English)
                                  filters.py ─▶ (proto / ip / port)
```

```
netanalyzer/
├── cli.py        command-line interface (capture / analyze / demo)
├── capture.py    live capture: AF_PACKET sockets (Linux) or Scapy fallback
├── pcap_io.py    pcap + pcapng reader, pcap writer
├── parsers.py    Ethernet/ARP/IP/ICMP/TCP/UDP/DNS/HTTP/TLS dissectors
├── analyzer.py   statistics, conversations, TCP state, security findings
├── explain.py    plain-English packet descriptions
├── filters.py    --proto / --ip / --port
├── report.py     text tables, JSON, CSV
├── synth.py      builds well-formed packets (demo + tests)
└── demo.py       realistic demo capture
tests/            33 unit tests (parsers, pcap/pcapng I/O, analyzer, CLI)
samples/demo.pcap demo capture (open it in Wireshark too)
```

### Use it as a library
```python
from netanalyzer.pcap_io import read_capture
from netanalyzer.parsers import parse_packet
from netanalyzer.analyzer import TrafficAnalyzer

analyzer = TrafficAnalyzer()
for i, (ts, data, linktype) in enumerate(read_capture("samples/demo.pcap"), 1):
    analyzer.add(parse_packet(data, linktype, ts, i))
print(analyzer.summary()["alerts"])
```

## Detection rules

| Finding | Trigger |
|---|---|
| Possible port scan | One source sends bare SYNs to ≥ 15 distinct host/port targets |
| Credentials over plain HTTP | HTTP request carrying an `Authorization` header |
| Cleartext protocol | Data packets on Telnet (23) or FTP (21) |
| Many failed DNS lookups | ≥ 10 `NXDOMAIN` responses |
| High TCP reset rate | > 20% of TCP packets are `RST` |
| Unencrypted HTTP / malformed packets | Informational |

## Tests
```bash
python -m unittest -v
```
Tests build packets with correct checksums, including truncated and hostile input (DNS compression loops, cut-off frames), and verify parsing, pcap/pcapng reading, flow analysis, alerts and the CLI.

## Limitations
- Live capture uses raw sockets and applies filters after capture (no BPF), so it suits learning and light monitoring rather than line-rate capture.
- No TCP stream reassembly: HTTP is parsed from the first segment of a message. No IP fragment reassembly. HTTPS/TLS content cannot be decrypted.
- Link types supported: Ethernet (incl. VLAN), Linux cooked (SLL), BSD loopback, raw IP.

## Roadmap
- TCP stream reassembly and HTTP body extraction
- GeoIP / reverse-DNS enrichment
- Live dashboard (curses or web) and BPF filtering
- DHCP, QUIC and SMB decoders

## License
MIT. For educational and authorized network-monitoring use only.
