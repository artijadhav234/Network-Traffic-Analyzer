"""Live packet capture.

* Linux: AF_PACKET raw socket (stdlib only, needs root).
* Windows / macOS: falls back to Scapy if installed (`pip install scapy`).
  Alternatively capture with Wireshark/tcpdump and analyze the file instead.
"""
import socket
import time
from typing import Callable, Optional

OnPacket = Callable[[float, bytes, int], None]


class CaptureError(RuntimeError):
    pass


def capture_live(on_packet: OnPacket, interface: Optional[str] = None, count: int = 0,
                 duration: Optional[float] = None) -> None:
    """Capture until `count` packets, `duration` seconds, or Ctrl+C (0/None = unlimited)."""
    if hasattr(socket, "AF_PACKET"):
        _capture_linux(on_packet, interface, count, duration)
    else:
        _capture_scapy(on_packet, interface, count, duration)


def _capture_linux(on_packet, interface, count, duration):
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))  # ETH_P_ALL
    except PermissionError:
        raise CaptureError("Packet capture needs root privileges. Re-run with sudo, "
                           "or analyze an existing .pcap file instead.")
    try:
        if interface:
            sock.bind((interface, 0))
    except OSError as exc:
        sock.close()
        raise CaptureError(f"Cannot use interface '{interface}': {exc}")
    sock.settimeout(1.0)
    deadline = time.time() + duration if duration else None
    seen = 0
    try:
        while not (deadline and time.time() >= deadline) and not (count and seen >= count):
            try:
                data, _addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            on_packet(time.time(), data, 1)
            seen += 1
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()


def _capture_scapy(on_packet, interface, count, duration):
    try:
        from scapy.all import raw, sniff  # type: ignore
    except ImportError:
        raise CaptureError("Live capture on this OS needs Scapy: pip install scapy "
                           "(and Npcap on Windows). Or capture with Wireshark and analyze the .pcap.")

    def handle(pkt):
        linktype = 0 if type(pkt).__name__ == "Loopback" else 1
        on_packet(float(pkt.time), bytes(raw(pkt)), linktype)

    try:
        sniff(iface=interface, prn=handle, store=False, count=count or 0, timeout=duration)
    except PermissionError:
        raise CaptureError("Packet capture needs administrator privileges.")
    except KeyboardInterrupt:
        pass
