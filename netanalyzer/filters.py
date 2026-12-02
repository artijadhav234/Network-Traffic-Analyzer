"""Simple display filters: protocol, IP address and port (all conditions are ANDed)."""
from .parsers import Packet


class Filter:
    def __init__(self, proto=None, ip=None, port=None):
        self.proto = proto.lower() if proto else None
        self.ip = ip
        self.port = port

    @classmethod
    def from_args(cls, args):
        return cls(getattr(args, "proto", None), getattr(args, "ip", None), getattr(args, "port", None))

    def matches(self, pkt: Packet) -> bool:
        if self.proto and self.proto not in {pkt.protocol.lower(), pkt.transport.lower(), pkt.app.lower(), pkt.l3.lower()}:
            return False
        if self.ip and self.ip not in (pkt.src_ip, pkt.dst_ip):
            return False
        if self.port and self.port not in (pkt.src_port, pkt.dst_port):
            return False
        return True
