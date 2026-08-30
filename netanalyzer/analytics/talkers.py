"""
Top Talkers Identification Module
Pinpoints hosts, conversation pairs, and applications consuming the highest bandwidth.
"""

from collections import defaultdict
from typing import Dict, List, Any
from ..core.decoder import DecodedPacket

class HostStats:
    def __init__(self, ip: str):
        self.ip = ip
        self.bytes_sent = 0
        self.bytes_recv = 0
        self.packets_sent = 0
        self.packets_recv = 0
        self.hostnames: set = set()
        self.protocols: set = set()
        self.peers: set = set()

    @property
    def total_bytes(self) -> int:
        return self.bytes_sent + self.bytes_recv

    @property
    def total_packets(self) -> int:
        return self.packets_sent + self.packets_recv


class ConversationStats:
    def __init__(self, key: str, host_a: str, host_b: str):
        self.key = key
        self.host_a = host_a
        self.host_b = host_b
        self.bytes_a_to_b = 0
        self.bytes_b_to_a = 0
        self.packets_a_to_b = 0
        self.packets_b_to_a = 0
        self.protocols: set = set()

    @property
    def total_bytes(self) -> int:
        return self.bytes_a_to_b + self.bytes_b_to_a

    @property
    def total_packets(self) -> int:
        return self.packets_a_to_b + self.packets_b_to_a


class TopTalkers:
    """Aggregates and sorts traffic by IP addresses and Host Pairs."""

    def __init__(self):
        self.hosts: Dict[str, HostStats] = defaultdict(lambda: None)
        self.conversations: Dict[str, ConversationStats] = defaultdict(lambda: None)
        self.dns_cache: Dict[str, str] = {}
        self.total_tracked_bytes = 0

    def update(self, packet: DecodedPacket):
        """Updates host and conversation statistics with a decoded packet."""
        src_ip = packet.src_ip
        dst_ip = packet.dst_ip
        length = packet.length
        proto = packet.app_proto or packet.protocol

        if not src_ip or not dst_ip:
            return

        self.total_tracked_bytes += length

        if packet.app_proto == "DNS" and "answers" in packet.app_info:
            for ans in packet.app_info["answers"]:
                if ans.get("type") in ("A", "AAAA") and ans.get("rdata"):
                    self.dns_cache[ans["rdata"]] = ans["name"].rstrip(".")
        elif packet.app_proto == "TLS" and "sni" in packet.app_info:
            if dst_ip:
                self.dns_cache[dst_ip] = packet.app_info["sni"]

        if src_ip not in self.hosts or self.hosts[src_ip] is None:
            self.hosts[src_ip] = HostStats(src_ip)
        h_src = self.hosts[src_ip]
        h_src.bytes_sent += length
        h_src.packets_sent += 1
        h_src.protocols.add(proto)
        h_src.peers.add(dst_ip)
        if src_ip in self.dns_cache:
            h_src.hostnames.add(self.dns_cache[src_ip])

        if dst_ip not in self.hosts or self.hosts[dst_ip] is None:
            self.hosts[dst_ip] = HostStats(dst_ip)
        h_dst = self.hosts[dst_ip]
        h_dst.bytes_recv += length
        h_dst.packets_recv += 1
        h_dst.protocols.add(proto)
        h_dst.peers.add(src_ip)
        if dst_ip in self.dns_cache:
            h_dst.hostnames.add(self.dns_cache[dst_ip])

        conv_key = f"{src_ip}<->{dst_ip}" if src_ip < dst_ip else f"{dst_ip}<->{src_ip}"
        if conv_key not in self.conversations or self.conversations[conv_key] is None:
            host_a, host_b = (src_ip, dst_ip) if src_ip < dst_ip else (dst_ip, src_ip)
            self.conversations[conv_key] = ConversationStats(conv_key, host_a, host_b)
        
        c = self.conversations[conv_key]
        c.protocols.add(proto)
        if src_ip == c.host_a:
            c.bytes_a_to_b += length
            c.packets_a_to_b += 1
        else:
            c.bytes_b_to_a += length
            c.packets_b_to_a += 1

    def get_top_hosts(self, top_n: int = 10) -> List[Dict[str, Any]]:
        """Returns the highest bandwidth consuming hosts."""
        sorted_hosts = sorted(
            [h for h in self.hosts.values() if h is not None],
            key=lambda h: h.total_bytes,
            reverse=True
        )

        results = []
        for h in sorted_hosts[:top_n]:
            pct = (h.total_bytes / self.total_tracked_bytes * 100.0) if self.total_tracked_bytes > 0 else 0.0
            hostname = list(h.hostnames)[0] if h.hostnames else self.dns_cache.get(h.ip, "-")
            results.append({
                "ip": h.ip,
                "hostname": hostname,
                "total_bytes": h.total_bytes,
                "sent_bytes": h.bytes_sent,
                "recv_bytes": h.bytes_recv,
                "total_packets": h.total_packets,
                "percentage": pct,
                "peer_count": len(h.peers),
                "protocols": list(h.protocols)
            })
        return results

    def get_top_conversations(self, top_n: int = 10) -> List[Dict[str, Any]]:
        """Returns top communicating host pairs."""
        sorted_convs = sorted(
            [c for c in self.conversations.values() if c is not None],
            key=lambda c: c.total_bytes,
            reverse=True
        )

        results = []
        for c in sorted_convs[:top_n]:
            pct = (c.total_bytes / self.total_tracked_bytes * 100.0) if self.total_tracked_bytes > 0 else 0.0
            name_a = self.dns_cache.get(c.host_a, c.host_a)
            name_b = self.dns_cache.get(c.host_b, c.host_b)
            results.append({
                "host_a": c.host_a,
                "host_b": c.host_b,
                "name_a": name_a,
                "name_b": name_b,
                "total_bytes": c.total_bytes,
                "bytes_a_to_b": c.bytes_a_to_b,
                "bytes_b_to_a": c.bytes_b_to_a,
                "total_packets": c.total_packets,
                "percentage": pct,
                "protocols": list(c.protocols)
            })
        return results
