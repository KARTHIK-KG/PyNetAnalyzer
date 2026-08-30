"""
Advanced Filtering Engine
Supports multi-criteria packet filtering, IP/port matching, protocol filtering,
and deep payload Regular Expression (RegEx) inspections.
"""

from dataclasses import dataclass
from typing import Optional, List, Set
import re
from ..core.decoder import DecodedPacket

@dataclass
class FilterCriteria:
    protocols: Optional[Set[str]] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    port: Optional[int] = None
    min_length: Optional[int] = None
    max_length: Optional[int] = None
    tcp_flags_required: Optional[List[str]] = None
    payload_regex: Optional[str] = None
    app_proto: Optional[str] = None


class PacketFilter:
    """Evaluates DecodedPacket instances against customized criteria and RegEx patterns."""

    def __init__(self, criteria: Optional[FilterCriteria] = None):
        self.criteria = criteria or FilterCriteria()
        self._compiled_regex: Optional[re.Pattern] = None

        if self.criteria.payload_regex:
            try:
                self._compiled_regex = re.compile(self.criteria.payload_regex, re.IGNORECASE | re.DOTALL)
            except re.error as e:
                print(f"[Filter Warning] Invalid RegEx '{self.criteria.payload_regex}': {e}")
                self._compiled_regex = None

    def matches(self, packet: DecodedPacket) -> bool:
        """Returns True if the packet satisfies all active filter conditions."""
        c = self.criteria

        if c.protocols:
            pkt_protos = {packet.protocol.upper()}
            if packet.app_proto:
                pkt_protos.add(packet.app_proto.upper())
            if not any(p.upper() in pkt_protos for p in c.protocols):
                return False

        if c.app_proto:
            if not packet.app_proto or packet.app_proto.upper() != c.app_proto.upper():
                return False

        if c.ip:
            if packet.src_ip != c.ip and packet.dst_ip != c.ip:
                return False

        if c.src_ip and packet.src_ip != c.src_ip:
            return False
        if c.dst_ip and packet.dst_ip != c.dst_ip:
            return False

        if c.port:
            if packet.src_port != c.port and packet.dst_port != c.port:
                return False

        if c.src_port and packet.src_port != c.src_port:
            return False
        if c.dst_port and packet.dst_port != c.dst_port:
            return False

        if c.min_length and packet.length < c.min_length:
            return False
        if c.max_length and packet.length > c.max_length:
            return False

        if c.tcp_flags_required:
            for flag in c.tcp_flags_required:
                if flag.upper() not in [f.upper() for f in packet.tcp_flags]:
                    return False

        if self._compiled_regex:
            text_to_search = f"{packet.summary} {packet.payload_text}"
            if not self._compiled_regex.search(text_to_search):
                if packet.payload_bytes:
                    raw_str = packet.payload_bytes.decode("latin-1", errors="ignore")
                    if not self._compiled_regex.search(raw_str):
                        return False
                else:
                    return False

        return True
