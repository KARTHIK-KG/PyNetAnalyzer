"""
Flow Technologies Integration (NetFlow / IPFIX / sFlow Style Engine)
Tracks 5-tuple network conversations, state lifecycles, and volume metrics across switches/endpoints.
"""

from dataclasses import dataclass, field
import time
from typing import Dict, List, Optional, Any, Tuple
from ..core.decoder import DecodedPacket

@dataclass
class FlowRecord:
    flow_id: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    
    start_time: float
    last_seen: float
    
    bytes_fwd: int = 0
    bytes_rev: int = 0
    packets_fwd: int = 0
    packets_rev: int = 0
    
    tcp_flags_fwd: List[str] = field(default_factory=list)
    tcp_flags_rev: List[str] = field(default_factory=list)
    app_proto: Optional[str] = None
    state: str = "ACTIVE"

    @property
    def total_bytes(self) -> int:
        return self.bytes_fwd + self.bytes_rev

    @property
    def total_packets(self) -> int:
        return self.packets_fwd + self.packets_rev

    @property
    def duration(self) -> float:
        return max(0.001, self.last_seen - self.start_time)

    @property
    def kbps(self) -> float:
        return (self.total_bytes * 8) / (self.duration * 1000.0)

    def to_dict(self) -> Dict[str, Any]:
        """Exports flow in standard NetFlow / IPFIX format dictionary."""
        return {
            "flow_id": self.flow_id,
            "ip_version": 4 if ":" not in self.src_ip else 6,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "app_proto": self.app_proto or "Unknown",
            "bytes_fwd": self.bytes_fwd,
            "bytes_rev": self.bytes_rev,
            "total_bytes": self.total_bytes,
            "packets_fwd": self.packets_fwd,
            "packets_rev": self.packets_rev,
            "total_packets": self.total_packets,
            "duration_sec": round(self.duration, 3),
            "kbps": round(self.kbps, 2),
            "state": self.state,
            "start_time": self.start_time,
            "last_seen": self.last_seen
        }


class FlowEngine:
    """Aggregates packets into standard bidirectional 5-tuple flow records."""

    def __init__(self, inactive_timeout: float = 15.0, active_timeout: float = 120.0):
        self.inactive_timeout = inactive_timeout
        self.active_timeout = active_timeout
        self.active_flows: Dict[str, FlowRecord] = {}
        self.expired_flows: List[FlowRecord] = []
        self.max_expired_history = 1000

    def _generate_flow_key(self, pkt: DecodedPacket) -> Tuple[str, bool]:
        """Returns canonical bidirectional key (flow_id, is_forward)"""
        proto = pkt.protocol or "IP"
        sip, dip = pkt.src_ip, pkt.dst_ip
        sp, dp = pkt.src_port or 0, pkt.dst_port or 0

        ep1 = (sip, sp)
        ep2 = (dip, dp)

        if ep1 <= ep2:
            return f"{proto}:{sip}:{sp}<->{dip}:{dp}", True
        else:
            return f"{proto}:{dip}:{dp}<->{sip}:{sp}", False

    def update(self, packet: DecodedPacket):
        """Updates flow table with new packet."""
        if not packet.src_ip or not packet.dst_ip:
            return

        flow_key, is_forward = self._generate_flow_key(packet)
        now = packet.timestamp or time.time()

        if flow_key not in self.active_flows:
            record = FlowRecord(
                flow_id=flow_key,
                src_ip=packet.src_ip if is_forward else packet.dst_ip,
                src_port=packet.src_port if is_forward else packet.dst_port or 0,
                dst_ip=packet.dst_ip if is_forward else packet.src_ip,
                dst_port=packet.dst_port if is_forward else packet.src_port or 0,
                protocol=packet.protocol,
                start_time=now,
                last_seen=now,
                app_proto=packet.app_proto
            )
            self.active_flows[flow_key] = record

        record = self.active_flows[flow_key]
        record.last_seen = now
        if packet.app_proto and not record.app_proto:
            record.app_proto = packet.app_proto

        if is_forward:
            record.bytes_fwd += packet.length
            record.packets_fwd += 1
            for flag in packet.tcp_flags:
                if flag not in record.tcp_flags_fwd:
                    record.tcp_flags_fwd.append(flag)
        else:
            record.bytes_rev += packet.length
            record.packets_rev += 1
            for flag in packet.tcp_flags:
                if flag not in record.tcp_flags_rev:
                    record.tcp_flags_rev.append(flag)

        if "FIN" in packet.tcp_flags or "RST" in packet.tcp_flags:
            record.state = "CLOSED"

        self._check_timeouts(now)

    def _check_timeouts(self, current_time: float):
        """Moves timed out or closed flows to expired list."""
        expired_keys = []
        for key, flow in self.active_flows.items():
            idle_time = current_time - flow.last_seen
            active_time = current_time - flow.start_time

            if flow.state == "CLOSED" and idle_time > 2.0:
                expired_keys.append(key)
            elif idle_time > self.inactive_timeout:
                flow.state = "TIMED_OUT"
                expired_keys.append(key)
            elif active_time > self.active_timeout:
                flow.state = "ACTIVE_MAX_EXCEEDED"
                expired_keys.append(key)

        for key in expired_keys:
            f = self.active_flows.pop(key)
            if len(self.expired_flows) >= self.max_expired_history:
                self.expired_flows.pop(0)
            self.expired_flows.append(f)

    def get_active_flows(self, top_n: int = 15) -> List[FlowRecord]:
        """Returns currently active flows sorted by bandwidth."""
        sorted_flows = sorted(self.active_flows.values(), key=lambda f: f.total_bytes, reverse=True)
        return sorted_flows[:top_n]

    def export_ipfix_records(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Returns JSON-serializable list of recent active & expired flow records."""
        all_flows = list(self.active_flows.values()) + list(self.expired_flows)
        sorted_all = sorted(all_flows, key=lambda f: f.last_seen, reverse=True)
        return [f.to_dict() for f in sorted_all[:limit]]
