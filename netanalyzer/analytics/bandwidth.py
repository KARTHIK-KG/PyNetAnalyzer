"""
Bandwidth and Traffic Monitoring Module
Tracks real-time throughput, packets per second (PPS), historical windows,
and protocol breakdown metrics.
"""

import time
from collections import deque, defaultdict
from typing import Dict, List, Tuple
from ..core.decoder import DecodedPacket

class BandwidthMonitor:
    """Calculates and maintains sliding window traffic statistics."""

    def __init__(self, history_seconds: int = 60):
        self.history_seconds = history_seconds
        
        self.total_bytes = 0
        self.total_packets = 0
        self.start_time = time.time()
        
        self.buckets: Dict[int, Dict[str, int]] = defaultdict(lambda: {"bytes": 0, "packets": 0})
        self.protocol_bytes: Dict[str, int] = defaultdict(int)
        self.protocol_packets: Dict[str, int] = defaultdict(int)
        
        self.rate_history: deque = deque(maxlen=history_seconds)
        self.last_evaluated_sec = int(time.time())

    def update(self, packet: DecodedPacket):
        """Processes a single decoded packet into the bandwidth monitor."""
        now_sec = int(packet.timestamp or time.time())
        length = packet.length

        self.total_bytes += length
        self.total_packets += 1

        proto = packet.app_proto or packet.protocol or "OTHER"
        self.protocol_bytes[proto] += length
        self.protocol_packets[proto] += 1

        self.buckets[now_sec]["bytes"] += length
        self.buckets[now_sec]["packets"] += 1

        self._prune(now_sec)

    def _prune(self, current_sec: int):
        cutoff = current_sec - self.history_seconds - 5
        old_keys = [k for k in self.buckets.keys() if k < cutoff]
        for k in old_keys:
            del self.buckets[k]

    def get_current_rates(self) -> Dict[str, float]:
        """Returns current 1-second and 5-second moving average rates."""
        now_sec = int(time.time())
        self._prune(now_sec)

        b_last_sec = self.buckets.get(now_sec - 1, {"bytes": 0, "packets": 0})
        b_curr_sec = self.buckets.get(now_sec, {"bytes": 0, "packets": 0})
        
        bytes_1s = max(b_last_sec["bytes"], b_curr_sec["bytes"])
        pkts_1s = max(b_last_sec["packets"], b_curr_sec["packets"])

        recent_bytes = sum(self.buckets[sec]["bytes"] for sec in range(now_sec - 5, now_sec))
        recent_pkts = sum(self.buckets[sec]["packets"] for sec in range(now_sec - 5, now_sec))
        bytes_5s_avg = recent_bytes / 5.0
        pkts_5s_avg = recent_pkts / 5.0

        bps_current = bytes_1s * 8
        self.rate_history.append(bps_current / 1000.0)

        return {
            "bytes_per_sec": float(bytes_1s),
            "kbps": float(bytes_1s * 8 / 1000.0),
            "mbps": float(bytes_1s * 8 / 1_000_000.0),
            "pps": float(pkts_1s),
            "avg_kbps_5s": float(bytes_5s_avg * 8 / 1000.0),
            "avg_pps_5s": float(pkts_5s_avg),
            "total_bytes": self.total_bytes,
            "total_packets": self.total_packets,
            "uptime_sec": max(1, time.time() - self.start_time)
        }

    def get_protocol_distribution(self, top_n: int = 6) -> List[Tuple[str, int, float, int]]:
        """Returns list of (protocol, total_bytes, percentage, packet_count) sorted by volume."""
        if self.total_bytes == 0:
            return []
        
        sorted_protos = sorted(self.protocol_bytes.items(), key=lambda x: x[1], reverse=True)
        results = []
        for proto, p_bytes in sorted_protos[:top_n]:
            pct = (p_bytes / self.total_bytes) * 100.0
            p_pkts = self.protocol_packets[proto]
            results.append((proto, p_bytes, pct, p_pkts))
        return results

    def get_sparkline_data(self, length: int = 30) -> List[float]:
        """Returns recent Kbps rate samples for sparkline plotting."""
        vals = list(self.rate_history)
        if not vals:
            return [0.0] * length
        if len(vals) < length:
            return [0.0] * (length - len(vals)) + vals
        return vals[-length:]
