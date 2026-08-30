"""
Diagnostics and Troubleshooting Module
Measures network response times (RTT, DNS latency), tracks packet loss / TCP retransmissions,
and performs path analysis (Traceroute) to locate routing loops and bottlenecks.
"""

from dataclasses import dataclass, field
import time
from typing import Dict, List, Optional, Tuple, Any
from scapy.all import IP, ICMP, sr1, conf
from ..core.decoder import DecodedPacket

@dataclass
class LatencyMeasurement:
    measurement_type: str
    target: str
    rtt_ms: float
    timestamp: float
    details: str = ""

@dataclass
class NetworkIssue:
    issue_type: str
    severity: str
    src: str
    dst: str
    timestamp: float
    description: str

class DiagnosticsEngine:
    """Monitors live traffic for latency, packet loss, retransmissions, and health issues."""

    def __init__(self, latency_threshold_ms: float = 150.0):
        self.latency_threshold_ms = latency_threshold_ms
        
        self._pending_tcp_syn: Dict[Tuple[str, int, str, int], float] = {}
        self._pending_dns: Dict[Tuple[str, int], Tuple[float, str]] = {}
        self._tcp_seq_seen: Dict[Tuple[str, int, str, int], Dict[int, Tuple[int, float]]] = {}
        
        self.latency_history: List[LatencyMeasurement] = []
        self.issues: List[NetworkIssue] = []
        self.max_history = 500
        
        self.tcp_rtt_sum = 0.0
        self.tcp_rtt_count = 0
        self.dns_rtt_sum = 0.0
        self.dns_rtt_count = 0
        self.total_retransmissions = 0
        self.total_resets = 0

    def update(self, packet: DecodedPacket):
        """Inspects packet for latency calculations and anomalies."""
        ts = packet.timestamp or time.time()
        
        if packet.protocol == "TCP":
            self._analyze_tcp(packet, ts)
        elif packet.protocol == "UDP" and packet.app_proto == "DNS":
            self._analyze_dns(packet, ts)
        elif packet.protocol == "ICMP":
            self._analyze_icmp(packet, ts)

    def _analyze_tcp(self, pkt: DecodedPacket, ts: float):
        if not pkt.src_ip or not pkt.dst_ip or not pkt.src_port or not pkt.dst_port:
            return

        flags = pkt.tcp_flags
        fwd_conn = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
        rev_conn = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port)

        # 1. TCP Handshake RTT Tracking (SYN -> SYN/ACK)
        if flags == ["SYN"]:
            self._pending_tcp_syn[fwd_conn] = ts
        elif "SYN" in flags and "ACK" in flags:
            if rev_conn in self._pending_tcp_syn:
                syn_time = self._pending_tcp_syn.pop(rev_conn)
                rtt_ms = (ts - syn_time) * 1000.0
                if 0.1 <= rtt_ms <= 10000:
                    meas = LatencyMeasurement(
                        measurement_type="TCP_HANDSHAKE",
                        target=f"{pkt.src_ip}:{pkt.src_port}",
                        rtt_ms=rtt_ms,
                        timestamp=ts,
                        details=f"SYN->SYN+ACK RTT with {pkt.src_ip}"
                    )
                    self._record_latency(meas)
                    self.tcp_rtt_sum += rtt_ms
                    self.tcp_rtt_count += 1
                    
                    if rtt_ms > self.latency_threshold_ms:
                        self._record_issue(NetworkIssue(
                            issue_type="HIGH_LATENCY",
                            severity="WARNING",
                            src=pkt.src_ip,
                            dst=pkt.dst_ip,
                            timestamp=ts,
                            description=f"High TCP Handshake Latency: {rtt_ms:.1f} ms"
                        ))

        # 2. TCP RST (Connection Reset)
        if "RST" in flags:
            self.total_resets += 1
            self._record_issue(NetworkIssue(
                issue_type="CONNECTION_RESET",
                severity="WARNING" if "ACK" in flags else "INFO",
                src=pkt.src_ip,
                dst=pkt.dst_ip,
                timestamp=ts,
                description=f"TCP Connection Reset [RST] sent by {pkt.src_ip}:{pkt.src_port}"
            ))

        # 3. TCP Retransmission Detection
        seq = pkt.tcp_seq
        payload_len = len(pkt.payload_bytes)
        if seq is not None and payload_len > 0:
            if fwd_conn not in self._tcp_seq_seen:
                self._tcp_seq_seen[fwd_conn] = {}
            
            conn_seqs = self._tcp_seq_seen[fwd_conn]
            if seq in conn_seqs:
                prev_len, prev_time = conn_seqs[seq]
                if prev_len == payload_len and (ts - prev_time) > 0.005:
                    self.total_retransmissions += 1
                    self._record_issue(NetworkIssue(
                        issue_type="RETRANSMISSION",
                        severity="WARNING",
                        src=pkt.src_ip,
                        dst=pkt.dst_ip,
                        timestamp=ts,
                        description=f"TCP Retransmission detected: Seq={seq}, Len={payload_len}, Delta={((ts-prev_time)*1000):.1f}ms"
                    ))
            
            if len(conn_seqs) > 200:
                conn_seqs.clear()
            conn_seqs[seq] = (payload_len, ts)

    def _analyze_dns(self, pkt: DecodedPacket, ts: float):
        info = pkt.app_info
        tx_id = info.get("id")
        if tx_id is None:
            return

        is_response = info.get("is_response", False)
        dns_key = (pkt.src_ip, tx_id)
        dns_resp_key = (pkt.dst_ip, tx_id)

        if not is_response:
            queries = info.get("queries", [])
            qname = queries[0]["name"] if queries else "DNS-Query"
            self._pending_dns[dns_key] = (ts, qname)
        else:
            if dns_resp_key in self._pending_dns:
                req_time, qname = self._pending_dns.pop(dns_resp_key)
                rtt_ms = (ts - req_time) * 1000.0
                if 0.1 <= rtt_ms <= 10000:
                    meas = LatencyMeasurement(
                        measurement_type="DNS_QUERY",
                        target=qname,
                        rtt_ms=rtt_ms,
                        timestamp=ts,
                        details=f"DNS Query '{qname}' RTT={rtt_ms:.1f}ms"
                    )
                    self._record_latency(meas)
                    self.dns_rtt_sum += rtt_ms
                    self.dns_rtt_count += 1

                    if rtt_ms > self.latency_threshold_ms:
                        self._record_issue(NetworkIssue(
                            issue_type="HIGH_LATENCY",
                            severity="WARNING",
                            src=pkt.src_ip,
                            dst=pkt.dst_ip,
                            timestamp=ts,
                            description=f"Slow DNS Response for '{qname}': {rtt_ms:.1f} ms"
                        ))

    def _analyze_icmp(self, pkt: DecodedPacket, ts: float):
        info = pkt.app_info
        t_name = info.get("type_name", "")
        if "Unreachable" in t_name:
            self._record_issue(NetworkIssue(
                issue_type="UNREACHABLE",
                severity="CRITICAL",
                src=pkt.src_ip,
                dst=pkt.dst_ip,
                timestamp=ts,
                description=f"ICMP Destination Unreachable (Code {info.get('code')}) from {pkt.src_ip}"
            ))

    def _record_latency(self, meas: LatencyMeasurement):
        if len(self.latency_history) >= self.max_history:
            self.latency_history.pop(0)
        self.latency_history.append(meas)

    def _record_issue(self, issue: NetworkIssue):
        if len(self.issues) >= self.max_history:
            self.issues.pop(0)
        self.issues.append(issue)

    def get_summary(self) -> Dict[str, Any]:
        """Returns diagnostic health summary."""
        avg_tcp_rtt = (self.tcp_rtt_sum / self.tcp_rtt_count) if self.tcp_rtt_count > 0 else 0.0
        avg_dns_rtt = (self.dns_rtt_sum / self.dns_rtt_count) if self.dns_rtt_count > 0 else 0.0

        return {
            "avg_tcp_rtt_ms": round(avg_tcp_rtt, 2),
            "tcp_handshakes_measured": self.tcp_rtt_count,
            "avg_dns_rtt_ms": round(avg_dns_rtt, 2),
            "dns_queries_measured": self.dns_rtt_count,
            "total_retransmissions": self.total_retransmissions,
            "total_resets": self.total_resets,
            "total_issues_logged": len(self.issues),
            "recent_issues": self.issues[-10:]
        }

    @staticmethod
    def run_path_traceroute(target: str, max_hops: int = 20, timeout: float = 1.5) -> List[Dict[str, Any]]:
        """Maps physical/logical routing path using Scapy ICMP TTL probes."""
        hops = []
        conf.verb = 0

        for ttl in range(1, max_hops + 1):
            pkt = IP(dst=target, ttl=ttl) / ICMP()
            t_start = time.time()
            reply = sr1(pkt, timeout=timeout, verbose=False)
            t_end = time.time()

            rtt_ms = (t_end - t_start) * 1000.0

            if reply is None:
                hops.append({
                    "hop": ttl,
                    "ip": "*",
                    "rtt_ms": None,
                    "status": "Request Timed Out"
                })
            else:
                hop_ip = reply.src
                hops.append({
                    "hop": ttl,
                    "ip": hop_ip,
                    "rtt_ms": round(rtt_ms, 2),
                    "status": "Reached Target" if hop_ip == target or reply.type == 0 else "Hop Responded"
                })
                if hop_ip == target or reply.type == 0:
                    break

        return hops
