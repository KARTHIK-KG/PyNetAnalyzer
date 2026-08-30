"""
Comprehensive Test Suite for PyNetAnalyzer
Validates decoding, filtering, flow engine, diagnostics, and talker analytics.
"""

import unittest
import time
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)
warnings.filterwarnings("ignore", module="scapy.*")
warnings.filterwarnings("ignore", module="cryptography.*")

from scapy.all import Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, DNSRR, ARP, Raw

from netanalyzer.core.decoder import ProtocolDecoder, DecodedPacket
from netanalyzer.analytics.bandwidth import BandwidthMonitor
from netanalyzer.analytics.talkers import TopTalkers
from netanalyzer.analytics.flow_engine import FlowEngine
from netanalyzer.analytics.diagnostics import DiagnosticsEngine, LatencyMeasurement, NetworkIssue
from netanalyzer.filters.filter_engine import PacketFilter, FilterCriteria

class TestPyNetAnalyzer(unittest.TestCase):

    def test_protocol_decoding_tcp_http(self):
        http_payload = b"GET /api/status HTTP/1.1\r\nHost: example.com\r\nUser-Agent: PyNetAnalyzer\r\n\r\n"
        raw = Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02") / \
              IP(src="192.168.1.50", dst="93.184.216.34") / \
              TCP(sport=54321, dport=80, flags="PA", seq=1000, ack=2000) / \
              Raw(load=http_payload)
        
        decoded = ProtocolDecoder.decode(raw)
        self.assertEqual(decoded.src_ip, "192.168.1.50")
        self.assertEqual(decoded.dst_ip, "93.184.216.34")
        self.assertEqual(decoded.src_port, 54321)
        self.assertEqual(decoded.dst_port, 80)
        self.assertEqual(decoded.protocol, "TCP")
        self.assertEqual(decoded.app_proto, "HTTP")
        self.assertIn("PSH", decoded.tcp_flags)
        self.assertIn("ACK", decoded.tcp_flags)
        self.assertIn("GET", decoded.summary)
        self.assertIn("example.com", decoded.summary)

    def test_protocol_decoding_dns(self):
        dns_query = Ether() / IP(src="192.168.1.50", dst="8.8.8.8") / \
                    UDP(sport=43210, dport=53) / \
                    DNS(id=0x1234, qr=0, qdcount=1, qd=DNSQR(qname="google.com"))
        
        decoded = ProtocolDecoder.decode(dns_query)
        self.assertEqual(decoded.protocol, "UDP")
        self.assertEqual(decoded.app_proto, "DNS")
        self.assertEqual(decoded.app_info["id"], 0x1234)
        self.assertFalse(decoded.app_info["is_response"])
        self.assertEqual(decoded.app_info["queries"][0]["name"], "google.com.")

    def test_bandwidth_monitor(self):
        bw = BandwidthMonitor(history_seconds=10)
        pkt1 = DecodedPacket(raw_packet=None, timestamp=time.time(), time_str="12:00:00", length=1000, protocol="TCP", app_proto="HTTP")
        pkt2 = DecodedPacket(raw_packet=None, timestamp=time.time(), time_str="12:00:00", length=2000, protocol="UDP", app_proto="DNS")
        
        bw.update(pkt1)
        bw.update(pkt2)
        
        rates = bw.get_current_rates()
        self.assertEqual(rates["total_bytes"], 3000)
        self.assertEqual(rates["total_packets"], 2)
        
        dist = bw.get_protocol_distribution()
        protos = [p[0] for p in dist]
        self.assertIn("HTTP", protos)
        self.assertIn("DNS", protos)

    def test_top_talkers(self):
        talkers = TopTalkers()
        pkt1 = DecodedPacket(raw_packet=None, timestamp=time.time(), time_str="", length=5000, src_ip="192.168.1.10", dst_ip="1.1.1.1", protocol="UDP")
        pkt2 = DecodedPacket(raw_packet=None, timestamp=time.time(), time_str="", length=1000, src_ip="192.168.1.20", dst_ip="1.1.1.1", protocol="UDP")
        
        talkers.update(pkt1)
        talkers.update(pkt2)
        
        top_hosts = talkers.get_top_hosts(top_n=3)
        self.assertEqual(top_hosts[0]["ip"], "1.1.1.1")
        self.assertEqual(top_hosts[0]["total_bytes"], 6000)
        self.assertEqual(top_hosts[0]["recv_bytes"], 6000)
        self.assertEqual(top_hosts[1]["ip"], "192.168.1.10")
        self.assertEqual(top_hosts[1]["total_bytes"], 5000)
        self.assertEqual(top_hosts[1]["sent_bytes"], 5000)

    def test_flow_engine(self):
        engine = FlowEngine()
        t = time.time()
        
        fwd_pkt = DecodedPacket(raw_packet=None, timestamp=t, time_str="", length=200, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=5000, dst_port=80, protocol="TCP", tcp_flags=["SYN"])
        rev_pkt = DecodedPacket(raw_packet=None, timestamp=t+0.05, time_str="", length=200, src_ip="10.0.0.2", dst_ip="10.0.0.1", src_port=80, dst_port=5000, protocol="TCP", tcp_flags=["SYN", "ACK"])
        
        engine.update(fwd_pkt)
        engine.update(rev_pkt)
        
        active = engine.get_active_flows()
        self.assertEqual(len(active), 1)
        f = active[0]
        self.assertEqual(f.total_bytes, 400)
        self.assertEqual(f.total_packets, 2)
        self.assertEqual(f.packets_fwd, 1)
        self.assertEqual(f.packets_rev, 1)
        self.assertIn("SYN", f.tcp_flags_fwd)
        self.assertIn("SYN", f.tcp_flags_rev)

    def test_diagnostics_tcp_rtt_and_retransmissions(self):
        diag = DiagnosticsEngine()
        t = time.time()
        
        # 1. SYN -> SYN/ACK RTT
        syn = DecodedPacket(raw_packet=None, timestamp=t, time_str="", length=60, src_ip="192.168.1.10", dst_ip="1.1.1.1", src_port=4000, dst_port=80, protocol="TCP", tcp_flags=["SYN"])
        syn_ack = DecodedPacket(raw_packet=None, timestamp=t+0.045, time_str="", length=60, src_ip="1.1.1.1", dst_ip="192.168.1.10", src_port=80, dst_port=4000, protocol="TCP", tcp_flags=["SYN", "ACK"])
        
        diag.update(syn)
        diag.update(syn_ack)
        
        summary = diag.get_summary()
        self.assertEqual(summary["tcp_handshakes_measured"], 1)
        self.assertAlmostEqual(summary["avg_tcp_rtt_ms"], 45.0, delta=1.0)

        # 2. Retransmission
        data_p1 = DecodedPacket(raw_packet=None, timestamp=t+0.1, time_str="", length=500, src_ip="192.168.1.10", dst_ip="1.1.1.1", src_port=4000, dst_port=80, protocol="TCP", tcp_seq=12345, payload_bytes=b"X"*400, tcp_flags=["ACK"])
        data_p2 = DecodedPacket(raw_packet=None, timestamp=t+0.3, time_str="", length=500, src_ip="192.168.1.10", dst_ip="1.1.1.1", src_port=4000, dst_port=80, protocol="TCP", tcp_seq=12345, payload_bytes=b"X"*400, tcp_flags=["ACK"])
        
        diag.update(data_p1)
        diag.update(data_p2)
        
        summary2 = diag.get_summary()
        self.assertEqual(summary2["total_retransmissions"], 1)

    def test_packet_filter_regex(self):
        criteria = FilterCriteria(payload_regex=r"password\s*=\s*\w+", protocols={"TCP"})
        pkt_filter = PacketFilter(criteria)
        
        matching_pkt = DecodedPacket(
            raw_packet=None, timestamp=time.time(), time_str="", length=100,
            protocol="TCP", payload_text="POST /login HTTP/1.1\r\npassword=Secret123"
        )
        non_matching_pkt = DecodedPacket(
            raw_packet=None, timestamp=time.time(), time_str="", length=100,
            protocol="TCP", payload_text="GET /index.html HTTP/1.1"
        )
        
        self.assertTrue(pkt_filter.matches(matching_pkt))
        self.assertFalse(pkt_filter.matches(non_matching_pkt))


if __name__ == "__main__":
    unittest.main()
