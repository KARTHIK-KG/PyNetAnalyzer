"""
Protocol Decoder Module
Translates raw binary data and Scapy packet structures into rich, human-readable Python objects.
Supports: Ethernet, ARP, IPv4, IPv6, ICMP, TCP (with detailed flags), UDP, DNS, HTTP, and TLS SNI.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Any
import re
from scapy.all import Packet, Raw, IP, IPv6, TCP, UDP, ICMP, ARP, Ether, DNS, DNSQR, DNSRR

@dataclass
class DecodedPacket:
    raw_packet: Packet
    timestamp: float
    time_str: str
    length: int
    
    # Layer 2
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    eth_type: Optional[str] = None
    
    # Layer 3
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    ip_version: Optional[int] = None
    ttl: Optional[int] = None
    ip_proto: Optional[str] = None
    
    # Layer 4
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str = "OTHER"
    
    # TCP Details
    tcp_seq: Optional[int] = None
    tcp_ack: Optional[int] = None
    tcp_flags: List[str] = field(default_factory=list)
    tcp_flags_str: str = ""
    tcp_window: Optional[int] = None
    
    # Application Layer
    app_proto: Optional[str] = None
    app_info: Dict[str, Any] = field(default_factory=dict)
    summary: str = ""
    payload_text: str = ""
    payload_hex: str = ""
    payload_bytes: bytes = b""

    # Flow ID helper
    @property
    def flow_key(self) -> str:
        """Returns 5-tuple flow key string: proto:ip1:port1<->ip2:port2"""
        if not self.src_ip or not self.dst_ip:
            return f"L2:{self.src_mac}<->{self.dst_mac}"
        
        proto = self.protocol or "IP"
        sp = self.src_port or 0
        dp = self.dst_port or 0
        
        ep1 = f"{self.src_ip}:{sp}"
        ep2 = f"{self.dst_ip}:{dp}"
        if ep1 > ep2:
            ep1, ep2 = ep2, ep1
        return f"{proto}:{ep1}<->{ep2}"

    @property
    def directional_key(self) -> str:
        """Returns directed 5-tuple: (proto, src_ip, src_port, dst_ip, dst_port)"""
        proto = self.protocol or "IP"
        sp = self.src_port or 0
        dp = self.dst_port or 0
        return f"{proto}:{self.src_ip}:{sp}->{self.dst_ip}:{dp}"


class ProtocolDecoder:
    """Decodes Scapy packets into structured DecodedPacket instances."""

    HTTP_METHODS = {b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS", b"PATCH", b"CONNECT", b"TRACE"}

    DNS_TYPE_MAP = {
        1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT", 2: "NS", 
        12: "PTR", 6: "SOA", 33: "SRV", 257: "CAA", 41: "OPT", 255: "ANY"
    }

    PORT_SERVICE_MAP = {
        53: "DNS",
        80: "HTTP",
        443: "HTTPS/TLS",
        8080: "HTTP-ALT",
        8443: "HTTPS-ALT",
        22: "SSH",
        21: "FTP",
        23: "TELNET",
        25: "SMTP",
        110: "POP3",
        143: "IMAP",
        993: "IMAPS",
        995: "POP3S",
        67: "DHCP-Server",
        68: "DHCP-Client",
        123: "NTP",
        161: "SNMP",
        162: "SNMP-Trap",
        1900: "SSDP",
        5353: "mDNS",
        3389: "RDP",
        3306: "MySQL",
        5432: "PostgreSQL",
        27017: "MongoDB",
        6379: "Redis"
    }

    @classmethod
    def decode(cls, packet: Packet) -> DecodedPacket:
        ts = float(packet.time)
        dt = datetime.fromtimestamp(ts)
        time_str = dt.strftime("%H:%M:%S.%f")[:-3]
        length = len(packet)

        decoded = DecodedPacket(
            raw_packet=packet,
            timestamp=ts,
            time_str=time_str,
            length=length
        )

        # Layer 2 - Ethernet
        if packet.haslayer(Ether):
            decoded.src_mac = packet[Ether].src
            decoded.dst_mac = packet[Ether].dst
            decoded.eth_type = hex(packet[Ether].type)

        # Layer 2.5 - ARP
        if packet.haslayer(ARP):
            arp = packet[ARP]
            decoded.protocol = "ARP"
            decoded.src_ip = arp.psrc
            decoded.dst_ip = arp.pdst
            op_str = "Request" if arp.op == 1 else ("Reply" if arp.op == 2 else f"Op:{arp.op}")
            decoded.app_proto = "ARP"
            decoded.app_info = {
                "op": op_str,
                "hwsrc": arp.hwsrc,
                "hwdst": arp.hwdst,
                "psrc": arp.psrc,
                "pdst": arp.pdst
            }
            if arp.op == 1:
                decoded.summary = f"ARP Who has {arp.pdst}? Tell {arp.psrc}"
            else:
                decoded.summary = f"ARP {arp.psrc} is at {arp.hwsrc}"
            return decoded

        # Layer 3 - IPv4 / IPv6
        if packet.haslayer(IP):
            ip = packet[IP]
            decoded.ip_version = 4
            decoded.src_ip = ip.src
            decoded.dst_ip = ip.dst
            decoded.ttl = ip.ttl
            decoded.ip_proto = ip.proto
        elif packet.haslayer(IPv6):
            ip6 = packet[IPv6]
            decoded.ip_version = 6
            decoded.src_ip = ip6.src
            decoded.dst_ip = ip6.dst
            decoded.ttl = ip6.hlim

        # Layer 4 - ICMP
        if packet.haslayer(ICMP):
            icmp = packet[ICMP]
            decoded.protocol = "ICMP"
            type_names = {0: "Echo Reply", 3: "Dest Unreachable", 8: "Echo Request", 11: "Time Exceeded"}
            t_name = type_names.get(icmp.type, f"Type {icmp.type}")
            decoded.app_proto = "ICMP"
            decoded.app_info = {
                "type": icmp.type,
                "code": icmp.code,
                "type_name": t_name,
                "seq": getattr(icmp, "seq", None),
                "id": getattr(icmp, "id", None)
            }
            decoded.summary = f"ICMP {t_name} (code={icmp.code}, id={getattr(icmp, 'id', '-')}, seq={getattr(icmp, 'seq', '-')})"
            return decoded

        # Extract Raw Payload if present
        payload_bytes = b""
        if packet.haslayer(Raw):
            payload_bytes = bytes(packet[Raw].load)
            decoded.payload_bytes = payload_bytes
            decoded.payload_hex = payload_bytes[:64].hex(" ")
            try:
                decoded.payload_text = payload_bytes[:256].decode("utf-8", errors="replace")
            except Exception:
                decoded.payload_text = ""

        # Layer 4 - TCP
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            decoded.protocol = "TCP"
            decoded.src_port = tcp.sport
            decoded.dst_port = tcp.dport
            decoded.tcp_seq = tcp.seq
            decoded.tcp_ack = tcp.ack
            decoded.tcp_window = tcp.window

            flags = []
            flag_val = int(tcp.flags)
            if flag_val & 0x01: flags.append("FIN")
            if flag_val & 0x02: flags.append("SYN")
            if flag_val & 0x04: flags.append("RST")
            if flag_val & 0x08: flags.append("PSH")
            if flag_val & 0x10: flags.append("ACK")
            if flag_val & 0x20: flags.append("URG")
            if flag_val & 0x40: flags.append("ECE")
            if flag_val & 0x80: flags.append("CWR")
            decoded.tcp_flags = flags
            decoded.tcp_flags_str = "[" + ",".join(flags) + "]"

            # Check Application Layer on TCP
            cls._decode_tcp_app_layer(decoded, payload_bytes)
            return decoded

        # Layer 4 - UDP
        if packet.haslayer(UDP):
            udp = packet[UDP]
            decoded.protocol = "UDP"
            decoded.src_port = udp.sport
            decoded.dst_port = udp.dport

            # Check Application Layer on UDP
            cls._decode_udp_app_layer(decoded, packet, payload_bytes)
            return decoded

        # Fallback for other protocols
        if not decoded.summary:
            decoded.summary = f"{decoded.src_ip or decoded.src_mac} -> {decoded.dst_ip or decoded.dst_mac} Length={length}"

        return decoded

    @classmethod
    def _decode_tcp_app_layer(cls, decoded: DecodedPacket, payload: bytes):
        sp = decoded.src_port
        dp = decoded.dst_port

        # 1. HTTP Detection
        if payload:
            first_line = payload.split(b"\r\n", 1)[0]
            tokens = first_line.split(b" ")
            if tokens and tokens[0] in cls.HTTP_METHODS and len(tokens) >= 2:
                method = tokens[0].decode("latin-1")
                uri = tokens[1].decode("latin-1")
                host = ""
                host_match = re.search(rb"(?i)\r\nHost:\s*([^\r\n]+)", payload)
                if host_match:
                    host = host_match.group(1).decode("latin-1")
                
                decoded.app_proto = "HTTP"
                decoded.app_info = {
                    "type": "request",
                    "method": method,
                    "uri": uri,
                    "host": host
                }
                decoded.summary = f"HTTP {method} {host}{uri}"
                return
            elif tokens and tokens[0].startswith(b"HTTP/"):
                status_code = tokens[1].decode("latin-1") if len(tokens) > 1 else ""
                reason = tokens[2].decode("latin-1") if len(tokens) > 2 else ""
                decoded.app_proto = "HTTP"
                decoded.app_info = {
                    "type": "response",
                    "status_code": status_code,
                    "reason": reason
                }
                decoded.summary = f"HTTP Response {status_code} {reason}"
                return

        # 2. TLS ClientHello SNI Extraction
        if payload and (sp == 443 or dp == 443 or sp == 8443 or dp == 8443):
            sni = cls._extract_tls_sni(payload)
            if sni:
                decoded.app_proto = "TLS"
                decoded.app_info = {"sni": sni, "type": "ClientHello"}
                decoded.summary = f"TLS ClientHello SNI={sni}"
                return

        # 3. Known Port mapping
        known_service = cls.PORT_SERVICE_MAP.get(dp) or cls.PORT_SERVICE_MAP.get(sp)
        if known_service:
            decoded.app_proto = known_service

        flag_summary = decoded.tcp_flags_str
        payload_len = len(payload)
        summary_extra = f" Len={payload_len}" if payload_len > 0 else ""
        decoded.summary = f"TCP {sp} -> {dp} {flag_summary} Seq={decoded.tcp_seq} Ack={decoded.tcp_ack}{summary_extra}"

    @classmethod
    def _decode_udp_app_layer(cls, decoded: DecodedPacket, packet: Packet, payload: bytes):
        sp = decoded.src_port
        dp = decoded.dst_port

        # 1. DNS Detection
        if packet.haslayer(DNS):
            dns = packet[DNS]
            decoded.app_proto = "DNS"
            is_response = bool(dns.qr == 1)
            queries = []
            answers = []

            # Parse Queries
            if dns.qdcount and dns.qdcount > 0:
                try:
                    qd_list = dns.qd if isinstance(dns.qd, list) else [dns.qd]
                    for q in qd_list:
                        qname = q.qname.decode("utf-8", errors="replace") if hasattr(q, "qname") else ""
                        qtype_num = getattr(q, "qtype", 1)
                        qtype_name = cls.DNS_TYPE_MAP.get(qtype_num, str(qtype_num))
                        queries.append({"name": qname, "type": qtype_name})
                except Exception:
                    pass

            # Parse Answers
            if is_response and dns.ancount and dns.ancount > 0:
                try:
                    an_list = dns.an if isinstance(dns.an, list) else [dns.an]
                    for an in an_list:
                        rname = an.rrname.decode("utf-8", errors="replace") if hasattr(an, "rrname") else ""
                        rtype_num = getattr(an, "type", 1)
                        rtype_name = cls.DNS_TYPE_MAP.get(rtype_num, str(rtype_num))
                        rdata = str(getattr(an, "rdata", ""))
                        ttl = getattr(an, "ttl", 0)
                        answers.append({"name": rname, "type": rtype_name, "rdata": rdata, "ttl": ttl})
                except Exception:
                    pass

            decoded.app_info = {
                "id": dns.id,
                "is_response": is_response,
                "rcode": dns.rcode,
                "queries": queries,
                "answers": answers
            }

            if not is_response:
                q_desc = f"{queries[0]['type']} {queries[0]['name']}" if queries else "Standard query"
                decoded.summary = f"DNS Query [id={dns.id}]: {q_desc}"
            else:
                ans_desc = f"{answers[0]['name']} -> {answers[0]['rdata']}" if answers else "No answers"
                decoded.summary = f"DNS Response [id={dns.id}]: {ans_desc}"
            return

        # 2. Known UDP Services
        known_service = cls.PORT_SERVICE_MAP.get(dp) or cls.PORT_SERVICE_MAP.get(sp)
        if known_service:
            decoded.app_proto = known_service

        decoded.summary = f"UDP {sp} -> {dp} Len={len(payload)}"

    @classmethod
    def _extract_tls_sni(cls, payload: bytes) -> Optional[str]:
        """Extracts SNI from TLS ClientHello record."""
        try:
            if len(payload) < 44 or payload[0] != 22 or payload[5] != 1:
                return None

            offset = 43
            if offset >= len(payload): return None

            session_id_len = payload[offset]
            offset += 1 + session_id_len
            if offset + 2 >= len(payload): return None

            cipher_len = int.from_bytes(payload[offset:offset+2], "big")
            offset += 2 + cipher_len
            if offset + 1 >= len(payload): return None

            comp_len = payload[offset]
            offset += 1 + comp_len
            if offset + 2 >= len(payload): return None

            ext_total_len = int.from_bytes(payload[offset:offset+2], "big")
            offset += 2
            ext_end = min(offset + ext_total_len, len(payload))

            while offset + 4 <= ext_end:
                ext_type = int.from_bytes(payload[offset:offset+2], "big")
                ext_len = int.from_bytes(payload[offset+2:offset+4], "big")
                offset += 4
                if ext_type == 0:  # server_name extension
                    if offset + 5 <= len(payload):
                        name_len = int.from_bytes(payload[offset+3:offset+5], "big")
                        sni_bytes = payload[offset+5:offset+5+name_len]
                        return sni_bytes.decode("utf-8", errors="replace")
                offset += ext_len
        except Exception:
            return None
        return None
