"""
Packet Sniffer Engine
Handles promiscuous mode network sniffing, interface selection, packet buffering,
and threaded asynchronous packet capturing using Scapy.
"""

import threading
import queue
import time
from typing import List, Dict, Optional, Callable, Generator
from scapy.all import sniff, conf, get_if_list, get_if_hwaddr, rdpcap, Packet
from .decoder import ProtocolDecoder, DecodedPacket

def get_available_interfaces() -> List[Dict[str, str]]:
    """Returns a list of available network interfaces with metadata."""
    interfaces = []
    
    try:
        for iface_name, iface_data in conf.ifaces.items():
            ip_val = getattr(iface_data, "ip", "") or "No IP"
            mac_val = getattr(iface_data, "mac", "") or "No MAC"
            desc = getattr(iface_data, "description", "") or getattr(iface_data, "name", iface_name)
            guid = getattr(iface_data, "guid", "")
            
            interfaces.append({
                "id": str(iface_name),
                "name": str(desc),
                "ip": str(ip_val),
                "mac": str(mac_val),
                "guid": str(guid),
                "raw_iface": iface_data
            })
    except Exception:
        for iface in get_if_list():
            try:
                mac = get_if_hwaddr(iface)
            except Exception:
                mac = "Unknown"
            interfaces.append({
                "id": str(iface),
                "name": str(iface),
                "ip": "Auto",
                "mac": str(mac),
                "guid": "",
                "raw_iface": iface
            })

    def sort_key(item):
        ip = item["ip"]
        has_real_ip = ip and ip not in ("No IP", "127.0.0.1", "0.0.0.0", "Auto")
        return (0 if has_real_ip else 1, item["name"])

    interfaces.sort(key=sort_key)
    return interfaces


class PacketSniffer:
    """Multi-threaded Packet Sniffer with promiscuous mode support and callback hooks."""

    def __init__(
        self,
        interface: Optional[str] = None,
        bpf_filter: str = "",
        promiscuous: bool = True,
        max_queue_size: int = 10000,
        packet_callback: Optional[Callable[[DecodedPacket], None]] = None
    ):
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.promiscuous = promiscuous
        self.packet_callback = packet_callback
        
        self.packet_queue: queue.Queue = queue.Queue(maxsize=max_queue_size)
        self.raw_packet_history: List[Packet] = []
        self.decoded_history: List[DecodedPacket] = []
        
        self.is_running = False
        self._stop_event = threading.Event()
        self._sniffer_thread: Optional[threading.Thread] = None
        
        self.total_packets_captured = 0
        self.total_bytes_captured = 0
        self.start_time: Optional[float] = None
        self.stop_time: Optional[float] = None

    def start(self, count: int = 0):
        """Starts packet sniffing in a dedicated background worker thread."""
        if self.is_running:
            return

        self.is_running = True
        self._stop_event.clear()
        self.start_time = time.time()

        self._sniffer_thread = threading.Thread(
            target=self._sniff_worker,
            args=(count,),
            name="PacketSnifferThread",
            daemon=True
        )
        self._sniffer_thread.start()

    def _sniff_worker(self, count: int = 0):
        """Internal worker function running Scapy's sniff loop."""
        conf.sniff_promisc = 1 if self.promiscuous else 0

        kwargs = {
            "prn": self._handle_packet,
            "stop_filter": lambda p: self._stop_event.is_set(),
            "store": False,
        }

        if self.interface:
            kwargs["iface"] = self.interface
        if self.bpf_filter:
            kwargs["filter"] = self.bpf_filter
        if count > 0:
            kwargs["count"] = count

        try:
            sniff(**kwargs)
        except Exception as e:
            print(f"[Sniffer Error] {e}")
        finally:
            self.is_running = False
            self.stop_time = time.time()

    def _handle_packet(self, raw_pkt: Packet):
        """Processes each captured packet, decodes it, and distributes it."""
        try:
            decoded = ProtocolDecoder.decode(raw_pkt)
            self.total_packets_captured += 1
            self.total_bytes_captured += decoded.length

            if not self.packet_queue.full():
                self.packet_queue.put_nowait(decoded)
            
            if len(self.decoded_history) >= 5000:
                self.decoded_history.pop(0)
            self.decoded_history.append(decoded)

            if self.packet_callback:
                try:
                    self.packet_callback(decoded)
                except Exception:
                    pass
        except Exception:
            pass

    def stop(self):
        """Signals the sniffer thread to stop and waits for completion."""
        if not self.is_running:
            return
        self._stop_event.set()
        self.is_running = False
        self.stop_time = time.time()
        if self._sniffer_thread and self._sniffer_thread.is_alive():
            self._sniffer_thread.join(timeout=1.5)

    def get_packets(self, max_items: int = 100) -> List[DecodedPacket]:
        """Drains up to max_items decoded packets from the buffer."""
        items = []
        while not self.packet_queue.empty() and len(items) < max_items:
            try:
                items.append(self.packet_queue.get_nowait())
            except queue.Empty:
                break
        return items

    def read_pcap(self, pcap_path: str) -> Generator[DecodedPacket, None, None]:
        """Reads packets from a saved PCAP file and decodes them."""
        packets = rdpcap(pcap_path)
        for pkt in packets:
            decoded = ProtocolDecoder.decode(pkt)
            yield decoded
