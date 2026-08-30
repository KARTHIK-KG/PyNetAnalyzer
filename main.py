#!/usr/bin/env python3
"""
PyNetAnalyzer - Enterprise Modular Network Analysis & Diagnostic CLI Tool
Built with Python, Scapy, and Rich.
"""

import sys
import os
import time
import argparse
import random
import threading
import warnings

# Suppress 3rd party crypto/scapy deprecation warnings for clean CLI output
warnings.filterwarnings("ignore", category=DeprecationWarning)
warnings.filterwarnings("ignore", module="scapy.*")
warnings.filterwarnings("ignore", module="cryptography.*")

from typing import Optional

from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, DNSRR, Raw, Ether, wrpcap, Packet

from netanalyzer.core.sniffer import PacketSniffer, get_available_interfaces
from netanalyzer.core.decoder import ProtocolDecoder, DecodedPacket
from netanalyzer.analytics.bandwidth import BandwidthMonitor
from netanalyzer.analytics.talkers import TopTalkers
from netanalyzer.analytics.flow_engine import FlowEngine
from netanalyzer.analytics.diagnostics import DiagnosticsEngine
from netanalyzer.filters.filter_engine import PacketFilter, FilterCriteria
from netanalyzer.ui.dashboard import NetworkDashboard
from netanalyzer.ui.cli_views import CLIViews, console
from rich.live import Live

def create_simulated_packet() -> Packet:
    """Generates realistic synthetic network packets for demonstration & testing."""
    sample_ips = [
        "192.168.1.10", "192.168.1.45", "192.168.1.102", "10.0.0.1", 
        "142.250.190.46", "104.244.42.1", "151.101.65.140", "1.1.1.1", "8.8.8.8"
    ]
    domains = ["google.com.", "github.com.", "api.cloudflare.com.", "srmist.edu.in.", "netflix.com."]
    
    src = random.choice(sample_ips[:4])
    dst = random.choice(sample_ips[4:])
    pkt_choice = random.random()

    if pkt_choice < 0.35:
        # HTTP / TLS Traffic
        sport = random.randint(30000, 60000)
        dport = random.choice([80, 443, 8080])
        flags = random.choice(["PA", "A", "S", "FA"])
        seq = random.randint(100000, 999999)
        ack = random.randint(100000, 999999)
        
        if dport == 80 and "P" in flags:
            payload = f"GET /api/v1/metrics HTTP/1.1\r\nHost: {random.choice(domains).rstrip('.')}\r\nUser-Agent: PyNetAnalyzer/1.0\r\n\r\n".encode()
        else:
            payload = os.urandom(random.randint(40, 1200))
            
        return Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack) / Raw(load=payload)

    elif pkt_choice < 0.65:
        # DNS Query / Response
        sport = random.randint(30000, 60000)
        qname = random.choice(domains)
        tx_id = random.randint(1, 65535)
        is_resp = random.random() > 0.5
        
        if is_resp:
            return Ether() / IP(src="1.1.1.1", dst=src) / UDP(sport=53, dport=sport) / DNS(
                id=tx_id, qr=1, ancount=1, qd=DNSQR(qname=qname), an=DNSRR(rrname=qname, type="A", rdata=dst, ttl=300)
            )
        else:
            return Ether() / IP(src=src, dst="1.1.1.1") / UDP(sport=sport, dport=53) / DNS(
                id=tx_id, qr=0, qdcount=1, qd=DNSQR(qname=qname)
            )

    elif pkt_choice < 0.85:
        # General UDP / Service traffic
        sport = random.randint(30000, 60000)
        dport = random.choice([5353, 1900, 123, 8888])
        return Ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(load=os.urandom(random.randint(30, 200)))

    else:
        # ICMP Echo
        return Ether() / IP(src=src, dst=dst) / ICMP(type=8, code=0, id=1234, seq=random.randint(1, 100))


def run_simulator_feed(callback, stop_event: threading.Event):
    """Spawns background simulation loop to feed decoded packets."""
    def _sim_loop():
        while not stop_event.is_set():
            scapy_pkt = create_simulated_packet()
            decoded = ProtocolDecoder.decode(scapy_pkt)
            callback(decoded)
            time.sleep(random.uniform(0.02, 0.15))
    
    t = threading.Thread(target=_sim_loop, daemon=True)
    t.start()
    return t


def cmd_interfaces(args):
    """Lists available network adapters."""
    ifaces = get_available_interfaces()
    CLIViews.render_interfaces(ifaces)


def cmd_dashboard(args):
    """Launches full-screen live dashboard."""
    bw = BandwidthMonitor(history_seconds=45)
    talkers = TopTalkers()
    flows = FlowEngine()
    diag = DiagnosticsEngine()

    dashboard = NetworkDashboard(
        bandwidth_mon=bw,
        talkers=talkers,
        flows=flows,
        diagnostics=diag,
        interface_name=args.iface or "Auto / Default",
        bpf_filter=args.filter or "None",
        promiscuous=not args.no_promisc
    )

    stop_event = threading.Event()
    sniffer = None

    if args.simulate:
        console.print("[yellow]Starting dashboard with simulated traffic feed...[/yellow]")
        run_simulator_feed(dashboard.add_packet, stop_event)
    else:
        console.print(f"[cyan]Initializing sniffer on interface '{args.iface or 'default'}' (Promiscuous={not args.no_promisc})...[/cyan]")
        sniffer = PacketSniffer(
            interface=args.iface,
            bpf_filter=args.filter or "",
            promiscuous=not args.no_promisc,
            packet_callback=dashboard.add_packet
        )
        sniffer.start()

    console.print("[dim]Press Ctrl+C to exit dashboard.[/dim]")
    time.sleep(0.5)

    try:
        with Live(dashboard.generate_layout(), refresh_per_second=4, screen=True) as live:
            while True:
                live.update(dashboard.generate_layout())
                time.sleep(0.25)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        if sniffer:
            sniffer.stop()
        console.print("\n[bold green]Dashboard stopped safely.[/bold green]")


def cmd_sniff(args):
    """Streams decoded packets with filtering and optional hexdump."""
    criteria = FilterCriteria(
        payload_regex=args.regex,
        ip=args.ip,
        port=args.port,
        protocols={args.proto.upper()} if args.proto else None
    )
    pkt_filter = PacketFilter(criteria)

    captured_packets = []
    pkt_count = 0

    def on_packet(decoded: DecodedPacket):
        nonlocal pkt_count
        if not pkt_filter.matches(decoded):
            return
        pkt_count += 1

        if args.details:
            CLIViews.render_packet_details(decoded, show_hexdump=args.hexdump)
        else:
            CLIViews.render_packet_stream_line(decoded)

        if args.out_pcap:
            captured_packets.append(decoded.raw_packet)

    console.print(f"[bold cyan]Starting Packet Sniffer...[/bold cyan]")
    if args.filter:
        console.print(f"BPF Filter: [yellow]{args.filter}[/yellow]")
    if args.regex:
        console.print(f"Payload RegEx: [yellow]{args.regex}[/yellow]")
    console.print("[dim]Press Ctrl+C to stop capture.\n[/dim]")

    stop_event = threading.Event()
    sniffer = None

    if args.simulate:
        run_simulator_feed(on_packet, stop_event)
        try:
            while args.count == 0 or pkt_count < args.count:
                time.sleep(0.1)
        except KeyboardInterrupt:
            pass
        finally:
            stop_event.set()
    else:
        sniffer = PacketSniffer(
            interface=args.iface,
            bpf_filter=args.filter or "",
            promiscuous=not args.no_promisc,
            packet_callback=on_packet
        )
        sniffer.start(count=args.count)
        try:
            while sniffer.is_running:
                time.sleep(0.1)
        except KeyboardInterrupt:
            pass
        finally:
            sniffer.stop()

    if args.out_pcap and captured_packets:
        wrpcap(args.out_pcap, captured_packets)
        console.print(f"\n[bold green]Saved {len(captured_packets)} packets to {args.out_pcap}[/bold green]")


def cmd_talkers(args):
    """Monitors top talkers and prints aggregated statistics."""
    talkers = TopTalkers()
    stop_event = threading.Event()

    def on_packet(pkt: DecodedPacket):
        talkers.update(pkt)

    if args.simulate:
        run_simulator_feed(on_packet, stop_event)
    else:
        sniffer = PacketSniffer(
            interface=args.iface,
            bpf_filter=args.filter or "",
            packet_callback=on_packet
        )
        sniffer.start()

    console.print(f"[bold cyan]Capturing traffic for {args.duration} seconds to analyze Top Talkers...[/bold cyan]")
    try:
        time.sleep(args.duration)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        if not args.simulate and 'sniffer' in locals():
            sniffer.stop()

    CLIViews.render_top_talkers_table(talkers, limit=args.limit)


def cmd_flows(args):
    """Tracks 5-tuple NetFlow/IPFIX conversations."""
    flow_engine = FlowEngine()
    stop_event = threading.Event()

    def on_packet(pkt: DecodedPacket):
        flow_engine.update(pkt)

    if args.simulate:
        run_simulator_feed(on_packet, stop_event)
    else:
        sniffer = PacketSniffer(
            interface=args.iface,
            bpf_filter=args.filter or "",
            packet_callback=on_packet
        )
        sniffer.start()

    console.print(f"[bold yellow]Tracking 5-Tuple Flows for {args.duration} seconds...[/bold yellow]")
    try:
        time.sleep(args.duration)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        if not args.simulate and 'sniffer' in locals():
            sniffer.stop()

    CLIViews.render_flows_table(flow_engine, limit=args.limit)


def cmd_diagnose(args):
    """Monitors latency, RTT, retransmissions, and network health."""
    diag = DiagnosticsEngine(latency_threshold_ms=args.threshold)
    stop_event = threading.Event()

    def on_packet(pkt: DecodedPacket):
        diag.update(pkt)

    if args.simulate:
        run_simulator_feed(on_packet, stop_event)
    else:
        sniffer = PacketSniffer(
            interface=args.iface,
            bpf_filter=args.filter or "",
            packet_callback=on_packet
        )
        sniffer.start()

    console.print(f"[bold red]Running Network Diagnostics for {args.duration} seconds...[/bold red]")
    try:
        time.sleep(args.duration)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        if not args.simulate and 'sniffer' in locals():
            sniffer.stop()

    CLIViews.render_diagnostics_report(diag)


def cmd_trace(args):
    """Runs Scapy-based network path traceroute."""
    console.print(f"[bold cyan]Mapping route to {args.target} (Max Hops: {args.max_hops})...[/bold cyan]")
    hops = DiagnosticsEngine.run_path_traceroute(
        target=args.target,
        max_hops=args.max_hops,
        timeout=args.timeout
    )
    CLIViews.render_traceroute_results(args.target, hops)


def cmd_replay(args):
    """Replays and analyzes a saved PCAP file."""
    if not os.path.exists(args.pcap):
        console.print(f"[red]Error: PCAP file not found: {args.pcap}[/red]")
        sys.exit(1)

    console.print(f"[bold cyan]Analyzing PCAP file: {args.pcap}...[/bold cyan]")
    bw = BandwidthMonitor()
    talkers = TopTalkers()
    flows = FlowEngine()
    diag = DiagnosticsEngine()
    
    sniffer = PacketSniffer()
    count = 0
    for pkt in sniffer.read_pcap(args.pcap):
        count += 1
        bw.update(pkt)
        talkers.update(pkt)
        flows.update(pkt)
        diag.update(pkt)
        if args.stream:
            CLIViews.render_packet_stream_line(pkt)

    console.print(f"\n[bold green]Parsed {count:,} packets successfully.[/bold green]\n")
    CLIViews.render_top_talkers_table(talkers, limit=10)
    CLIViews.render_flows_table(flows, limit=10)
    CLIViews.render_diagnostics_report(diag)


def main():
    parser = argparse.ArgumentParser(
        description="PyNetAnalyzer - Enterprise Modular CLI Network Analysis & Diagnostic Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    subparsers = parser.add_subparsers(dest="command", help="Subcommand to execute")

    # 1. Interfaces
    subparsers.add_parser("interfaces", help="List available network interfaces")

    # 2. Dashboard
    p_dash = subparsers.add_parser("dashboard", help="Launch live interactive terminal dashboard")
    p_dash.add_argument("-i", "--iface", help="Network interface to sniff on")
    p_dash.add_argument("-f", "--filter", help="BPF packet filter (e.g. 'tcp port 80')")
    p_dash.add_argument("--no-promisc", action="store_true", help="Disable promiscuous mode")
    p_dash.add_argument("--simulate", action="store_true", help="Run with realistic simulated traffic generator")

    # 3. Sniff
    p_sniff = subparsers.add_parser("sniff", help="Capture and inspect live packets")
    p_sniff.add_argument("-i", "--iface", help="Network interface to sniff on")
    p_sniff.add_argument("-f", "--filter", help="BPF packet filter")
    p_sniff.add_argument("-r", "--regex", help="RegEx pattern to filter in payload / summary")
    p_sniff.add_argument("--ip", help="Filter by IP address")
    p_sniff.add_argument("--port", type=int, help="Filter by Port number")
    p_sniff.add_argument("-p", "--proto", help="Filter by protocol (TCP, UDP, ICMP, DNS, HTTP)")
    p_sniff.add_argument("-c", "--count", type=int, default=0, help="Stop after capturing N packets")
    p_sniff.add_argument("-d", "--details", action="store_true", help="Show deep multi-layer dissection tree")
    p_sniff.add_argument("-x", "--hexdump", action="store_true", help="Display payload hex dump")
    p_sniff.add_argument("-w", "--out-pcap", help="Write captured packets to PCAP file")
    p_sniff.add_argument("--no-promisc", action="store_true", help="Disable promiscuous mode")
    p_sniff.add_argument("--simulate", action="store_true", help="Run with simulated traffic")

    # 4. Talkers
    p_talkers = subparsers.add_parser("talkers", help="Identify Top Talkers and heavy bandwidth consumers")
    p_talkers.add_argument("-i", "--iface", help="Network interface")
    p_talkers.add_argument("-f", "--filter", help="BPF packet filter")
    p_talkers.add_argument("-t", "--duration", type=int, default=5, help="Sampling duration in seconds")
    p_talkers.add_argument("-l", "--limit", type=int, default=10, help="Number of top hosts to display")
    p_talkers.add_argument("--simulate", action="store_true", help="Run with simulated traffic")

    # 5. Flows
    p_flows = subparsers.add_parser("flows", help="Track 5-Tuple NetFlow/IPFIX flow conversations")
    p_flows.add_argument("-i", "--iface", help="Network interface")
    p_flows.add_argument("-f", "--filter", help="BPF packet filter")
    p_flows.add_argument("-t", "--duration", type=int, default=5, help="Sampling duration in seconds")
    p_flows.add_argument("-l", "--limit", type=int, default=15, help="Number of flows to display")
    p_flows.add_argument("--simulate", action="store_true", help="Run with simulated traffic")

    # 6. Diagnose
    p_diag = subparsers.add_parser("diagnose", help="Troubleshoot latency, RTT, retransmissions, and resets")
    p_diag.add_argument("-i", "--iface", help="Network interface")
    p_diag.add_argument("-f", "--filter", help="BPF packet filter")
    p_diag.add_argument("-t", "--duration", type=int, default=5, help="Sampling duration in seconds")
    p_diag.add_argument("--threshold", type=float, default=100.0, help="Latency warning threshold in ms")
    p_diag.add_argument("--simulate", action="store_true", help="Run with simulated traffic")

    # 7. Trace
    p_trace = subparsers.add_parser("trace", help="Perform path analysis / traceroute to a target host")
    p_trace.add_argument("target", help="Target IP or domain name")
    p_trace.add_argument("-m", "--max-hops", type=int, default=15, help="Maximum number of hops")
    p_trace.add_argument("--timeout", type=float, default=1.5, help="Probe timeout per hop")

    # 8. Replay
    p_replay = subparsers.add_parser("replay", help="Read, decode, and analyze an existing PCAP file")
    p_replay.add_argument("pcap", help="Path to .pcap or .pcapng file")
    p_replay.add_argument("-s", "--stream", action="store_true", help="Stream packet details while parsing")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    handlers = {
        "interfaces": cmd_interfaces,
        "dashboard": cmd_dashboard,
        "sniff": cmd_sniff,
        "talkers": cmd_talkers,
        "flows": cmd_flows,
        "diagnose": cmd_diagnose,
        "trace": cmd_trace,
        "replay": cmd_replay
    }

    handler = handlers.get(args.command)
    if handler:
        handler(args)


if __name__ == "__main__":
    main()
