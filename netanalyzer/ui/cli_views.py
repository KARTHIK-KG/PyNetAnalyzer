"""
CLI Views and Visualizers
Formats and prints network analysis data, packet hexdumps, flow tables,
and traceroutes using Rich tables, trees, and colorized formatting.
"""

from typing import List, Dict, Any, Optional
import time
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.tree import Tree
from rich.text import Text
from rich import box

from ..core.decoder import DecodedPacket
from ..analytics.talkers import TopTalkers
from ..analytics.flow_engine import FlowEngine
from ..analytics.diagnostics import DiagnosticsEngine

console = Console()

def format_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    elif num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    elif num_bytes < 1024 * 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.2f} MB"
    else:
        return f"{num_bytes / (1024 * 1024 * 1024):.2f} GB"


class CLIViews:
    """Provides reusable formatted CLI output components."""

    @staticmethod
    def render_interfaces(interfaces: List[Dict[str, str]]):
        """Displays available network interfaces."""
        table = Table(
            title="[bold cyan]Available Network Interfaces[/bold cyan]",
            box=box.ROUNDED,
            header_style="bold magenta",
            expand=True
        )
        table.add_column("Interface ID / Name", style="bold white", ratio=3)
        table.add_column("IPv4 Address", style="green", ratio=2)
        table.add_column("MAC Address", style="cyan", ratio=2)
        table.add_column("Description / Adapter", style="dim", ratio=4)

        for iface in interfaces:
            table.add_row(
                str(iface["id"]),
                str(iface["ip"]),
                str(iface["mac"]),
                str(iface["name"])
            )

        console.print(table)

    @staticmethod
    def render_packet_stream_line(pkt: DecodedPacket):
        """Prints a single line Wireshark-style summary for continuous packet sniffing."""
        proto = pkt.app_proto or pkt.protocol
        proto_color = "green" if proto in ("HTTP", "HTTPS/TLS") else ("cyan" if proto in ("TCP", "UDP") else "yellow")
        
        src = f"{pkt.src_ip or pkt.src_mac or '?'}:{pkt.src_port or ''}".rstrip(":")
        dst = f"{pkt.dst_ip or pkt.dst_mac or '?'}:{pkt.dst_port or ''}".rstrip(":")
        
        console.print(
            f"[dim]{pkt.time_str}[/dim] "
            f"[{proto_color} bold][{proto:^9}][/{proto_color} bold] "
            f"[white]{src:>22}[/white] -> [white]{dst:<22}[/white] "
            f"[dim]Len={pkt.length:<4}[/dim] "
            f"[bright_white]{pkt.summary}[/bright_white]"
        )

    @staticmethod
    def render_packet_details(pkt: DecodedPacket, show_hexdump: bool = True):
        """Renders deep tree dissection of a single packet."""
        tree = Tree(f"[bold cyan]Frame: {pkt.time_str} | Length: {pkt.length} bytes[/bold cyan]")

        # Layer 2
        l2 = tree.add(f"[bold yellow]Layer 2 - Ethernet / MAC[/bold yellow]")
        l2.add(f"Source MAC: [cyan]{pkt.src_mac or 'N/A'}[/cyan]")
        l2.add(f"Destination MAC: [cyan]{pkt.dst_mac or 'N/A'}[/cyan]")
        if pkt.eth_type:
            l2.add(f"Type: {pkt.eth_type}")

        # Layer 3
        if pkt.src_ip or pkt.dst_ip:
            l3 = tree.add(f"[bold green]Layer 3 - IPv{pkt.ip_version or 4}[/bold green]")
            l3.add(f"Source IP: [bold white]{pkt.src_ip}[/bold white]")
            l3.add(f"Destination IP: [bold white]{pkt.dst_ip}[/bold white]")
            if pkt.ttl is not None:
                l3.add(f"TTL: {pkt.ttl}")

        # Layer 4
        if pkt.protocol in ("TCP", "UDP", "ICMP", "ARP"):
            l4 = tree.add(f"[bold blue]Layer 4 - {pkt.protocol}[/bold blue]")
            if pkt.src_port and pkt.dst_port:
                l4.add(f"Source Port: [white]{pkt.src_port}[/white]")
                l4.add(f"Destination Port: [white]{pkt.dst_port}[/white]")
            if pkt.protocol == "TCP":
                l4.add(f"Flags: [magenta]{pkt.tcp_flags_str}[/magenta]")
                l4.add(f"Sequence Number: {pkt.tcp_seq}")
                l4.add(f"Acknowledgment Number: {pkt.tcp_ack}")
                l4.add(f"Window Size: {pkt.tcp_window}")

        # Application Layer
        if pkt.app_proto:
            app = tree.add(f"[bold magenta]Application Layer - {pkt.app_proto}[/bold magenta]")
            for k, v in pkt.app_info.items():
                app.add(f"{k}: [white]{v}[/white]")

        console.print(tree)

        # Hex Dump
        if show_hexdump and pkt.payload_bytes:
            hex_lines = []
            bytes_data = pkt.payload_bytes
            for i in range(0, min(len(bytes_data), 128), 16):
                chunk = bytes_data[i:i+16]
                hex_part = " ".join(f"{b:02x}" for b in chunk)
                ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                hex_lines.append(f"{i:04x}  {hex_part:<48}  |{ascii_part}|")
            console.print(Panel("\n".join(hex_lines), title="[bold]Payload Hexdump[/bold]", box=box.ROUNDED))

    @staticmethod
    def render_top_talkers_table(talkers: TopTalkers, limit: int = 15):
        """Displays full Top Talkers and Conversation matrix."""
        hosts = talkers.get_top_hosts(top_n=limit)
        
        t_hosts = Table(title="[bold green]Top Talker Endpoints (By Bandwidth)[/bold green]", box=box.ROUNDED, expand=True)
        t_hosts.add_column("Rank", justify="right", style="dim", width=5)
        t_hosts.add_column("Host IP", style="bold white", ratio=2)
        t_hosts.add_column("Resolved Hostname", style="cyan", ratio=3)
        t_hosts.add_column("Sent Volume", justify="right", style="green", ratio=2)
        t_hosts.add_column("Received Volume", justify="right", style="blue", ratio=2)
        t_hosts.add_column("Total Volume", justify="right", style="bold magenta", ratio=2)
        t_hosts.add_column("Traffic Share", justify="right", style="bold yellow", ratio=1)
        t_hosts.add_column("Packets", justify="right", style="dim", ratio=1)

        for idx, h in enumerate(hosts, start=1):
            t_hosts.add_row(
                str(idx),
                h["ip"],
                h["hostname"][:30],
                format_bytes(h["sent_bytes"]),
                format_bytes(h["recv_bytes"]),
                format_bytes(h["total_bytes"]),
                f"{h['percentage']:.1f}%",
                f"{h['total_packets']:,}"
            )

        console.print(t_hosts)

        convs = talkers.get_top_conversations(top_n=limit)
        t_convs = Table(title="[bold cyan]Top Conversations (Host Pairs)[/bold cyan]", box=box.ROUNDED, expand=True)
        t_convs.add_column("Endpoint A", style="white", ratio=3)
        t_convs.add_column("Endpoint B", style="white", ratio=3)
        t_convs.add_column("Protocols", style="yellow", ratio=2)
        t_convs.add_column("Total Volume", justify="right", style="bold green", ratio=2)
        t_convs.add_column("Total Packets", justify="right", style="dim", ratio=1)

        for c in convs:
            t_convs.add_row(
                f"{c['host_a']} ({c['name_a'][:15]})",
                f"{c['host_b']} ({c['name_b'][:15]})",
                ", ".join(c["protocols"]) or "-",
                format_bytes(c["total_bytes"]),
                f"{c['total_packets']:,}"
            )

        console.print(t_convs)

    @staticmethod
    def render_flows_table(flow_engine: FlowEngine, limit: int = 20):
        """Displays active and recent 5-tuple flow records."""
        records = flow_engine.export_ipfix_records(limit=limit)

        table = Table(
            title="[bold yellow]NetFlow / IPFIX 5-Tuple Flow Table[/bold yellow]",
            box=box.ROUNDED,
            expand=True
        )
        table.add_column("Source Socket", style="white", ratio=3)
        table.add_column("Destination Socket", style="white", ratio=3)
        table.add_column("Proto", style="bold cyan", ratio=1)
        table.add_column("App", style="bold magenta", ratio=1)
        table.add_column("Fwd Bytes", justify="right", style="green", ratio=2)
        table.add_column("Rev Bytes", justify="right", style="blue", ratio=2)
        table.add_column("Total Volume", justify="right", style="bold green", ratio=2)
        table.add_column("Duration", justify="right", style="dim", ratio=1)
        table.add_column("Throughput", justify="right", style="cyan", ratio=2)
        table.add_column("State", justify="center", style="bold", ratio=1)

        for r in records:
            src_str = f"{r['src_ip']}:{r['src_port']}"
            dst_str = f"{r['dst_ip']}:{r['dst_port']}"
            state_color = "green" if r["state"] == "ACTIVE" else "yellow"
            table.add_row(
                src_str,
                dst_str,
                r["protocol"],
                r["app_proto"],
                format_bytes(r["bytes_fwd"]),
                format_bytes(r["bytes_rev"]),
                format_bytes(r["total_bytes"]),
                f"{r['duration_sec']}s",
                f"{r['kbps']:.1f} Kbps",
                f"[{state_color}]{r['state']}[/{state_color}]"
            )

        console.print(table)

    @staticmethod
    def render_diagnostics_report(diag_engine: DiagnosticsEngine):
        """Displays comprehensive network health, RTT, and diagnostic issues."""
        summary = diag_engine.get_summary()

        table = Table(title="[bold red]Network Health & Diagnostics Summary[/bold red]", box=box.ROUNDED)
        table.add_column("Metric", style="bold white")
        table.add_column("Value", style="bold cyan")
        table.add_column("Status / Assessment", style="white")

        tcp_status = "[green]Excellent[/green]" if summary["avg_tcp_rtt_ms"] < 60 else ("[yellow]Moderate[/yellow]" if summary["avg_tcp_rtt_ms"] < 150 else "[red]High Latency[/red]")
        dns_status = "[green]Fast[/green]" if summary["avg_dns_rtt_ms"] < 50 else ("[yellow]Moderate[/yellow]" if summary["avg_dns_rtt_ms"] < 150 else "[red]Slow DNS[/red]")

        table.add_row("Avg TCP 3-Way Handshake RTT", f"{summary['avg_tcp_rtt_ms']:.2f} ms ({summary['tcp_handshakes_measured']} samples)", tcp_status)
        table.add_row("Avg DNS Query Response Time", f"{summary['avg_dns_rtt_ms']:.2f} ms ({summary['dns_queries_measured']} samples)", dns_status)
        table.add_row("TCP Retransmissions Detected", f"{summary['total_retransmissions']}", "[green]Normal[/green]" if summary["total_retransmissions"] < 5 else "[yellow]Packet Loss Suspected[/yellow]")
        table.add_row("TCP Connection Resets (RST)", f"{summary['total_resets']}", "[green]Normal[/green]" if summary["total_resets"] < 5 else "[yellow]Elevated Resets[/yellow]")
        table.add_row("Total Diagnostic Issues Logged", f"{summary['total_issues_logged']}", "[dim]History buffer[/dim]")

        console.print(table)

        if summary["recent_issues"]:
            t_issues = Table(title="[bold yellow]Recent Network Anomalies & Events[/bold yellow]", box=box.ROUNDED, expand=True)
            t_issues.add_column("Timestamp", style="dim", ratio=1)
            t_issues.add_column("Severity", justify="center", ratio=1)
            t_issues.add_column("Issue Type", style="bold", ratio=2)
            t_issues.add_column("Endpoints", style="white", ratio=3)
            t_issues.add_column("Description", style="white", ratio=5)

            for issue in summary["recent_issues"]:
                sev_style = "bold red" if issue.severity == "CRITICAL" else ("bold yellow" if issue.severity == "WARNING" else "cyan")
                t_issues.add_row(
                    f"{time.strftime('%H:%M:%S', time.localtime(issue.timestamp))}",
                    f"[{sev_style}]{issue.severity}[/{sev_style}]",
                    issue.issue_type,
                    f"{issue.src} -> {issue.dst}",
                    issue.description
                )
            console.print(t_issues)

    @staticmethod
    def render_traceroute_results(target: str, hops: List[Dict[str, Any]]):
        """Displays Path Analysis / Traceroute hop table."""
        table = Table(
            title=f"[bold cyan]Path Analysis / Route Trace to {target}[/bold cyan]",
            box=box.ROUNDED,
            expand=True
        )
        table.add_column("Hop #", justify="center", style="bold magenta", width=8)
        table.add_column("Hop IP Address", style="bold white", ratio=3)
        table.add_column("Round Trip Time (RTT)", justify="right", style="bold green", ratio=2)
        table.add_column("Hop Status / Result", style="white", ratio=3)

        for h in hops:
            rtt_str = f"{h['rtt_ms']:.2f} ms" if h["rtt_ms"] is not None else "*"
            status_style = "green" if "Reached" in h["status"] else ("yellow" if "Responded" in h["status"] else "red")
            table.add_row(
                str(h["hop"]),
                h["ip"],
                rtt_str,
                f"[{status_style}]{h['status']}[/{status_style}]"
            )

        console.print(table)
