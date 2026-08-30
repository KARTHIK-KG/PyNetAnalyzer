"""
Real-Time Terminal Dashboard Module
Renders an interactive, live-updating multi-panel terminal dashboard using Rich.
Displays bandwidth rates, protocol distributions, top talkers, active 5-tuple flows,
latency/health diagnostics, and recent decoded packets.
"""

import time
from typing import List, Optional
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box

from ..core.decoder import DecodedPacket
from ..analytics.bandwidth import BandwidthMonitor
from ..analytics.talkers import TopTalkers
from ..analytics.flow_engine import FlowEngine
from ..analytics.diagnostics import DiagnosticsEngine

def format_bytes(num_bytes: int) -> str:
    """Formats bytes into human-readable B, KB, MB, GB."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    elif num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    elif num_bytes < 1024 * 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.2f} MB"
    else:
        return f"{num_bytes / (1024 * 1024 * 1024):.2f} GB"


class NetworkDashboard:
    """Live Rich TUI dashboard coordinator."""

    def __init__(
        self,
        bandwidth_mon: BandwidthMonitor,
        talkers: TopTalkers,
        flows: FlowEngine,
        diagnostics: DiagnosticsEngine,
        interface_name: str = "Auto",
        bpf_filter: str = "None",
        promiscuous: bool = True
    ):
        self.bw = bandwidth_mon
        self.talkers = talkers
        self.flows = flows
        self.diag = diagnostics
        self.interface_name = interface_name
        self.bpf_filter = bpf_filter or "None"
        self.promiscuous = promiscuous
        
        self.console = Console()
        self.recent_packets: List[DecodedPacket] = []
        self.max_recent_packets = 8

    def add_packet(self, pkt: DecodedPacket):
        """Adds a packet to recent feed and propagates to all engines."""
        self.bw.update(pkt)
        self.talkers.update(pkt)
        self.flows.update(pkt)
        self.diag.update(pkt)

        if len(self.recent_packets) >= self.max_recent_packets:
            self.recent_packets.pop(0)
        self.recent_packets.append(pkt)

    def _render_header(self) -> Panel:
        rates = self.bw.get_current_rates()
        uptime_sec = int(rates["uptime_sec"])
        mins, secs = divmod(uptime_sec, 60)
        hrs, mins = divmod(mins, 60)
        time_str = f"{hrs:02d}:{mins:02d}:{secs:02d}"

        promisc_badge = "[bold green]PROMISCUOUS ON[/bold green]" if self.promiscuous else "[bold yellow]NORMAL[/bold yellow]"

        grid = Table.grid(expand=True)
        grid.add_column(justify="left", ratio=1)
        grid.add_column(justify="center", ratio=1)
        grid.add_column(justify="right", ratio=1)

        col1 = Text.from_markup(f" [bold cyan]NetAnalyzer Live Monitor[/bold cyan] | Iface: [bold white]{self.interface_name}[/bold white] | {promisc_badge}")
        col2 = Text.from_markup(f"Filter: [yellow]{self.bpf_filter}[/yellow] | Uptime: [cyan]{time_str}[/cyan]")
        col3 = Text.from_markup(f"Captured: [bold green]{rates['total_packets']:,}[/bold green] pkts ([bold magenta]{format_bytes(rates['total_bytes'])}[/bold magenta]) ")

        grid.add_row(col1, col2, col3)
        return Panel(grid, box=box.ROUNDED, style="cyan")

    def _render_bandwidth(self) -> Panel:
        rates = self.bw.get_current_rates()
        spark = self.bw.get_sparkline_data(length=25)

        spark_chars = [" ", " ", "▂", "▃", "▄", "▅", "▆", "▇", "█"]
        max_val = max(spark) if max(spark) > 0 else 1.0
        sparkline_str = "".join(
            spark_chars[min(8, int((v / max_val) * 8))] for v in spark
        )

        kbps = rates["kbps"]
        pps = rates["pps"]
        avg_kbps = rates["avg_kbps_5s"]

        proto_dist = self.bw.get_protocol_distribution(top_n=5)
        proto_line = []
        for p, b_count, pct, _ in proto_dist:
            color = "green" if p in ("HTTP", "HTTPS/TLS") else ("cyan" if p in ("TCP", "UDP") else "yellow")
            proto_line.append(f"[{color}]{p}[/{color}]: {pct:.1f}%")
        proto_summary_str = " | ".join(proto_line) if proto_line else "Awaiting traffic..."

        grid = Table.grid(expand=True)
        grid.add_column(justify="left", ratio=2)
        grid.add_column(justify="right", ratio=2)

        left_text = Text.from_markup(
            f" [bold white]Rate:[/bold white] [bold green]{kbps:8.1f} Kbps[/bold green] "
            f"([white]5s avg:[/white] {avg_kbps:6.1f} Kbps) | "
            f"[bold white]PPS:[/bold white] [bold cyan]{pps:5.0f}[/bold cyan] pps\n"
            f" [bold white]Protocols:[/bold white] {proto_summary_str}"
        )
        right_text = Text.from_markup(
            f"[bold white]History:[/bold white] [cyan]{sparkline_str}[/cyan] [dim]({max_val:.1f} Kbps peak)[/dim]"
        )

        grid.add_row(left_text, right_text)
        return Panel(grid, title="[bold]Traffic & Bandwidth Metrics[/bold]", border_style="blue", box=box.ROUNDED)

    def _render_talkers(self) -> Panel:
        top_hosts = self.talkers.get_top_hosts(top_n=5)
        table = Table(box=box.SIMPLE_HEAD, expand=True, show_edge=False, pad_edge=False)
        table.add_column("Host IP", style="bold white", ratio=2)
        table.add_column("Hostname / Domain", style="dim cyan", ratio=3)
        table.add_column("Total Bytes", justify="right", style="green", ratio=2)
        table.add_column("Share", justify="right", style="magenta", ratio=1)
        table.add_column("Pkts", justify="right", style="dim", ratio=1)

        if not top_hosts:
            table.add_row("-", "No traffic captured yet", "-", "-", "-")
        else:
            for h in top_hosts:
                table.add_row(
                    h["ip"],
                    h["hostname"][:28],
                    format_bytes(h["total_bytes"]),
                    f"{h['percentage']:.1f}%",
                    str(h["total_packets"])
                )

        return Panel(table, title="[bold]Top Talkers (Bandwidth Consumers)[/bold]", border_style="green", box=box.ROUNDED)

    def _render_flows(self) -> Panel:
        active_flows = self.flows.get_active_flows(top_n=5)
        table = Table(box=box.SIMPLE_HEAD, expand=True, show_edge=False, pad_edge=False)
        table.add_column("Src -> Dst", style="white", ratio=4)
        table.add_column("Proto", style="cyan", ratio=1)
        table.add_column("App", style="bold yellow", ratio=1)
        table.add_column("Volume", justify="right", style="green", ratio=2)
        table.add_column("Duration", justify="right", style="dim", ratio=1)
        table.add_column("State", justify="center", style="bold", ratio=1)

        if not active_flows:
            table.add_row("-", "-", "-", "-", "-", "-")
        else:
            for f in active_flows:
                src_str = f"{f.src_ip}:{f.src_port}"
                dst_str = f"{f.dst_ip}:{f.dst_port}"
                pair_str = f"{src_str} -> {dst_str}"
                state_style = "green" if f.state == "ACTIVE" else "yellow"
                table.add_row(
                    pair_str[:38],
                    f.protocol,
                    f.app_proto or "-",
                    format_bytes(f.total_bytes),
                    f"{f.duration:.1f}s",
                    f"[{state_style}]{f.state}[/{state_style}]"
                )

        return Panel(table, title="[bold]Active 5-Tuple Flows (NetFlow / IPFIX Engine)[/bold]", border_style="yellow", box=box.ROUNDED)

    def _render_diagnostics(self) -> Panel:
        summary = self.diag.get_summary()
        avg_tcp = summary["avg_tcp_rtt_ms"]
        avg_dns = summary["avg_dns_rtt_ms"]
        retrans = summary["total_retransmissions"]
        resets = summary["total_resets"]
        issues = summary["recent_issues"]

        grid = Table.grid(expand=True)
        grid.add_column(ratio=1)

        diag_stats = Text.from_markup(
            f" [bold white]TCP Handshake RTT:[/bold white] [bold cyan]{avg_tcp:.1f} ms[/bold cyan] "
            f"({summary['tcp_handshakes_measured']} samples) | "
            f"[bold white]DNS Latency:[/bold white] [bold cyan]{avg_dns:.1f} ms[/bold cyan] "
            f"({summary['dns_queries_measured']} samples) | "
            f"[bold white]Retransmissions:[/bold white] [bold yellow]{retrans}[/bold yellow] | "
            f"[bold white]RST Resets:[/bold white] [bold red]{resets}[/bold red]"
        )

        if issues:
            last_issue = issues[-1]
            sev_color = "red" if last_issue.severity == "CRITICAL" else ("yellow" if last_issue.severity == "WARNING" else "cyan")
            issue_line = Text.from_markup(f" [bold {sev_color}]ALERT [{last_issue.issue_type}]:[/bold {sev_color}] {last_issue.description}")
        else:
            issue_line = Text.from_markup(" [dim green]No network anomalies or severe latency degradation detected.[/dim green]")

        grid.add_row(diag_stats)
        grid.add_row(issue_line)

        return Panel(grid, title="[bold]Latency & Diagnostic Health[/bold]", border_style="red", box=box.ROUNDED)

    def _render_recent_packets(self) -> Panel:
        table = Table(box=box.SIMPLE_HEAD, expand=True, show_edge=False, pad_edge=False)
        table.add_column("Time", style="dim", ratio=1)
        table.add_column("Proto", style="bold cyan", ratio=1)
        table.add_column("Source", style="white", ratio=2)
        table.add_column("Destination", style="white", ratio=2)
        table.add_column("Len", justify="right", style="dim", ratio=1)
        table.add_column("Summary / Payload Info", style="white", ratio=5)

        for pkt in self.recent_packets[-6:]:
            proto = pkt.app_proto or pkt.protocol
            src = f"{pkt.src_ip or pkt.src_mac}:{pkt.src_port or ''}".rstrip(":")
            dst = f"{pkt.dst_ip or pkt.dst_mac}:{pkt.dst_port or ''}".rstrip(":")
            table.add_row(
                pkt.time_str,
                proto,
                src[:22],
                dst[:22],
                f"{pkt.length}B",
                pkt.summary[:60]
            )

        if not self.recent_packets:
            table.add_row("-", "-", "-", "-", "-", "Waiting for packets...")

        return Panel(table, title="[bold]Decoded Live Packet Stream[/bold]", border_style="magenta", box=box.ROUNDED)

    def generate_layout(self) -> Layout:
        """Assembles the full multi-panel dashboard layout."""
        layout = Layout()
        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="bandwidth", size=4),
            Layout(name="middle", size=9),
            Layout(name="diagnostics", size=4),
            Layout(name="packets", size=8)
        )

        layout["middle"].split_row(
            Layout(name="talkers", ratio=1),
            Layout(name="flows", ratio=1)
        )

        layout["header"].update(self._render_header())
        layout["bandwidth"].update(self._render_bandwidth())
        layout["talkers"].update(self._render_talkers())
        layout["flows"].update(self._render_flows())
        layout["diagnostics"].update(self._render_diagnostics())
        layout["packets"].update(self._render_recent_packets())

        return layout
