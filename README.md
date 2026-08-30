# PyNetAnalyzer - Enterprise Modular Network Analysis & Diagnostic CLI Tool

A feature-rich, modular, CLI-first Network Analysis, Bandwidth Monitoring, and Diagnostic Suite built in **Python**, **Scapy**, and **Rich**.

---

## 🌟 Key Capabilities

### 1. Promiscuous Mode Packet Capture & Interface Discovery
- Captures all traffic traversing the local network segment using Scapy (`conf.sniff_promisc = 1`).
- Lists all active/virtual network adapters with IPv4/IPv6, MAC, and hardware descriptions.
- Thread-safe packet buffering with real-time distribution hooks.

### 2. Multi-Layer Protocol Decoding
- **Layer 2 / 2.5**: Ethernet II, ARP (Who-has / is-at resolution).
- **Layer 3**: IPv4, IPv6 (TTL/Hop Limit, Protocol ID).
- **Layer 4**: 
  - **TCP**: SYN/ACK/FIN/RST/PSH/URG flags, sequence & acknowledgement tracking, window size.
  - **UDP**: Source & destination port routing.
  - **ICMP**: Echo Requests/Replies, TTL Exceeded, Destination Unreachable.
- **Application Layer**:
  - **HTTP**: Request methods (`GET`, `POST`, `PUT`, etc.), URIs, Host headers, status codes.
  - **DNS**: Transaction ID, Query name, record types (`A`, `AAAA`, `CNAME`, `MX`, `TXT`), Answer resolution.
  - **TLS / HTTPS**: Deep ClientHello Server Name Indication (**SNI**) extraction.
  - **Services**: SSH, FTP, SMTP, DHCP, NTP, SSDP, mDNS, MySQL, Redis, MongoDB.

### 3. Traffic & Bandwidth Monitoring
- Real-time bitrates (**Kbps / Mbps**) and packet rates (**PPS**).
- Sliding-window traffic history with live ASCII sparkline graphing.
- Protocol distribution percentage breakdown.

### 4. Top Talkers Identification
- Automatically pinpoints endpoints and host pairs consuming the highest bandwidth.
- Maps IP addresses to domain names via intercepted DNS responses and TLS SNI records.
- Bidirectional metrics: Sent Volume, Received Volume, Total Volume, Share %, Packet Count.

### 5. Flow Technologies Integration (NetFlow / IPFIX Engine)
- Tracks 5-tuple conversations: `(src_ip, src_port, dst_ip, dst_port, protocol)`.
- Flow lifecycle tracking (`ACTIVE`, `CLOSED`, `TIMED_OUT`).
- Forward/Reverse byte & packet counters, throughput calculation, and JSON/IPFIX export.

### 6. Diagnostics, Latency & Troubleshooting
- **TCP 3-Way Handshake RTT**: Measures delta between `SYN` and `SYN+ACK`.
- **DNS Query Latency**: Measures transaction response times.
- **TCP Retransmissions**: Flags packet loss by detecting duplicate sequence numbers.
- **Connection Resets**: Tracks anomalous TCP `RST` teardowns.
- **Path Analysis (Traceroute)**: Hop-by-hop ICMP TTL probing to isolate network bottlenecks and routing loops.

### 7. Advanced Filtering
- Standard **BPF** filters (e.g. `tcp port 443`, `src net 192.168.1.0/24`).
- **Payload RegEx Matching**: Search HTTP headers, credentials, error strings, or payloads.
- Multi-criteria filtering by IP, Port, Min/Max packet length, and TCP flags.

---

## 📁 Modular Project Structure

```
.
├── main.py                     # Unified CLI entrypoint & subcommands
├── test_analyzer.py            # Comprehensive unit test suite
├── requirements.txt            # Python dependencies
├── README.md                   # Complete documentation
└── netanalyzer/
    ├── __init__.py
    ├── core/
    │   ├── __init__.py
    │   ├── sniffer.py          # Promiscuous capture, background workers, interfaces
    │   └── decoder.py          # Deep protocol dissection & payload decoders
    ├── analytics/
    │   ├── __init__.py
    │   ├── bandwidth.py        # Real-time bps/pps monitoring & sparklines
    │   ├── talkers.py          # Top Talkers & host pair aggregation
    │   ├── flow_engine.py      # 5-tuple NetFlow / IPFIX conversation engine
    │   └── diagnostics.py      # Latency (RTT), retransmissions & path traceroute
    ├── filters/
    │   ├── __init__.py
    │   └── filter_engine.py    # Multi-criteria filter & RegEx payload engine
    └── ui/
        ├── __init__.py
        ├── dashboard.py        # Rich live multi-panel TUI dashboard
        └── cli_views.py        # Colorized CLI tables, trees & hexdumps
```

---

## 🚀 Installation & Setup

```bash
# Clone the repository
git clone git@github.com:KARTHIK-KG/PyNetAnalyzer.git
cd PyNetAnalyzer

# Install dependencies
pip install -r requirements.txt
```

---

## 💻 CLI Commands & Usage

### 1. View Network Interfaces
```bash
python main.py interfaces
```

### 2. Launch Real-Time TUI Dashboard
```bash
# Live traffic capture on default adapter
python main.py dashboard

# Specific interface with BPF filter
python main.py dashboard -i "Wi-Fi" -f "tcp port 80 or tcp port 443"

# Simulated traffic (ideal for test environments or dry runs)
python main.py dashboard --simulate
```

### 3. Live Packet Sniffing & Hexdump
```bash
# Stream decoded packets
python main.py sniff

# Sniff with payload RegEx search
python main.py sniff -r "(?i)password|login|authorization"

# Deep packet dissection tree with payload hexdump
python main.py sniff -c 10 --details --hexdump

# Save captured stream to PCAP file
python main.py sniff -c 100 -w capture.pcap
```

### 4. Top Talkers Analysis
```bash
# Sample traffic for 10 seconds and report top bandwidth consumers
python main.py talkers -t 10 --limit 15
```

### 5. NetFlow / IPFIX 5-Tuple Flow Tracker
```bash
# Monitor active 5-tuple flows
python main.py flows -t 10
```

### 6. Latency & Diagnostic Health Troubleshooting
```bash
# Measure TCP handshake RTT, DNS latency, and retransmissions
python main.py diagnose -t 10 --threshold 80.0
```

### 7. Path Analysis / Traceroute
```bash
# Trace route and measure hop latencies
python main.py trace 8.8.8.8 --max-hops 20
```

### 8. PCAP File Replay & Offline Analysis
```bash
# Replay and analyze any existing PCAP / PCAPNG capture
python main.py replay capture.pcap
```

---

## 🧪 Running Automated Tests
```bash
python test_analyzer.py
```
