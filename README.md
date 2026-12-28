# Network Packet Analyzer

A Python-based command-line network packet analyzer built with [Scapy](https://scapy.net/). It captures live packets from a selected network interface, identifies common protocols, displays packet metadata, and exports results to CSV.

## Features

- Live packet capture from a selected network interface
- IPv4 and IPv6 source/destination address extraction
- TCP, UDP, ICMP, DNS, and ARP identification
- TCP source/destination port and flag inspection
- DNS query name display when available
- BPF capture filters (for example, `tcp`, `udp port 53`, `icmp`)
- Protocol display filtering
- Packet count limit
- CSV export with timestamps and packet metadata

## Requirements

- Python 3.9 or newer
- Scapy 2.5+
- Windows: [Npcap](https://npcap.com/#download) installed (enable WinPcap API-compatible mode if prompted)
- Linux/macOS: libpcap or the platform's packet-capture support

## Installation

Clone the repository:

```bash
git clone https://github.com/YOUR-USERNAME/network-packet-analyzer.git
cd network-packet-analyzer
```

Create and activate a virtual environment (recommended):

**Windows PowerShell**
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
```

**Linux**
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Usage

List available interfaces:

```bash
python main.py --list-interfaces
```

Capture packets using the default interface:

```bash
python main.py
```

Capture on a specific interface:

```bash
python main.py --interface "Wi-Fi"
```

Capture only TCP packets using a BPF filter:

```bash
python main.py --interface "Wi-Fi" --filter "tcp"
```

Capture UDP packets and save to a chosen CSV file:

```bash
python main.py --interface "Wi-Fi" --filter "udp" --output captures/udp_packets.csv
```

Display only DNS packets:

```bash
python main.py --interface "Wi-Fi" --protocol DNS
```

Capture 100 packets and stop:

```bash
python main.py --interface "Wi-Fi" --count 100
```

Press `Ctrl+C` to stop an unlimited capture. Captured metadata is saved to `captures/packets.csv` by default.

> Interface names differ by operating system. Use `--list-interfaces` to see the names available on your computer.

## Example output

```text
[2026-12-28 10:30:15.123456 UTC] TCP   192.168.1.10:51522  ->  142.250.190.14:443  74 bytes
       Flags: S
[2026-12-28 10:30:16.234567 UTC] DNS   192.168.1.10:53000  ->  192.168.1.1:53  78 bytes
       Query: example.com.
```

## Project structure

```text
network-packet-analyzer/
├── main.py
├── packet_analyzer.py
├── packet_logger.py
├── requirements.txt
├── README.md
├── .gitignore
└── captures/
    └── .gitkeep
```

## How it works

1. Scapy listens on the selected network interface.
2. Each captured packet is passed to the packet analysis module.
3. The analyzer extracts addresses, protocol, ports, packet length, and selected protocol details.
4. The command-line interface displays the packet summary.
5. The CSV logger saves packet metadata for later review.

## Permissions and responsible use

Packet capture may require administrator/root privileges. Run this tool only on devices and networks you own or have explicit permission to monitor. Captured traffic can contain sensitive information. This project logs packet metadata and does not intentionally save packet payloads.

## Limitations

- Packet visibility depends on the interface, operating system, network configuration, and capture permissions.
- A protocol may be reported as `OTHER` when it is not one of the protocols currently recognized.
- Encrypted application data (such as HTTPS payloads) is not decrypted.
- The tool is intended for learning and authorized network troubleshooting, not covert monitoring.

## License

This project is released under the MIT License. See [LICENSE](LICENSE).
