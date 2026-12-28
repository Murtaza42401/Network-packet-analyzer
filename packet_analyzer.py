"""Packet parsing and protocol identification."""

from datetime import datetime, timezone

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.dns import DNS
from scapy.layers.l2 import Ether, ARP


def analyze_packet(packet):
    source = "N/A"
    destination = "N/A"
    source_port = ""
    destination_port = ""
    protocol = "OTHER"
    details = []

    if IP in packet:
        source = packet[IP].src
        destination = packet[IP].dst
    elif IPv6 in packet:
        source = packet[IPv6].src
        destination = packet[IPv6].dst
    elif ARP in packet:
        source = packet[ARP].psrc
        destination = packet[ARP].pdst
        protocol = "ARP"
        details.append(f"ARP operation: {packet[ARP].op}")

    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport
        flags = str(packet[TCP].flags)
        details.append(f"Flags: {flags}")
    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport
    elif ICMP in packet:
        protocol = "ICMP"
        details.append(f"Type: {packet[ICMP].type}, Code: {packet[ICMP].code}")

    if DNS in packet:
        protocol = "DNS"
        dns = packet[DNS]
        if dns.qd and getattr(dns.qd, "qname", None):
            query = dns.qd.qname
            if isinstance(query, bytes):
                query = query.decode("utf-8", errors="replace")
            details.append(f"Query: {query}")

    timestamp = datetime.fromtimestamp(float(packet.time), tz=timezone.utc)
    return {
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S.%f UTC"),
        "protocol": protocol,
        "source": source,
        "destination": destination,
        "source_port": source_port,
        "destination_port": destination_port,
        "length": len(packet),
        "details": "; ".join(details),
    }
