#!/usr/bin/env python3
"""Network Packet Analyzer - command-line packet capture and inspection tool."""

from __future__ import annotations

import argparse
import csv
import sys
from datetime import datetime
from pathlib import Path

from scapy.all import AsyncSniffer, conf, get_if_list
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.dns import DNS
from scapy.layers.l2 import Ether, ARP

from packet_analyzer import analyze_packet
from packet_logger import CsvPacketLogger

BANNER = r"""
 _   _      _                      _    
| \ | | ___| |___      _____  _ __| | __
|  \| |/ _ \ __\ \ /\ / / _ \| '__| |/ /
| |\  |  __/ |_ \ V  V / (_) | |  |   <
|_| \_|\___|\__| \_/\_/ \___/|_|  |_|\_\
              PACKET ANALYZER
"""


def parse_args():
    parser = argparse.ArgumentParser(
        description="Capture and analyze network packets on an authorized interface."
    )
    parser.add_argument("-i", "--interface", help="Network interface to capture on")
    parser.add_argument(
        "-f", "--filter", default="",
        help='BPF capture filter, e.g. "tcp", "udp port 53", or "icmp"'
    )
    parser.add_argument(
        "-p", "--protocol", choices=["ALL", "TCP", "UDP", "ICMP", "DNS", "ARP"],
        default="ALL", help="Display only this protocol"
    )
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="Stop after this many matching packets (0 = unlimited)")
    parser.add_argument("-o", "--output", default="captures/packets.csv",
                        help="CSV output path (default: captures/packets.csv)")
    parser.add_argument("--list-interfaces", action="store_true",
                        help="List available interfaces and exit")
    return parser.parse_args()


def list_interfaces():
    print("\nAvailable network interfaces:")
    for index, iface in enumerate(get_if_list(), start=1):
        print(f"  {index}. {iface}")
    print("\nUse: python main.py --interface INTERFACE_NAME")


def print_packet(info):
    stamp = info["timestamp"]
    print(
        f'[{stamp}] {info["protocol"]:<5} '
        f'{info["source"]}:{info["source_port"] or "-"}  ->  '
        f'{info["destination"]}:{info["destination_port"] or "-"}  '
        f'{info["length"]} bytes'
    )
    if info["details"]:
        print(f'       {info["details"]}')


def main():
    args = parse_args()
    print(BANNER)

    if args.list_interfaces:
        list_interfaces()
        return

    if args.count < 0:
        print("Error: --count cannot be negative.", file=sys.stderr)
        raise SystemExit(2)

    interface = args.interface or conf.iface
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    logger = CsvPacketLogger(output)
    captured = 0

    print(f"Interface : {interface}")
    print(f"Filter    : {args.filter or 'none'}")
    print(f"Protocol  : {args.protocol}")
    print(f"CSV file  : {output}")
    print("\nCapturing packets. Press Ctrl+C to stop.\n")

    def handle_packet(packet):
        nonlocal captured
        info = analyze_packet(packet)
        if args.protocol != "ALL" and info["protocol"] != args.protocol:
            return
        logger.write(info)
        captured += 1
        print_packet(info)
        if args.count and captured >= args.count:
            sniffer.stop()

    sniffer = AsyncSniffer(
        iface=interface,
        filter=args.filter or None,
        prn=handle_packet,
        store=False,
    )

    try:
        sniffer.start()
        while sniffer.running:
            sniffer.join(timeout=0.5)
    except KeyboardInterrupt:
        print("\nStopping capture...")
        if sniffer.running:
            sniffer.stop()
    except Exception as exc:
        print(f"\nCapture error: {exc}", file=sys.stderr)
        print("Check the interface name, capture permissions, and Npcap/libpcap installation.")
        raise SystemExit(1)
    finally:
        logger.close()

    print(f"\nCapture complete. {captured} packet(s) saved to {output}.")


if __name__ == "__main__":
    main()
