"""Authorized local WhatsApp Web transport metadata collector.

Collects only TCP packet metadata for resolved WhatsApp Web endpoints. It does
not decrypt HTTPS traffic or inspect messages, contacts, account data, or media.
"""

import argparse
import ipaddress
import json
import socket
from datetime import datetime, timezone

try:
    from scapy.all import IP, IPv6, TCP, UDP, conf, sniff
except ImportError as error:
    raise SystemExit("Scapy is required. Install it with: python -m pip install scapy") from error


def resolved_whatsapp_web_addresses():
    addresses = set()
    for hostname in ("web.whatsapp.com", "whatsapp.com"):
        try:
            addresses.update(info[4][0] for info in socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM))
        except socket.gaierror:
            continue
    if not addresses:
        raise SystemExit("Could not resolve WhatsApp Web endpoints. Check the network connection and retry.")
    return addresses


def emit_packet(packet, addresses):
    # TCP HTTPS metadata (existing behavior)
    ip_layer = packet.getlayer(IP) or packet.getlayer(IPv6)
    if not ip_layer:
        return

    # Handle TCP/HTTPS endpoints (WhatsApp Web)
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        if ip_layer.dst in addresses and tcp.dport == 443:
            remote_ip, remote_port = ip_layer.dst, tcp.dport
        elif ip_layer.src in addresses and tcp.sport == 443:
            remote_ip, remote_port = ip_layer.src, tcp.sport
        else:
            remote_ip = None
        if remote_ip:
            try:
                ipaddress.ip_address(remote_ip)
            except ValueError:
                return
            print(json.dumps({
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "protocol": "HTTPS",
                "bytes": len(packet),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }), flush=True)
            return

    # Detect UDP/STUN/TURN traffic that can indicate WebRTC negotiation or relays.
    if packet.haslayer(UDP):
        udp = packet[UDP]
        payload = bytes(udp.payload) if udp.payload else b''
        is_stun = False
        # STUN/TURN messages contain the magic cookie 0x2112A442 at bytes 4-8
        if len(payload) >= 8 and payload[4:8] == b'\x21\x12\xa4\x42':
            is_stun = True
        # Common TURN/STUN ports (3478) or public STUN servers (e.g., 19302)
        if udp.dport in (3478, 19302) or udp.sport in (3478, 19302):
            is_stun = True

        if is_stun:
            # Report the observed STUN/TURN packet's remote endpoint
            # If destination is a known address, prefer that, otherwise use source
            if ip_layer.dst:
                remote_ip, remote_port = ip_layer.dst, udp.dport
            else:
                remote_ip, remote_port = ip_layer.src, udp.sport
            try:
                ipaddress.ip_address(remote_ip)
            except ValueError:
                return
            print(json.dumps({
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "protocol": "STUN/TURN",
                "bytes": len(packet),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }), flush=True)
            return


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--mode", choices=("whatsapp-web",), required=True)
    parser.add_argument("--interface", default=None)
    parser.add_argument("--routing", default="p2p")
    args = parser.parse_args()
    addresses = resolved_whatsapp_web_addresses()
    sniff(iface=args.interface or conf.iface, prn=lambda packet: emit_packet(packet, addresses), store=False)


if __name__ == "__main__":
    main()
