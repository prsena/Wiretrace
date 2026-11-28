"""
Generate synthetic network captures for offline testing.
"""

from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw
from scapy.utils import PcapNgWriter, wrpcap

OUTPUT_DIR = Path(__file__).resolve().parents[1] / "data" / "samples"

BASE_TIMESTAMP = 1795824000

CLIENT_IP = "192.0.2.10"
SERVER_IP = "192.0.2.20"
DNS_IP = "192.0.2.53"

CLIENT_MAC = "02:00:00:00:00:10"
SERVER_MAC = "02:00:00:00:00:20"
DNS_MAC = "02:00:00:00:00:53"


def assign_timestamps(packets: list[Packet]) -> None:
    """
    Assign deterministic timestamps to synthetic packets.
    """
    for index, packet in enumerate(packets):
        packet.time = BASE_TIMESTAMP + index * 0.25


def generate_normal_traffic() -> list[Packet]:
    """
    Create representative normal network traffic.
    """
    packets = [
        # ARP request
        Ether(
            src=CLIENT_MAC,
            dst="ff:ff:ff:ff:ff:ff",
        )
        / ARP(
            op=1,
            hwsrc=CLIENT_MAC,
            psrc=CLIENT_IP,
            pdst=SERVER_IP,
        ),
        # ARP response
        Ether(src=SERVER_MAC, dst=CLIENT_MAC)
        / ARP(
            op=2,
            hwsrc=SERVER_MAC,
            hwdst=CLIENT_MAC,
            psrc=SERVER_IP,
            pdst=CLIENT_IP,
        ),
        # DNS query
        Ether(src=CLIENT_MAC, dst=DNS_MAC)
        / IP(src=CLIENT_IP, dst=DNS_IP)
        / UDP(sport=53001, dport=53)
        / DNS(
            rd=1,
            qd=DNSQR(qname="example.com"),
        ),
        # TCP SYN
        Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        / IP(src=CLIENT_IP, dst=SERVER_IP)
        / TCP(sport=49152, dport=443, flags="S", seq=100),
        # TCP SYN-ACK
        Ether(src=SERVER_MAC, dst=CLIENT_MAC)
        / IP(src=SERVER_IP, dst=CLIENT_IP)
        / TCP(
            sport=443,
            dport=49152,
            flags="SA",
            seq=200,
            ack=101,
        ),
        # TCP ACK
        Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        / IP(src=CLIENT_IP, dst=SERVER_IP)
        / TCP(
            sport=49152,
            dport=443,
            flags="A",
            seq=101,
            ack=201,
        ),
        # UDP data
        Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        / IP(src=CLIENT_IP, dst=SERVER_IP)
        / UDP(sport=50000, dport=50001)
        / Raw(load=b"Synthetic UDP payload"),
        # ICMP echo request
        Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        / IP(src=CLIENT_IP, dst=SERVER_IP)
        / ICMP(type=8),
        # ICMP echo reply
        Ether(src=SERVER_MAC, dst=CLIENT_MAC)
        / IP(src=SERVER_IP, dst=CLIENT_IP)
        / ICMP(type=0),
    ]

    assign_timestamps(packets)
    return packets


def generate_mixed_traffic() -> list[Packet]:
    """
    Create a capture containing IPv4 and IPv6 traffic.
    """
    packets = generate_normal_traffic()

    packets.extend(
        [
            Ether(src=CLIENT_MAC, dst=SERVER_MAC)
            / IPv6(
                src="2001:db8::10",
                dst="2001:db8::20",
            )
            / TCP(sport=49153, dport=443, flags="S"),
            Ether(src=CLIENT_MAC, dst=SERVER_MAC)
            / IPv6(
                src="2001:db8::10",
                dst="2001:db8::20",
            )
            / UDP(sport=50000, dport=50001)
            / Raw(load=b"Synthetic IPv6 payload"),
            Ether(src=CLIENT_MAC, dst=SERVER_MAC)
            / IPv6(
                src="2001:db8::10",
                dst="2001:db8::20",
            )
            / ICMPv6EchoRequest(),
        ]
    )

    assign_timestamps(packets)
    return packets


def generate_suspicious_traffic() -> list[Packet]:
    """
    Create offline traffic for testing detection heuristics.
    """
    packets = generate_normal_traffic()

    # Synthetic repeated SYN packets for detection testing.
    for port in range(8000, 8020):
        packets.append(
            Ether(src=CLIENT_MAC, dst=SERVER_MAC)
            / IP(src=CLIENT_IP, dst=SERVER_IP)
            / TCP(
                sport=51000,
                dport=port,
                flags="S",
            )
        )

    assign_timestamps(packets)
    return packets


def main() -> None:
    """
    Write all synthetic sample captures to disk.
    """
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    normal = generate_normal_traffic()
    mixed = generate_mixed_traffic()
    suspicious = generate_suspicious_traffic()

    wrpcap(str(OUTPUT_DIR / "normal_traffic.pcap"), normal)

    writer = PcapNgWriter(str(OUTPUT_DIR / "mixed_traffic.pcapng"))
    try:
        for packet in mixed:
            writer.write(packet)
    finally:
        writer.close()

    wrpcap(
        str(OUTPUT_DIR / "suspicious_traffic.pcap"),
        suspicious,
    )

    print(f"Generated normal_traffic.pcap: {len(normal)} packets")
    print(f"Generated mixed_traffic.pcapng: {len(mixed)} packets")
    print(f"Generated suspicious_traffic.pcap: {len(suspicious)} packets")


if __name__ == "__main__":
    main()
