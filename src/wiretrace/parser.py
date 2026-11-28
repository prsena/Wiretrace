"""
Parse network captures into structured packet records.
"""

from datetime import UTC, datetime
from pathlib import Path

from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet
from scapy.utils import PcapReader

from wiretrace.models import CaptureMetadata, PacketRecord

SUPPORTED_EXTENSIONS = {".pcap", ".pcapng"}
MAX_CAPTURE_SIZE = 25 * 1024 * 1024
MAX_PACKETS = 100_000


class CaptureParseError(Exception):
    """
    Raised when a network capture cannot be processed.
    """


def identify_protocol(packet: Packet) -> str:
    """
    Identify the most relevant supported packet protocol.
    """
    if packet.haslayer(ARP):
        return "ARP"

    if packet.haslayer(DNS):
        return "DNS"

    if packet.haslayer(ICMP):
        return "ICMP"

    if any(layer.__name__.startswith("ICMPv6") for layer in packet.layers()):
        return "ICMPv6"

    if packet.haslayer(TCP):
        return "TCP"

    if packet.haslayer(UDP):
        return "UDP"

    if packet.haslayer(IP):
        return "IPv4"

    if packet.haslayer(IPv6):
        return "IPv6"

    if packet.haslayer(Ether):
        return "Ethernet"

    return "Unknown"


def parse_packet(packet: Packet, number: int) -> PacketRecord:
    """
    Convert a Scapy packet into a structured packet record.
    """

    source_ip = None
    destination_ip = None
    source_mac = None
    destination_mac = None
    source_port = None
    destination_port = None
    transport_protocol = None
    tcp_flags = None
    ttl = None

    if packet.haslayer(Ether):
        ethernet = packet[Ether]
        source_mac = ethernet.src
        destination_mac = ethernet.dst

    if packet.haslayer(IP):
        ipv4 = packet[IP]
        source_ip = ipv4.src
        destination_ip = ipv4.dst
        ttl = int(ipv4.ttl)

    elif packet.haslayer(IPv6):
        ipv6 = packet[IPv6]
        source_ip = ipv6.src
        destination_ip = ipv6.dst
        ttl = int(ipv6.hlim)

    elif packet.haslayer(ARP):
        arp = packet[ARP]
        source_ip = arp.psrc
        destination_ip = arp.pdst

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        source_port = int(tcp.sport)
        destination_port = int(tcp.dport)
        transport_protocol = "TCP"
        tcp_flags = str(tcp.flags)

    elif packet.haslayer(UDP):
        udp = packet[UDP]
        source_port = int(udp.sport)
        destination_port = int(udp.dport)
        transport_protocol = "UDP"

    raw_bytes = packet.original or bytes(packet)

    return PacketRecord(
        number=number,
        timestamp=datetime.fromtimestamp(
            float(packet.time),
            tz=UTC,
        ),
        length=len(raw_bytes),
        protocol=identify_protocol(packet),
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_mac=source_mac,
        destination_mac=destination_mac,
        source_port=source_port,
        destination_port=destination_port,
        transport_protocol=transport_protocol,
        tcp_flags=tcp_flags,
        ttl=ttl,
        summary=packet.summary(),
        raw_bytes=raw_bytes,
    )


def parse_capture(
    path: str | Path,
) -> tuple[CaptureMetadata, list[PacketRecord]]:
    """
    Read a capture file and return its metadata and packets.
    """

    capture_path = Path(path)

    if capture_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise CaptureParseError("Unsupported capture file format.")

    if not capture_path.is_file():
        raise CaptureParseError("Capture file does not exist.")

    records: list[PacketRecord] = []

    try:
        file_size = capture_path.stat().st_size

        if file_size > MAX_CAPTURE_SIZE:
            raise CaptureParseError("Capture exceeds the 25 MB size limit.")

        with PcapReader(str(capture_path)) as reader:
            for number, packet in enumerate(reader, start=1):
                if number > MAX_PACKETS:
                    raise CaptureParseError("Capture exceeds the 100,000 packet limit.")

                records.append(parse_packet(packet, number))

    except CaptureParseError:
        raise

    except Exception as exc:
        raise CaptureParseError("Unable to read the network capture.") from exc

    start_time = min(
        (record.timestamp for record in records),
        default=None,
    )

    end_time = max(
        (record.timestamp for record in records),
        default=None,
    )

    metadata = CaptureMetadata(
        filename=capture_path.name,
        file_size=file_size,
        packet_count=len(records),
        start_time=start_time,
        end_time=end_time,
    )

    return metadata, records
