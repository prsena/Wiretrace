"""
Unit tests for the network capture parsing engine.
"""

from datetime import UTC
from pathlib import Path

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from wiretrace import parser
from wiretrace.parser import (
    CaptureParseError,
    identify_protocol,
    parse_capture,
    parse_packet,
)

SAMPLE_DIR = Path(__file__).resolve().parents[1] / "data" / "samples"


@pytest.mark.parametrize(
    ("packet", "expected"),
    [
        (Ether() / ARP(), "ARP"),
        (IP() / UDP() / DNS(qd=DNSQR(qname="example.com")), "DNS"),
        (IP() / ICMP(), "ICMP"),
        (IPv6() / ICMPv6EchoRequest(), "ICMPv6"),
        (IP() / TCP(), "TCP"),
        (IP() / UDP(), "UDP"),
        (IP(), "IPv4"),
        (IPv6(), "IPv6"),
        (Ether(), "Ethernet"),
        (Raw(load=b"unknown"), "Unknown"),
    ],
)
def test_identify_protocol(packet, expected: str) -> None:
    """
    Verify identification of supported network protocols.
    """
    assert identify_protocol(packet) == expected


def test_parse_tcp_packet() -> None:
    """
    Verify extraction of TCP packet information.
    """
    packet = (
        Ether(
            src="02:00:00:00:00:10",
            dst="02:00:00:00:00:20",
        )
        / IP(
            src="192.0.2.10",
            dst="192.0.2.20",
            ttl=64,
        )
        / TCP(
            sport=49152,
            dport=443,
            flags="S",
        )
    )

    record = parse_packet(packet, number=1)

    assert record.number == 1
    assert record.protocol == "TCP"
    assert record.transport_protocol == "TCP"
    assert record.source_ip == "192.0.2.10"
    assert record.destination_ip == "192.0.2.20"
    assert record.source_mac == "02:00:00:00:00:10"
    assert record.destination_mac == "02:00:00:00:00:20"
    assert record.source_port == 49152
    assert record.destination_port == 443
    assert record.tcp_flags == "S"
    assert record.ttl == 64
    assert record.timestamp.tzinfo == UTC
    assert record.length == len(bytes(packet))
    assert record.raw_bytes == bytes(packet)


def test_parse_dns_packet() -> None:
    """
    Verify application and transport protocol separation.
    """
    packet = (
        IP(src="192.0.2.10", dst="192.0.2.53")
        / UDP(sport=53001, dport=53)
        / DNS(qd=DNSQR(qname="example.com"))
    )

    record = parse_packet(packet, number=1)

    assert record.protocol == "DNS"
    assert record.transport_protocol == "UDP"
    assert record.source_port == 53001
    assert record.destination_port == 53
    assert record.tcp_flags is None


def test_parse_ipv6_packet() -> None:
    """
    Verify extraction of IPv6 addresses and hop limit.
    """
    packet = IPv6(
        src="2001:db8::10",
        dst="2001:db8::20",
        hlim=32,
    ) / TCP(sport=49152, dport=443)

    record = parse_packet(packet, number=1)

    assert record.source_ip == "2001:db8::10"
    assert record.destination_ip == "2001:db8::20"
    assert record.ttl == 32
    assert record.protocol == "TCP"


def test_parse_icmp_packet() -> None:
    """
    Verify handling of packets without transport ports.
    """
    packet = IP() / ICMP()

    record = parse_packet(packet, number=1)

    assert record.protocol == "ICMP"
    assert record.source_port is None
    assert record.destination_port is None
    assert record.tcp_flags is None


def test_parse_arp_packet() -> None:
    """
    Verify extraction of ARP protocol addresses.
    """
    packet = ARP(
        psrc="192.0.2.10",
        pdst="192.0.2.20",
    )

    record = parse_packet(packet, number=1)

    assert record.protocol == "ARP"
    assert record.source_ip == "192.0.2.10"
    assert record.destination_ip == "192.0.2.20"
    assert record.source_port is None
    assert record.destination_port is None
    assert record.ttl is None


@pytest.mark.parametrize(
    ("filename", "expected_count", "expected_duration"),
    [
        ("normal_traffic.pcap", 9, 2.0),
        ("mixed_traffic.pcapng", 12, 2.75),
        ("suspicious_traffic.pcap", 29, 7.0),
    ],
)
def test_parse_sample_capture(
    filename: str,
    expected_count: int,
    expected_duration: float,
) -> None:
    """
    Verify parsing of bundled synthetic captures.
    """
    path = SAMPLE_DIR / filename
    metadata, records = parse_capture(path)

    assert metadata.filename == filename
    assert metadata.file_size == path.stat().st_size
    assert metadata.packet_count == expected_count
    assert len(records) == expected_count
    assert metadata.duration_seconds == pytest.approx(expected_duration)

    assert [record.number for record in records] == list(range(1, expected_count + 1))


def test_unsupported_file_format(tmp_path: Path) -> None:
    """
    Verify rejection of unsupported file extensions.
    """
    path = tmp_path / "invalid.txt"
    path.write_text("Not a network capture")

    with pytest.raises(
        CaptureParseError,
        match="Unsupported capture file format",
    ):
        parse_capture(path)


def test_missing_capture_file(tmp_path: Path) -> None:
    """
    Verify handling of nonexistent capture files.
    """
    path = tmp_path / "missing.pcap"

    with pytest.raises(
        CaptureParseError,
        match="Capture file does not exist",
    ):
        parse_capture(path)


def test_invalid_capture_file(tmp_path: Path) -> None:
    """
    Verify handling of invalid capture contents.
    """
    path = tmp_path / "invalid.pcap"
    path.write_bytes(b"Not a valid capture")

    with pytest.raises(
        CaptureParseError,
        match="Unable to read the network capture",
    ):
        parse_capture(path)


def test_empty_capture(tmp_path: Path) -> None:
    """
    Verify handling of a valid capture containing no packets.
    """
    path = tmp_path / "empty.pcap"

    # Valid little-endian PCAP global header with Ethernet link type
    path.write_bytes(bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"))

    metadata, records = parse_capture(path)

    assert records == []
    assert metadata.packet_count == 0
    assert metadata.start_time is None
    assert metadata.end_time is None
    assert metadata.duration_seconds == 0.0


def test_capture_size_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify enforcement of the capture file size limit.
    """
    monkeypatch.setattr(parser, "MAX_CAPTURE_SIZE", 1)

    with pytest.raises(
        CaptureParseError,
        match="Capture exceeds the 25 MB size limit",
    ):
        parse_capture(SAMPLE_DIR / "normal_traffic.pcap")


def test_capture_packet_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify enforcement of the maximum packet count.
    """
    monkeypatch.setattr(parser, "MAX_PACKETS", 2)

    with pytest.raises(
        CaptureParseError,
        match="Capture exceeds the 100,000 packet limit",
    ):
        parse_capture(SAMPLE_DIR / "normal_traffic.pcap")
