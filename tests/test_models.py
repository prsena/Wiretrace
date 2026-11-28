"""
Unit tests for packet and capture data models.
"""

from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta

import pytest

from wiretrace.models import CaptureMetadata, PacketRecord


def test_packet_record_creation() -> None:
    """
    Verify that packet information is stored correctly.
    """
    packet = PacketRecord(
        number=1,
        timestamp=datetime(2026, 11, 28, tzinfo=UTC),
        length=74,
        protocol="TCP",
        source_ip="192.168.1.10",
        destination_ip="192.168.1.20",
        source_port=49152,
        destination_port=443,
        transport_protocol="TCP",
        tcp_flags="S",
    )

    assert packet.number == 1
    assert packet.length == 74
    assert packet.protocol == "TCP"
    assert packet.source_ip == "192.168.1.10"
    assert packet.destination_ip == "192.168.1.20"
    assert packet.source_port == 49152
    assert packet.destination_port == 443
    assert packet.transport_protocol == "TCP"
    assert packet.tcp_flags == "S"


def test_packet_record_optional_fields() -> None:
    """
    Verify default values for unavailable packet information.
    """
    packet = PacketRecord(
        number=1,
        timestamp=datetime(2026, 11, 28, tzinfo=UTC),
        length=42,
        protocol="ARP",
    )

    assert packet.source_ip is None
    assert packet.destination_ip is None
    assert packet.source_mac is None
    assert packet.destination_mac is None
    assert packet.source_port is None
    assert packet.destination_port is None
    assert packet.transport_protocol is None
    assert packet.tcp_flags is None
    assert packet.ttl is None
    assert packet.summary == ""
    assert packet.raw_bytes == b""


def test_packet_record_is_immutable() -> None:
    """
    Verify that extracted packet records cannot be modified.
    """
    packet = PacketRecord(
        number=1,
        timestamp=datetime(2026, 11, 28, tzinfo=UTC),
        length=74,
        protocol="TCP",
    )

    with pytest.raises(FrozenInstanceError):
        packet.length = 100


def test_capture_metadata_creation() -> None:
    """
    Verify that capture metadata is stored correctly.
    """
    metadata = CaptureMetadata(
        filename="sample.pcap",
        file_size=1024,
        packet_count=10,
    )

    assert metadata.filename == "sample.pcap"
    assert metadata.file_size == 1024
    assert metadata.packet_count == 10


def test_capture_duration() -> None:
    """
    Verify capture duration calculation.
    """
    start = datetime(2026, 11, 28, tzinfo=UTC)
    end = start + timedelta(seconds=120)

    metadata = CaptureMetadata(
        filename="sample.pcap",
        file_size=1024,
        packet_count=10,
        start_time=start,
        end_time=end,
    )

    assert metadata.duration_seconds == 120.0


def test_empty_capture_duration() -> None:
    """
    Verify duration when capture timestamps are unavailable.
    """
    metadata = CaptureMetadata(
        filename="empty.pcap",
        file_size=24,
        packet_count=0,
    )

    assert metadata.duration_seconds == 0.0
