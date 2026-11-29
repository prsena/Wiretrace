"""
Unit tests for network traffic analysis.
"""

from datetime import UTC, datetime, timedelta

import pytest

from wiretrace.analysis import (
    MAX_TIMELINE_BINS,
    build_network_graph,
    get_capture_statistics,
    get_connections,
    get_host_statistics,
    get_port_statistics,
    get_protocol_distribution,
    get_top_talkers,
    get_traffic_timeline,
)
from wiretrace.models import CaptureMetadata, PacketRecord


@pytest.fixture
def sample_packets() -> list[PacketRecord]:
    """
    Provide deterministic packet records for analysis tests.
    """
    start = datetime(2026, 11, 28, tzinfo=UTC)

    return [
        PacketRecord(
            number=1,
            timestamp=start,
            length=60,
            protocol="TCP",
            source_ip="192.0.2.10",
            destination_ip="192.0.2.20",
            source_port=50000,
            destination_port=443,
            transport_protocol="TCP",
        ),
        PacketRecord(
            number=2,
            timestamp=start + timedelta(seconds=0.5),
            length=100,
            protocol="TCP",
            source_ip="192.0.2.20",
            destination_ip="192.0.2.10",
            source_port=443,
            destination_port=50000,
            transport_protocol="TCP",
        ),
        PacketRecord(
            number=3,
            timestamp=start + timedelta(seconds=2),
            length=80,
            protocol="DNS",
            source_ip="192.0.2.10",
            destination_ip="192.0.2.53",
            source_port=53000,
            destination_port=53,
            transport_protocol="UDP",
        ),
    ]


@pytest.fixture
def sample_metadata(
    sample_packets: list[PacketRecord],
) -> CaptureMetadata:
    """
    Provide metadata corresponding to the sample packets.
    """
    return CaptureMetadata(
        filename="test.pcap",
        file_size=300,
        packet_count=len(sample_packets),
        start_time=sample_packets[0].timestamp,
        end_time=sample_packets[-1].timestamp,
    )


def test_capture_statistics(
    sample_metadata: CaptureMetadata,
    sample_packets: list[PacketRecord],
) -> None:
    """
    Verify aggregate capture statistics.
    """
    stats = get_capture_statistics(
        sample_metadata,
        sample_packets,
    )

    assert stats["total_packets"] == 3
    assert stats["total_bytes"] == 240
    assert stats["unique_hosts"] == 3
    assert stats["duration_seconds"] == 2.0
    assert stats["average_packet_size"] == 80.0
    assert stats["packets_per_second"] == 1.5
    assert stats["bytes_per_second"] == 120.0


def test_empty_capture_statistics() -> None:
    """
    Verify that empty captures produce zero statistics.
    """
    metadata = CaptureMetadata(
        filename="empty.pcap",
        file_size=24,
        packet_count=0,
    )

    stats = get_capture_statistics(metadata, [])

    assert all(value == 0 for value in stats.values())


def test_zero_duration_capture(
    sample_packets: list[PacketRecord],
) -> None:
    """
    Ensure zero-duration captures avoid division by zero.
    """
    packet = sample_packets[0]

    metadata = CaptureMetadata(
        filename="single.pcap",
        file_size=100,
        packet_count=1,
        start_time=packet.timestamp,
        end_time=packet.timestamp,
    )

    stats = get_capture_statistics(metadata, [packet])

    assert stats["total_packets"] == 1
    assert stats["average_packet_size"] == 60.0
    assert stats["packets_per_second"] == 0.0
    assert stats["bytes_per_second"] == 0.0


def test_protocol_distribution(
    sample_packets: list[PacketRecord],
) -> None:
    """
    Verify protocol counts, bytes, and percentages.
    """
    result = get_protocol_distribution(sample_packets)
    protocols = result.set_index("protocol")

    assert len(result) == 2

    assert protocols.loc["TCP", "packet_count"] == 2
    assert protocols.loc["TCP", "byte_count"] == 160
    assert protocols.loc["TCP", "percentage"] == pytest.approx(200 / 3)

    assert protocols.loc["DNS", "packet_count"] == 1
    assert protocols.loc["DNS", "byte_count"] == 80

    assert result["percentage"].sum() == pytest.approx(100.0)
    assert result["byte_count"].sum() == 240


def test_empty_protocol_distribution() -> None:
    """
    Verify that empty results preserve the expected columns.
    """
    result = get_protocol_distribution([])

    assert result.empty
    assert list(result.columns) == [
        "protocol",
        "packet_count",
        "byte_count",
        "percentage",
    ]


def test_host_statistics(
    sample_packets: list[PacketRecord],
) -> None:
    """
    Verify directional host traffic statistics.
    """
    result = get_host_statistics(sample_packets)
    hosts = result.set_index("ip_address")

    assert len(result) == 3

    client = hosts.loc["192.0.2.10"]

    assert client["packets_sent"] == 2
    assert client["packets_received"] == 1
    assert client["bytes_sent"] == 140
    assert client["bytes_received"] == 100
    assert client["total_packets"] == 3
    assert client["total_bytes"] == 240

    dns = hosts.loc["192.0.2.53"]

    assert dns["packets_sent"] == 0
    assert dns["packets_received"] == 1


def test_empty_host_statistics() -> None:
    """
    Verify that an empty capture has no hosts.
    """
    assert get_host_statistics([]).empty


def test_host_statistics_missing_addresses() -> None:
    """
    Verify that packets without IP addresses are handled.
    """
    packet = PacketRecord(
        number=1,
        timestamp=datetime(2026, 11, 28, tzinfo=UTC),
        length=42,
        protocol="Ethernet",
    )

    assert get_host_statistics([packet]).empty


def test_top_talkers(
    sample_packets: list[PacketRecord],
) -> None:
    """
    Verify that hosts are ranked by total traffic volume.
    """
    result = get_top_talkers(sample_packets, limit=2)

    assert len(result) == 2
    assert result["ip_address"].tolist() == [
        "192.0.2.10",
        "192.0.2.20",
    ]
    assert result["total_bytes"].tolist() == [240, 160]


def test_invalid_top_talkers_limit(
    sample_packets: list[PacketRecord],
) -> None:
    """
    Reject invalid host limits.
    """
    with pytest.raises(ValueError, match="Limit"):
        get_top_talkers(sample_packets, limit=0)


def test_port_statistics(
    sample_packets: list[PacketRecord],
) -> None:
    """
    Verify destination port and transport protocol grouping.
    """
    result = get_port_statistics(sample_packets)

    ports = result.set_index(["transport_protocol", "destination_port"])

    assert len(result) == 3
    assert ports.loc[("TCP", 443), "packet_count"] == 1
    assert ports.loc[("TCP", 50000), "byte_count"] == 100
    assert ports.loc[("UDP", 53), "byte_count"] == 80


def test_port_statistics_missing_ports() -> None:
    """
    Ensure packets without transport ports are skipped.
    """
    packet = PacketRecord(
        number=1,
        timestamp=datetime(2026, 11, 28, tzinfo=UTC),
        length=42,
        protocol="ARP",
    )

    assert get_port_statistics([packet]).empty


def test_empty_port_statistics() -> None:
    """
    Verify that empty captures contain no port statistics.
    """
    assert get_port_statistics([]).empty


def test_traffic_timeline(
    sample_packets: list[PacketRecord],
) -> None:
    """
    Verify time aggregation and empty intervals.
    """
    result = get_traffic_timeline(sample_packets)

    assert len(result) == 3
    assert result["packet_count"].tolist() == [2, 0, 1]
    assert result["byte_count"].tolist() == [160, 0, 80]


def test_traffic_timeline_custom_interval(
    sample_packets: list[PacketRecord],
) -> None:
    """
    Verify aggregation using custom time intervals.
    """
    result = get_traffic_timeline(
        sample_packets,
        interval_seconds=2,
    )

    assert len(result) == 2
    assert result["packet_count"].tolist() == [2, 1]
    assert result["byte_count"].sum() == 240


def test_empty_traffic_timeline() -> None:
    """
    Verify that empty captures produce an empty timeline.
    """
    result = get_traffic_timeline([])

    assert result.empty
    assert list(result.columns) == [
        "timestamp",
        "packet_count",
        "byte_count",
    ]


def test_invalid_traffic_interval(
    sample_packets: list[PacketRecord],
) -> None:
    """
    Reject invalid time intervals.
    """
    with pytest.raises(ValueError, match="Interval"):
        get_traffic_timeline(
            sample_packets,
            interval_seconds=0,
        )


def test_connections(
    sample_packets: list[PacketRecord],
) -> None:
    """
    Verify directional network connections.
    """
    result = get_connections(sample_packets)

    connections = result.set_index(["source_ip", "destination_ip"])

    assert len(result) == 3

    forward = connections.loc[("192.0.2.10", "192.0.2.20")]
    reverse = connections.loc[("192.0.2.20", "192.0.2.10")]

    assert forward["packet_count"] == 1
    assert forward["byte_count"] == 60
    assert forward["protocols"] == "TCP"

    assert reverse["byte_count"] == 100


def test_connections_missing_addresses() -> None:
    """
    Ensure packets without IP endpoints are skipped.
    """
    packet = PacketRecord(
        number=1,
        timestamp=datetime(2026, 11, 28, tzinfo=UTC),
        length=42,
        protocol="Ethernet",
    )

    assert get_connections([packet]).empty


def test_empty_connections() -> None:
    """
    Verify that empty captures have no connections.
    """
    assert get_connections([]).empty


def test_build_network_graph(
    sample_packets: list[PacketRecord],
) -> None:
    """
    Verify graph structure and traffic attributes.
    """
    graph = build_network_graph(sample_packets)

    assert graph.is_directed()
    assert graph.number_of_nodes() == 3
    assert graph.number_of_edges() == 3

    assert graph.has_edge("192.0.2.10", "192.0.2.20")
    assert graph.has_edge("192.0.2.20", "192.0.2.10")
    assert graph.has_edge("192.0.2.10", "192.0.2.53")
    assert not graph.has_edge("192.0.2.53", "192.0.2.10")

    assert graph.nodes["192.0.2.10"]["total_bytes"] == 240

    edge = graph.edges["192.0.2.10", "192.0.2.20"]

    assert edge["packet_count"] == 1
    assert edge["byte_count"] == 60
    assert edge["protocols"] == "TCP"


def test_empty_network_graph() -> None:
    """
    Verify graph creation for an empty capture.
    """
    graph = build_network_graph([])

    assert graph.number_of_nodes() == 0
    assert graph.number_of_edges() == 0


def test_traffic_timeline_limits_large_timestamp_gaps():
    """
    Verify that large timestamp gaps cannot create
    excessive timeline bins.
    """

    start = datetime(2026, 1, 1, tzinfo=UTC)

    packets = [
        PacketRecord(
            number=1,
            timestamp=start,
            length=60,
            protocol="TCP",
        ),
        PacketRecord(
            number=2,
            timestamp=start + timedelta(days=365),
            length=100,
            protocol="TCP",
        ),
    ]

    timeline = get_traffic_timeline(
        packets,
        interval_seconds=1,
    )

    assert len(timeline) <= MAX_TIMELINE_BINS
    assert timeline["packet_count"].sum() == 2
    assert timeline["byte_count"].sum() == 160
