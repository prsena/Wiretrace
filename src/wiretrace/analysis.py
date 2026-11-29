"""
Analyze decoded network packets and capture statistics.
"""

from collections import Counter
from collections.abc import Sequence

import networkx as nx
import pandas as pd

from wiretrace.models import CaptureMetadata, PacketRecord

MAX_TIMELINE_BINS = 1_000


def get_capture_statistics(
    metadata: CaptureMetadata,
    packets: Sequence[PacketRecord],
) -> dict[str, int | float]:
    """
    Calculate aggregate statistics for a network capture.
    """
    total_packets = len(packets)
    total_bytes = sum(packet.length for packet in packets)
    duration = metadata.duration_seconds

    unique_hosts = {
        address
        for packet in packets
        for address in (packet.source_ip, packet.destination_ip)
        if address is not None
    }

    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "unique_hosts": len(unique_hosts),
        "duration_seconds": duration,
        "average_packet_size": (total_bytes / total_packets if total_packets else 0.0),
        "packets_per_second": (total_packets / duration if duration > 0 else 0.0),
        "bytes_per_second": (total_bytes / duration if duration > 0 else 0.0),
    }


def get_protocol_distribution(
    packets: Sequence[PacketRecord],
) -> pd.DataFrame:
    """
    Calculate packet and byte distribution by protocol.
    """
    packet_counts: Counter[str] = Counter()
    byte_counts: Counter[str] = Counter()

    for packet in packets:
        packet_counts[packet.protocol] += 1
        byte_counts[packet.protocol] += packet.length

    total_packets = len(packets)

    rows = [
        {
            "protocol": protocol,
            "packet_count": count,
            "byte_count": byte_counts[protocol],
            "percentage": count / total_packets * 100,
        }
        for protocol, count in packet_counts.most_common()
    ]

    return pd.DataFrame(
        rows,
        columns=[
            "protocol",
            "packet_count",
            "byte_count",
            "percentage",
        ],
    )


def get_host_statistics(
    packets: Sequence[PacketRecord],
) -> pd.DataFrame:
    """
    Calculate traffic statistics for each observed IP address.
    """
    packets_sent: Counter[str] = Counter()
    packets_received: Counter[str] = Counter()
    bytes_sent: Counter[str] = Counter()
    bytes_received: Counter[str] = Counter()

    for packet in packets:
        if packet.source_ip is not None:
            packets_sent[packet.source_ip] += 1
            bytes_sent[packet.source_ip] += packet.length

        if packet.destination_ip is not None:
            packets_received[packet.destination_ip] += 1
            bytes_received[packet.destination_ip] += packet.length

    hosts = sorted(set(packets_sent) | set(packets_received))

    rows = [
        {
            "ip_address": host,
            "packets_sent": packets_sent[host],
            "packets_received": packets_received[host],
            "bytes_sent": bytes_sent[host],
            "bytes_received": bytes_received[host],
            "total_packets": (packets_sent[host] + packets_received[host]),
            "total_bytes": bytes_sent[host] + bytes_received[host],
        }
        for host in hosts
    ]

    return (
        pd.DataFrame(
            rows,
            columns=[
                "ip_address",
                "packets_sent",
                "packets_received",
                "bytes_sent",
                "bytes_received",
                "total_packets",
                "total_bytes",
            ],
        )
        .sort_values("total_packets", ascending=False, kind="stable")
        .reset_index(drop=True)
    )


def get_top_talkers(
    packets: Sequence[PacketRecord],
    limit: int = 10,
) -> pd.DataFrame:
    """
    Return the most active hosts by total traffic volume.
    """
    if limit < 1:
        raise ValueError("Limit must be at least 1.")

    hosts = get_host_statistics(packets)

    return (
        hosts.sort_values(
            "total_bytes",
            ascending=False,
            kind="stable",
        )
        .head(limit)
        .reset_index(drop=True)
    )


def get_port_statistics(
    packets: Sequence[PacketRecord],
) -> pd.DataFrame:
    """
    Calculate traffic distribution by destination port.
    """
    packet_counts: Counter[tuple[str, int]] = Counter()
    byte_counts: Counter[tuple[str, int]] = Counter()

    for packet in packets:
        if packet.destination_port is None or packet.transport_protocol is None:
            continue

        key = (
            packet.transport_protocol,
            packet.destination_port,
        )

        packet_counts[key] += 1
        byte_counts[key] += packet.length

    rows = [
        {
            "transport_protocol": protocol,
            "destination_port": port,
            "packet_count": count,
            "byte_count": byte_counts[(protocol, port)],
        }
        for (protocol, port), count in packet_counts.most_common()
    ]

    return pd.DataFrame(
        rows,
        columns=[
            "transport_protocol",
            "destination_port",
            "packet_count",
            "byte_count",
        ],
    )


def get_traffic_timeline(
    packets: Sequence[PacketRecord],
    interval_seconds: int = 1,
) -> pd.DataFrame:
    """
    Aggregate network traffic into bounded time intervals.

    Automatically increase the interval when necessary to
    prevent excessive allocation of empty time bins.
    """

    if interval_seconds < 1:
        raise ValueError("Interval must be at least 1 second.")

    columns = [
        "timestamp",
        "packet_count",
        "byte_count",
    ]

    if not packets:
        return pd.DataFrame(columns=columns)

    traffic = pd.DataFrame(
        {
            "timestamp": [packet.timestamp for packet in packets],
            "byte_count": [packet.length for packet in packets],
        }
    )

    traffic["timestamp"] = pd.to_datetime(
        traffic["timestamp"],
        utc=True,
    )

    traffic = traffic.set_index("timestamp").sort_index()

    duration = (traffic.index[-1] - traffic.index[0]).total_seconds()

    minimum_interval = int(duration // MAX_TIMELINE_BINS) + 1

    effective_interval = max(
        interval_seconds,
        minimum_interval,
    )

    timeline = traffic.resample(
        f"{effective_interval}s",
        origin="start",
    ).agg(
        packet_count=("byte_count", "size"),
        byte_count=("byte_count", "sum"),
    )

    return timeline.reset_index()


def get_connections(
    packets: Sequence[PacketRecord],
) -> pd.DataFrame:
    """
    Aggregate directional traffic between observed IP addresses.
    """
    packet_counts: Counter[tuple[str, str]] = Counter()
    byte_counts: Counter[tuple[str, str]] = Counter()
    protocols: dict[tuple[str, str], set[str]] = {}

    for packet in packets:
        if packet.source_ip is None or packet.destination_ip is None:
            continue

        key = (
            packet.source_ip,
            packet.destination_ip,
        )

        packet_counts[key] += 1
        byte_counts[key] += packet.length

        protocols.setdefault(key, set()).add(packet.protocol)

    rows = [
        {
            "source_ip": source,
            "destination_ip": destination,
            "packet_count": count,
            "byte_count": byte_counts[(source, destination)],
            "protocols": ", ".join(sorted(protocols[(source, destination)])),
        }
        for (source, destination), count in packet_counts.most_common()
    ]

    return pd.DataFrame(
        rows,
        columns=[
            "source_ip",
            "destination_ip",
            "packet_count",
            "byte_count",
            "protocols",
        ],
    )


def build_network_graph(
    packets: Sequence[PacketRecord],
) -> nx.DiGraph:
    """
    Build a directed graph of observed network communications.
    """
    graph = nx.DiGraph()

    hosts = get_host_statistics(packets)
    connections = get_connections(packets)

    for host in hosts.to_dict(orient="records"):
        ip_address = host.pop("ip_address")
        graph.add_node(ip_address, **host)

    for connection in connections.to_dict(orient="records"):
        source = connection.pop("source_ip")
        destination = connection.pop("destination_ip")

        graph.add_edge(
            source,
            destination,
            **connection,
        )

    return graph
