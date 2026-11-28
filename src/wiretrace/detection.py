"""
Heuristic detection rules for suspicious network activity.
"""

from collections import defaultdict
from collections.abc import Sequence
from datetime import timedelta
from statistics import median

from wiretrace.models import (
    PacketRecord,
    Severity,
    ThreatFinding,
)

PORT_SCAN_THRESHOLD = 15
PORT_SCAN_WINDOW_SECONDS = 60
MAX_EVIDENCE_PACKETS = 100
SYN_FLOOD_THRESHOLD = 100
SYN_FLOOD_WINDOW_SECONDS = 10
ICMP_FLOOD_THRESHOLD = 100
ICMP_FLOOD_WINDOW_SECONDS = 10
DNS_ANOMALY_THRESHOLD = 50
DNS_ANOMALY_WINDOW_SECONDS = 10
TRAFFIC_SPIKE_MULTIPLIER = 5.0
TRAFFIC_SPIKE_MIN_PACKETS = 50
TRAFFIC_SPIKE_INTERVAL_SECONDS = 1
TRAFFIC_SPIKE_MIN_INTERVALS = 5
SEVERITY_PRIORITY = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


def detect_port_scans(
    packets: Sequence[PacketRecord],
    threshold: int = PORT_SCAN_THRESHOLD,
    window_seconds: int = PORT_SCAN_WINDOW_SECONDS,
) -> list[ThreatFinding]:
    """
    Detect potential TCP port scanning activity.
    """
    if threshold < 2:
        raise ValueError("Threshold must be at least 2.")

    if window_seconds < 1:
        raise ValueError("Window must be at least 1 second.")

    groups: dict[
        tuple[str, str],
        list[PacketRecord],
    ] = defaultdict(list)

    for packet in packets:
        if (
            packet.transport_protocol != "TCP"
            or packet.source_ip is None
            or packet.destination_ip is None
            or packet.destination_port is None
            or packet.tcp_flags is None
        ):
            continue

        if "S" not in packet.tcp_flags or "A" in packet.tcp_flags:
            continue

        key = (
            packet.source_ip,
            packet.destination_ip,
        )

        groups[key].append(packet)

    findings: list[ThreatFinding] = []
    window = timedelta(seconds=window_seconds)

    for (source, destination), group in groups.items():
        ordered = sorted(
            group,
            key=lambda packet: packet.timestamp,
        )

        start = 0
        port_counts: dict[int, int] = defaultdict(int)

        for end, packet in enumerate(ordered):
            port = packet.destination_port

            if port is None:
                continue

            port_counts[port] += 1

            while packet.timestamp - ordered[start].timestamp > window:
                expired_port = ordered[start].destination_port

                if expired_port is not None:
                    port_counts[expired_port] -= 1

                    if port_counts[expired_port] == 0:
                        del port_counts[expired_port]

                start += 1

            if len(port_counts) < threshold:
                continue

            evidence = ordered[start : end + 1]

            findings.append(
                ThreatFinding(
                    rule_id="WT-001",
                    title="Potential Port Scan",
                    severity=Severity.MEDIUM,
                    category="Reconnaissance",
                    description=(
                        f"{source} attempted to contact "
                        f"{len(port_counts)} distinct TCP "
                        f"destination ports on {destination} "
                        f"within {window_seconds} seconds."
                    ),
                    recommendation=(
                        "Review the source host and determine "
                        "whether the activity was authorized."
                    ),
                    packet_count=len(evidence),
                    source_ip=source,
                    destination_ip=destination,
                    first_seen=evidence[0].timestamp,
                    last_seen=evidence[-1].timestamp,
                    evidence_packet_numbers=tuple(
                        item.number for item in evidence[:MAX_EVIDENCE_PACKETS]
                    ),
                    details=(
                        ("distinct_ports", str(len(port_counts))),
                        ("threshold", str(threshold)),
                        ("window_seconds", str(window_seconds)),
                    ),
                )
            )

            break

    return findings


def detect_syn_floods(
    packets: Sequence[PacketRecord],
    threshold: int = SYN_FLOOD_THRESHOLD,
    window_seconds: int = SYN_FLOOD_WINDOW_SECONDS,
) -> list[ThreatFinding]:
    """
    Detect unusually concentrated TCP SYN traffic.
    """
    if threshold < 2:
        raise ValueError("Threshold must be at least 2.")

    if window_seconds < 1:
        raise ValueError("Window must be at least 1 second.")

    groups: dict[
        tuple[str, int],
        list[PacketRecord],
    ] = defaultdict(list)

    for packet in packets:
        if (
            packet.transport_protocol != "TCP"
            or packet.destination_ip is None
            or packet.destination_port is None
            or packet.tcp_flags is None
        ):
            continue

        if "S" not in packet.tcp_flags or "A" in packet.tcp_flags:
            continue

        key = (
            packet.destination_ip,
            packet.destination_port,
        )

        groups[key].append(packet)

    findings: list[ThreatFinding] = []
    window = timedelta(seconds=window_seconds)

    for (destination, port), group in groups.items():
        ordered = sorted(
            group,
            key=lambda packet: packet.timestamp,
        )

        start = 0

        for end, packet in enumerate(ordered):
            while packet.timestamp - ordered[start].timestamp > window:
                start += 1

            packet_count = end - start + 1

            if packet_count < threshold:
                continue

            evidence = ordered[start : end + 1]

            sources = {
                item.source_ip for item in evidence if item.source_ip is not None
            }

            source = next(iter(sources)) if len(sources) == 1 else None

            findings.append(
                ThreatFinding(
                    rule_id="WT-002",
                    title="Potential SYN Flood",
                    severity=Severity.MEDIUM,
                    category="Denial of Service",
                    description=(
                        f"{destination} received "
                        f"{packet_count} TCP SYN packets "
                        f"on port {port} within "
                        f"{window_seconds} seconds."
                    ),
                    recommendation=(
                        "Review TCP handshake completion, "
                        "source traffic patterns, and "
                        "destination service availability."
                    ),
                    packet_count=packet_count,
                    source_ip=source,
                    destination_ip=destination,
                    first_seen=evidence[0].timestamp,
                    last_seen=evidence[-1].timestamp,
                    evidence_packet_numbers=tuple(
                        item.number for item in evidence[:MAX_EVIDENCE_PACKETS]
                    ),
                    details=(
                        ("destination_port", str(port)),
                        ("unique_sources", str(len(sources))),
                        ("threshold", str(threshold)),
                        ("window_seconds", str(window_seconds)),
                    ),
                )
            )

            break

    return findings


def detect_icmp_floods(
    packets: Sequence[PacketRecord],
    threshold: int = ICMP_FLOOD_THRESHOLD,
    window_seconds: int = ICMP_FLOOD_WINDOW_SECONDS,
) -> list[ThreatFinding]:
    """
    Detect unusually concentrated ICMP traffic.
    """
    if threshold < 2:
        raise ValueError("Threshold must be at least 2.")

    if window_seconds < 1:
        raise ValueError("Window must be at least 1 second.")

    groups: dict[str, list[PacketRecord]] = defaultdict(list)

    for packet in packets:
        if packet.protocol not in {"ICMP", "ICMPv6"} or packet.destination_ip is None:
            continue

        groups[packet.destination_ip].append(packet)

    findings: list[ThreatFinding] = []
    window = timedelta(seconds=window_seconds)

    for destination, group in groups.items():
        ordered = sorted(
            group,
            key=lambda packet: packet.timestamp,
        )

        start = 0

        for end, packet in enumerate(ordered):
            while packet.timestamp - ordered[start].timestamp > window:
                start += 1

            packet_count = end - start + 1

            if packet_count < threshold:
                continue

            evidence = ordered[start : end + 1]

            sources = {
                item.source_ip for item in evidence if item.source_ip is not None
            }

            source = next(iter(sources)) if len(sources) == 1 else None

            protocols = sorted({item.protocol for item in evidence})

            findings.append(
                ThreatFinding(
                    rule_id="WT-003",
                    title="Potential ICMP Flood",
                    severity=Severity.MEDIUM,
                    category="Denial of Service",
                    description=(
                        f"{destination} received "
                        f"{packet_count} ICMP packets "
                        f"within {window_seconds} seconds."
                    ),
                    recommendation=(
                        "Review ICMP message types, source "
                        "traffic patterns, and destination "
                        "network availability."
                    ),
                    packet_count=packet_count,
                    source_ip=source,
                    destination_ip=destination,
                    first_seen=evidence[0].timestamp,
                    last_seen=evidence[-1].timestamp,
                    evidence_packet_numbers=tuple(
                        item.number for item in evidence[:MAX_EVIDENCE_PACKETS]
                    ),
                    details=(
                        ("protocols", ", ".join(protocols)),
                        ("unique_sources", str(len(sources))),
                        ("threshold", str(threshold)),
                        ("window_seconds", str(window_seconds)),
                    ),
                )
            )

            break

    return findings


def detect_dns_anomalies(
    packets: Sequence[PacketRecord],
    threshold: int = DNS_ANOMALY_THRESHOLD,
    window_seconds: int = DNS_ANOMALY_WINDOW_SECONDS,
) -> list[ThreatFinding]:
    """
    Detect unusually concentrated outbound DNS traffic.
    """
    if threshold < 2:
        raise ValueError("Threshold must be at least 2.")

    if window_seconds < 1:
        raise ValueError("Window must be at least 1 second.")

    groups: dict[str, list[PacketRecord]] = defaultdict(list)

    for packet in packets:
        if (
            packet.protocol != "DNS"
            or packet.source_ip is None
            or packet.destination_port != 53
        ):
            continue

        groups[packet.source_ip].append(packet)

    findings: list[ThreatFinding] = []
    window = timedelta(seconds=window_seconds)

    for source, group in groups.items():
        ordered = sorted(
            group,
            key=lambda packet: packet.timestamp,
        )

        start = 0

        for end, packet in enumerate(ordered):
            while packet.timestamp - ordered[start].timestamp > window:
                start += 1

            packet_count = end - start + 1

            if packet_count < threshold:
                continue

            evidence = ordered[start : end + 1]

            destinations = {
                item.destination_ip
                for item in evidence
                if item.destination_ip is not None
            }

            destination = next(iter(destinations)) if len(destinations) == 1 else None

            findings.append(
                ThreatFinding(
                    rule_id="WT-004",
                    title="Unusual DNS Activity",
                    severity=Severity.LOW,
                    category="Network Anomaly",
                    description=(
                        f"{source} sent {packet_count} "
                        f"DNS packets to destination port 53 "
                        f"within {window_seconds} seconds."
                    ),
                    recommendation=(
                        "Review DNS query patterns, requested "
                        "domains, and applications associated "
                        "with the source host."
                    ),
                    packet_count=packet_count,
                    source_ip=source,
                    destination_ip=destination,
                    first_seen=evidence[0].timestamp,
                    last_seen=evidence[-1].timestamp,
                    evidence_packet_numbers=tuple(
                        item.number for item in evidence[:MAX_EVIDENCE_PACKETS]
                    ),
                    details=(
                        (
                            "unique_destinations",
                            str(len(destinations)),
                        ),
                        ("threshold", str(threshold)),
                        ("window_seconds", str(window_seconds)),
                    ),
                )
            )

            break

    return findings


def detect_traffic_spikes(
    packets: Sequence[PacketRecord],
    multiplier: float = TRAFFIC_SPIKE_MULTIPLIER,
    min_packets: int = TRAFFIC_SPIKE_MIN_PACKETS,
    interval_seconds: int = TRAFFIC_SPIKE_INTERVAL_SECONDS,
) -> list[ThreatFinding]:
    """
    Detect traffic spikes relative to the capture baseline.
    """
    if not 1 < multiplier < float("inf"):
        raise ValueError("Multiplier must be finite and greater than 1.")

    if min_packets < 2:
        raise ValueError("Minimum packet count must be at least 2.")

    if interval_seconds < 1:
        raise ValueError("Interval must be at least 1 second.")

    if not packets:
        return []

    start_time = min(packet.timestamp for packet in packets)

    groups: dict[int, list[PacketRecord]] = defaultdict(list)

    for packet in packets:
        elapsed = (packet.timestamp - start_time).total_seconds()

        interval = int(elapsed // interval_seconds)

        groups[interval].append(packet)

    if len(groups) < TRAFFIC_SPIKE_MIN_INTERVALS:
        return []

    baseline = float(median(len(group) for group in groups.values()))

    threshold = max(
        min_packets,
        baseline * multiplier,
    )

    findings: list[ThreatFinding] = []

    for interval, group in sorted(groups.items()):
        packet_count = len(group)

        if packet_count < threshold:
            continue

        evidence = sorted(
            group,
            key=lambda packet: packet.timestamp,
        )

        spike_ratio = packet_count / baseline

        interval_start = start_time + timedelta(seconds=interval * interval_seconds)

        findings.append(
            ThreatFinding(
                rule_id="WT-005",
                title="Unusual Traffic Spike",
                severity=Severity.LOW,
                category="Network Anomaly",
                description=(
                    f"{packet_count} packets were observed "
                    f"within a {interval_seconds}-second "
                    f"interval, approximately "
                    f"{spike_ratio:.1f} times the "
                    f"capture baseline."
                ),
                recommendation=(
                    "Review the protocols, source hosts, "
                    "destination hosts, and applications "
                    "associated with the traffic spike."
                ),
                packet_count=packet_count,
                first_seen=evidence[0].timestamp,
                last_seen=evidence[-1].timestamp,
                evidence_packet_numbers=tuple(
                    item.number for item in evidence[:MAX_EVIDENCE_PACKETS]
                ),
                details=(
                    ("baseline_packets", f"{baseline:.2f}"),
                    ("spike_ratio", f"{spike_ratio:.2f}"),
                    ("threshold", f"{threshold:.2f}"),
                    ("interval_seconds", str(interval_seconds)),
                    ("interval_start", interval_start.isoformat()),
                ),
            )
        )

    return findings


def run_detection(
    packets: Sequence[PacketRecord],
) -> list[ThreatFinding]:
    """
    Run all detection rules and return prioritized findings.
    """
    findings: list[ThreatFinding] = []

    detectors = (
        detect_port_scans,
        detect_syn_floods,
        detect_icmp_floods,
        detect_dns_anomalies,
        detect_traffic_spikes,
    )

    for detector in detectors:
        findings.extend(detector(packets))

    findings.sort(
        key=lambda finding: (
            -SEVERITY_PRIORITY[finding.severity],
            finding.rule_id,
        )
    )

    return findings
