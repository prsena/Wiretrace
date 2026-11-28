"""
Unit tests for heuristic network threat detection.
"""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from wiretrace.detection import (
    MAX_EVIDENCE_PACKETS,
    SEVERITY_PRIORITY,
    detect_dns_anomalies,
    detect_icmp_floods,
    detect_port_scans,
    detect_syn_floods,
    detect_traffic_spikes,
    run_detection,
)
from wiretrace.models import PacketRecord, Severity
from wiretrace.parser import parse_capture

BASE_TIME = datetime(2026, 11, 28, tzinfo=UTC)


def make_packet(
    number: int = 1,
    elapsed: float = 0,
    protocol: str = "TCP",
    source_ip: str | None = "192.0.2.10",
    destination_ip: str | None = "192.0.2.20",
    destination_port: int | None = 443,
    transport_protocol: str | None = "TCP",
    tcp_flags: str | None = "S",
) -> PacketRecord:
    """
    Create a synthetic packet record for detection tests
    """
    return PacketRecord(
        number=number,
        timestamp=BASE_TIME + timedelta(seconds=elapsed),
        length=60,
        protocol=protocol,
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=50000,
        destination_port=destination_port,
        transport_protocol=transport_protocol,
        tcp_flags=tcp_flags,
    )


def test_port_scan_detected() -> None:
    """
    Detect attempts targeting distinct destination ports.
    """
    packets = [
        make_packet(
            number=i + 1,
            destination_port=8000 + i,
        )
        for i in range(15)
    ]

    findings = detect_port_scans(packets)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.rule_id == "WT-001"
    assert finding.severity == Severity.MEDIUM
    assert finding.packet_count == 15
    assert finding.source_ip == "192.0.2.10"
    assert finding.destination_ip == "192.0.2.20"
    assert dict(finding.details)["distinct_ports"] == "15"
    assert finding.evidence_packet_numbers == tuple(range(1, 16))


def test_port_scan_below_threshold() -> None:
    """
    Ignore activity below the distinct-port threshold.
    """
    packets = [
        make_packet(
            number=i + 1,
            destination_port=8000 + i,
        )
        for i in range(14)
    ]

    assert detect_port_scans(packets) == []


def test_port_scan_repeated_port() -> None:
    """
    Repeated attempts to one port are not a vertical scan.
    """
    packets = [make_packet(number=i + 1) for i in range(30)]

    assert detect_port_scans(packets) == []


def test_port_scan_expired_window() -> None:
    """
    Exclude packets outside the observation window.
    """
    packets = [
        make_packet(
            number=i + 1,
            elapsed=i * 61,
            destination_port=8000 + i,
        )
        for i in range(15)
    ]

    assert detect_port_scans(packets) == []


def test_port_scan_ignores_syn_ack() -> None:
    """
    Ignore SYN-ACK responses.
    """
    packets = [
        make_packet(
            number=i + 1,
            destination_port=8000 + i,
            tcp_flags="SA",
        )
        for i in range(15)
    ]

    assert detect_port_scans(packets) == []


def test_port_scan_separates_destinations() -> None:
    """
    Do not combine attempts targeting unrelated hosts.
    """
    packets = [
        make_packet(
            number=i + 1,
            destination_ip=f"192.0.2.{20 + i}",
            destination_port=8000 + i,
        )
        for i in range(15)
    ]

    assert detect_port_scans(packets) == []


def test_syn_flood_detected() -> None:
    """
    Detect concentrated initial SYN traffic.
    """
    packets = [make_packet(number=i + 1) for i in range(100)]

    findings = detect_syn_floods(packets)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.rule_id == "WT-002"
    assert finding.severity == Severity.MEDIUM
    assert finding.packet_count == 100
    assert dict(finding.details)["destination_port"] == "443"
    assert dict(finding.details)["unique_sources"] == "1"


def test_syn_flood_below_threshold() -> None:
    """
    Ignore SYN traffic below the threshold.
    """
    packets = [make_packet(number=i + 1) for i in range(99)]

    assert detect_syn_floods(packets) == []


def test_syn_flood_multiple_sources() -> None:
    """
    Aggregate traffic targeting the same service.
    """
    packets = [
        make_packet(
            number=i + 1,
            source_ip=f"192.0.2.{10 + i % 5}",
        )
        for i in range(100)
    ]

    findings = detect_syn_floods(packets)

    assert len(findings) == 1
    assert findings[0].source_ip is None
    assert dict(findings[0].details)["unique_sources"] == "5"


def test_syn_flood_expired_window() -> None:
    """
    Ignore requests spread across a longer period.
    """
    packets = [
        make_packet(
            number=i + 1,
            elapsed=i * 11,
        )
        for i in range(100)
    ]

    assert detect_syn_floods(packets) == []


def test_syn_flood_ignores_acknowledgements() -> None:
    """
    Ignore established TCP acknowledgement traffic.
    """
    packets = [
        make_packet(
            number=i + 1,
            tcp_flags="A",
        )
        for i in range(100)
    ]

    assert detect_syn_floods(packets) == []


def test_syn_flood_separates_services() -> None:
    """
    Do not combine traffic targeting different ports.
    """
    packets = [
        make_packet(
            number=i + 1,
            destination_port=443 if i < 50 else 80,
        )
        for i in range(100)
    ]

    assert detect_syn_floods(packets) == []


@pytest.mark.parametrize("protocol", ["ICMP", "ICMPv6"])
def test_icmp_flood_detected(protocol: str) -> None:
    """
    Detect concentrated IPv4 and IPv6 ICMP traffic.
    """
    packets = [
        make_packet(
            number=i + 1,
            protocol=protocol,
            source_ip=("2001:db8::10" if protocol == "ICMPv6" else "192.0.2.10"),
            destination_ip=("2001:db8::20" if protocol == "ICMPv6" else "192.0.2.20"),
            destination_port=None,
            transport_protocol=None,
            tcp_flags=None,
        )
        for i in range(100)
    ]

    findings = detect_icmp_floods(packets)

    assert len(findings) == 1
    assert findings[0].rule_id == "WT-003"
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].packet_count == 100
    assert dict(findings[0].details)["protocols"] == protocol


def test_icmp_flood_below_threshold() -> None:
    """
    Ignore ICMP traffic below the threshold.
    """
    packets = [
        make_packet(
            number=i + 1,
            protocol="ICMP",
            destination_port=None,
            transport_protocol=None,
            tcp_flags=None,
        )
        for i in range(99)
    ]

    assert detect_icmp_floods(packets) == []


def test_icmp_flood_ignores_tcp() -> None:
    """
    Exclude unrelated transport protocols.
    """
    packets = [make_packet(number=i + 1) for i in range(100)]

    assert detect_icmp_floods(packets) == []


def test_icmp_flood_expired_window() -> None:
    """
    Exclude ICMP packets outside the time window.
    """
    packets = [
        make_packet(
            number=i + 1,
            elapsed=i * 11,
            protocol="ICMP",
            destination_port=None,
            transport_protocol=None,
            tcp_flags=None,
        )
        for i in range(100)
    ]

    assert detect_icmp_floods(packets) == []


def test_dns_anomaly_detected() -> None:
    """
    Detect unusually concentrated DNS traffic.
    """
    packets = [
        make_packet(
            number=i + 1,
            protocol="DNS",
            destination_ip="192.0.2.53",
            destination_port=53,
            transport_protocol="UDP",
            tcp_flags=None,
        )
        for i in range(50)
    ]

    findings = detect_dns_anomalies(packets)

    assert len(findings) == 1
    assert findings[0].rule_id == "WT-004"
    assert findings[0].severity == Severity.LOW
    assert findings[0].packet_count == 50


def test_dns_anomaly_below_threshold() -> None:
    """
    Ignore DNS traffic below the threshold.
    """
    packets = [
        make_packet(
            number=i + 1,
            protocol="DNS",
            destination_port=53,
            transport_protocol="UDP",
            tcp_flags=None,
        )
        for i in range(49)
    ]

    assert detect_dns_anomalies(packets) == []


def test_dns_anomaly_ignores_response_direction() -> None:
    """
    Ignore DNS traffic directed toward client ports.
    """
    packets = [
        replace(
            make_packet(
                number=i + 1,
                protocol="DNS",
                destination_port=50000,
                transport_protocol="UDP",
                tcp_flags=None,
            ),
            source_port=53,
        )
        for i in range(50)
    ]

    assert detect_dns_anomalies(packets) == []


def test_dns_anomaly_multiple_destinations() -> None:
    """
    Aggregate DNS traffic across destination servers.
    """
    packets = [
        make_packet(
            number=i + 1,
            protocol="DNS",
            destination_ip=f"192.0.2.{51 + i % 3}",
            destination_port=53,
            transport_protocol="UDP",
            tcp_flags=None,
        )
        for i in range(50)
    ]

    findings = detect_dns_anomalies(packets)

    assert len(findings) == 1
    assert findings[0].destination_ip is None
    assert dict(findings[0].details)["unique_destinations"] == "3"


def test_dns_anomaly_expired_window() -> None:
    """
    Exclude DNS traffic outside the observation window.
    """
    packets = [
        make_packet(
            number=i + 1,
            elapsed=i * 11,
            protocol="DNS",
            destination_port=53,
            transport_protocol="UDP",
            tcp_flags=None,
        )
        for i in range(50)
    ]

    assert detect_dns_anomalies(packets) == []


def make_traffic_series(
    counts: list[int],
) -> list[PacketRecord]:
    """
    Create synthetic traffic across one-second intervals.
    """
    packets: list[PacketRecord] = []

    for second, count in enumerate(counts):
        for _ in range(count):
            packets.append(
                make_packet(
                    number=len(packets) + 1,
                    elapsed=second,
                )
            )

    return packets


def test_traffic_spike_detected() -> None:
    """
    Detect a spike relative to the median baseline.
    """
    packets = make_traffic_series([10, 10, 10, 10, 10, 100])

    findings = detect_traffic_spikes(packets)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.rule_id == "WT-005"
    assert finding.severity == Severity.LOW
    assert finding.packet_count == 100
    assert dict(finding.details)["baseline_packets"] == "10.00"
    assert dict(finding.details)["spike_ratio"] == "10.00"


def test_traffic_spike_stable_traffic() -> None:
    """
    Ignore consistent traffic volume.
    """
    packets = make_traffic_series([10, 10, 10, 10, 10, 10])

    assert detect_traffic_spikes(packets) == []


def test_traffic_spike_insufficient_baseline() -> None:
    """
    Require enough occupied intervals.
    """
    packets = make_traffic_series([10, 100])

    assert detect_traffic_spikes(packets) == []


def test_traffic_spike_minimum_volume() -> None:
    """
    Ignore small bursts despite a high relative ratio.
    """
    packets = make_traffic_series([1, 1, 1, 1, 1, 10])

    assert detect_traffic_spikes(packets) == []


def test_traffic_spike_exact_threshold() -> None:
    """
    Detect traffic exactly at the configured threshold.
    """
    packets = make_traffic_series([10, 10, 10, 10, 10, 50])

    findings = detect_traffic_spikes(packets)

    assert len(findings) == 1
    assert findings[0].packet_count == 50


def test_traffic_spike_evidence_limit() -> None:
    """
    Limit evidence references without losing packet counts.
    """
    spike_count = MAX_EVIDENCE_PACKETS + 50

    packets = make_traffic_series([10, 10, 10, 10, 10, spike_count])

    findings = detect_traffic_spikes(packets)

    assert len(findings) == 1
    assert findings[0].packet_count == spike_count
    assert len(findings[0].evidence_packet_numbers) == MAX_EVIDENCE_PACKETS


@pytest.mark.parametrize(
    "detector",
    [
        detect_port_scans,
        detect_syn_floods,
        detect_icmp_floods,
        detect_dns_anomalies,
    ],
)
def test_invalid_detection_threshold(detector) -> None:
    """
    Reject invalid packet or port thresholds.
    """
    with pytest.raises(ValueError, match="Threshold"):
        detector([], threshold=1)


@pytest.mark.parametrize(
    "detector",
    [
        detect_port_scans,
        detect_syn_floods,
        detect_icmp_floods,
        detect_dns_anomalies,
    ],
)
def test_invalid_detection_window(detector) -> None:
    """
    Reject invalid observation windows.
    """
    with pytest.raises(ValueError, match="Window"):
        detector([], window_seconds=0)


@pytest.mark.parametrize(
    "multiplier",
    [0.0, 1.0, float("inf"), float("nan")],
)
def test_invalid_spike_multiplier(
    multiplier: float,
) -> None:
    """
    Reject invalid traffic spike multipliers.
    """
    with pytest.raises(ValueError, match="Multiplier"):
        detect_traffic_spikes([], multiplier=multiplier)


def test_invalid_spike_minimum_packets() -> None:
    """
    Reject invalid minimum packet counts.
    """
    with pytest.raises(ValueError, match="Minimum"):
        detect_traffic_spikes([], min_packets=1)


def test_invalid_spike_interval() -> None:
    """
    Reject invalid interval durations.
    """
    with pytest.raises(ValueError, match="Interval"):
        detect_traffic_spikes([], interval_seconds=0)


def test_run_detection_empty_capture() -> None:
    """
    Return no findings for an empty capture.
    """
    assert run_detection([]) == []


@pytest.mark.parametrize(
    "filename",
    [
        "normal_traffic.pcap",
        "mixed_traffic.pcapng",
    ],
)
def test_run_detection_normal_samples(
    filename: str,
) -> None:
    """
    Avoid findings in normal sample captures.
    """
    _, packets = parse_capture(f"data/samples/{filename}")

    assert run_detection(packets) == []


def test_run_detection_suspicious_sample() -> None:
    """
    Detect the known anomaly in the suspicious capture.
    """
    _, packets = parse_capture("data/samples/suspicious_traffic.pcap")

    findings = run_detection(packets)

    assert len(findings) == 1
    assert findings[0].rule_id == "WT-001"


def test_run_detection_multiple_rules() -> None:
    """
    Aggregate findings from different detection rules.
    """
    packets = [
        make_packet(
            number=i + 1,
            destination_port=8000 + i,
        )
        for i in range(15)
    ]

    packets.extend(
        make_packet(
            number=i + 16,
            protocol="DNS",
            destination_port=53,
            transport_protocol="UDP",
            tcp_flags=None,
        )
        for i in range(50)
    )

    findings = run_detection(packets)

    assert len(findings) == 2

    assert [finding.rule_id for finding in findings] == [
        "WT-001",
        "WT-004",
    ]


def test_run_detection_severity_order() -> None:
    """
    Prioritize findings by descending severity.
    """
    packets = make_traffic_series([10, 10, 10, 10, 10, 100])

    findings = run_detection(packets)

    assert len(findings) == 2

    priorities = [SEVERITY_PRIORITY[finding.severity] for finding in findings]

    assert priorities == sorted(
        priorities,
        reverse=True,
    )

    assert findings[0].rule_id == "WT-002"
    assert findings[1].rule_id == "WT-005"
