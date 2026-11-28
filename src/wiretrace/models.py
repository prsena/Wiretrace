"""
Data models for network packets and capture metadata.
"""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


@dataclass(frozen=True, slots=True)
class PacketRecord:
    """
    Represent a single decoded packet network.
    """

    number: int
    timestamp: datetime
    length: int
    protocol: str

    source_ip: str | None = None
    destination_ip: str | None = None

    source_mac: str | None = None
    destination_mac: str | None = None

    source_port: int | None = None
    destination_port: int | None = None

    transport_protocol: str | None = None
    tcp_flags: str | None = None
    ttl: int | None = None

    summary: str = ""
    raw_bytes: bytes = b""


@dataclass(frozen=True, slots=True)
class CaptureMetadata:
    """
    Represent basic information about a network capture.
    """

    filename: str
    file_size: int
    packet_count: int

    start_time: datetime | None = None
    end_time: datetime | None = None

    @property
    def duration_seconds(self) -> float:
        # Return the capture duration in seconds
        if self.start_time is None or self.end_time is None:
            return 0.0

        return (self.end_time - self.start_time).total_seconds()


class Severity(StrEnum):
    """
    Severity levels for detected network anomalies.
    """

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class ThreatFinding:
    """
    Represent a potentially suspicious network activity finding.
    """

    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    recommendation: str
    packet_count: int

    source_ip: str | None = None
    destination_ip: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    evidence_packet_numbers: tuple[int, ...] = ()
    details: tuple[tuple[str, str], ...] = ()
