"""
Data models for network packets and capture metadata.
"""

from dataclasses import dataclass
from datetime import datetime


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
