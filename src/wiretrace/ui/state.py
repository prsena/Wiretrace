"""
Manage shared application state across Wiretrace pages.
"""

from dataclasses import dataclass
from pathlib import Path

import streamlit as st

from wiretrace.detection import run_detection
from wiretrace.models import (
    CaptureMetadata,
    PacketRecord,
    ThreatFinding,
)
from wiretrace.parser import parse_capture

CAPTURE_STATE_KEY = "wiretrace_capture"


@dataclass(frozen=True, slots=True)
class CaptureState:
    """
    Store the currently loaded capture and detection results.
    """

    metadata: CaptureMetadata
    packets: tuple[PacketRecord, ...]
    findings: tuple[ThreatFinding, ...]


def initialize_state() -> None:
    """
    Initialize shared application state.
    """

    if CAPTURE_STATE_KEY not in st.session_state:
        st.session_state[CAPTURE_STATE_KEY] = None


def get_capture() -> CaptureState | None:
    """
    Return the currently loaded capture.
    """

    initialize_state()

    return st.session_state[CAPTURE_STATE_KEY]


def has_capture() -> bool:
    """
    Determine whether a capture is currently loaded.
    """

    return get_capture() is not None


def load_capture(
    path: str | Path,
    filename: str | None = None,
) -> CaptureState:
    """
    Parse a capture and store its detection results.
    """

    metadata, packets = parse_capture(path)

    if filename is not None:
        metadata = CaptureMetadata(
            filename=filename,
            file_size=metadata.file_size,
            packet_count=metadata.packet_count,
            start_time=metadata.start_time,
            end_time=metadata.end_time,
        )

    findings = run_detection(packets)

    capture = CaptureState(
        metadata=metadata,
        packets=tuple(packets),
        findings=tuple(findings),
    )

    st.session_state[CAPTURE_STATE_KEY] = capture

    return capture


def clear_capture() -> None:
    """
    Remove the currently loaded capture from session state.
    """

    st.session_state[CAPTURE_STATE_KEY] = None
