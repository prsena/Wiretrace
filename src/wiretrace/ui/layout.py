"""
Render shared layout and capture management components.
"""

from pathlib import Path
from tempfile import TemporaryDirectory

import streamlit as st

from wiretrace.parser import (
    MAX_CAPTURE_SIZE,
    SUPPORTED_EXTENSIONS,
    CaptureParseError,
)
from wiretrace.ui.state import (
    clear_capture,
    get_capture,
    load_capture,
)

PROJECT_ROOT = Path.cwd()
SAMPLES_DIRECTORY = PROJECT_ROOT / "data" / "samples"

SAMPLE_CAPTURES = {
    "Normal traffic": "normal_traffic.pcap",
    "Mixed protocol traffic": "mixed_traffic.pcapng",
    "Suspicious traffic": "suspicious_traffic.pcap",
}


def initialize_demo_capture() -> None:
    """
    Automatically load the default synthetic capture once
    per application session.
    """

    if st.session_state.get("demo_initialized", False):
        return

    if get_capture() is None:
        sample_path = SAMPLES_DIRECTORY / SAMPLE_CAPTURES["Suspicious traffic"]

        try:
            load_capture(sample_path)

        except (CaptureParseError, OSError):
            st.error("Unable to initialize the demo capture.")
            return

    st.session_state["demo_initialized"] = True


def format_bytes(size: int) -> str:
    """
    Convert a byte count into a human-readable file size.
    """

    value = float(size)

    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.2f} {unit}"

        value /= 1024

    return f"{value:.2f} GB"


def render_header() -> None:
    """
    Render the shared application header.
    """

    title_column, version_column = st.columns([5, 1])

    with title_column:
        st.title("Wiretrace")
        st.caption("Network traffic analysis and packet inspection")

    with version_column:
        st.caption("VERSION")
        st.markdown("**v1.0.0**")


def render_capture_controls() -> None:
    """
    Render sample capture controls for the public demonstration.

    File uploads are disabled to prevent sensitive network
    captures from being submitted to the hosted application.
    """

    st.info(
        "Public Demo — Explore Wiretrace using synthetic network "
        "captures. Download the local version to analyze your own files."
    )

    with st.expander(
        "Capture Management",
        expanded=True,
    ):
        sample_column, action_column = st.columns(
            [4, 1],
            vertical_alignment="bottom",
        )

        with sample_column:
            sample_name = st.selectbox(
                "Sample capture",
                options=list(SAMPLE_CAPTURES),
                index=2,
                key="sample_selection",
            )

        with action_column:
            if st.button(
                "Load sample",
                type="primary",
                key="load_sample",
                width="stretch",
            ):
                _load_sample_capture(sample_name)

        st.caption(
            "All sample captures contain synthetic network traffic. "
            "Analysis is performed on the hosted server."
        )


def _load_uploaded_capture(uploaded_file) -> None:
    """
    Load an uploaded capture using temporary local storage.
    """

    filename = Path(uploaded_file.name).name
    extension = Path(filename).suffix.lower()

    if extension not in SUPPORTED_EXTENSIONS:
        st.error("Unsupported capture file format.")
        return

    if uploaded_file.size > MAX_CAPTURE_SIZE:
        st.error("Capture exceeds the 25 MB size limit.")
        return

    try:
        with st.spinner("Analyzing network capture..."):
            with TemporaryDirectory(prefix="wiretrace_") as directory:
                temporary_path = Path(directory) / f"capture{extension}"

                temporary_path.write_bytes(uploaded_file.getbuffer())

                load_capture(
                    temporary_path,
                    filename=filename,
                )

        st.success("Capture analyzed successfully.")

    except (CaptureParseError, OSError) as error:
        st.error(f"Unable to load capture: {error}")


def _load_sample_capture(sample_name: str) -> None:
    """
    Load a bundled sample network capture.
    """

    sample_path = SAMPLES_DIRECTORY / SAMPLE_CAPTURES[sample_name]

    try:
        with st.spinner("Analyzing sample capture..."):
            load_capture(sample_path)

        st.success("Sample capture loaded successfully.")

    except (CaptureParseError, OSError) as error:
        st.error(f"Unable to load sample: {error}")


def render_capture_status() -> None:
    """
    Display information about the currently loaded capture.
    """

    capture = get_capture()

    if capture is None:
        st.info("No capture loaded. Select a sample to begin your investigation.")
        return

    metadata = capture.metadata

    with st.container(border=True):
        information_column, action_column = st.columns([5, 1])

        with information_column:
            st.caption("ACTIVE CAPTURE")
            st.text(metadata.filename)

            st.caption(
                f"{metadata.packet_count:,} packets"
                f" · {format_bytes(metadata.file_size)}"
                f" · {metadata.duration_seconds:.2f} seconds"
                f" · {len(capture.findings)} findings"
            )

            st.caption(
                "Clearing a capture removes the active analysis "
                "from the application session."
            )

        with action_column:
            if st.button(
                "Clear capture",
                key="clear_capture",
            ):
                clear_capture()
                st.rerun()
