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

PROJECT_ROOT = Path(__file__).resolve().parents[3]
SAMPLES_DIRECTORY = PROJECT_ROOT / "data" / "samples"

SAMPLE_CAPTURES = {
    "Normal traffic": "normal_traffic.pcap",
    "Mixed protocol traffic": "mixed_traffic.pcapng",
    "Suspicious traffic": "suspicious_traffic.pcap",
}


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
    Render controls for uploading and loading network captures.
    """

    with st.expander(
        "Capture Management",
        expanded=True,
    ):
        upload_column, sample_column = st.columns([2, 1])

        with upload_column:
            uploaded_file = st.file_uploader(
                "Upload a network capture",
                type=["pcap", "pcapng"],
                help="Maximum supported capture size: 25 MB.",
                key="capture_upload",
            )

            if st.button(
                "Analyze capture",
                type="primary",
                disabled=uploaded_file is None,
                key="analyze_capture",
            ):
                if uploaded_file is not None:
                    _load_uploaded_capture(uploaded_file)

        with sample_column:
            sample_name = st.selectbox(
                "Sample capture",
                options=list(SAMPLE_CAPTURES),
                key="sample_selection",
            )

            if st.button(
                "Load sample",
                key="load_sample",
            ):
                _load_sample_capture(sample_name)

        st.caption(
            "Capture analysis is performed locally. "
            "Temporary uploaded files are removed after processing. "
            "Use Clear capture to remove the active analysis."
        )

        st.caption(
            "Network captures may contain sensitive information. "
            "Only analyze captures you are authorized to access."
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
        st.info(
            "No capture loaded. Upload a capture or "
            "select a sample to begin your investigation."
        )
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
