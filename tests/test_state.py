"""
Test capture loading and investigation session state.
"""

from pathlib import Path

import pytest

from wiretrace.parser import CaptureParseError
from wiretrace.ui import state

SAMPLES_DIRECTORY = Path(__file__).resolve().parents[1] / "data" / "samples"


@pytest.fixture
def session_state(monkeypatch):
    """
    Provide isolated session state for each test.
    """

    storage = {}

    monkeypatch.setattr(
        state.st,
        "session_state",
        storage,
    )

    return storage


def test_initialize_state(session_state):
    """
    Verify that initialization creates an empty capture state.
    """

    state.initialize_state()

    assert state.CAPTURE_STATE_KEY in session_state
    assert session_state[state.CAPTURE_STATE_KEY] is None


def test_initialize_state_preserves_existing_capture(
    session_state,
):
    """
    Verify that initialization does not overwrite existing state.
    """

    existing_capture = object()

    session_state[state.CAPTURE_STATE_KEY] = existing_capture

    state.initialize_state()

    assert session_state[state.CAPTURE_STATE_KEY] is existing_capture


def test_get_capture_without_active_capture(session_state):
    """
    Verify that an empty session returns no active capture.
    """

    assert state.get_capture() is None
    assert not state.has_capture()


def test_load_normal_capture(session_state):
    """
    Verify that a normal sample is parsed and stored.
    """

    capture = state.load_capture(SAMPLES_DIRECTORY / "normal_traffic.pcap")

    assert capture.metadata.packet_count == 9
    assert len(capture.packets) == 9
    assert len(capture.findings) == 0
    assert state.has_capture()
    assert state.get_capture() is capture


def test_load_suspicious_capture(session_state):
    """
    Verify that capture loading includes threat detection.
    """

    capture = state.load_capture(SAMPLES_DIRECTORY / "suspicious_traffic.pcap")

    assert capture.metadata.packet_count == 29
    assert len(capture.findings) == 1
    assert capture.findings[0].rule_id == "WT-001"


def test_load_capture_preserves_original_filename(
    session_state,
):
    """
    Verify that an uploaded capture retains its original name.
    """

    capture = state.load_capture(
        SAMPLES_DIRECTORY / "normal_traffic.pcap",
        filename="uploaded_capture.pcap",
    )

    assert capture.metadata.filename == "uploaded_capture.pcap"


def test_reset_investigation_state(session_state):
    """
    Verify that only investigation-specific keys are removed.
    """

    session_state.update(
        {
            "inspector_search": "TCP",
            "inspector_page": 2,
            "inspector_selected_packet": 101,
            "network_selected_host": "192.0.2.10",
            "findings_severity": "Medium",
            "sample_selection": "Normal traffic",
            "unrelated_setting": True,
        }
    )

    state.reset_investigation_state()

    assert session_state == {
        "sample_selection": "Normal traffic",
        "unrelated_setting": True,
    }


def test_replace_capture_resets_investigation_state(
    session_state,
):
    """
    Verify that loading a new capture resets old selections.
    """

    previous_capture = state.load_capture(SAMPLES_DIRECTORY / "suspicious_traffic.pcap")

    session_state["inspector_search"] = "TCP"
    session_state["findings_severity"] = "Medium"

    new_capture = state.load_capture(SAMPLES_DIRECTORY / "normal_traffic.pcap")

    assert new_capture is not previous_capture
    assert state.get_capture() is new_capture
    assert "inspector_search" not in session_state
    assert "findings_severity" not in session_state


def test_failed_capture_preserves_previous_state(
    session_state,
    tmp_path,
):
    """
    Verify that an invalid capture does not destroy
    an existing investigation.
    """

    previous_capture = state.load_capture(SAMPLES_DIRECTORY / "normal_traffic.pcap")

    session_state["inspector_search"] = "DNS"

    invalid_capture = tmp_path / "invalid.pcap"

    invalid_capture.write_bytes(b"This is not a valid network capture.")

    with pytest.raises(CaptureParseError):
        state.load_capture(invalid_capture)

    assert state.get_capture() is previous_capture
    assert session_state["inspector_search"] == "DNS"


def test_failed_detection_preserves_previous_state(
    session_state,
    monkeypatch,
):
    """
    Verify that detection failures preserve the active capture.
    """

    previous_capture = state.load_capture(SAMPLES_DIRECTORY / "normal_traffic.pcap")

    session_state["inspector_search"] = "DNS"

    def fail_detection(packets):
        """
        Simulate a detection engine failure.
        """

        raise RuntimeError("Simulated detection failure")

    monkeypatch.setattr(
        state,
        "run_detection",
        fail_detection,
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated detection failure",
    ):
        state.load_capture(SAMPLES_DIRECTORY / "suspicious_traffic.pcap")

    assert state.get_capture() is previous_capture
    assert session_state["inspector_search"] == "DNS"


def test_clear_capture(session_state):
    """
    Verify that clearing a capture removes its investigation state.
    """

    state.load_capture(SAMPLES_DIRECTORY / "normal_traffic.pcap")

    session_state["inspector_search"] = "TCP"
    session_state["network_selected_host"] = "192.0.2.10"
    session_state["sample_selection"] = "Normal traffic"

    state.clear_capture()

    assert state.get_capture() is None
    assert not state.has_capture()
    assert "inspector_search" not in session_state
    assert "network_selected_host" not in session_state
    assert session_state["sample_selection"] == "Normal traffic"
