"""
Test Streamlit page rendering and investigation interactions.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from wiretrace.models import CaptureMetadata, PacketRecord
from wiretrace.ui.state import CAPTURE_STATE_KEY, CaptureState

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLES_DIRECTORY = PROJECT_ROOT / "data" / "samples"

PAGE_FUNCTIONS = [
    ("overview", "render_overview"),
    ("network_explorer", "render_network_explorer"),
    ("packet_inspector", "render_packet_inspector"),
    ("threat_findings", "render_threat_findings"),
]


def make_page_app(
    module: str,
    function: str,
    sample: str | None = None,
) -> AppTest:
    """
    Create an isolated Streamlit application for a page.
    """

    script = f"""
from wiretrace.ui.{module} import {function}
from wiretrace.ui.state import (
    initialize_state,
    has_capture,
    load_capture,
)

initialize_state()
"""

    if sample is not None:
        sample_path = SAMPLES_DIRECTORY / sample

        script += f"""
if not has_capture():
    load_capture({str(sample_path)!r})
"""

    script += f"\n{function}()\n"

    return AppTest.from_string(
        script,
        default_timeout=30,
    )


@pytest.mark.parametrize(
    ("module", "function"),
    PAGE_FUNCTIONS,
)
def test_page_without_capture(module, function):
    """
    Verify that each page renders without an active capture.
    """

    app = make_page_app(module, function).run()

    assert not app.exception
    assert len(app.header) >= 1


@pytest.mark.parametrize(
    ("module", "function"),
    PAGE_FUNCTIONS,
)
def test_page_with_normal_capture(module, function):
    """
    Verify that each page renders a normal network capture.
    """

    app = make_page_app(
        module,
        function,
        "normal_traffic.pcap",
    ).run()

    assert not app.exception

    capture = app.session_state[CAPTURE_STATE_KEY]

    assert capture.metadata.packet_count == 9
    assert len(capture.findings) == 0


@pytest.mark.parametrize(
    ("module", "function"),
    PAGE_FUNCTIONS,
)
def test_page_with_suspicious_capture(module, function):
    """
    Verify that each page renders a suspicious network capture.
    """

    app = make_page_app(
        module,
        function,
        "suspicious_traffic.pcap",
    ).run()

    assert not app.exception

    capture = app.session_state[CAPTURE_STATE_KEY]

    assert capture.metadata.packet_count == 29
    assert len(capture.findings) == 1


def test_overview_statistics():
    """
    Verify that Overview displays the correct packet count.
    """

    app = make_page_app(
        "overview",
        "render_overview",
        "normal_traffic.pcap",
    ).run()

    assert not app.exception

    metrics = {metric.label: metric.value for metric in app.metric}

    assert metrics["Total packets"] == "9"


def test_network_host_selection():
    """
    Verify that selecting a network host updates the page.
    """

    app = make_page_app(
        "network_explorer",
        "render_network_explorer",
        "normal_traffic.pcap",
    ).run()

    app.selectbox(key="network_selected_host").select("192.0.2.20").run()

    assert not app.exception

    assert app.selectbox(key="network_selected_host").value == "192.0.2.20"


def test_inspector_protocol_filter():
    """
    Verify that protocol filtering returns matching packets.
    """

    app = make_page_app(
        "packet_inspector",
        "render_packet_inspector",
        "suspicious_traffic.pcap",
    ).run()

    app.selectbox(key="inspector_protocol").select("DNS").run()

    assert not app.exception

    packet_table = app.dataframe[0].value

    assert len(packet_table) == 1
    assert packet_table.iloc[0]["protocol"] == "DNS"


def test_inspector_invalid_port():
    """
    Verify that invalid port filters produce a warning.
    """

    app = make_page_app(
        "packet_inspector",
        "render_packet_inspector",
        "normal_traffic.pcap",
    ).run()

    app.text_input(key="inspector_destination_port").set_value("65536").run()

    assert not app.exception

    assert any("valid port number" in warning.value for warning in app.warning)


def test_inspector_empty_filter_results():
    """
    Verify that unmatched searches display an empty state.
    """

    app = make_page_app(
        "packet_inspector",
        "render_packet_inspector",
        "normal_traffic.pcap",
    ).run()

    app.text_input(key="inspector_search").set_value("nonexistent-packet").run()

    assert not app.exception

    assert any("No packets match" in message.value for message in app.info)


def test_inspector_packet_selection():
    """
    Verify that selecting a packet updates its details.
    """

    app = make_page_app(
        "packet_inspector",
        "render_packet_inspector",
        "normal_traffic.pcap",
    ).run()

    app.selectbox(key="inspector_selected_packet").select(3).run()

    assert not app.exception

    assert any(heading.value == "Packet #3 details" for heading in app.subheader)


def test_inspector_pagination():
    """
    Verify pagination and filter resets on a larger capture.
    """

    start = datetime(2026, 1, 1, tzinfo=UTC)

    packets = tuple(
        PacketRecord(
            number=index + 1,
            timestamp=start + timedelta(seconds=index),
            length=60,
            protocol="TCP" if index < 150 else "DNS",
            source_ip="192.0.2.10",
            destination_ip="192.0.2.20",
        )
        for index in range(250)
    )

    metadata = CaptureMetadata(
        filename="pagination_test.pcap",
        file_size=15_000,
        packet_count=len(packets),
        start_time=packets[0].timestamp,
        end_time=packets[-1].timestamp,
    )

    app = make_page_app(
        "packet_inspector",
        "render_packet_inspector",
    )

    app.session_state[CAPTURE_STATE_KEY] = CaptureState(
        metadata=metadata,
        packets=packets,
        findings=(),
    )

    app.run()

    assert not app.exception
    assert len(app.dataframe[0].value) == 100

    app.number_input(key="inspector_page").set_value(3).run()

    assert not app.exception
    assert len(app.dataframe[0].value) == 50
    assert app.dataframe[0].value.iloc[0]["number"] == 201

    app.selectbox(key="inspector_protocol").select("DNS").run()

    assert not app.exception

    assert app.number_input(key="inspector_page").value == 1

    assert len(app.dataframe[0].value) == 100
    assert app.dataframe[0].value.iloc[0]["number"] == 151


def test_findings_severity_filter():
    """
    Verify that severity filtering hides unmatched findings.
    """

    app = make_page_app(
        "threat_findings",
        "render_threat_findings",
        "suspicious_traffic.pcap",
    ).run()

    app.selectbox(key="findings_severity").select("High").run()

    assert not app.exception

    assert any("No findings match" in message.value for message in app.info)


def test_findings_normal_capture():
    """
    Verify the no-findings message for normal traffic.
    """

    app = make_page_app(
        "threat_findings",
        "render_threat_findings",
        "normal_traffic.pcap",
    ).run()

    assert not app.exception

    assert any("No suspicious activity" in message.value for message in app.success)


def test_findings_suspicious_capture():
    """
    Verify that suspicious traffic displays detection evidence.
    """

    app = make_page_app(
        "threat_findings",
        "render_threat_findings",
        "suspicious_traffic.pcap",
    ).run()

    assert not app.exception

    assert any("WT-001" in expander.label for expander in app.expander)

    assert len(app.dataframe) >= 2


def test_application_entry_point():
    """
    Verify that the main application starts successfully.
    """

    app = AppTest.from_file(
        str(PROJECT_ROOT / "app.py"),
        default_timeout=30,
    ).run()

    assert not app.exception

    assert any(title.value == "Wiretrace" for title in app.title)
