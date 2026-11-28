"""
Render heuristic security findings and supporting packet evidence.
"""

from collections.abc import Sequence

import pandas as pd
import streamlit as st

from wiretrace.models import PacketRecord, Severity, ThreatFinding
from wiretrace.ui.state import get_capture

SEVERITY_LEVELS = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)

SEVERITY_COLORS = {
    Severity.CRITICAL: "red",
    Severity.HIGH: "orange",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "gray",
}


def render_threat_findings() -> None:
    """
    Render security findings and investigation tools.
    """

    st.header("Threat Findings")
    st.caption("Investigate potentially suspicious network activity.")

    capture = get_capture()

    if capture is None:
        return

    if not capture.packets:
        st.info("The loaded capture contains no packets.")
        return

    _render_severity_summary(capture.findings)

    if not capture.findings:
        st.success("No suspicious activity matched the configured detection rules.")
        _render_disclaimer()
        return

    findings = _render_filters(capture.findings)

    st.caption(f"Showing {len(findings):,} of {len(capture.findings):,} findings.")

    if not findings:
        st.info("No findings match the selected filters.")
        _render_disclaimer()
        return

    packet_lookup = {packet.number: packet for packet in capture.packets}

    for index, finding in enumerate(findings):
        _render_finding(
            finding,
            packet_lookup,
            expanded=index == 0,
        )

    _render_disclaimer()


def _render_severity_summary(
    findings: Sequence[ThreatFinding],
) -> None:
    """
    Display the number of findings at each severity level.
    """

    columns = st.columns(len(SEVERITY_LEVELS))

    for column, severity in zip(
        columns,
        SEVERITY_LEVELS,
        strict=True,
    ):
        count = sum(finding.severity == severity for finding in findings)

        column.metric(
            severity.value.title(),
            count,
            border=True,
        )


def _render_filters(
    findings: Sequence[ThreatFinding],
) -> list[ThreatFinding]:
    """
    Filter security findings by severity and category.
    """

    categories = sorted({finding.category for finding in findings})

    with st.container(border=True):
        st.subheader("Finding filters")

        severity_column, category_column = st.columns(2)

        with severity_column:
            severity = st.selectbox(
                "Severity",
                options=[
                    "All severities",
                    *[level.value.title() for level in SEVERITY_LEVELS],
                ],
                key="findings_severity",
            )

        with category_column:
            category = st.selectbox(
                "Category",
                options=["All categories", *categories],
                key="findings_category",
            )

    return [
        finding
        for finding in findings
        if (severity == "All severities" or finding.severity.value.title() == severity)
        and (category == "All categories" or finding.category == category)
    ]


def _render_finding(
    finding: ThreatFinding,
    packet_lookup: dict[int, PacketRecord],
    expanded: bool = False,
) -> None:
    """
    Display a security finding and its supporting evidence.
    """

    label = f"{finding.rule_id} · {finding.title} · {finding.severity.value.title()}"

    with st.expander(label, expanded=expanded):
        color = SEVERITY_COLORS[finding.severity]

        st.badge(
            finding.severity.value.upper(),
            color=color,
        )

        st.caption(finding.category)
        st.text(finding.description)

        source_column, destination_column, count_column = st.columns(3)

        source_column.metric(
            "Source IP",
            finding.source_ip or "Multiple / unspecified",
        )

        destination_column.metric(
            "Destination IP",
            finding.destination_ip or "Multiple / unspecified",
        )

        count_column.metric(
            "Matched packets",
            f"{finding.packet_count:,}",
        )

        _render_timestamps(finding)
        _render_detection_details(finding)
        _render_evidence(finding, packet_lookup)

        st.markdown("**Recommended action**")
        st.info(finding.recommendation)


def _render_timestamps(finding: ThreatFinding) -> None:
    """
    Display the observed time range of a security finding.
    """

    first_seen = (
        finding.first_seen.isoformat()
        if finding.first_seen is not None
        else "Unavailable"
    )

    last_seen = (
        finding.last_seen.isoformat()
        if finding.last_seen is not None
        else "Unavailable"
    )

    first_column, last_column = st.columns(2)

    with first_column:
        st.caption("FIRST SEEN (UTC)")
        st.text(first_seen)

    with last_column:
        st.caption("LAST SEEN (UTC)")
        st.text(last_seen)


def _render_detection_details(
    finding: ThreatFinding,
) -> None:
    """
    Display rule-specific detection parameters and measurements.
    """

    if not finding.details:
        return

    st.markdown("**Detection details**")

    rows = [
        {
            "Parameter": name.replace("_", " ").title(),
            "Value": value,
        }
        for name, value in finding.details
    ]

    st.dataframe(
        pd.DataFrame(rows),
        hide_index=True,
        width="stretch",
    )


def _render_evidence(
    finding: ThreatFinding,
    packet_lookup: dict[int, PacketRecord],
) -> None:
    """
    Display captured packets associated with a security finding.
    """

    st.markdown("**Detection evidence**")

    evidence = [
        packet_lookup[number]
        for number in finding.evidence_packet_numbers
        if number in packet_lookup
    ]

    if not evidence:
        st.info("No supporting packet records are available.")
        return

    rows = [
        {
            "number": packet.number,
            "timestamp": packet.timestamp.isoformat(),
            "source_ip": packet.source_ip,
            "destination_ip": packet.destination_ip,
            "protocol": packet.protocol,
            "source_port": packet.source_port,
            "destination_port": packet.destination_port,
            "tcp_flags": packet.tcp_flags,
            "length": packet.length,
        }
        for packet in evidence
    ]

    st.dataframe(
        pd.DataFrame(rows),
        hide_index=True,
        width="stretch",
        column_config={
            "number": "Packet No.",
            "timestamp": "Time (UTC)",
            "source_ip": "Source IP",
            "destination_ip": "Destination IP",
            "protocol": "Protocol",
            "source_port": "Source port",
            "destination_port": "Destination port",
            "tcp_flags": "TCP flags",
            "length": "Length (bytes)",
        },
    )

    st.caption(
        f"Displaying {len(evidence):,} supporting packets "
        f"out of {finding.packet_count:,} matched packets."
    )

    st.caption(
        "Use Packet Inspector to examine the metadata "
        "and raw bytes of individual evidence packets."
    )


def _render_disclaimer() -> None:
    """
    Explain the limitations of heuristic security detection.
    """

    st.caption(
        "Findings are heuristic indicators of potentially "
        "suspicious activity. They do not independently "
        "confirm malicious behavior. An absence of findings "
        "does not guarantee that a capture is safe."
    )
