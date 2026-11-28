"""
Render the network capture overview dashboard.
"""

import plotly.express as px
import streamlit as st

from wiretrace.analysis import (
    get_capture_statistics,
    get_port_statistics,
    get_protocol_distribution,
    get_top_talkers,
    get_traffic_timeline,
)
from wiretrace.models import Severity
from wiretrace.ui.charts import (
    CHART_PRIMARY,
    PROTOCOL_COLORS,
    style_chart,
)
from wiretrace.ui.layout import format_bytes
from wiretrace.ui.state import CaptureState, get_capture


def render_overview() -> None:
    """
    Render capture statistics and network traffic visualizations.
    """

    st.header("Overview")
    st.caption("Network capture statistics and traffic analysis.")

    capture = get_capture()

    if capture is None:
        return

    if not capture.packets:
        st.warning("The loaded capture contains no packets.")
        return

    _render_statistics(capture)
    _render_traffic_timeline(capture)

    protocol_column, hosts_column = st.columns(2)

    with protocol_column:
        _render_protocol_distribution(capture)

    with hosts_column:
        _render_top_talkers(capture)

    _render_port_statistics(capture)
    _render_security_summary(capture)


def _render_statistics(capture: CaptureState) -> None:
    """
    Display aggregate capture statistics.
    """

    statistics = get_capture_statistics(
        capture.metadata,
        capture.packets,
    )

    packet_column, bytes_column, hosts_column, duration_column = st.columns(4)

    packet_column.metric(
        "Total packets",
        f"{statistics['total_packets']:,}",
        border=True,
    )

    bytes_column.metric(
        "Traffic volume",
        format_bytes(int(statistics["total_bytes"])),
        border=True,
    )

    hosts_column.metric(
        "Unique hosts",
        f"{statistics['unique_hosts']:,}",
        border=True,
    )

    duration_column.metric(
        "Capture duration",
        f"{statistics['duration_seconds']:.2f}s",
        border=True,
    )


def _render_traffic_timeline(capture: CaptureState) -> None:
    """
    Visualize packet activity across the capture duration.
    """

    with st.container(border=True):
        st.subheader("Traffic over time")

        duration = capture.metadata.duration_seconds

        interval = max(
            1,
            int(duration / 500) + 1,
        )

        timeline = get_traffic_timeline(
            capture.packets,
            interval_seconds=interval,
        )

        figure = px.area(
            timeline,
            x="timestamp",
            y="packet_count",
            labels={
                "timestamp": "Time (UTC)",
                "packet_count": "Packets",
            },
            color_discrete_sequence=[CHART_PRIMARY],
        )

        figure.update_layout(
            height=300,
            margin=dict(l=10, r=10, t=20, b=10),
            hovermode="x unified",
        )

        style_chart(figure, height=300)

        st.plotly_chart(
            figure,
            width="stretch",
            key="overview_traffic_timeline",
        )

        st.caption(f"Traffic aggregated into {interval}-second intervals.")


def _render_protocol_distribution(
    capture: CaptureState,
) -> None:
    """
    Visualize the distribution of observed network protocols.
    """

    with st.container(border=True):
        st.subheader("Protocol distribution")

        distribution = get_protocol_distribution(capture.packets)

        figure = px.pie(
            distribution,
            names="protocol",
            values="packet_count",
            hole=0.65,
            color="protocol",
            color_discrete_map=PROTOCOL_COLORS,
        )

        figure.update_traces(
            textposition="inside",
            textinfo="percent",
        )

        figure.update_layout(
            height=320,
            margin=dict(l=10, r=10, t=20, b=10),
            legend=dict(
                orientation="h",
                yanchor="top",
                y=-0.1,
                xanchor="center",
                x=0.5,
            ),
        )

        figure.add_annotation(
            text=f"{len(capture.packets):,}",
            x=0.5,
            y=0.5,
            showarrow=False,
            font=dict(size=24),
        )

        style_chart(
            figure,
            height=320,
            show_grid=False,
        )

        st.plotly_chart(
            figure,
            width="stretch",
            key="overview_protocol_distribution",
        )


def _render_top_talkers(capture: CaptureState) -> None:
    """
    Display the most active observed network hosts.
    """

    with st.container(border=True):
        st.subheader("Top talkers")

        hosts = get_top_talkers(
            capture.packets,
            limit=10,
        )

        if hosts.empty:
            st.info("No IP hosts were identified.")
            return

        figure = px.bar(
            hosts,
            x="total_bytes",
            y="ip_address",
            orientation="h",
            labels={
                "total_bytes": "Traffic volume (bytes)",
                "ip_address": "IP address",
            },
            color_discrete_sequence=[CHART_PRIMARY],
        )

        figure.update_layout(
            height=320,
            margin=dict(l=10, r=10, t=20, b=10),
            yaxis=dict(autorange="reversed"),
        )

        style_chart(figure, height=300)

        st.plotly_chart(
            figure,
            width="stretch",
            key="overview_top_talkers",
        )


def _render_port_statistics(
    capture: CaptureState,
) -> None:
    """
    Display the most frequently observed destination ports.
    """

    with st.container(border=True):
        st.subheader("Destination port statistics")

        ports = get_port_statistics(capture.packets)

        if ports.empty:
            st.info("No transport-layer ports were identified.")
            return

        st.dataframe(
            ports.head(10),
            hide_index=True,
            width="stretch",
            column_config={
                "transport_protocol": "Protocol",
                "destination_port": "Destination port",
                "packet_count": "Packets",
                "byte_count": "Bytes",
            },
        )


def _render_security_summary(
    capture: CaptureState,
) -> None:
    """
    Summarize heuristic security findings by severity.
    """

    with st.container(border=True):
        st.subheader("Security summary")

        findings = capture.findings

        if not findings:
            st.success("No suspicious activity matched the configured detection rules.")
            return

        severity_levels = (
            Severity.CRITICAL,
            Severity.HIGH,
            Severity.MEDIUM,
            Severity.LOW,
            Severity.INFO,
        )

        columns = st.columns(len(severity_levels))

        for column, severity in zip(
            columns,
            severity_levels,
            strict=True,
        ):
            count = sum(finding.severity == severity for finding in findings)

            column.metric(
                severity.value.title(),
                count,
            )

        st.warning(f"{len(findings)} potential security finding(s) detected.")

        st.caption(
            "Open Threat Findings to investigate the "
            "associated evidence. Heuristic findings "
            "do not confirm malicious activity."
        )
