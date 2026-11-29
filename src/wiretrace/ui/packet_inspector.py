"""
Render packet filtering, inspection, and raw-byte visualization.
"""

from collections.abc import Sequence

import pandas as pd
import streamlit as st

from wiretrace.models import PacketRecord
from wiretrace.ui.state import get_capture

PACKETS_PER_PAGE = 100
MAX_HEX_PREVIEW_BYTES = 4096
BYTES_PER_LINE = 16


def render_packet_inspector() -> None:
    """
    Render the packet inspection interface.
    """

    st.header("Packet Inspector")
    st.caption("Inspect individual network packets and protocol metadata.")

    capture = get_capture()

    if capture is None:
        return

    if not capture.packets:
        st.info("The loaded capture contains no packets.")
        return

    filtered_packets = _render_filters(capture.packets)

    st.caption(
        f"Showing {len(filtered_packets):,} of {len(capture.packets):,} packets."
    )

    if not filtered_packets:
        st.info("No packets match the selected filters.")
        return

    selected_packet = _render_packet_table(filtered_packets)

    _render_packet_details(selected_packet)
    _render_raw_bytes(selected_packet)


def _reset_packet_selection() -> None:
    """
    Reset pagination and packet selection when filters change.
    """

    st.session_state["inspector_page"] = 1
    st.session_state.pop(
        "inspector_selected_packet",
        None,
    )


def _render_filters(
    packets: Sequence[PacketRecord],
) -> list[PacketRecord]:
    """
    Filter packets by protocol, address, port, or search text.
    """

    protocols = sorted({packet.protocol for packet in packets})

    with st.container(border=True):
        st.subheader("Packet filters")

        search = (
            st.text_input(
                "Search packets",
                placeholder="IP address, protocol, port, or summary",
                key="inspector_search",
                on_change=_reset_packet_selection,
            )
            .strip()
            .lower()
        )

        protocol_column, source_column, destination_column = st.columns(3)

        with protocol_column:
            selected_protocol = st.selectbox(
                "Protocol",
                options=["All protocols", *protocols],
                key="inspector_protocol",
                on_change=_reset_packet_selection,
            )

        with source_column:
            source_ip = (
                st.text_input(
                    "Source IP",
                    placeholder="Any source",
                    key="inspector_source",
                    on_change=_reset_packet_selection,
                )
                .strip()
                .lower()
            )

        with destination_column:
            destination_ip = (
                st.text_input(
                    "Destination IP",
                    placeholder="Any destination",
                    key="inspector_destination",
                    on_change=_reset_packet_selection,
                )
                .strip()
                .lower()
            )

        source_port_column, destination_port_column = st.columns(2)

        with source_port_column:
            source_port = st.text_input(
                "Source port",
                placeholder="Any port",
                key="inspector_source_port",
                on_change=_reset_packet_selection,
            ).strip()

        with destination_port_column:
            destination_port = st.text_input(
                "Destination port",
                placeholder="Any port",
                key="inspector_destination_port",
                on_change=_reset_packet_selection,
            ).strip()

    for port in (source_port, destination_port):
        if port and (
            not port.isascii()
            or not port.isdecimal()
            or len(port) > 5
            or not 0 <= int(port) <= 65535
        ):
            st.warning("Enter a valid port number between 0 and 65535.")
            return []

    filtered_packets = []

    for packet in packets:
        if (
            selected_protocol != "All protocols"
            and packet.protocol != selected_protocol
        ):
            continue

        if source_ip and source_ip not in (packet.source_ip or "").lower():
            continue

        if (
            destination_ip
            and destination_ip not in (packet.destination_ip or "").lower()
        ):
            continue

        if source_port and packet.source_port != int(source_port):
            continue

        if destination_port and packet.destination_port != int(destination_port):
            continue

        searchable_text = " ".join(
            str(value)
            for value in (
                packet.number,
                packet.protocol,
                packet.source_ip,
                packet.destination_ip,
                packet.source_port,
                packet.destination_port,
                packet.source_mac,
                packet.destination_mac,
                packet.summary,
            )
            if value is not None
        ).lower()

        if search and search not in searchable_text:
            continue

        filtered_packets.append(packet)

    return filtered_packets


def _render_packet_table(
    packets: Sequence[PacketRecord],
) -> PacketRecord:
    """
    Display paginated packet records and allow packet selection.
    """

    with st.container(border=True):
        st.subheader("Packet records")

        total_pages = (len(packets) + PACKETS_PER_PAGE - 1) // PACKETS_PER_PAGE

        current_page = st.session_state.get(
            "inspector_page",
            1,
        )

        if not 1 <= current_page <= total_pages:
            st.session_state["inspector_page"] = 1

        page = st.number_input(
            "Page",
            min_value=1,
            max_value=total_pages,
            step=1,
            key="inspector_page",
            disabled=total_pages == 1,
        )

        start = (page - 1) * PACKETS_PER_PAGE
        end = start + PACKETS_PER_PAGE

        visible_packets = packets[start:end]

        rows = [
            {
                "number": packet.number,
                "timestamp": packet.timestamp.strftime("%H:%M:%S.%f"),
                "source": packet.source_ip or packet.source_mac or "—",
                "destination": packet.destination_ip or packet.destination_mac or "—",
                "protocol": packet.protocol,
                "length": packet.length,
                "summary": packet.summary,
            }
            for packet in visible_packets
        ]

        dataframe = pd.DataFrame(rows)

        st.dataframe(
            dataframe,
            hide_index=True,
            width="stretch",
            column_config={
                "number": "No.",
                "timestamp": "Time (UTC)",
                "source": "Source",
                "destination": "Destination",
                "protocol": "Protocol",
                "length": "Length (bytes)",
                "summary": "Summary",
            },
        )

        st.caption(
            f"Page {page} of {total_pages} · Up to {PACKETS_PER_PAGE} packets per page."
        )

        packet_numbers = [packet.number for packet in visible_packets]

        if st.session_state.get("inspector_selected_packet") not in packet_numbers:
            st.session_state.pop("inspector_selected_packet", None)

        selected_number = st.selectbox(
            "Select a packet to inspect",
            options=packet_numbers,
            format_func=lambda number: f"Packet #{number}",
            key="inspector_selected_packet",
        )

        return next(
            packet for packet in visible_packets if packet.number == selected_number
        )


def _render_packet_details(packet: PacketRecord) -> None:
    """
    Display decoded metadata for an individual network packet.
    """

    with st.container(border=True):
        st.subheader(f"Packet #{packet.number} details")

        protocol_column, length_column, time_column = st.columns(3)

        protocol_column.metric(
            "Protocol",
            packet.protocol,
        )

        length_column.metric(
            "Captured length",
            f"{packet.length:,} B",
        )

        time_column.metric(
            "Time (UTC)",
            packet.timestamp.strftime("%H:%M:%S"),
        )

        st.caption(f"Timestamp: {packet.timestamp.isoformat()}")

        link_tab, network_tab, transport_tab = st.tabs(
            [
                "Data link",
                "Network",
                "Transport",
            ]
        )

        with link_tab:
            _render_fields(
                {
                    "Source MAC": packet.source_mac,
                    "Destination MAC": packet.destination_mac,
                }
            )

        with network_tab:
            _render_fields(
                {
                    "Source IP": packet.source_ip,
                    "Destination IP": packet.destination_ip,
                    "TTL / Hop limit": packet.ttl,
                }
            )

        with transport_tab:
            _render_fields(
                {
                    "Transport protocol": packet.transport_protocol,
                    "Source port": packet.source_port,
                    "Destination port": packet.destination_port,
                    "TCP flags": packet.tcp_flags,
                }
            )

        st.markdown("**Packet summary**")
        st.text(packet.summary or "No summary available.")


def _render_fields(
    fields: dict[str, str | int | None],
) -> None:
    """
    Display decoded packet fields in a consistent format.
    """

    rows = [
        {
            "Field": field,
            "Value": str(value) if value is not None else "—",
        }
        for field, value in fields.items()
    ]

    st.dataframe(
        pd.DataFrame(rows),
        hide_index=True,
        width="stretch",
    )


def _format_hex_dump(raw_bytes: bytes) -> str:
    """
    Format raw packet bytes as hexadecimal and printable ASCII.
    """

    lines = []

    for offset in range(
        0,
        len(raw_bytes),
        BYTES_PER_LINE,
    ):
        chunk = raw_bytes[offset : offset + BYTES_PER_LINE]

        hexadecimal = " ".join(f"{byte:02x}" for byte in chunk)

        ascii_text = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in chunk)

        lines.append(f"{offset:08x}  {hexadecimal:<47}  |{ascii_text}|")

    return "\n".join(lines)


def _render_raw_bytes(packet: PacketRecord) -> None:
    """
    Display a bounded hexadecimal preview of captured packet bytes.
    """

    with st.container(border=True):
        st.subheader("Raw packet bytes")

        if not packet.raw_bytes:
            st.info("No raw packet bytes are available.")
            return

        preview = packet.raw_bytes[:MAX_HEX_PREVIEW_BYTES]

        st.caption(
            f"Displaying {len(preview):,} of {len(packet.raw_bytes):,} captured bytes."
        )

        st.code(
            _format_hex_dump(preview),
            language=None,
        )

        if len(packet.raw_bytes) > MAX_HEX_PREVIEW_BYTES:
            st.info("The hexadecimal preview is limited to the first 4,096 bytes.")

        st.download_button(
            "Download raw packet",
            data=packet.raw_bytes,
            file_name=f"packet_{packet.number}.bin",
            mime="application/octet-stream",
            key=f"inspector_download_{packet.number}",
        )
