"""
Render interactive network topology and host investigation tools.
"""

import math

import networkx as nx
import plotly.graph_objects as go
import streamlit as st

from wiretrace.analysis import (
    build_network_graph,
    get_connections,
    get_host_statistics,
    get_top_talkers,
)
from wiretrace.ui.charts import style_chart
from wiretrace.ui.layout import format_bytes
from wiretrace.ui.state import CaptureState, get_capture

NODE_COLOR = "#38BDF8"
EDGE_COLOR = "#94A3B8"

MAX_GRAPH_NODES = 50
MAX_GRAPH_EDGES = 200
MAX_CIRCULAR_LAYOUT_NODES = 10


def render_network_explorer() -> None:
    """
    Render observed network hosts and communications.
    """

    st.header("Network Explorer")
    st.caption("Explore observed hosts and network communications.")

    capture = get_capture()

    if capture is None:
        return

    hosts = get_host_statistics(capture.packets)

    if hosts.empty:
        st.info("No IP hosts were identified in this capture.")
        return

    connections = get_connections(capture.packets)

    _render_statistics(capture)
    _render_topology(capture)
    _render_host_inventory(capture)
    _render_connections(connections)
    _render_host_investigation(capture)


def _render_statistics(capture: CaptureState) -> None:
    """
    Display aggregate network communication statistics.
    """

    hosts = get_host_statistics(capture.packets)
    connections = get_connections(capture.packets)
    top_talkers = get_top_talkers(
        capture.packets,
        limit=1,
    )

    host_column, connection_column, talker_column = st.columns(3)

    host_column.metric(
        "Observed hosts",
        len(hosts),
        border=True,
    )

    connection_column.metric(
        "Directional connections",
        len(connections),
        border=True,
    )

    talker_column.metric(
        "Most active host",
        top_talkers.iloc[0]["ip_address"],
        border=True,
    )


def _limit_graph(graph: nx.DiGraph) -> nx.DiGraph:
    """
    Limit the visualization to the most active hosts and connections.
    """

    ranked_nodes = sorted(
        graph.nodes(data=True),
        key=lambda item: item[1]["total_bytes"],
        reverse=True,
    )

    selected_nodes = [node for node, _ in ranked_nodes[:MAX_GRAPH_NODES]]

    limited_graph = graph.subgraph(selected_nodes).copy()

    ranked_edges = sorted(
        limited_graph.edges(data=True),
        key=lambda item: item[2]["byte_count"],
        reverse=True,
    )

    for source, destination, _ in ranked_edges[MAX_GRAPH_EDGES:]:
        limited_graph.remove_edge(source, destination)

    return limited_graph


def _get_node_positions(graph: nx.DiGraph) -> dict:
    """
    Calculate readable node positions for the network topology.
    """

    layout_graph = graph.to_undirected()

    if layout_graph.number_of_nodes() <= MAX_CIRCULAR_LAYOUT_NODES:
        return nx.circular_layout(
            layout_graph,
            scale=1.0,
        )

    return nx.spring_layout(
        layout_graph,
        seed=42,
        iterations=100,
        weight=None,
        scale=1.0,
    )


def _render_topology(capture: CaptureState) -> None:
    """
    Visualize observed network communications as a graph.
    """

    with st.container(border=True):
        st.subheader("Network topology")

        graph = build_network_graph(capture.packets)
        limited_graph = _limit_graph(graph)

        if (
            limited_graph.number_of_nodes() < graph.number_of_nodes()
            or limited_graph.number_of_edges() < graph.number_of_edges()
        ):
            st.caption(
                "Displaying the most active "
                f"{limited_graph.number_of_nodes()} hosts "
                f"and {limited_graph.number_of_edges()} connections."
            )

        positions = _get_node_positions(limited_graph)

        figure = go.Figure()

        for source, destination, data in limited_graph.edges(data=True):
            if source == destination:
                continue

            source_x, source_y = positions[source]
            destination_x, destination_y = positions[destination]

            delta_x = destination_x - source_x
            delta_y = destination_y - source_y
            distance = math.hypot(delta_x, delta_y)

            if distance == 0:
                continue

            if limited_graph.has_edge(destination, source):
                offset = 0.045

                offset_x = -delta_y / distance * offset
                offset_y = delta_x / distance * offset

                source_x += offset_x
                source_y += offset_y
                destination_x += offset_x
                destination_y += offset_y

            width = min(
                5,
                1 + math.log1p(data["packet_count"]),
            )

            figure.add_annotation(
                x=destination_x,
                y=destination_y,
                ax=source_x,
                ay=source_y,
                xref="x",
                yref="y",
                axref="x",
                ayref="y",
                text="",
                showarrow=True,
                arrowhead=3,
                arrowsize=1.2,
                arrowwidth=width,
                arrowcolor=EDGE_COLOR,
                standoff=25,
                startstandoff=25,
                opacity=0.9,
            )

        node_x = []
        node_y = []
        node_labels = []
        node_sizes = []
        node_hover = []

        for node, data in limited_graph.nodes(data=True):
            x, y = positions[node]

            node_x.append(x)
            node_y.append(y)
            node_labels.append(node)

            node_sizes.append(
                min(
                    48,
                    16 + math.log1p(data["total_bytes"]) * 2,
                )
            )

            node_hover.append(
                f"IP: {node}<br>"
                f"Packets sent: {data['packets_sent']:,}<br>"
                f"Packets received: {data['packets_received']:,}<br>"
                f"Traffic: {format_bytes(data['total_bytes'])}"
            )

        figure.add_trace(
            go.Scatter(
                x=node_x,
                y=node_y,
                mode="markers+text",
                text=node_labels,
                textposition="bottom center",
                textfont=dict(size=11),
                hovertext=node_hover,
                hoverinfo="text",
                marker=dict(
                    size=node_sizes,
                    color=NODE_COLOR,
                    opacity=0.9,
                    line=dict(
                        width=1.5,
                        color="#E2E8F0",
                    ),
                ),
                showlegend=False,
            )
        )

        style_chart(
            figure,
            height=480,
            show_grid=False,
        )

        figure.update_layout(
            height=480,
            margin=dict(l=30, r=30, t=30, b=40),
            xaxis=dict(
                visible=False,
                range=[-1.4, 1.4],
                autorange=False,
            ),
            yaxis=dict(
                visible=False,
                range=[-1.4, 1.4],
                autorange=False,
            ),
            hovermode="closest",
            dragmode="pan",
        )

        st.plotly_chart(
            figure,
            width="stretch",
            key="network_topology",
        )

        st.caption(
            "Larger nodes represent higher traffic volume. "
            "Thicker arrows represent more observed packets. "
            "Arrows indicate the direction of communication. "
            "This graph represents observed IP communications, "
            "not physical network infrastructure."
        )


def _render_host_inventory(capture: CaptureState) -> None:
    """
    Display traffic statistics for observed IP hosts.
    """

    with st.container(border=True):
        st.subheader("Host inventory")

        hosts = get_host_statistics(capture.packets)

        st.dataframe(
            hosts,
            hide_index=True,
            width="stretch",
            column_config={
                "ip_address": "IP address",
                "packets_sent": "Packets sent",
                "packets_received": "Packets received",
                "bytes_sent": "Bytes sent",
                "bytes_received": "Bytes received",
                "total_packets": "Total packets",
                "total_bytes": "Total bytes",
            },
        )


def _render_connections(connections) -> None:
    """
    Display directional communications between observed hosts.
    """

    with st.container(border=True):
        st.subheader("Network connections")

        if connections.empty:
            st.info("No directional IP connections were identified.")
            return

        st.dataframe(
            connections,
            hide_index=True,
            width="stretch",
            column_config={
                "source_ip": "Source IP",
                "destination_ip": "Destination IP",
                "packet_count": "Packets",
                "byte_count": "Bytes",
                "protocols": "Protocols",
            },
        )

        st.caption(
            "Connections are aggregated by source and destination "
            "IP address, not individual TCP sessions."
        )


def _render_host_investigation(
    capture: CaptureState,
) -> None:
    """
    Display detailed traffic information for a selected host.
    """

    with st.container(border=True):
        st.subheader("Host investigation")

        hosts = get_host_statistics(capture.packets)

        selected_host = st.selectbox(
            "Select an IP address",
            options=hosts["ip_address"].tolist(),
            key="network_selected_host",
        )

        host = hosts.loc[hosts["ip_address"] == selected_host].iloc[0]

        sent_column, received_column = st.columns(2)

        sent_column.metric(
            "Packets sent",
            f"{host['packets_sent']:,}",
            border=True,
        )

        received_column.metric(
            "Packets received",
            f"{host['packets_received']:,}",
            border=True,
        )

        outgoing_column, incoming_column = st.columns(2)

        outgoing_column.metric(
            "Outgoing traffic",
            format_bytes(int(host["bytes_sent"])),
        )

        incoming_column.metric(
            "Incoming traffic",
            format_bytes(int(host["bytes_received"])),
        )

        connections = get_connections(capture.packets)

        outgoing = connections.loc[connections["source_ip"] == selected_host]

        incoming = connections.loc[connections["destination_ip"] == selected_host]

        outgoing_tab, incoming_tab = st.tabs(
            ["Outgoing connections", "Incoming connections"]
        )

        with outgoing_tab:
            if outgoing.empty:
                st.info("No outgoing connections observed.")
            else:
                st.dataframe(
                    outgoing,
                    hide_index=True,
                    width="stretch",
                )

        with incoming_tab:
            if incoming.empty:
                st.info("No incoming connections observed.")
            else:
                st.dataframe(
                    incoming,
                    hide_index=True,
                    width="stretch",
                )
