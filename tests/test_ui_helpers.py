"""
Test formatting and visualization helpers used by the interface.
"""

import networkx as nx
import pytest

from wiretrace.ui.layout import format_bytes
from wiretrace.ui.network_explorer import (
    MAX_GRAPH_EDGES,
    MAX_GRAPH_NODES,
    _limit_graph,
)
from wiretrace.ui.packet_inspector import _format_hex_dump


@pytest.mark.parametrize(
    ("size", "expected"),
    [
        (0, "0.00 B"),
        (512, "512.00 B"),
        (1023, "1023.00 B"),
        (1024, "1.00 KB"),
        (1536, "1.50 KB"),
        (1024**2, "1.00 MB"),
        (1024**3, "1.00 GB"),
    ],
)
def test_format_bytes(size, expected):
    """
    Verify that byte counts use the correct display units.
    """

    assert format_bytes(size) == expected


def test_hex_dump_empty_bytes():
    """
    Verify that empty packet data produces an empty dump.
    """

    assert _format_hex_dump(b"") == ""


def test_hex_dump_printable_ascii():
    """
    Verify hexadecimal and printable ASCII conversion.
    """

    result = _format_hex_dump(b"Hello")

    assert result.startswith("00000000")
    assert "48 65 6c 6c 6f" in result
    assert result.endswith("|Hello|")


def test_hex_dump_nonprintable_ascii():
    """
    Verify that non-printable bytes are represented by periods.
    """

    result = _format_hex_dump(bytes([0, 10, 31, 32, 65, 126, 127, 255]))

    assert "00 0a 1f 20 41 7e 7f ff" in result
    assert result.endswith("|... A~..|")


def test_hex_dump_multiple_lines():
    """
    Verify that hexadecimal rows contain correct byte offsets.
    """

    result = _format_hex_dump(bytes(range(32)))

    lines = result.splitlines()

    assert len(lines) == 2
    assert lines[0].startswith("00000000")
    assert lines[1].startswith("00000010")


def test_hex_dump_partial_final_line():
    """
    Verify that incomplete final rows are displayed correctly.
    """

    result = _format_hex_dump(b"A" * 17)

    lines = result.splitlines()

    assert len(lines) == 2
    assert lines[0].endswith("|AAAAAAAAAAAAAAAA|")
    assert lines[1].endswith("|A|")


def test_limit_graph_empty():
    """
    Verify that an empty network graph remains empty.
    """

    graph = nx.DiGraph()

    result = _limit_graph(graph)

    assert result.number_of_nodes() == 0
    assert result.number_of_edges() == 0


def test_limit_graph_preserves_small_graph():
    """
    Verify that small graphs retain their nodes and connections.
    """

    graph = nx.DiGraph()

    graph.add_node("host-a", total_bytes=100)
    graph.add_node("host-b", total_bytes=200)

    graph.add_edge(
        "host-a",
        "host-b",
        byte_count=100,
        packet_count=1,
    )

    result = _limit_graph(graph)

    assert set(result.nodes) == set(graph.nodes)
    assert set(result.edges) == set(graph.edges)
    assert result.is_directed()


def test_limit_graph_caps_nodes():
    """
    Verify that large graphs retain only the most active hosts.
    """

    graph = nx.DiGraph()

    total_nodes = MAX_GRAPH_NODES + 10

    for index in range(total_nodes):
        graph.add_node(
            f"host-{index}",
            total_bytes=index * 100,
        )

    result = _limit_graph(graph)

    assert result.number_of_nodes() == MAX_GRAPH_NODES

    expected_nodes = {f"host-{index}" for index in range(10, total_nodes)}

    assert set(result.nodes) == expected_nodes


def test_limit_graph_caps_edges():
    """
    Verify that large graphs retain only the busiest connections.
    """

    graph = nx.DiGraph()

    for index in range(20):
        graph.add_node(
            f"host-{index}",
            total_bytes=1000,
        )

    byte_count = 0

    for source in graph.nodes:
        for destination in graph.nodes:
            if source == destination:
                continue

            byte_count += 1

            graph.add_edge(
                source,
                destination,
                byte_count=byte_count,
                packet_count=1,
            )

    result = _limit_graph(graph)

    assert result.number_of_edges() == MAX_GRAPH_EDGES

    expected_counts = sorted(
        (data["byte_count"] for _, _, data in graph.edges(data=True)),
        reverse=True,
    )[:MAX_GRAPH_EDGES]

    actual_counts = sorted(
        (data["byte_count"] for _, _, data in result.edges(data=True)),
        reverse=True,
    )

    assert actual_counts == expected_counts


def test_limit_graph_preserves_original_graph():
    """
    Verify that visualization limits do not modify source data.
    """

    graph = nx.DiGraph()

    for index in range(MAX_GRAPH_NODES + 10):
        graph.add_node(
            f"host-{index}",
            total_bytes=index,
        )

    graph.add_edge(
        "host-0",
        "host-1",
        byte_count=100,
        packet_count=1,
    )

    original_nodes = set(graph.nodes)
    original_edges = set(graph.edges)

    result = _limit_graph(graph)

    assert result is not graph
    assert set(graph.nodes) == original_nodes
    assert set(graph.edges) == original_edges
