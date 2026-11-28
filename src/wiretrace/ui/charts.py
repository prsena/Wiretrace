"""
Provide consistent styling for Wiretrace visualizations.
"""

import plotly.graph_objects as go

CHART_BACKGROUND = "#0B1120"
CHART_TEXT = "#E2E8F0"
CHART_MUTED = "#94A3B8"
CHART_GRID = "#334155"
CHART_PRIMARY = "#38BDF8"

PROTOCOL_COLORS = {
    "TCP": "#38BDF8",
    "UDP": "#818CF8",
    "DNS": "#2DD4BF",
    "ARP": "#F59E0B",
    "ICMP": "#F472B6",
    "ICMPv6": "#C084FC",
    "IPv4": "#94A3B8",
    "IPv6": "#64748B",
    "Ethernet": "#475569",
    "Unknown": "#334155",
}


def style_chart(
    figure: go.Figure,
    height: int = 320,
    show_grid: bool = True,
) -> go.Figure:
    """
    Apply the shared Wiretrace visual theme to a Plotly figure.
    """

    figure.update_layout(
        template="plotly_dark",
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(
            family="Arial, sans-serif",
            color=CHART_TEXT,
            size=12,
        ),
        margin=dict(
            l=20,
            r=20,
            t=30,
            b=20,
        ),
        hoverlabel=dict(
            bgcolor=CHART_BACKGROUND,
            bordercolor=CHART_GRID,
            font_color=CHART_TEXT,
        ),
        legend=dict(
            font=dict(color=CHART_MUTED),
        ),
    )

    figure.update_xaxes(
        showgrid=show_grid,
        gridcolor=CHART_GRID,
        zeroline=False,
        tickfont=dict(color=CHART_MUTED),
    )

    figure.update_yaxes(
        showgrid=show_grid,
        gridcolor=CHART_GRID,
        zeroline=False,
        tickfont=dict(color=CHART_MUTED),
    )

    return figure
