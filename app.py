"""
Main entry point for Wiretrace.
"""

import streamlit as st

from wiretrace.ui.layout import (
    initialize_demo_capture,
    render_capture_controls,
    render_capture_status,
    render_header,
)
from wiretrace.ui.network_explorer import render_network_explorer
from wiretrace.ui.overview import render_overview
from wiretrace.ui.packet_inspector import render_packet_inspector
from wiretrace.ui.state import initialize_state
from wiretrace.ui.threat_findings import render_threat_findings

st.set_page_config(
    page_title="Wiretrace",
    page_icon="📡",
    layout="wide",
    initial_sidebar_state="collapsed",
)

initialize_state()
initialize_demo_capture()

navigation = st.navigation(
    [
        st.Page(
            render_overview,
            title="Overview",
            default=True,
        ),
        st.Page(
            render_network_explorer,
            title="Network Explorer",
        ),
        st.Page(
            render_packet_inspector,
            title="Packet Inspector",
        ),
        st.Page(
            render_threat_findings,
            title="Threat Findings",
        ),
    ],
    position="top",
)

render_header()
render_capture_controls()
render_capture_status()

navigation.run()
