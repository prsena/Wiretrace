"""
Main entry point for Wiretrace,
"""

import streamlit as st

st.set_page_config(
    page_title="Wiretrace", layout="wide", initial_sidebar_state="collapsed"
)


def overview() -> None:
    # Display the network traffic overview
    st.title("Overview")
    st.caption("Inspect. Trace. Investigate.")

    st.divider()

    capture = st.file_uploader(
        "Upload a packet capture",
        type=["pcap", "pcapng"],
        help="Upload a network capture you are authorized to analyze.",
    )

    if capture is None:
        st.info("Upload a packet capture to begin your investigation.")
    else:
        st.success("Capture selected: {capture.name}")
        st.caption("Packet analysis is not yet implemented.")


def network_explorer() -> None:
    # Display network topology and host connections
    st.title("Network Explorer")
    st.info("Network exploration is not yet implemented.")


def packet_inspector() -> None:
    # Display individual packets and protocol details
    st.title("Packet Inspector")
    st.info("Packet inspection is not yet implemented.")


def threat_findings() -> None:
    st.title("Threat Findings")
    st.info("Threat detection is not yet implemented.")


st.markdown("## Wiretrace")
st.caption("Network Traffic Analysis")

navigation = st.navigation(
    [
        st.Page(overview, title="Overview", default=True),
        st.Page(network_explorer, title="Network Explorer"),
        st.Page(packet_inspector, title="Packet Inspector"),
        st.Page(threat_findings, title="Threat Findings"),
    ],
    position="top",
)

navigation.run()
