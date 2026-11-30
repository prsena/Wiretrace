# Wiretrace

A network traffic analysis and security investigation tool for inspecting packet captures, visualizing network communications, and identifying potentially suspicious activity.

![Version](https://img.shields.io/badge/version-1.0.0-38BDF8)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/tests-160%20passed-success)
![Coverage](https://img.shields.io/badge/coverage-92%25-success)
![License](https://img.shields.io/badge/license-MIT-blue)
[![CI](https://github.com/prsena/Wiretrace/actions/workflows/ci.yml/badge.svg)](https://github.com/prsena/Wiretrace/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-Streamlit-FF4B4B?style=flat-square&logo=streamlit&logoColor=white)](https://wiretrace.streamlit.app/)

**Latest release:** [Wiretrace v1.0.0](https://github.com/prsena/Wiretrace/releases/tag/v1.0.0) - November 29, 2026

## Overview

Wiretrace provides an interactive, locally hosted environment for offline network traffic analysis and packet-level security investigations.

![Wiretrace Dashboard](docs/screenshots/overview.png)

## Features

- **Traffic Analysis** - Inspect capture statistics, protocol distributions, traffic timelines, and destination port activity.
- **Network Explorer** - Visualize directional network connections and investigate individual hosts.
- **Packet Inspector** - Filter packets, examine protocol metadata, and inspect raw hexadecimal data.
- **Threat Detection** - Identify potential port scans, SYN floods, ICMP floods, unusual DNS activity, and traffic spikes.
- **Local Processing** - Analyze PCAP and PCAPNG files without external analysis services.

## Technology Stack

| Category        | Technologies       |
| --------------- | ------------------ |
| Language        | Python             |
| Packet Analysis | Scapy              |
| Data Processing | Pandas             |
| Interface       | Streamlit          |
| Visualization   | Plotly, NetworkX   |
| Testing         | Pytest, pytest-cov |
| Code Quality    | Ruff               |
| CI              | GitHub Actions     |

## Live Demo

Explore Wiretrace directly in your browser.

[Launch Wiretrace](https://wiretrace.streamlit.app/)

The public demo includes all four analysis dashboards and three
synthetic network captures. File uploads are disabled for privacy
and security. To analyze your own captures, follow the local
installation instructions below.

## Quick Start

### Prerequisites

- Python 3.11 or newer
- Git

### Installation

```bash
git clone https://github.com/prsena/Wiretrace.git
cd Wiretrace

python3 -m venv .venv
source .venv/bin/activate

pip install -e .
```

For Windows, activate the virtual environment using:

```powershell
.venv\Scripts\Activate.ps1
```

### Run

```bash
python -m streamlit run app.py
```

Open [http://127.0.0.1:8501](http://127.0.0.1:8501) in your browser.

Upload a supported network capture or explore one of the included sample captures.

## Documentation

Visit the [Wiretrace Wiki](https://github.com/prsena/Wiretrace/wiki) for architecture, installation instructions, detection rules, testing, and user guides.

## Disclaimer

Wiretrace is intended for educational and authorized network security analysis. Detection findings are heuristic indicators and do not independently confirm malicious activity.

## License

Distributed under the MIT License. See [LICENSE](LICENSE) for details.
