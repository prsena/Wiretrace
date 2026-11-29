# Changelog

All notable changes to Wiretrace will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-11-29

Initial release of Wiretrace.

### Added

- PCAP and PCAPNG packet parsing using Scapy.
- IPv4, IPv6, ARP, DNS, TCP, UDP, ICMP, and ICMPv6 protocol identification.
- Network traffic statistics and protocol distribution.
- Interactive network topology and directional connection analysis.
- Host inventory and top talker statistics.
- Packet filtering, pagination, and metadata inspection.
- Hexadecimal packet viewer and raw packet data export.
- Five heuristic threat detection rules with supporting packet evidence.
- Severity and category filtering for security findings.
- Three deterministic synthetic sample captures.
- Local capture processing and session state management.
- Capture validation and resource limits.
- Automated test suite with 160 passing tests and 92% overall coverage.
- GitHub Actions CI for Python 3.11, 3.12, and 3.13.
- Technical documentation, user guide, and security policy.

[Unreleased]: https://github.com/prsena/Wiretrace/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/prsena/Wiretrace/releases/tag/v1.0.0
