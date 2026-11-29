# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |
| < 1.0.0 | No        |

## Reporting a Vulnerability

If you discover a security vulnerability in Wiretrace, please report it privately through GitHub's vulnerability reporting feature, if available.

Please include:

- A description of the vulnerability.
- The affected application version.
- Steps to reproduce the issue.
- Potential security impact.
- Relevant error messages or sanitized screenshots.

Do not include sensitive network captures, credentials, private keys, or confidential network information in your report.

Please avoid publicly disclosing unresolved vulnerabilities.

## Intended Use

Wiretrace is intended for educational purposes and authorized network security analysis.

Users are responsible for ensuring that they have permission to access and analyze the network captures they provide.

## Data Privacy

Wiretrace processes network captures locally and does not require external analysis services.

The application does not provide guaranteed secure memory erasure, process isolation for untrusted captures, or protection for public deployments.

Users should exercise caution when handling sensitive or untrusted network captures.

## Security Limitations

Wiretrace uses heuristic detection rules. Findings represent potential indicators of suspicious activity and do not independently confirm malicious behavior.

The absence of findings does not guarantee that network traffic is safe.

For additional information, refer to the [Security and Privacy documentation](https://github.com/prsena/Wiretrace/wiki/Security-and-Privacy).
