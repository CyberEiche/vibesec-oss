# Security Policy

CyberEiche is committed to ensuring the security and integrity of `vibesec`. We welcome feedback and vulnerability reports from security researchers and the open-source community.

## Supported Versions

Only the latest release of `cybereiche-vibesec` receives active security updates and vulnerability patches.

| Version | Supported          |
| ------- | ------------------ |
| 0.3.x   | :white_check_mark: |
| < 0.3.0 | :x:                |

## Reporting a Vulnerability

If you discover a security vulnerability within `vibesec`, please report it responsibly rather than opening a public issue on GitHub.

### How to Report:
* **Email:** Send your findings to [security@cybereiche.de](mailto:security@cybereiche.de).
* **Subject:** `[Vulnerability Report] vibesec - <Brief Description>`
* **Details to Include:**
  * Type of issue (e.g. buffer overflow, AST parser evasion, path traversal, unsafe deserialization).
  * Clear proof-of-concept (PoC) code or reproduction steps.
  * Potential impact and affected components.
  * Suggested mitigation or fix (if available).

### Response SLA:
* **Acknowledgment:** We will acknowledge receipt of your vulnerability report within **48 hours**.
* **Status Updates:** We will provide regular updates as we investigate and develop a patch.
* **Coordinated Disclosure:** We kindly request that you maintain confidentiality until a patched version is published to PyPI and GitHub releases. We will publicly credit the reporter (unless you request anonymity).
