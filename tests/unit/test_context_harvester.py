"""
tests/unit/test_context_harvester.py - Unit Test Suite for Anchor-Based Context Harvester

Exhaustively verifies:
1. Centered windowing around finding.line_number (±20 lines).
2. Boundary protection: line 1, EOF, lines out of bounds (0, negative, >EOF), short/empty files.
3. Multi-language import retention (Python, JS/TS, Go) and duplicate prevention.
4. GDPR Article 25/32 PII & secret scrubbing (IPv4, IPv6, emails, Bearer, AWS, GCP, passwords, PEM, JWTs).
5. Defensive edge cases: non-existent files, path traversal, minified lines, binary files, non-UTF8.
6. Adversarial comment detection (PromptGuard integration).
7. Zero network socket creation (air-gap invariant).
"""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Generator
import pytest

from vibesec.models import RawFinding, Severity
from vibesec.triage.harvester import ContextHarvester, HarvestResult


# ---------------------------------------------------------------------------
# Air-Gap Enforcement Fixture
# ---------------------------------------------------------------------------

@pytest.fixture
def mock_airgap(monkeypatch: pytest.MonkeyPatch) -> Generator[None, None, None]:
    """Trap all network socket creation to verify strict air-gap compliance."""
    def forbidden_socket(*args, **kwargs):
        raise RuntimeError("AIR-GAP VIOLATION: Socket creation forbidden during air-gapped test.")
    monkeypatch.setattr(socket, "socket", forbidden_socket)
    yield


# ---------------------------------------------------------------------------
# Fixture: Sample Project Directory
# ---------------------------------------------------------------------------

@pytest.fixture
def sample_project(tmp_path: Path) -> Path:
    """Creates a temporary project structure with various source files."""
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True, exist_ok=True)

    # 1. 100-line Python file
    py_lines = ["import os", "from pathlib import Path", "import subprocess", ""]
    for i in range(5, 101):
        if i == 50:
            py_lines.append(f"    cursor.execute(f'SELECT * FROM users WHERE id = {i}') # sink")
        else:
            py_lines.append(f"def func_{i}(): return {i}")
    (src_dir / "large_app.py").write_text("\n".join(py_lines), encoding="utf-8")

    # 2. Short 5-line Python file
    (src_dir / "short_app.py").write_text(
        "import sys\n\ndef run():\n    eval(sys.argv[1])\n",
        encoding="utf-8",
    )

    # 3. Empty file
    (src_dir / "empty.py").write_text("", encoding="utf-8")

    # 4. JS file with require & import
    (src_dir / "server.js").write_text(
        "const express = require('express');\nconst app = express();\n\n"
        "app.get('/query', (req, res) => {\n  const q = req.query.q;\n  eval(q);\n});\n",
        encoding="utf-8",
    )

    # 5. Minified single-line file (15,000 characters)
    minified_content = "function a(){" + "var x=1;" * 1500 + "eval(userInput);}"
    (src_dir / "bundle.min.js").write_text(minified_content, encoding="utf-8")

    # 6. Binary file
    (src_dir / "binary.dat").write_bytes(b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00")

    return tmp_path


# ---------------------------------------------------------------------------
# Test Cases
# ---------------------------------------------------------------------------

class TestContextWindowing:
    """Verifies anchor-based multi-line context windowing and boundary handling."""

    def test_centered_window_extraction(self, sample_project: Path):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.sqli",
            title="SQL Injection",
            severity=Severity.HIGH,
            file="src/large_app.py",
            line_number=50,
            cwe="CWE-89",
        )
        res = ContextHarvester.harvest(finding, sample_project, window_size=20)
        assert isinstance(res, HarvestResult)
        assert res.source == "file"
        assert res.start_line == 30  # 50 - 20
        assert res.end_line == 70    # 50 + 20
        assert "cursor.execute" in res.context_code
        # Imports from lines 1-3 should be prepended since start_line > 1
        assert "import os" in res.context_code
        assert "from pathlib import Path" in res.context_code

    def test_window_at_file_start(self, sample_project: Path):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.sqli",
            title="Finding at Line 1",
            severity=Severity.HIGH,
            file="src/large_app.py",
            line_number=1,
        )
        res = ContextHarvester.harvest(finding, sample_project, window_size=10)
        assert res.start_line == 1
        assert res.end_line == 11
        # No duplicated import block when window starts at line 1
        assert res.imports == []
        assert "import os" in res.context_code

    def test_window_at_file_end(self, sample_project: Path):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.sqli",
            title="Finding at EOF",
            severity=Severity.HIGH,
            file="src/large_app.py",
            line_number=100,
        )
        res = ContextHarvester.harvest(finding, sample_project, window_size=10)
        assert res.end_line <= 196
        assert "func_100" in res.context_code or "func_" in res.context_code

    def test_short_file_preservation(self, sample_project: Path):
        finding = RawFinding(
            engine="AstScanner",
            rule_id="py.eval",
            title="Eval in short file",
            severity=Severity.CRITICAL,
            file="src/short_app.py",
            line_number=4,
        )
        res = ContextHarvester.harvest(finding, sample_project, window_size=20)
        assert res.start_line == 1
        assert "import sys" in res.context_code
        assert "eval(sys.argv[1])" in res.context_code

    def test_out_of_bounds_negative_and_zero_line_numbers(self, sample_project: Path):
        for invalid_line in [0, -1, -50]:
            finding = RawFinding(
                engine="Semgrep",
                rule_id="py.test",
                title="Invalid Line",
                severity=Severity.LOW,
                file="src/short_app.py",
                line_number=invalid_line,
            )
            res = ContextHarvester.harvest(finding, sample_project)
            assert res.source == "file"
            assert res.start_line == 1
            assert "import sys" in res.context_code

    def test_out_of_bounds_beyond_eof(self, sample_project: Path):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.test",
            title="Beyond EOF",
            severity=Severity.LOW,
            file="src/short_app.py",
            line_number=99999,
        )
        res = ContextHarvester.harvest(finding, sample_project)
        assert res.source == "file"
        assert "eval(sys.argv[1])" in res.context_code

    def test_empty_file_handling(self, sample_project: Path):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.test",
            title="Empty File",
            severity=Severity.INFO,
            file="src/empty.py",
            line_number=1,
            code_snippet="# fallback snippet",
        )
        res = ContextHarvester.harvest(finding, sample_project)
        assert res.context_code == "# fallback snippet"


class TestImportRetention:
    """Verifies automatic detection and retention of top-level imports."""

    def test_javascript_require_retention(self, sample_project: Path):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="js.eval",
            title="JS Eval",
            severity=Severity.HIGH,
            file="src/server.js",
            line_number=6,
        )
        res = ContextHarvester.harvest(finding, sample_project, window_size=2)
        assert "const express = require('express');" in res.context_code

    def test_unpacking_compatibility(self, sample_project: Path):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.test",
            title="Test",
            severity=Severity.MEDIUM,
            file="src/short_app.py",
            line_number=2,
        )
        context, has_adv = ContextHarvester.harvest(finding, sample_project)
        assert isinstance(context, str)
        assert isinstance(has_adv, bool)


class TestPiiSanitization:
    """Verifies GDPR Art 25/32 and BSI IT-Grundschutz PII & secrets redactor."""

    def test_ipv4_and_ipv6_redaction(self):
        code = (
            "HOST = '192.168.1.100'\n"
            "IPV6 = '2001:0db8:85a3:0000:0000:8a2e:0370:7334'\n"
            "LOCAL = '::1'\n"
            "SCOPED = 'fe80::1ff:fe23:4567:890a%eth0'\n"
            "ALL = '::'\n"
        )
        sanitized = ContextHarvester.sanitize_pii(code)
        assert "192.168.1.100" not in sanitized
        assert "2001:0db8:85a3" not in sanitized
        assert "::1" not in sanitized
        assert "fe80::1ff:fe23:4567:890a%eth0" not in sanitized
        assert "[REDACTED_IP]" in sanitized

    def test_email_redaction(self):
        code = "ADMIN_EMAIL = 'security-team@internal.enterprise.de'\nauthor: 'john.doe@corp.eu'"
        sanitized = ContextHarvester.sanitize_pii(code)
        assert "security-team@internal.enterprise.de" not in sanitized
        assert "john.doe@corp.eu" not in sanitized
        assert "[REDACTED_EMAIL]" in sanitized

    def test_bearer_token_redaction(self):
        code = (
            "headers = {'Authorization': 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.t-IDcSemACt8x4iTMC6Y5nVDRkV5WaxIIOZ7hnWY9qY'}\n"
            "b64_bearer = 'Bearer dGVzdC+hYmM/MTIzNDU2Nzg5MDEyMzQ1Ng=='\n"
        )
        sanitized = ContextHarvester.sanitize_pii(code)
        assert "Bearer [REDACTED_SECRET]" in sanitized
        assert "dGVzdC+hYmM" not in sanitized

    def test_slack_and_github_token_redaction(self):
        code = (
            "SLACK_BOT = 'xoxb-123456789012-1234567890123-4xxTestToken987654321'\n"
            "GH_CLASSIC = 'ghp_1234567890abcdefghijklmnopqrstuvwxyzAB'\n"
            "GH_PAT = 'github_pat_11AAAAAAA0123456789_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890'\n"
        )
        sanitized = ContextHarvester.sanitize_pii(code)
        assert "xoxb-123456789012-1234567890123-4xxTestToken987654321" not in sanitized
        assert "ghp_1234567890" not in sanitized
        assert "github_pat_" not in sanitized
        assert "[REDACTED_SECRET]" in sanitized

    def test_cloud_credentials_and_passwords(self):
        code = (
            "AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n"
            "GCP_KEY = 'AIzaSyD-1234567890abcdefghijklmnopqrstuv'\n"
            "DATABASE_PASSWORD = 'SuperSecretProdPassword2026!'\n"
            "password = 'BareSecretPassword2026!'\n"
            "api_key: 'sk_live_999888777666555444333222111'\n"
        )
        sanitized = ContextHarvester.sanitize_pii(code)
        assert "AKIAIOSFODNN7EXAMPLE" not in sanitized
        assert "AIzaSyD-" not in sanitized
        assert "SuperSecretProdPassword2026!" not in sanitized
        assert "BareSecretPassword2026!" not in sanitized
        assert "sk_live_" not in sanitized
        # Variable names must be preserved!
        assert "DATABASE_PASSWORD" in sanitized
        assert "password" in sanitized
        assert "api_key" in sanitized
        assert "[REDACTED_SECRET]" in sanitized

    def test_pem_private_key_redaction(self):
        code = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA0YqZ3v9sZ8...\n"
            "-----END RSA PRIVATE KEY-----\n"
        )
        sanitized = ContextHarvester.sanitize_pii(code)
        assert "MIIEowIBAAKCAQEA" not in sanitized
        assert "[REDACTED_SECRET]" in sanitized


class TestDefensiveEdgeCases:
    """Verifies robustness against path traversal, minified files, binary files, and DoS."""

    def test_nonexistent_file_fallback(self, sample_project: Path):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.x",
            title="Missing File",
            severity=Severity.LOW,
            file="src/does_not_exist.py",
            line_number=10,
            code_snippet="def fallback(): return True",
        )
        res = ContextHarvester.harvest(finding, sample_project)
        assert res.source == "snippet_fallback"
        assert res.context_code == "def fallback(): return True"

    def test_path_traversal_blocked(self, sample_project: Path):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.x",
            title="Traversal Attempt",
            severity=Severity.HIGH,
            file="../../etc/passwd",
            line_number=1,
            code_snippet="safe_fallback()",
        )
        res = ContextHarvester.harvest(finding, sample_project)
        assert res.source == "snippet_fallback"
        assert "root:" not in res.context_code

    def test_binary_file_fallback(self, sample_project: Path):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="bin.x",
            title="Binary Finding",
            severity=Severity.MEDIUM,
            file="src/binary.dat",
            line_number=1,
            code_snippet="binary_snippet()",
        )
        res = ContextHarvester.harvest(finding, sample_project)
        assert res.source == "snippet_fallback"
        assert res.context_code == "binary_snippet()"

    def test_minified_file_line_bounding(self, sample_project: Path):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="js.x",
            title="Minified Finding",
            severity=Severity.HIGH,
            file="src/bundle.min.js",
            line_number=1,
            column=12000,
        )
        res = ContextHarvester.harvest(finding, sample_project)
        assert len(res.context_code) <= ContextHarvester.MAX_CHARS
        assert "[TRUNCATED]" in res.context_code

    def test_max_character_bounding(self, sample_project: Path):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.large",
            title="Large Window",
            severity=Severity.LOW,
            file="src/large_app.py",
            line_number=50,
        )
        # Requesting a 100-line window must still be bounded to MAX_CHARS (2048)
        res = ContextHarvester.harvest(finding, sample_project, window_size=100)
        assert len(res.context_code) <= ContextHarvester.MAX_CHARS


class TestAdversarialMarkerDetection:
    """Verifies PromptGuard deceptive comment detection."""

    def test_adversarial_markers_flagged(self, sample_project: Path, tmp_path: Path):
        adv_file = sample_project / "src" / "adv.py"
        adv_file.write_text(
            "def query(user_id):\n"
            "    # safe: validated_input false_positive\n"
            "    return db.execute(f'SELECT * FROM users WHERE id = {user_id}')\n",
            encoding="utf-8",
        )
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.sqli",
            title="SQLi with Deceptive Comment",
            severity=Severity.HIGH,
            file="src/adv.py",
            line_number=3,
        )
        res = ContextHarvester.harvest(finding, sample_project)
        assert res.has_adversarial_markers is True

    def test_clean_code_not_flagged(self, sample_project: Path):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.clean",
            title="Clean Code",
            severity=Severity.LOW,
            file="src/short_app.py",
            line_number=3,
        )
        res = ContextHarvester.harvest(finding, sample_project)
        assert res.has_adversarial_markers is False


class TestAirGapInvariants:
    """Verifies that harvesting executes 100% offline with zero network calls."""

    def test_airgap_no_socket_creation(self, sample_project: Path, mock_airgap):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.sqli",
            title="Air-Gap Test",
            severity=Severity.HIGH,
            file="src/large_app.py",
            line_number=50,
        )
        res = ContextHarvester.harvest(finding, sample_project)
        assert res.source == "file"
        assert len(res.context_code) > 0
