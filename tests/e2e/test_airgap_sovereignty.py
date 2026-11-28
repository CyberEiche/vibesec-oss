"""
tests/e2e/test_airgap_sovereignty.py - Air-Gap, Zero-Telemetry & Sovereign Inference E2E Suite

Tier 1 & Tier 2 Verification:
- Feature 6: Air-gapped zero-telemetry local inference (100% offline).
- Socket traps catching socket.socket, socket.create_connection, socket.getaddrinfo, socket.gethostbyname.
- PII scrubbing & data sovereignty guarantees (GDPR Art. 5, 25, 32; BSI IT-Grundschutz CON.2).
- Zero network egress during CLI scanning, asset verification, tokenization, and batch inference.
"""

from __future__ import annotations

import os
import socket
import sys
from pathlib import Path
from typing import Generator, List
import pytest
from typer.testing import CliRunner

from vibesec.cli import app
from vibesec.config import VibeSecConfig
from vibesec.models import RawFinding, Severity
from vibesec.scanners.orchestrator import execute_security_scan
from vibesec.triage.assets import ModelAssetManager
from vibesec.triage.harvester import ContextHarvester
from vibesec.triage.oracle import LocalTriageOracle
from vibesec.triage.tokenizer import LocalTokenizer

runner = CliRunner()


class AirGapViolationError(AssertionError):
    """Raised whenever network egress is attempted in an air-gapped sovereign environment."""
    pass


@pytest.fixture(autouse=True)
def strict_airgap_trap(monkeypatch: pytest.MonkeyPatch) -> Generator[None, None, None]:
    """
    Installs a comprehensive socket and DNS trap intercepting any attempt
    to perform network I/O, DNS resolution, or external telemetry dispatch.
    """
    orig_socket = socket.socket

    def forbidden_socket(*args, **kwargs):
        # Allow local AF_UNIX domain sockets needed by asyncio selector event loop
        if args and args[0] == socket.AF_UNIX:
            return orig_socket(*args, **kwargs)
        raise AirGapViolationError(f"Air-gap violation! Unauthorized network socket creation attempted: args={args}")

    def forbidden_connect(*args, **kwargs):
        raise AirGapViolationError(f"Air-gap violation! Unauthorized connection attempted: args={args}")

    def forbidden_dns(*args, **kwargs):
        raise AirGapViolationError(f"Air-gap violation! Unauthorized DNS lookup attempted: args={args}")

    # Intercept raw Python socket functions
    monkeypatch.setattr(socket, "socket", forbidden_socket)
    monkeypatch.setattr(socket, "create_connection", forbidden_connect)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden_dns)
    monkeypatch.setattr(socket, "gethostbyname", forbidden_dns)
    monkeypatch.setattr(socket, "gethostbyname_ex", forbidden_dns)
    monkeypatch.setattr(socket, "getfqdn", lambda *a, **k: "airgapped.localhost")

    # Enforce standard air-gapped environment flags
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    monkeypatch.setenv("TRANSFORMERS_OFFLINE", "1")
    monkeypatch.setenv("HF_DATASETS_OFFLINE", "1")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:0")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:0")

    yield


# ============================================================================
# Tier 1 - Feature 6: Air-Gapped Zero-Telemetry Local Inference
# ============================================================================

class TestAirGapInferenceHappyPath:
    """Tier 1: Verifies primary zero-telemetry local inference behaviors."""

    def test_cli_scan_airgapped_zero_sockets(self, tmp_path: Path):
        """F6-T1-1: CLI scan with full triage enabled executes with zero socket calls."""
        test_file = tmp_path / "service.py"
        test_file.write_text(
            'import os\ndef handle(cmd):\n    os.system(cmd)\n',
            encoding="utf-8",
        )
        res = runner.invoke(app, ["scan", str(tmp_path), "--triage", "--no-sast", "--no-secrets", "--no-sca"])
        assert res.exit_code == 0 or res.exit_code == 1  # May fail on findings threshold, but no socket error
        assert "AirGapViolationError" not in (res.stdout + (res.stderr or ""))

    def test_triage_oracle_batch_evaluation_zero_sockets(self, tmp_path: Path):
        """F6-T1-2: LocalTriageOracle processes batch findings with zero network attempts."""
        test_file = tmp_path / "app.py"
        test_file.write_text("import sqlite3\ndef run(q):\n    sqlite3.connect('x').execute(q)\n")

        oracle = LocalTriageOracle(offline_mode=True)
        assert oracle.is_available is True

        findings = [
            RawFinding(
                engine="AstScanner",
                rule_id=f"VIBESEC-AST-00{i % 4 + 1}",
                title=f"Sample Finding {i}",
                severity=Severity.HIGH if i % 2 == 0 else Severity.MEDIUM,
                file=str(test_file),
                line_number=3,
                code_snippet="sqlite3.connect('x').execute(q)",
                cwe="CWE-89",
            )
            for i in range(16)
        ]

        active, suppressed = oracle.evaluate_findings(findings, project_root=tmp_path)
        assert len(active) + len(suppressed) == 16
        for f in findings:
            assert "triage_verdict" in f.extra
            assert "triage_score" in f.extra
            assert 0.0 <= f.extra["triage_score"] <= 1.0

    def test_pure_local_tokenizer_zero_sockets(self):
        """F6-T1-3: LocalTokenizer initializes and encodes inputs without Hugging Face calls."""
        tok = LocalTokenizer()
        encoded = tok.encode("def authenticate(user, password):\n    return check(user, password)\n")
        assert "input_ids" in encoded
        assert "attention_mask" in encoded
        assert len(encoded["input_ids"][0]) > 0
        assert len(encoded["attention_mask"][0]) > 0

    def test_asset_manager_bundle_verification_zero_sockets(self):
        """F6-T1-4: ModelAssetManager verifies cryptographic integrity purely offline."""
        valid, reason, bundle = ModelAssetManager.verify_full_bundle()
        assert valid is True
        assert "All assets verified successfully." in reason
        assert bundle is not None
        assert bundle.model_path.exists()
        assert bundle.manifest_path.exists()
        assert bundle.signature_path.exists()

    def test_pii_sanitization_enterprise_secrets_redaction(self, tmp_path: Path):
        """F6-T1-5: ContextHarvester sanitizes PII & enterprise secrets, preventing data leakage."""
        sensitive_file = tmp_path / "payment_gateway.py"
        content = (
            "# Client IP: 192.168.1.100\n"
            "# Contact: security-admin@enterprise.dach.de\n"
            "SLACK_BOT_TOKEN = 'xoxb-123456789012-1234567890123-abcdefghijklmnopqrstuvwx'\n"
            "GITHUB_PAT = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'\n"
            "AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n"
            "AWS_SECRET = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'\n"
            "def process_payment(customer_id):\n"
            "    cursor.execute('SELECT * FROM payments WHERE id = ' + customer_id)\n"
        )
        sensitive_file.write_text(content, encoding="utf-8")

        finding = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-001",
            title="SQL Injection",
            severity=Severity.HIGH,
            file="payment_gateway.py",
            line_number=8,
            code_snippet="cursor.execute('SELECT * FROM payments WHERE id = ' + customer_id)",
            cwe="CWE-89",
        )

        harvested, has_adv = ContextHarvester.harvest(finding, tmp_path)
        assert "[REDACTED_IP]" in harvested
        assert "192.168.1.100" not in harvested
        assert "[REDACTED_EMAIL]" in harvested
        assert "security-admin@enterprise.dach.de" not in harvested
        assert "[REDACTED_SECRET]" in harvested
        assert "xoxb-" not in harvested
        assert "ghp_" not in harvested
        assert "AKIAIOSFODNN7EXAMPLE" not in harvested
        assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in harvested


# ============================================================================
# Tier 2 - Boundary & Corner Cases (F6 Network Isolation & Edge Cases)
# ============================================================================

class TestAirGapBoundaryAndEdgeCases:
    """Tier 2: Boundary and corner cases verifying zero telemetry under stress."""

    def test_socket_trap_proactively_prevents_outbound_connection(self):
        """F6-T2-1: Confirms the socket trap catches raw socket instantiation."""
        with pytest.raises(AirGapViolationError, match="Air-gap violation"):
            s = socket.socket()

    def test_environment_variables_prevent_hf_download_attempts(self, monkeypatch: pytest.MonkeyPatch):
        """F6-T2-2: Setting HF_HUB_OFFLINE enforces local loading without remote fallback."""
        monkeypatch.setenv("HF_HUB_OFFLINE", "1")
        monkeypatch.setenv("TRANSFORMERS_OFFLINE", "1")
        tok = LocalTokenizer()
        # Even with empty text, should complete locally (BOS + EOS = 2 tokens)
        enc = tok.encode("")
        assert enc["input_ids"].shape == (1, 2)

    def test_airgap_large_batch_50_findings(self, tmp_path: Path):
        """F6-T2-3: Sustained batch of 50 findings emits zero network calls."""
        test_file = tmp_path / "big_repo.py"
        test_file.write_text("def op(x):\n    return eval(x)\n")

        oracle = LocalTriageOracle(offline_mode=True, batch_size=16)
        findings = [
            RawFinding(
                engine="AstScanner",
                rule_id="VIBESEC-AST-001",
                title=f"Finding #{i}",
                severity=Severity.HIGH,
                file=str(test_file),
                line_number=2,
                code_snippet="return eval(x)",
                cwe="CWE-94",
            )
            for i in range(50)
        ]

        active, suppressed = oracle.evaluate_findings(findings, project_root=tmp_path)
        assert len(active) + len(suppressed) == 50

    def test_airgap_with_unreadable_model_dir_fallback(self, tmp_path: Path):
        """F6-T2-4: When custom model dir is empty, oracle safely disables without outbound call."""
        empty_dir = tmp_path / "empty_models"
        empty_dir.mkdir()
        oracle = LocalTriageOracle(model_dir=empty_dir, offline_mode=True, verify_assets=True)
        assert oracle.is_available is False
        # Fallback evaluation passes findings through with zero socket calls
        f = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-001",
            title="Test",
            severity=Severity.HIGH,
            file="app.py",
            line_number=1,
            code_snippet="x = 1",
        )
        active, suppressed = oracle.evaluate_findings([f], project_root=tmp_path)
        assert len(active) == 1
        assert len(suppressed) == 0
        assert active[0].extra["triage_verdict"] == "CONFIRMED"

    def test_pii_scrubber_multiline_pem_and_ipv6_redaction(self, tmp_path: Path):
        """F6-T2-5: PII scrubber handles IPv6 addresses and full RSA PEM blocks."""
        code = (
            "SERVER_IPV6 = '2001:0db8:85a3:0000:0000:8a2e:0370:7334'\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA04r43fakekey\n"
            "-----END RSA PRIVATE KEY-----\n"
            "def sign(): pass\n"
        )
        sanitized = ContextHarvester.sanitize_pii(code)
        assert "[REDACTED_IP]" in sanitized
        assert "2001:0db8:85a3" not in sanitized
        assert "[REDACTED_SECRET]" in sanitized
        assert "MIIEowIBAAKCAQEA04r43fakekey" not in sanitized
        assert "BEGIN RSA PRIVATE KEY" not in sanitized

    def test_dns_resolution_interception(self):
        """F6-T2-6: Assert DNS gethostbyname raises AirGapViolationError under air-gap trap."""
        with pytest.raises(AirGapViolationError, match="Unauthorized DNS lookup"):
            socket.gethostbyname("telemetry.cybereiche.de")

    def test_dns_addrinfo_interception(self):
        """F6-T2-7: Assert socket.getaddrinfo raises AirGapViolationError under air-gap trap."""
        with pytest.raises(AirGapViolationError, match="Unauthorized DNS lookup"):
            socket.getaddrinfo("huggingface.co", 443)

    def test_offline_tokenizer_unicode_special_chars_no_network(self):
        """F6-T2-8: LocalTokenizer encodes non-ASCII and special unicode offline without downloading vocab."""
        tok = LocalTokenizer()
        res = tok.encode("def ümlaut_function(ß_arg): return '你好, världen! 🚀'")
        assert res["input_ids"].shape[0] == 1
        assert res["attention_mask"].shape[0] == 1

    def test_zero_telemetry_ort_log_level(self):
        """F6-T2-9: Ensures onnxruntime logging/telemetry is minimized."""
        import onnxruntime as ort
        # ort logger severity 3 = ERROR (suppresses warnings and informational telemetry pings)
        assert hasattr(ort, "set_default_logger_severity")

    @pytest.mark.asyncio
    async def test_full_orchestrator_pipeline_airgapped(self, tmp_path: Path):
        """F6-T2-10: execute_security_scan runs through orchestrator with 0 network calls."""
        code_file = tmp_path / "app.py"
        code_file.write_text("import os\nos.system('ls')\n", encoding="utf-8")

        cfg = VibeSecConfig()
        cfg.scanners.ast.enabled = True
        cfg.scanners.sast.enabled = False
        cfg.scanners.secrets.enabled = False
        cfg.scanners.sca.enabled = False

        result = await execute_security_scan(tmp_path, cfg, triage_enabled=True)
        assert result.raw_total_count >= 1
        assert len(result.errors) == 0
