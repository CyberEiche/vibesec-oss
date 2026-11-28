"""
tests/unit/test_scanner_triage_integration.py - Integration Test Suite for Scanner Orchestrator, SARIF, Console, and CLI

Verifies:
1. Scanner orchestrator integration with LocalTriageOracle post-deduplication.
2. OASIS SARIF v2.1.0 suppressions object generation and rule catalog inclusion.
3. Rich console scorecard display with active vs raw counts and --show-suppressed table.
4. CLI flag handling for --triage/--no-triage, --show-suppressed, and --strict.
"""

from __future__ import annotations

import asyncio
from io import StringIO
from pathlib import Path
import pytest
from rich.console import Console
from typer.testing import CliRunner

from vibesec.cli import app
from vibesec.config import VibeSecConfig
from vibesec.models import RawFinding, SecurityScanResult, Severity
from vibesec.reporters.console import render_console_report
import vibesec.reporters.console as console_mod
from vibesec.reporters.sarif import generate_sarif_log, write_sarif_file
from vibesec.scanners.orchestrator import execute_security_scan

runner = CliRunner()


# ---------------------------------------------------------------------------
# 1. Orchestrator Integration Tests
# ---------------------------------------------------------------------------

class TestOrchestratorTriageIntegration:
    """Verifies that orchestrator correctly hooks LocalTriageOracle post-dedup."""

    @pytest.mark.asyncio
    async def test_orchestrator_runs_triage_by_default(self, tmp_path: Path):
        test_file = tmp_path / "app.py"
        test_file.write_text("eval(input())\n", encoding="utf-8")

        cfg = VibeSecConfig()
        cfg.no_ast = False
        cfg.scanners.ast.enabled = True
        cfg.scanners.sast.enabled = False
        cfg.scanners.secrets.enabled = False
        cfg.scanners.sca.enabled = False

        result = await execute_security_scan(tmp_path, cfg)
        assert isinstance(result, SecurityScanResult)
        assert result.raw_total_count >= 1
        # Critical eval finding must be active due to Zero-Drop policy
        assert any(f.rule_id == "VIBESEC-AST-001" for f in result.findings)
        ast_finding = next(f for f in result.findings if f.rule_id == "VIBESEC-AST-001")
        assert ast_finding.extra.get("triage_verdict") in ("CONFIRMED", "REVIEW")
        assert "triage_score" in ast_finding.extra

    @pytest.mark.asyncio
    async def test_orchestrator_no_triage_flag(self, tmp_path: Path):
        test_file = tmp_path / "app.py"
        test_file.write_text("eval(input())\n", encoding="utf-8")

        cfg = VibeSecConfig()
        cfg.scanners.ast.enabled = True
        cfg.scanners.sast.enabled = False
        cfg.scanners.secrets.enabled = False
        cfg.scanners.sca.enabled = False

        result = await execute_security_scan(tmp_path, cfg, triage_enabled=False)
        assert len(result.suppressed_findings) == 0
        assert len(result.findings) >= 1

    @pytest.mark.asyncio
    async def test_orchestrator_strict_mode(self, tmp_path: Path):
        test_file = tmp_path / "app.py"
        test_file.write_text("eval(input())\n", encoding="utf-8")

        cfg = VibeSecConfig()
        cfg.scanners.ast.enabled = True
        cfg.scanners.sast.enabled = False
        cfg.scanners.secrets.enabled = False
        cfg.scanners.sca.enabled = False

        result = await execute_security_scan(tmp_path, cfg, strict=True)
        assert len(result.suppressed_findings) == 0
        assert len(result.findings) >= 1
        # In strict mode, none are suppressed


# ---------------------------------------------------------------------------
# 2. OASIS SARIF v2.1.0 Suppressions Tests
# ---------------------------------------------------------------------------

class TestSarifSuppressions:
    """Verifies OASIS SARIF v2.1.0 compliance for triaged suppressions."""

    def test_sarif_includes_suppressions_for_triaged_findings(self, tmp_path: Path):
        active_finding = RawFinding(
            engine="AstChecker",
            rule_id="VIBESEC-AST-001",
            title="Dynamic code execution via eval",
            severity=Severity.CRITICAL,
            file="app.py",
            line_number=10,
            extra={"triage_verdict": "CONFIRMED", "triage_score": 0.992},
        )
        suppressed_finding = RawFinding(
            engine="Semgrep",
            rule_id="python-sqli-string-concat",
            title="Possible SQL injection in query builder",
            severity=Severity.HIGH,
            file="db.py",
            line_number=25,
            extra={
                "triage_verdict": "SUPPRESSED",
                "triage_score": 0.045,
                "triage_reason": "Confidence of false-positive is 95.5% (threshold < 0.100)",
            },
        )

        result = SecurityScanResult(
            target_dir="/mock",
            scan_duration_seconds=0.45,
            engines_run=["AstChecker", "Semgrep"],
            findings=[active_finding],
            suppressed_findings=[suppressed_finding],
        )

        sarif = generate_sarif_log(result)
        assert sarif["version"] == "2.1.0"
        results = sarif["runs"][0]["results"]
        assert len(results) == 2

        # Active finding check
        active_entry = next(r for r in results if r["ruleId"] == "VIBESEC-AST-001")
        assert "suppressions" not in active_entry
        assert active_entry["properties"]["triage_verdict"] == "CONFIRMED"
        assert active_entry["properties"]["triage_score"] == 0.992

        # Suppressed finding check
        supp_entry = next(r for r in results if r["ruleId"] == "python-sqli-string-concat")
        assert "suppressions" in supp_entry
        assert len(supp_entry["suppressions"]) == 1
        supp = supp_entry["suppressions"][0]
        assert supp["kind"] == "external"
        assert supp["status"] == "accepted"
        assert "threshold < 0.100" in supp["justification"]
        assert supp["properties"]["triage_verdict"] == "SUPPRESSED"
        assert supp["properties"]["triage_score"] == 0.045

        # Rules dictionary check: both rules registered
        rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
        assert "VIBESEC-AST-001" in rule_ids
        assert "python-sqli-string-concat" in rule_ids

    def test_write_sarif_file(self, tmp_path: Path):
        finding = RawFinding(
            engine="AstChecker",
            rule_id="VIBESEC-AST-001",
            title="Eval finding",
            severity=Severity.HIGH,
            file="app.py",
            line_number=5,
        )
        result = SecurityScanResult(
            target_dir=str(tmp_path),
            findings=[finding],
        )
        out_file = tmp_path / "test.sarif"
        write_sarif_file(result, out_file)
        assert out_file.exists()
        assert out_file.stat().st_size > 0


# ---------------------------------------------------------------------------
# 3. Console Reporter Tests
# ---------------------------------------------------------------------------

class TestConsoleScorecard:
    """Verifies that rich console output renders summary and suppressed tables."""

    def test_console_report_shows_suppressed_breakdown(self):
        active = RawFinding(
            engine="AstChecker",
            rule_id="VIBESEC-AST-002",
            title="Command injection",
            severity=Severity.CRITICAL,
            file="app.py",
            line_number=12,
        )
        suppressed = RawFinding(
            engine="AstChecker",
            rule_id="VIBESEC-AST-004",
            title="Temp file creation",
            severity=Severity.MEDIUM,
            file="worker.py",
            line_number=88,
            extra={
                "triage_verdict": "SUPPRESSED",
                "triage_score": 0.12,
                "triage_reason": "Low exploitability score",
            },
        )

        result = SecurityScanResult(
            target_dir="/project",
            scan_duration_seconds=0.15,
            engines_run=["AstChecker"],
            findings=[active],
            suppressed_findings=[suppressed],
        )

        capture_console = Console(file=StringIO(), force_terminal=True, width=120)
        old_console = console_mod.console
        console_mod.console = capture_console
        try:
            render_console_report(result, Severity.HIGH, show_suppressed=True)
            raw_out = capture_console.file.getvalue()
            import re
            out = re.sub(r"\x1b\[[0-9;]*[a-zA-Z]", "", raw_out)
            assert "Active Findings: 1 (Raw: 2)" in out
            assert "AI Triage Suppressed (FP): 1" in out
            assert "Suppressed Findings (AI Noise Reduction - False Positives)" in out
            assert "worker.py:88" in out
            assert "0.1200" in out
        finally:
            console_mod.console = old_console

    def test_console_report_all_suppressed(self):
        suppressed = RawFinding(
            engine="AstChecker",
            rule_id="VIBESEC-AST-004",
            title="Temp file creation",
            severity=Severity.LOW,
            file="worker.py",
            line_number=88,
            extra={
                "triage_verdict": "SUPPRESSED",
                "triage_score": 0.05,
                "triage_reason": "FP",
            },
        )
        result = SecurityScanResult(
            target_dir="/project",
            scan_duration_seconds=0.10,
            engines_run=["AstChecker"],
            findings=[],
            suppressed_findings=[suppressed],
        )
        capture_console = Console(file=StringIO(), force_terminal=True, width=120)
        old_console = console_mod.console
        console_mod.console = capture_console
        try:
            render_console_report(result, Severity.HIGH, show_suppressed=True)
            raw_out = capture_console.file.getvalue()
            import re
            out = re.sub(r"\x1b\[[0-9;]*[a-zA-Z]", "", raw_out)
            assert "Zero active vulnerabilities!" in out
            assert "AI Triage Suppressed (FP): 1" in out
            assert "Scan passed:" in out
        finally:
            console_mod.console = old_console


# ---------------------------------------------------------------------------
# 4. CLI Flags Tests
# ---------------------------------------------------------------------------

class TestCliFlags:
    """Verifies that CLI flags are properly registered and handled."""

    def test_cli_scan_help_displays_triage_flags(self):
        import re
        result = runner.invoke(app, ["scan", "--help"])
        assert result.exit_code == 0
        clean_stdout = re.sub(r"\x1b\[[0-9;]*[a-zA-Z]", "", result.stdout)
        assert "--triage" in clean_stdout
        assert "--no-triage" in clean_stdout
        assert "--show-suppressed" in clean_stdout
        assert "--strict" in clean_stdout

    def test_cli_scan_no_triage_flag(self, tmp_path: Path):
        test_file = tmp_path / "main.py"
        test_file.write_text("print('clean')\n", encoding="utf-8")

        result = runner.invoke(app, ["scan", str(tmp_path), "--no-triage"])
        assert result.exit_code == 0
        assert "Clean scan!" in result.stdout

    def test_cli_scan_strict_flag(self, tmp_path: Path):
        test_file = tmp_path / "main.py"
        test_file.write_text("print('clean')\n", encoding="utf-8")

        result = runner.invoke(app, ["scan", str(tmp_path), "--strict"])
        assert result.exit_code == 0
        assert "Clean scan!" in result.stdout

    def test_cli_scan_show_suppressed_flag(self, tmp_path: Path):
        test_file = tmp_path / "main.py"
        test_file.write_text("print('clean')\n", encoding="utf-8")

        result = runner.invoke(app, ["scan", str(tmp_path), "--show-suppressed"])
        assert result.exit_code == 0
        assert "Clean scan!" in result.stdout
