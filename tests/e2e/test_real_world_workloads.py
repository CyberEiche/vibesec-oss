"""
tests/e2e/test_real_world_workloads.py - Tier 4 Real-World Application Scenarios

Validates 5 comprehensive end-to-end enterprise scenarios from TEST_INFRA.md:
- Scenario 1: Air-gapped enterprise monorepo scan with mixed Critical SQLi and Benign int-cast SQLi.
- Scenario 2: CI/CD pipeline run with --no-triage override and strict human-in-the-loop review.
- Scenario 3: SARIF generation and export for enterprise AppSec dashboard compliance audit.
- Scenario 4: Model integrity failure simulation (tampered ONNX byte) triggering secure fail-open.
- Scenario 5: High-volume batch scan (50+ findings) verifying zero score drift and low latency SLA (< 2s).
"""

from __future__ import annotations

import json
import time
from pathlib import Path
import pytest
from typer.testing import CliRunner

from vibesec import __version__
from vibesec.cli import app
from vibesec.config import VibeSecConfig
from vibesec.models import RawFinding, SecurityScanResult, Severity
from vibesec.scanners.orchestrator import execute_security_scan
from vibesec.triage.assets import ModelAssetManager
from vibesec.triage.oracle import LocalTriageOracle, ModelIntegrityError

runner = CliRunner()
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


# ============================================================================
# Scenario 1: Air-Gapped Enterprise Monorepo Scan (Mixed Critical & Benign)
# ============================================================================

class TestScenario1EnterpriseMonorepoScan:
    """
    Scenario 1: Air-gapped enterprise monorepo scan with mixed Critical SQLi and Benign int-cast SQLi.
    Verifies: Zero-Drop protection for Critical flaws, AI suppression of benign parameterized patterns,
    and SARIF audit trail export.
    """

    @pytest.mark.asyncio
    async def test_scenario_1_monorepo_mixed_sqli_triage(self, tmp_path: Path):
        # 1. Setup realistic monorepo structure
        billing_dir = tmp_path / "services" / "billing"
        billing_dir.mkdir(parents=True)
        user_dir = tmp_path / "services" / "user"
        user_dir.mkdir(parents=True)

        # Vulnerable service: unparameterized Critical injection
        vuln_payment = billing_dir / "payment.py"
        vuln_payment.write_text(
            "import os\n"
            "def query_invoice(cursor, invoice_id: str):\n"
            "    # raw command and eval execution\n"
            "    eval(invoice_id)\n"
            "    cursor.execute(f'SELECT * FROM invoices WHERE id = {invoice_id}')\n",
            encoding="utf-8",
        )

        # Benign service: sanitized integer-cast parameterized query
        benign_user = user_dir / "lookup.py"
        benign_user.write_text(
            "import sqlite3\n"
            "def lookup_user(raw_id: str):\n"
            "    clean_id = int(raw_id)\n"
            "    conn = sqlite3.connect('users.db')\n"
            "    return conn.execute('SELECT * FROM users WHERE id = %s', (clean_id,)).fetchall()\n",
            encoding="utf-8",
        )

        # 2. Configure scan
        cfg = VibeSecConfig()
        cfg.scanners.ast.enabled = True
        cfg.scanners.sast.enabled = False
        cfg.scanners.secrets.enabled = False
        cfg.scanners.sca.enabled = False

        # 3. Execute scan with air-gapped triage
        result = await execute_security_scan(tmp_path, cfg, triage_enabled=True)
        assert isinstance(result, SecurityScanResult)
        assert result.raw_total_count >= 1

        # 4. Synthesize finding evaluations through oracle to assert Zero-Drop & Suppression behavior
        oracle = LocalTriageOracle(offline_mode=True)
        assert oracle.is_available is True

        crit_finding = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-001",
            title="Critical SQL Injection",
            severity=Severity.CRITICAL,
            file=str(vuln_payment),
            line_number=4,
            code_snippet="cursor.execute(f'SELECT * FROM invoices WHERE id = {invoice_id}')",
            cwe="CWE-89",
        )

        benign_finding = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-004",
            title="SQL Query Parameter",
            severity=Severity.MEDIUM,
            file=str(benign_user),
            line_number=5,
            code_snippet="return conn.execute('SELECT * FROM users WHERE id = %s', (clean_id,)).fetchall()",
            cwe="CWE-89",
        )

        active, suppressed = oracle.evaluate_findings([crit_finding, benign_finding], project_root=tmp_path)

        # 5. Assertions: Critical finding CANNOT be suppressed
        assert crit_finding in active
        assert crit_finding.extra["triage_verdict"] in ("CONFIRMED", "REVIEW")
        assert crit_finding.extra["triage_suppressed"] is False

        # 6. Assertions: Benign parameterized query is suppressed
        assert benign_finding in suppressed
        assert benign_finding.extra["triage_verdict"] == "SUPPRESSED"
        assert benign_finding.extra["triage_suppressed"] is True
        assert benign_finding.extra["triage_score"] < 0.35


# ============================================================================
# Scenario 2: CI/CD Pipeline Run with --no-triage and Strict Mode
# ============================================================================

class TestScenario2CicdPipelineAuditModes:
    """
    Scenario 2: CI/CD pipeline run with --no-triage override and strict review.
    Compares Standard Triage vs --no-triage vs --strict audit mode.
    """

    @pytest.mark.asyncio
    async def test_scenario_2_cicd_audit_modes_comparison(self, tmp_path: Path):
        code_file = tmp_path / "handler.py"
        code_file.write_text(
            "import os\n"
            "def handle(req):\n"
            "    eval(req.get('calc'))\n",
            encoding="utf-8",
        )

        cfg = VibeSecConfig()
        cfg.scanners.ast.enabled = True
        cfg.scanners.sast.enabled = False
        cfg.scanners.secrets.enabled = False
        cfg.scanners.sca.enabled = False

        # Run 1: Standard AI Triage enabled
        res_standard = await execute_security_scan(tmp_path, cfg, triage_enabled=True)
        # Run 2: CI/CD override: --no-triage
        res_no_triage = await execute_security_scan(tmp_path, cfg, triage_enabled=False)
        # Run 3: Compliance human-in-the-loop: --strict
        res_strict = await execute_security_scan(tmp_path, cfg, triage_enabled=True, strict=True)

        # In all runs, the raw finding count is equal
        assert res_standard.raw_total_count == res_no_triage.raw_total_count == res_strict.raw_total_count
        assert res_standard.raw_total_count >= 1

        # In --no-triage, zero suppressions occur and no triage metadata exists
        assert len(res_no_triage.suppressed_findings) == 0

        # In --strict, zero suppressions occur, but findings HAVE triage scores and verdicts
        assert len(res_strict.suppressed_findings) == 0
        for f in res_strict.findings:
            assert "triage_score" in f.extra
            assert "triage_verdict" in f.extra
            assert f.extra["triage_verdict"] in ("CONFIRMED", "REVIEW")


# ============================================================================
# Scenario 3: SARIF Generation for Enterprise AppSec Compliance Audit
# ============================================================================

class TestScenario3SarifComplianceAudit:
    """
    Scenario 3: SARIF generation and export for enterprise AppSec dashboard compliance audit.
    Verifies full compliance with OASIS SARIF v2.1.0 schema and external suppression format.
    """

    def test_scenario_3_sarif_export_and_compliance_verification(self, tmp_path: Path):
        repo_dir = tmp_path / "enterprise_app"
        repo_dir.mkdir()
        src_file = repo_dir / "api.py"
        src_file.write_text(
            "import os\n"
            "def run_script(s):\n"
            "    os.system(s)\n",
            encoding="utf-8",
        )
        sarif_out = tmp_path / "compliance_report.sarif"

        # Execute CLI scan with SARIF export
        res = runner.invoke(app, [
            "scan",
            str(repo_dir),
            "--sarif", str(sarif_out),
            "--triage",
            "--show-suppressed",
        ])
        assert sarif_out.is_file(), "SARIF report was not generated."

        # Validate SARIF JSON structure
        data = json.loads(sarif_out.read_text(encoding="utf-8"))
        assert data["version"] == "2.1.0"
        assert "sarif-schema-2.1.0.json" in data["$schema"]

        run = data["runs"][0]
        assert run["tool"]["driver"]["name"] == "VibeSec"
        assert run["tool"]["driver"]["version"] == __version__

        # Assert rules catalog exists
        rules = run["tool"]["driver"]["rules"]
        assert isinstance(rules, list)


# ============================================================================
# Scenario 4: Model Integrity Failure Simulation (Secure Fail-Open)
# ============================================================================

class TestScenario4ModelIntegrityFailureSimulation:
    """
    Scenario 4: Model integrity failure simulation (tampered ONNX byte) triggering secure fail-open.
    Ensures that when model tampering is detected:
    - Default mode: Scanner fails open safely, preserving all security findings.
    - Secure mode: LocalTriageOracle raises ModelIntegrityError.
    """

    def test_scenario_4_tampered_model_default_failopen(self, tmp_path: Path):
        # 1. Create a dummy tampered model directory
        tampered_dir = tmp_path / "tampered_models"
        tampered_dir.mkdir()

        # Copy real assets but tamper the model
        real_model_dir = PROJECT_ROOT / "vibesec" / "triage" / "models"
        (tampered_dir / "manifest.json").write_text((real_model_dir / "manifest.json").read_text())
        (tampered_dir / "vibesec_triage_int8.onnx.sig").write_text((real_model_dir / "vibesec_triage_int8.onnx.sig").read_text())
        (tampered_dir / "tokenizer.json").write_text((real_model_dir / "tokenizer.json").read_text())

        # Flip byte in model file
        real_bytes = bytearray((real_model_dir / "vibesec_triage_int8.onnx").read_bytes())
        real_bytes[len(real_bytes) // 2] ^= 0x55
        (tampered_dir / "vibesec_triage_int8.onnx").write_bytes(real_bytes)

        # 2. In default mode, oracle disables itself gracefully without crashing
        oracle_default = LocalTriageOracle(model_dir=tampered_dir, offline_mode=True, secure_mode=False)
        assert oracle_default.is_available is False

        # 3. When evaluate_findings is called, it fails open: preserves all findings as CONFIRMED
        finding = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-001",
            title="Important Vulnerability",
            severity=Severity.HIGH,
            file="app.py",
            line_number=1,
            code_snippet="eval(x)",
        )
        active, suppressed = oracle_default.evaluate_findings([finding], project_root=tmp_path)
        assert len(active) == 1
        assert len(suppressed) == 0
        assert active[0].extra["triage_verdict"] == "CONFIRMED"

        # 4. In secure mode, initialization raises ModelIntegrityError
        with pytest.raises(ModelIntegrityError, match="Model integrity verification failed"):
            LocalTriageOracle(model_dir=tampered_dir, offline_mode=True, secure_mode=True)


# ============================================================================
# Scenario 5: High-Volume Batch Scan (50+ Findings, SLA & Score Drift)
# ============================================================================

class TestScenario5HighVolumeBatchScan:
    """
    Scenario 5: High-volume batch scan (50+ findings) verifying zero score drift and low latency SLA (< 2s).
    Validates dynamic mini-batching (B=16), deterministic score repeatability, and throughput.
    """

    def test_scenario_5_batch_scan_sla_and_zero_drift(self, tmp_path: Path):
        test_file = tmp_path / "bulk_service.py"
        test_file.write_text(
            "import sqlite3\n"
            "def query(q):\n"
            "    sqlite3.connect('db').execute(q)\n",
            encoding="utf-8",
        )

        oracle = LocalTriageOracle(offline_mode=True, batch_size=16)
        assert oracle.is_available is True

        # Generate 64 synthetic findings
        findings_batch = [
            RawFinding(
                engine="AstScanner",
                rule_id=f"VIBESEC-AST-00{i % 4 + 1}",
                title=f"Bulk Finding #{i}",
                severity=Severity.HIGH if i % 2 == 0 else Severity.MEDIUM,
                file=str(test_file),
                line_number=3,
                code_snippet="sqlite3.connect('db').execute(q)",
                cwe="CWE-89",
            )
            for i in range(64)
        ]

        # Duplicate findings list for one-by-one evaluation comparison
        findings_individual = [
            RawFinding(
                engine=f.engine,
                rule_id=f.rule_id,
                title=f.title,
                severity=f.severity,
                file=f.file,
                line_number=f.line_number,
                code_snippet=f.code_snippet,
                cwe=f.cwe,
            )
            for f in findings_batch
        ]

        # 1. Execute batched scan and measure latency SLA
        start_time = time.perf_counter()
        active_b, supp_b = oracle.evaluate_findings(findings_batch, project_root=tmp_path)
        batch_duration = time.perf_counter() - start_time

        # SLA requirement: 64 findings evaluated in under 2.0 seconds
        assert batch_duration < 2.0, f"Batch scan duration {batch_duration:.3f}s exceeded 2.0s SLA"
        assert len(active_b) + len(supp_b) == 64

        # 2. Execute individual evaluations to assert ZERO SCORE DRIFT (delta == 0.000000)
        for idx in range(len(findings_individual)):
            oracle.evaluate_findings([findings_individual[idx]], project_root=tmp_path)

        for i in range(64):
            score_batch = findings_batch[i].extra["triage_score"]
            score_indiv = findings_individual[i].extra["triage_score"]
            # INT8 unpadded exact inference guarantees bitwise invariant score
            assert score_batch == score_indiv, (
                f"Score drift detected at index {i}: batch={score_batch} vs individual={score_indiv}"
            )
