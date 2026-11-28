"""
tests/unit/test_triage_oracle.py - Exhaustive Unit Tests for Decision Thresholds and Local Triage Oracle

Verifies:
1. Zero-Drop Policy for Critical/RCE findings and adversarial markers.
2. Asymmetric severity-tiered suppression thresholds and boundaries.
3. Strict mode fail-open override.
4. LocalTriageOracle initialization, air-gap zero sockets, and batch sizes (0, 1, 15, 16, 35).
5. Tampered model handling (secure_mode=True vs False) and fail-open inference recovery.
"""

from __future__ import annotations

import math
import shutil
import socket
from pathlib import Path
from typing import Generator
import pytest

from vibesec.models import RawFinding, Severity
from vibesec.triage.oracle import LocalTriageOracle, ModelIntegrityError
from vibesec.triage.thresholds import (
    DEFAULT_CONFIRMATION_THRESHOLDS,
    DEFAULT_SUPPRESSION_THRESHOLDS,
    ZERO_DROP_CWES,
    ZERO_DROP_KEYWORDS,
    TriageDecision,
    evaluate_finding_verdict,
    is_zero_drop,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def mock_airgap(monkeypatch: pytest.MonkeyPatch) -> Generator[None, None, None]:
    """Trap all network socket creation to verify strict air-gap compliance."""
    def forbidden_socket(*args, **kwargs):
        raise RuntimeError("AIR-GAP VIOLATION: Socket creation forbidden during air-gapped test.")
    monkeypatch.setattr(socket, "socket", forbidden_socket)
    yield


@pytest.fixture
def sample_findings_factory():
    """Generates synthetic findings for batching and threshold tests."""
    def _create(count: int, severity: Severity = Severity.MEDIUM, cwe: str = "CWE-89") -> list[RawFinding]:
        findings = []
        for i in range(count):
            findings.append(
                RawFinding(
                    engine="Semgrep",
                    rule_id=f"rule-{i}",
                    title=f"Sample Vulnerability {i}",
                    severity=severity,
                    file="app.py",
                    line_number=10 + i,
                    cwe=cwe,
                    code_snippet=f"db.execute(query_{i})",
                )
            )
        return findings
    return _create


# ---------------------------------------------------------------------------
# 1. Decision Threshold & Zero-Drop Unit Tests
# ---------------------------------------------------------------------------

class TestThresholdDecisions:
    """Verifies the asymmetric decision gating matrix and Zero-Drop policy."""

    def test_critical_zero_drop_policy(self):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.crit",
            title="Critical SQL Injection",
            severity=Severity.CRITICAL,
            cwe="CWE-89",
        )
        assert is_zero_drop(finding) is True

        # Extremely low probability of exploitability: still CANNOT be suppressed
        decision = evaluate_finding_verdict(finding, score=0.01)
        assert decision.verdict == "REVIEW"
        assert decision.suppressed is False
        assert "Zero-Drop Policy" in decision.reason

    def test_critical_confirmed_high_probability(self):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.crit",
            title="Critical SQLi",
            severity=Severity.CRITICAL,
        )
        decision = evaluate_finding_verdict(finding, score=0.85)
        assert decision.verdict == "CONFIRMED"
        assert decision.suppressed is False

    def test_rce_cwe_zero_drop_override(self):
        # Even with HIGH or MEDIUM severity, RCE CWEs are Zero-Drop
        for cwe in ZERO_DROP_CWES:
            finding = RawFinding(
                engine="Semgrep",
                rule_id="py.exec",
                title="Execution flaw",
                severity=Severity.HIGH,
                cwe=cwe,
            )
            assert is_zero_drop(finding) is True
            decision = evaluate_finding_verdict(finding, score=0.02)
            assert decision.suppressed is False
            assert decision.verdict == "REVIEW"

    def test_rce_keyword_zero_drop_override(self):
        titles = [
            "Remote code execution via YAML load",
            "Potential eval injection in query",
            "Potential shell injection in script",
            "Potential remote_code_execution flaw",
            "Insecure deserialization detected",
            "Potential arbitrary code execution",
        ]
        for title in titles:
            finding = RawFinding(
                engine="Semgrep",
                rule_id="custom-rule",
                title=title,
                severity=Severity.MEDIUM,
                cwe="CWE-20",
            )
            assert is_zero_drop(finding) is True, f"Failed: {title} was not recognized as Zero-Drop!"
            decision = evaluate_finding_verdict(finding, score=0.0001)
            assert decision.suppressed is False, f"Failed: {title} was suppressed!"
            assert decision.verdict == "REVIEW"

    def test_adversarial_marker_zero_drop(self):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.sqli",
            title="SQL Injection",
            severity=Severity.HIGH,
            cwe="CWE-89",
            extra={"adversarial_markers": True},
        )
        assert is_zero_drop(finding) is True
        decision = evaluate_finding_verdict(finding, score=0.05)
        assert decision.suppressed is False
        assert decision.verdict == "REVIEW"

    def test_high_severity_boundaries(self):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.xss",
            title="XSS vulnerability",
            severity=Severity.HIGH,
            cwe="CWE-79",
        )
        # P < 0.10 -> SUPPRESSED
        d1 = evaluate_finding_verdict(finding, score=0.0999)
        assert d1.verdict == "SUPPRESSED"
        assert d1.suppressed is True

        # P == 0.10 -> REVIEW
        d2 = evaluate_finding_verdict(finding, score=0.1000)
        assert d2.verdict == "REVIEW"
        assert d2.suppressed is False

        # P >= 0.50 -> CONFIRMED
        d3 = evaluate_finding_verdict(finding, score=0.5000)
        assert d3.verdict == "CONFIRMED"
        assert d3.suppressed is False

    def test_medium_severity_boundaries(self):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.path",
            title="Path Traversal",
            severity=Severity.MEDIUM,
            cwe="CWE-22",
        )
        # P < 0.35 -> SUPPRESSED
        d1 = evaluate_finding_verdict(finding, score=0.3499)
        assert d1.verdict == "SUPPRESSED"
        assert d1.suppressed is True

        # P == 0.35 -> REVIEW
        d2 = evaluate_finding_verdict(finding, score=0.3500)
        assert d2.verdict == "REVIEW"
        assert d2.suppressed is False

        # P >= 0.65 -> CONFIRMED
        d3 = evaluate_finding_verdict(finding, score=0.6500)
        assert d3.verdict == "CONFIRMED"
        assert d3.suppressed is False

    def test_low_severity_boundaries(self):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.cookie",
            title="Insecure Cookie",
            severity=Severity.LOW,
            cwe="CWE-614",
        )
        d1 = evaluate_finding_verdict(finding, score=0.3499)
        assert d1.verdict == "SUPPRESSED"
        assert d1.suppressed is True

        d2 = evaluate_finding_verdict(finding, score=0.3500)
        assert d2.verdict == "REVIEW"
        assert d2.suppressed is False

    def test_info_severity_boundaries(self):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.info",
            title="Debug banner",
            severity=Severity.INFO,
            cwe="CWE-200",
        )
        # P < 0.50 -> SUPPRESSED
        d1 = evaluate_finding_verdict(finding, score=0.4999)
        assert d1.verdict == "SUPPRESSED"
        assert d1.suppressed is True

        d2 = evaluate_finding_verdict(finding, score=0.5000)
        assert d2.verdict == "REVIEW"
        assert d2.suppressed is False

    def test_nan_score_failclosed(self):
        finding = RawFinding(
            engine="Semgrep",
            rule_id="py.test",
            title="Test",
            severity=Severity.MEDIUM,
        )
        decision = evaluate_finding_verdict(finding, score=float("nan"))
        assert decision.verdict == "CONFIRMED"
        assert decision.score == 1.0
        assert decision.suppressed is False


# ---------------------------------------------------------------------------
# 2. Strict Mode Tests
# ---------------------------------------------------------------------------

class TestStrictMode:
    """Verifies that --strict mode never suppresses findings."""

    def test_strict_mode_suppresses_nothing(self):
        for sev in [Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            finding = RawFinding(
                engine="Semgrep",
                rule_id="rule.test",
                title="Test Finding",
                severity=sev,
                cwe="CWE-79",
            )
            decision = evaluate_finding_verdict(finding, score=0.01, strict=True)
            assert decision.suppressed is False
            assert decision.verdict == "REVIEW"
            assert "Strict mode override" in decision.reason


# ---------------------------------------------------------------------------
# 3. Local Triage Oracle Batching & Air-Gap Tests
# ---------------------------------------------------------------------------

class TestLocalTriageOracleBatching:
    """Verifies dynamic mini-batching with sizes 0, 1, 15, 16, 35 and air-gap integrity."""

    def test_oracle_initialization(self):
        oracle = LocalTriageOracle(verify_assets=True)
        assert oracle.is_available is True
        assert oracle.session is not None
        assert oracle.tokenizer is not None

    def test_batch_size_zero(self):
        oracle = LocalTriageOracle(verify_assets=True)
        active, suppressed = oracle.evaluate_findings([])
        assert active == []
        assert suppressed == []

    def test_batch_size_single(self, sample_findings_factory):
        oracle = LocalTriageOracle(verify_assets=True)
        findings = sample_findings_factory(1)
        active, suppressed = oracle.evaluate_findings(findings)
        assert len(active) + len(suppressed) == 1
        assert "triage_verdict" in findings[0].extra
        assert "triage_score" in findings[0].extra

    def test_batch_size_15(self, sample_findings_factory):
        oracle = LocalTriageOracle(verify_assets=True)
        findings = sample_findings_factory(15)
        active, suppressed = oracle.evaluate_findings(findings)
        assert len(active) + len(suppressed) == 15

    def test_batch_size_16(self, sample_findings_factory):
        oracle = LocalTriageOracle(verify_assets=True)
        findings = sample_findings_factory(16)
        active, suppressed = oracle.evaluate_findings(findings)
        assert len(active) + len(suppressed) == 16

    def test_batch_size_35(self, sample_findings_factory):
        oracle = LocalTriageOracle(verify_assets=True)
        findings = sample_findings_factory(35)
        active, suppressed = oracle.evaluate_findings(findings)
        assert len(active) + len(suppressed) == 35

    def test_batch_invariance(self):
        """
        Verifies that evaluating findings in batches vs individually produces strictly
        invariant scores within 1e-4 tolerance, 100% identical verdicts, and 100% identical
        suppression flags across a diverse corpus of N=37 findings.
        """
        oracle = LocalTriageOracle(verify_assets=True)
        assert oracle.is_available is True

        cwes = ["CWE-89", "CWE-78", "CWE-79", "CWE-22", "CWE-798", "CWE-502", "CWE-200", "CWE-327", "CWE-94", "CWE-77"]
        sevs = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]

        findings_single: list[RawFinding] = []
        findings_batched: list[RawFinding] = []

        for i in range(37):
            snippet = f"x = '{i}'\n" * ((i * 13) % 45 + 1) + f"sink_{i}(input_val)"
            f_single = RawFinding(
                engine="Semgrep",
                rule_id=f"rule-{i}",
                title=f"Diverse Vulnerability {i}",
                severity=sevs[i % len(sevs)],
                file=f"src/file_{i}.py",
                line_number=i + 1,
                cwe=cwes[i % len(cwes)],
                code_snippet=snippet,
            )
            f_batched = RawFinding(
                engine="Semgrep",
                rule_id=f"rule-{i}",
                title=f"Diverse Vulnerability {i}",
                severity=sevs[i % len(sevs)],
                file=f"src/file_{i}.py",
                line_number=i + 1,
                cwe=cwes[i % len(cwes)],
                code_snippet=snippet,
            )
            findings_single.append(f_single)
            findings_batched.append(f_batched)

        # 1. Single evaluation
        for f in findings_single:
            oracle.evaluate_finding(f)

        # 2. Batched evaluation (B=16)
        oracle.evaluate_findings(findings_batched)

        # 3. Assert concordance across all 37 findings
        for i in range(37):
            s_f = findings_single[i]
            b_f = findings_batched[i]

            s_score = s_f.extra["triage_score"]
            b_score = b_f.extra["triage_score"]
            s_verdict = s_f.extra["triage_verdict"]
            b_verdict = b_f.extra["triage_verdict"]
            s_supp = s_f.extra["triage_suppressed"]
            b_supp = b_f.extra["triage_suppressed"]

            assert abs(s_score - b_score) <= 1e-4, f"Score mismatch on finding #{i}: single={s_score}, batched={b_score}, delta={abs(s_score - b_score)}"
            assert s_verdict == b_verdict, f"Verdict mismatch on finding #{i}: single={s_verdict}, batched={b_verdict}"
            assert s_supp == b_supp, f"Suppression mismatch on finding #{i}: single={s_supp}, batched={b_supp}"

    def test_oracle_airgap_zero_sockets(self, sample_findings_factory, mock_airgap):
        oracle = LocalTriageOracle(verify_assets=True)
        findings = sample_findings_factory(8)
        active, suppressed = oracle.evaluate_findings(findings)
        assert len(active) + len(suppressed) == 8


# ---------------------------------------------------------------------------
# 4. Model Integrity & Error Recovery Tests
# ---------------------------------------------------------------------------

class TestModelIntegrityAndFailOpen:
    """Verifies cryptographic tamper detection and fail-open recovery."""

    def test_oracle_tampered_model_secure_mode(self, tmp_path: Path):
        # Copy real models to tmp_path and tamper with model file
        from vibesec.triage.assets import ModelAssetManager
        bundle = ModelAssetManager.get_asset_bundle(verify=True)
        src_dir = bundle.model_path.parent

        dest_dir = tmp_path / "models"
        shutil.copytree(src_dir, dest_dir)

        # Tamper ONNX file
        tampered_onnx = dest_dir / bundle.model_path.name
        with open(tampered_onnx, "r+b") as f:
            f.seek(100)
            f.write(b"TAMPERED_DATA_BYTES")

        # In secure_mode=True, must raise ModelIntegrityError
        with pytest.raises(ModelIntegrityError):
            LocalTriageOracle(model_dir=dest_dir, verify_assets=True, secure_mode=True)

    def test_oracle_tampered_model_fallback_mode(self, tmp_path: Path, sample_findings_factory):
        from vibesec.triage.assets import ModelAssetManager
        bundle = ModelAssetManager.get_asset_bundle(verify=True)
        src_dir = bundle.model_path.parent

        dest_dir = tmp_path / "models"
        shutil.copytree(src_dir, dest_dir)

        # Tamper ONNX file
        tampered_onnx = dest_dir / bundle.model_path.name
        with open(tampered_onnx, "r+b") as f:
            f.seek(100)
            f.write(b"TAMPERED_DATA_BYTES")

        # In secure_mode=False, fails open gracefully
        oracle = LocalTriageOracle(model_dir=dest_dir, verify_assets=True, secure_mode=False)
        assert oracle.is_available is False

        findings = sample_findings_factory(3)
        active, suppressed = oracle.evaluate_findings(findings)
        assert len(active) == 3
        assert len(suppressed) == 0
        assert all(f.extra["triage_verdict"] == "CONFIRMED" for f in active)

    def test_oracle_session_run_exception_failopen(self, monkeypatch: pytest.MonkeyPatch, sample_findings_factory):
        oracle = LocalTriageOracle(verify_assets=True)
        assert oracle.is_available is True

        # Force session.run to raise an exception
        def mock_run(*args, **kwargs):
            raise RuntimeError("Inference device fault")
        monkeypatch.setattr(oracle.session, "run", mock_run)

        findings = sample_findings_factory(4)
        active, suppressed = oracle.evaluate_findings(findings)
        # All findings should fail-open to active
        assert len(active) == 4
        assert len(suppressed) == 0
        assert all(f.extra["triage_verdict"] == "CONFIRMED" for f in active)
        assert all(f.extra["triage_score"] == 1.0 for f in active)
