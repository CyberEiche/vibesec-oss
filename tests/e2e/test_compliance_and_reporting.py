"""
tests/e2e/test_compliance_and_reporting.py - Compliance, Auditing, Cryptography & SARIF Suite

Tier 1 & Tier 2 Verification:
- Feature 1: Research & Flaw Audit documentation & remediations.
- Feature 2: DACH/EU compliance (EU AI Act, GDPR, NIS2, BSI IT-Grundschutz) & STRIDE threat model.
- Feature 9: OASIS SARIF v2.1.0 suppression reporting & audit trail.
- Feature 10: Ed25519 cryptographic signatures & SHA-256 verification.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
import pytest
from typer.testing import CliRunner

from vibesec import __version__
from vibesec.cli import app
from vibesec.models import RawFinding, SecurityScanResult, Severity
from vibesec.reporters.sarif import generate_sarif_log, write_sarif_file
from vibesec.triage.assets import ModelAssetManager
from vibesec.triage.crypto import (
    CYBEREICHE_PUBLIC_KEY_HEX,
    EMPTY_STRING_SHA256,
    AssetIntegrityError,
    DigestMismatchError,
    EmptyHashError,
    MalformedAssetError,
    SignatureVerificationError,
    compute_sha256,
    compute_sha256_bytes,
    generate_keypair,
    sign_digest,
    sign_file,
    verify_signature,
)

runner = CliRunner()
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


# ============================================================================
# Tier 1 & 2 - Feature 1: Research & Flaw Audit Documentation
# ============================================================================

class TestFeature1ResearchAndAuditDoc:
    """Tier 1 & Tier 2: Validates audit document content, remediations, and structure."""

    @property
    def audit_doc_path(self) -> Path:
        return PROJECT_ROOT / "docs" / "VIBESEC_NOISE_REDUCTION_AUDIT_AND_REMEDIATION.md"

    def test_f1_t1_audit_doc_exists_and_substantial(self):
        """F1-T1-1: Audit doc exists and contains comprehensive in-depth analysis."""
        assert self.audit_doc_path.is_file(), f"Missing audit document at {self.audit_doc_path}"
        text = self.audit_doc_path.read_text(encoding="utf-8")
        assert len(text) > 30000, f"Audit doc too short ({len(text)} chars)"

    def test_f1_t1_audit_doc_covers_industry_benchmarks(self):
        """F1-T1-2: Audit doc benchmarks against Juliet, DiverseVul, Big-Vul, and OWASP."""
        text = self.audit_doc_path.read_text(encoding="utf-8")
        for benchmark in ["Juliet", "DiverseVul", "Big-Vul", "OWASP Benchmark"]:
            assert benchmark.lower() in text.lower(), f"Missing benchmark reference: {benchmark}"

    def test_f1_t1_audit_doc_details_flaws_and_remediations(self):
        """F1-T1-3: Audit doc covers identified flaws and concrete architectural remediations."""
        text = self.audit_doc_path.read_text(encoding="utf-8")
        assert "Flaw 1" in text or "Flaw 1:" in text
        assert "Zero-Drop Policy" in text
        assert "Asymmetric" in text
        assert "INT8" in text

    def test_f1_t1_audit_doc_contains_mathematical_proofs(self):
        """F1-T1-4: Audit doc contains mathematical justification for asymmetric threshold gating."""
        text = self.audit_doc_path.read_text(encoding="utf-8")
        assert "Bayes" in text or "P(Exploitable" in text or "threshold" in text
        assert "0.10" in text  # High threshold
        assert "0.35" in text  # Medium threshold

    def test_f1_t1_audit_doc_zero_drop_guarantees(self):
        """F1-T1-5: Audit doc mandates Zero-Drop for Critical and RCE findings."""
        text = self.audit_doc_path.read_text(encoding="utf-8")
        assert "Zero-Drop Policy" in text
        assert "CRITICAL" in text
        assert "RCE" in text

    # Tier 2 Boundaries
    def test_f1_t2_audit_doc_structural_sections(self):
        """F1-T2-1: Audit doc has all required architectural structural sections."""
        text = self.audit_doc_path.read_text(encoding="utf-8")
        required_headers = [
            "Executive Summary",
            "State-of-the-Art Industry Standards",
            "Exhaustive Technical Audit",
            "Concrete Remediation Architecture",
            "Implementation Roadmap",
        ]
        for header in required_headers:
            assert header.lower() in text.lower(), f"Missing section header: {header}"

    def test_f1_t2_audit_doc_flaw_analysis(self):
        """F1-T2-2: Audit doc provides numbered flaw breakdowns from Flaw 1 through Flaw 8."""
        text = self.audit_doc_path.read_text(encoding="utf-8")
        for flaw_num in range(1, 9):
            assert f"Flaw {flaw_num}" in text, f"Missing Flaw {flaw_num} in audit doc"

    def test_f1_t2_audit_doc_code_snippets_valid(self):
        """F1-T2-3: Audit doc contains structured Python code blocks."""
        text = self.audit_doc_path.read_text(encoding="utf-8")
        assert "```python" in text
        assert "```json" in text or "```" in text

    def test_f1_t2_audit_doc_no_unresolved_todos(self):
        """F1-T2-4: Audit doc has no remaining placeholder or TODO strings."""
        text = self.audit_doc_path.read_text(encoding="utf-8")
        assert "TODO" not in text
        assert "FIXME" not in text
        assert "TBD" not in text

    def test_f1_t2_audit_doc_cross_references(self):
        """F1-T2-5: Audit doc cross-references compliance framework."""
        text = self.audit_doc_path.read_text(encoding="utf-8")
        assert "EU AI Act" in text
        assert "BSI" in text or "Grundschutz" in text


# ============================================================================
# Tier 1 & 2 - Feature 2: DACH/EU Compliance & Threat Model
# ============================================================================

class TestFeature2DachEuComplianceAndThreatModel:
    """Tier 1 & Tier 2: Validates DACH/EU compliance docs and STRIDE threat matrix."""

    @property
    def compliance_doc_path(self) -> Path:
        return PROJECT_ROOT / "docs" / "DACH_EU_COMPLIANCE_AND_THREAT_MODEL.md"

    def test_f2_t1_compliance_doc_exists_and_substantial(self):
        """F2-T1-1: Compliance doc exists and is comprehensive (>30,000 characters)."""
        assert self.compliance_doc_path.is_file(), f"Missing compliance doc at {self.compliance_doc_path}"
        text = self.compliance_doc_path.read_text(encoding="utf-8")
        assert len(text) > 30000, f"Compliance doc too short ({len(text)} chars)"

    def test_f2_t1_eu_ai_act_articles_covered(self):
        """F2-T1-2: Compliance doc covers EU AI Act Articles 9 through 15."""
        text = self.compliance_doc_path.read_text(encoding="utf-8")
        for art in ["Article 9", "Article 10", "Article 11", "Article 12", "Article 13", "Article 14", "Article 15"]:
            assert art in text, f"Missing EU AI Act {art}"

    def test_f2_t1_gdpr_and_bsi_grundschutz_covered(self):
        """F2-T1-3: Compliance doc covers GDPR (Art 5, 25, 32) and BSI IT-Grundschutz."""
        text = self.compliance_doc_path.read_text(encoding="utf-8")
        assert "Article 5" in text
        assert "Article 25" in text
        assert "Article 32" in text
        assert "BSI" in text or "IT-Grundschutz" in text
        assert "CON.2" in text or "APP.6" in text

    def test_f2_t1_nis2_and_cryptographic_supply_chain(self):
        """F2-T1-4: Compliance doc covers NIS2 Directive Articles 21 & 23 and supply chain."""
        text = self.compliance_doc_path.read_text(encoding="utf-8")
        assert "NIS2" in text
        assert "Article 21" in text
        assert "Ed25519" in text or "SHA-256" in text

    def test_f2_t1_stride_threat_matrix_complete(self):
        """F2-T1-5: STRIDE threat model covers all six categories."""
        text = self.compliance_doc_path.read_text(encoding="utf-8")
        for category in [
            "Spoofing",
            "Tampering",
            "Repudiation",
            "Information Disclosure",
            "Denial of Service",
            "Elevation of Privilege",
        ]:
            assert category in text, f"Missing STRIDE category: {category}"

    # Tier 2 Boundaries
    def test_f2_t2_airgap_architecture_specification(self):
        """F2-T2-1: Compliance doc explicitly defines the air-gapped zero-telemetry architecture."""
        text = self.compliance_doc_path.read_text(encoding="utf-8")
        assert "Air-Gap" in text or "air-gapped" in text
        assert "Zero-Telemetry" in text or "zero telemetry" in text

    def test_f2_t2_data_sovereignty_principles(self):
        """F2-T2-2: Compliance doc details data sovereignty and local inference guarantees."""
        text = self.compliance_doc_path.read_text(encoding="utf-8")
        assert "Data Sovereignty" in text or "sovereignty" in text
        assert "local" in text.lower()

    def test_f2_t2_adversarial_evasion_mitigations(self):
        """F2-T2-3: Compliance doc analyzes prompt injection and deceptive comments."""
        text = self.compliance_doc_path.read_text(encoding="utf-8")
        assert "Prompt Injection" in text or "adversarial" in text
        assert "deceptive" in text.lower() or "evasion" in text.lower()

    def test_f2_t2_fail_open_guarantee_documented(self):
        """F2-T2-4: Fail-open guarantee in case of model tampering is documented."""
        text = self.compliance_doc_path.read_text(encoding="utf-8")
        assert "Fail-Open" in text or "fail open" in text or "fail-closed" in text

    def test_f2_t2_no_unresolved_todos_compliance(self):
        """F2-T2-5: Compliance doc has no placeholder strings."""
        text = self.compliance_doc_path.read_text(encoding="utf-8")
        assert "TODO" not in text
        assert "FIXME" not in text


# ============================================================================
# Tier 1 & 2 - Feature 9: SARIF v2.1.0 Suppression Reporting
# ============================================================================

class TestFeature9SarifSuppressionReporting:
    """Tier 1 & Tier 2: Validates OASIS SARIF v2.1.0 suppression format and export."""

    def test_f9_t1_sarif_v210_schema_compliance(self):
        """F9-T1-1: Generates valid SARIF v2.1.0 root structure."""
        result = SecurityScanResult(target_dir="/test", findings=[])
        sarif = generate_sarif_log(result)
        assert sarif["version"] == "2.1.0"
        assert "sarif-schema-2.1.0.json" in sarif["$schema"]
        assert len(sarif["runs"]) == 1
        driver = sarif["runs"][0]["tool"]["driver"]
        assert driver["name"] == "VibeSec"
        assert driver["version"] == __version__

    def test_f9_t1_sarif_suppressed_finding_suppressions_array(self):
        """F9-T1-2: Suppressed findings have OASIS-compliant suppressions array."""
        suppressed_finding = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-002",
            title="Command Injection (False Positive)",
            severity=Severity.MEDIUM,
            file="services/exec.py",
            line_number=14,
            extra={
                "triage_verdict": "SUPPRESSED",
                "triage_score": 0.05,
                "triage_reason": "Suppressed: P(Exploitable)=0.0500 < threshold 0.35 for MEDIUM (95.0% FP confidence).",
                "triage_suppressed": True,
            },
        )
        result = SecurityScanResult(
            target_dir="/test",
            findings=[],
            suppressed_findings=[suppressed_finding],
        )

        sarif = generate_sarif_log(result)
        results = sarif["runs"][0]["results"]
        assert len(results) == 1
        res = results[0]
        assert "suppressions" in res
        assert len(res["suppressions"]) == 1
        supp = res["suppressions"][0]
        assert supp["kind"] == "external"
        assert supp["status"] == "accepted"
        assert "Suppressed:" in supp["justification"]
        assert supp["properties"]["triage_verdict"] == "SUPPRESSED"
        assert supp["properties"]["triage_score"] == 0.05

    def test_f9_t1_sarif_active_finding_no_suppressions(self):
        """F9-T1-3: Active findings do not have suppressions object."""
        active_finding = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-001",
            title="Critical SQL Injection",
            severity=Severity.CRITICAL,
            file="api/db.py",
            line_number=22,
            extra={
                "triage_verdict": "CONFIRMED",
                "triage_score": 0.98,
                "triage_reason": "Confirmed: P(Exploitable)=0.9800 >= 0.40 for CRITICAL finding.",
                "triage_suppressed": False,
            },
        )
        result = SecurityScanResult(target_dir="/test", findings=[active_finding])
        sarif = generate_sarif_log(result)
        results = sarif["runs"][0]["results"]
        assert len(results) == 1
        assert "suppressions" not in results[0]

    def test_f9_t1_sarif_driver_rules_catalog_populated(self):
        """F9-T1-4: Tool driver rules catalog includes metadata for all reported findings."""
        finding = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-001",
            title="Insecure Code Execution",
            severity=Severity.HIGH,
            cwe="CWE-94",
            description="Arbitrary code execution via eval/exec.",
        )
        result = SecurityScanResult(target_dir="/test", findings=[finding])
        sarif = generate_sarif_log(result)
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) == 1
        rule = rules[0]
        assert rule["id"] == "VIBESEC-AST-001"
        assert rule["defaultConfiguration"]["level"] == "error"
        assert "https://cwe.mitre.org/data/definitions/94.html" in rule["helpUri"]

    def test_f9_t1_write_sarif_file_valid_json(self, tmp_path: Path):
        """F9-T1-5: write_sarif_file writes parseable, schema-compliant JSON file."""
        out_file = tmp_path / "report.sarif"
        result = SecurityScanResult(target_dir=str(tmp_path), findings=[])
        write_sarif_file(result, out_file)
        assert out_file.is_file()
        data = json.loads(out_file.read_text(encoding="utf-8"))
        assert data["version"] == "2.1.0"
        assert "runs" in data

    # Tier 2 Boundaries
    def test_f9_t2_sarif_empty_scan_clean(self):
        """F9-T2-1: Empty scan result produces valid SARIF with empty results array."""
        result = SecurityScanResult(target_dir="/clean", findings=[], suppressed_findings=[])
        sarif = generate_sarif_log(result)
        assert sarif["runs"][0]["results"] == []
        assert sarif["runs"][0]["tool"]["driver"]["rules"] == []

    def test_f9_t2_sarif_all_findings_suppressed(self):
        """F9-T2-2: Scan where all findings are suppressed generates SARIF with suppressions for each."""
        f1 = RawFinding(
            engine="AstScanner",
            rule_id="R1",
            title="F1",
            severity=Severity.LOW,
            extra={"triage_verdict": "SUPPRESSED", "triage_score": 0.02, "triage_suppressed": True},
        )
        f2 = RawFinding(
            engine="AstScanner",
            rule_id="R2",
            title="F2",
            severity=Severity.INFO,
            extra={"triage_verdict": "SUPPRESSED", "triage_score": 0.10, "triage_suppressed": True},
        )
        result = SecurityScanResult(target_dir="/test", findings=[], suppressed_findings=[f1, f2])
        sarif = generate_sarif_log(result)
        results = sarif["runs"][0]["results"]
        assert len(results) == 2
        for r in results:
            assert "suppressions" in r

    def test_f9_t2_sarif_missing_location_and_line_fields(self):
        """F9-T2-3: Finding with missing file and line number generates SARIF without failing."""
        f = RawFinding(
            engine="AstScanner",
            rule_id="R-NOLOC",
            title="No location finding",
            severity=Severity.HIGH,
            file="",
            line_number=0,
        )
        result = SecurityScanResult(target_dir="/test", findings=[f])
        sarif = generate_sarif_log(result)
        res = sarif["runs"][0]["results"][0]
        assert res["ruleId"] == "R-NOLOC"
        assert "locations" not in res

    def test_f9_t2_sarif_score_precision_rounded(self):
        """F9-T2-4: Triage score in suppression properties preserves float precision."""
        f = RawFinding(
            engine="AstScanner",
            rule_id="R-PREC",
            title="Precision test",
            severity=Severity.MEDIUM,
            extra={"triage_verdict": "SUPPRESSED", "triage_score": 0.1234567, "triage_suppressed": True},
        )
        result = SecurityScanResult(target_dir="/test", findings=[], suppressed_findings=[f])
        sarif = generate_sarif_log(result)
        supp = sarif["runs"][0]["results"][0]["suppressions"][0]
        assert supp["properties"]["triage_score"] == pytest.approx(0.1234567, 1e-5)

    def test_f9_t2_cli_sarif_export_flag(self, tmp_path: Path):
        """F9-T2-5: CLI scan --sarif outputs report directly to designated path."""
        code_file = tmp_path / "main.py"
        code_file.write_text("print('clean')\n", encoding="utf-8")
        sarif_out = tmp_path / "cli_output.sarif"

        res = runner.invoke(app, ["scan", str(tmp_path), "--sarif", str(sarif_out)])
        assert res.exit_code == 0
        assert sarif_out.is_file()
        data = json.loads(sarif_out.read_text(encoding="utf-8"))
        assert data["version"] == "2.1.0"


# ============================================================================
# Tier 1 & 2 - Feature 10: Ed25519 Cryptographic Signatures & SHA-256 Verification
# ============================================================================

class TestFeature10CryptographicVerification:
    """Tier 1 & Tier 2: Validates Ed25519 signatures, SHA-256 manifests, and tamper defense."""

    @property
    def model_dir(self) -> Path:
        return PROJECT_ROOT / "vibesec" / "triage" / "models"

    def test_f10_t1_packaged_model_manifest_sha256_match(self):
        """F10-T1-1: manifest.json SHA-256 digest exactly matches actual ONNX model file."""
        model_path = self.model_dir / "vibesec_triage_int8.onnx"
        manifest_path = self.model_dir / "manifest.json"
        assert model_path.is_file()
        assert manifest_path.is_file()

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected_digest = manifest["artifacts"]["model"]["sha256"].lower()
        actual_digest = compute_sha256(model_path)
        assert actual_digest == expected_digest

    def test_f10_t1_packaged_model_signature_verification(self):
        """F10-T1-2: vibesec_triage_int8.onnx.sig is a valid Ed25519 signature."""
        sig_path = self.model_dir / "vibesec_triage_int8.onnx.sig"
        manifest_path = self.model_dir / "manifest.json"
        assert sig_path.is_file()

        sig_b64 = sig_path.read_text(encoding="utf-8").strip()
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        digest = manifest["artifacts"]["model"]["sha256"].lower()

        assert verify_signature(digest, sig_b64, CYBEREICHE_PUBLIC_KEY_HEX) is True

    def test_f10_t1_model_asset_manager_full_bundle_verified(self):
        """F10-T1-3: ModelAssetManager.verify_full_bundle() verifies all packaged assets."""
        valid, reason, bundle = ModelAssetManager.verify_full_bundle(self.model_dir)
        assert valid is True
        assert bundle is not None
        assert bundle.model_path.name == "vibesec_triage_int8.onnx"
        assert bundle.manifest_path.name == "manifest.json"
        assert bundle.tokenizer_path.name == "tokenizer.json"

    def test_f10_t1_compute_sha256_streaming(self, tmp_path: Path):
        """F10-T1-4: compute_sha256 computes accurate streaming hash identical to hashlib."""
        import hashlib
        data = b"VibeSec Air-Gapped Sovereign SAST Triage Model Data 2026" * 50000
        test_file = tmp_path / "test.bin"
        test_file.write_bytes(data)

        expected = hashlib.sha256(data).hexdigest()
        assert compute_sha256(test_file) == expected

    def test_f10_t1_ed25519_keygen_sign_verify_roundtrip(self):
        """F10-T1-5: generate_keypair, sign_digest, and verify_signature round-trip cleanly."""
        priv_hex, pub_hex = generate_keypair()
        assert len(priv_hex) == 64
        assert len(pub_hex) == 64

        test_digest = "a" * 64
        sig_b64 = sign_digest(test_digest, priv_hex)
        assert len(sig_b64) == 88  # Ed25519 64-byte sig in base64 = 88 chars

        assert verify_signature(test_digest, sig_b64, pub_hex) is True
        assert verify_signature("b" * 64, sig_b64, pub_hex) is False

    # Tier 2 Boundaries
    def test_f10_t2_tampered_model_byte_fails_verification(self, tmp_path: Path):
        """F10-T2-1: Single-byte modification in model file causes signature failure."""
        valid, _, bundle = ModelAssetManager.verify_full_bundle(self.model_dir)
        assert valid is True

        tampered_model = tmp_path / "tampered.onnx"
        raw_bytes = bytearray(bundle.model_path.read_bytes())
        # Flip a single byte in the middle
        raw_bytes[len(raw_bytes) // 2] ^= 0xFF
        tampered_model.write_bytes(raw_bytes)

        sig_b64 = bundle.signature_path.read_text(encoding="utf-8").strip()
        tampered_digest = compute_sha256(tampered_model)

        assert verify_signature(tampered_digest, sig_b64, CYBEREICHE_PUBLIC_KEY_HEX) is False

    def test_f10_t2_empty_sha256_hash_bypass_rejected(self):
        """F10-T2-2: Empty byte string SHA-256 placeholder is rejected as empty hash."""
        with pytest.raises(EmptyHashError):
            sign_digest(EMPTY_STRING_SHA256)

        with pytest.raises(EmptyHashError):
            sign_digest("")

    def test_f10_t2_zero_byte_model_file_rejected(self, tmp_path: Path):
        """F10-T2-3: 0-byte model file is rejected with MalformedAssetError."""
        empty_file = tmp_path / "empty.onnx"
        empty_file.touch()
        with pytest.raises(MalformedAssetError, match="empty"):
            compute_sha256(empty_file)

    def test_f10_t2_unauthorized_signer_key_rejected(self):
        """F10-T2-4: Signature generated with an attacker key fails Cybereiche public key check."""
        attacker_priv, attacker_pub = generate_keypair()
        valid_digest = "e" * 64
        attacker_sig = sign_digest(valid_digest, attacker_priv)

        assert verify_signature(valid_digest, attacker_sig, CYBEREICHE_PUBLIC_KEY_HEX) is False
        assert verify_signature(valid_digest, attacker_sig, attacker_pub) is True

    def test_f10_t2_tampered_manifest_digest_rejected(self, tmp_path: Path):
        """F10-T2-5: If manifest.json contains mismatched digest, bundle verification fails."""
        manifest_path = self.model_dir / "manifest.json"
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))

        bad_manifest_path = tmp_path / "manifest.json"
        manifest_data["artifacts"]["model"]["sha256"] = "0" * 64
        manifest_data["sha256"] = "0" * 64
        bad_manifest_path.write_text(json.dumps(manifest_data), encoding="utf-8")

        # Copy other assets to tmp_path
        (tmp_path / "vibesec_triage_int8.onnx").write_bytes((self.model_dir / "vibesec_triage_int8.onnx").read_bytes())
        (tmp_path / "vibesec_triage_int8.onnx.sig").write_text((self.model_dir / "vibesec_triage_int8.onnx.sig").read_text())
        (tmp_path / "tokenizer.json").write_text((self.model_dir / "tokenizer.json").read_text())

        valid, reason, bundle = ModelAssetManager.verify_full_bundle(tmp_path)
        assert valid is False
        assert "mismatch" in reason.lower() or "failed" in reason.lower()
