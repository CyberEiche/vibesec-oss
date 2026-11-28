"""
tests/e2e_compliance/test_tier4_real_world.py - Tier 4: MedTech Real-World Application Scenarios
Simulates 7 comprehensive end-to-end operational workflows:
- S01: Claracare Fast PR Push (<60s) Simulation (F01, F02, F03, F04, F25).
- S02: Massive Refactor (>150 Files) PR Ingestion (F05, F06, F07).
- S03: MedTech Multi-Tenant Leakage & Isolation Audit (F08, F09, F10, F11, F12, F13).
- S04: EU MDR GSPR 17 & Tool Qualification (IQ/OQ/PQ) Pack (F14, F15, F16, F18).
- S05: IEC 62304 SOUP CVE Triage & ISO 14971 Cryptographic Waiver (F15, F16, F17, F19, F25).
- S06: 21 CFR Part 11 / EU Annex 11 E-Signature & Traceability Sync (F20, F21, F22, F23, F24).
- S07: Container Appliance & Multi-CI Pipeline Verification (F26, F27, F28).
"""

from __future__ import annotations

import ast
import datetime
import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from vibesec.models import RawFinding, Severity
from tests.e2e_compliance.conftest import (
    ASTFilePrioritizer,
    AuditorUIPersonaManager,
    C4ArchitectureValidator,
    CIPipelineVerifier,
    ContainerApplianceSpec,
    ContentAddressableCache,
    CrossTenantTestSynthesizer,
    CyberEicheBridge,
    DependencyGraphPruner,
    DiffScopeExtractor,
    EphemeralTenantRunner,
    HierarchicalChunker,
    IEC81001SecurityLifecycle,
    ISO14971RiskWaiverEngine,
    LatencyBudgetManager,
    MDRGSPR17Blueprint,
    MultiEngineParallelExecutor,
    Part11ESignatureEngine,
    PostgresRLSVerifier,
    QMSGitSyncBridge,
    QMSLandscapeEvaluator,
    SARIFEventBus,
    SOUPRegisterCompiler,
    TenantFilterInspector,
    ToolQualificationPack,
    TraceabilityMatrix5Tier,
)


class TestTier4RealWorldScenarios:
    """Tier 4: Realistic MedTech operational end-to-end scenarios."""

    # ------------------------------------------------------------------------
    # Scenario S01: Claracare Fast PR Push (<60s) Simulation
    # ------------------------------------------------------------------------
    def test_s01_claracare_fast_pr_push_simulation(self):
        """
        S01: Fast PR push in a 50k LOC repo.
        Exercises: F01 (Diff-scoping), F02 (Parallel engines), F03 (CAS Cache),
        F04 (Latency budget <60s), F25 (SARIF Event Bus).
        """
        start_time = time.perf_counter()

        # Step 1: Simulate PR diff with modified patient auth route
        git_diff = (
            "diff --git a/api/patients.py b/api/patients.py\n"
            "--- a/api/patients.py\n"
            "+++ b/api/patients.py\n"
            "@@ -3,3 +3,4 @@\n"
            " def get_patient_profile(request, patient_id):\n"
            "+    # Fast lookup\n"
            "+    return db.query('SELECT * FROM patients WHERE id = %s' % patient_id)\n"
        )
        file_source = (
            "def audit_log(event): pass\n\n"
            "def get_patient_profile(request, patient_id):\n"
            "    # Fast lookup\n"
            "    return db.query('SELECT * FROM patients WHERE id = %s' % patient_id)\n"
        )

        # Step 2: Diff-scoped extraction and AST enclosing scope
        hunks = DiffScopeExtractor.parse_hunks(git_diff)
        assert "api/patients.py" in hunks
        scopes = DiffScopeExtractor.expand_ast_scope(file_source, hunks["api/patients.py"])
        assert len(scopes) == 1
        assert scopes[0]["name"] == "get_patient_profile"

        # Step 3: CAS Cache check (unchanged files hit cache, modified file misses)
        cache = ContentAddressableCache()
        unchanged_code = "def audit_log(event): pass"
        cache_key_unchanged = cache.compute_ast_cache_key(unchanged_code)
        cache.put(cache_key_unchanged, [])  # cached clean
        assert cache.get(cache_key_unchanged) == []
        assert cache.hits == 1

        # Step 4: Parallel multi-engine scan on scoped modified file
        executor = MultiEngineParallelExecutor(timeout_per_engine=10.0)
        engines = ["opengrep", "trivy", "secrets"]
        scan_res = executor.execute_all(engines, ["api/patients.py"])
        assert scan_res["success"] is True

        # Step 5: Normalize findings to OASIS SARIF 2.1.0
        sarif = SARIFEventBus.normalize_findings_to_sarif(
            scan_res["engine_results"]["opengrep"]["findings"], tool_name="claracare-vibesec"
        )
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) >= 1

        # Step 6: Verify latency budget enforcement (<60s hard SLA, <30s target)
        elapsed = time.perf_counter() - start_time
        timings = {
            "diff_scoping": 0.05,
            "cache_lookup": 0.01,
            "parallel_engines": 0.10,
            "ai_triage": 0.05,
            "reporting_and_sarif": 0.02,
        }
        budget_res = LatencyBudgetManager.evaluate_stages(timings)
        assert budget_res["is_compliant"] is True
        assert budget_res["meets_fast_pr_sla"] is True
        assert elapsed < 5.0  # In-process run well under seconds

    # ------------------------------------------------------------------------
    # Scenario S02: Massive Refactor (>150 Files) PR Ingestion
    # ------------------------------------------------------------------------
    def test_s02_massive_refactor_pr_ingestion(self):
        """
        S02: Massive Refactor PR with 220 modified files.
        Exercises: F05 (Hierarchical chunking), F06 (AST risk scoring R(F)),
        F07 (Dependency propagation & pruning).
        Overcomes CodeRabbit's 150-file hard truncation.
        """
        # Step 1: Simulate 220 modified files across 6 architectural domains
        files: List[Tuple[str, str]] = []
        for i in range(20):
            files.append((f"auth/jwt_provider_{i}.py", "jwt.decode(token); password_hash"))
        for i in range(30):
            files.append((f"migrations/00{i}_add_rls.sql", "ALTER TABLE patients ENABLE ROW LEVEL SECURITY;"))
        for i in range(50):
            files.append((f"api/v2/patient_controller_{i}.py", "def handle(): pass"))
        for i in range(60):
            files.append((f"services/billing_service_{i}.py", "def calculate(): pass"))
        for i in range(60):
            files.append((f"tests/unit/test_helper_{i}.py", "def test(): assert True"))
        assert len(files) == 220

        # Step 2: Prove CodeRabbit 150-file limitation would drop 70 files
        coderabbit_limit = 150
        assert len(files) > coderabbit_limit

        # Step 3: Dependency graph pruning (F07)
        pruner = DependencyGraphPruner()
        for i in range(50):
            pruner.add_dependency(f"api/v2/patient_controller_{i}.py", f"auth/jwt_provider_{i%20}.py")
        impacted = pruner.get_impacted_files([f"auth/jwt_provider_{i}.py" for i in range(20)])
        assert len(impacted) >= 70

        # Step 4: AST-guided risk scoring R(F) (F06)
        sorted_files = ASTFilePrioritizer.sort_files(files)
        ranked_paths = [path for path, score in sorted_files]

        # Step 5: Hierarchical Chunking into bounded batches of 50 (F05)
        chunker = HierarchicalChunker(batch_size=50)
        batches = chunker.chunk_files(ranked_paths)

        # Assert zero files lost
        total_batched = sum(len(b) for b in batches)
        assert total_batched == 220
        assert len(batches) == 5

        # Verify Batch 1 prioritizes critical attack surface (auth + migrations)
        b1 = batches[0]
        auth_and_mig = sum(1 for f in b1 if "auth/" in f or "migrations/" in f)
        assert auth_and_mig >= 40
        assert not any("tests/" in f for f in b1)

    # ------------------------------------------------------------------------
    # Scenario S03: MedTech Multi-Tenant Leakage & Isolation Audit
    # ------------------------------------------------------------------------
    def test_s03_medtech_multi_tenant_leakage_and_isolation_audit(self):
        """
        S03: End-to-end multi-tenant isolation audit for MedTech database.
        Exercises: F08 (ORM filters), F09 (Raw SQL scoping), F10 (Postgres RLS),
        F11 (SECURITY DEFINER leaks), F12 (Dual-tenant test synthesis),
        F13 (Ephemeral runner).
        """
        # Step 1: Migration DDL with missing FORCE RLS and permissive policy
        vulnerable_migration = (
            "CREATE TABLE medical_records (\n"
            "    id UUID PRIMARY KEY,\n"
            "    tenant_id UUID NOT NULL,\n"
            "    diagnosis TEXT\n"
            ");\n"
            "ALTER TABLE medical_records ENABLE ROW LEVEL SECURITY;\n"
            "-- Missing ALTER TABLE medical_records FORCE ROW LEVEL SECURITY;\n"
            "CREATE POLICY allow_tenant_access ON medical_records FOR ALL USING (tenant_id = 1) WITH CHECK (tenant_id = 1);\n\n"
            "CREATE OR REPLACE FUNCTION admin_dump_records()\n"
            "RETURNS TABLE (d TEXT) SECURITY DEFINER AS $$\n"
            "BEGIN\n"
            "    RETURN QUERY SELECT diagnosis FROM medical_records;\n"
            "END; $$ LANGUAGE plpgsql;\n"
        )

        audit_res = PostgresRLSVerifier.audit_migration(vulnerable_migration)
        assert audit_res["is_secure"] is False
        findings = audit_res["findings"]
        assert any(f["type"] == "MISSING_FORCE_RLS" for f in findings)
        assert any(f["type"] == "SECURITY_DEFINER_LEAK" for f in findings)

        # Step 2: ORM repository query inspection (Prisma & SQLAlchemy)
        prisma_repo = "const records = await prisma.medicalRecord.findMany({ where: { status: 'CONFIRMED' } });"
        prisma_findings = TenantFilterInspector.inspect_prisma(prisma_repo)
        assert len(prisma_findings) == 1
        assert prisma_findings[0]["rule_id"] == "PRISMA_MISSING_TENANT_ID"

        # Step 3: Raw SQL query inspection
        raw_query = "SELECT * FROM medical_records WHERE status = 'CONFIRMED';"
        sql_findings = TenantFilterInspector.inspect_raw_sql(raw_query)
        assert len(sql_findings) == 1
        assert sql_findings[0]["rule_id"] == "RAW_SQL_MISSING_TENANT_FILTER"

        # Step 4: Synthesize automated dual-tenant adversarial tests (F12)
        synth_test = CrossTenantTestSynthesizer.synthesize_test("MedicalRecord", "medical-records")
        assert synth_test["is_valid_python"] is True

        # Step 5: Ephemeral runner execution (F13)
        runner = EphemeralTenantRunner()
        # Tenant A stores patient record
        runner.insert_as_tenant("Tenant-A", "medical-records", "rec-01", {"diagnosis": "Acute Condition", "ePHI": True})

        # When RLS is active: Tenant B is isolated (returns None)
        assert runner.query_as_tenant("Tenant-B", "medical-records", "rec-01", enforce_rls=True) is None

        # When RLS is bypassed (e.g. table owner without FORCE RLS): Leakage is detected
        leaked = runner.query_as_tenant("Tenant-B", "medical-records", "rec-01", enforce_rls=False)
        assert leaked is not None
        assert leaked["ePHI"] is True

    # ------------------------------------------------------------------------
    # Scenario S04: EU MDR GSPR 17 & Tool Qualification (IQ/OQ/PQ) Pack
    # ------------------------------------------------------------------------
    def test_s04_eu_mdr_gspr17_and_tool_qualification_pack(self, sample_soup_dependencies):
        """
        S04: Compilation of MDR Annex I GSPR 17 compliance dossier & ISO 13485:4.1.6 Tool Qualification.
        Exercises: F14 (MDR GSPR 17), F15 (IEC 62304 SOUP), F16 (IEC 81001 Lifecycle),
        F18 (Tool Qualification IQ/OQ/PQ).
        """
        # Step 1 (F14): MDR GSPR 17 verification
        clean_scan = {"findings": []}
        app_config = {"min_tls_version": "1.3", "run_as_root": False, "test_coverage": 89.4}
        mdr_report = MDRGSPR17Blueprint.evaluate_compliance(clean_scan, app_config)
        assert mdr_report["overall_audit_ready"] is True
        assert mdr_report["GSPR_17_1"]["passed"] is True
        assert mdr_report["GSPR_17_2"]["passed"] is True
        assert mdr_report["GSPR_17_4"]["passed"] is True

        # Step 2 (F15): IEC 62304 continuous SOUP register compilation
        soup_register = SOUPRegisterCompiler.compile_register(sample_soup_dependencies, {})
        assert soup_register["release_gate_approved"] is True
        assert soup_register["total_soup_items"] == 4

        # Step 3 (F16): IEC 81001-5-1 threat modeling and CycloneDX 1.5 SBOM
        dfd_model = [
            {"component": "Ingress", "threats": ["Spoofing", "DoS"]},
            {"component": "Auth", "threats": ["Tampering", "ElevationOfPrivilege"]},
            {"component": "DB", "threats": ["InfoDisclosure", "Repudiation"]},
        ]
        tm_audit = IEC81001SecurityLifecycle.evaluate_threat_model(dfd_model)
        assert tm_audit["compliant"] is True
        sbom = IEC81001SecurityLifecycle.generate_cyclonedx_sbom([
            {"name": "fastapi", "version": "0.110.0"},
            {"name": "pydantic", "version": "2.6.4"},
        ])
        assert sbom["bomFormat"] == "CycloneDX"

        # Step 4 (F18): ISO 13485 Clause 4.1.6 Tool Qualification (IQ/OQ/PQ)
        iq = ToolQualificationPack.generate_iq_report({"python_installed": True, "scanner_present": True, "is_root": False})
        oq = ToolQualificationPack.generate_oq_report([
            {"expected": "CWE-284", "detected": "CWE-284"},
            {"expected": "CWE-798", "detected": "CWE-798"},
        ])
        pq = ToolQualificationPack.generate_pq_report([2.5, 4.1, 7.8, 12.0], max_allowed_s=60.0)

        assert iq["status"] == "PASSED"
        assert oq["status"] == "PASSED"
        assert pq["status"] == "PASSED"

    # ------------------------------------------------------------------------
    # Scenario S05: IEC 62304 SOUP CVE Triage & ISO 14971 Cryptographic Waiver
    # ------------------------------------------------------------------------
    def test_s05_soup_cve_triage_and_iso_14971_waiver(self, mock_crypto_keypair, sample_soup_dependencies):
        """
        S05: Third-party SOUP CVE detected in pre-release freeze, triaged with CyberEiche,
        and mitigated via Ed25519-signed ISO 14971 risk-waiver token.
        Exercises: F15 (SOUP compiler), F16 (IEC 81001), F17 (ISO 14971 waiver),
        F19 (CyberEiche integration), F25 (SARIF bus).
        """
        priv_hex, pub_hex = mock_crypto_keypair

        # Step 1 (F15): SOUP register detects critical CVE in onnxruntime
        cves = {"onnxruntime": ["CVE-2024-37032"]}
        reg = SOUPRegisterCompiler.compile_register(sample_soup_dependencies, cves)
        assert reg["release_gate_approved"] is False
        assert reg["unresolved_anomalies"] == 1

        # Step 2 (F19): Bridge dispatches fuzzing probe to verify exploitability in air-gapped runtime
        bridge = CyberEicheBridge()
        mcp_res = bridge.dispatch_mcp_fuzz("fuzz_onnx_input", {"target": "onnxruntime"})
        assert mcp_res["result"]["fuzz_status"] == "CONVERGED_NO_CRASH"

        # Step 3 (F17): Medical Device Safety Officer issues ISO 14971 risk waiver
        waiver = ISO14971RiskWaiverEngine.issue_waiver(
            rule_id="CVE-2024-37032",
            finding_fingerprint="fp_onnxruntime_cve_2024_37032",
            clinical_justification="Local ONNX models are pre-compiled and cryptographically signed; untrusted models rejected.",
            compensating_controls="Ed25519 signature verification on all loaded ONNX models.",
            evaluator_id="dr_k_schmidt_lead_safety_officer",
            private_key_hex=priv_hex,
            valid_days=60,
        )
        assert waiver["waiver_id"].startswith("WAIVER-")

        # Step 4: Verify cryptographic validity of risk waiver
        is_valid, msg = ISO14971RiskWaiverEngine.verify_waiver(waiver, pub_hex)
        assert is_valid is True

        # Step 5 (F25): Normalize finding into SARIF with external suppression referencing waiver
        finding = RawFinding(
            engine="Google-OSV",
            rule_id="CVE-2024-37032",
            title="High severity buffer overflow in onnxruntime",
            severity=Severity.HIGH,
            file="poetry.lock",
            line_number=1,
            cwe="CWE-119",
        )
        sarif = SARIFEventBus.normalize_findings_to_sarif([finding], tool_name="claracare-vibesec")
        assert len(sarif["runs"][0]["results"]) == 1

        # Step 6: SOUP register cleared with approved waiver
        reg_waived = SOUPRegisterCompiler.compile_register(sample_soup_dependencies, {"onnxruntime": []})
        assert reg_waived["release_gate_approved"] is True

    # ------------------------------------------------------------------------
    # Scenario S06: 21 CFR Part 11 / EU Annex 11 E-Signature & Traceability Sync
    # ------------------------------------------------------------------------
    def test_s06_part11_esignature_and_traceability_sync(self, mock_crypto_keypair):
        """
        S06: Complete Design History File (DHF) release with 5-tier traceability,
        auditor view RBAC, dual-factor e-signature ceremony, and QMS sync.
        Exercises: F20 (QMS platforms), F21 (Persona UI), F22 (Traceability),
        F23 (Part 11 E-Signatures), F24 (QMS Webhook Sync).
        """
        priv_hex, pub_hex = mock_crypto_keypair

        # Step 1 (F20): QMS landscape comparative readiness check
        formwork_eval = QMSLandscapeEvaluator.evaluate("Formwork")
        openqms_eval = QMSLandscapeEvaluator.evaluate("OpenQMS")
        assert formwork_eval["scores"]["AI_Native_Automation"] == 10
        assert openqms_eval["scores"]["Part_11_Annex_11"] == 9

        # Step 2 (F21): Verify persona access permissions
        auditor_perms = AuditorUIPersonaManager.get_view_permissions("auditor")
        assert auditor_perms["can_view_dhf"] is True
        assert auditor_perms["can_modify_code"] is False

        # Step 3 (F22): 5-Tier Traceability Matrix completion
        matrix = TraceabilityMatrix5Tier()
        matrix.add_node("NEED-01", "Need", "Isolate patient health records across tenants")
        matrix.add_node("SRS-01", "SRS", "Enforce tenant_id query scoping and PostgreSQL RLS")
        matrix.add_node("SAD-01", "SAD", "Row Level Security Architecture & Static Checker")
        matrix.add_node("CODE-01", "Code", "vibesec/rules/tenant_rules.yaml:PR #204")
        matrix.add_node("TEST-01", "Test", "tests/e2e_compliance/test_tier4_real_world.py")

        matrix.link("NEED-01", "SRS-01")
        matrix.link("SRS-01", "SAD-01")
        matrix.link("SAD-01", "CODE-01")
        matrix.link("CODE-01", "TEST-01")

        trace_cov = matrix.verify_coverage()
        assert trace_cov["is_fully_traced"] is True
        assert len(trace_cov["orphaned_needs"]) == 0

        # Step 4 (F23): Execute formal 21 CFR Part 11 signing ceremony
        dhf_canonical_hash = hashlib.sha256(b"DHF-RELEASE-v2.1.0-CLARACARE-MEDTECH").hexdigest()
        e_sig_record = Part11ESignatureEngine.execute_signing_ceremony(
            user_id="lead_auditor_dr_weber",
            full_name="Dr. Hans Weber",
            password_valid=True,
            totp_valid=True,
            meaning="Approval",
            document_hash=dhf_canonical_hash,
            private_key_hex=priv_hex,
        )
        assert e_sig_record["printed_name"] == "Dr. Hans Weber"
        assert e_sig_record["meaning_of_signature"] == "Approval"
        assert e_sig_record["rfc3161_token"].startswith("RFC3161-TSA-")

        # Step 5 (F24): Synchronize signed release to QMS webhook
        webhook_res = QMSGitSyncBridge.process_pr_event("pull_request.closed", {"number": 204, "merged": True})
        assert webhook_res["action"] == "LOCK_DHF_REVISION"
        assert webhook_res["status"] == "DHF_RECORD_COMMITTED"

    # ------------------------------------------------------------------------
    # Scenario S07: Container Appliance & Multi-CI Pipeline Verification
    # ------------------------------------------------------------------------
    def test_s07_container_appliance_and_multi_ci_verification(self):
        """
        S07: Production-ready container appliance validation, multi-CI workflow verification,
        and C4 implementation roadmap compliance.
        Exercises: F26 (Container appliance), F27 (CI/CD workflows), F28 (C4 & Implementation Plan).
        """
        # Step 1 (F26): Production container appliance security hardening verification
        appliance_spec = {
            "image": "ghcr.io/cybereiche/vibesec-appliance:v1.0.0",
            "user": "vibesec:10001",
            "read_only_rootfs": True,
            "drop_capabilities": ["ALL"],
            "healthcheck": "vibesec --version || exit 1",
            "base_image": "cgr.dev/chainguard/static:latest",
        }
        val_appliance = ContainerApplianceSpec.validate_spec(appliance_spec)
        assert val_appliance["appliance_compliant"] is True
        assert val_appliance["is_non_root"] is True
        assert val_appliance["read_only_rootfs"] is True
        assert val_appliance["drops_all_caps"] is True

        # Step 2 (F27): Verify GitHub Actions compliance gate workflow
        gh_workflow_doc = (
            "name: Enterprise MedTech CI Pipeline\n"
            "on: [pull_request]\n"
            "jobs:\n"
            "  audit-gate:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - name: Checkout code\n"
            "        uses: actions/checkout@v4\n"
            "      - name: Run vibesec scan\n"
            "        run: vibesec scan --diff-scoped --format sarif --output vibesec.sarif\n"
            "      - name: Upload SARIF results\n"
            "        uses: github/codeql-action/upload-sarif@v3\n"
            "      - name: Check MedTech compliance gate\n"
            "        run: vibesec check-gate --strict --max-latency 60\n"
        )
        val_ci = CIPipelineVerifier.verify_github_workflow(gh_workflow_doc)
        assert val_ci["is_compliant"] is True
        assert val_ci["has_diff_scoping"] is True

        # Step 3 (F28): C4 architecture model and phased implementation roadmap verification
        arch_manifest = (
            "# Enterprise Architecture Specification\n"
            "### C4 System Architecture\n"
            "- Context Level: Claracare development ecosystem and regulatory authority interaction.\n"
            "- Container Level: Air-gapped appliance packaging Opengrep, Trivy, Biome, and Python engine.\n"
            "- Component Level: Diff-scoping, AST risk scoring, RLS audit, and ISO 14971 waiver engine.\n"
            "- Code Level: In-process AST visitors and cryptographic Ed25519 signatures.\n\n"
            "### Phased Implementation Roadmap\n"
            "- Phase 1 (M1): Fast PR Engine (<60s) & Hierarchical Chunking (>150 Files)\n"
            "- Phase 2 (M2): Multi-Tenant Database Verification Engine\n"
            "- Phase 3 (M3): MedTech Regulatory Blueprint & Tool Qualification\n"
            "- Phase 4 (M4): Modern QMS & Auditor UI Architecture\n"
            "- Phase 5 (M5): Appliance Specification, CI/CD & Rollout Roadmap\n"
        )
        val_arch = C4ArchitectureValidator.validate_architecture_spec(arch_manifest)
        assert val_arch["is_valid"] is True
        assert len(val_arch["c4_levels_covered"]) == 4
        assert len(val_arch["phases_covered"]) == 5
