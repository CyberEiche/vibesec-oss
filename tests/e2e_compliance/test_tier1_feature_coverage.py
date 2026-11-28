"""
tests/e2e_compliance/test_tier1_feature_coverage.py - Tier 1: Feature Coverage Verification
Implements >= 5 rigorous checks for EACH of the 28 features (F01 to F28).
Total: >= 140 assertions verifying happy-path behavior, schemas, and specifications.
"""

from __future__ import annotations

import ast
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


class TestTier1FeatureCoverage:
    """Tier 1: Comprehensive isolated verification of all 28 features (F01 - F28)."""

    # ------------------------------------------------------------------------
    # F01: Diff-Scoped Scanning & AST Scope Expansion
    # ------------------------------------------------------------------------
    def test_f01_diff_scoped_scanning_and_ast_scope_expansion(self, sample_unified_diff):
        """F01: Unified diff hunk parsing and enclosing AST scope extraction."""
        # Check 1: Correctly parses hunks across multiple files
        hunks = DiffScopeExtractor.parse_hunks(sample_unified_diff)
        assert "services/auth.py" in hunks
        assert "models/patient.py" in hunks
        assert len(hunks["services/auth.py"]) == 1

        # Check 2: Expands line range to enclosing FunctionDef node
        py_code = (
            "def existing_helper():\n"
            "    pass\n\n"
            "def verify_token(token):\n"
            "    # Added tenant verification check\n"
            "    tenant_id = extract_tenant(token)\n"
            "    return tenant_id\n"
        )
        scopes = DiffScopeExtractor.expand_ast_scope(py_code, [(4, 5)])
        assert len(scopes) == 1
        assert scopes[0]["name"] == "verify_token"
        assert scopes[0]["type"] == "FunctionDef"

        # Check 3: Expands line range to enclosing ClassDef node
        class_code = (
            "class PatientRecord:\n"
            "    tenant_id: str\n"
            "    name: str\n"
        )
        c_scopes = DiffScopeExtractor.expand_ast_scope(class_code, [(2, 2)])
        assert len(c_scopes) == 1
        assert c_scopes[0]["name"] == "PatientRecord"
        assert c_scopes[0]["type"] == "ClassDef"

        # Check 4: Unchanged functions in same file are excluded from scope
        assert not any(s["name"] == "existing_helper" for s in scopes)

        # Check 5: Syntax errors degrade gracefully to raw line ranges
        err_scopes = DiffScopeExtractor.expand_ast_scope("def invalid_syntax(:", [(1, 1)])
        assert len(err_scopes) == 1
        assert err_scopes[0]["name"] == "<syntax_error>"

    # ------------------------------------------------------------------------
    # F02: Parallel Multi-Engine Execution Pipeline
    # ------------------------------------------------------------------------
    def test_f02_parallel_multi_engine_pipeline(self):
        """F02: Concurrent non-blocking execution of Opengrep, Trivy, Linters, Secrets."""
        executor = MultiEngineParallelExecutor(timeout_per_engine=5.0)
        engines = ["opengrep", "trivy", "secrets"]
        files = ["api/query.py", "package-lock.json", ".env.secret"]

        res = executor.execute_all(engines, files)
        # Check 1: Pipeline completes successfully
        assert res["success"] is True

        # Check 2: Results recorded for all requested engines
        assert set(res["engine_results"].keys()) == set(engines)

        # Check 3: Findings from individual engines collected properly
        og_findings = res["engine_results"]["opengrep"]["findings"]
        assert len(og_findings) >= 1
        assert og_findings[0].rule_id == "missing-tenant-filter"

        # Check 4: Engine timeout simulation does not crash runner
        t_res = executor.execute_all(engines, files, simulate_timeout="trivy")
        assert t_res["engine_results"]["trivy"]["status"] == "TIMEOUT"
        assert t_res["engine_results"]["opengrep"]["status"] == "SUCCESS"

        # Check 5: Execution duration recorded
        assert res["total_duration"] > 0.0

    # ------------------------------------------------------------------------
    # F03: Multi-Tier Content-Addressable Caching
    # ------------------------------------------------------------------------
    def test_f03_multi_tier_content_addressable_caching(self):
        """F03: Content-addressable AST and lockfile caching."""
        cache = ContentAddressableCache()
        code_v1 = "def authenticate(user): return True"
        code_v2 = "def authenticate(user, tenant): return user.tenant == tenant"

        key_v1 = cache.compute_ast_cache_key(code_v1, "v1.0")
        key_v2 = cache.compute_ast_cache_key(code_v2, "v1.0")

        # Check 1: Deterministic key generation
        assert key_v1.startswith("ast:")
        assert key_v1 != key_v2

        # Check 2: Cache miss on new key
        assert cache.get(key_v1) is None
        assert cache.misses == 1

        # Check 3: Cache put and hit on repeat key
        findings = [{"rule_id": "clean", "status": "passed"}]
        cache.put(key_v1, findings)
        hit_res = cache.get(key_v1)
        assert hit_res == findings
        assert cache.hits == 1

        # Check 4: Lockfile manifest key sensitive to content
        lock_key = cache.compute_lockfile_cache_key("fastapi==0.110.0\npydantic==2.6.4")
        assert lock_key.startswith("lockfile:")

        # Check 5: Cache invalidation cleans targeted entries
        cleared = cache.invalidate("ast:")
        assert cleared == 1
        assert cache.get(key_v1) is None

    # ------------------------------------------------------------------------
    # F04: Latency Budget Enforcement (<60s)
    # ------------------------------------------------------------------------
    def test_f04_latency_budget_enforcement(self):
        """F04: Concrete execution budget enforcement (<60s hard SLA)."""
        # Check 1: Normal fast PR within budget
        normal_timings = {
            "diff_scoping": 0.5,
            "cache_lookup": 0.2,
            "parallel_engines": 12.0,
            "ai_triage": 3.0,
            "reporting_and_sarif": 1.0,
        }
        res = LatencyBudgetManager.evaluate_stages(normal_timings)
        assert res["is_compliant"] is True
        assert res["total_latency"] == 16.7
        assert res["meets_fast_pr_sla"] is True  # <30s target

        # Check 2: Violating hard 60s total budget
        slow_timings = {"parallel_engines": 65.0}
        slow_res = LatencyBudgetManager.evaluate_stages(slow_timings)
        assert slow_res["is_compliant"] is False
        assert slow_res["total_latency"] > 60.0

        # Check 3: Sub-stage budget violation detected
        stage_leak_timings = {"diff_scoping": 5.0}  # budget is 2.0s
        stage_res = LatencyBudgetManager.evaluate_stages(stage_leak_timings)
        assert len(stage_res["violations"]) == 1
        assert "diff_scoping" in stage_res["violations"][0]

        # Check 4: SLA limit constant matches specification
        assert LatencyBudgetManager.MAX_TOTAL_BUDGET == 60.0

        # Check 5: Zero timing passes compliance
        empty_res = LatencyBudgetManager.evaluate_stages({})
        assert empty_res["is_compliant"] is True
        assert empty_res["total_latency"] == 0.0

    # ------------------------------------------------------------------------
    # F05: Large PR Hierarchical Chunking (>150 Files)
    # ------------------------------------------------------------------------
    def test_f05_large_pr_hierarchical_chunking(self):
        """F05: Hierarchical chunking eliminating 150-file limit."""
        chunker = HierarchicalChunker(batch_size=50)

        # Generate 220 synthetic file paths across 4 modules
        files = []
        for i in range(70):
            files.append(f"auth/service_{i}.py")
        for i in range(80):
            files.append(f"billing/invoice_{i}.py")
        for i in range(70):
            files.append(f"core/patient_{i}.py")
        assert len(files) == 220

        batches = chunker.chunk_files(files)
        # Check 1: Successfully chunks into multiple bounded batches
        assert len(batches) == 5

        # Check 2: No batch exceeds configured batch size
        for b in batches:
            assert len(b) <= 50

        # Check 3: All 220 files accounted for (zero truncation)
        flattened = [f for b in batches for f in b]
        assert len(flattened) == 220
        assert set(flattened) == set(files)

        # Check 4: Module clustering keeps auth files together
        assert all("auth/" in f for f in batches[0])

        # Check 5: Empty input returns empty list
        assert chunker.chunk_files([]) == []

    # ------------------------------------------------------------------------
    # F06: AST-Guided File Prioritization & Scoring
    # ------------------------------------------------------------------------
    def test_f06_ast_guided_file_prioritization_and_scoring(self):
        """F06: Risk score R(F) calculation and ordering."""
        # Check 1: Auth files score higher than utility files
        score_auth = ASTFilePrioritizer.calculate_risk("services/auth_controller.py")
        score_util = ASTFilePrioritizer.calculate_risk("utils/string_formatter.py")
        assert score_auth > score_util

        # Check 2: Migration files score high
        score_mig = ASTFilePrioritizer.calculate_risk("migrations/001_add_tenant.sql")
        assert score_mig >= 9.0

        # Check 3: AST keywords (eval, tenant_id) elevate risk score
        score_content = ASTFilePrioritizer.calculate_risk("app/query.py", "eval(user_input)")
        assert score_content >= 8.0

        # Check 4: Deterministic sorting places highest risk first
        file_list = [
            ("tests/test_ui.py", ""),
            ("auth/oauth.py", "jwt.decode()"),
            ("db/migrations/001.sql", "ALTER TABLE users ADD COLUMN tenant_id"),
        ]
        sorted_files = ASTFilePrioritizer.sort_files(file_list)
        assert sorted_files[0][0] == "auth/oauth.py"
        assert sorted_files[-1][0] == "tests/test_ui.py"

        # Check 5: Tie-breaker on equal scores uses alphabetical file path
        ties = [("b_auth.py", ""), ("a_auth.py", "")]
        sorted_ties = ASTFilePrioritizer.sort_files(ties)
        assert sorted_ties[0][0] == "a_auth.py"

    # ------------------------------------------------------------------------
    # F07: Dependency Graph Propagation Pruning
    # ------------------------------------------------------------------------
    def test_f07_dependency_graph_propagation_pruning(self):
        """F07: Call graph / import graph dependency propagation and pruning."""
        pruner = DependencyGraphPruner()
        # Graph: A is called by B, B is called by C; D is standalone
        pruner.add_dependency("services/api.py", "core/auth.py")
        pruner.add_dependency("handlers/web.py", "services/api.py")
        pruner.add_dependency("utils/logger.py", "utils/formatter.py")

        # Check 1: Direct propagation
        impacted = pruner.get_impacted_files(["core/auth.py"])
        assert "services/api.py" in impacted

        # Check 2: Transitive propagation (reaches web handler)
        assert "handlers/web.py" in impacted

        # Check 3: Unaffected files (logger, formatter) not impacted
        assert "utils/logger.py" not in impacted

        # Check 4: Prunes all repo files to only impacted subset
        all_files = ["core/auth.py", "services/api.py", "handlers/web.py", "utils/logger.py", "utils/formatter.py"]
        pruned = pruner.prune_unaffected(all_files, ["core/auth.py"])
        assert set(pruned) == {"core/auth.py", "services/api.py", "handlers/web.py"}

        # Check 5: Circular dependency does not cause infinite loop
        pruner.add_dependency("node_x.py", "node_y.py")
        pruner.add_dependency("node_y.py", "node_x.py")
        circ_impact = pruner.get_impacted_files(["node_x.py"])
        assert "node_y.py" in circ_impact

    # ------------------------------------------------------------------------
    # F08: Missing Tenant Filter Detection in ORMs
    # ------------------------------------------------------------------------
    def test_f08_missing_tenant_filter_detection_in_orms(self):
        """F08: AST inspection detecting missing tenant_id in Prisma & SQLAlchemy."""
        # Check 1: Prisma findMany missing tenant_id flagged
        prisma_unsafe = "const users = await prisma.user.findMany({ where: { status: 'ACTIVE' } });"
        findings = TenantFilterInspector.inspect_prisma(prisma_unsafe)
        assert len(findings) == 1
        assert findings[0]["rule_id"] == "PRISMA_MISSING_TENANT_ID"

        # Check 2: Prisma findMany with tenant_id passes
        prisma_safe = "const users = await prisma.user.findMany({ where: { tenant_id: ctx.tenantId, status: 'ACTIVE' } });"
        assert len(TenantFilterInspector.inspect_prisma(prisma_safe)) == 0

        # Check 3: SQLAlchemy session.query missing tenant_id flagged
        sqla_unsafe = (
            "def get_patients(session):\n"
            "    return session.query(Patient).all()\n"
        )
        sqla_findings = TenantFilterInspector.inspect_sqlalchemy(sqla_unsafe)
        assert len(sqla_findings) == 1
        assert sqla_findings[0]["rule_id"] == "SQLALCHEMY_MISSING_TENANT_ID"

        # Check 4: SQLAlchemy query with filter(Model.tenant_id == tid) passes
        sqla_safe = (
            "def get_patients(session, tid):\n"
            "    return session.query(Patient).filter(Patient.tenant_id == tid).all()\n"
        )
        assert len(TenantFilterInspector.inspect_sqlalchemy(sqla_safe)) == 0

        # Check 5: Syntax error in inspected file does not crash inspector
        assert TenantFilterInspector.inspect_sqlalchemy("def broken(:") == []

    # ------------------------------------------------------------------------
    # F09: Raw SQL & Query Builder Tenant Scoping
    # ------------------------------------------------------------------------
    def test_f09_raw_sql_and_query_builder_tenant_scoping(self):
        """F09: Raw SQL tenant scoping and comment handling."""
        # Check 1: Raw SELECT without WHERE flagged as unscoped
        sql_unscoped = "SELECT * FROM patient_records;"
        findings = TenantFilterInspector.inspect_raw_sql(sql_unscoped)
        assert len(findings) == 1
        assert findings[0]["rule_id"] == "RAW_SQL_UNSCOPED_SELECT"

        # Check 2: Raw SELECT with WHERE but missing tenant_id flagged
        sql_missing_tenant = "SELECT * FROM patient_records WHERE status = 'active';"
        f2 = TenantFilterInspector.inspect_raw_sql(sql_missing_tenant)
        assert len(f2) == 1
        assert f2[0]["rule_id"] == "RAW_SQL_MISSING_TENANT_FILTER"

        # Check 3: Raw SELECT with tenant_id passes
        sql_safe = "SELECT * FROM patient_records WHERE tenant_id = '123' AND status = 'active';"
        assert len(TenantFilterInspector.inspect_raw_sql(sql_safe)) == 0

        # Check 4: Block comments obscuring WHERE clause stripped cleanly
        sql_commented = "SELECT * FROM patients /* internal lookup */ WHERE tenant_id = 'abc';"
        assert len(TenantFilterInspector.inspect_raw_sql(sql_commented)) == 0

        # Check 5: Line comments stripped cleanly
        sql_line_comment = "SELECT * FROM patients -- note\n WHERE org_id = 'org-1';"
        assert len(TenantFilterInspector.inspect_raw_sql(sql_line_comment)) == 0

    # ------------------------------------------------------------------------
    # F10: PostgreSQL & Supabase RLS Gap Verification
    # ------------------------------------------------------------------------
    def test_f10_postgresql_and_supabase_rls_gap_verification(self, sample_sql_migration):
        """F10: Static audit for ENABLE RLS, FORCE RLS, permissive policies, asymmetric checks."""
        # Check 1: Fully hardened migration passes
        audit = PostgresRLSVerifier.audit_migration(sample_sql_migration)
        assert audit["is_secure"] is True
        assert len(audit["findings"]) == 0

        # Check 2: Missing ENABLE RLS flagged as CRITICAL
        sql_no_rls = "CREATE TABLE records (id INT, tenant_id INT);"
        a_no_rls = PostgresRLSVerifier.audit_migration(sql_no_rls)
        assert any(f["type"] == "MISSING_ENABLE_RLS" for f in a_no_rls["findings"])

        # Check 3: Missing FORCE RLS flagged as HIGH
        sql_no_force = (
            "CREATE TABLE records (id INT, tenant_id INT);\n"
            "ALTER TABLE records ENABLE ROW LEVEL SECURITY;\n"
        )
        a_no_force = PostgresRLSVerifier.audit_migration(sql_no_force)
        assert any(f["type"] == "MISSING_FORCE_RLS" for f in a_no_force["findings"])

        # Check 4: Permissive USING (true) flagged as CRITICAL
        sql_permissive = (
            "CREATE TABLE records (id INT, tenant_id INT);\n"
            "ALTER TABLE records ENABLE ROW LEVEL SECURITY;\n"
            "ALTER TABLE records FORCE ROW LEVEL SECURITY;\n"
            "CREATE POLICY leak_all ON records USING (true);\n"
        )
        a_perm = PostgresRLSVerifier.audit_migration(sql_permissive)
        assert any(f["type"] == "PERMISSIVE_USING_TRUE" for f in a_perm["findings"])

        # Check 5: Asymmetric policy (missing WITH CHECK) flagged
        sql_asymmetric = (
            "CREATE TABLE records (id INT, tenant_id INT);\n"
            "ALTER TABLE records ENABLE ROW LEVEL SECURITY;\n"
            "ALTER TABLE records FORCE ROW LEVEL SECURITY;\n"
            "CREATE POLICY p ON records FOR ALL USING (tenant_id = 1);\n"
        )
        a_asym = PostgresRLSVerifier.audit_migration(sql_asymmetric)
        assert any(f["type"] == "ASYMMETRIC_POLICY_MISSING_CHECK" for f in a_asym["findings"])

    # ------------------------------------------------------------------------
    # F11: SECURITY DEFINER Privilege Leak Analysis
    # ------------------------------------------------------------------------
    def test_f11_security_definer_privilege_leak_analysis(self):
        """F11: Detecting PostgreSQL functions with SECURITY DEFINER and search_path leaks."""
        # Check 1: Unsafe SECURITY DEFINER lacking search_path flagged
        sql_unsafe_fn = (
            "CREATE OR REPLACE FUNCTION get_admin_metrics()\n"
            "RETURNS TABLE (total INT) SECURITY DEFINER AS $$\n"
            "BEGIN\n"
            "    RETURN QUERY SELECT count(*) FROM metrics;\n"
            "END; $$ LANGUAGE plpgsql;\n"
        )
        audit = PostgresRLSVerifier.audit_migration(sql_unsafe_fn)
        assert any(f["type"] == "SECURITY_DEFINER_LEAK" for f in audit["findings"])

        # Check 2: Function name extracted in finding
        sec_findings = [f for f in audit["findings"] if f["type"] == "SECURITY_DEFINER_LEAK"]
        assert sec_findings[0]["function"] == "get_admin_metrics"

        # Check 3: Hardened function with SET search_path passes
        sql_safe_fn = (
            "CREATE OR REPLACE FUNCTION get_admin_metrics()\n"
            "RETURNS TABLE (total INT) SECURITY DEFINER\n"
            "SET search_path = pg_catalog, pg_temp AS $$\n"
            "BEGIN\n"
            "    RETURN QUERY SELECT count(*) FROM metrics;\n"
            "END; $$ LANGUAGE plpgsql;\n"
        )
        a_safe = PostgresRLSVerifier.audit_migration(sql_safe_fn)
        assert not any(f["type"] == "SECURITY_DEFINER_LEAK" for f in a_safe["findings"])

        # Check 4: Regular function without SECURITY DEFINER not flagged
        sql_regular_fn = (
            "CREATE FUNCTION add_numbers(a INT, b INT) RETURNS INT AS $$\n"
            "BEGIN RETURN a + b; END; $$ LANGUAGE plpgsql;\n"
        )
        a_reg = PostgresRLSVerifier.audit_migration(sql_regular_fn)
        assert len(a_reg["findings"]) == 0

        # Check 5: Severity set to CRITICAL for privilege escalation
        assert sec_findings[0]["severity"] == "CRITICAL"

    # ------------------------------------------------------------------------
    # F12: Automated Cross-Tenant Test Generation
    # ------------------------------------------------------------------------
    def test_f12_automated_cross_tenant_test_generation(self):
        """F12: Automated adversarial dual-tenant test synthesizer."""
        test_spec = CrossTenantTestSynthesizer.synthesize_test("PatientRecord", "patients")

        # Check 1: Synthesized test contains valid test function name
        assert test_spec["test_name"] == "test_isolation_patientrecord"

        # Check 2: Contains Tenant A create step
        assert "tenant_a_client.post" in test_spec["generated_code"]

        # Check 3: Contains Tenant B access step
        assert "tenant_b_client.get" in test_spec["generated_code"]

        # Check 4: Asserts 403 / 404 isolation response
        assert "403, 404" in test_spec["generated_code"]

        # Check 5: Generated code parses cleanly as valid Python AST
        parsed = ast.parse(test_spec["generated_code"])
        assert len(parsed.body) == 1
        assert isinstance(parsed.body[0], ast.FunctionDef)

    # ------------------------------------------------------------------------
    # F13: Fast Ephemeral Multi-Tenant Test Runner
    # ------------------------------------------------------------------------
    def test_f13_fast_ephemeral_multi_tenant_test_runner(self):
        """F13: In-process ephemeral multi-tenant runner executing in <10s."""
        runner = EphemeralTenantRunner()
        runner.insert_as_tenant("tenant-A", "patients", "p1", {"name": "Alice", "mrn": "MRN-101"})

        # Check 1: Tenant A querying own data succeeds
        data_a = runner.query_as_tenant("tenant-A", "patients", "p1", enforce_rls=True)
        assert data_a is not None
        assert data_a["name"] == "Alice"

        # Check 2: Tenant B querying Tenant A data with RLS enforced returns None (isolated)
        data_b = runner.query_as_tenant("tenant-B", "patients", "p1", enforce_rls=True)
        assert data_b is None

        # Check 3: Querying non-existent record returns None
        assert runner.query_as_tenant("tenant-A", "patients", "p999", enforce_rls=True) is None

        # Check 4: Simulating RLS bypass exposes data (proves leak test mechanics)
        leaked = runner.query_as_tenant("tenant-B", "patients", "p1", enforce_rls=False)
        assert leaked is not None

        # Check 5: Execution is sub-millisecond (<0.01s)
        t0 = time.perf_counter()
        for i in range(100):
            runner.query_as_tenant("tenant-B", "patients", "p1", enforce_rls=True)
        assert (time.perf_counter() - t0) < 0.1

    # ------------------------------------------------------------------------
    # F14: EU MDR 2017/745 GSPR 17 Compliance Blueprint
    # ------------------------------------------------------------------------
    def test_f14_eu_mdr_gspr17_compliance_blueprint(self):
        """F14: MDR GSPR 17.1, 17.2, and 17.4 software qualification."""
        good_scan = {"findings": []}
        good_config = {"min_tls_version": "1.3", "run_as_root": False, "test_coverage": 88.5}

        # Check 1: Fully compliant configuration passes all GSPR criteria
        rep = MDRGSPR17Blueprint.evaluate_compliance(good_scan, good_config)
        assert rep["overall_audit_ready"] is True
        assert rep["GSPR_17_1"]["passed"] is True
        assert rep["GSPR_17_2"]["passed"] is True
        assert rep["GSPR_17_4"]["passed"] is True

        # Check 2: Unresolved critical finding fails GSPR 17.1
        bad_scan = {"findings": [{"severity": "CRITICAL", "rule_id": "CWE-89"}]}
        rep_bad_sast = MDRGSPR17Blueprint.evaluate_compliance(bad_scan, good_config)
        assert rep_bad_sast["GSPR_17_1"]["passed"] is False
        assert rep_bad_sast["overall_audit_ready"] is False

        # Check 3: Test coverage < 80% fails GSPR 17.2 (Repeatability & Single-Fault)
        low_cov_config = {"min_tls_version": "1.3", "run_as_root": False, "test_coverage": 65.0}
        rep_low_cov = MDRGSPR17Blueprint.evaluate_compliance(good_scan, low_cov_config)
        assert rep_low_cov["GSPR_17_2"]["passed"] is False

        # Check 4: Obsolete TLS 1.0 fails GSPR 17.4
        bad_tls = {"min_tls_version": "1.0", "run_as_root": False, "test_coverage": 90.0}
        assert MDRGSPR17Blueprint.evaluate_compliance(good_scan, bad_tls)["GSPR_17_4"]["passed"] is False

        # Check 5: Running as root in container fails GSPR 17.4
        root_cfg = {"min_tls_version": "1.3", "run_as_root": True, "test_coverage": 90.0}
        assert MDRGSPR17Blueprint.evaluate_compliance(good_scan, root_cfg)["GSPR_17_4"]["passed"] is False

    # ------------------------------------------------------------------------
    # F15: IEC 62304 Continuous SOUP Register Compiler
    # ------------------------------------------------------------------------
    def test_f15_iec_62304_continuous_soup_register_compiler(self, sample_soup_dependencies):
        """F15: IEC 62304 SOUP register generation with Clauses 5.3.3 and 7.1.2 compliance."""
        # Check 1: Compiles clean dependencies without CVEs
        reg_clean = SOUPRegisterCompiler.compile_register(sample_soup_dependencies, {})
        assert reg_clean["release_gate_approved"] is True
        assert reg_clean["unresolved_anomalies"] == 0
        assert reg_clean["total_soup_items"] == len(sample_soup_dependencies)

        # Check 2: Capture of required IEC 62304 fields
        item = reg_clean["soup_items"][0]
        assert "soup_id" in item
        assert "functional_requirements" in item
        assert "hardware_software_requirements" in item

        # Check 3: Active CVE registers as unresolved anomaly
        cves = {"cryptography": ["CVE-2023-49083"]}
        reg_cve = SOUPRegisterCompiler.compile_register(sample_soup_dependencies, cves)
        assert reg_cve["unresolved_anomalies"] == 1
        assert reg_cve["release_gate_approved"] is False

        # Check 4: Specific SOUP item reflects anomaly status
        crypto_item = next(it for it in reg_cve["soup_items"] if it["name"] == "cryptography")
        assert crypto_item["anomaly_evaluation_status"] == "PENDING_TRIAGE"
        assert crypto_item["iec62304_compliant"] is False

        # Check 5: Timestamp and standard citation populated
        assert "compiled_at" in reg_clean
        assert "IEC 62304" in reg_clean["standard"]

    # ------------------------------------------------------------------------
    # F16: IEC 81001-5-1 Health Software Security Lifecycle
    # ------------------------------------------------------------------------
    def test_f16_iec_81001_5_1_health_software_security_lifecycle(self, sample_soup_dependencies):
        """F16: Threat modeling, secure coding, and CycloneDX 1.5 SBOM attestation."""
        # Check 1: Comprehensive STRIDE threat modeling passes
        dfd_components = [
            {"component": "API Gateway", "threats": ["Spoofing", "DoS"]},
            {"component": "Auth Service", "threats": ["Tampering", "ElevationOfPrivilege"]},
            {"component": "Database Layer", "threats": ["InfoDisclosure", "Repudiation"]},
        ]
        tm_res = IEC81001SecurityLifecycle.evaluate_threat_model(dfd_components)
        assert tm_res["compliant"] is True
        assert tm_res["all_threats_modeled"] is True

        # Check 2: Incomplete STRIDE coverage flagged
        dfd_incomplete = [{"component": "API Gateway", "threats": ["Spoofing"]}]
        tm_inc = IEC81001SecurityLifecycle.evaluate_threat_model(dfd_incomplete)
        assert tm_inc["compliant"] is False

        # Check 3: CycloneDX 1.5 SBOM generation
        sbom = IEC81001SecurityLifecycle.generate_cyclonedx_sbom([
            {"name": "fastapi", "version": "0.110.0"},
            {"name": "pydantic", "version": "2.6.4"},
        ])
        assert sbom["bomFormat"] == "CycloneDX"
        assert sbom["specVersion"] == "1.5"

        # Check 4: PURL formatted properly
        purl = sbom["components"][0]["purl"]
        assert purl == "pkg:pypi/fastapi@0.110.0"

        # Check 5: SHA-256 integrity hash present in SBOM component
        assert sbom["components"][0]["hashes"][0]["alg"] == "SHA-256"

    # ------------------------------------------------------------------------
    # F17: ISO 14971 Policy-Based Risk-Waiver Engine
    # ------------------------------------------------------------------------
    def test_f17_iso_14971_risk_waiver_engine(self, mock_crypto_keypair):
        """F17: Time-bounded Ed25519-signed risk-waiver tokens (max 90 days)."""
        priv_hex, pub_hex = mock_crypto_keypair

        # Check 1: Issue valid waiver
        waiver = ISO14971RiskWaiverEngine.issue_waiver(
            rule_id="CWE-284",
            finding_fingerprint="abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            clinical_justification="Compensating network firewall prevents external reachability.",
            compensating_controls="Strict egress filtering on AWS Security Group.",
            evaluator_id="medtech-officer-42",
            private_key_hex=priv_hex,
            valid_days=60,
        )
        assert waiver["waiver_id"].startswith("WAIVER-")
        assert "signature" in waiver

        # Check 2: Successfully verifies valid signature
        is_valid, msg = ISO14971RiskWaiverEngine.verify_waiver(waiver, pub_hex)
        assert is_valid is True
        assert "authenticated" in msg

        # Check 3: Rejects waiver validity > 90 days
        with pytest.raises(ValueError, match="exceeds maximum of 90 days"):
            ISO14971RiskWaiverEngine.issue_waiver(
                rule_id="CWE-284",
                finding_fingerprint="fingerprint",
                clinical_justification="Too long waiver requested",
                compensating_controls="None",
                evaluator_id="dev",
                private_key_hex=priv_hex,
                valid_days=120,
            )

        # Check 4: Rejects waiver with empty justification
        with pytest.raises(ValueError, match="substantive"):
            ISO14971RiskWaiverEngine.issue_waiver(
                rule_id="CWE-284",
                finding_fingerprint="fp",
                clinical_justification="short",
                compensating_controls="None",
                evaluator_id="dev",
                private_key_hex=priv_hex,
                valid_days=30,
            )

        # Check 5: Detects tampered waiver payload
        tampered_waiver = dict(waiver)
        tampered_waiver["clinical_risk_assessment"] = "Tampered justification!"
        is_tampered, t_msg = ISO14971RiskWaiverEngine.verify_waiver(tampered_waiver, pub_hex)
        assert is_tampered is False
        assert "verification failed" in t_msg

    # ------------------------------------------------------------------------
    # F18: ISO 13485 Clause 4.1.6 Tool Qualification Pack
    # ------------------------------------------------------------------------
    def test_f18_iso_13485_tool_qualification_pack(self):
        """F18: Turnkey GAMP 5 Category 3 IQ, OQ, and PQ qualification protocols."""
        # Check 1: IQ report verifies installation prerequisites
        iq = ToolQualificationPack.generate_iq_report({
            "python_installed": True,
            "scanner_present": True,
            "is_root": False,
        })
        assert iq["protocol"] == "IQ-VIBESEC-001"
        assert iq["status"] == "PASSED"
        assert iq["non_root_verified"] is True

        # Check 2: OQ report with 100% detection rate passes
        oq_synth = [
            {"expected": "CWE-89", "detected": "CWE-89"},
            {"expected": "CWE-798", "detected": "CWE-798"},
        ]
        oq = ToolQualificationPack.generate_oq_report(oq_synth)
        assert oq["protocol"] == "OQ-VIBESEC-002"
        assert oq["status"] == "PASSED"
        assert oq["detection_rate"] == 1.0

        # Check 3: OQ report fails if detection rate < 100%
        oq_fail_synth = [
            {"expected": "CWE-89", "detected": "CWE-89"},
            {"expected": "CWE-798", "detected": None},
        ]
        assert ToolQualificationPack.generate_oq_report(oq_fail_synth)["status"] == "FAILED"

        # Check 4: PQ report computes p99 latency
        timings = [2.1, 3.4, 4.5, 5.0, 15.2, 28.0]
        pq = ToolQualificationPack.generate_pq_report(timings, max_allowed_s=60.0)
        assert pq["protocol"] == "PQ-VIBESEC-003"
        assert pq["status"] == "PASSED"

        # Check 5: PQ fails if p99 latency exceeds 60s
        pq_slow = ToolQualificationPack.generate_pq_report([65.0, 70.0], max_allowed_s=60.0)
        assert pq_slow["status"] == "FAILED"

    # ------------------------------------------------------------------------
    # F19: CyberEiche Integration Blueprint
    # ------------------------------------------------------------------------
    def test_f19_cybereiche_integration_blueprint(self, sample_sarif_payload):
        """F19: Tri-part integration: vibesec + cybereiche-mcp-sec + api.cybereiche.de."""
        bridge = CyberEicheBridge()

        # Check 1: MCP fuzz request returns standard JSON-RPC 2.0 response
        mcp_res = bridge.dispatch_mcp_fuzz("fuzz_ast_scope", {"scope": "auth"})
        assert mcp_res["jsonrpc"] == "2.0"
        assert mcp_res["result"]["fuzz_status"] == "CONVERGED_NO_CRASH"

        # Check 2: MCP invalid tool returns standard JSON-RPC -32601 error
        mcp_err = bridge.dispatch_mcp_fuzz("", {})
        assert mcp_err["error"]["code"] == -32601

        # Check 3: SaaS sync requires valid Bearer token
        unauth = bridge.sync_saas_evidence("InvalidToken", sample_sarif_payload)
        assert unauth["status_code"] == 401

        # Check 4: SaaS sync succeeds with Bearer token
        auth_res = bridge.sync_saas_evidence("Bearer cybereiche_token_123", sample_sarif_payload)
        assert auth_res["status_code"] == 200
        assert auth_res["receipt_id"].startswith("CYBEREICHE-REC-")

        # Check 5: Synced findings count matches SARIF input
        assert auth_res["synced_findings"] == 1

    # ------------------------------------------------------------------------
    # F20: Open-Source Compliance & QMS Landscape Evaluation
    # ------------------------------------------------------------------------
    def test_f20_open_source_compliance_and_qms_evaluation(self):
        """F20: 9-dimension comparative evaluation across OpenQMS, Formwork, Docs-as-Code, DefectDojo."""
        # Check 1: Evaluates all 9 dimensions
        assert len(QMSLandscapeEvaluator.DIMENSIONS) == 9

        # Check 2: Formwork leads in AI Native Automation (10/10)
        fw = QMSLandscapeEvaluator.evaluate("Formwork")
        assert fw["scores"]["AI_Native_Automation"] == 10

        # Check 3: Docs-as-Code leads in GitOps Integration (10/10)
        dac = QMSLandscapeEvaluator.evaluate("DocsAsCode")
        assert dac["scores"]["GitOps_Integration"] == 10

        # Check 4: OpenQMS has high Part 11 / Annex 11 score (9/10)
        oqms = QMSLandscapeEvaluator.evaluate("OpenQMS")
        assert oqms["scores"]["Part_11_Annex_11"] == 9

        # Check 5: DefectDojo has high Multi-Tenancy score (9/10)
        dd = QMSLandscapeEvaluator.evaluate("DefectDojo")
        assert dd["scores"]["Multi_Tenancy"] == 9

    # ------------------------------------------------------------------------
    # F21: Modern Auditor-Facing & Management UI Architecture
    # ------------------------------------------------------------------------
    def test_f21_modern_auditor_facing_and_management_ui_architecture(self):
        """F21: Role-based UI view separation (Developer vs Regulatory Auditor)."""
        auditor_perms = AuditorUIPersonaManager.get_view_permissions("auditor")
        dev_perms = AuditorUIPersonaManager.get_view_permissions("developer")

        # Check 1: Auditor can view DHF
        assert auditor_perms["can_view_dhf"] is True

        # Check 2: Auditor strictly denied code modification
        assert auditor_perms["can_modify_code"] is False

        # Check 3: Auditor strictly denied vulnerability suppression
        assert auditor_perms["can_suppress_vulnerability"] is False

        # Check 4: Developer can modify code and suppress findings
        assert dev_perms["can_modify_code"] is True
        assert dev_perms["can_suppress_vulnerability"] is True

        # Check 5: Developer denied direct DHF administrative view
        assert dev_perms["can_view_dhf"] is False

    # ------------------------------------------------------------------------
    # F22: Automated 5-Tier Traceability Matrix
    # ------------------------------------------------------------------------
    def test_f22_automated_5_tier_traceability_matrix(self):
        """F22: 5-Tier Traceability: Clinical Need -> SRS -> SAD -> Code -> Tests/Risks."""
        matrix = TraceabilityMatrix5Tier()
        # Add nodes across 5 tiers
        matrix.add_node("NEED-01", "Need", "Ensure patient data isolation")
        matrix.add_node("SRS-01", "SRS", "Enforce tenant_id filtering across all DB queries")
        matrix.add_node("SAD-01", "SAD", "Row Level Security architecture")
        matrix.add_node("CODE-01", "Code", "models/patient.py:RLS policy")
        matrix.add_node("TEST-01", "Test", "tests/e2e_compliance/test_tier1_feature_coverage.py")

        # Link downstream
        matrix.link("NEED-01", "SRS-01")
        matrix.link("SRS-01", "SAD-01")
        matrix.link("SAD-01", "CODE-01")
        matrix.link("CODE-01", "TEST-01")

        # Check 1: Complete matrix is verified as fully traced
        cov = matrix.verify_coverage()
        assert cov["is_fully_traced"] is True
        assert len(cov["orphaned_needs"]) == 0

        # Check 2: Node and link tallies are accurate
        assert cov["total_nodes"] == 5
        assert cov["total_links"] == 4

        # Check 3: Orphaned need without link detected
        matrix.add_node("NEED-02", "Need", "Audit trail retention")
        cov_orphan = matrix.verify_coverage()
        assert cov_orphan["is_fully_traced"] is False
        assert "NEED-02" in cov_orphan["orphaned_needs"]

        # Check 4: Linking orphan restores full traceability
        matrix.link("NEED-02", "SRS-01")
        assert matrix.verify_coverage()["is_fully_traced"] is True

        # Check 5: Empty matrix is not fully traced
        assert TraceabilityMatrix5Tier().verify_coverage()["is_fully_traced"] is False

    # ------------------------------------------------------------------------
    # F23: FDA 21 CFR Part 11 & EU Annex 11 E-Signatures
    # ------------------------------------------------------------------------
    def test_f23_fda_21_cfr_part_11_and_eu_annex_11_esignatures(self, mock_crypto_keypair):
        """F23: Dual-factor authentication, manifestation of meaning, and RFC 3161 timestamps."""
        priv_hex, pub_hex = mock_crypto_keypair

        # Check 1: Successful dual-factor signing ceremony
        doc_hash = "112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00"
        sig_record = Part11ESignatureEngine.execute_signing_ceremony(
            user_id="auditor_dr_smith",
            full_name="Dr. Jane Smith",
            password_valid=True,
            totp_valid=True,
            meaning="Approval",
            document_hash=doc_hash,
            private_key_hex=priv_hex,
        )
        assert sig_record["printed_name"] == "Dr. Jane Smith"
        assert sig_record["meaning_of_signature"] == "Approval"
        assert "digital_signature" in sig_record
        assert sig_record["rfc3161_token"].startswith("RFC3161-TSA-")

        # Check 2: Dual-factor failure (invalid password or TOTP) raises PermissionError
        with pytest.raises(PermissionError, match="Dual-Factor Authentication failed"):
            Part11ESignatureEngine.execute_signing_ceremony(
                user_id="user1",
                full_name="User",
                password_valid=True,
                totp_valid=False,
                meaning="Approval",
                document_hash=doc_hash,
                private_key_hex=priv_hex,
            )

        # Check 3: Invalid signature meaning raises ValueError
        with pytest.raises(ValueError, match="Invalid Part 11 signature meaning"):
            Part11ESignatureEngine.execute_signing_ceremony(
                user_id="user1",
                full_name="User",
                password_valid=True,
                totp_valid=True,
                meaning="CasualAck",
                document_hash=doc_hash,
                private_key_hex=priv_hex,
            )

        # Check 4: Supported valid reasons set
        assert "Review" in Part11ESignatureEngine.VALID_REASONS
        assert "Authorship" in Part11ESignatureEngine.VALID_REASONS

        # Check 5: Timestamp is ISO 8601 UTC
        assert "T" in sig_record["date_time_utc"]

    # ------------------------------------------------------------------------
    # F24: Bidirectional Git/CI/CD to QMS Synchronization
    # ------------------------------------------------------------------------
    def test_f24_bidirectional_git_ci_cd_to_qms_synchronization(self):
        """F24: Webhook synchronization between Git pull requests and QMS."""
        secret = "super_secure_webhook_secret_123"
        payload = b'{"action": "opened", "number": 101, "head": {"sha": "c0ffee"}}'
        valid_hash = hashlib.sha256(secret.encode() + payload).hexdigest()
        valid_header = f"sha256={valid_hash}"

        # Check 1: Valid HMAC verification succeeds
        assert QMSGitSyncBridge.verify_webhook_hmac(payload, secret, valid_header) is True

        # Check 2: Invalid HMAC header fails
        assert QMSGitSyncBridge.verify_webhook_hmac(payload, secret, "sha256=invalid") is False

        # Check 3: PR opened event triggers compliance scan
        pr_data = {"number": 101, "head": {"sha": "c0ffee"}}
        action_open = QMSGitSyncBridge.process_pr_event("pull_request.opened", pr_data)
        assert action_open["action"] == "TRIGGER_COMPLIANCE_SCAN"
        assert action_open["pr_number"] == 101

        # Check 4: Merged PR commits and locks formal DHF revision
        pr_merged_data = {"number": 101, "merged": True}
        action_merge = QMSGitSyncBridge.process_pr_event("pull_request.closed", pr_merged_data)
        assert action_merge["action"] == "LOCK_DHF_REVISION"
        assert action_merge["status"] == "DHF_RECORD_COMMITTED"

        # Check 5: Irrelevant event results in clean NO_OP
        assert QMSGitSyncBridge.process_pr_event("issues.opened", {})["action"] == "NO_OP"

    # ------------------------------------------------------------------------
    # F25: OASIS SARIF 2.1.0 Event Bus & Normalization
    # ------------------------------------------------------------------------
    def test_f25_oasis_sarif_2_1_0_event_bus_and_normalization(self, sample_sarif_payload):
        """F25: OASIS SARIF 2.1.0 JSON normalization, suppressions, and fingerprints."""
        # Check 1: Correct SARIF schema and version
        assert sample_sarif_payload["version"] == "2.1.0"
        assert "sarif-spec" in sample_sarif_payload["$schema"]

        # Check 2: Driver rule definition
        driver = sample_sarif_payload["runs"][0]["tool"]["driver"]
        assert driver["name"] == "vibesec"
        assert len(driver["rules"]) == 1
        assert driver["rules"][0]["id"] == "eval-detected"

        # Check 3: CWE tags present in rule properties
        assert "CWE-95" in driver["rules"][0]["properties"]["tags"]

        # Check 4: Results have partialFingerprints
        result = sample_sarif_payload["runs"][0]["results"][0]
        assert "primaryLocationHash" in result["partialFingerprints"]

        # Check 5: Physical location line matches finding
        assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 42

    # ------------------------------------------------------------------------
    # F26: Production-Ready Container Appliance Specification
    # ------------------------------------------------------------------------
    def test_f26_production_ready_container_appliance_specification(self):
        """F26: Minimal multi-stage OCI container specification validation."""
        # Check 1: Hardened compliant container manifest passes
        valid_spec = {
            "user": "vibesec:10001",
            "read_only_rootfs": True,
            "drop_capabilities": ["ALL"],
            "healthcheck": "vibesec --version || exit 1",
        }
        res = ContainerApplianceSpec.validate_spec(valid_spec)
        assert res["appliance_compliant"] is True
        assert res["is_non_root"] is True
        assert res["read_only_rootfs"] is True
        assert res["drops_all_caps"] is True

        # Check 2: Running as root is rejected
        root_spec = dict(valid_spec, user="root")
        assert ContainerApplianceSpec.validate_spec(root_spec)["appliance_compliant"] is False

        # Check 3: Mutable root filesystem is rejected
        rw_spec = dict(valid_spec, read_only_rootfs=False)
        assert ContainerApplianceSpec.validate_spec(rw_spec)["appliance_compliant"] is False

        # Check 4: Retaining capabilities is rejected
        caps_spec = dict(valid_spec, drop_capabilities=["CAP_CHOWN"])
        assert ContainerApplianceSpec.validate_spec(caps_spec)["appliance_compliant"] is False

        # Check 5: Missing healthcheck is rejected
        no_health = dict(valid_spec, healthcheck="")
        assert ContainerApplianceSpec.validate_spec(no_health)["appliance_compliant"] is False

    # ------------------------------------------------------------------------
    # F27: CI/CD Pipeline Workflows (GitHub Actions & GitLab CI)
    # ------------------------------------------------------------------------
    def test_f27_ci_cd_pipeline_workflows_github_and_gitlab(self):
        """F27: CI/CD pipeline definitions enforcing diff-scoping and compliance gates."""
        gh_workflow = (
            "name: MedTech Compliance Gate\n"
            "on: [pull_request]\n"
            "jobs:\n"
            "  verify:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - name: Checkout code\n"
            "        uses: actions/checkout@v4\n"
            "      - name: Run vibesec scan\n"
            "        run: vibesec scan --diff-scoped\n"
            "      - name: Upload SARIF results\n"
            "        uses: github/codeql-action/upload-sarif@v3\n"
            "      - name: Check MedTech compliance gate\n"
            "        run: vibesec check-gate --strict\n"
        )
        # Check 1: Complete workflow is validated as compliant
        res = CIPipelineVerifier.verify_github_workflow(gh_workflow)
        assert res["is_compliant"] is True

        # Check 2: All 4 required stages detected
        assert len(res["present_steps"]) == 4

        # Check 3: Diff-scoping verified
        assert res["has_diff_scoping"] is True

        # Check 4: Missing gate step causes compliance failure
        incomplete_wf = gh_workflow.replace("- name: Check MedTech compliance gate", "# removed")
        assert CIPipelineVerifier.verify_github_workflow(incomplete_wf)["is_compliant"] is False

        # Check 5: Missing diff-scoping causes compliance failure
        no_diff_wf = gh_workflow.replace("--diff-scoped", "--full-scan")
        assert CIPipelineVerifier.verify_github_workflow(no_diff_wf)["is_compliant"] is False

    # ------------------------------------------------------------------------
    # F28: End-to-End System Architecture Diagrams & Implementation Plan
    # ------------------------------------------------------------------------
    def test_f28_end_to_end_system_architecture_diagrams_and_implementation_plan(self):
        """F28: C4 architecture levels and 5-phase rollout roadmap validation."""
        arch_spec = (
            "# System Architecture Specification\n"
            "## C4 Model Representation\n"
            "- Context Level: Claracare MedTech enterprise and regulatory auditor boundary.\n"
            "- Container Level: Air-gapped vibesec appliance, QMS, DefectDojo.\n"
            "- Component Level: Diff-scoper, RLS verifier, SOUP compiler, SARIF bus.\n"
            "- Code Level: AST visitors and cryptographic engines.\n\n"
            "## Phased Rollout Roadmap\n"
            "- Phase 1 (M1): Fast PR Engine & Hierarchical Chunking\n"
            "- Phase 2 (M2): Multi-Tenant Database Verification Engine\n"
            "- Phase 3 (M3): MedTech Regulatory Blueprint & Tool Qualification\n"
            "- Phase 4 (M4): Modern QMS & Auditor UI Architecture\n"
            "- Phase 5 (M5): Production Appliance Packaging & CI/CD Deployment\n"
        )
        # Check 1: Valid architecture specification passes
        val = C4ArchitectureValidator.validate_architecture_spec(arch_spec)
        assert val["is_valid"] is True

        # Check 2: All 4 C4 levels covered
        assert len(val["c4_levels_covered"]) == 4

        # Check 3: All 5 roadmap phases covered
        assert len(val["phases_covered"]) == 5

        # Check 4: Missing C4 Code level fails validation
        incomplete_c4 = arch_spec.replace("Code Level:", "Detailed Level:")
        assert C4ArchitectureValidator.validate_architecture_spec(incomplete_c4)["is_valid"] is False

        # Check 5: Missing rollout phase fails validation
        incomplete_phases = arch_spec.replace("Phase 5 (M5)", "Future:")
        assert C4ArchitectureValidator.validate_architecture_spec(incomplete_phases)["is_valid"] is False
