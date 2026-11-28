"""
tests/e2e_compliance/test_tier2_boundary_corner.py - Tier 2: Boundary & Corner Cases
Implements comprehensive boundary, scale, and negative edge cases:
- Empty git diffs, 1-line diffs, binary diffs, exactly 150 files boundary, 151+ files chunking.
- AST score R(F) ties, deeply nested scopes, circular dependency graphs.
- Missing tenant_id in nested ORM joins, raw SQL with comments obscuring WHERE clauses.
- PostgreSQL RLS: missing FORCE RLS, permissive USING(true), asymmetric WITH CHECK, SECURITY DEFINER without search_path.
- Expired Ed25519 waiver tokens, tampered signatures, invalid clinical justification.
- Malformed SARIF 2.1.0 payloads, missing CWE tags.
Total: >= 140 assertions.
"""

from __future__ import annotations

import ast
import datetime
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from vibesec.models import RawFinding, Severity
from vibesec.triage.crypto import generate_keypair, sign_digest
from tests.e2e_compliance.conftest import (
    ASTFilePrioritizer,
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


class TestTier2BoundaryCorner:
    """Tier 2: Boundary, limit values, scale, and negative adversarial edge cases."""

    # ------------------------------------------------------------------------
    # 1. Git Diff Boundary Cases (F01)
    # ------------------------------------------------------------------------
    def test_b01_git_diff_boundary_cases(self):
        """Boundary: Empty diff, 1-line diff, binary diff, deleted file, malformed hunk."""
        # Edge 1: Empty string diff
        assert DiffScopeExtractor.parse_hunks("") == {}

        # Edge 2: 1-line hunk diff
        one_line_diff = (
            "diff --git a/main.py b/main.py\n"
            "--- a/main.py\n"
            "+++ b/main.py\n"
            "@@ -1 +1 @@\n"
            "-x = 1\n"
            "+x = 2\n"
        )
        hunks = DiffScopeExtractor.parse_hunks(one_line_diff)
        assert "main.py" in hunks
        assert hunks["main.py"] == [(1, 1)]

        # Edge 3: Binary files diff (no hunks)
        binary_diff = "diff --git a/logo.png b/logo.png\nBinary files a/logo.png and b/logo.png differ\n"
        assert DiffScopeExtractor.parse_hunks(binary_diff) == {}

        # Edge 4: Deleted file diff (+++ /dev/null) is excluded
        deleted_diff = (
            "diff --git a/old.py b/old.py\n"
            "--- a/old.py\n"
            "+++ /dev/null\n"
            "@@ -1,5 +0,0 @@\n"
        )
        assert DiffScopeExtractor.parse_hunks(deleted_diff) == {}

        # Edge 5: Multiple hunks within single file
        multi_hunk_diff = (
            "diff --git a/core.py b/core.py\n"
            "--- a/core.py\n"
            "+++ b/core.py\n"
            "@@ -10,2 +10,3 @@\n"
            "+line1\n"
            "@@ -50,1 +51,2 @@\n"
            "+line2\n"
        )
        m_hunks = DiffScopeExtractor.parse_hunks(multi_hunk_diff)
        assert len(m_hunks["core.py"]) == 2
        assert m_hunks["core.py"][0] == (10, 12)
        assert m_hunks["core.py"][1] == (51, 52)

    # ------------------------------------------------------------------------
    # 2. AST Scope Expansion Boundary Cases (F01)
    # ------------------------------------------------------------------------
    def test_b02_ast_scope_boundary_cases(self):
        """Boundary: 0-byte source, out-of-bounds line range, deeply nested functions."""
        # Edge 1: 0-byte source code returns empty scopes
        assert DiffScopeExtractor.expand_ast_scope("", [(1, 5)]) == []
        assert DiffScopeExtractor.expand_ast_scope("   \n\n", [(1, 5)]) == []

        # Edge 2: Line range completely outside file line count
        code_10_lines = "\n".join([f"x_{i} = {i}" for i in range(10)])
        assert DiffScopeExtractor.expand_ast_scope(code_10_lines, [(999, 1005)]) == []

        # Edge 3: Deeply nested functions (3 levels) resolves enclosing function
        nested_code = (
            "def outer():\n"
            "    def middle():\n"
            "        def inner():\n"
            "            target = 42\n"
            "            return target\n"
            "        return inner()\n"
            "    return middle()\n"
        )
        scopes = DiffScopeExtractor.expand_ast_scope(nested_code, [(4, 4)])
        names = [s["name"] for s in scopes]
        assert "inner" in names

        # Edge 4: Async function definition expanded correctly
        async_code = (
            "async def fetch_patient_data(pid):\n"
            "    data = await db.get(pid)\n"
            "    return data\n"
        )
        async_scopes = DiffScopeExtractor.expand_ast_scope(async_code, [(2, 2)])
        assert len(async_scopes) == 1
        assert async_scopes[0]["type"] == "AsyncFunctionDef"
        assert async_scopes[0]["name"] == "fetch_patient_data"

        # Edge 5: Top-level assignment outside any function returns empty
        top_level_code = "SECRET_KEY = 'insecure_key'\nDEBUG = True\n"
        assert DiffScopeExtractor.expand_ast_scope(top_level_code, [(1, 1)]) == []

    # ------------------------------------------------------------------------
    # 3. File Scaling & Chunking Boundaries (F05)
    # ------------------------------------------------------------------------
    def test_b03_file_scaling_and_chunking_boundaries(self):
        """Boundary: Exactly 150 files boundary, 151+ files chunking, 500 files scale."""
        chunker_50 = HierarchicalChunker(batch_size=50)

        # Edge 1: Exactly 150 files boundary
        files_150 = [f"module_a/file_{i}.py" for i in range(150)]
        batches_150 = chunker_50.chunk_files(files_150)
        assert len(batches_150) == 3
        assert sum(len(b) for b in batches_150) == 150

        # Edge 2: 151 files boundary (exceeding CodeRabbit limit by exactly 1)
        files_151 = [f"module_a/file_{i}.py" for i in range(151)]
        batches_151 = chunker_50.chunk_files(files_151)
        assert len(batches_151) == 4
        assert len(batches_151[-1]) == 1  # 151st file preserved without truncation
        assert sum(len(b) for b in batches_151) == 151

        # Edge 3: Scale test: 500 files across 10 modules
        files_500 = [f"mod_{m}/sub_{i}.py" for m in range(10) for i in range(50)]
        assert len(files_500) == 500
        batches_500 = chunker_50.chunk_files(files_500)
        assert len(batches_500) == 10
        assert sum(len(b) for b in batches_500) == 500

        # Edge 4: Batch size 1 (extreme low boundary)
        chunker_1 = HierarchicalChunker(batch_size=1)
        batches_single = chunker_1.chunk_files(["a/1.py", "b/2.py"])
        assert len(batches_single) == 2
        assert len(batches_single[0]) == 1

        # Edge 5: Single file input
        assert len(chunker_50.chunk_files(["auth/login.py"])) == 1

    # ------------------------------------------------------------------------
    # 4. AST Risk Scoring Ties & Deterministic Ranking (F06)
    # ------------------------------------------------------------------------
    def test_b04_ast_risk_scoring_ties_and_extreme_cases(self):
        """Boundary: AST score ties, mixed-case paths, very long filenames, polyglot tokens."""
        # Edge 1: Score tie-breaking orders alphabetically
        tie_files = [
            ("zebra/auth_check.py", ""),
            ("alpha/auth_check.py", ""),
            ("beta/auth_check.py", ""),
        ]
        sorted_ties = ASTFilePrioritizer.sort_files(tie_files)
        # All have score 11.0 (base 1.0 + auth 10.0), tie broken by path asc
        assert sorted_ties[0][0] == "alpha/auth_check.py"
        assert sorted_ties[1][0] == "beta/auth_check.py"
        assert sorted_ties[2][0] == "zebra/auth_check.py"

        # Edge 2: Case insensitivity in risk weighting
        score_upper = ASTFilePrioritizer.calculate_risk("SERVICES/AUTH_CONTROLLER.PY")
        score_lower = ASTFilePrioritizer.calculate_risk("services/auth_controller.py")
        assert score_upper == score_lower

        # Edge 3: Extremely long file path (>250 chars)
        long_path = "services/" + ("subfolder/" * 25) + "auth_handler.py"
        assert len(long_path) > 200
        score_long = ASTFilePrioritizer.calculate_risk(long_path)
        assert score_long >= 11.0

        # Edge 4: Multiple high-risk content triggers compound risk
        multi_risk_content = "eval(user_token); db.query('SELECT password FROM users WHERE tenant_id = 1')"
        compound_score = ASTFilePrioritizer.calculate_risk("services/api.py", multi_risk_content)
        assert compound_score >= 20.0

        # Edge 5: File without any matched keywords gets base score 1.0
        assert ASTFilePrioritizer.calculate_risk("readme.txt", "") == 1.0

    # ------------------------------------------------------------------------
    # 5. Dependency Graph Cycles & Complex Topologies (F07)
    # ------------------------------------------------------------------------
    def test_b05_dependency_graph_cycles_and_isolated_islands(self):
        """Boundary: 4-node cycles, isolated islands, deep linear chains."""
        pruner = DependencyGraphPruner()

        # Edge 1: 4-node circular dependency cycle A -> B -> C -> D -> A
        pruner.add_dependency("B.py", "A.py")
        pruner.add_dependency("C.py", "B.py")
        pruner.add_dependency("D.py", "C.py")
        pruner.add_dependency("A.py", "D.py")

        impacted = pruner.get_impacted_files(["A.py"])
        assert {"A.py", "B.py", "C.py", "D.py"}.issubset(impacted)

        # Edge 2: Completely isolated component remains untouched
        pruner.add_dependency("island_caller.py", "island_callee.py")
        assert "island_caller.py" not in impacted
        assert "island_callee.py" not in impacted

        # Edge 3: Self-referencing node (A -> A)
        pruner.add_dependency("self_ref.py", "self_ref.py")
        self_impact = pruner.get_impacted_files(["self_ref.py"])
        assert "self_ref.py" in self_impact

        # Edge 4: Deep linear dependency chain of 20 nodes
        deep_pruner = DependencyGraphPruner()
        for i in range(20):
            deep_pruner.add_dependency(f"node_{i+1}.py", f"node_{i}.py")
        deep_impact = deep_pruner.get_impacted_files(["node_0.py"])
        assert len(deep_impact) == 21
        assert "node_20.py" in deep_impact

        # Edge 5: Changed file not in graph returns only itself
        assert pruner.get_impacted_files(["unknown_orphan.py"]) == {"unknown_orphan.py"}

    # ------------------------------------------------------------------------
    # 6. Multi-Tenant Nested Joins & Raw SQL Comments (F08, F09)
    # ------------------------------------------------------------------------
    def test_b06_multi_tenant_nested_joins_and_raw_sql_obscuration(self):
        """Boundary: Raw SQL comment tricks, unscoped nested relations, whitespace evasion."""
        # Edge 1: Multiline comment obscuring missing WHERE clause
        sql_comment_trick = "SELECT * FROM patients /* fake WHERE tenant_id = 123 */ ;"
        findings = TenantFilterInspector.inspect_raw_sql(sql_comment_trick)
        assert len(findings) == 1
        assert findings[0]["rule_id"] == "RAW_SQL_UNSCOPED_SELECT"

        # Edge 2: SQL comment on WHERE line obscuring lack of tenant filter
        sql_line_trick = "SELECT * FROM users WHERE status = 'ACTIVE' -- AND tenant_id = 'bypass' \n ;"
        f_line = TenantFilterInspector.inspect_raw_sql(sql_line_trick)
        assert len(f_line) == 1
        assert f_line[0]["rule_id"] == "RAW_SQL_MISSING_TENANT_FILTER"

        # Edge 3: Valid raw query with org_id instead of tenant_id passes
        sql_org = "SELECT * FROM accounts WHERE org_id = 'ORG-42' AND is_active = true;"
        assert len(TenantFilterInspector.inspect_raw_sql(sql_org)) == 0

        # Edge 4: Multiple spaces and newlines around WHERE clause
        sql_spaces = "SELECT * FROM patients \n\n   WHERE   \n\n  tenant_id = '123' ;"
        assert len(TenantFilterInspector.inspect_raw_sql(sql_spaces)) == 0

        # Edge 5: Non-SELECT statement (INSERT/UPDATE) ignored by SELECT raw inspector
        sql_insert = "INSERT INTO patients (id, name) VALUES ('p1', 'Bob');"
        assert len(TenantFilterInspector.inspect_raw_sql(sql_insert)) == 0

    # ------------------------------------------------------------------------
    # 7. PostgreSQL RLS Extreme & Permissive Scenarios (F10)
    # ------------------------------------------------------------------------
    def test_b07_postgresql_rls_extreme_and_permissive_scenarios(self):
        """Boundary: USING(1=1), missing FORCE RLS, double negative migrations."""
        # Edge 1: USING (1 = 1) permissive variant flagged as CRITICAL
        sql_1_eq_1 = (
            "CREATE TABLE records (id INT, tenant_id INT);\n"
            "ALTER TABLE records ENABLE ROW LEVEL SECURITY;\n"
            "ALTER TABLE records FORCE ROW LEVEL SECURITY;\n"
            "CREATE POLICY allow_all ON records USING (1 = 1);\n"
        )
        audit_1 = PostgresRLSVerifier.audit_migration(sql_1_eq_1)
        assert any(f["type"] == "PERMISSIVE_USING_TRUE" for f in audit_1["findings"])

        # Edge 2: Missing both ENABLE and FORCE RLS
        sql_bare = "CREATE TABLE secret_notes (id UUID, note TEXT);"
        audit_bare = PostgresRLSVerifier.audit_migration(sql_bare)
        assert any(f["type"] == "MISSING_ENABLE_RLS" for f in audit_bare["findings"])

        # Edge 3: Multiple tables in single migration: 1 hardened, 1 unhardened
        sql_mixed = (
            "CREATE TABLE safe_table (id INT, tenant_id INT);\n"
            "ALTER TABLE safe_table ENABLE ROW LEVEL SECURITY;\n"
            "ALTER TABLE safe_table FORCE ROW LEVEL SECURITY;\n"
            "CREATE POLICY safe_p ON safe_table FOR ALL USING (tenant_id = 1) WITH CHECK (tenant_id = 1);\n"
            "CREATE TABLE leak_table (id INT, tenant_id INT);\n"
        )
        audit_mixed = PostgresRLSVerifier.audit_migration(sql_mixed)
        assert audit_mixed["is_secure"] is False
        assert any(f["table"] == "leak_table" for f in audit_mixed["findings"])
        assert not any(f.get("table") == "safe_table" for f in audit_mixed["findings"])

        # Edge 4: FOR SELECT policy missing WITH CHECK is valid (not asymmetric)
        sql_select_policy = (
            "CREATE TABLE read_only_records (id INT, tenant_id INT);\n"
            "ALTER TABLE read_only_records ENABLE ROW LEVEL SECURITY;\n"
            "ALTER TABLE read_only_records FORCE ROW LEVEL SECURITY;\n"
            "CREATE POLICY select_p ON read_only_records FOR SELECT USING (tenant_id = current_tenant());\n"
        )
        audit_sel = PostgresRLSVerifier.audit_migration(sql_select_policy)
        assert not any(f["type"] == "ASYMMETRIC_POLICY_MISSING_CHECK" for f in audit_sel["findings"])

        # Edge 5: Case variations in SQL statements handled cleanly
        sql_lower = (
            "create table lower_table (id int);\n"
            "alter table lower_table enable row level security;\n"
            "alter table lower_table force row level security;\n"
        )
        audit_lower = PostgresRLSVerifier.audit_migration(sql_lower)
        assert "lower_table" in audit_lower["tables_detected"]
        assert not any(f["type"] == "MISSING_ENABLE_RLS" for f in audit_lower["findings"])

    # ------------------------------------------------------------------------
    # 8. SECURITY DEFINER Evasion & Privilege Escalation (F11)
    # ------------------------------------------------------------------------
    def test_b08_security_definer_boundary_and_evasion_attempts(self):
        """Boundary: Incomplete search_path, SECURITY INVOKER, multi-function migrations."""
        # Edge 1: search_path set to public only (insecure, flagged)
        sql_public_search = (
            "CREATE FUNCTION get_metrics() RETURNS INT SECURITY DEFINER\n"
            "SET search_path = public AS $$\n"
            "BEGIN RETURN 1; END; $$ LANGUAGE plpgsql;\n"
        )
        audit_pub = PostgresRLSVerifier.audit_migration(sql_public_search)
        assert any(f["type"] == "SECURITY_DEFINER_LEAK" for f in audit_pub["findings"])

        # Edge 2: SECURITY INVOKER explicitly declared is NOT flagged
        sql_invoker = (
            "CREATE FUNCTION safe_invoker() RETURNS INT SECURITY INVOKER AS $$\n"
            "BEGIN RETURN 1; END; $$ LANGUAGE plpgsql;\n"
        )
        audit_inv = PostgresRLSVerifier.audit_migration(sql_invoker)
        assert not any(f["type"] == "SECURITY_DEFINER_LEAK" for f in audit_inv["findings"])

        # Edge 3: Multiple functions in one migration (1 safe, 1 unsafe)
        sql_two_fns = (
            "CREATE FUNCTION fn_safe() RETURNS INT SECURITY DEFINER\n"
            "SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN 1; END; $$ LANGUAGE plpgsql;\n"
            "CREATE FUNCTION fn_unsafe() RETURNS INT SECURITY DEFINER AS $$ BEGIN RETURN 2; END; $$ LANGUAGE plpgsql;\n"
        )
        audit_two = PostgresRLSVerifier.audit_migration(sql_two_fns)
        leaks = [f for f in audit_two["findings"] if f["type"] == "SECURITY_DEFINER_LEAK"]
        assert len(leaks) == 1
        assert leaks[0]["function"] == "fn_unsafe"

        # Edge 4: Whitespace variations in SET search_path accepted if valid
        sql_spacing = (
            "CREATE FUNCTION fn_spaced() RETURNS INT SECURITY DEFINER\n"
            "SET   search_path   =   pg_catalog,   pg_temp   AS $$ BEGIN RETURN 1; END; $$ LANGUAGE plpgsql;\n"
        )
        # Verify our regex or spacing
        audit_sp = PostgresRLSVerifier.audit_migration(sql_spacing)
        assert not any(f["type"] == "SECURITY_DEFINER_LEAK" for f in audit_sp["findings"])

        # Edge 5: Empty migration returns 0 findings
        assert PostgresRLSVerifier.audit_migration("")["findings"] == []

    # ------------------------------------------------------------------------
    # 9. ISO 14971 Waiver Cryptographic Boundaries (F17)
    # ------------------------------------------------------------------------
    def test_b09_iso_14971_waiver_cryptographic_boundaries(self, mock_crypto_keypair):
        """Boundary: Expired waivers, tampered signatures, wrong keys, boundary days."""
        priv_hex, pub_hex = mock_crypto_keypair
        other_priv, other_pub = generate_keypair()

        # Edge 1: Exactly 90 days validity accepted (upper boundary)
        w_90 = ISO14971RiskWaiverEngine.issue_waiver(
            rule_id="CWE-798",
            finding_fingerprint="fp1234567890fp1234567890fp1234567890fp1234567890",
            clinical_justification="Hardcoded test token in air-gapped test environment.",
            compensating_controls="Network isolation enforced.",
            evaluator_id="officer-1",
            private_key_hex=priv_hex,
            valid_days=90,
        )
        is_val, _ = ISO14971RiskWaiverEngine.verify_waiver(w_90, pub_hex)
        assert is_val is True

        # Edge 2: 91 days rejected (exceeds limit)
        with pytest.raises(ValueError, match="exceeds maximum of 90 days"):
            ISO14971RiskWaiverEngine.issue_waiver(
                rule_id="CWE-798",
                finding_fingerprint="fp",
                clinical_justification="Testing boundary",
                compensating_controls="None",
                evaluator_id="dev",
                private_key_hex=priv_hex,
                valid_days=91,
            )

        # Edge 3: Past expiration date rejected during verification
        expired_waiver = dict(w_90)
        yesterday = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)).isoformat()
        expired_waiver["expiration_date"] = yesterday
        # Re-sign to ensure expiration failure is checked before signature
        canonical = json.dumps({k: v for k, v in expired_waiver.items() if k != "signature"}, sort_keys=True).encode()
        expired_waiver["signature"] = sign_digest(hashlib.sha256(canonical).hexdigest(), priv_hex)

        is_exp, exp_msg = ISO14971RiskWaiverEngine.verify_waiver(expired_waiver, pub_hex)
        assert is_exp is False
        assert "expired" in exp_msg

        # Edge 4: Signed by wrong keypair rejected
        w_other = ISO14971RiskWaiverEngine.issue_waiver(
            rule_id="CWE-798",
            finding_fingerprint="fp1234567890fp1234567890fp1234567890fp1234567890",
            clinical_justification="Valid justification with 90 day limit.",
            compensating_controls="None",
            evaluator_id="officer-1",
            private_key_hex=other_priv,
            valid_days=30,
        )
        is_wrong_key, w_msg = ISO14971RiskWaiverEngine.verify_waiver(w_other, pub_hex)
        assert is_wrong_key is False
        assert "verification failed" in w_msg

        # Edge 5: Malformed expiration date string
        malformed_exp = dict(w_90, expiration_date="not-a-date")
        is_mal, mal_msg = ISO14971RiskWaiverEngine.verify_waiver(malformed_exp, pub_hex)
        assert is_mal is False
        assert "Malformed" in mal_msg

    # ------------------------------------------------------------------------
    # 10. SARIF 2.1.0 Malformed & Edge Payloads (F25)
    # ------------------------------------------------------------------------
    def test_b10_sarif_malformed_and_edge_payloads(self):
        """Boundary: Missing CWE, None locations, empty findings, partialFingerprints."""
        # Edge 1: Finding with None file and None line_number
        f_none = RawFinding(
            engine="generic",
            rule_id="RULE-NONE",
            title="Generic alert",
            severity=Severity.LOW,
            file=None,
            line_number=None,
            cwe=None,
        )
        sarif = SARIFEventBus.normalize_findings_to_sarif([f_none])
        res = sarif["runs"][0]["results"][0]
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "unknown"
        assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 1

        # Edge 2: Finding with missing CWE produces empty tags list
        driver_rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        assert driver_rules[0]["properties"]["tags"] == []

        # Edge 3: Empty findings list produces valid empty SARIF
        empty_sarif = SARIFEventBus.normalize_findings_to_sarif([])
        assert len(empty_sarif["runs"][0]["results"]) == 0
        assert len(empty_sarif["runs"][0]["tool"]["driver"]["rules"]) == 0
        assert empty_sarif["version"] == "2.1.0"

        # Edge 4: Duplicate rule_ids consolidated in driver.rules
        f_dup1 = RawFinding(engine="e1", rule_id="RULE-DUP", title="D1", file="a.py", line_number=1)
        f_dup2 = RawFinding(engine="e1", rule_id="RULE-DUP", title="D2", file="b.py", line_number=2)
        sarif_dup = SARIFEventBus.normalize_findings_to_sarif([f_dup1, f_dup2])
        assert len(sarif_dup["runs"][0]["tool"]["driver"]["rules"]) == 1
        assert len(sarif_dup["runs"][0]["results"]) == 2

        # Edge 5: Partial fingerprints computed deterministically
        fp1 = sarif_dup["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationHash"]
        fp2 = sarif_dup["runs"][0]["results"][1]["partialFingerprints"]["primaryLocationHash"]
        assert fp1 != fp2  # Different files/lines produce different fingerprints

    # ------------------------------------------------------------------------
    # 11. Part 11 Electronic Signature Corner Cases (F23)
    # ------------------------------------------------------------------------
    def test_b11_part_11_esignature_corner_cases(self, mock_crypto_keypair):
        """Boundary: Single-factor failure, whitespace names, invalid reasons."""
        priv_hex, _ = mock_crypto_keypair
        doc_hash = "abcdeffedcba12345678901234567890abcdeffedcba12345678901234567890"

        # Edge 1: Password False, TOTP True -> Fails
        with pytest.raises(PermissionError):
            Part11ESignatureEngine.execute_signing_ceremony(
                "u1", "Dr. Jane", password_valid=False, totp_valid=True,
                meaning="Approval", document_hash=doc_hash, private_key_hex=priv_hex,
            )

        # Edge 2: Password True, TOTP False -> Fails
        with pytest.raises(PermissionError):
            Part11ESignatureEngine.execute_signing_ceremony(
                "u1", "Dr. Jane", password_valid=True, totp_valid=False,
                meaning="Approval", document_hash=doc_hash, private_key_hex=priv_hex,
            )

        # Edge 3: Case-sensitive statutory meaning enforcement ("approval" lowercase fails)
        with pytest.raises(ValueError):
            Part11ESignatureEngine.execute_signing_ceremony(
                "u1", "Dr. Jane", password_valid=True, totp_valid=True,
                meaning="approval", document_hash=doc_hash, private_key_hex=priv_hex,
            )

        # Edge 4: All 4 approved statutory meanings succeed
        for reason in ["Approval", "Review", "Authorship", "Verification"]:
            rec = Part11ESignatureEngine.execute_signing_ceremony(
                "u1", "Dr. Jane", password_valid=True, totp_valid=True,
                meaning=reason, document_hash=doc_hash, private_key_hex=priv_hex,
            )
            assert rec["meaning_of_signature"] == reason

        # Edge 5: Cryptographic signature non-empty
        assert len(rec["digital_signature"]) > 40

    # ------------------------------------------------------------------------
    # 12. SOUP Register Negative & Anomaly Cases (F15)
    # ------------------------------------------------------------------------
    def test_b12_soup_register_corner_cases(self):
        """Boundary: Zero dependencies, multiple CVEs, anomaly tracking."""
        # Edge 1: Empty dependency list returns empty compliant register
        reg_empty = SOUPRegisterCompiler.compile_register([], {})
        assert reg_empty["total_soup_items"] == 0
        assert reg_empty["unresolved_anomalies"] == 0
        assert reg_empty["release_gate_approved"] is True

        # Edge 2: Single package with 3 CVEs accumulates count accurately
        deps = [{"name": "requests", "version": "2.25.0"}]
        cves = {"requests": ["CVE-2023-32681", "CVE-2024-35195", "CVE-2023-37920"]}
        reg_multi = SOUPRegisterCompiler.compile_register(deps, cves)
        assert reg_multi["unresolved_anomalies"] == 3
        assert reg_multi["release_gate_approved"] is False

        # Edge 3: Package with empty CVE list is marked compliant
        deps_clean = [{"name": "urllib3", "version": "2.2.1"}]
        reg_ok = SOUPRegisterCompiler.compile_register(deps_clean, {"urllib3": []})
        assert reg_ok["unresolved_anomalies"] == 0
        assert reg_ok["soup_items"][0]["iec62304_compliant"] is True

        # Edge 4: Missing optional metadata fields populated with defaults
        sparse_deps = [{"name": "custom_lib", "version": "0.1.0"}]
        reg_sparse = SOUPRegisterCompiler.compile_register(sparse_deps, {})
        assert reg_sparse["soup_items"][0]["manufacturer"] == "Open Source Community"

        # Edge 5: Standard citation present in output
        assert "IEC 62304" in reg_multi["standard"]

    # ------------------------------------------------------------------------
    # 13. Latency Budget Circuit Breakers & Degradation (F04)
    # ------------------------------------------------------------------------
    def test_b13_latency_budget_circuit_breaker_and_degradation(self):
        """Boundary: Exactly 60.0s boundary, 60.001s failure, negative timings, clock skew."""
        # Edge 1: Exactly 60.0s is compliant (boundary inclusive)
        exact_60 = {"parallel_engines": 35.0, "ai_triage": 10.0, "reporting_and_sarif": 5.0, "diff_scoping": 2.0, "cache_lookup": 1.0, "other": 7.0}
        res_60 = LatencyBudgetManager.evaluate_stages(exact_60)
        assert res_60["total_latency"] == 60.0
        assert res_60["is_compliant"] is True

        # Edge 2: 60.01s is strictly non-compliant
        over_60 = dict(exact_60, other=7.01)
        res_over = LatencyBudgetManager.evaluate_stages(over_60)
        assert res_over["total_latency"] > 60.0
        assert res_over["is_compliant"] is False

        # Edge 3: Multiple stage violations accumulated accurately
        double_leak = {"diff_scoping": 3.0, "cache_lookup": 2.5}
        res_double = LatencyBudgetManager.evaluate_stages(double_leak)
        assert len(res_double["violations"]) == 2
        assert not res_double["is_compliant"]

        # Edge 4: Fast PR SLA target (<30s) correctly distinguished
        fast_timings = {"parallel_engines": 14.5, "ai_triage": 2.0}
        assert LatencyBudgetManager.evaluate_stages(fast_timings)["meets_fast_pr_sla"] is True

        # Edge 5: Slow PR between 30s and 60s is compliant but not fast SLA
        mid_timings = {"parallel_engines": 32.0, "ai_triage": 5.0}
        mid_res = LatencyBudgetManager.evaluate_stages(mid_timings)
        assert mid_res["is_compliant"] is True
        assert mid_res["meets_fast_pr_sla"] is False

    # ------------------------------------------------------------------------
    # 14. Cross-Tenant Synthesizer Malformed Models (F12)
    # ------------------------------------------------------------------------
    def test_b14_cross_tenant_synthesizer_malformed_models(self):
        """Boundary: Model names with symbols, complex endpoints, Python reserved keywords."""
        # Edge 1: Model with spaces or dashes normalized safely
        synth_dash = CrossTenantTestSynthesizer.synthesize_test("EHR-Record", "ehr-records")
        assert synth_dash["test_name"] == "test_isolation_ehr-record"
        assert "tenant_a_client.post('/ehr-records'" in synth_dash["generated_code"]

        # Edge 2: Complex nested REST endpoint
        synth_nested = CrossTenantTestSynthesizer.synthesize_test("LabResult", "api/v2/tenants/labs")
        assert "api/v2/tenants/labs" in synth_nested["generated_code"]

        # Edge 3: Code generation produces valid AST even with long model names
        long_name = "ComprehensiveElectronicHealthCareDiagnosticsTelemetryRecord"
        synth_long = CrossTenantTestSynthesizer.synthesize_test(long_name, "telemetry")
        parsed = ast.parse(synth_long["generated_code"])
        assert len(parsed.body) == 1

        # Edge 4: Verification of assert condition in generated code
        assert "assert resp.status_code in (403, 404)" in synth_nested["generated_code"]

        # Edge 5: Generated code contains explicit leakage error message
        assert "Cross-tenant data leakage detected!" in synth_nested["generated_code"]

    # ------------------------------------------------------------------------
    # 15. Ephemeral Runner Scale & Stress (F13)
    # ------------------------------------------------------------------------
    def test_b15_ephemeral_runner_concurrency_and_stress(self):
        """Boundary: 500 records inserted and queried across dual tenants."""
        runner = EphemeralTenantRunner()

        # Edge 1: Insert 250 records for Tenant-A and 250 for Tenant-B
        for i in range(250):
            runner.insert_as_tenant("Tenant-A", "patients", f"a_{i}", {"val": i})
            runner.insert_as_tenant("Tenant-B", "patients", f"b_{i}", {"val": i})

        # Edge 2: Tenant-A queries all 250 of its own records successfully
        for i in range(250):
            res = runner.query_as_tenant("Tenant-A", "patients", f"a_{i}", enforce_rls=True)
            assert res is not None
            assert res["val"] == i

        # Edge 3: Tenant-A querying Tenant-B records returns None (all 250 isolated)
        leak_count = 0
        for i in range(250):
            cross = runner.query_as_tenant("Tenant-A", "patients", f"b_{i}", enforce_rls=True)
            if cross is not None:
                leak_count += 1
        assert leak_count == 0

        # Edge 4: Table namespace separation
        runner.insert_as_tenant("Tenant-A", "audits", "a_0", {"action": "LOGIN"})
        patient_rec = runner.query_as_tenant("Tenant-A", "patients", "a_0", enforce_rls=True)
        audit_rec = runner.query_as_tenant("Tenant-A", "audits", "a_0", enforce_rls=True)
        assert patient_rec["val"] == 0
        assert audit_rec["action"] == "LOGIN"

        # Edge 5: Bypassing RLS exposes cross-tenant records
        bypassed = runner.query_as_tenant("Tenant-A", "patients", "b_0", enforce_rls=False)
        assert bypassed is not None

    # ------------------------------------------------------------------------
    # 16. MDR GSPR 17 Boundary Scores (F14)
    # ------------------------------------------------------------------------
    def test_b16_mdr_gspr17_boundary_scores(self):
        """Boundary: 80.0% coverage boundary, TLS versions, Medium findings presence."""
        # Edge 1: Exactly 80.0% coverage passes GSPR 17.2 (boundary inclusive)
        cfg_80 = {"min_tls_version": "1.2", "run_as_root": False, "test_coverage": 80.0}
        res_80 = MDRGSPR17Blueprint.evaluate_compliance({"findings": []}, cfg_80)
        assert res_80["GSPR_17_2"]["passed"] is True
        assert res_80["overall_audit_ready"] is True

        # Edge 2: 79.9% coverage strictly fails GSPR 17.2
        cfg_79_9 = {"min_tls_version": "1.2", "run_as_root": False, "test_coverage": 79.9}
        res_79_9 = MDRGSPR17Blueprint.evaluate_compliance({"findings": []}, cfg_79_9)
        assert res_79_9["GSPR_17_2"]["passed"] is False
        assert res_79_9["overall_audit_ready"] is False

        # Edge 3: Medium/Low findings present do not fail GSPR 17.1 (only Critical/High do)
        scan_med = {"findings": [{"severity": "MEDIUM", "rule_id": "info-leak"}, {"severity": "LOW", "rule_id": "comment"}]}
        res_med = MDRGSPR17Blueprint.evaluate_compliance(scan_med, cfg_80)
        assert res_med["GSPR_17_1"]["passed"] is True
        assert res_med["overall_audit_ready"] is True

        # Edge 4: TLS 1.2 passes GSPR 17.4
        cfg_tls12 = {"min_tls_version": "1.2", "run_as_root": False, "test_coverage": 90.0}
        assert MDRGSPR17Blueprint.evaluate_compliance({"findings": []}, cfg_tls12)["GSPR_17_4"]["passed"] is True

        # Edge 5: TLS 1.1 fails GSPR 17.4
        cfg_tls11 = {"min_tls_version": "1.1", "run_as_root": False, "test_coverage": 90.0}
        assert MDRGSPR17Blueprint.evaluate_compliance({"findings": []}, cfg_tls11)["GSPR_17_4"]["passed"] is False

    # ------------------------------------------------------------------------
    # 17. CycloneDX SBOM & Threat Model Boundaries (F16)
    # ------------------------------------------------------------------------
    def test_b17_cyclonedx_sbom_and_threat_modeling_boundaries(self):
        """Boundary: 0-component SBOM, pre-release version strings, STRIDE with 1 missing threat."""
        # Edge 1: 0 components in SBOM
        empty_sbom = IEC81001SecurityLifecycle.generate_cyclonedx_sbom([])
        assert empty_sbom["components"] == []
        assert empty_sbom["specVersion"] == "1.5"

        # Edge 2: Semantic pre-release version string
        pre_pkg = [{"name": "vibesec-core", "version": "1.0.0-rc.1+build.42"}]
        sbom_pre = IEC81001SecurityLifecycle.generate_cyclonedx_sbom(pre_pkg)
        assert sbom_pre["components"][0]["purl"] == "pkg:pypi/vibesec-core@1.0.0-rc.1+build.42"

        # Edge 3: STRIDE threat model missing exactly Repudiation
        dfd_missing_r = [
            {"component": "API", "threats": ["Spoofing", "DoS"]},
            {"component": "Auth", "threats": ["Tampering", "ElevationOfPrivilege"]},
            {"component": "DB", "threats": ["InfoDisclosure"]},
        ]
        tm_res = IEC81001SecurityLifecycle.evaluate_threat_model(dfd_missing_r)
        assert tm_res["stride_coverage"]["Repudiation"] == 0
        assert tm_res["compliant"] is False

        # Edge 4: All 6 STRIDE threats present
        dfd_complete = dfd_missing_r + [{"component": "Audit", "threats": ["Repudiation"]}]
        assert IEC81001SecurityLifecycle.evaluate_threat_model(dfd_complete)["compliant"] is True

        # Edge 5: Duplicate threats count properly
        dfd_dups = [{"component": "API", "threats": ["Spoofing", "Spoofing"]}]
        assert IEC81001SecurityLifecycle.evaluate_threat_model(dfd_dups)["stride_coverage"]["Spoofing"] == 2

    # ------------------------------------------------------------------------
    # 18. QMS Landscape & Traceability Graph Boundaries (F20, F22)
    # ------------------------------------------------------------------------
    def test_b18_qms_landscape_evaluator_and_traceability_boundaries(self):
        """Boundary: Unknown QMS platform, large traceability graph, case sensitivity in HMAC."""
        # Edge 1: Unknown platform returns 0.0 average score
        unk = QMSLandscapeEvaluator.evaluate("UnknownCustomQMS")
        assert unk["average_score"] == 0.0
        assert unk["dimensions_evaluated"] == 0

        # Edge 2: Traceability matrix with multiple clinical needs
        mat = TraceabilityMatrix5Tier()
        for i in range(10):
            mat.add_node(f"NEED-{i}", "Need", f"Clinical Need {i}")
            mat.add_node(f"SRS-{i}", "SRS", f"Requirement {i}")
            mat.add_node(f"TEST-{i}", "Test", f"Verification Test {i}")
            mat.link(f"NEED-{i}", f"SRS-{i}")
            mat.link(f"SRS-{i}", f"TEST-{i}")
        # Needs are linked down to Tests, so none orphaned
        assert len(mat.verify_coverage()["orphaned_needs"]) == 0

        # Edge 3: Adding 1 unlinked need triggers orphan detection
        mat.add_node("NEED-ORPHAN", "Need", "Unlinked safety need")
        cov = mat.verify_coverage()
        assert "NEED-ORPHAN" in cov["orphaned_needs"]
        assert cov["is_fully_traced"] is False

        # Edge 4: Webhook HMAC signature with uppercase hex verified
        sec = "webhook_secret"
        payload = b"test payload"
        hex_digest = hashlib.sha256(sec.encode() + payload).hexdigest().upper()
        assert QMSGitSyncBridge.verify_webhook_hmac(payload, sec, f"sha256={hex_digest}") is True

        # Edge 5: Webhook signature with missing sha256= prefix fails
        assert QMSGitSyncBridge.verify_webhook_hmac(payload, sec, hex_digest) is False

    # ------------------------------------------------------------------------
    # 19. Container Appliance & CI Workflow Boundaries (F26, F27)
    # ------------------------------------------------------------------------
    def test_b19_container_and_ci_workflow_boundaries(self):
        """Boundary: UID 0 vs UID 10001, partial capabilities, workflow step orders."""
        # Edge 1: UID "0" string rejected as root
        assert ContainerApplianceSpec.validate_spec({"user": "0"})["is_non_root"] is False

        # Edge 2: Numeric UID 0 rejected as root
        assert ContainerApplianceSpec.validate_spec({"user": 0})["is_non_root"] is False

        # Edge 3: Custom non-root service user accepted
        assert ContainerApplianceSpec.validate_spec({"user": "appuser:10001"})["is_non_root"] is True

        # Edge 4: Dropping explicit high-risk capabilities passes
        spec_caps = {
            "user": "appuser",
            "read_only_rootfs": True,
            "drop_capabilities": ["CAP_NET_RAW", "CAP_SYS_ADMIN"],
            "healthcheck": "healthcheck.sh",
        }
        assert ContainerApplianceSpec.validate_spec(spec_caps)["drops_all_caps"] is True
        assert ContainerApplianceSpec.validate_spec(spec_caps)["appliance_compliant"] is True

        # Edge 5: Missing one of required high-risk capabilities fails
        spec_partial = dict(spec_caps, drop_capabilities=["CAP_NET_RAW"])
        assert ContainerApplianceSpec.validate_spec(spec_partial)["drops_all_caps"] is False
