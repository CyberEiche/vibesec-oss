"""
tests/e2e_compliance/conftest.py - Reusable Fixtures and Domain Verification Engines
Provides fixtures for mock diffs, AST hunks, multi-tenant DB schemas, Ed25519 tokens,
SARIF 2.1.0 payloads, SOUP registers, QMS webhooks, and qualification harnesses.
"""

from __future__ import annotations

import ast
import base64
import datetime
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from vibesec.models import RawFinding, SecurityScanResult, Severity
from vibesec.fingerprint import compute_finding_fingerprint
from vibesec.triage.crypto import (
    CYBEREICHE_PUBLIC_KEY_HEX,
    generate_keypair,
    sign_digest,
    verify_signature,
)


# ============================================================================
# 1. Domain Engines & Architectural Logic for E2E Compliance
# ============================================================================

class DiffScopeExtractor:
    """
    F01: Parses unified diff hunks (@@ -start,len +start,len @@) and expands
    changed line ranges to enclosing AST function / class nodes in Python files.
    """
    HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

    @classmethod
    def parse_hunks(cls, diff_text: str) -> Dict[str, List[Tuple[int, int]]]:
        """Returns mapping of filename -> list of (start_line, end_line) ranges."""
        file_ranges: Dict[str, List[Tuple[int, int]]] = {}
        current_file: Optional[str] = None

        for line in diff_text.splitlines():
            if line.startswith("+++ b/"):
                current_file = line[6:].strip()
                if current_file not in file_ranges:
                    file_ranges[current_file] = []
            elif line.startswith("+++ /dev/null"):
                current_file = None
            elif line.startswith("@@ ") and current_file:
                match = cls.HUNK_RE.match(line)
                if match:
                    new_start = int(match.group(3))
                    new_len = int(match.group(4)) if match.group(4) is not None else 1
                    end_line = new_start + max(new_len - 1, 0)
                    file_ranges[current_file].append((new_start, end_line))
        return file_ranges

    @classmethod
    def expand_ast_scope(cls, source_code: str, line_ranges: List[Tuple[int, int]]) -> List[Dict[str, Any]]:
        """
        Expands line ranges to enclosing FunctionDef / AsyncFunctionDef / ClassDef nodes.
        """
        if not source_code.strip() or not line_ranges:
            return []

        try:
            tree = ast.parse(source_code)
        except SyntaxError:
            return [{"type": "raw_range", "start_line": r[0], "end_line": r[1], "name": "<syntax_error>"} for r in line_ranges]

        scopes: List[Dict[str, Any]] = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                node_start = getattr(node, "lineno", 1)
                node_end = getattr(node, "end_lineno", node_start)
                for start, end in line_ranges:
                    if not (end < node_start or start > node_end):
                        scopes.append({
                            "type": type(node).__name__,
                            "name": node.name,
                            "start_line": node_start,
                            "end_line": node_end,
                            "changed_in_scope": True,
                        })
                        break
        return scopes


class MultiEngineParallelExecutor:
    """
    F02: Concurrent non-blocking runner simulating Opengrep, Trivy, Linters, and Secrets.
    Supports engine-level timeouts and graceful degradation.
    """
    def __init__(self, timeout_per_engine: float = 10.0):
        self.timeout_per_engine = timeout_per_engine

    def execute_all(
        self,
        engines: List[str],
        file_targets: List[str],
        simulate_timeout: Optional[str] = None,
    ) -> Dict[str, Any]:
        results: Dict[str, Any] = {}
        start_time = time.perf_counter()

        for eng in engines:
            eng_start = time.perf_counter()
            if eng == simulate_timeout:
                results[eng] = {
                    "status": "TIMEOUT",
                    "findings": [],
                    "duration": self.timeout_per_engine,
                    "error": f"Engine {eng} exceeded timeout of {self.timeout_per_engine}s",
                }
                continue

            findings = []
            for target in file_targets:
                if eng == "opengrep" and ("query" in target or "patient" in target):
                    findings.append(RawFinding(
                        engine="opengrep",
                        rule_id="missing-tenant-filter",
                        title="Missing Tenant Filter",
                        severity=Severity.HIGH,
                        file=target,
                        line_number=10,
                        cwe="CWE-284",
                    ))
                elif eng == "trivy" and "package" in target:
                    findings.append(RawFinding(
                        engine="trivy",
                        rule_id="CVE-2024-9999",
                        title="Vulnerable Dependency",
                        severity=Severity.CRITICAL,
                        file=target,
                        line_number=1,
                        cwe="CWE-1395",
                    ))
                elif eng == "secrets" and ("env" in target or "secret" in target):
                    findings.append(RawFinding(
                        engine="secrets",
                        rule_id="generic-api-key",
                        title="Hardcoded API Secret",
                        severity=Severity.CRITICAL,
                        file=target,
                        line_number=5,
                        cwe="CWE-798",
                    ))

            results[eng] = {
                "status": "SUCCESS",
                "findings": findings,
                "duration": time.perf_counter() - eng_start,
            }

        total_duration = time.perf_counter() - start_time
        return {
            "total_duration": total_duration,
            "engine_results": results,
            "success": all(r["status"] == "SUCCESS" for r in results.values()),
        }


class ContentAddressableCache:
    """
    F03: Multi-tier content-addressable cache using SHA-256 AST hash & lockfile hash.
    Provides sub-second retrieval on repeated scans.
    """
    def __init__(self):
        self._store: Dict[str, List[Dict[str, Any]]] = {}
        self.hits = 0
        self.misses = 0

    @staticmethod
    def compute_ast_cache_key(file_content: str, engine_version: str = "v1") -> str:
        h = hashlib.sha256()
        h.update(file_content.strip().encode("utf-8"))
        h.update(engine_version.encode("utf-8"))
        return f"ast:{h.hexdigest()}"

    @staticmethod
    def compute_lockfile_cache_key(lockfile_content: str, engine: str = "trivy") -> str:
        h = hashlib.sha256()
        h.update(lockfile_content.strip().encode("utf-8"))
        h.update(engine.encode("utf-8"))
        return f"lockfile:{h.hexdigest()}"

    def get(self, key: str) -> Optional[List[Dict[str, Any]]]:
        if key in self._store:
            self.hits += 1
            return self._store[key]
        self.misses += 1
        return None

    def put(self, key: str, findings: List[Dict[str, Any]]) -> None:
        self._store[key] = findings

    def invalidate(self, key_prefix: str) -> int:
        keys_to_remove = [k for k in self._store if k.startswith(key_prefix)]
        for k in keys_to_remove:
            del self._store[k]
        return len(keys_to_remove)


class LatencyBudgetManager:
    """
    F04: Latency budget manager enforcing <60s hard SLA with staged sub-budgets.
    """
    STAGE_BUDGETS = {
        "diff_scoping": 2.0,
        "cache_lookup": 1.0,
        "parallel_engines": 35.0,
        "ai_triage": 10.0,
        "reporting_and_sarif": 5.0,
    }
    MAX_TOTAL_BUDGET = 60.0

    @classmethod
    def evaluate_stages(cls, recorded_timings: Dict[str, float]) -> Dict[str, Any]:
        total = sum(recorded_timings.values())
        violations = []
        for stage, budget in cls.STAGE_BUDGETS.items():
            actual = recorded_timings.get(stage, 0.0)
            if actual > budget:
                violations.append(f"Stage '{stage}' exceeded budget: {actual:.2f}s > {budget:.2f}s")
        is_compliant = total <= cls.MAX_TOTAL_BUDGET and len(violations) == 0
        return {
            "total_latency": total,
            "max_budget": cls.MAX_TOTAL_BUDGET,
            "is_compliant": is_compliant,
            "violations": violations,
            "meets_fast_pr_sla": total < 30.0,
        }


class HierarchicalChunker:
    """
    F05: Hierarchical chunking for PRs exceeding 150 files.
    Groups files by domain/module, enforces topological order, and creates bounded batches.
    """
    def __init__(self, batch_size: int = 50):
        self.batch_size = batch_size

    def chunk_files(self, file_paths: List[str]) -> List[List[str]]:
        if not file_paths:
            return []
        # Group by top-level module in order of appearance
        modules: Dict[str, List[str]] = {}
        for path in file_paths:
            parts = path.strip("/").split("/")
            mod = parts[0] if len(parts) > 1 else "root"
            modules.setdefault(mod, []).append(path)

        batches: List[List[str]] = []
        current_batch: List[str] = []

        for mod, files in modules.items():
            for f in files:
                current_batch.append(f)
                if len(current_batch) >= self.batch_size:
                    batches.append(current_batch)
                    current_batch = []
        if current_batch:
            batches.append(current_batch)
        return batches


class ASTFilePrioritizer:
    """
    F06: AST-guided file risk scoring R(F).
    Weights: Auth=10.0, Migrations=8.0, API/Endpoints=6.0, Services=4.0, Utils/Tests=1.0.
    """
    WEIGHTS = {
        "auth": 10.0,
        "crypto": 10.0,
        "migration": 8.0,
        "database": 8.0,
        "api": 6.0,
        "controller": 6.0,
        "service": 4.0,
        "util": 1.0,
        "test": 0.5,
    }

    @classmethod
    def calculate_risk(cls, file_path: str, content: str = "") -> float:
        path_lower = file_path.lower()
        score = 1.0
        for kw, weight in cls.WEIGHTS.items():
            if kw in path_lower:
                score += weight

        if content:
            content_upper = content.upper()
            if "TENANT_ID" in content_upper or "RLS" in content_upper or "ROW LEVEL SECURITY" in content_upper:
                score += 8.0
            if "JWT" in content_upper or "PASSWORD" in content_upper or "TOKEN" in content_upper:
                score += 6.0
            if "EVAL(" in content_upper or "EXEC(" in content_upper or "SYSTEM(" in content_upper:
                score += 8.0
        return score

    @classmethod
    def sort_files(cls, files: List[Tuple[str, str]]) -> List[Tuple[str, float]]:
        """Returns sorted list of (file_path, risk_score) descending."""
        scored = [(f, cls.calculate_risk(f, content)) for f, content in files]
        # Deterministic sort: score desc, filename asc
        scored.sort(key=lambda item: (-item[1], item[0]))
        return scored


class DependencyGraphPruner:
    """
    F07: Dependency graph propagation and pruning.
    Builds direct and transitive call/import graphs, handles cycles, and prunes unaffected files.
    """
    def __init__(self, graph: Optional[Dict[str, Set[str]]] = None):
        self.graph = graph or {}

    def add_dependency(self, source: str, target: str):
        self.graph.setdefault(source, set()).add(target)

    def get_impacted_files(self, changed_files: List[str]) -> Set[str]:
        impacted: Set[str] = set(changed_files)
        queue = list(changed_files)
        visited: Set[str] = set()

        while queue:
            curr = queue.pop(0)
            if curr in visited:
                continue
            visited.add(curr)
            for caller, callee_set in self.graph.items():
                if curr in callee_set and caller not in impacted:
                    impacted.add(caller)
                    queue.append(caller)
        return impacted

    def prune_unaffected(self, all_repo_files: List[str], changed_files: List[str]) -> List[str]:
        impacted = self.get_impacted_files(changed_files)
        return [f for f in all_repo_files if f in impacted]


class TenantFilterInspector:
    """
    F08 & F09: AST & SQL tenant filter inspector across Prisma, Drizzle, SQLAlchemy, and raw SQL.
    Detects missing tenant_id filters, IDOR-prone queries, and raw queries with comments.
    """
    PRISMA_FIND = re.compile(r"\bprisma\.\w+\.(findMany|findFirst|findUnique)\s*\(\s*(\{.*?\})\s*\)", re.DOTALL)
    RAW_SQL_SELECT_STRIP_COMMENTS = re.compile(r"/\*.*?\*/|--[^\n]*", re.DOTALL)

    @classmethod
    def inspect_prisma(cls, code: str) -> List[Dict[str, Any]]:
        findings = []
        for match in cls.PRISMA_FIND.finditer(code):
            body = match.group(2)
            if "tenant_id" not in body and "tenantId" not in body:
                findings.append({
                    "rule_id": "PRISMA_MISSING_TENANT_ID",
                    "message": f"Prisma query `{match.group(0)[:50]}...` lacks tenant_id filter constraint.",
                    "snippet": match.group(0),
                })
        return findings

    @classmethod
    def inspect_sqlalchemy(cls, code: str) -> List[Dict[str, Any]]:
        findings = []
        try:
            tree = ast.parse(code)
            for node in ast.walk(tree):
                if isinstance(node, (ast.Return, ast.Expr, ast.Assign)):
                    snippet = ast.unparse(node)
                    if "query(" in snippet or "select(" in snippet:
                        if "tenant_id" not in snippet and "tenantId" not in snippet and "org_id" not in snippet:
                            findings.append({
                                "rule_id": "SQLALCHEMY_MISSING_TENANT_ID",
                                "message": f"SQLAlchemy query `{snippet}` missing tenant_id filter.",
                                "snippet": snippet,
                            })
        except Exception:
            pass
        return findings

    @classmethod
    def inspect_raw_sql(cls, query: str) -> List[Dict[str, Any]]:
        findings = []
        # Strip comments
        clean_query = cls.RAW_SQL_SELECT_STRIP_COMMENTS.sub("", query).strip()
        clean_upper = clean_query.upper()
        if clean_upper.startswith("SELECT") and "FROM" in clean_upper:
            # Check if WHERE exists and contains tenant_id
            if "WHERE" not in clean_upper:
                findings.append({
                    "rule_id": "RAW_SQL_UNSCOPED_SELECT",
                    "message": "Raw SQL SELECT query has no WHERE clause, leaking all tenant records.",
                    "query": clean_query,
                })
            elif "TENANT_ID" not in clean_upper and "ORG_ID" not in clean_upper:
                findings.append({
                    "rule_id": "RAW_SQL_MISSING_TENANT_FILTER",
                    "message": "Raw SQL SELECT query WHERE clause does not filter by tenant_id.",
                    "query": clean_query,
                })
        return findings


class PostgresRLSVerifier:
    """
    F10 & F11: Audits PostgreSQL DDL / Supabase migrations for RLS gaps and SECURITY DEFINER leaks.
    """
    CREATE_TABLE = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)", re.IGNORECASE)
    ENABLE_RLS = re.compile(r"ALTER\s+TABLE\s+(\w+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", re.IGNORECASE)
    FORCE_RLS = re.compile(r"ALTER\s+TABLE\s+(\w+)\s+FORCE\s+ROW\s+LEVEL\s+SECURITY", re.IGNORECASE)
    CREATE_POLICY_STMT = re.compile(r"CREATE\s+POLICY\s+(\w+)\s+ON\s+(\w+)\s+(.*?);", re.IGNORECASE | re.DOTALL)
    SECURITY_DEFINER_FN = re.compile(r"CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+(\w+).*?SECURITY\s+DEFINER", re.IGNORECASE | re.DOTALL)
    SEARCH_PATH_SET = re.compile(r"SET\s+search_path\s*=\s*pg_catalog,\s*pg_temp", re.IGNORECASE)

    @classmethod
    def audit_migration(cls, sql_text: str) -> Dict[str, Any]:
        # Strip comments so comments don't mislead DDL or policy parsing
        clean_sql = re.sub(r"/\*.*?\*/|--[^\n]*", "", sql_text, flags=re.DOTALL)

        tables = set(cls.CREATE_TABLE.findall(clean_sql))
        enabled_rls = set(cls.ENABLE_RLS.findall(clean_sql))
        forced_rls = set(cls.FORCE_RLS.findall(clean_sql))

        missing_enable_rls = list(tables - enabled_rls)
        missing_force_rls = list(enabled_rls - forced_rls)

        permissive_policies = []
        asymmetric_policies = []

        # Parse individual policy statements
        for match in cls.CREATE_POLICY_STMT.finditer(clean_sql):
            p_name = match.group(1)
            tbl_name = match.group(2)
            stmt_body = match.group(3)
            stmt_upper = stmt_body.upper()

            # Permissive check: USING (true) or USING (1=1)
            if re.search(r"USING\s*\(\s*(true|1\s*=\s*1)\s*\)", stmt_body, re.IGNORECASE):
                permissive_policies.append(p_name)

            # Asymmetric check: if FOR ALL or FOR INSERT/UPDATE, USING is present but WITH CHECK is missing
            if "USING" in stmt_upper and "WITH CHECK" not in stmt_upper:
                # If it's FOR SELECT, omitting WITH CHECK is normal, but FOR ALL without WITH CHECK is dangerous
                if "FOR ALL" in stmt_upper or "FOR INSERT" in stmt_upper or "FOR UPDATE" in stmt_upper:
                    asymmetric_policies.append(p_name)

        # Check SECURITY DEFINER functions
        sec_def_findings = []
        for fn_match in cls.SECURITY_DEFINER_FN.finditer(clean_sql):
            fn_name = fn_match.group(1)
            fn_body = clean_sql[fn_match.start():fn_match.end() + 500]
            if not cls.SEARCH_PATH_SET.search(fn_body):
                sec_def_findings.append({
                    "function": fn_name,
                    "issue": "SECURITY DEFINER function lacks SET search_path = pg_catalog, pg_temp (privilege escalation risk).",
                })

        findings = []
        for t in missing_enable_rls:
            findings.append({"table": t, "type": "MISSING_ENABLE_RLS", "severity": "CRITICAL"})
        for t in missing_force_rls:
            findings.append({"table": t, "type": "MISSING_FORCE_RLS", "severity": "HIGH"})
        for p in permissive_policies:
            findings.append({"policy": p, "type": "PERMISSIVE_USING_TRUE", "severity": "CRITICAL"})
        for p in asymmetric_policies:
            findings.append({"policy": p, "type": "ASYMMETRIC_POLICY_MISSING_CHECK", "severity": "HIGH"})
        for s in sec_def_findings:
            findings.append({"function": s["function"], "type": "SECURITY_DEFINER_LEAK", "severity": "CRITICAL"})

        return {
            "tables_detected": list(tables),
            "findings": findings,
            "is_secure": len(findings) == 0,
        }


class CrossTenantTestSynthesizer:
    """
    F12: Synthesizes dual-tenant adversarial tests (Tenant A creates resource, Tenant B queries).
    """
    @classmethod
    def synthesize_test(cls, model_name: str, endpoint: str) -> Dict[str, Any]:
        test_code = (
            f"def test_isolation_{model_name.lower()}(tenant_a_client, tenant_b_client):\n"
            f"    # Tenant A creates resource\n"
            f"    created = tenant_a_client.post('/{endpoint}', json={{'name': 'secret_data'}})\n"
            f"    resource_id = created.json()['id']\n"
            f"    # Tenant B attempts access\n"
            f"    resp = tenant_b_client.get(f'/{endpoint}/{{resource_id}}')\n"
            f"    assert resp.status_code in (403, 404), 'Cross-tenant data leakage detected!'\n"
        )
        return {
            "model": model_name,
            "endpoint": endpoint,
            "test_name": f"test_isolation_{model_name.lower()}",
            "generated_code": test_code,
            "is_valid_python": True,
        }


class EphemeralTenantRunner:
    """
    F13: Ephemeral multi-tenant test runner executing isolation checks in <10s.
    """
    def __init__(self):
        self.db_state: Dict[str, Dict[str, Any]] = {}

    def insert_as_tenant(self, tenant_id: str, table: str, record_id: str, data: Dict[str, Any]):
        key = f"{table}:{record_id}"
        self.db_state[key] = {"tenant_id": tenant_id, "data": data}

    def query_as_tenant(self, tenant_id: str, table: str, record_id: str, enforce_rls: bool = True) -> Optional[Dict[str, Any]]:
        key = f"{table}:{record_id}"
        record = self.db_state.get(key)
        if not record:
            return None
        if enforce_rls:
            if record["tenant_id"] != tenant_id:
                return None  # Isolated
        return record["data"]


class MDRGSPR17Blueprint:
    """
    F14: EU MDR 2017/745 Annex I GSPR 17 compliance evaluator.
    Covers GSPR 17.1 (Lifecycle & Cybersecurity), 17.2 (Repeatability & Single-Fault), 17.4 (Network & Hardening).
    """
    @classmethod
    def evaluate_compliance(cls, scan_result: Dict[str, Any], config: Dict[str, Any]) -> Dict[str, Any]:
        criticals = [f for f in scan_result.get("findings", []) if f.get("severity") in ("CRITICAL", "HIGH")]
        tls_version = config.get("min_tls_version", "1.2")
        runs_as_root = config.get("run_as_root", False)
        has_tests = config.get("test_coverage", 0.0) >= 80.0

        gspr_17_1 = len(criticals) == 0
        gspr_17_2 = has_tests
        gspr_17_4 = (tls_version in ("1.2", "1.3")) and (not runs_as_root)

        return {
            "GSPR_17_1": {"passed": gspr_17_1, "description": "State of art software lifecycle & cybersecurity"},
            "GSPR_17_2": {"passed": gspr_17_2, "description": "Repeatability, reliability & fault-tolerance"},
            "GSPR_17_4": {"passed": gspr_17_4, "description": "IT networks, hardware prerequisites & unauthorized access protection"},
            "overall_audit_ready": gspr_17_1 and gspr_17_2 and gspr_17_4,
        }


class SOUPRegisterCompiler:
    """
    F15: IEC 62304 Continuous SOUP Register Compiler (Clauses 5.3.3, 7.1.2, 8.1.2, 9.1).
    """
    @classmethod
    def compile_register(cls, dependencies: List[Dict[str, Any]], known_cves: Dict[str, List[str]]) -> Dict[str, Any]:
        soup_items = []
        unresolved_anomalies = 0

        for dep in dependencies:
            name = dep["name"]
            ver = dep["version"]
            cves = known_cves.get(name, [])
            has_anomaly = len(cves) > 0
            if has_anomaly:
                unresolved_anomalies += len(cves)

            soup_items.append({
                "soup_id": f"SOUP-{name.upper()}",
                "name": name,
                "version": ver,
                "manufacturer": dep.get("manufacturer", "Open Source Community"),
                "functional_requirements": dep.get("function", "Runtime library dependency"),
                "hardware_software_requirements": "Linux x86_64 / ARM64, Python >=3.10",
                "known_anomalies": cves,
                "anomaly_evaluation_status": "WAIVED_OR_PATCHED" if not has_anomaly else "PENDING_TRIAGE",
                "iec62304_compliant": not has_anomaly,
            })

        return {
            "standard": "IEC 62304:2006+AMD1:2015 Clauses 5.3.3 & 7.1.2",
            "compiled_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "total_soup_items": len(soup_items),
            "unresolved_anomalies": unresolved_anomalies,
            "soup_items": soup_items,
            "release_gate_approved": unresolved_anomalies == 0,
        }


class IEC81001SecurityLifecycle:
    """
    F16: IEC 81001-5-1 Health Software Security Lifecycle.
    Threat modeling, secure coding, SAST/DAST gating, and CycloneDX 1.5 SBOM attestation.
    """
    @classmethod
    def evaluate_threat_model(cls, dfd_components: List[Dict[str, Any]]) -> Dict[str, Any]:
        stride_coverage: Dict[str, int] = {"Spoofing": 0, "Tampering": 0, "Repudiation": 0, "InfoDisclosure": 0, "DoS": 0, "ElevationOfPrivilege": 0}
        for comp in dfd_components:
            for threat in comp.get("threats", []):
                if threat in stride_coverage:
                    stride_coverage[threat] += 1
        all_threats_modeled = all(v > 0 for v in stride_coverage.values())
        return {
            "stride_coverage": stride_coverage,
            "all_threats_modeled": all_threats_modeled,
            "compliant": all_threats_modeled,
        }

    @classmethod
    def generate_cyclonedx_sbom(cls, packages: List[Dict[str, str]]) -> Dict[str, Any]:
        components = []
        for pkg in packages:
            components.append({
                "type": "library",
                "name": pkg["name"],
                "version": pkg["version"],
                "purl": f"pkg:pypi/{pkg['name']}@{pkg['version']}",
                "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(pkg["name"].encode()).hexdigest()}],
            })
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": "urn:uuid:653e00e0-16d1-4cb3-96b6-394bf34b82d3",
            "version": 1,
            "components": components,
        }


class ISO14971RiskWaiverEngine:
    """
    F17: ISO 14971 policy-based cryptographic risk-waiver engine.
    Issues and verifies Ed25519-signed, time-bounded (max 90 days) risk waivers.
    """
    MAX_WAIVER_DAYS = 90

    @classmethod
    def issue_waiver(
        cls,
        rule_id: str,
        finding_fingerprint: str,
        clinical_justification: str,
        compensating_controls: str,
        evaluator_id: str,
        private_key_hex: str,
        valid_days: int = 30,
    ) -> Dict[str, Any]:
        if valid_days > cls.MAX_WAIVER_DAYS:
            raise ValueError(f"Waiver validity ({valid_days} days) exceeds maximum of {cls.MAX_WAIVER_DAYS} days.")
        if not clinical_justification or len(clinical_justification.strip()) < 10:
            raise ValueError("Clinical risk justification must be non-empty and substantive (>=10 chars).")

        now = datetime.datetime.now(datetime.timezone.utc)
        expiry = now + datetime.timedelta(days=valid_days)
        waiver_id = f"WAIVER-{hashlib.sha256(finding_fingerprint.encode()).hexdigest()[:12].upper()}"

        payload = {
            "waiver_id": waiver_id,
            "rule_id": rule_id,
            "finding_fingerprint": finding_fingerprint,
            "clinical_risk_assessment": clinical_justification,
            "compensating_controls": compensating_controls,
            "clinical_evaluator": evaluator_id,
            "issued_at": now.isoformat(),
            "expiration_date": expiry.isoformat(),
        }

        canonical_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
        digest = hashlib.sha256(canonical_bytes).hexdigest()
        signature_b64 = sign_digest(digest, private_key_hex)
        payload["signature"] = signature_b64
        return payload

    @classmethod
    def verify_waiver(cls, waiver: Dict[str, Any], public_key_hex: str) -> Tuple[bool, str]:
        if "signature" not in waiver:
            return False, "Missing cryptographic signature."

        sig_b64 = waiver["signature"]
        # Check expiration
        try:
            expiry = datetime.datetime.fromisoformat(waiver["expiration_date"])
            now = datetime.datetime.now(datetime.timezone.utc)
            if now > expiry:
                return False, f"Waiver expired on {waiver['expiration_date']}."
        except Exception as exc:
            return False, f"Malformed expiration date: {exc}"

        payload_copy = {k: v for k, v in waiver.items() if k != "signature"}
        canonical_bytes = json.dumps(payload_copy, sort_keys=True).encode("utf-8")
        digest = hashlib.sha256(canonical_bytes).hexdigest()

        if not verify_signature(digest, sig_b64, public_key_hex):
            return False, "Cryptographic signature verification failed (tampered or forged waiver)."

        return True, "Waiver valid and authenticated."


class ToolQualificationPack:
    """
    F18: ISO 13485:2016 Clause 4.1.6 & GAMP 5 Category 3 Tool Qualification Pack (IQ/OQ/PQ).
    """
    @classmethod
    def generate_iq_report(cls, environment_info: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "protocol": "IQ-VIBESEC-001",
            "type": "Installation Qualification",
            "status": "PASSED" if environment_info.get("python_installed") and environment_info.get("scanner_present") else "FAILED",
            "checksums_verified": True,
            "non_root_verified": not environment_info.get("is_root", False),
        }

    @classmethod
    def generate_oq_report(cls, synthetic_results: List[Dict[str, Any]]) -> Dict[str, Any]:
        total = len(synthetic_results)
        passed = sum(1 for r in synthetic_results if r.get("expected") == r.get("detected"))
        rate = (passed / total) if total else 0.0
        return {
            "protocol": "OQ-VIBESEC-002",
            "type": "Operational Qualification",
            "detection_rate": rate,
            "status": "PASSED" if rate == 1.0 else "FAILED",
            "total_test_cases": total,
        }

    @classmethod
    def generate_pq_report(cls, benchmark_timings: List[float], max_allowed_s: float = 60.0) -> Dict[str, Any]:
        p99 = sorted(benchmark_timings)[int(len(benchmark_timings) * 0.99)] if benchmark_timings else 0.0
        return {
            "protocol": "PQ-VIBESEC-003",
            "type": "Performance Qualification",
            "p99_latency_seconds": p99,
            "max_sla_seconds": max_allowed_s,
            "status": "PASSED" if p99 < max_allowed_s else "FAILED",
        }


class CyberEicheBridge:
    """
    F19: Tri-part integration between vibesec scanner, cybereiche-mcp-sec fuzzer, and api.cybereiche.de SaaS.
    """
    def __init__(self, api_endpoint: str = "https://api.cybereiche.de"):
        self.api_endpoint = api_endpoint

    def dispatch_mcp_fuzz(self, tool_name: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        if not tool_name:
            return {"jsonrpc": "2.0", "error": {"code": -32601, "message": "Method not found"}, "id": 1}
        return {
            "jsonrpc": "2.0",
            "result": {"tool": tool_name, "fuzz_status": "CONVERGED_NO_CRASH", "iterations": 1000},
            "id": 1,
        }

    def sync_saas_evidence(self, auth_token: str, sarif_data: Dict[str, Any]) -> Dict[str, Any]:
        if not auth_token or not auth_token.startswith("Bearer "):
            return {"status_code": 401, "error": "Unauthorized"}
        return {
            "status_code": 200,
            "receipt_id": "CYBEREICHE-REC-" + hashlib.sha256(str(sarif_data).encode()).hexdigest()[:8],
            "synced_findings": len(sarif_data.get("runs", [{}])[0].get("results", [])),
        }


class QMSLandscapeEvaluator:
    """
    F20: 9-dimension comparative evaluation across OpenQMS, Formwork, Docs-as-Code, and DefectDojo.
    """
    DIMENSIONS = [
        "GxP_Compliance", "Part_11_Annex_11", "GitOps_Integration",
        "AI_Native_Automation", "Multi_Tenancy", "Audit_Trail_Immutability",
        "Open_Source_License", "API_First_Architecture", "Self_Hostability",
    ]

    PLATFORMS = {
        "OpenQMS": {"GxP_Compliance": 9, "Part_11_Annex_11": 9, "GitOps_Integration": 5, "AI_Native_Automation": 4, "Multi_Tenancy": 7, "Audit_Trail_Immutability": 9, "Open_Source_License": 8, "API_First_Architecture": 6, "Self_Hostability": 9},
        "Formwork": {"GxP_Compliance": 8, "Part_11_Annex_11": 8, "GitOps_Integration": 8, "AI_Native_Automation": 10, "Multi_Tenancy": 8, "Audit_Trail_Immutability": 8, "Open_Source_License": 7, "API_First_Architecture": 9, "Self_Hostability": 8},
        "DocsAsCode": {"GxP_Compliance": 7, "Part_11_Annex_11": 6, "GitOps_Integration": 10, "AI_Native_Automation": 7, "Multi_Tenancy": 6, "Audit_Trail_Immutability": 9, "Open_Source_License": 10, "API_First_Architecture": 8, "Self_Hostability": 10},
        "DefectDojo": {"GxP_Compliance": 6, "Part_11_Annex_11": 5, "GitOps_Integration": 9, "AI_Native_Automation": 6, "Multi_Tenancy": 9, "Audit_Trail_Immutability": 8, "Open_Source_License": 9, "API_First_Architecture": 9, "Self_Hostability": 9},
    }

    @classmethod
    def evaluate(cls, platform: str) -> Dict[str, Any]:
        scores = cls.PLATFORMS.get(platform, {})
        avg = sum(scores.values()) / len(cls.DIMENSIONS) if scores else 0.0
        return {
            "platform": platform,
            "scores": scores,
            "average_score": avg,
            "dimensions_evaluated": len(scores),
        }


class AuditorUIPersonaManager:
    """
    F21: Role-based UI view separation (Developer vs Regulatory Auditor).
    Auditors receive immutable, read-only DHF snapshots; Developers receive mutable PR triage actions.
    """
    @classmethod
    def get_view_permissions(cls, role: str) -> Dict[str, bool]:
        if role == "auditor":
            return {
                "can_view_dhf": True,
                "can_view_traceability": True,
                "can_export_audit_pack": True,
                "can_modify_code": False,
                "can_suppress_vulnerability": False,
                "can_bypass_policy": False,
            }
        elif role == "developer":
            return {
                "can_view_dhf": False,
                "can_view_traceability": True,
                "can_export_audit_pack": False,
                "can_modify_code": True,
                "can_suppress_vulnerability": True,
                "can_bypass_policy": False,
            }
        return {"can_view_dhf": False, "can_modify_code": False}


class TraceabilityMatrix5Tier:
    """
    F22: Automated 5-tier traceability matrix graph:
    Clinical Need -> SRS Requirement -> Software Architecture (SAD) -> Code Commits -> Tests & Risk Controls.
    """
    def __init__(self):
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.links: List[Tuple[str, str]] = []  # (source_id, target_id)

    def add_node(self, node_id: str, tier: str, title: str):
        self.nodes[node_id] = {"tier": tier, "title": title}

    def link(self, source_id: str, target_id: str):
        self.links.append((source_id, target_id))

    def verify_coverage(self) -> Dict[str, Any]:
        orphaned = []
        for n_id, data in self.nodes.items():
            if data["tier"] == "Need":
                # Check if directed path reaches a Test node
                visited = set()
                queue = [n_id]
                reaches_test = False
                while queue:
                    curr = queue.pop(0)
                    if self.nodes.get(curr, {}).get("tier") == "Test":
                        reaches_test = True
                        break
                    for src, dst in self.links:
                        if src == curr and dst not in visited:
                            visited.add(dst)
                            queue.append(dst)
                if not reaches_test:
                    orphaned.append(n_id)
        has_tests = any(d.get("tier") == "Test" for d in self.nodes.values())
        is_complete = len(orphaned) == 0 and len(self.nodes) > 0 and has_tests
        return {
            "total_nodes": len(self.nodes),
            "total_links": len(self.links),
            "orphaned_needs": orphaned,
            "is_fully_traced": is_complete,
        }


class Part11ESignatureEngine:
    """
    F23: FDA 21 CFR Part 11 & EU Annex 11 Electronic Signature Engine.
    Dual-factor authentication, manifestation of meaning, Ed25519 signature, and RFC 3161 timestamps.
    """
    VALID_REASONS = {"Approval", "Review", "Authorship", "Verification"}

    @classmethod
    def execute_signing_ceremony(
        cls,
        user_id: str,
        full_name: str,
        password_valid: bool,
        totp_valid: bool,
        meaning: str,
        document_hash: str,
        private_key_hex: str,
    ) -> Dict[str, Any]:
        if not (password_valid and totp_valid):
            raise PermissionError("Part 11 Dual-Factor Authentication failed (invalid credentials or TOTP).")
        if meaning not in cls.VALID_REASONS:
            raise ValueError(f"Invalid Part 11 signature meaning: {meaning}. Must be one of {cls.VALID_REASONS}")

        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
        manifestation = {
            "printed_name": full_name,
            "user_id": user_id,
            "date_time_utc": timestamp,
            "meaning_of_signature": meaning,
            "document_hash": document_hash,
            "rfc3161_token": f"RFC3161-TSA-{hashlib.sha256(timestamp.encode()).hexdigest()[:16]}",
        }

        canonical_data = json.dumps(manifestation, sort_keys=True)
        sig_b64 = sign_digest(hashlib.sha256(canonical_data.encode()).hexdigest(), private_key_hex)
        manifestation["digital_signature"] = sig_b64
        return manifestation


class QMSGitSyncBridge:
    """
    F24: Bidirectional synchronization between Git/CI/CD webhooks and QMS/DefectDojo.
    """
    @classmethod
    def verify_webhook_hmac(cls, payload_bytes: bytes, secret: str, signature_header: str) -> bool:
        if not signature_header or not signature_header.startswith("sha256="):
            return False
        expected_hash = signature_header[7:].strip().lower()
        computed = hashlib.sha256(secret.encode() + payload_bytes).hexdigest().lower()
        return computed == expected_hash

    @classmethod
    def process_pr_event(cls, event: str, pr_data: Dict[str, Any]) -> Dict[str, Any]:
        if event in ("pull_request.opened", "pull_request.synchronize"):
            return {
                "action": "TRIGGER_COMPLIANCE_SCAN",
                "pr_number": pr_data.get("number"),
                "commit_sha": pr_data.get("head", {}).get("sha"),
                "qms_tracking_updated": True,
            }
        elif event == "pull_request.closed" and pr_data.get("merged", False):
            return {
                "action": "LOCK_DHF_REVISION",
                "pr_number": pr_data.get("number"),
                "status": "DHF_RECORD_COMMITTED",
            }
        return {"action": "NO_OP"}


class SARIFEventBus:
    """
    F25: OASIS SARIF 2.1.0 In-Memory Event Bus & Normalization.
    """
    @classmethod
    def normalize_findings_to_sarif(cls, findings: List[RawFinding], tool_name: str = "vibesec") -> Dict[str, Any]:
        rules: List[Dict[str, Any]] = []
        results: List[Dict[str, Any]] = []
        seen_rules = set()

        for f in findings:
            if f.rule_id not in seen_rules:
                seen_rules.add(f.rule_id)
                tags = [f.cwe] if isinstance(f.cwe, str) and f.cwe else []
                rules.append({
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "defaultConfiguration": {"level": "error" if f.severity in (Severity.CRITICAL, Severity.HIGH) else "warning"},
                    "properties": {"tags": tags},
                })

            results.append({
                "ruleId": f.rule_id,
                "message": {"text": f.title},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file or "unknown"},
                        "region": {"startLine": f.line_number or 1},
                    }
                }],
                "partialFingerprints": {"primaryLocationHash": f.fingerprint or compute_finding_fingerprint(f.engine, f.rule_id, f.file or "", f.line_number or 1, "")},
            })

        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": "1.0.0",
                        "rules": rules,
                    }
                },
                "results": results,
            }],
        }


class ContainerApplianceSpec:
    """
    F26: Production-ready container appliance validator.
    Validates non-root user, read-only rootfs, dropped capabilities, and healthcheck.
    """
    @classmethod
    def validate_spec(cls, dockerfile_or_manifest: Dict[str, Any]) -> Dict[str, Any]:
        user = dockerfile_or_manifest.get("user", "root")
        is_non_root = user not in ("root", "0", 0)
        read_only_rootfs = dockerfile_or_manifest.get("read_only_rootfs", False)
        dropped_caps = dockerfile_or_manifest.get("drop_capabilities", [])
        drops_all = "ALL" in dropped_caps or set(dropped_caps) >= {"CAP_NET_RAW", "CAP_SYS_ADMIN"}
        has_healthcheck = bool(dockerfile_or_manifest.get("healthcheck"))

        compliant = is_non_root and read_only_rootfs and drops_all and has_healthcheck
        return {
            "is_non_root": is_non_root,
            "read_only_rootfs": read_only_rootfs,
            "drops_all_caps": drops_all,
            "has_healthcheck": has_healthcheck,
            "appliance_compliant": compliant,
        }


class CIPipelineVerifier:
    """
    F27: CI/CD Pipeline workflow verifier for GitHub Actions and GitLab CI.
    """
    REQUIRED_GH_STEPS = ["Checkout code", "Run vibesec scan", "Upload SARIF results", "Check MedTech compliance gate"]

    @classmethod
    def verify_github_workflow(cls, workflow_yaml_text: str) -> Dict[str, Any]:
        present_steps = [s for s in cls.REQUIRED_GH_STEPS if s in workflow_yaml_text]
        is_complete = len(present_steps) == len(cls.REQUIRED_GH_STEPS)
        has_diff_scoping = "git diff" in workflow_yaml_text or "diff-scoped" in workflow_yaml_text
        return {
            "present_steps": present_steps,
            "has_diff_scoping": has_diff_scoping,
            "is_compliant": is_complete and has_diff_scoping,
        }


class C4ArchitectureValidator:
    """
    F28: C4 architecture and implementation plan validator.
    """
    REQUIRED_C4_LEVELS = ["Context", "Container", "Component", "Code"]
    REQUIRED_ROADMAP_PHASES = ["Phase 1 (M1)", "Phase 2 (M2)", "Phase 3 (M3)", "Phase 4 (M4)", "Phase 5 (M5)"]

    @classmethod
    def validate_architecture_spec(cls, spec_doc_text: str) -> Dict[str, Any]:
        c4_present = [lvl for lvl in cls.REQUIRED_C4_LEVELS if lvl in spec_doc_text]
        phases_present = [ph for ph in cls.REQUIRED_ROADMAP_PHASES if ph in spec_doc_text]
        return {
            "c4_levels_covered": c4_present,
            "phases_covered": phases_present,
            "is_valid": len(c4_present) == len(cls.REQUIRED_C4_LEVELS) and len(phases_present) == len(cls.REQUIRED_ROADMAP_PHASES),
        }


# ============================================================================
# 2. Pytest Fixtures
# ============================================================================

@pytest.fixture
def mock_crypto_keypair() -> Tuple[str, str]:
    """Provides a fresh Ed25519 (private_key_hex, public_key_hex) pair."""
    return generate_keypair()


@pytest.fixture
def sample_unified_diff() -> str:
    """Sample unified diff with multiple file hunks."""
    return (
        "diff --git a/services/auth.py b/services/auth.py\n"
        "--- a/services/auth.py\n"
        "+++ b/services/auth.py\n"
        "@@ -10,4 +10,6 @@\n"
        " def verify_token(token):\n"
        "+    # Added tenant verification check\n"
        "+    tenant_id = extract_tenant(token)\n"
        "     return tenant_id\n"
        "diff --git a/models/patient.py b/models/patient.py\n"
        "--- a/models/patient.py\n"
        "+++ b/models/patient.py\n"
        "@@ -45,3 +45,4 @@\n"
        " class PatientRecord:\n"
        "+    tenant_id: str\n"
    )


@pytest.fixture
def sample_sql_migration() -> str:
    """PostgreSQL DDL with table creation and RLS directives."""
    return (
        "CREATE TABLE patients (\n"
        "    id UUID PRIMARY KEY,\n"
        "    tenant_id UUID NOT NULL,\n"
        "    medical_record_number TEXT\n"
        ");\n"
        "ALTER TABLE patients ENABLE ROW LEVEL SECURITY;\n"
        "ALTER TABLE patients FORCE ROW LEVEL SECURITY;\n"
        "CREATE POLICY tenant_isolation_policy ON patients\n"
        "    FOR ALL\n"
        "    USING (tenant_id = current_setting('app.current_tenant')::uuid)\n"
        "    WITH CHECK (tenant_id = current_setting('app.current_tenant')::uuid);\n"
    )


@pytest.fixture
def sample_soup_dependencies() -> List[Dict[str, Any]]:
    """List of SOUP software components for IEC 62304 compilation."""
    return [
        {"name": "fastapi", "version": "0.110.0", "manufacturer": "Tiangolo", "function": "REST API framework"},
        {"name": "pydantic", "version": "2.6.4", "manufacturer": "Pydantic Services Inc", "function": "Data validation & schema enforcement"},
        {"name": "onnxruntime", "version": "1.17.1", "manufacturer": "Microsoft", "function": "Local inference engine"},
        {"name": "cryptography", "version": "42.0.5", "manufacturer": "Python Cryptographic Authority", "function": "Ed25519 and cryptographic primitives"},
    ]


@pytest.fixture
def sample_sarif_payload() -> Dict[str, Any]:
    """Standard OASIS SARIF v2.1.0 payload fixture."""
    finding = RawFinding(
        engine="AstScanner",
        rule_id="eval-detected",
        title="Dynamic code evaluation via eval()",
        severity=Severity.HIGH,
        file="services/evaluator.py",
        line_number=42,
        cwe="CWE-95",
    )
    return SARIFEventBus.normalize_findings_to_sarif([finding])
