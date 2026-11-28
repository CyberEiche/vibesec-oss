"""
PostgreSQL & Supabase Row-Level Security (RLS) Verifier.
Audits database migrations and DDL statements for RLS gaps, missing FORCE RLS,
permissive USING (true) policies, and SECURITY DEFINER search_path leaks.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List


class PostgresRLSVerifier:
    """
    Audits PostgreSQL DDL / Supabase migrations for RLS gaps and SECURITY DEFINER leaks.
    """

    SYSTEM_AND_METADATA_TABLES = {
        "_prisma_migrations",
        "schema_migrations",
        "flyway_schema_history",
        "alembic_version",
        "spatial_ref_sys",
        "geography_columns",
        "geometry_columns",
    }
    SQL_KEYWORDS = {"if", "not", "exists", "table", "only"}

    CREATE_POLICY_STMT = re.compile(
        r"CREATE\s+POLICY\s+(\w+)\s+ON\s+(?:\"?[a-zA-Z0-9_]+\"?\.)?\"?([a-zA-Z0-9_]+)\"?\s+(.*?);",
        re.IGNORECASE | re.DOTALL,
    )
    SECURITY_DEFINER_FN = re.compile(
        r"CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+(\w+).*?SECURITY\s+DEFINER",
        re.IGNORECASE | re.DOTALL,
    )
    SEARCH_PATH_SET = re.compile(
        r"SET\s+search_path\s*=\s*pg_catalog,\s*pg_temp", re.IGNORECASE
    )

    @classmethod
    def _extract_tables(cls, clean_sql: str) -> set[str]:
        # Normalize "CREATE TABLE IF NOT EXISTS" to avoid regex greediness on 'IF'
        normalized = re.sub(
            r"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+",
            "CREATE TABLE ",
            clean_sql,
            flags=re.IGNORECASE,
        )
        found = set()
        pattern = re.compile(
            r"CREATE\s+TABLE\s+(?:\"?[a-zA-Z0-9_]+\"?\.)?\"?([a-zA-Z0-9_]+)\"?",
            re.IGNORECASE,
        )
        for m in pattern.finditer(normalized):
            tbl = m.group(1).strip("\"'")
            tbl_lower = tbl.lower()
            if tbl_lower in cls.SQL_KEYWORDS or tbl_lower in cls.SYSTEM_AND_METADATA_TABLES:
                continue
            found.add(tbl)
        return found

    @classmethod
    def _extract_enabled_rls(cls, clean_sql: str) -> set[str]:
        found = set()
        pattern = re.compile(
            r"ALTER\s+TABLE\s+(?:ONLY\s+)?(?:\"?[a-zA-Z0-9_]+\"?\.)?\"?([a-zA-Z0-9_]+)\"?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY",
            re.IGNORECASE,
        )
        for m in pattern.finditer(clean_sql):
            tbl = m.group(1).strip("\"'")
            found.add(tbl)
        return found

    @classmethod
    def _extract_forced_rls(cls, clean_sql: str) -> set[str]:
        found = set()
        pattern = re.compile(
            r"ALTER\s+TABLE\s+(?:ONLY\s+)?(?:\"?[a-zA-Z0-9_]+\"?\.)?\"?([a-zA-Z0-9_]+)\"?\s+FORCE\s+ROW\s+LEVEL\s+SECURITY",
            re.IGNORECASE,
        )
        for m in pattern.finditer(clean_sql):
            tbl = m.group(1).strip("\"'")
            found.add(tbl)
        return found

    @classmethod
    def audit_migration(cls, sql_text: str) -> Dict[str, Any]:
        """Audits a raw SQL migration script for multi-tenant safety violations."""
        clean_sql = re.sub(r"/\*.*?\*/|--[^\n]*", "", sql_text, flags=re.DOTALL)

        tables = cls._extract_tables(clean_sql)
        enabled_rls = cls._extract_enabled_rls(clean_sql)
        forced_rls = cls._extract_forced_rls(clean_sql)

        enabled_lower = {t.lower() for t in enabled_rls}
        forced_lower = {t.lower() for t in forced_rls}

        missing_enable_rls = [t for t in tables if t.lower() not in enabled_lower]
        missing_force_rls = [t for t in enabled_rls if t.lower() not in forced_lower]

        permissive_policies = []
        asymmetric_policies = []

        # Parse individual policy statements
        for match in cls.CREATE_POLICY_STMT.finditer(clean_sql):
            p_name = match.group(1)
            tbl_name = match.group(2)
            stmt_body = match.group(3)
            stmt_upper = stmt_body.upper()

            # Permissive check: USING (true) or USING (1=1)
            if re.search(
                r"USING\s*\(\s*(true|1\s*=\s*1)\s*\)", stmt_body, re.IGNORECASE
            ):
                permissive_policies.append(p_name)

            # Asymmetric check: if FOR ALL or FOR INSERT/UPDATE, USING is present but WITH CHECK is missing
            if "USING" in stmt_upper and "WITH CHECK" not in stmt_upper:
                if (
                    "FOR ALL" in stmt_upper
                    or "FOR INSERT" in stmt_upper
                    or "FOR UPDATE" in stmt_upper
                ):
                    asymmetric_policies.append(p_name)

        # Check SECURITY DEFINER functions
        sec_def_findings = []
        for fn_match in cls.SECURITY_DEFINER_FN.finditer(clean_sql):
            fn_name = fn_match.group(1)
            fn_body = clean_sql[fn_match.start() : fn_match.end() + 500]
            if not cls.SEARCH_PATH_SET.search(fn_body):
                sec_def_findings.append({
                    "function": fn_name,
                    "issue": "SECURITY DEFINER function lacks SET search_path = pg_catalog, pg_temp (privilege escalation risk).",
                })

        findings = []
        for t in missing_enable_rls:
            findings.append({
                "table": t,
                "type": "MISSING_ENABLE_RLS",
                "severity": "CRITICAL",
                "message": f"Table '{t}' has no ENABLE ROW LEVEL SECURITY statement.",
            })
        for t in missing_force_rls:
            findings.append({
                "table": t,
                "type": "MISSING_FORCE_RLS",
                "severity": "HIGH",
                "message": f"Table '{t}' has ENABLE RLS but lacks FORCE ROW LEVEL SECURITY.",
            })
        for p in permissive_policies:
            findings.append({
                "policy": p,
                "type": "PERMISSIVE_USING_TRUE",
                "severity": "CRITICAL",
                "message": f"Policy '{p}' uses permissive USING (true/1=1) predicate.",
            })
        for p in asymmetric_policies:
            findings.append({
                "policy": p,
                "type": "ASYMMETRIC_POLICY_MISSING_CHECK",
                "severity": "HIGH",
                "message": f"Policy '{p}' specifies USING without matching WITH CHECK clause.",
            })
        for s in sec_def_findings:
            findings.append({
                "function": s["function"],
                "type": "SECURITY_DEFINER_LEAK",
                "severity": "CRITICAL",
                "message": s["issue"],
            })

        return {
            "tables_detected": sorted(list(tables)),
            "findings": findings,
            "is_secure": len(findings) == 0,
        }
