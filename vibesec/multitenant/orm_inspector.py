"""
Multi-Tenant & Database ORM / Query AST Inspector.
Detects:
1. Schema-aware missing tenant_id filters on multi-tenant models
2. Dangerous raw SQL injections ($queryRawUnsafe / $executeRawUnsafe with dynamic concatenation)
3. Unbounded findMany queries risking database memory exhaustion
4. Sensitive field leaks in unprojected queries
5. Unscoped raw SQL SELECT statements
"""

from __future__ import annotations

import ast
import re
from typing import Any, Dict, List, Optional, Set


class TenantFilterInspector:
    """
    AST & SQL database security and tenant filter inspector across Prisma, Drizzle, SQLAlchemy, and raw SQL.
    """

    PRISMA_FIND = re.compile(
        r"\bprisma\.(?P<model>\w+)\.(?P<method>findMany|findFirst|findUnique)\s*\(\s*(?P<body>\{.*?\})\s*\)",
        re.DOTALL,
    )

    PRISMA_UNSAFE_RAW = re.compile(
        r"\bprisma\.\$(?P<method>queryRawUnsafe|executeRawUnsafe)\s*\(\s*(?P<arg>[^)]+)\)",
        re.DOTALL,
    )

    RAW_SQL_SELECT_STRIP_COMMENTS = re.compile(r"/\*.*?\*/|--[^\n]*", re.DOTALL)

    @classmethod
    def inspect_prisma(
        cls,
        code: str,
        tenant_models: Optional[Set[str]] = None,
        is_multitenant_project: Optional[bool] = None,
        sensitive_models: Optional[Dict[str, List[str]]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Inspects Prisma TypeScript/JavaScript code for:
        - Missing tenant_id scoping (only on tenant models)
        - SQL injection via $queryRawUnsafe
        - Unbounded findMany queries (missing take)
        - Sensitive field exposure without select/omit
        """
        findings: List[Dict[str, Any]] = []

        # 1. SQL Injection via $queryRawUnsafe or $executeRawUnsafe
        for raw_match in cls.PRISMA_UNSAFE_RAW.finditer(code):
            method = raw_match.group("method")
            arg = raw_match.group("arg").strip()
            # If string concatenation (+) or template variable (${) is used inside unsafe raw query
            if "${" in arg or " + " in arg or ".concat(" in arg:
                findings.append({
                    "rule_id": "PRISMA_UNSAFE_RAW_QUERY",
                    "severity": "CRITICAL",
                    "message": (
                        f"Dangerous string concatenation in prisma.${method}({arg[:40]}...). "
                        f"Vulnerable to SQL Injection (CWE-89). Use parameterized tagged template prisma.$queryRaw`...` instead."
                    ),
                    "snippet": raw_match.group(0)[:120],
                })

        # 2. Inspect findMany / findFirst / findUnique
        for match in cls.PRISMA_FIND.finditer(code):
            model = match.group("model")
            method = match.group("method")
            body = match.group("body")
            model_lower = model.lower()

            # A. Tenant Scoping Check (only if project is multi-tenant and model is a tenant model)
            should_check_tenant = True
            if is_multitenant_project is False:
                should_check_tenant = False
            elif tenant_models is not None:
                should_check_tenant = model_lower in tenant_models

            if should_check_tenant:
                has_tenant_filter = any(
                    k in body for k in ("tenant_id", "tenantId", "org_id", "orgId", "organization_id", "organizationId", "clinic_id", "clinicId", "account_id", "accountId")
                )
                if not has_tenant_filter:
                    findings.append({
                        "rule_id": "PRISMA_MISSING_TENANT_ID",
                        "severity": "CRITICAL",
                        "message": f"Prisma query `prisma.{model}.{method}({{ where: ... }})` lacks mandatory tenant scoping filter.",
                        "snippet": match.group(0)[:80],
                    })

            # B. Unbounded findMany queries (missing take / limit in queries)
            if method == "findMany":
                has_limit = any(k in body for k in ("take:", "take :", "cursor:", "cursor :", "distinct:"))
                # If neither take nor cursor is set, and where is not looking up by unique id
                if not has_limit and "id:" not in body and "id :" not in body:
                    findings.append({
                        "rule_id": "PRISMA_UNBOUNDED_FIND_MANY",
                        "severity": "MEDIUM",
                        "message": (
                            f"Prisma query `prisma.{model}.findMany(...)` does not specify a `take` pagination limit. "
                            f"Unbounded table scans risk database memory exhaustion (CWE-400)."
                        ),
                        "snippet": match.group(0)[:80],
                    })

            # C. Sensitive Field Exposure Check
            if sensitive_models and model_lower in sensitive_models:
                sens_fields = sensitive_models[model_lower]
                has_projection = any(k in body for k in ("select:", "select :", "omit:", "omit :"))
                if not has_projection:
                    findings.append({
                        "rule_id": "PRISMA_SENSITIVE_FIELD_EXPOSURE",
                        "severity": "HIGH",
                        "message": (
                            f"Prisma query `prisma.{model}.{method}(...)` returns model containing sensitive fields "
                            f"{sens_fields} without a `select` or `omit` filter (CWE-200)."
                        ),
                        "snippet": match.group(0)[:80],
                    })

        return findings

    @classmethod
    def inspect_sqlalchemy(
        cls,
        code: str,
        tenant_models: Optional[Set[str]] = None,
        is_multitenant_project: Optional[bool] = None,
    ) -> List[Dict[str, Any]]:
        """Inspects SQLAlchemy Python code for missing tenant scoping and SQL injections."""
        findings = []

        # Check for raw string concatenation / f-strings in text(...) or execute(...)
        raw_sql_inj = re.compile(r"\b(execute|text)\s*\(\s*f[\"'].*?\{.*?\}[\"']", re.DOTALL)
        for match in raw_sql_inj.finditer(code):
            findings.append({
                "rule_id": "SQLALCHEMY_RAW_SQL_INJECTION",
                "severity": "CRITICAL",
                "message": f"Python f-string interpolation inside SQL execution `{match.group(0)[:50]}...`. Vulnerable to SQL Injection (CWE-89).",
                "snippet": match.group(0)[:80],
            })

        if is_multitenant_project is False:
            return findings

        try:
            tree = ast.parse(code)
            seen_snippets = set()
            for node in ast.walk(tree):
                if isinstance(node, (ast.Return, ast.Expr, ast.Assign)):
                    snippet = ast.unparse(node)
                    if re.search(r"\b(query|select)\s*\(", snippet):
                        if (
                            "tenant_id" not in snippet
                            and "tenantId" not in snippet
                            and "org_id" not in snippet
                            and "organization_id" not in snippet
                        ):
                            if snippet not in seen_snippets:
                                seen_snippets.add(snippet)
                                findings.append({
                                    "rule_id": "SQLALCHEMY_MISSING_TENANT_ID",
                                    "severity": "CRITICAL",
                                    "message": f"SQLAlchemy query `{snippet}` missing tenant_id filter.",
                                    "snippet": snippet,
                                })
        except Exception:
            pass
        return findings

    @classmethod
    def inspect_raw_sql(cls, query: str, is_multitenant: bool = True) -> List[Dict[str, Any]]:
        """Inspects raw SQL statements for missing WHERE clauses and tenant predicates."""
        findings = []
        clean_query = cls.RAW_SQL_SELECT_STRIP_COMMENTS.sub("", query).strip()
        clean_upper = clean_query.upper()

        if clean_upper.startswith("SELECT") and "FROM" in clean_upper:
            if "WHERE" not in clean_upper:
                findings.append({
                    "rule_id": "RAW_SQL_UNSCOPED_SELECT",
                    "severity": "HIGH",
                    "message": "Raw SQL SELECT query has no WHERE clause, potentially returning unbounded records.",
                    "query": clean_query,
                })
            elif is_multitenant and ("TENANT_ID" not in clean_upper and "ORG_ID" not in clean_upper):
                findings.append({
                    "rule_id": "RAW_SQL_MISSING_TENANT_FILTER",
                    "severity": "CRITICAL",
                    "message": "Raw SQL SELECT query WHERE clause does not filter by tenant_id.",
                    "query": clean_query,
                })

        # Destructive migration check
        if re.search(r"\bDROP\s+TABLE\b", clean_upper) and "IF EXISTS" not in clean_upper:
            findings.append({
                "rule_id": "MIGRATION_DESTRUCTIVE_DROP_TABLE",
                "severity": "HIGH",
                "message": "Destructive DROP TABLE statement without safety guard or IF EXISTS clause.",
                "query": clean_query,
            })

        return findings
