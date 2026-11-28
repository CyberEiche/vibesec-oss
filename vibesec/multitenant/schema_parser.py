"""
Prisma & Database Schema Parser.
Extracts models, tenant fields, database providers, and security configurations
from schema.prisma to enable schema-aware database auditing.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


class PrismaSchemaAnalyzer:
    """
    Parses schema.prisma files to extract database provider, models,
    tenant-scoping fields, and security-relevant metadata.
    """

    TENANT_FIELD_PATTERNS = {
        "tenant_id",
        "tenantid",
        "org_id",
        "orgid",
        "organization_id",
        "organizationid",
        "clinic_id",
        "clinicid",
        "account_id",
        "accountid",
    }

    SENSITIVE_FIELD_PATTERNS = {
        "password",
        "passwordhash",
        "passwd",
        "secret",
        "secretkey",
        "accesstoken",
        "refreshtoken",
        "apikey",
        "privatekey",
        "salt",
    }

    @classmethod
    def find_schema(cls, search_root: Path) -> Optional[Path]:
        """Locates schema.prisma in search_root or standard locations."""
        if search_root.is_file() and search_root.name == "schema.prisma":
            return search_root

        candidates = [
            search_root / "prisma" / "schema.prisma",
            search_root / "schema.prisma",
        ]
        for c in candidates:
            if c.exists() and c.is_file():
                return c

        if search_root.is_dir():
            for p in search_root.glob("**/schema.prisma"):
                if "node_modules" not in p.parts and ".git" not in p.parts:
                    return p
        return None

    @classmethod
    def analyze(cls, schema_text: str) -> Dict[str, Any]:
        """
        Parses schema.prisma content into structured security metadata.
        """
        # 1. Detect provider (postgresql, mysql, sqlite, mongodb, sqlserver, cockroachdb) inside datasource block
        ds_match = re.search(r'datasource\s+\w+\s*\{[^}]*provider\s*=\s*"([^"]+)"', schema_text, re.DOTALL)
        if ds_match:
            provider = ds_match.group(1).lower()
        else:
            provider_match = re.search(r'provider\s*=\s*"([^"]+)"', schema_text)
            provider = provider_match.group(1).lower() if provider_match else "unknown"

        # 2. Check for hardcoded connection strings
        hardcoded_urls = []
        for match in re.finditer(r'url\s*=\s*"([^"]+)"', schema_text):
            val = match.group(1).strip()
            if not val.startswith("env("):
                hardcoded_urls.append(val)

        # 3. Parse models, fields, and indices
        models: Dict[str, List[str]] = {}
        model_sensitive_fields: Dict[str, List[str]] = {}
        model_indices: Dict[str, List[str]] = {}

        model_blocks = re.finditer(r"model\s+(\w+)\s*\{([^}]+)\}", schema_text)
        for m in model_blocks:
            m_name = m.group(1)
            body = m.group(2)
            fields: List[str] = []
            sensitive: List[str] = []
            indices: List[str] = []

            for line in body.splitlines():
                line = line.strip()
                if not line or line.startswith("//"):
                    continue

                if line.startswith("@@index") or line.startswith("@@unique"):
                    indices.append(line)
                    continue

                parts = line.split()
                if parts:
                    f_name = parts[0]
                    fields.append(f_name)
                    if f_name.lower() in cls.SENSITIVE_FIELD_PATTERNS:
                        sensitive.append(f_name)

            models[m_name] = fields
            if sensitive:
                model_sensitive_fields[m_name.lower()] = sensitive
            if indices:
                model_indices[m_name.lower()] = indices

        # 4. Determine tenant-scoped models
        tenant_models: Set[str] = set()
        for m_name, f_list in models.items():
            for f in f_list:
                if f.lower() in cls.TENANT_FIELD_PATTERNS:
                    tenant_models.add(m_name.lower())
                    break

        is_multitenant = len(tenant_models) > 0

        # 5. Missing foreign key index checks (foreign keys ending in 'Id' without index)
        missing_fk_indices: List[Dict[str, str]] = []
        for m_name, f_list in models.items():
            idx_text = " ".join(model_indices.get(m_name.lower(), []))
            for f in f_list:
                if (f.endswith("Id") or f.endswith("_id")) and f.lower() not in cls.TENANT_FIELD_PATTERNS:
                    if f not in idx_text:
                        missing_fk_indices.append({
                            "model": m_name,
                            "field": f,
                            "message": f"Model '{m_name}' has relation foreign key '{f}' lacking an @@index([{f}]).",
                        })

        return {
            "provider": provider,
            "is_postgres": provider in ("postgresql", "postgres", "cockroachdb"),
            "models_count": len(models),
            "models": list(models.keys()),
            "tenant_models": tenant_models,
            "is_multitenant": is_multitenant,
            "hardcoded_urls": hardcoded_urls,
            "sensitive_fields": model_sensitive_fields,
            "missing_fk_indices": missing_fk_indices,
        }
