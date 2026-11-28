"""
Ephemeral In-Memory Multi-Tenant Runner.
Simulates tenant context, row-level security isolation, and data access.
"""

from __future__ import annotations

from typing import Any, Dict, Optional


class EphemeralTenantRunner:
    """
    Ephemeral multi-tenant test runner executing isolation checks in <10ms.
    """

    def __init__(self) -> None:
        self.db_state: Dict[str, Dict[str, Any]] = {}

    def insert_as_tenant(
        self, tenant_id: str, table: str, record_id: str, data: Dict[str, Any]
    ) -> None:
        key = f"{table}:{record_id}"
        self.db_state[key] = {"tenant_id": tenant_id, "data": data}

    def query_as_tenant(
        self, tenant_id: str, table: str, record_id: str, enforce_rls: bool = True
    ) -> Optional[Dict[str, Any]]:
        key = f"{table}:{record_id}"
        record = self.db_state.get(key)
        if not record:
            return None
        if enforce_rls:
            if record["tenant_id"] != tenant_id:
                return None  # RLS enforced: Tenant B cannot access Tenant A
        return record["data"]
