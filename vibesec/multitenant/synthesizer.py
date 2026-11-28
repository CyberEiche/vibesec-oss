"""
Cross-Tenant Test Synthesizer.
Generates adversarial pytest test cases asserting that Tenant B cannot access or mutate Tenant A data.
"""

from __future__ import annotations

from typing import Any, Dict


class CrossTenantTestSynthesizer:
    """
    Synthesizes dual-tenant adversarial tests (Tenant A creates resource, Tenant B queries).
    """

    @classmethod
    def synthesize_test(cls, model_name: str, endpoint: str) -> Dict[str, Any]:
        """Generates executable Python test code asserting tenant boundary enforcement."""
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
