import pytest
from pathlib import Path
from vibesec.config import VibeSecConfig
from vibesec.models import Severity
from vibesec.scanners.secrets import SecretScanner


@pytest.mark.asyncio
async def test_detects_openai_key_in_file(tmp_path: Path):
    vuln_file = tmp_path / "service.py"
    vuln_file.write_text(
        "import os\n"
        "OPENAI_KEY = 'sk-abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGHIJK'\n",
        encoding="utf-8",
    )
    scanner = SecretScanner()
    cfg = VibeSecConfig()
    findings, errors = await scanner.scan(tmp_path, cfg)

    assert len(findings) >= 1
    openai_finding = next((f for f in findings if f.rule_id == "openai-api-key"), None)
    assert openai_finding is not None
    assert openai_finding.severity == Severity.CRITICAL
    assert openai_finding.code_snippet.startswith("sk-a")
    assert openai_finding.code_snippet.endswith("HIJK")


@pytest.mark.asyncio
async def test_detects_rsa_private_key(tmp_path: Path):
    key_file = tmp_path / "id_rsa"
    key_file.write_text(
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA0Y1...\n"
        "-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    scanner = SecretScanner()
    cfg = VibeSecConfig()
    findings, errors = await scanner.scan(tmp_path, cfg)

    assert any(f.rule_id == "rsa-private-key" for f in findings)
