from pathlib import Path
from typer.testing import CliRunner

from vibesec import __version__
from vibesec.cli import app

runner = CliRunner()


def test_cli_version():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert f"VibeSec version {__version__}" in result.stdout


def test_cli_scan_clean_dir(tmp_path: Path):
    clean_file = tmp_path / "main.py"
    clean_file.write_text("print('hello world')\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 0
    assert "Clean scan!" in result.stdout


def test_cli_scan_fails_on_critical_secret(tmp_path: Path):
    vuln_file = tmp_path / "config.py"
    vuln_file.write_text("API_KEY = 'sk-live_123456789012345678901234'\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(tmp_path), "--severity", "HIGH"])
    assert result.exit_code == 1
    assert "Scan failed" in result.stdout or "Stripe" in result.stdout


def test_cli_fix_options_help():
    import re
    result = runner.invoke(app, ["fix", "--help"])
    assert result.exit_code == 0
    clean_stdout = re.sub(r"\x1b\[[0-9;]*[a-zA-Z]", "", result.stdout)
    assert "--model" in clean_stdout
    assert "--api-key" in clean_stdout
    assert "--api-base" in clean_stdout


def test_cli_fix_clean_dir(tmp_path: Path):
    clean_file = tmp_path / "main.py"
    clean_file.write_text("print('clean code')\n", encoding="utf-8")

    result = runner.invoke(app, ["fix", str(tmp_path), "--model", "deepseek/deepseek-chat"])
    assert result.exit_code == 0
    assert "Zero vulnerabilities detected" in result.stdout


def test_cli_sbom_generation(tmp_path: Path):
    req_file = tmp_path / "requirements.txt"
    req_file.write_text("fastapi==0.110.0\npydantic==2.6.4\n", encoding="utf-8")

    out_sbom = tmp_path / "bom.json"
    result = runner.invoke(app, ["sbom", str(tmp_path), "--output", str(out_sbom)])
    assert result.exit_code == 0
    assert "CycloneDX 1.5 SBOM Generated" in result.stdout
    assert out_sbom.exists()

    import json
    data = json.loads(out_sbom.read_text(encoding="utf-8"))
    assert data["bomFormat"] == "CycloneDX"
    assert data["specVersion"] == "1.5"
    assert len(data["components"]) == 2
    assert any(c["name"] == "fastapi" for c in data["components"])


def test_cli_sbom_stdout(tmp_path: Path):
    req_file = tmp_path / "requirements.txt"
    req_file.write_text("requests==2.31.0\n", encoding="utf-8")

    result = runner.invoke(app, ["sbom", str(tmp_path), "--stdout"])
    assert result.exit_code == 0
    import json
    data = json.loads(result.stdout)
    assert data["bomFormat"] == "CycloneDX"
    assert data["components"][0]["name"] == "requests"

