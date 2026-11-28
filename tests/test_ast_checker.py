"""
Unit tests for VibeSec Fast in-process AST static security scanner.
Verifies all 4 security rules, negative cases, error handling, and orchestrator hooks.
"""

from pathlib import Path
import pytest
from typer.testing import CliRunner

from vibesec.cli import app
from vibesec.config import VibeSecConfig
from vibesec.models import Severity
from vibesec.scanners.ast_checker import AstScanner
from vibesec.scanners.orchestrator import execute_security_scan

runner = CliRunner()


@pytest.mark.asyncio
async def test_ast_checker_eval_exec_compile(tmp_path: Path):
    vuln_file = tmp_path / "dynamic_code.py"
    vuln_file.write_text(
        "import builtins\n"
        "eval('2 + 2')\n"
        "exec('import os')\n"
        "compile('x = 1', '<string>', 'exec')\n"
        "builtins.eval('1 + 1')\n",
        encoding="utf-8",
    )
    scanner = AstScanner()
    cfg = VibeSecConfig()
    findings, errors = await scanner.scan(tmp_path, cfg)

    assert len(errors) == 0
    assert len(findings) == 4
    for f in findings:
        assert f.rule_id == "VIBESEC-AST-001"
        assert f.severity == Severity.CRITICAL
        assert f.cwe == "CWE-95"
        assert f.file == "dynamic_code.py"


@pytest.mark.asyncio
async def test_ast_checker_command_injection(tmp_path: Path):
    vuln_file = tmp_path / "cmd_injection.py"
    vuln_file.write_text(
        "import os\n"
        "import subprocess\n"
        "from os import system\n"
        "os.system('ls -la')\n"
        "os.popen('cat /etc/passwd')\n"
        "subprocess.run(['bash', '-c', 'echo hi'], shell=True)\n"
        "subprocess.Popen('id', shell=True)\n"
        "system('whoami')\n",
        encoding="utf-8",
    )
    scanner = AstScanner()
    cfg = VibeSecConfig()
    findings, errors = await scanner.scan(tmp_path, cfg)

    assert len(errors) == 0
    assert len(findings) == 5
    for f in findings:
        assert f.rule_id == "VIBESEC-AST-002"
        assert f.severity == Severity.CRITICAL
        assert f.cwe == "CWE-78"


@pytest.mark.asyncio
async def test_ast_checker_insecure_deserialization(tmp_path: Path):
    vuln_file = tmp_path / "deserialization.py"
    vuln_file.write_text(
        "import pickle\n"
        "import _pickle\n"
        "import yaml\n"
        "from pickle import loads\n"
        "pickle.loads(b'payload')\n"
        "pickle.load(open('data.pkl', 'rb'))\n"
        "_pickle.loads(b'payload')\n"
        "loads(b'payload')\n"
        "yaml.load('foo: bar')\n"
        "yaml.load('foo: bar', Loader=None)\n",
        encoding="utf-8",
    )
    scanner = AstScanner()
    cfg = VibeSecConfig()
    findings, errors = await scanner.scan(tmp_path, cfg)

    assert len(errors) == 0
    assert len(findings) == 6
    for f in findings:
        assert f.rule_id == "VIBESEC-AST-003"
        assert f.severity == Severity.HIGH
        assert f.cwe == "CWE-502"


@pytest.mark.asyncio
async def test_ast_checker_insecure_tempfile(tmp_path: Path):
    vuln_file = tmp_path / "temp_file.py"
    vuln_file.write_text(
        "import tempfile\n"
        "from tempfile import mktemp\n"
        "tempfile.mktemp()\n"
        "mktemp()\n",
        encoding="utf-8",
    )
    scanner = AstScanner()
    cfg = VibeSecConfig()
    findings, errors = await scanner.scan(tmp_path, cfg)

    assert len(errors) == 0
    assert len(findings) == 2
    for f in findings:
        assert f.rule_id == "VIBESEC-AST-004"
        assert f.severity == Severity.MEDIUM
        assert f.cwe == "CWE-377"


@pytest.mark.asyncio
async def test_ast_checker_negative_safe_cases(tmp_path: Path):
    safe_file = tmp_path / "safe_code.py"
    safe_file.write_text(
        "import ast\n"
        "import subprocess\n"
        "import tempfile\n"
        "import yaml\n"
        "subprocess.run(['ls', '-la'], shell=False)\n"
        "subprocess.run(['ls', '-la'])\n"
        "subprocess.Popen(['echo', 'hello'])\n"
        "yaml.safe_load('foo: bar')\n"
        "yaml.load('foo: bar', Loader=yaml.SafeLoader)\n"
        "tempfile.NamedTemporaryFile()\n"
        "tempfile.TemporaryDirectory()\n"
        "ast.literal_eval('[1, 2, 3]')\n",
        encoding="utf-8",
    )
    scanner = AstScanner()
    cfg = VibeSecConfig()
    findings, errors = await scanner.scan(tmp_path, cfg)

    assert len(errors) == 0
    assert len(findings) == 0


@pytest.mark.asyncio
async def test_ast_checker_syntax_error_graceful(tmp_path: Path):
    broken_file = tmp_path / "broken.py"
    broken_file.write_text("def invalid syntax ::: (((\n", encoding="utf-8")

    scanner = AstScanner()
    cfg = VibeSecConfig()
    findings, errors = await scanner.scan(tmp_path, cfg)

    assert len(findings) == 0
    assert len(errors) == 1
    assert "AST syntax error in broken.py" in errors[0]


@pytest.mark.asyncio
async def test_orchestrator_integration_ast_flag(tmp_path: Path):
    vuln_file = tmp_path / "vuln.py"
    vuln_file.write_text("eval('1+1')\n", encoding="utf-8")

    # When AST is enabled (default)
    cfg_enabled = VibeSecConfig(no_ast=False)
    res_enabled = await execute_security_scan(tmp_path, cfg_enabled)
    assert "AstChecker" in res_enabled.engines_run
    assert any(f.rule_id == "VIBESEC-AST-001" for f in res_enabled.findings)

    # When AST is disabled via no_ast=True
    cfg_disabled = VibeSecConfig(no_ast=True)
    res_disabled = await execute_security_scan(tmp_path, cfg_disabled)
    assert "AstChecker" not in res_disabled.engines_run
    assert not any(f.rule_id == "VIBESEC-AST-001" for f in res_disabled.findings)


def test_cli_scan_no_ast_option(tmp_path: Path):
    clean_file = tmp_path / "main.py"
    clean_file.write_text("print('clean')\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(tmp_path), "--no-ast"])
    assert result.exit_code == 0
    assert "Clean scan!" in result.stdout


@pytest.mark.asyncio
async def test_ast_checker_ignores_directories_ending_in_py(tmp_path: Path):
    """Adversarial hardening: verify directory matching *.py does not crash scan with IsADirectoryError."""
    dir_with_py_suffix = tmp_path / "somemodule.py"
    dir_with_py_suffix.mkdir()
    valid_file = dir_with_py_suffix / "actual_code.py"
    valid_file.write_text("x = 1\n", encoding="utf-8")

    scanner = AstScanner()
    cfg = VibeSecConfig()
    findings, errors = await scanner.scan(tmp_path, cfg)
    assert len(errors) == 0
    assert len(findings) == 0


@pytest.mark.asyncio
async def test_ast_checker_positional_safe_yaml_loader(tmp_path: Path):
    """Adversarial hardening: verify positional SafeLoader arguments in yaml.load are not flagged."""
    test_file = tmp_path / "safe_yaml.py"
    test_file.write_text(
        "import yaml\n"
        "from yaml import SafeLoader\n"
        "data1 = yaml.load('key: val', yaml.SafeLoader)\n"
        "data2 = yaml.load('key: val', SafeLoader)\n",
        encoding="utf-8",
    )
    scanner = AstScanner()
    cfg = VibeSecConfig()
    findings, errors = await scanner.scan(tmp_path, cfg)
    assert len(errors) == 0
    assert len(findings) == 0

