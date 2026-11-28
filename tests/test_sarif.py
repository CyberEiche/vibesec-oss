import json
from pathlib import Path
from vibesec.models import RawFinding, SecurityScanResult, Severity
from vibesec.reporters.sarif import generate_sarif_log, write_sarif_file


def test_generate_sarif_log_structure():
    result = SecurityScanResult(
        target_dir="/test",
        scan_duration_seconds=1.23,
        engines_run=["Semgrep", "Secret-Scanner"],
        findings=[
            RawFinding(
                engine="Semgrep",
                rule_id="ai-prompt-injection-fstring-python",
                title="Prompt Injection Vulnerability",
                severity=Severity.CRITICAL,
                file="app/api.py",
                line_number=42,
                end_line=45,
                cwe="CWE-20",
                description="Unsanitized user prompt concatenated into LLM call.",
                fix_suggestion="sanitize_prompt(user_input)",
            )
        ],
    )

    sarif = generate_sarif_log(result)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "VibeSec"
    
    # Check rich rule help markdown
    rule = run["tool"]["driver"]["rules"][0]
    assert "help" in rule
    assert "markdown" in rule["help"]
    assert "sanitize_prompt(user_input)" in rule["help"]["markdown"]

    assert len(run["results"]) == 1
    res = run["results"][0]
    assert res["ruleId"] == "ai-prompt-injection-fstring-python"
    assert res["level"] == "error"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/api.py"
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 42
    assert res["locations"][0]["physicalLocation"]["region"]["endLine"] == 45

    # Check embedded fixes object
    assert "fixes" in res
    assert res["fixes"][0]["artifactChanges"][0]["replacements"][0]["insertedContent"]["text"] == "sanitize_prompt(user_input)"


def test_write_sarif_file(tmp_path: Path):
    result = SecurityScanResult(
        target_dir=str(tmp_path),
        findings=[],
    )
    out_file = tmp_path / "test.sarif"
    write_sarif_file(result, out_file)
    assert out_file.exists()
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"

