import os
from pathlib import Path
from vibesec.models import RawFinding, SecurityScanResult, Severity
from vibesec.reporters.github_actions import emit_github_annotations, write_github_step_summary


def test_emit_github_annotations(capsys):
    os.environ["GITHUB_ACTIONS"] = "true"
    try:
        result = SecurityScanResult(
            target_dir="/test",
            findings=[
                RawFinding(
                    engine="Semgrep",
                    rule_id="ai-prompt-injection",
                    title="Prompt Injection Vulnerability",
                    severity=Severity.HIGH,
                    file="app/api.py",
                    line_number=42,
                )
            ],
        )

        emit_github_annotations(result, Severity.HIGH)
        captured = capsys.readouterr()
        assert "::error file=app/api.py,line=42,title=Semgrep - ai-prompt-injection::" in captured.out
    finally:
        del os.environ["GITHUB_ACTIONS"]


def test_write_github_step_summary(tmp_path: Path):
    summary_file = tmp_path / "step_summary.md"
    os.environ["GITHUB_STEP_SUMMARY"] = str(summary_file)
    try:
        result = SecurityScanResult(
            target_dir="/test",
            scan_duration_seconds=0.45,
            engines_run=["Semgrep", "Secret-Scanner", "Google-OSV"],
            findings=[
                RawFinding(
                    engine="Google-OSV",
                    rule_id="CVE-2023-1234",
                    title="Vulnerable Package",
                    severity=Severity.HIGH,
                    file="requirements.txt",
                )
            ],
        )

        write_github_step_summary(result, Severity.HIGH)
        assert summary_file.exists()
        content = summary_file.read_text(encoding="utf-8")
        assert "## 🛡️ VibeSec Security & AI Guardrails Audit" in content
        assert "CVE-2023-1234" in content
        assert "Google-OSV" in content
    finally:
        del os.environ["GITHUB_STEP_SUMMARY"]

