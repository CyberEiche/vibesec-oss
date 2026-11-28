import pytest
from vibesec.fingerprint import compute_finding_fingerprint


def test_compute_finding_fingerprint_deterministic():
    fp1 = compute_finding_fingerprint(
        engine="Semgrep",
        rule_id="ai-prompt-injection-fstring-python",
        file_path="app/api.py",
        line_number=42,
        code_snippet="client.chat.completions.create(messages=[f'{user_input}'])",
    )
    fp2 = compute_finding_fingerprint(
        engine="semgrep",
        rule_id="AI-PROMPT-INJECTION-FSTRING-PYTHON",
        file_path="app/api.py",
        line_number=42,
        code_snippet="  client.chat.completions.create(messages=[f'{user_input}'])  ",
    )
    assert fp1 == fp2
    assert len(fp1) == 64


def test_compute_finding_fingerprint_differs_across_rules():
    fp1 = compute_finding_fingerprint("Semgrep", "rule-a", "app.py", 10)
    fp2 = compute_finding_fingerprint("Semgrep", "rule-b", "app.py", 10)
    assert fp1 != fp2

