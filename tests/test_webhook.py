import hashlib
import hmac
from vibesec.app.webhook import format_check_run_annotations, verify_github_signature
from vibesec.models import RawFinding, Severity


def test_verify_github_signature():
    secret = "my-secret-key-12345"
    payload = b'{"action": "opened", "number": 42}'

    # Valid signature
    mac = hmac.new(secret.encode("utf-8"), msg=payload, digestmod=hashlib.sha256)
    sig_header = f"sha256={mac.hexdigest()}"
    assert verify_github_signature(payload, sig_header, secret) is True

    # Bad signature
    assert verify_github_signature(payload, "sha256=invalidhex", secret) is False

    # Missing header or secret
    assert verify_github_signature(payload, None, secret) is False
    assert verify_github_signature(payload, sig_header, "") is False


def test_format_check_run_annotations():
    findings = [
        RawFinding(
            engine="Semgrep",
            rule_id="ai-prompt-injection",
            title="Prompt Injection",
            severity=Severity.HIGH,
            file="app/chat.py",
            line_number=10,
            end_line=12,
            description="Detailed explanation",
        )
    ]

    annotations = format_check_run_annotations(findings, Severity.HIGH)
    assert len(annotations) == 1
    ann = annotations[0]
    assert ann["path"] == "app/chat.py"
    assert ann["start_line"] == 10
    assert ann["end_line"] == 12
    assert ann["annotation_level"] == "failure"
    assert "ai-prompt-injection" in ann["title"]
    assert "Prompt Injection" in ann["message"]
