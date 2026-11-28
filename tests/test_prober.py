"""
Unit and integration tests for VibeSec Target Validation Truth Layer & Prober.
All tests use in-memory MockTransport and socket mocks (< 0.05s runtime, zero external network calls).
"""

import socket
from unittest.mock import MagicMock, patch
import httpx
import pytest
from typer.testing import CliRunner

from vibesec.cli import app
from vibesec.models import RawFinding, Severity
from vibesec.prober.engine import ProberEngine
from vibesec.prober.target_validation import (
    TargetValidationResult,
    TargetValidationState,
    apply_target_truth,
    parse_target,
    validate_target_truth,
)

runner = CliRunner()


def test_parse_target():
    url, scheme, host, port = parse_target("https://example.com:8443/api")
    assert scheme == "https"
    assert host == "example.com"
    assert port == 8443

    url, scheme, host, port = parse_target("example.com")
    assert scheme == "https"
    assert host == "example.com"
    assert port == 443

    url, scheme, host, port = parse_target("localhost:8000")
    assert scheme == "http"
    assert host == "localhost"
    assert port == 8000


@patch("socket.getaddrinfo")
def test_target_validation_dns_failure(mock_getaddr):
    mock_getaddr.side_effect = socket.gaierror("Name or service not known")
    res = validate_target_truth("https://dead-domain-that-does-not-exist.invalid")
    assert res.state == TargetValidationState.UNREACHABLE_TARGET
    assert "DNS resolution failed" in (res.error_message or "")
    assert res.ip_addresses == []


@patch("socket.create_connection")
@patch("socket.getaddrinfo")
def test_target_validation_tcp_failure(mock_getaddr, mock_conn):
    mock_getaddr.return_value = [(2, 1, 6, "", ("93.184.216.34", 80))]
    mock_conn.side_effect = ConnectionRefusedError("Connection refused")

    res = validate_target_truth("http://93.184.216.34")
    assert res.state == TargetValidationState.UNREACHABLE_TARGET
    assert "TCP connection failed" in (res.error_message or "")


@patch("socket.create_connection")
@patch("socket.getaddrinfo")
def test_target_validation_http_success(mock_getaddr, mock_conn):
    mock_getaddr.return_value = [(2, 1, 6, "", ("93.184.216.34", 80))]
    mock_conn.return_value = MagicMock()

    mock_transport = httpx.MockTransport(lambda req: httpx.Response(200, text="OK"))
    client = httpx.Client(transport=mock_transport)

    res = validate_target_truth("http://93.184.216.34", http_client=client)
    assert res.state == TargetValidationState.VERIFIED_TARGET
    assert res.response_time_ms >= 0


@patch("socket.create_connection")
@patch("socket.getaddrinfo")
def test_target_validation_partial_target(mock_getaddr, mock_conn):
    mock_getaddr.return_value = [(2, 1, 6, "", ("93.184.216.34", 443))]
    mock_conn.return_value = MagicMock()

    def raise_ssl(req):
        raise httpx.ConnectError("SSL handshake failure")

    client = httpx.Client(transport=httpx.MockTransport(raise_ssl))
    res = validate_target_truth("https://93.184.216.34", http_client=client)
    assert res.state == TargetValidationState.PARTIAL_TARGET
    assert "HTTP/TLS check failed" in (res.error_message or "")


def test_apply_target_truth_unreachable():
    val = TargetValidationResult(
        state=TargetValidationState.UNREACHABLE_TARGET,
        host="offline.local",
        port=80,
        error_message="Host down",
    )
    raw = [
        RawFinding(
            engine="Prober",
            rule_id="VIBESEC-PROBE-ENV",
            title="Exposed env",
            severity=Severity.CRITICAL,
        )
    ]
    capped = apply_target_truth(raw, val)
    assert len(capped) == 1
    assert capped[0].rule_id == "VIBESEC-TARGET-UNREACHABLE"
    assert capped[0].severity == Severity.INFO


def test_apply_target_truth_partial_caps_severity():
    val = TargetValidationResult(
        state=TargetValidationState.PARTIAL_TARGET,
        host="partial.local",
        port=443,
    )
    raw = [
        RawFinding(engine="Prober", rule_id="F1", title="Critical issue", severity=Severity.CRITICAL),
        RawFinding(engine="Prober", rule_id="F2", title="High issue", severity=Severity.HIGH),
        RawFinding(engine="Prober", rule_id="F3", title="Medium issue", severity=Severity.MEDIUM),
        RawFinding(engine="Prober", rule_id="F4", title="Low issue", severity=Severity.LOW),
    ]
    capped = apply_target_truth(raw, val)
    assert capped[0].severity == Severity.MEDIUM
    assert "downgraded from CRITICAL" in (capped[0].description or "")
    assert capped[1].severity == Severity.MEDIUM
    assert "downgraded from HIGH" in (capped[1].description or "")
    assert capped[2].severity == Severity.MEDIUM
    assert capped[3].severity == Severity.LOW


def test_apply_target_truth_verified():
    val = TargetValidationResult(
        state=TargetValidationState.VERIFIED_TARGET,
        host="live.local",
        port=443,
    )
    raw = [
        RawFinding(engine="Prober", rule_id="F1", title="Critical issue", severity=Severity.CRITICAL),
    ]
    capped = apply_target_truth(raw, val)
    assert capped[0].severity == Severity.CRITICAL


@pytest.mark.asyncio
async def test_prober_engine_exposed_env_secrets():
    def handler(req: httpx.Request):
        if req.url.path == "/.env":
            return httpx.Response(200, text="DB_PASSWORD=supersecret\nAPI_KEY=sk_live_123456\n")
        return httpx.Response(404)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    engine = ProberEngine(client=client)
    findings = await engine.probe_endpoint("http://test.local")

    env_findings = [f for f in findings if f.rule_id == "VIBESEC-PROBE-ENV"]
    assert len(env_findings) == 1
    assert env_findings[0].severity == Severity.CRITICAL
    assert "DB_PASSWORD" in (env_findings[0].code_snippet or "")


@pytest.mark.asyncio
async def test_prober_engine_exposed_git():
    def handler(req: httpx.Request):
        if req.url.path == "/.git/HEAD":
            return httpx.Response(200, text="ref: refs/heads/main\n")
        return httpx.Response(404)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    engine = ProberEngine(client=client)
    findings = await engine.probe_endpoint("http://test.local")

    git_findings = [f for f in findings if f.rule_id == "VIBESEC-PROBE-GIT"]
    assert len(git_findings) == 1
    assert git_findings[0].severity == Severity.HIGH


@pytest.mark.asyncio
async def test_prober_engine_cors_reflection_critical():
    def handler(req: httpx.Request):
        if req.url.path == "/":
            return httpx.Response(
                200,
                headers={
                    "access-control-allow-origin": "https://evil-attacker.com",
                    "access-control-allow-credentials": "true",
                },
            )
        return httpx.Response(404)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    engine = ProberEngine(client=client)
    findings = await engine.probe_endpoint("http://test.local")

    cors_findings = [f for f in findings if f.rule_id == "VIBESEC-PROBE-CORS"]
    assert len(cors_findings) == 1
    assert cors_findings[0].severity == Severity.CRITICAL


@pytest.mark.asyncio
async def test_prober_engine_security_headers():
    def handler(req: httpx.Request):
        return httpx.Response(200, headers={})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    engine = ProberEngine(client=client)
    findings = await engine.probe_endpoint("https://secure.local")

    header_findings = [f for f in findings if f.rule_id == "VIBESEC-PROBE-HEADERS"]
    missing = [f.title for f in header_findings]
    assert any("Strict-Transport-Security" in t for t in missing)
    assert any("Content-Security-Policy" in t for t in missing)
    assert any("X-Content-Type-Options" in t for t in missing)


@patch("socket.getaddrinfo")
def test_cli_probe_unreachable(mock_getaddr):
    mock_getaddr.side_effect = socket.gaierror("Name resolution failed")
    result = runner.invoke(app, ["probe", "http://unreachable.invalid"])
    assert result.exit_code == 0
    assert "UNREACHABLE_TARGET" in result.stdout
    assert "VIBESEC-TARGET-UNREACHABLE" in result.stdout


@patch("socket.getaddrinfo")
def test_cli_probe_json_output(mock_getaddr):
    mock_getaddr.side_effect = socket.gaierror("Name resolution failed")
    result = runner.invoke(app, ["probe", "http://unreachable.invalid", "--json"])
    assert result.exit_code == 0
    assert '"state": "UNREACHABLE_TARGET"' in result.stdout


def test_target_validation_malformed_ports_and_schemes():
    """Adversarial hardening: verifies malformed ports and URIs do not crash with ValueError."""
    # Malformed non-numeric port
    url, scheme, host, port = parse_target("http://example.com:foo")
    assert port == 0
    res = validate_target_truth("http://example.com:foo")
    assert res.state == TargetValidationState.UNREACHABLE_TARGET
    assert res.error_message == "Invalid target URL or port"

    # Out of range port
    url, scheme, host, port = parse_target("http://example.com:70000")
    assert port == 0
    res = validate_target_truth("http://example.com:70000")
    assert res.state == TargetValidationState.UNREACHABLE_TARGET

    # Non-HTTP URI scheme
    res = validate_target_truth("javascript:alert(1)")
    assert res.state == TargetValidationState.UNREACHABLE_TARGET


@pytest.mark.asyncio
async def test_prober_engine_env_false_positive_prevention():
    """Adversarial hardening: generic 200 error texts must not be flagged as .env leaks."""
    def handler(req: httpx.Request):
        if req.url.path == "/.env":
            return httpx.Response(200, text="Error: the secret file could not be found.")
        return httpx.Response(404)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    engine = ProberEngine(client=client)
    findings = await engine.probe_endpoint("http://test.local")
    env_findings = [f for f in findings if f.rule_id == "VIBESEC-PROBE-ENV"]
    assert len(env_findings) == 0


@pytest.mark.asyncio
async def test_prober_engine_follows_redirects_for_env():
    """Adversarial hardening: prober follows 301 redirects to inspect exposed .env."""
    def handler(req: httpx.Request):
        if req.url.scheme == "http" and req.url.path == "/.env":
            return httpx.Response(301, headers={"Location": "https://test.local/.env"})
        if req.url.scheme == "https" and req.url.path == "/.env":
            return httpx.Response(200, text="DATABASE_URL=postgres://user:pass@db:5432/main\n")
        return httpx.Response(404)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True)
    engine = ProberEngine(client=client)
    findings = await engine.probe_endpoint("http://test.local")
    env_findings = [f for f in findings if f.rule_id == "VIBESEC-PROBE-ENV"]
    assert len(env_findings) == 1
    assert env_findings[0].severity == Severity.CRITICAL


def test_prober_engine_dynamic_user_agent():
    """Verify ProberEngine sets User-Agent using dynamic vibesec.__version__."""
    from vibesec import __version__
    from vibesec.prober.engine import USER_AGENT, ProberEngine

    assert f"CyberEiche-VibeSec/{__version__}" in USER_AGENT
    assert "Security Audit Prober" in USER_AGENT
    assert ProberEngine.USER_AGENT == USER_AGENT

