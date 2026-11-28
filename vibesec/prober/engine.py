"""
Active VibeSec Prober Engine.
Performs fast, non-destructive HTTP DAST checks:
1. Exposed configuration (.env with sensitive secret patterns)
2. Exposed Git metadata (.git/HEAD)
3. CORS reflection and credential policy
4. Missing defensive security headers (HSTS, CSP, X-Content-Type-Options)
"""

from __future__ import annotations

import asyncio
import re
from typing import List, Optional
import urllib.parse

import httpx

from vibesec import __version__
from vibesec.models import RawFinding, Severity

SECRET_PATTERN = re.compile(
    r"(DB_|API_KEY|SECRET|PASSWORD|DATABASE_URL|TOKEN|PRIVATE_KEY|AWS_|SUPABASE|FIREBASE)",
    re.IGNORECASE,
)
ENV_PAIR_PATTERN = re.compile(r"^\s*([A-Za-z0-9_]+)\s*=\s*.+", re.MULTILINE)
GIT_HEAD_PATTERN = re.compile(r"^(ref:\s*refs/|[0-9a-f]{40}\b)")


USER_AGENT = f"CyberEiche-VibeSec/{__version__} (Security Audit Prober)"


class ProberEngine:
    """Async HTTP active vulnerability prober."""

    USER_AGENT: str = USER_AGENT

    def __init__(
        self,
        timeout: float = 3.0,
        verify_ssl: bool = False,
        client: Optional[httpx.AsyncClient] = None,
    ):
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self._injected_client = client

    async def probe_endpoint(
        self,
        target_url: str,
        client: Optional[httpx.AsyncClient] = None,
    ) -> List[RawFinding]:
        """Runs all probe checks concurrently against target_url."""
        base_url = target_url.rstrip("/")
        parsed = urllib.parse.urlsplit(base_url)
        is_https = parsed.scheme.lower() == "https"

        active_client = client or self._injected_client
        if active_client is not None:
            return await self._run_probes(active_client, base_url, is_https)

        async with httpx.AsyncClient(
            timeout=self.timeout,
            verify=self.verify_ssl,
            follow_redirects=True,
            headers={"User-Agent": self.USER_AGENT},
        ) as new_client:
            return await self._run_probes(new_client, base_url, is_https)

    async def _run_probes(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        is_https: bool,
    ) -> List[RawFinding]:
        findings: List[RawFinding] = []

        results = await asyncio.gather(
            self._probe_env(client, base_url),
            self._probe_git(client, base_url),
            self._probe_root_cors_and_headers(client, base_url, is_https),
            return_exceptions=True,
        )

        for res in results:
            if isinstance(res, list):
                findings.extend(res)

        return findings

    async def _probe_env(self, client: httpx.AsyncClient, base_url: str) -> List[RawFinding]:
        """Probes for exposed .env configuration files."""
        url = f"{base_url}/.env"
        try:
            resp = await client.get(url)
            if resp.status_code == 200:
                body = resp.text
                lower_body = body.lower()
                # Filter out single-page app HTML fallbacks
                if "<!doctype html" in lower_body or "<html" in lower_body:
                    return []

                has_env_pair = bool(ENV_PAIR_PATTERN.search(body))
                if has_env_pair and SECRET_PATTERN.search(body):
                    lines = [line.strip() for line in body.splitlines() if line.strip() and not line.strip().startswith("#")]
                    preview = "\n".join(lines[:3]) if lines else "Sensitive keys detected"
                    return [
                        RawFinding(
                            engine="Prober",
                            rule_id="VIBESEC-PROBE-ENV",
                            title="Exposed Environment File (.env) with Sensitive Secrets",
                            severity=Severity.CRITICAL,
                            file="/.env",
                            description=f"Publicly accessible .env configuration discovered at {url} containing active credentials or database secrets.",
                            code_snippet=preview,
                            extra={"url": url, "status_code": 200},
                        )
                    ]
                elif has_env_pair:
                    return [
                        RawFinding(
                            engine="Prober",
                            rule_id="VIBESEC-PROBE-ENV",
                            title="Exposed Environment File (.env)",
                            severity=Severity.HIGH,
                            file="/.env",
                            description=f"Publicly accessible .env configuration file discovered at {url}.",
                            extra={"url": url, "status_code": 200},
                        )
                    ]
        except (httpx.HTTPError, OSError):
            pass
        return []

    async def _probe_git(self, client: httpx.AsyncClient, base_url: str) -> List[RawFinding]:
        """Probes for exposed .git repository metadata."""
        url = f"{base_url}/.git/HEAD"
        try:
            resp = await client.get(url)
            if resp.status_code == 200:
                body = resp.text.strip()
                if "<!doctype html" in body.lower() or "<html" in body.lower():
                    return []

                if GIT_HEAD_PATTERN.match(body):
                    return [
                        RawFinding(
                            engine="Prober",
                            rule_id="VIBESEC-PROBE-GIT",
                            title="Exposed Git Repository Metadata (.git/HEAD)",
                            severity=Severity.HIGH,
                            file="/.git/HEAD",
                            description=f"Exposed Git repository metadata discovered at {url}. Source code history and credentials may be extractable.",
                            code_snippet=body[:100],
                            extra={"url": url, "status_code": 200},
                        )
                    ]
        except (httpx.HTTPError, OSError):
            pass
        return []

    async def _probe_root_cors_and_headers(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        is_https: bool,
    ) -> List[RawFinding]:
        """Probes root URL with Origin header to evaluate CORS policy and security headers."""
        findings: List[RawFinding] = []
        origin_payload = "https://evil-attacker.com"
        try:
            resp = await client.get(
                f"{base_url}/",
                headers={"Origin": origin_payload},
            )
            headers = {k.lower(): v for k, v in resp.headers.items()}

            # 1. CORS Analysis
            allow_origin = headers.get("access-control-allow-origin")
            allow_creds = headers.get("access-control-allow-credentials", "").lower() == "true"

            if allow_origin == origin_payload:
                if allow_creds:
                    findings.append(
                        RawFinding(
                            engine="Prober",
                            rule_id="VIBESEC-PROBE-CORS",
                            title="Critical CORS Origin Reflection with Credentials Enabled",
                            severity=Severity.CRITICAL,
                            file="/",
                            description=f"Endpoint {base_url} reflects arbitrary Origin headers with Access-Control-Allow-Credentials: true.",
                            code_snippet=f"Origin: {origin_payload} -> Access-Control-Allow-Origin: {allow_origin}",
                            extra={"origin": origin_payload, "allow_credentials": True},
                        )
                    )
                else:
                    findings.append(
                        RawFinding(
                            engine="Prober",
                            rule_id="VIBESEC-PROBE-CORS",
                            title="Permissive CORS Origin Reflection",
                            severity=Severity.HIGH,
                            file="/",
                            description=f"Endpoint {base_url} dynamically reflects untrusted Origin headers.",
                            code_snippet=f"Origin: {origin_payload} -> Access-Control-Allow-Origin: {allow_origin}",
                            extra={"origin": origin_payload, "allow_credentials": False},
                        )
                    )
            elif allow_origin == "*":
                findings.append(
                    RawFinding(
                        engine="Prober",
                        rule_id="VIBESEC-PROBE-CORS",
                        title="Wildcard Access-Control-Allow-Origin (*)",
                        severity=Severity.MEDIUM,
                        file="/",
                        description=f"Endpoint {base_url} serves 'Access-Control-Allow-Origin: *', exposing API responses across domains.",
                        code_snippet="Access-Control-Allow-Origin: *",
                        extra={"wildcard": True},
                    )
                )

            # 2. Defensive Security Headers
            effective_is_https = is_https or (resp.url and resp.url.scheme.lower() == "https")
            if effective_is_https and "strict-transport-security" not in headers:
                findings.append(
                    RawFinding(
                        engine="Prober",
                        rule_id="VIBESEC-PROBE-HEADERS",
                        title="Missing Strict-Transport-Security (HSTS) Header",
                        severity=Severity.LOW,
                        file="/",
                        description=f"HTTPS endpoint {base_url} does not send Strict-Transport-Security header, risking SSL stripping.",
                        extra={"missing_header": "Strict-Transport-Security"},
                    )
                )

            if "content-security-policy" not in headers:
                findings.append(
                    RawFinding(
                        engine="Prober",
                        rule_id="VIBESEC-PROBE-HEADERS",
                        title="Missing Content-Security-Policy (CSP) Header",
                        severity=Severity.LOW,
                        file="/",
                        description=f"Endpoint {base_url} does not enforce Content-Security-Policy header.",
                        extra={"missing_header": "Content-Security-Policy"},
                    )
                )

            xcto = headers.get("x-content-type-options", "").lower()
            if xcto != "nosniff":
                findings.append(
                    RawFinding(
                        engine="Prober",
                        rule_id="VIBESEC-PROBE-HEADERS",
                        title="Missing X-Content-Type-Options: nosniff Header",
                        severity=Severity.LOW,
                        file="/",
                        description=f"Endpoint {base_url} does not enforce 'X-Content-Type-Options: nosniff'.",
                        extra={"missing_header": "X-Content-Type-Options"},
                    )
                )
        except (httpx.HTTPError, OSError):
            pass

        return findings
