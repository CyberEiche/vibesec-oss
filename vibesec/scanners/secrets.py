"""
VibeSec Secret & Credential Scanner.
Combines Gitleaks (if installed), detect-secrets, and an embedded
Shannon-entropy + pattern matching engine for zero-dependency secret detection.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import List, Tuple

from vibesec.config import VibeSecConfig
from vibesec.models import RawFinding, Severity
from vibesec.scanners.base import BaseScanner

logger = logging.getLogger(__name__)

# Standard secret pattern matchers
PATTERNS = [
    (
        "openai-api-key",
        "OpenAI API Key",
        re.compile(r"\b(sk-[a-zA-Z0-9_-]{32,160})\b"),
        Severity.CRITICAL,
    ),
    (
        "anthropic-api-key",
        "Anthropic API Key",
        re.compile(r"\b(sk-ant-api[0-9]{2}-[a-zA-Z0-9_-]{86,})\b"),
        Severity.CRITICAL,
    ),
    (
        "github-pat",
        "GitHub Personal Access Token",
        re.compile(r"\b(ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59})\b"),
        Severity.CRITICAL,
    ),
    (
        "aws-access-key-id",
        "AWS Access Key ID",
        re.compile(r"\b(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})\b"),
        Severity.HIGH,
    ),
    (
        "google-api-key",
        "Google API Key",
        re.compile(r"\b(AIza[0-9A-Za-z\\-_]{35})\b"),
        Severity.HIGH,
    ),
    (
        "slack-token",
        "Slack Bot or User Token",
        re.compile(r"\b(xox[baprs]-[0-9a-zA-Z-]{10,72})\b"),
        Severity.HIGH,
    ),
    (
        "stripe-api-key",
        "Stripe Secret API Key",
        re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,34})\b"),
        Severity.CRITICAL,
    ),
    (
        "rsa-private-key",
        "Unencrypted Private Key Block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        Severity.CRITICAL,
    ),
]

_SECRET_VAR_HINTS = re.compile(
    r"(?i)\b(api_key|apikey|secret|password|passwd|auth_token|access_token|private_key)\s*[:=]\s*['\"]([^'\"]{16,})['\"]"
)


def _shannon_entropy(data: str) -> float:
    """Calculates the Shannon entropy of a string."""
    if not data:
        return 0.0
    entropy = 0.0
    for x in set(data):
        p_x = float(data.count(x)) / len(data)
        entropy -= p_x * math.log2(p_x)
    return entropy


class SecretScanner(BaseScanner):
    @property
    def name(self) -> str:
        return "Secret-Scanner"

    async def scan(self, target_dir: Path, config: VibeSecConfig) -> Tuple[List[RawFinding], List[str]]:
        findings: List[RawFinding] = []
        errors: List[str] = []

        # 1. Try Gitleaks if available in PATH
        if shutil.which("gitleaks"):
            gl_findings, gl_errors = await self._scan_gitleaks(target_dir, config)
            findings.extend(gl_findings)
            errors.extend(gl_errors)
            if gl_findings:
                return findings, errors  # Gitleaks found items, return immediately

        # 2. Run internal embedded entropy & pattern matcher
        internal_findings = await self._scan_embedded(target_dir, config)
        findings.extend(internal_findings)

        # 3. Augment with detect-secrets library plugins
        ds_findings = await self._scan_detect_secrets(target_dir, config)
        # Deduplicate findings on same file and line
        existing_locs = {(f.file, f.line_number) for f in findings}
        for df in ds_findings:
            if (df.file, df.line_number) not in existing_locs:
                findings.append(df)
                existing_locs.add((df.file, df.line_number))

        return findings, errors

    async def _scan_detect_secrets(self, target_dir: Path, config: VibeSecConfig) -> List[RawFinding]:
        """Scans directory using Yelp detect-secrets library plugins."""
        try:
            from detect_secrets.core import scan as ds_scan
            from detect_secrets.settings import default_settings
        except ImportError:
            return []

        findings: List[RawFinding] = []
        ignore_exts = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2", ".ttf", ".pdf", ".zip", ".tar", ".gz", ".pyc", ".db", ".sqlite", ".onnx", ".sig"}

        def _run_ds() -> List[RawFinding]:
            local_findings: List[RawFinding] = []
            try:
                with default_settings():
                    for path in target_dir.rglob("*"):
                        if not path.is_file():
                            continue
                        rel_str = str(path.relative_to(target_dir)).replace("\\", "/")
                        if any(part in rel_str.split("/") for part in ["node_modules", ".git", ".venv", "venv", "__pycache__", "dist", "build", ".pytest_cache", ".mypy_cache"]):
                            continue
                        if path.suffix.lower() in ignore_exts or path.name.lower() in ("manifest.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "cargo.lock"):
                            continue

                        try:
                            file_secrets = list(ds_scan.scan_file(str(path)))
                        except Exception:
                            continue

                        for s in file_secrets:
                            secret_val = getattr(s, "secret_value", "") or ""
                            masked = secret_val[:4] + ("*" * max(0, len(secret_val) - 8)) + secret_val[-4:] if len(secret_val) > 8 else "***"
                            sec_type = getattr(s, "type", "Secret")
                            line_no = getattr(s, "line_number", 1)

                            sev = Severity.CRITICAL if any(term in sec_type.lower() for term in ["key", "token", "password", "private"]) else Severity.HIGH
                            local_findings.append(
                                RawFinding(
                                    engine="detect-secrets",
                                    rule_id=f"DETECT-SECRETS-{sec_type.upper().replace(' ', '-')}",
                                    title=f"Potential {sec_type} detected",
                                    severity=sev,
                                    file=rel_str,
                                    line_number=line_no,
                                    cwe="CWE-798",
                                    code_snippet=masked,
                                    description=f"detect-secrets plugin identified {sec_type}",
                                    fix_suggestion="Remove secret and rotate immediately. Store credentials in environment variables or a secrets manager.",
                                )
                            )
            except Exception as exc:
                logger.debug("detect-secrets scan encountered exception: %s", exc)
            return local_findings

        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, _run_ds)

    async def _scan_gitleaks(self, target_dir: Path, config: VibeSecConfig) -> Tuple[List[RawFinding], List[str]]:
        findings: List[RawFinding] = []
        errors: List[str] = []

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            report_path = tmp.name

        try:
            cmd = [
                "gitleaks", "detect",
                "--source", str(target_dir),
                "--report-format", "json",
                "--report-path", report_path,
                "--no-git",
                "--exit-code", "0",
            ]
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await proc.communicate()
            if proc.returncode not in (0, 1):
                errors.append(f"Gitleaks error: {stderr.decode('utf-8', errors='replace')[:200]}")
                return findings, errors

            if os.path.exists(report_path) and os.path.getsize(report_path) > 0:
                with open(report_path, "r", encoding="utf-8") as fh:
                    raw = json.load(fh)
                for leak in raw:
                    match_snippet = leak.get("Match", "")
                    masked = match_snippet[:4] + ("*" * (len(match_snippet) - 8)) + match_snippet[-4:] if len(match_snippet) > 8 else "***"
                    findings.append(
                        RawFinding(
                            engine="Gitleaks",
                            rule_id=leak.get("RuleID", "exposed-secret"),
                            title=leak.get("Description", "Potential secret detected"),
                            severity=Severity.HIGH,
                            file=leak.get("File"),
                            line_number=leak.get("StartLine"),
                            cwe="CWE-312",
                            code_snippet=masked,
                            description=leak.get("Description"),
                        )
                    )
        except Exception as exc:
            errors.append(f"Gitleaks execution failed: {exc}")
        finally:
            try:
                os.unlink(report_path)
            except FileNotFoundError:
                pass

        return findings, errors

    async def _scan_embedded(self, target_dir: Path, config: VibeSecConfig) -> List[RawFinding]:
        findings: List[RawFinding] = []
        ignore_exts = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2", ".ttf", ".pdf", ".zip", ".tar", ".gz", ".pyc", ".db", ".sqlite"}

        for path in target_dir.rglob("*"):
            if not path.is_file():
                continue

            rel_str = str(path.relative_to(target_dir)).replace("\\", "/")
            # Check ignore patterns
            if any(part in rel_str.split("/") for part in ["node_modules", ".git", ".venv", "venv", "__pycache__", "dist", "build"]):
                continue
            if path.suffix.lower() in ignore_exts:
                continue

            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            lines = content.splitlines()
            for idx, line in enumerate(lines, start=1):
                if len(line) > 2000 or line.strip().startswith(("#", "//", "/*")):
                    continue

                # 1. Check known high-signal patterns
                for rule_id, title, pattern, severity in PATTERNS:
                    m = pattern.search(line)
                    if m:
                        val = m.group(0)
                        masked = val[:4] + ("*" * max(len(val) - 8, 4)) + val[-4:] if len(val) > 8 else "***"
                        findings.append(
                            RawFinding(
                                engine=self.name,
                                rule_id=rule_id,
                                title=f"Exposed {title}",
                                severity=severity,
                                file=rel_str,
                                line_number=idx,
                                cwe="CWE-312",
                                code_snippet=masked,
                                description=f"Hardcoded {title} detected in source file.",
                            )
                        )
                        break

                # 2. Check high-entropy variable assignments
                var_match = _SECRET_VAR_HINTS.search(line)
                if var_match:
                    var_name, secret_val = var_match.group(1), var_match.group(2)
                    # Exclude common false positives
                    if not any(dummy in secret_val.lower() for dummy in ["example", "changeme", "test", "dummy", "placeholder", "xxx"]):
                        entropy = _shannon_entropy(secret_val)
                        if entropy > 3.6:  # High randomness threshold
                            masked = secret_val[:3] + ("*" * max(len(secret_val) - 6, 4)) + secret_val[-3:]
                            findings.append(
                                RawFinding(
                                    engine=self.name,
                                    rule_id="high-entropy-secret",
                                    title=f"High-entropy secret assignment ({var_name})",
                                    severity=Severity.HIGH,
                                    file=rel_str,
                                    line_number=idx,
                                    cwe="CWE-798",
                                    code_snippet=f"{var_name} = '{masked}'",
                                    description="Potential credential or token hardcoded in source file with high Shannon entropy.",
                                )
                            )

        return findings
