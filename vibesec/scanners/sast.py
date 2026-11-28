"""
VibeSec SAST Scanner (Semgrep OSS Integration).
Executes Semgrep with custom AI/LLM rules and web vulnerability packs.
"""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
from pathlib import Path
from typing import List, Tuple

from vibesec.config import VibeSecConfig
from vibesec.models import RawFinding, Severity
from vibesec.scanners.base import BaseScanner

logger = logging.getLogger(__name__)

_SEVERITY_MAP: dict[str, Severity] = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
}


class SastScanner(BaseScanner):
    @property
    def name(self) -> str:
        return "Semgrep"

    def _resolve_rules_path(self, config: VibeSecConfig) -> List[str]:
        rules_args: List[str] = []
        default_rules = Path(__file__).parent.parent / "rules" / "vibesec_rules.yaml"
        if default_rules.exists():
            rules_args.extend(["--config", str(default_rules)])

        if config.scanners.sast.custom_rules_dir:
            custom_p = Path(config.scanners.sast.custom_rules_dir)
            if custom_p.exists():
                rules_args.extend(["--config", str(custom_p)])

        return rules_args

    async def scan(self, target_dir: Path, config: VibeSecConfig) -> Tuple[List[RawFinding], List[str]]:
        findings: List[RawFinding] = []
        errors: List[str] = []

        if not shutil.which("semgrep"):
            polyglot_exts = {".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".rb", ".php"}
            polyglot_count = 0
            try:
                for p in target_dir.rglob("*"):
                    if p.is_file() and p.suffix.lower() in polyglot_exts:
                        polyglot_count += 1
                        if polyglot_count >= 100:
                            break
            except Exception:
                pass

            if polyglot_count > 0:
                count_str = f"{polyglot_count}+" if polyglot_count >= 100 else str(polyglot_count)
                errors.append(
                    f"Found {count_str} polyglot files (TypeScript/JavaScript/Go/Java) but Semgrep is not installed. "
                    "Install semgrep ('pip install semgrep') to enable deep multi-language AST vulnerability scanning."
                )
            return findings, errors

        rules_args = self._resolve_rules_path(config)
        cmd = [
            "semgrep",
            "scan",
            "--json",
            "--quiet",
            "--timeout", "60",
        ]
        if rules_args:
            cmd.extend(rules_args)
        else:
            cmd.extend(["--config", "auto"])

        # Apply default and custom path excludes
        default_excludes = [
            "node_modules",
            ".next",
            ".git",
            ".venv",
            "venv",
            "dist",
            "build",
            "__pycache__",
            ".pytest_cache",
            "*.min.js",
            "*.bundle.js",
        ]
        applied_excludes = set(config.ignore.paths) | set(default_excludes)
        for ignore_pat in applied_excludes:
            cmd.extend(["--exclude", ignore_pat])

        cmd.append(str(target_dir))

        import os
        env = os.environ.copy()
        if "HOME" not in env or not os.access(env["HOME"], os.W_OK):
            env["HOME"] = "/tmp"
        env["SEMGREP_USER_AGENT_APPEND"] = "vibesec"

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=180.0)
        except asyncio.TimeoutError:
            errors.append("Semgrep scan timed out after 180 seconds.")
            return findings, errors
        except Exception as exc:
            errors.append(f"Failed to execute Semgrep: {exc}")
            return findings, errors

        out_str = stdout.decode("utf-8", errors="replace")
        err_str = stderr.decode("utf-8", errors="replace")

        if proc.returncode not in (0, 1):  # Semgrep returns 1 when findings exist or minor non-fatal issues
            if err_str:
                errors.append(f"Semgrep stderr: {err_str[:300]}")

        try:
            data = json.loads(out_str)
        except json.JSONDecodeError:
            if out_str.strip():
                errors.append(f"Semgrep returned invalid JSON: {out_str[:200]}")
            return findings, errors

        for result in data.get("results", []):
            meta = result.get("extra", {}).get("metadata", {})
            raw_sev = result.get("extra", {}).get("severity", "WARNING").upper()
            sev = _SEVERITY_MAP.get(raw_sev, Severity.MEDIUM)

            rule_id = result.get("check_id", "unknown")
            # Upgrade prompt injection or RCE to CRITICAL
            if any(term in rule_id.lower() for term in ["injection", "shell-exec", "eval", "pickle"]):
                sev = Severity.CRITICAL

            lines = result.get("extra", {}).get("lines", "")
            raw_path = result.get("path", "")
            rel_file = str(Path(raw_path).relative_to(target_dir)) if Path(raw_path).is_absolute() else raw_path

            findings.append(
                RawFinding(
                    engine=self.name,
                    rule_id=rule_id,
                    title=result.get("extra", {}).get("message", "Security rule match").strip(),
                    severity=sev,
                    file=rel_file,
                    line_number=result.get("start", {}).get("line"),
                    end_line=result.get("end", {}).get("line"),
                    column=result.get("start", {}).get("col"),
                    cwe=meta.get("cwe"),
                    code_snippet=lines[:400] if lines else None,
                    description=result.get("extra", {}).get("message"),
                    extra={
                        "owasp": meta.get("owasp"),
                        "references": meta.get("references", []),
                        "fix": result.get("extra", {}).get("fix"),
                    },
                )
            )

        for err in data.get("errors", []):
            import re
            raw_path = err.get("path", "")
            clean_path = raw_path.replace("//", "/")
            try:
                if Path(clean_path).is_absolute():
                    rel_file = str(Path(clean_path).resolve().relative_to(Path(str(target_dir)).resolve()))
                else:
                    rel_file = clean_path
            except Exception:
                rel_file = clean_path
            rel_file = rel_file.replace("//", "/")

            raw_msg = err.get("message", "").strip()
            # Clean away absolute paths and clean up formatting
            clean_msg = raw_msg.replace(raw_path, "").replace(clean_path, "")
            # If Semgrep outputs "Syntax error at line :216:", normalize to "Syntax error at line 216:"
            clean_msg = re.sub(r"Syntax error at line\s*:\s*(\d+):?", r"Syntax error around line \1:", clean_msg)
            clean_msg = clean_msg.strip().lstrip(": \n")

            spans = err.get("spans", [])
            line_no = None
            if spans and isinstance(spans, list) and len(spans) > 0:
                line_no = spans[0].get("start", {}).get("line")

            loc = f"{rel_file}:{line_no}" if line_no else rel_file
            errors.append(f"SEMGREP_PARSE_ERROR|{loc}|{clean_msg}")

        return findings, errors

