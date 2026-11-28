"""
VibeSec Deterministic AST Autofix Engine.
Leverages Semgrep's built-in AST repair patterns (fix: / fix-regex:) to patch
common vulnerabilities with zero LLM costs and zero hallucinations.
"""

from __future__ import annotations

import asyncio
import difflib
import logging
import shutil
from pathlib import Path
from typing import Optional, Tuple

logger = logging.getLogger(__name__)


async def run_semgrep_autofix(
    target_path: Path,
    rules_path: Optional[Path] = None,
    dry_run: bool = True,
) -> Tuple[bool, str, str]:
    """
    Runs Semgrep with --autofix.
    Returns (success, diff_preview, message).
    """
    if not shutil.which("semgrep"):
        return False, "", "Semgrep CLI is not installed or not in PATH."

    rules_file = rules_path or Path(__file__).parent.parent / "rules" / "vibesec_rules.yaml"
    if not rules_file.exists():
        return False, "", f"Rules file not found at {rules_file}"

    # Read original content if single file for clean diff generation
    orig_content = target_path.read_text(encoding="utf-8", errors="ignore") if target_path.is_file() else ""

    cmd = [
        "semgrep", "scan",
        "--config", str(rules_file),
        "--autofix",
    ]
    if dry_run:
        cmd.append("--dryrun")
    cmd.append(str(target_path))

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()
    except Exception as exc:
        return False, "", f"Semgrep execution failed: {exc}"

    out_str = stdout.decode("utf-8", errors="replace")
    err_str = stderr.decode("utf-8", errors="replace")

    # If target is a single file and we are in dry_run, check if semgrep provided diff
    diff_text = ""
    if "diff --git" in out_str:
        # Extract the diff block from stdout
        diff_lines = []
        capture = False
        for line in out_str.splitlines():
            if line.startswith("diff --git") or line.startswith("--- ") or line.startswith("+++ "):
                capture = True
            if capture:
                diff_lines.append(line)
        diff_text = "\n".join(diff_lines)

    success = proc.returncode in (0, 1) and bool(diff_text or "fixed" in out_str.lower())
    msg = "Deterministic AST fix found." if success else "No deterministic AST fix available for this finding."
    return success, diff_text, msg


async def run_dependency_autofix(
    target_path: Path,
    finding_extra: dict,
    dry_run: bool = True,
) -> Tuple[bool, str, str]:
    """
    Attempts deterministic remediation for dependency manifest and lockfile vulnerabilities.
    For npm/package-lock.json: patches package.json or generates update guidance.
    For requirements.txt: updates pinned version directly.
    """
    import json
    import re

    pkg_name = finding_extra.get("package")
    fix_versions = finding_extra.get("fix_versions") or []
    target_name = target_path.name.lower()

    if not pkg_name:
        return False, "", "No package name metadata available for dependency fix."

    # 1. Python requirements.txt
    if target_name.endswith("requirements.txt") and fix_versions:
        try:
            content = target_path.read_text(encoding="utf-8", errors="ignore")
            target_fix = fix_versions[0]
            # Replace pinned package==version with target_fix
            pattern = re.compile(rf"^(\s*{re.escape(pkg_name)}\s*==\s*)([a-zA-Z0-9_\-\.]+)", re.MULTILINE | re.IGNORECASE)
            new_content, count = pattern.subn(rf"\g<1>{target_fix}", content)
            if count > 0:
                diff = "".join(difflib.unified_diff(
                    content.splitlines(keepends=True),
                    new_content.splitlines(keepends=True),
                    fromfile=f"a/{target_path.name}",
                    tofile=f"b/{target_path.name}",
                ))
                if not dry_run:
                    target_path.write_text(new_content, encoding="utf-8")
                return True, diff, f"Updated {pkg_name} to {target_fix} in {target_path.name}"
        except Exception as exc:
            return False, "", f"Failed to update requirements.txt: {exc}"

    # 2. Node.js package.json / package-lock.json
    if target_name in ("package-lock.json", "package.json"):
        manifest_path = target_path.parent / "package.json"
        if manifest_path.exists() and fix_versions:
            try:
                manifest_text = manifest_path.read_text(encoding="utf-8", errors="ignore")
                data = json.loads(manifest_text)
                target_fix = fix_versions[0]
                # Check dependencies or devDependencies
                updated = False
                for dep_key in ("dependencies", "devDependencies"):
                    if dep_key in data and pkg_name in data[dep_key]:
                        data[dep_key][pkg_name] = f"^{target_fix}"
                        updated = True

                if updated:
                    new_manifest_text = json.dumps(data, indent=2) + "\n"
                    diff = "".join(difflib.unified_diff(
                        manifest_text.splitlines(keepends=True),
                        new_manifest_text.splitlines(keepends=True),
                        fromfile="a/package.json",
                        tofile="b/package.json",
                    ))
                    if not dry_run:
                        manifest_path.write_text(new_manifest_text, encoding="utf-8")
                        if shutil.which("npm"):
                            # Update lockfile deterministically
                            proc = await asyncio.create_subprocess_exec(
                                "npm", "install", "--package-lock-only",
                                cwd=str(target_path.parent),
                                stdout=asyncio.subprocess.PIPE,
                                stderr=asyncio.subprocess.PIPE,
                            )
                            await proc.communicate()
                    return True, diff, f"Updated {pkg_name} to ^{target_fix} in package.json"
                else:
                    # Transitive dependency in package-lock.json
                    return True, "", f"Transitive lockfile dependency '{pkg_name}' has fix available in version(s) {fix_versions}. Recommended: run 'npm update {pkg_name}'."
            except Exception as exc:
                return False, "", f"Failed to parse package.json: {exc}"
        elif fix_versions:
            return True, "", f"Lockfile dependency '{pkg_name}' fixed in version {fix_versions}. Recommended: run 'npm update {pkg_name}'."

    return False, "", "No deterministic manifest fix pattern matched."

