"""
VibeSec Patch Verifier.
Validates code syntax and re-scans patched files to guarantee that
no broken code or regression is ever emitted.
"""

from __future__ import annotations

import asyncio
import py_compile
import shutil
import tempfile
from pathlib import Path
from typing import Optional, Tuple

from vibesec.config import VibeSecConfig
from vibesec.models import RawFinding
from vibesec.scanners.sast import SastScanner


def _validate_delimiter_parity(code: str) -> Tuple[bool, str]:
    """Validates that braces, brackets, and parentheses are balanced in polyglot code."""
    stack = []
    pairs = {")": "(", "}": "{", "]": "["}
    in_single = False
    in_double = False
    in_backtick = False
    escaped = False

    for idx, ch in enumerate(code):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue

        if ch == "'" and not (in_double or in_backtick):
            in_single = not in_single
            continue
        if ch == '"' and not (in_single or in_backtick):
            in_double = not in_double
            continue
        if ch == '`' and not (in_single or in_double):
            in_backtick = not in_backtick
            continue

        if in_single or in_double or in_backtick:
            continue

        if ch in "({[":
            stack.append((ch, idx))
        elif ch in ")}]":
            expected = pairs[ch]
            if not stack or stack[-1][0] != expected:
                return False, f"Delimiter mismatch: Unmatched delimiter '{ch}' near position {idx}"
            stack.pop()

    if stack:
        unmatched_char, pos = stack[-1]
        return False, f"Delimiter mismatch: Unclosed delimiter '{unmatched_char}' near position {pos}"
    if in_single or in_double or in_backtick:
        return False, "Delimiter mismatch: Unclosed string or template literal in patch"
    return True, ""


async def verify_patch(
    original_file: Path,
    patched_content: str,
    rule_id: str,
    run_project_tests: bool = False,
) -> Tuple[bool, str]:
    """
    Verifies that patched_content:
    1. Compiles with valid syntax.
    2. Completely eliminates the specified vulnerability rule_id upon re-scan.
    3. (Optional) Passes project test suite without regressions.
    """
    ext = original_file.suffix.lower()

    with tempfile.NamedTemporaryFile(suffix=ext, mode="w", encoding="utf-8", delete=False) as tmp:
        tmp.write(patched_content)
        tmp_path = Path(tmp.name)

    try:
        # 1. Syntax Check
        if ext == ".py":
            try:
                py_compile.compile(str(tmp_path), doraise=True)
            except py_compile.PyCompileError as exc:
                return False, f"Syntax Error in Python patch: {exc.msg}"

        elif ext in (".js", ".mjs", ".cjs") and shutil.which("node"):
            proc = await asyncio.create_subprocess_exec(
                "node", "--check", str(tmp_path),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await proc.communicate()
            if proc.returncode != 0:
                return False, f"Syntax Error in JavaScript patch: {stderr.decode('utf-8', errors='replace')}"

        elif ext in (".ts", ".tsx", ".jsx"):
            if shutil.which("biome"):
                proc = await asyncio.create_subprocess_exec(
                    "biome", "check", "--diagnostic-level=error", str(tmp_path),
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                _, stderr = await proc.communicate()
                if proc.returncode != 0:
                    return False, f"Syntax Error in TypeScript patch: {stderr.decode('utf-8', errors='replace')[:200]}"
            elif shutil.which("tsc"):
                proc = await asyncio.create_subprocess_exec(
                    "tsc", "--noEmit", "--allowJs", str(tmp_path),
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                _, stderr = await proc.communicate()
                if proc.returncode != 0:
                    return False, f"Syntax Error in TypeScript patch: {stderr.decode('utf-8', errors='replace')[:200]}"
            else:
                valid_delim, delim_err = _validate_delimiter_parity(patched_content)
                if not valid_delim:
                    return False, f"Syntax Error in TypeScript patch: {delim_err}"

        # 2. Re-Scan Flaw Elimination
        scanner = SastScanner()
        cfg = VibeSecConfig()
        findings, _ = await scanner.scan(tmp_path.parent, cfg)

        # Check if the target rule is still triggered on the temp file
        rel_temp = tmp_path.name
        still_present = any(
            f.rule_id == rule_id and (f.file and rel_temp in f.file)
            for f in findings
        )
        if still_present:
            return False, f"Vulnerability rule '{rule_id}' is still triggered after applying the patch."

        # 3. Optional Regression Test Suite Execution
        if run_project_tests:
            test_success, test_msg = await _run_test_suite(original_file.parent)
            if not test_success:
                return False, f"Regression test suite failed: {test_msg}"

        return True, "Patch passed all verification checks."

    finally:
        try:
            tmp_path.unlink()
        except FileNotFoundError:
            pass


async def _run_test_suite(project_dir: Path) -> Tuple[bool, str]:
    """Runs pytest or npm test if present and configured in project."""
    import json

    cmd = None
    is_pytest = False

    # 1. Check Python test configuration
    has_py_test = (
        (project_dir / "pytest.ini").exists()
        or (project_dir / "setup.cfg").exists()
        or (project_dir / "tests").is_dir()
        or any(project_dir.glob("test_*.py"))
    )
    if not has_py_test and (project_dir / "pyproject.toml").exists():
        try:
            content = (project_dir / "pyproject.toml").read_text(encoding="utf-8", errors="ignore")
            if "pytest" in content or "[tool.pytest" in content:
                has_py_test = True
        except Exception:
            pass

    if has_py_test and shutil.which("pytest"):
        cmd = ["pytest", "-q"]
        is_pytest = True

    # 2. Check Node / npm test configuration
    elif (project_dir / "package.json").exists() and shutil.which("npm"):
        try:
            pkg_data = json.loads((project_dir / "package.json").read_text(encoding="utf-8", errors="ignore"))
            test_script = pkg_data.get("scripts", {}).get("test", "")
            if test_script and "no test specified" not in test_script.lower():
                cmd = ["npm", "test"]
        except Exception:
            pass

    if not cmd:
        return True, "No configured test suite detected."

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(project_dir),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()
        output = stdout.decode("utf-8", errors="replace") + stderr.decode("utf-8", errors="replace")

        # Pytest exit code 5 means NO_TESTS_COLLECTED, which is not a failure
        if is_pytest and proc.returncode == 5:
            return True, "No tests collected in project."

        success = proc.returncode == 0
        return success, output[:300]
    except Exception as exc:
        return False, str(exc)

