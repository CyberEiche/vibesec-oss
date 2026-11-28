"""
Pure-Python in-process AST static security scanner for VibeSec.
Inspects Python syntax trees for high-risk primitives (eval, exec, command injection,
unsafe deserialization, insecure temp files) in sub-millisecond execution.
"""

from __future__ import annotations

import ast
import fnmatch
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from vibesec.config import VibeSecConfig
from vibesec.models import RawFinding, Severity
from vibesec.scanners.base import BaseScanner

# Fast skip directories
SKIP_DIRS: Set[str] = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
}

SAFE_YAML_LOADERS: Set[str] = {
    "yaml.SafeLoader",
    "yaml.CSafeLoader",
    "SafeLoader",
    "CSafeLoader",
}


def _is_path_ignored(file_path: str | None, ignore_patterns: List[str]) -> bool:
    if not file_path:
        return False
    clean_p = file_path.replace("\\", "/")
    for pat in ignore_patterns:
        if fnmatch.fnmatch(clean_p, pat) or fnmatch.fnmatch(Path(clean_p).name, pat):
            return True
    return False


class AstSecurityVisitor(ast.NodeVisitor):
    """AST visitor that checks for known insecure calls and patterns."""

    def __init__(self, rel_path: str, source_lines: List[str]):
        self.rel_path = rel_path
        self.source_lines = source_lines
        self.findings: List[RawFinding] = []
        self.aliases: Dict[str, str] = {}

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            name = alias.name
            asname = alias.asname or name
            self.aliases[asname] = name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            asname = alias.asname or alias.name
            self.aliases[asname] = f"{mod}.{alias.name}" if mod else alias.name
        self.generic_visit(node)

    def _resolve_call_name(self, func_node: ast.AST) -> str:
        if isinstance(func_node, ast.Name):
            return self.aliases.get(func_node.id, func_node.id)
        elif isinstance(func_node, ast.Attribute):
            val = self._resolve_call_name(func_node.value)
            return f"{val}.{func_node.attr}" if val else func_node.attr
        return ""

    def _get_snippet(self, lineno: int) -> Optional[str]:
        idx = lineno - 1
        if 0 <= idx < len(self.source_lines):
            return self.source_lines[idx].strip()[:400]
        return None

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._resolve_call_name(node.func)
        lineno = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0)
        end_lineno = getattr(node, "end_lineno", lineno)
        snippet = self._get_snippet(lineno)

        # Rule 1: eval/exec/compile -> VIBESEC-AST-001 (CRITICAL)
        if call_name in (
            "eval",
            "exec",
            "compile",
            "builtins.eval",
            "builtins.exec",
            "builtins.compile",
            "__builtins__.eval",
            "__builtins__.exec",
        ):
            self.findings.append(
                RawFinding(
                    engine="AstChecker",
                    rule_id="VIBESEC-AST-001",
                    title="Dynamic code execution via eval/exec/compile",
                    severity=Severity.CRITICAL,
                    file=self.rel_path,
                    line_number=lineno,
                    end_line=end_lineno,
                    column=col,
                    cwe="CWE-95",
                    code_snippet=snippet,
                    description=f"Direct invocation of '{call_name}' allows execution of arbitrary Python code.",
                    fix_suggestion="Avoid dynamic code execution. Use ast.literal_eval for safe literal evaluation or structured data parsers.",
                )
            )

        # Rule 2: Shell execution & Command injection -> VIBESEC-AST-002 (CRITICAL)
        elif call_name in ("os.system", "os.popen"):
            self.findings.append(
                RawFinding(
                    engine="AstChecker",
                    rule_id="VIBESEC-AST-002",
                    title="Command injection risk via shell execution",
                    severity=Severity.CRITICAL,
                    file=self.rel_path,
                    line_number=lineno,
                    end_line=end_lineno,
                    column=col,
                    cwe="CWE-78",
                    code_snippet=snippet,
                    description=f"Invocation of '{call_name}' executes system commands via a shell.",
                    fix_suggestion="Use subprocess.run with argument list and shell=False.",
                )
            )
        elif call_name in (
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.check_call",
            "subprocess.check_output",
        ):
            shell_kw = next((kw for kw in node.keywords if kw.arg == "shell"), None)
            if shell_kw:
                is_shell_true = False
                if isinstance(shell_kw.value, ast.Constant):
                    is_shell_true = bool(shell_kw.value.value)
                else:
                    # Non-literal shell argument (e.g. shell=use_shell)
                    is_shell_true = True

                if is_shell_true:
                    self.findings.append(
                        RawFinding(
                            engine="AstChecker",
                            rule_id="VIBESEC-AST-002",
                            title="Command injection risk via shell execution",
                            severity=Severity.CRITICAL,
                            file=self.rel_path,
                            line_number=lineno,
                            end_line=end_lineno,
                            column=col,
                            cwe="CWE-78",
                            code_snippet=snippet,
                            description=f"'{call_name}' invoked with shell=True facilitates command injection.",
                            fix_suggestion="Pass command arguments as a list without shell=True.",
                        )
                    )

        # Rule 3: Insecure Deserialization -> VIBESEC-AST-003 (HIGH)
        elif call_name in (
            "pickle.loads",
            "pickle.load",
            "_pickle.loads",
            "_pickle.load",
        ):
            self.findings.append(
                RawFinding(
                    engine="AstChecker",
                    rule_id="VIBESEC-AST-003",
                    title="Insecure deserialization via pickle",
                    severity=Severity.HIGH,
                    file=self.rel_path,
                    line_number=lineno,
                    end_line=end_lineno,
                    column=col,
                    cwe="CWE-502",
                    code_snippet=snippet,
                    description=f"Unpickling untrusted data using '{call_name}' can execute arbitrary code.",
                    fix_suggestion="Use safe serialization formats such as JSON or Protocol Buffers.",
                )
            )
        elif call_name == "yaml.load":
            loader_kw = next((kw for kw in node.keywords if kw.arg == "Loader"), None)
            is_safe = False
            if loader_kw:
                loader_name = self._resolve_call_name(loader_kw.value)
                if loader_name in SAFE_YAML_LOADERS:
                    is_safe = True
            elif len(node.args) >= 2:
                loader_name = self._resolve_call_name(node.args[1])
                if loader_name in SAFE_YAML_LOADERS:
                    is_safe = True

            if not is_safe:
                self.findings.append(
                    RawFinding(
                        engine="AstChecker",
                        rule_id="VIBESEC-AST-003",
                        title="Insecure YAML deserialization via unsafe yaml.load",
                        severity=Severity.HIGH,
                        file=self.rel_path,
                        line_number=lineno,
                        end_line=end_lineno,
                        column=col,
                        cwe="CWE-502",
                        code_snippet=snippet,
                        description="yaml.load called without safe Loader can lead to arbitrary code execution.",
                        fix_suggestion="Use yaml.safe_load(stream) or pass Loader=yaml.SafeLoader.",
                    )
                )

        # Rule 4: Insecure Temporary File Creation -> VIBESEC-AST-004 (MEDIUM)
        elif call_name == "tempfile.mktemp":
            self.findings.append(
                RawFinding(
                    engine="AstChecker",
                    rule_id="VIBESEC-AST-004",
                    title="Insecure temporary file creation via tempfile.mktemp",
                    severity=Severity.MEDIUM,
                    file=self.rel_path,
                    line_number=lineno,
                    end_line=end_lineno,
                    column=col,
                    cwe="CWE-377",
                    code_snippet=snippet,
                    description="tempfile.mktemp is deprecated and vulnerable to symlink race condition attacks.",
                    fix_suggestion="Use tempfile.NamedTemporaryFile or tempfile.TemporaryDirectory instead.",
                )
            )

        # Rule 5 (Bandit B303): Broken / Weak Cryptographic Hashes -> VIBESEC-AST-005 (MEDIUM)
        elif call_name in ("hashlib.md5", "hashlib.sha1"):
            # Check if used_for_security=False was passed
            sec_kw = next((kw for kw in node.keywords if kw.arg == "used_for_security"), None)
            is_explicit_non_security = False
            if sec_kw and isinstance(sec_kw.value, ast.Constant) and sec_kw.value.value is False:
                is_explicit_non_security = True

            if not is_explicit_non_security:
                self.findings.append(
                    RawFinding(
                        engine="AstChecker",
                        rule_id="VIBESEC-AST-005",
                        title=f"Weak cryptographic hash function ({call_name})",
                        severity=Severity.MEDIUM,
                        file=self.rel_path,
                        line_number=lineno,
                        end_line=end_lineno,
                        column=col,
                        cwe="CWE-328",
                        code_snippet=snippet,
                        description=f"Usage of broken hash function '{call_name}' is vulnerable to collision attacks.",
                        fix_suggestion="Use SHA-256 (hashlib.sha256) or SHA-3, or pass used_for_security=False if hashing non-security identifiers.",
                    )
                )

        # Rule 6 (Bandit B104): Hardcoded Bind to All Network Interfaces -> VIBESEC-AST-006 (MEDIUM)
        elif call_name in ("socket.bind", "app.run", "uvicorn.run"):
            has_wildcard_bind = False
            for arg in node.args:
                if isinstance(arg, ast.Tuple) and len(arg.elts) >= 1:
                    first_elt = arg.elts[0]
                    if isinstance(first_elt, ast.Constant) and first_elt.value in ("0.0.0.0", "::"):
                        has_wildcard_bind = True
                elif isinstance(arg, ast.Constant) and arg.value in ("0.0.0.0", "::"):
                    has_wildcard_bind = True
            for kw in node.keywords:
                if kw.arg in ("host", "bind") and isinstance(kw.value, ast.Constant) and kw.value.value in ("0.0.0.0", "::"):
                    has_wildcard_bind = True

            if has_wildcard_bind:
                self.findings.append(
                    RawFinding(
                        engine="AstChecker",
                        rule_id="VIBESEC-AST-006",
                        title="Binding to all network interfaces (0.0.0.0)",
                        severity=Severity.MEDIUM,
                        file=self.rel_path,
                        line_number=lineno,
                        end_line=end_lineno,
                        column=col,
                        cwe="CWE-1327",
                        code_snippet=snippet,
                        description=f"Binding '{call_name}' to 0.0.0.0 or :: exposes the service to all network interfaces.",
                        fix_suggestion="Bind explicitly to 127.0.0.1 or a private VPC subnet interface.",
                    )
                )

        self.generic_visit(node)


class AstScanner(BaseScanner):
    """In-process standard library Python AST scanner."""

    @property
    def name(self) -> str:
        return "AstChecker"

    async def scan(self, target_dir: Path, config: VibeSecConfig) -> Tuple[List[RawFinding], List[str]]:
        findings: List[RawFinding] = []
        errors: List[str] = []

        target = Path(target_dir).resolve()
        if not target.exists():
            errors.append(f"Target path does not exist: {target}")
            return findings, errors

        py_files: List[Tuple[Path, str]] = []

        if target.is_file():
            if target.suffix.lower() == ".py":
                py_files.append((target, target.name))
        else:
            for py_path in target.rglob("*.py"):
                if not py_path.is_file():
                    continue
                rel_parts = set(py_path.relative_to(target).parts)
                if any(skip in rel_parts for skip in SKIP_DIRS):
                    continue

                rel_str = str(py_path.relative_to(target)).replace("\\", "/")
                if config and config.ignore and _is_path_ignored(rel_str, config.ignore.paths):
                    continue

                py_files.append((py_path, rel_str))

        for file_path, rel_str in py_files:
            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except Exception as exc:
                errors.append(f"Failed to read {rel_str}: {exc}")
                continue

            try:
                tree = ast.parse(content, filename=str(file_path))
            except SyntaxError as exc:
                errors.append(f"AST syntax error in {rel_str}:{exc.lineno}: {exc.msg}")
                continue
            except Exception as exc:
                errors.append(f"AST parse error in {rel_str}: {exc}")
                continue

            lines = content.splitlines()
            visitor = AstSecurityVisitor(rel_path=rel_str, source_lines=lines)
            try:
                visitor.visit(tree)
                findings.extend(visitor.findings)
            except Exception as exc:
                errors.append(f"AST visitor error in {rel_str}: {exc}")

        return findings, errors
