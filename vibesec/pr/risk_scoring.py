"""
vibesec/pr/risk_scoring.py
AST-guided file risk scoring engine R(F).
"""
from __future__ import annotations

import ast
import math
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from vibesec.pr.clustering import classify_file_cluster
from vibesec.pr.models import ClusterCategory, FileRiskScore


class AstSinkVisitor(ast.NodeVisitor):
    """Sub-millisecond AST visitor counting security-sensitive sinks."""

    def __init__(self):
        self.sink_counts: Dict[str, int] = {
            "eval_exec": 0,
            "shell_exec": 0,
            "deserialization": 0,
            "raw_sql": 0,
            "net_ssrf": 0,
            "other_dangerous": 0,
        }
        self.aliases: Dict[str, str] = {}

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.aliases[alias.asname or alias.name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            name = f"{mod}.{alias.name}" if mod else alias.name
            self.aliases[alias.asname or alias.name] = name
        self.generic_visit(node)

    def _resolve_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            val = self._resolve_name(node.value)
            return f"{val}.{node.attr}" if val else node.attr
        return ""

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._resolve_name(node.func)

        if call_name in (
            "eval",
            "exec",
            "compile",
            "builtins.eval",
            "builtins.exec",
        ):
            self.sink_counts["eval_exec"] += 1
        elif call_name in ("os.system", "os.popen"):
            self.sink_counts["shell_exec"] += 1
        elif call_name.startswith("subprocess."):
            shell_kw = next(
                (kw for kw in node.keywords if kw.arg == "shell"), None
            )
            if shell_kw and not (
                isinstance(shell_kw.value, ast.Constant)
                and shell_kw.value.value is False
            ):
                self.sink_counts["shell_exec"] += 1
        elif call_name in (
            "pickle.loads",
            "pickle.load",
            "_pickle.loads",
            "_pickle.load",
        ):
            self.sink_counts["deserialization"] += 1
        elif call_name == "yaml.load":
            self.sink_counts["deserialization"] += 1
        elif any(
            call_name.endswith(suffix)
            for suffix in (".execute", ".raw", ".query")
        ):
            if node.args and isinstance(node.args[0], (ast.JoinedStr, ast.BinOp)):
                self.sink_counts["raw_sql"] += 1
        elif call_name in (
            "requests.get",
            "requests.post",
            "httpx.get",
            "httpx.post",
            "fetch",
        ):
            self.sink_counts["net_ssrf"] += 1

        self.generic_visit(node)


def count_ast_sinks(
    file_path: Path, content: str
) -> Tuple[float, Dict[str, int]]:
    """Counts AST sinks for Python or falls back to regex for polyglot files."""
    suffix = file_path.suffix.lower()
    counts: Dict[str, int] = {}

    if suffix == ".py":
        try:
            tree = ast.parse(content, filename=str(file_path))
            visitor = AstSinkVisitor()
            visitor.visit(tree)
            counts = visitor.sink_counts
            weighted_score = (
                visitor.sink_counts["eval_exec"] * 3.0
                + visitor.sink_counts["shell_exec"] * 3.0
                + visitor.sink_counts["deserialization"] * 2.5
                + visitor.sink_counts["raw_sql"] * 3.0
                + visitor.sink_counts["net_ssrf"] * 1.5
            )
            return weighted_score, counts
        except SyntaxError:
            pass

    eval_count = len(re.findall(r"\b(eval|exec|Function)\s*\(", content))
    shell_count = len(
        re.findall(r"\b(execSync|spawn|child_process|system)\s*\(", content)
    )
    raw_sql_count = len(
        re.findall(
            r"\$queryRaw|\.execute\(f[\"']|SELECT\s+.*FROM.*WHERE.*=.*['\"]\s*\+",
            content,
            re.IGNORECASE,
        )
    )
    net_count = len(re.findall(r"\b(fetch|axios|http\.Get|curl)\s*\(", content))

    counts = {
        "eval_exec": eval_count,
        "shell_exec": shell_count,
        "raw_sql": raw_sql_count,
        "net_ssrf": net_count,
    }
    weighted_score = (
        eval_count * 3.0
        + shell_count * 3.0
        + raw_sql_count * 3.0
        + net_count * 1.5
    )
    return weighted_score, counts


def calculate_risk_score(
    file_path: str,
    content: str,
    loc_delta: int,
    is_public_route: bool = False,
    in_degree: int = 0,
) -> FileRiskScore:
    """Calculates deterministic risk score R(F) in range [0.0, 100.0]."""
    category = classify_file_cluster(file_path)
    base_weight = category.base_weight
    ast_score, sinks_dict = count_ast_sinks(Path(file_path), content)

    loc_factor = math.log(1.0 + max(0, loc_delta))

    if is_public_route:
        surface_mult = 1.5
    elif category == ClusterCategory.DOCS_TESTS:
        surface_mult = 0.5
    else:
        surface_mult = 1.0

    alpha = 0.50
    beta = 0.20

    raw_r = (
        base_weight
        * (1.0 + alpha * ast_score + beta * loc_factor)
        * surface_mult
    )
    clamped_r = round(max(0.0, min(100.0, raw_r)), 2)

    return FileRiskScore(
        file_path=file_path,
        category=category,
        raw_score=clamped_r,
        category_weight=base_weight,
        ast_sink_score=ast_score,
        loc_delta=loc_delta,
        loc_factor=round(loc_factor, 3),
        attack_surface_multiplier=surface_mult,
        ast_sinks_detected=sinks_dict,
    )
