from __future__ import annotations
import ast
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from vibesec.diff.models import ChangeType, FileDiff, GitDiffContext


class AstScopeExpander:
    """Expands changed hunk intervals to enclosing structural AST scopes."""

    def __init__(self, target_dir: Path):
        self.target_dir = target_dir.resolve()

    def expand_context(self, context: GitDiffContext) -> GitDiffContext:
        if not context.is_diff_scoped:
            return context

        for rel_path, file_diff in context.file_diffs.items():
            abs_path = self.target_dir / rel_path
            if not abs_path.exists() or not abs_path.is_file():
                continue

            if file_diff.change_type == ChangeType.ADDED:
                file_diff.is_fully_scoped = True
                continue

            lower_path = rel_path.lower()
            if any(
                term in lower_path
                for term in [
                    "/migrations/",
                    "schema.prisma",
                    ".sql",
                    "schema.ts",
                    "models.py",
                ]
            ):
                file_diff.is_fully_scoped = True
                continue

            raw_intervals = file_diff.raw_changed_intervals
            if not raw_intervals:
                continue

            ext = abs_path.suffix.lower()
            try:
                content = abs_path.read_text(encoding="utf-8", errors="replace")
                total_lines = len(content.splitlines())
            except Exception:
                file_diff.is_fully_scoped = True
                continue

            if ext == ".py":
                expanded = self._expand_python(content, raw_intervals, total_lines)
            elif ext in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}:
                expanded = self._expand_javascript_typescript(
                    content, raw_intervals, total_lines
                )
            elif ext == ".go":
                expanded = self._expand_go(content, raw_intervals, total_lines)
            else:
                expanded = self._expand_generic_padding(
                    raw_intervals, total_lines, padding=15
                )

            file_diff.expanded_ast_intervals = self._merge_intervals(expanded)

        return context

    def _merge_intervals(
        self, intervals: List[Tuple[int, int]]
    ) -> List[Tuple[int, int]]:
        if not intervals:
            return []
        sorted_intervals = sorted(intervals, key=lambda x: x[0])
        merged = [sorted_intervals[0]]
        for cur in sorted_intervals[1:]:
            prev_start, prev_end = merged[-1]
            if cur[0] <= prev_end + 1:
                merged[-1] = (prev_start, max(prev_end, cur[1]))
            else:
                merged.append(cur)
        return merged

    def _expand_python(
        self, content: str, hunks: List[Tuple[int, int]], total_lines: int
    ) -> List[Tuple[int, int]]:
        try:
            tree = ast.parse(content)
        except Exception:
            return self._expand_generic_padding(hunks, total_lines, padding=15)

        scopes: List[Tuple[int, int]] = []
        for node in ast.walk(tree):
            if isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            ):
                start = getattr(node, "lineno", 1)
                if getattr(node, "decorator_list", None):
                    start = min(start, min(d.lineno for d in node.decorator_list))
                end = getattr(node, "end_lineno", start)
                scopes.append((start, end))

        expanded: List[Tuple[int, int]] = []
        for h_start, h_end in hunks:
            enclosing = [s for s in scopes if s[0] <= h_start and s[1] >= h_end]
            if enclosing:
                best = min(enclosing, key=lambda s: s[1] - s[0])
                expanded.append((best[0], best[1]))
            else:
                expanded.append(
                    (max(1, h_start - 15), min(total_lines, h_end + 15))
                )

        return expanded

    def _expand_javascript_typescript(
        self, content: str, hunks: List[Tuple[int, int]], total_lines: int
    ) -> List[Tuple[int, int]]:
        scopes: List[Tuple[int, int]] = []
        lines = content.splitlines()
        fn_pattern = re.compile(
            r'(?:export\s+)?(?:async\s+)?(?:function\s+([a-zA-Z0-9_$]+)|class\s+([a-zA-Z0-9_$]+)|'
            r'(?:public|private|protected|static|\s)*\s*([a-zA-Z0-9_$]+)\s*\([^)]*\)\s*(?::\s*[^{]+)?\s*\{|'
            r'(?:const|let|var)\s+([a-zA-Z0-9_$]+)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{)'
        )
        stack: List[Tuple[int, int]] = []
        brace_depth = 0

        for idx, line in enumerate(lines, start=1):
            if fn_pattern.search(line) and "{" in line:
                stack.append((idx, brace_depth))

            brace_depth += line.count("{") - line.count("}")
            while stack and brace_depth <= stack[-1][1]:
                start_line, _ = stack.pop()
                scopes.append((start_line, idx))

        expanded: List[Tuple[int, int]] = []
        for h_start, h_end in hunks:
            enclosing = [s for s in scopes if s[0] <= h_start and s[1] >= h_end]
            if enclosing:
                best = min(enclosing, key=lambda s: s[1] - s[0])
                expanded.append((best[0], best[1]))
            else:
                expanded.append(
                    (max(1, h_start - 15), min(total_lines, h_end + 15))
                )
        return expanded

    def _expand_go(
        self, content: str, hunks: List[Tuple[int, int]], total_lines: int
    ) -> List[Tuple[int, int]]:
        scopes: List[Tuple[int, int]] = []
        lines = content.splitlines()
        func_re = re.compile(r"^func\s+(?:\([^)]+\)\s+)?([a-zA-Z0-9_]+)\s*\([^)]*\)")
        stack: List[Tuple[int, int]] = []
        brace_depth = 0

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if func_re.match(stripped) and "{" in line:
                stack.append((idx, brace_depth))

            brace_depth += line.count("{") - line.count("}")
            while stack and brace_depth <= stack[-1][1]:
                start_line, _ = stack.pop()
                scopes.append((start_line, idx))

        expanded: List[Tuple[int, int]] = []
        for h_start, h_end in hunks:
            enclosing = [s for s in scopes if s[0] <= h_start and s[1] >= h_end]
            if enclosing:
                best = min(enclosing, key=lambda s: s[1] - s[0])
                expanded.append((best[0], best[1]))
            else:
                expanded.append(
                    (max(1, h_start - 15), min(total_lines, h_end + 15))
                )
        return expanded

    def _expand_generic_padding(
        self, hunks: List[Tuple[int, int]], total_lines: int, padding: int = 15
    ) -> List[Tuple[int, int]]:
        return [
            (max(1, h[0] - padding), min(total_lines, h[1] + padding))
            for h in hunks
        ]
