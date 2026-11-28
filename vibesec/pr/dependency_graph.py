"""
vibesec/pr/dependency_graph.py
Lightweight Static Import Dependency Graph, Blast Radius & Leaf Pruner.
"""
from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path
from typing import Dict, List, Set, Tuple
from vibesec.pr.models import DependencyNode, FileRiskScore


class StaticImportExtractor:
    """Extracts imports and public interfaces from Python and TypeScript files."""

    @staticmethod
    def extract_python_imports_and_symbols(
        content: str,
    ) -> Tuple[Set[str], Set[str]]:
        imports: Set[str] = set()
        public_symbols: Set[str] = set()

        try:
            tree = ast.parse(content)
        except SyntaxError:
            return imports, public_symbols

        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                imports.add(mod)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if not node.name.startswith("_"):
                    args_sig = ",".join(arg.arg for arg in node.args.args)
                    public_symbols.add(f"func:{node.name}({args_sig})")
            elif isinstance(node, ast.ClassDef):
                if not node.name.startswith("_"):
                    methods = [
                        n.name
                        for n in node.body
                        if isinstance(
                            n, (ast.FunctionDef, ast.AsyncFunctionDef)
                        )
                        and not n.name.startswith("_")
                    ]
                    public_symbols.add(
                        f"class:{node.name}:{','.join(sorted(methods))}"
                    )

        return imports, public_symbols

    @staticmethod
    def extract_ts_imports_and_symbols(
        content: str,
    ) -> Tuple[Set[str], Set[str]]:
        imports = set(
            re.findall(r"(?:import|from)\s+['\"]([^'\"]+)['\"]", content)
        )
        exports = set(
            re.findall(
                r"export\s+(?:default\s+)?(?:function|class|const|let|interface|type)\s+([A-Za-z0-9_]+)",
                content,
            )
        )
        return imports, exports


class WorkspaceDependencyGraph:
    """Constructs and analyzes project-level dependency blast radius."""

    def __init__(self, workspace_root: Path):
        self.workspace_root = workspace_root.resolve()
        self.nodes: Dict[str, DependencyNode] = {}

    def build_graph(self, file_paths: List[str]) -> None:
        for p in file_paths:
            clean_p = p.replace("\\", "/").lstrip("./")
            self.nodes[clean_p] = DependencyNode(file_path=clean_p)

        for p in file_paths:
            clean_p = p.replace("\\", "/").lstrip("./")
            full_path = self.workspace_root / clean_p
            if not full_path.is_file():
                continue
            try:
                content = full_path.read_text(
                    encoding="utf-8", errors="replace"
                )
            except Exception:
                continue

            if clean_p.endswith(".py"):
                imports, symbols = (
                    StaticImportExtractor.extract_python_imports_and_symbols(
                        content
                    )
                )
            elif clean_p.endswith((".ts", ".tsx", ".js", ".jsx")):
                imports, symbols = (
                    StaticImportExtractor.extract_ts_imports_and_symbols(content)
                )
            else:
                imports, symbols = set(), set()

            sig_str = "|".join(sorted(symbols))
            interface_hash = hashlib.sha256(sig_str.encode("utf-8")).hexdigest()

            node = self.nodes[clean_p]
            node.public_symbols = symbols
            node.interface_hash = interface_hash

            for imp in imports:
                for target_path in self.nodes:
                    if target_path == clean_p:
                        continue
                    clean_target = target_path.replace("/", ".").replace(
                        "\\", "."
                    )
                    if imp in clean_target:
                        node.imports.add(target_path)
                        self.nodes[target_path].imported_by.add(clean_p)

        for node in self.nodes.values():
            node.is_leaf = len(node.imported_by) == 0

    def calculate_blast_radius(
        self, modified_file: str, interface_changed: bool
    ) -> Set[str]:
        """Calculates upstream blast radius using cycle-safe BFS traversal."""
        clean_mod = modified_file.replace("\\", "/").lstrip("./")
        if clean_mod not in self.nodes:
            return {clean_mod}

        if not interface_changed:
            return {clean_mod}

        blast_radius: Set[str] = {clean_mod}
        queue = [clean_mod]
        visited: Set[str] = {clean_mod}

        while queue:
            curr = queue.pop(0)
            curr_node = self.nodes.get(curr)
            if not curr_node:
                continue
            for upstream in curr_node.imported_by:
                if upstream not in visited:
                    visited.add(upstream)
                    blast_radius.add(upstream)
                    queue.append(upstream)

        return blast_radius

    def apply_leaf_pruning(
        self, file_scores: List[FileRiskScore], prune_threshold: float = 2.0
    ) -> int:
        """
        Prunes non-critical leaf files from deep SAST analysis.
        Returns the count of pruned files.
        """
        pruned_count = 0
        for score in file_scores:
            clean_p = score.file_path.replace("\\", "/").lstrip("./")
            node = self.nodes.get(clean_p)
            is_leaf = node.is_leaf if node else True
            score.is_leaf_node = is_leaf

            if is_leaf and score.raw_score < prune_threshold:
                score.is_pruned_from_deep_sast = True
                pruned_count += 1

        return pruned_count
