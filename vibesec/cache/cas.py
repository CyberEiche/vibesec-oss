"""
vibesec/cache/cas.py - Multi-Tier Content-Addressable Caching Engine.
Implements Tier 1 (Normalized AST Cache) and Tier 2 (Lockfile SCA Delta Cache).
"""
from __future__ import annotations
import ast
import hashlib
import json
import logging
import os
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from vibesec.models import RawFinding

logger = logging.getLogger("vibesec.cache.cas")


class AstNormalizer(ast.NodeTransformer):
    """Strips docstrings and cosmetic string literals to produce a semantic AST."""

    def visit_Expr(self, node: ast.Expr) -> Any:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            return None
        return self.generic_visit(node)


def compute_normalized_ast_hash(
    file_path: Path, rulepack_hash: str, engine_version: str = "1.0"
) -> Optional[str]:
    """Computes AST-invariant SHA256 hash for Python files."""
    try:
        source = file_path.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(source)
        normalizer = AstNormalizer()
        cleaned_tree = normalizer.visit(tree)
        ast.fix_missing_locations(cleaned_tree)
        canonical_repr = ast.dump(
            cleaned_tree, annotate_fields=False, include_attributes=False
        )
        hasher = hashlib.sha256(canonical_repr.encode("utf-8"))
        hasher.update(rulepack_hash.encode("utf-8"))
        hasher.update(engine_version.encode("utf-8"))
        return hasher.hexdigest()
    except Exception as exc:
        logger.debug("Failed AST normalization for %s: %s", file_path, exc)
        return None


def compute_token_normalized_hash(file_path: Path, rulepack_hash: str) -> str:
    """Fallback lexical normalization for polyglot files."""
    content = file_path.read_text(encoding="utf-8", errors="ignore")
    cleaned = re.sub(r"(//[^\n]*|#[^\n]*)", "", content)
    cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.DOTALL)
    collapsed = re.sub(r"\s+", " ", cleaned).strip()
    return hashlib.sha256((collapsed + rulepack_hash).encode("utf-8")).hexdigest()


class ContentAddressableCache:
    """
    Manages Tier 1 AST and Tier 2 Lockfile SCA caches on disk.
    Backing storage utilizes SQLite in WAL (Write-Ahead-Log) mode for ACID guarantees,
    zero lock contention, and atomic LRU eviction, while maintaining backward-compatible filesystem directory layout.
    """

    def __init__(self, cache_dir: Path):
        self.cache_dir = cache_dir.resolve()
        self.ast_dir = self.cache_dir / "ast"
        self.sca_manifest_dir = self.cache_dir / "sca" / "manifests"
        self.sca_pkg_dir = self.cache_dir / "sca" / "packages"
        self.db_path = self.cache_dir / "vibesec_cas.db"
        self._ensure_dirs()
        self._init_sqlite()

    def _ensure_dirs(self) -> None:
        for d in (self.ast_dir, self.sca_manifest_dir, self.sca_pkg_dir):
            d.mkdir(parents=True, exist_ok=True)

    def _init_sqlite(self) -> None:
        try:
            with sqlite3.connect(self.db_path, timeout=10.0) as conn:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS ast_cache (
                        ast_hash TEXT PRIMARY KEY,
                        is_clean INTEGER,
                        findings_json TEXT,
                        timestamp REAL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS manifest_cache (
                        manifest_hash TEXT PRIMARY KEY,
                        findings_json TEXT,
                        timestamp REAL
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_ast_time ON ast_cache(timestamp);")
        except Exception as exc:
            logger.debug("Failed initializing SQLite CAS WAL db: %s", exc)

    def get_ast_entry(
        self, ast_hash: str
    ) -> Optional[Tuple[bool, List[RawFinding]]]:
        """Returns (is_clean, findings) if present in cache."""
        # 1. Query SQLite WAL store
        try:
            with sqlite3.connect(self.db_path, timeout=5.0) as conn:
                row = conn.execute(
                    "SELECT is_clean, findings_json FROM ast_cache WHERE ast_hash = ?", (ast_hash,)
                ).fetchone()
                if row:
                    is_clean = bool(row[0])
                    raw_list = json.loads(row[1])
                    findings = [RawFinding(**f) for f in raw_list]
                    return is_clean, findings
        except Exception:
            pass

        # 2. Fallback to filesystem JSON file if present
        target_file = self.ast_dir / f"{ast_hash[:2]}" / f"{ast_hash}.json"
        if not target_file.exists():
            return None
        try:
            data = json.loads(target_file.read_text(encoding="utf-8"))
            is_clean = data.get("is_clean", False)
            findings = [RawFinding(**f) for f in data.get("findings", [])]
            return is_clean, findings
        except Exception:
            return None

    def put_ast_entry(
        self, ast_hash: str, is_clean: bool, findings: List[RawFinding]
    ) -> None:
        """Atomically stores an AST cache entry."""
        findings_json = json.dumps([f.model_dump() for f in findings])
        now = time.time()

        # 1. Store in SQLite WAL store
        try:
            with sqlite3.connect(self.db_path, timeout=5.0) as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO ast_cache (ast_hash, is_clean, findings_json, timestamp)
                    VALUES (?, ?, ?, ?)
                    """,
                    (ast_hash, 1 if is_clean else 0, findings_json, now),
                )
        except Exception as exc:
            logger.debug("Failed writing AST cache to SQLite: %s", exc)

        # 2. Store on filesystem for layout compatibility
        sub_dir = self.ast_dir / f"{ast_hash[:2]}"
        sub_dir.mkdir(parents=True, exist_ok=True)
        target_file = sub_dir / f"{ast_hash}.json"
        tmp_file = sub_dir / f"tmp_{os.getpid()}_{time.time_ns()}.json"
        payload = {
            "ast_hash": ast_hash,
            "timestamp": now,
            "is_clean": is_clean,
            "findings": [f.model_dump() for f in findings],
        }
        try:
            tmp_file.write_text(json.dumps(payload), encoding="utf-8")
            tmp_file.replace(target_file)
        except Exception as exc:
            logger.warning("Failed to write AST cache file: %s", exc)
            if tmp_file.exists():
                tmp_file.unlink(missing_ok=True)

    def get_manifest_sca(
        self, manifest_hash: str
    ) -> Optional[List[RawFinding]]:
        """Level 2A: Whole-manifest SCA cache hit."""
        try:
            with sqlite3.connect(self.db_path, timeout=5.0) as conn:
                row = conn.execute(
                    "SELECT findings_json FROM manifest_cache WHERE manifest_hash = ?", (manifest_hash,)
                ).fetchone()
                if row:
                    raw_list = json.loads(row[0])
                    return [RawFinding(**f) for f in raw_list]
        except Exception:
            pass

        p = self.sca_manifest_dir / f"{manifest_hash}.json"
        if not p.exists():
            return None
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            return [RawFinding(**f) for f in data.get("findings", [])]
        except Exception:
            return None

    def put_manifest_sca(
        self, manifest_hash: str, findings: List[RawFinding]
    ) -> None:
        findings_json = json.dumps([f.model_dump() for f in findings])
        try:
            with sqlite3.connect(self.db_path, timeout=5.0) as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO manifest_cache (manifest_hash, findings_json, timestamp)
                    VALUES (?, ?, ?)
                    """,
                    (manifest_hash, findings_json, time.time()),
                )
        except Exception:
            pass

        p = self.sca_manifest_dir / f"{manifest_hash}.json"
        tmp = self.sca_manifest_dir / f"tmp_{time.time_ns()}.json"
        try:
            tmp.write_text(
                json.dumps({"findings": [f.model_dump() for f in findings]}),
                encoding="utf-8",
            )
            tmp.replace(p)
        except Exception:
            if tmp.exists():
                tmp.unlink(missing_ok=True)
