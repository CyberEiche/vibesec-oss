"""
vibesec/pr/pipeline.py
Multi-Pass Streaming Execution Coordinator for Large PRs (>150 Files).
"""
from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Callable, Dict, List, Optional
from vibesec.config import VibeSecConfig
from vibesec.models import RawFinding, SecurityScanResult, Severity
from vibesec.pr.clustering import partition_into_bounded_batches
from vibesec.pr.dependency_graph import WorkspaceDependencyGraph
from vibesec.pr.models import PRAnalysisPlan, PRBatchChunk
from vibesec.pr.risk_scoring import calculate_risk_score
from vibesec.scanners.orchestrator import execute_security_scan

logger = logging.getLogger(__name__)


async def plan_large_pr_analysis(
    workspace_root: Path,
    changed_files: List[str],
    loc_deltas: Optional[Dict[str, int]] = None,
    prune_threshold: float = 2.0,
) -> PRAnalysisPlan:
    deltas = loc_deltas or {}
    graph = WorkspaceDependencyGraph(workspace_root)
    graph.build_graph(changed_files)

    file_scores = []
    for file_path in changed_files:
        clean_p = file_path.replace("\\", "/").lstrip("./")
        full_p = workspace_root / clean_p
        content = (
            full_p.read_text(encoding="utf-8", errors="replace")
            if full_p.is_file()
            else ""
        )
        delta = deltas.get(clean_p, 10)
        score = calculate_risk_score(clean_p, content, delta)
        file_scores.append(score)

    pruned_count = graph.apply_leaf_pruning(
        file_scores, prune_threshold=prune_threshold
    )
    active_scores = [s for s in file_scores if not s.is_pruned_from_deep_sast]
    chunks = partition_into_bounded_batches(
        active_scores, max_files_per_batch=50, max_loc_per_batch=5000
    )

    scores_map = {s.file_path: s for s in file_scores}
    return PRAnalysisPlan(
        total_files_in_pr=len(changed_files),
        pruned_leaf_files_count=pruned_count,
        active_scan_files_count=len(active_scores),
        chunks=chunks,
        file_risk_scores=scores_map,
        execution_passes_planned=[
            "Pass 1: Fast Parallel Linter & Secret Sweep",
            "Pass 2: Targeted Scoped SAST on Prioritized Bounded Batches",
            "Pass 3: Batched Local ONNX AI Noise Reduction Triage (B=16)",
            "Pass 4: Hierarchical PR-Agent Review & OASIS SARIF 2.1.0 Bus",
        ],
    )
