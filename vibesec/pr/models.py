"""
vibesec/pr/models.py
Domain models for Large PR Hierarchical Chunking, Risk Scoring, and Dependency Graphs.
"""
from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from pydantic import BaseModel, Field


class ClusterCategory(str, Enum):
    PERSISTENCE_SCHEMA = "PERSISTENCE_SCHEMA"
    AUTH_IAM = "AUTH_IAM"
    API_INGRESS = "API_INGRESS"
    BUSINESS_LOGIC = "BUSINESS_LOGIC"
    UI_PRESENTATION = "UI_PRESENTATION"
    DOCS_TESTS = "DOCS_TESTS"

    @property
    def base_weight(self) -> float:
        weights = {
            ClusterCategory.PERSISTENCE_SCHEMA: 10.0,
            ClusterCategory.AUTH_IAM: 10.0,
            ClusterCategory.API_INGRESS: 7.0,
            ClusterCategory.BUSINESS_LOGIC: 4.0,
            ClusterCategory.UI_PRESENTATION: 1.0,
            ClusterCategory.DOCS_TESTS: 0.1,
        }
        return weights.get(self, 1.0)


class FileRiskScore(BaseModel):
    file_path: str
    category: ClusterCategory
    raw_score: float = Field(..., ge=0.0, le=100.0)
    category_weight: float
    ast_sink_score: float
    loc_delta: int
    loc_factor: float
    attack_surface_multiplier: float
    ast_sinks_detected: Dict[str, int] = Field(default_factory=dict)
    is_leaf_node: bool = False
    is_pruned_from_deep_sast: bool = False


class PRBatchChunk(BaseModel):
    chunk_id: str
    category: ClusterCategory
    priority_rank: int
    files: List[str]
    total_loc_delta: int
    average_risk_score: float
    max_risk_score: float

    @property
    def batch_id(self) -> str:
        """Alias for chunk_id."""
        return self.chunk_id

    @property
    def file_count(self) -> int:
        """Convenience property for number of files in this chunk."""
        return len(self.files)

    @property
    def priority_tier(self) -> ClusterCategory:
        """Alias for category."""
        return self.category


class DependencyNode(BaseModel):
    file_path: str
    imports: Set[str] = Field(default_factory=set)
    imported_by: Set[str] = Field(default_factory=set)
    public_symbols: Set[str] = Field(default_factory=set)
    interface_hash: str = ""
    is_leaf: bool = False


class PRAnalysisPlan(BaseModel):
    total_files_in_pr: int
    pruned_leaf_files_count: int
    active_scan_files_count: int
    chunks: List[PRBatchChunk]
    file_risk_scores: Dict[str, FileRiskScore]
    execution_passes_planned: List[str]
