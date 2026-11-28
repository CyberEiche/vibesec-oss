from __future__ import annotations
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from pydantic import BaseModel, Field


class ChangeType(str, Enum):
    ADDED = "A"
    MODIFIED = "M"
    RENAMED = "R"
    COPIED = "C"
    DELETED = "D"


class DiffHunk(BaseModel):
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    hunk_interval: Tuple[int, int]
    lines: List[str] = Field(default_factory=list)


class FileDiff(BaseModel):
    path: str
    change_type: ChangeType
    old_path: Optional[str] = None
    hunks: List[DiffHunk] = Field(default_factory=list)
    raw_changed_intervals: List[Tuple[int, int]] = Field(default_factory=list)
    expanded_ast_intervals: List[Tuple[int, int]] = Field(default_factory=list)
    is_fully_scoped: bool = False


class GitDiffContext(BaseModel):
    base_ref: Optional[str] = None
    head_ref: Optional[str] = None
    is_diff_scoped: bool = True
    is_dirty_working_tree: bool = False
    changed_files: List[str] = Field(default_factory=list)
    file_diffs: Dict[str, FileDiff] = Field(default_factory=dict)
    changed_lockfiles: List[str] = Field(default_factory=list)

    @property
    def lockfile_changed(self) -> bool:
        return len(self.changed_lockfiles) > 0

    @property
    def total_lines_changed(self) -> int:
        return sum(
            sum(h.new_count for h in fd.hunks)
            for fd in self.file_diffs.values()
        )

    def is_finding_in_scope(
        self,
        file_path: Optional[str],
        line: Optional[int],
        end_line: Optional[int] = None,
    ) -> bool:
        if not self.is_diff_scoped or not file_path:
            return True

        clean_p = file_path.replace("\\", "/").lstrip("./")
        file_diff = self.file_diffs.get(clean_p)
        if not file_diff:
            for k, v in self.file_diffs.items():
                if clean_p.endswith(k) or k.endswith(clean_p):
                    file_diff = v
                    break

        if not file_diff:
            return False

        if file_diff.is_fully_scoped or not file_diff.expanded_ast_intervals:
            return True

        f_start = line or 1
        f_end = end_line or f_start

        for s_start, s_end in file_diff.expanded_ast_intervals:
            if max(f_start, s_start) <= min(f_end, s_end):
                return True
        return False
