from __future__ import annotations
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from vibesec.diff.models import ChangeType, DiffHunk, FileDiff, GitDiffContext

HUNK_HEADER_REGEX = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@")

LOCKFILE_PATTERNS = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lockb",
    "requirements.txt",
    "Pipfile.lock",
    "poetry.lock",
    "pyproject.toml",
    "go.mod",
    "go.sum",
    "Cargo.lock",
    "pom.xml",
    "build.gradle",
}


class GitDiffScoper:
    """Extracts git diff metadata, parses unified diffs, and constructs GitDiffContext."""

    def __init__(self, target_dir: Path):
        self.target_dir = target_dir.resolve()
        self.git_bin = shutil.which("git")

    def _run_git(self, args: List[str]) -> Tuple[int, str, str]:
        if not self.git_bin:
            return -1, "", "git binary not found in PATH"
        proc = subprocess.run(
            [self.git_bin, *args],
            cwd=str(self.target_dir),
            capture_output=True,
            text=True,
            errors="replace",
        )
        return proc.returncode, proc.stdout, proc.stderr

    def resolve_diff_context(
        self,
        base_ref: Optional[str] = None,
        head_ref: Optional[str] = "HEAD",
        enable_diff: bool = True,
    ) -> GitDiffContext:
        if not enable_diff or not self.git_bin:
            return GitDiffContext(is_diff_scoped=False)

        rc, out, _ = self._run_git(["rev-parse", "--is-inside-work-tree"])
        if rc != 0 or out.strip() != "true":
            return GitDiffContext(is_diff_scoped=False)

        rc_status, out_status, _ = self._run_git(["status", "--porcelain"])
        is_dirty = bool(out_status.strip())

        diff_args = ["diff", "-U0", "--no-color", "--diff-filter=ACMR"]

        if base_ref:
            rc_mb, mb_out, _ = self._run_git(["merge-base", base_ref, head_ref or "HEAD"])
            effective_base = mb_out.strip() if rc_mb == 0 and mb_out.strip() else base_ref
            diff_args.append(f"{effective_base}...{head_ref or 'HEAD'}")
        elif is_dirty:
            diff_args.append("HEAD")
        else:
            for default_branch in ["origin/main", "main", "origin/master", "master", "HEAD~1"]:
                rc_chk, _, _ = self._run_git(["rev-parse", "--verify", default_branch])
                if rc_chk == 0:
                    rc_mb, mb_out, _ = self._run_git(["merge-base", default_branch, "HEAD"])
                    effective_base = mb_out.strip() if rc_mb == 0 and mb_out.strip() else default_branch
                    diff_args.append(f"{effective_base}...HEAD")
                    base_ref = default_branch
                    break
            else:
                diff_args.append("HEAD~1")
                base_ref = "HEAD~1"

        rc_diff, diff_output, err = self._run_git(diff_args)
        if rc_diff != 0:
            return GitDiffContext(is_diff_scoped=False)

        return self.parse_unified_diff(
            diff_output, base_ref=base_ref, head_ref=head_ref, is_dirty=is_dirty
        )

    def parse_unified_diff(
        self,
        diff_text: str,
        base_ref: Optional[str] = None,
        head_ref: Optional[str] = None,
        is_dirty: bool = False,
    ) -> GitDiffContext:
        file_diffs: Dict[str, FileDiff] = {}
        changed_files: List[str] = []
        changed_lockfiles: List[str] = []

        current_file: Optional[FileDiff] = None
        current_hunk: Optional[DiffHunk] = None

        for line in diff_text.splitlines():
            if line.startswith("diff --git "):
                if current_file and current_hunk:
                    current_file.hunks.append(current_hunk)
                    current_hunk = None

                parts = line.split(" ")
                raw_b = parts[-1]
                path = raw_b[2:] if raw_b.startswith("b/") else raw_b
                path = path.replace("\\", "/").lstrip("./")

                current_file = FileDiff(
                    path=path,
                    change_type=ChangeType.MODIFIED,
                )
                file_diffs[path] = current_file
                changed_files.append(path)
                if any(path.endswith(lp) for lp in LOCKFILE_PATTERNS):
                    changed_lockfiles.append(path)

            elif line.startswith("new file mode ") and current_file:
                current_file.change_type = ChangeType.ADDED
                current_file.is_fully_scoped = True
            elif line.startswith("deleted file mode ") and current_file:
                current_file.change_type = ChangeType.DELETED
            elif line.startswith("rename from ") and current_file:
                current_file.change_type = ChangeType.RENAMED
                current_file.old_path = line.replace("rename from ", "").strip()
            elif line.startswith("@@ ") and current_file:
                if current_hunk:
                    current_file.hunks.append(current_hunk)

                m = HUNK_HEADER_REGEX.match(line)
                if m:
                    old_start = int(m.group(1))
                    old_count = int(m.group(2)) if m.group(2) else 1
                    new_start = int(m.group(3))
                    new_count = int(m.group(4)) if m.group(4) else 1

                    if new_count > 0:
                        interval = (new_start, new_start + new_count - 1)
                    else:
                        locus = max(1, new_start)
                        interval = (locus, locus)

                    current_hunk = DiffHunk(
                        old_start=old_start,
                        old_count=old_count,
                        new_start=new_start,
                        new_count=new_count,
                        hunk_interval=interval,
                    )
                    current_file.raw_changed_intervals.append(interval)

        if current_file and current_hunk:
            current_file.hunks.append(current_hunk)

        active_diffs = {
            k: v for k, v in file_diffs.items() if v.change_type != ChangeType.DELETED
        }

        return GitDiffContext(
            base_ref=base_ref,
            head_ref=head_ref,
            is_diff_scoped=True,
            is_dirty_working_tree=is_dirty,
            changed_files=[f for f in changed_files if f in active_diffs],
            file_diffs=active_diffs,
            changed_lockfiles=changed_lockfiles,
        )
