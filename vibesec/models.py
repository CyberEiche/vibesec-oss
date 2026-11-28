"""
VibeSec Core Domain Models.
Provides typed Pydantic models for findings, scan results, and configuration.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        """Numeric rank for severity comparison (higher = more severe)."""
        ranks = {
            "CRITICAL": 5,
            "HIGH": 4,
            "MEDIUM": 3,
            "LOW": 2,
            "INFO": 1,
        }
        return ranks.get(self.value, 0)

    def meets_threshold(self, threshold: "Severity") -> bool:
        """Returns True if this severity is greater than or equal to threshold."""
        return self.rank >= threshold.rank


class RawFinding(BaseModel):
    """Normalized single finding produced by any security engine."""

    engine: str  # "Semgrep", "Gitleaks", "detect-secrets", "Google-OSV"
    rule_id: str
    title: str
    severity: Severity = Severity.MEDIUM
    file: Optional[str] = None
    line_number: Optional[int] = None
    end_line: Optional[int] = None
    column: Optional[int] = None
    cwe: Optional[str] = None
    code_snippet: Optional[str] = None
    description: Optional[str] = None
    fingerprint: Optional[str] = None
    fix_suggestion: Optional[str] = None
    extra: Dict[str, Any] = Field(default_factory=dict)


class SecurityScanResult(BaseModel):
    """Aggregate result from all executed scanners."""

    target_dir: str
    scan_duration_seconds: float = 0.0
    engines_run: List[str] = Field(default_factory=list)
    findings: List[RawFinding] = Field(default_factory=list)
    suppressed_findings: List[RawFinding] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.LOW)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    @property
    def total_count(self) -> int:
        return len(self.findings)

    @property
    def suppressed_count(self) -> int:
        return len(self.suppressed_findings)

    @property
    def raw_total_count(self) -> int:
        return len(self.findings) + len(self.suppressed_findings)

    def has_failures(self, threshold: Severity) -> bool:
        """Returns True if any finding meets or exceeds the given severity threshold."""
        return any(f.severity.meets_threshold(threshold) for f in self.findings)

