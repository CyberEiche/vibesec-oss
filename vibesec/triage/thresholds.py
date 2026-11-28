"""
vibesec/triage/thresholds.py - Asymmetric Severity-Tiered Decision Thresholds

Implements the risk-asymmetric decision gating matrix enforcing:
1. Zero-Drop Policy for Critical / RCE findings (suppression strictly forbidden).
2. Conservative threshold for High severity (P < 0.10 to suppress).
3. Standard threshold for Medium & Low severity (P < 0.35 to suppress).
4. Informational threshold (P < 0.50 to suppress).
5. Strict mode fail-open override (--strict).

Compliance: EU AI Act Art. 9, 14, 15; BSI IT-Grundschutz APP.6; NIS2 Art. 21.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Dict, Optional, Set

from vibesec.models import RawFinding, Severity


# RCE / Code Injection CWEs requiring Zero-Drop protection regardless of declared severity
ZERO_DROP_CWES: Set[str] = {
    "CWE-78",   # OS Command Injection
    "CWE-94",   # Improper Control of Generation of Code ('Code Injection')
    "CWE-77",   # Command Injection
    "CWE-502",  # Deserialization of Untrusted Data
    "CWE-88",   # Argument Injection
}

# Substrings in rule IDs or titles triggering Zero-Drop protection
ZERO_DROP_KEYWORDS: Set[str] = {
    "rce",
    "remote code execution",
    "command injection",
    "code injection",
    "shell injection",
    "arbitrary code",
    "eval injection",
    "deserialization",
    "argument injection",
}

# Asymmetric suppression thresholds: finding suppressed ONLY IF P(Exploitable) < threshold
DEFAULT_SUPPRESSION_THRESHOLDS: Dict[Severity, float] = {
    Severity.CRITICAL: 0.00,  # Zero-Drop Policy: P < 0.0 is impossible
    Severity.HIGH: 0.10,      # Requires >= 90% confidence of FP
    Severity.MEDIUM: 0.35,    # Requires >= 65% confidence of FP
    Severity.LOW: 0.35,       # Requires >= 65% confidence of FP
    Severity.INFO: 0.50,      # Requires >= 50% confidence of FP
}

# Minimum confirmation thresholds: finding CONFIRMED IF P(Exploitable) >= threshold
DEFAULT_CONFIRMATION_THRESHOLDS: Dict[Severity, float] = {
    Severity.CRITICAL: 0.40,  # Critical flaws confirmed aggressively
    Severity.HIGH: 0.50,      # High flaws confirmed at standard probability
    Severity.MEDIUM: 0.65,    # Medium flaws confirmed with high confidence
    Severity.LOW: 0.65,       # Low flaws confirmed with high confidence
    Severity.INFO: 0.65,      # Info flaws confirmed with high confidence
}


@dataclass(frozen=True)
class TriageDecision:
    """Structured decision output produced by the triage gating matrix."""

    verdict: str  # "CONFIRMED" | "SUPPRESSED" | "REVIEW"
    score: float  # Calibrated P(Exploitable) in [0.0, 1.0]
    reason: str   # Descriptive explanation of decision rationale
    suppressed: bool  # True iff finding is suppressed from active report

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict,
            "score": round(self.score, 4),
            "reason": self.reason,
            "suppressed": self.suppressed,
        }


def _resolve_severity(severity_input: Any) -> Severity:
    if isinstance(severity_input, Severity):
        return severity_input
    if isinstance(severity_input, str):
        upper_val = severity_input.upper().strip()
        if upper_val in Severity.__members__:
            return Severity(upper_val)
    return Severity.MEDIUM


def is_zero_drop(finding: RawFinding) -> bool:
    """
    Evaluates whether a finding is strictly protected by the Zero-Drop Policy:
    - Critical severity findings (CVSS >= 9.0)
    - High-impact RCE CWEs (CWE-78, CWE-94, CWE-502, CWE-77, CWE-88)
    - Rules or titles indicating remote code execution or command injection
    - Findings with adversarial evasion markers detected in surrounding comments
    """
    sev = _resolve_severity(finding.severity)
    if sev == Severity.CRITICAL:
        return True

    # Check CWE identifier
    if finding.cwe:
        cwe_clean = str(finding.cwe).strip().upper()
        for rce_cwe in ZERO_DROP_CWES:
            if rce_cwe in cwe_clean:
                return True

    # Check rule ID and title keywords
    raw_combined = f"{finding.rule_id or ''} {finding.title or ''}".lower()
    normalized = re.sub(r"[-_]+", " ", raw_combined)
    normalized = re.sub(r"\s+", " ", normalized).strip()
    for kw in ZERO_DROP_KEYWORDS:
        if kw in raw_combined or kw in normalized:
            return True

    # Check adversarial markers
    if finding.extra.get("adversarial_markers") or finding.extra.get("has_adversarial_markers"):
        return True

    return False


def get_suppression_threshold(
    finding: RawFinding,
    thresholds: Optional[Dict[Severity, float]] = None,
) -> float:
    """Resolves applicable suppression threshold for finding, enforcing Zero-Drop."""
    if is_zero_drop(finding):
        return 0.00
    lut = thresholds or DEFAULT_SUPPRESSION_THRESHOLDS
    sev = _resolve_severity(finding.severity)
    return lut.get(sev, 0.35)


def get_confirmation_threshold(
    finding: RawFinding,
    thresholds: Optional[Dict[Severity, float]] = None,
) -> float:
    """Resolves applicable confirmation threshold for finding."""
    if is_zero_drop(finding):
        return 0.40
    lut = thresholds or DEFAULT_CONFIRMATION_THRESHOLDS
    sev = _resolve_severity(finding.severity)
    return lut.get(sev, 0.65)


def evaluate_finding_verdict(
    finding: RawFinding,
    score: float,
    strict: bool = False,
    suppression_thresholds: Optional[Dict[Severity, float]] = None,
    confirmation_thresholds: Optional[Dict[Severity, float]] = None,
) -> TriageDecision:
    """
    Evaluates finding against asymmetric thresholds, returning a TriageDecision.

    Invariants:
    1. Zero-Drop Policy: Critical / RCE findings are NEVER suppressed.
    2. Strict mode: No findings are suppressed regardless of score.
    3. Fail-closed: Invalid scores (NaN/None) default to CONFIRMED.
    """
    # Defensive input validation
    if score is None or (isinstance(score, float) and math.isnan(score)):
        return TriageDecision(
            verdict="CONFIRMED",
            score=1.0,
            reason="Invalid triage score (NaN/None); fail-closed to CONFIRMED.",
            suppressed=False,
        )

    # Clamp score to [0.0, 1.0]
    score_clamped = max(0.0, min(1.0, float(score)))

    zero_drop_active = is_zero_drop(finding)
    tau_suppress = get_suppression_threshold(finding, suppression_thresholds)
    tau_confirm = get_confirmation_threshold(finding, confirmation_thresholds)
    sev = _resolve_severity(finding.severity)
    sev_str = sev.value

    # Strict mode fail-open override
    if strict:
        if score_clamped >= tau_confirm:
            return TriageDecision(
                verdict="CONFIRMED",
                score=score_clamped,
                reason=f"Confirmed: P(Exploitable)={score_clamped:.4f} >= {tau_confirm:.2f} for {sev_str} (--strict mode).",
                suppressed=False,
            )
        return TriageDecision(
            verdict="REVIEW",
            score=score_clamped,
            reason=f"Strict mode override: suppression disabled (score: {score_clamped:.4f}, threshold: {tau_suppress:.2f} for {sev_str}).",
            suppressed=False,
        )

    # Zero-Drop Policy enforcement
    if zero_drop_active:
        if score_clamped >= tau_confirm:
            return TriageDecision(
                verdict="CONFIRMED",
                score=score_clamped,
                reason=f"Confirmed: P(Exploitable)={score_clamped:.4f} >= {tau_confirm:.2f} for protected {sev_str}/RCE finding.",
                suppressed=False,
            )
        return TriageDecision(
            verdict="REVIEW",
            score=score_clamped,
            reason=f"Zero-Drop Policy: {sev_str}/RCE findings cannot be suppressed (score: {score_clamped:.4f} < {tau_confirm:.2f}).",
            suppressed=False,
        )

    # Standard tiered evaluation
    if score_clamped < tau_suppress:
        confidence = (1.0 - score_clamped) * 100.0
        return TriageDecision(
            verdict="SUPPRESSED",
            score=score_clamped,
            reason=f"Suppressed: P(Exploitable)={score_clamped:.4f} < threshold {tau_suppress:.2f} for {sev_str} ({confidence:.1f}% FP confidence).",
            suppressed=True,
        )
    elif score_clamped >= tau_confirm:
        return TriageDecision(
            verdict="CONFIRMED",
            score=score_clamped,
            reason=f"Confirmed: P(Exploitable)={score_clamped:.4f} >= threshold {tau_confirm:.2f} for {sev_str}.",
            suppressed=False,
        )
    else:
        return TriageDecision(
            verdict="REVIEW",
            score=score_clamped,
            reason=f"Review: P(Exploitable)={score_clamped:.4f} in review band [{tau_suppress:.2f}, {tau_confirm:.2f}) for {sev_str}.",
            suppressed=False,
        )
