"""
GitHub Actions CI Reporter for VibeSec.
Emits workflow command annotations (::error::, ::warning::) and writes formatted
audit tables to $GITHUB_STEP_SUMMARY.
"""

from __future__ import annotations

import os
from pathlib import Path

from vibesec.models import SecurityScanResult, Severity


def emit_github_annotations(result: SecurityScanResult, threshold: Severity) -> None:
    """Emits GitHub workflow command annotations to stdout."""
    # Only emit annotations when running inside GitHub Actions
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return

    for f in result.findings:
        level = "error" if f.severity.meets_threshold(threshold) else "warning"
        params = []
        if f.file:
            params.append(f"file={f.file}")
        if f.line_number:
            params.append(f"line={f.line_number}")
        if f.end_line and f.end_line != f.line_number:
            params.append(f"endLine={f.end_line}")
        if f.column:
            params.append(f"col={f.column}")
        params.append(f"title={f.engine} - {f.rule_id}")

        param_str = ",".join(params)
        msg = f.title.replace("\n", " ")
        print(f"::{level} {param_str}::{msg}")


def write_github_step_summary(result: SecurityScanResult, threshold: Severity) -> None:
    """Writes a rich Markdown summary table to $GITHUB_STEP_SUMMARY if present."""
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_file:
        return

    passed = not result.has_failures(threshold)
    status_badge = "✅ Passed" if passed else "❌ Action Required"

    md_lines = [
        f"## 🛡️ VibeSec Security & AI Guardrails Audit — {status_badge}",
        "",
        f"> **Duration**: {result.scan_duration_seconds}s | **Engines**: {', '.join(result.engines_run)} | **Threshold**: `{threshold.value}`",
        "",
        "| Severity | Total Findings | Status |",
        "| :--- | :---: | :--- |",
        f"| **CRITICAL** | {result.critical_count} | {'🔴 Failing' if result.critical_count > 0 and threshold.rank <= Severity.CRITICAL.rank else '⚪ None'} |",
        f"| **HIGH** | {result.high_count} | {'🟠 Failing' if result.high_count > 0 and threshold.rank <= Severity.HIGH.rank else '⚪ None'} |",
        f"| **MEDIUM** | {result.medium_count} | {'🟡 Warning' if result.medium_count > 0 else '⚪ None'} |",
        f"| **LOW / INFO** | {result.low_count + result.info_count} | ⚪ Info |",
        "",
    ]

    if result.findings:
        md_lines.extend([
            "### 🔍 Detected Vulnerabilities",
            "",
            "| Severity | Engine | Rule / CVE | Location | Summary |",
            "| :---: | :---: | :--- | :--- | :--- |",
        ])
        for f in result.findings[:50]:  # Limit to top 50 in summary table
            sev_badge = f"**{f.severity.value}**"
            loc = f"`{f.file}:{f.line_number}`" if f.file and f.line_number else f"`{f.file or 'global'}`"
            summary_clean = f.title.replace("|", "\\|")
            md_lines.append(f"| {sev_badge} | {f.engine} | `{f.rule_id}` | {loc} | {summary_clean} |")

        if len(result.findings) > 50:
            md_lines.append(f"\n*...and {len(result.findings) - 50} more findings (see full SARIF log).*")
    else:
        md_lines.append("🎉 **Clean scan! No vulnerabilities or secrets detected.**")

    # AI Triage & False-Positive Reduction Impact
    suppressed = getattr(result, "suppressed_findings", [])
    if suppressed:
        md_lines.extend([
            "",
            "### 🤖 On-Device AI Triage (Noise Reduction)",
            f"> 💡 **{len(suppressed)} False Positives Suppressed:** On-device INT8 ONNX oracle filtered out non-exploitable noise prior to CI gating, saving reviewer review time.",
        ])

    md_lines.append("\n---\n*Powered by [VibeSec](https://github.com/cybereiche/vibesec) • 100% Client-Side Execution*")

    try:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write("\n".join(md_lines) + "\n")
    except Exception as exc:
        import logging
        logging.getLogger(__name__).warning("Failed to write to $GITHUB_STEP_SUMMARY: %s", exc)

