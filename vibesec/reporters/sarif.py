"""
OASIS SARIF v2.1.0 Exporter for VibeSec.
Generates compliant SARIF JSON files for GitHub Code Scanning and IDE integrations,
including OASIS-compliant suppressions objects for triaged false-positive alerts.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from vibesec import __version__
from vibesec.models import SecurityScanResult, Severity

SEVERITY_TO_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def generate_sarif_log(result: SecurityScanResult) -> Dict[str, Any]:
    """Converts a SecurityScanResult into a compliant OASIS SARIF v2.1.0 dictionary."""
    rules_dict: Dict[str, Dict[str, Any]] = {}
    sarif_results: List[Dict[str, Any]] = []

    all_findings_to_report = list(result.findings) + list(getattr(result, "suppressed_findings", []))

    for f in all_findings_to_report:
        level = SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning")

        # Register rule in driver.rules if not yet added
        if f.rule_id not in rules_dict:
            rule_entry: Dict[str, Any] = {
                "id": f.rule_id,
                "name": f.rule_id.replace("-", "_"),
                "shortDescription": {"text": f.title[:200]},
                "defaultConfiguration": {"level": level},
            }
            desc_text = f.description or f.title
            rule_entry["fullDescription"] = {"text": desc_text}
            
            # Rich Markdown Help & Remediation Guidance (SARIF 2.1.0 §3.19.16)
            remediation_snippet = f"\n\n```\n{f.fix_suggestion}\n```" if f.fix_suggestion else ""
            help_md = f"### Vulnerability Summary\n{desc_text}\n"
            if f.fix_suggestion:
                help_md += f"\n### Recommended Remediation\n{remediation_snippet}\n"
            if f.cwe:
                help_md += f"\n**Reference:** [{f.cwe}](https://cwe.mitre.org/data/definitions/{f.cwe.replace('CWE-', '')}.html)"
            rule_entry["help"] = {
                "text": desc_text,
                "markdown": help_md,
            }

            if f.cwe:
                rule_entry["helpUri"] = f"https://cwe.mitre.org/data/definitions/{f.cwe.replace('CWE-', '')}.html"
            rules_dict[f.rule_id] = rule_entry

        # Format result entry
        res_entry: Dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": level,
            "message": {"text": f.title},
        }

        if f.file:
            loc: Dict[str, Any] = {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": f.file.replace("\\", "/"),
                        "uriBaseId": "%SRCROOT%",
                    }
                }
            }
            if f.line_number:
                loc["physicalLocation"]["region"] = {
                    "startLine": f.line_number,
                    "startColumn": f.column or 1,
                }
                if f.end_line:
                    loc["physicalLocation"]["region"]["endLine"] = f.end_line

            res_entry["locations"] = [loc]

        # Embed native SARIF fixes object (SARIF 2.1.0 §3.55) when fix_suggestion is available
        if f.fix_suggestion and f.file:
            start_l = f.line_number or 1
            end_l = f.end_line or start_l
            res_entry["fixes"] = [
                {
                    "description": {"text": f"Suggested fix for {f.rule_id}"},
                    "artifactChanges": [
                        {
                            "artifactLocation": {
                                "uri": f.file.replace("\\", "/"),
                                "uriBaseId": "%SRCROOT%",
                            },
                            "replacements": [
                                {
                                    "deletedRange": {
                                        "startLine": start_l,
                                        "endLine": end_l,
                                    },
                                    "insertedContent": {
                                        "text": f.fix_suggestion,
                                    },
                                }
                            ],
                        }
                    ],
                }
            ]

        if f.fingerprint:
            res_entry["partialFingerprints"] = {
                "primaryLocationLineHash": f.fingerprint,
            }

        # Check suppression status
        is_suppressed = (
            f in getattr(result, "suppressed_findings", [])
            or f.extra.get("triage_verdict") == "SUPPRESSED"
        )

        if is_suppressed:
            justification = f.extra.get("triage_reason") or "Suppressed by VibeSec ONNX AI Triage Oracle"
            triage_score = f.extra.get("triage_score")
            suppression_entry: Dict[str, Any] = {
                "kind": "external",
                "status": "accepted",
                "justification": str(justification),
            }
            props: Dict[str, Any] = {
                "triage_verdict": "SUPPRESSED",
            }
            if triage_score is not None:
                props["triage_score"] = float(triage_score)
            suppression_entry["properties"] = props
            res_entry["suppressions"] = [suppression_entry]
        elif "triage_verdict" in f.extra or "triage_score" in f.extra:
            props: Dict[str, Any] = {}
            if "triage_verdict" in f.extra:
                props["triage_verdict"] = str(f.extra["triage_verdict"])
            if "triage_score" in f.extra and f.extra["triage_score"] is not None:
                props["triage_score"] = float(f.extra["triage_score"])
            if props:
                res_entry["properties"] = props

        sarif_results.append(res_entry)

    sarif_log: Dict[str, Any] = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VibeSec",
                        "version": __version__,
                        "informationUri": "https://github.com/cybereiche/vibesec",
                        "rules": list(rules_dict.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }

    return sarif_log


def write_sarif_file(result: SecurityScanResult, output_path: str | Path) -> None:
    """Serializes the SARIF log to disk."""
    p = Path(output_path).resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    sarif_data = generate_sarif_log(result)
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(sarif_data, fh, indent=2)
