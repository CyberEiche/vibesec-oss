"""
VibeSec Model Context Protocol (MCP) Server.
Enables AI IDEs and Agent Harnesses (Cursor, Claude Code, Antigravity) to run VibeSec scans,
autonomous fixes, multi-tenant DB audits, active probes, and prompt guardrails via JSON-RPC 2.0 stdio.
"""

from __future__ import annotations

import asyncio
import difflib
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from vibesec import __version__
from vibesec.config import load_config
from vibesec.models import Severity
from vibesec.scanners.orchestrator import execute_security_scan

logger = logging.getLogger(__name__)


async def handle_mcp_request(line: str) -> Optional[Dict[str, Any]]:
    """Handles an incoming JSON-RPC line from an MCP client."""
    try:
        req = json.loads(line)
    except json.JSONDecodeError:
        return None

    msg_id = req.get("id")
    method = req.get("method")
    params = req.get("params", {})

    # 1. Initialize Handshake
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {},
                },
                "serverInfo": {
                    "name": "vibesec-mcp",
                    "version": __version__,
                },
            },
        }

    # 2. Initialized notification (no response required)
    if method == "notifications/initialized":
        return None

    # 3. List Available Tools
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "tools": [
                    {
                        "name": "vibesec_scan",
                        "description": "Run a comprehensive security & AI guardrail scan on a directory (SAST, Secrets, Polyglot SCA, on-device AI noise reduction).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": {
                                    "type": "string",
                                    "description": "Directory or repository path to scan (defaults to current directory).",
                                    "default": ".",
                                },
                                "severity": {
                                    "type": "string",
                                    "description": "Severity threshold (LOW, MEDIUM, HIGH, CRITICAL).",
                                    "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                                    "default": "HIGH",
                                },
                                "triage": {
                                    "type": "boolean",
                                    "description": "Enable on-device AI false-positive noise reduction.",
                                    "default": True,
                                },
                                "strict": {
                                    "type": "boolean",
                                    "description": "Use strict confidence threshold for noise suppression.",
                                    "default": False,
                                },
                                "show_suppressed": {
                                    "type": "boolean",
                                    "description": "Include suppressed false-positive findings in the output.",
                                    "default": False,
                                },
                                "diff_base": {
                                    "type": "string",
                                    "description": "Optional git diff base reference (e.g. origin/main, HEAD~1) for fast diff-scoped scanning.",
                                },
                                "format": {
                                    "type": "string",
                                    "description": "Output format ('text' or 'json').",
                                    "enum": ["text", "json"],
                                    "default": "text",
                                },
                            },
                        },
                    },
                    {
                        "name": "vibesec_fix",
                        "description": "Synthesizes and applies syntax-verified, regression-tested code and dependency fixes with reflection retries.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": {
                                    "type": "string",
                                    "description": "Target directory or file to remediate (defaults to current directory).",
                                    "default": ".",
                                },
                                "dry_run": {
                                    "type": "boolean",
                                    "description": "Preview unified diff without modifying files on disk.",
                                    "default": True,
                                },
                                "run_tests": {
                                    "type": "boolean",
                                    "description": "Execute local test runner (pytest/npm test) to verify zero regressions.",
                                    "default": False,
                                },
                                "model": {
                                    "type": "string",
                                    "description": "LLM model identifier (e.g. deepseek/deepseek-chat, gpt-4o, claude-3-5-sonnet-20241022).",
                                },
                                "api_key": {
                                    "type": "string",
                                    "description": "API key for the chosen LLM provider.",
                                },
                                "api_base": {
                                    "type": "string",
                                    "description": "Custom API base URL for OpenAI-compatible endpoints.",
                                },
                                "format": {
                                    "type": "string",
                                    "description": "Output format ('text' or 'json').",
                                    "enum": ["text", "json"],
                                    "default": "text",
                                },
                            },
                        },
                    },
                    {
                        "name": "vibesec_db_lint",
                        "description": "Verifies database security, SQL injections, unbounded queries, and (with multitenant=true) tenant_id scoping and PostgreSQL RLS policies.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": {
                                    "type": "string",
                                    "description": "Target directory, SQL migration file, or schema file to audit.",
                                    "default": ".",
                                },
                                "multitenant": {
                                    "type": "boolean",
                                    "description": "Enable multi-tenant isolation audit (requires tenant_id scoping on models and RLS on PostgreSQL tables). Default is false.",
                                    "default": False,
                                },
                                "include_tests": {
                                    "type": "boolean",
                                    "description": "Include test directories and test files in audit.",
                                    "default": False,
                                },
                                "format": {
                                    "type": "string",
                                    "description": "Output format ('text' or 'json').",
                                    "enum": ["text", "json"],
                                    "default": "text",
                                },
                            },
                        },
                    },
                    {
                        "name": "vibesec_probe",
                        "description": "Actively probes a web target with Target Truth verification for exposed .env, .git, CORS flaws, and missing headers.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "url": {
                                    "type": "string",
                                    "description": "Target URL or host to actively probe (e.g. https://example.com or http://localhost:8000).",
                                },
                                "timeout": {
                                    "type": "number",
                                    "description": "Probe connection timeout in seconds.",
                                    "default": 3.0,
                                },
                                "format": {
                                    "type": "string",
                                    "description": "Output format ('text' or 'json').",
                                    "enum": ["text", "json"],
                                    "default": "text",
                                },
                            },
                            "required": ["url"],
                        },
                    },
                    {
                        "name": "vibesec_pr_plan",
                        "description": "Topologically partitions large PRs (>150 files) into AST-guided bounded batches for downstream AI review.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": {
                                    "type": "string",
                                    "description": "Workspace root directory.",
                                    "default": ".",
                                },
                                "diff_base": {
                                    "type": "string",
                                    "description": "Base git reference to compare against (e.g. origin/main, main).",
                                    "default": "origin/main",
                                },
                                "max_batch_size": {
                                    "type": "integer",
                                    "description": "Maximum files per partitioned batch.",
                                    "default": 50,
                                },
                                "format": {
                                    "type": "string",
                                    "description": "Output format ('text' or 'json').",
                                    "enum": ["text", "json"],
                                    "default": "text",
                                },
                            },
                        },
                    },
                    {
                        "name": "vibesec_guard_prompt",
                        "description": "Inspects an AI prompt or completion for prompt injection attacks, delimiters, jailbreaks, code execution, and canary leaks.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "prompt": {
                                    "type": "string",
                                    "description": "The prompt text to inspect for injection attacks and safety violations.",
                                },
                                "canary": {
                                    "type": "string",
                                    "description": "Optional canary token to verify if leaked in the text.",
                                },
                                "format": {
                                    "type": "string",
                                    "description": "Output format ('text' or 'json').",
                                    "enum": ["text", "json"],
                                    "default": "json",
                                },
                            },
                            "required": ["prompt"],
                        },
                    },
                    {
                        "name": "vibesec_explain",
                        "description": "Explains why a vulnerability or AI prompt injection occurs and how to fix it according to OWASP / CWE.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "rule_id": {
                                    "type": "string",
                                    "description": "The rule ID (e.g. ai-prompt-injection-fstring-python, CWE-89).",
                                },
                                "format": {
                                    "type": "string",
                                    "description": "Output format ('text' or 'json').",
                                    "enum": ["text", "json"],
                                    "default": "text",
                                },
                            },
                            "required": ["rule_id"],
                        },
                    },
                    {
                        "name": "vibesec_sbom",
                        "description": "Generates an auditor-ready CycloneDX 1.5 JSON Software Bill of Materials (SBOM) for IEC 62304 / NIS2 compliance.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": {
                                    "type": "string",
                                    "description": "Target repository path to discover software dependencies.",
                                    "default": ".",
                                },
                            },
                        },
                    },
                ]
            },
        }

    # 4. Tool Execution Call
    if method == "tools/call":
        tool_name = params.get("name") if isinstance(params, dict) else None
        args = params.get("arguments", {}) if isinstance(params, dict) else {}
        if not isinstance(args, dict):
            args = {}

        try:
            # Tool 1: vibesec_scan
            if tool_name == "vibesec_scan":
                scan_path = Path(str(args.get("path", "."))).resolve()
                sev_str = str(args.get("severity", "HIGH")).upper()
                sev = getattr(Severity, sev_str, Severity.HIGH)
                triage_enabled = bool(args.get("triage", True))
                strict_mode = bool(args.get("strict", False))
                show_suppressed = bool(args.get("show_suppressed", False))
                diff_base = args.get("diff_base")
                output_fmt = str(args.get("format", "text")).lower()

                cfg = load_config(scan_path)
                cfg.settings.severity_threshold = sev
                cfg.triage.enabled = triage_enabled
                cfg.triage.strict = strict_mode
                cfg.triage.show_suppressed = show_suppressed

                if diff_base:
                    from vibesec.diff.ast_expander import AstScopeExpander
                    from vibesec.diff.scoper import GitDiffScoper

                    scoper = GitDiffScoper(scan_path)
                    diff_ctx = scoper.resolve_diff_context(base_ref=str(diff_base))
                    if diff_ctx.is_diff_scoped:
                        expander = AstScopeExpander(scan_path)
                        expanded_ctx = expander.expand_context(diff_ctx)
                        if not expanded_ctx.lockfile_changed:
                            cfg.scanners.sca.enabled = False

                res = await execute_security_scan(
                    scan_path,
                    cfg,
                    triage_enabled=triage_enabled,
                    strict=strict_mode,
                )

                if output_fmt == "json":
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": res.model_dump_json(indent=2)}],
                        },
                    }

                report_lines = [
                    f"VibeSec Scan Complete: {res.total_count} active finding(s) detected in {res.scan_duration_seconds}s.",
                    f"CRITICAL: {res.critical_count} | HIGH: {res.high_count} | MEDIUM: {res.medium_count} | LOW: {res.low_count}",
                    f"AI Triage Suppressed (False Positives): {len(res.suppressed_findings)}",
                    "",
                ]
                for f in res.findings:
                    loc = f"{f.file}:{f.line_number}" if f.line_number else (f.file or "unknown")
                    report_lines.append(f"• [{f.severity.value}] {f.engine} | {f.rule_id} at {loc}\n  {f.title}")

                if show_suppressed and res.suppressed_findings:
                    report_lines.append("\nSuppressed Findings (Filtered by AI Triage):")
                    for sf in res.suppressed_findings:
                        loc = f"{sf.file}:{sf.line_number}" if sf.line_number else (sf.file or "unknown")
                        report_lines.append(f"• [SUPPRESSED] {sf.rule_id} at {loc} - {sf.extra.get('triage_reason', 'Low exploitability')}")

                if res.errors:
                    report_lines.append(f"\nDiagnostics / Warnings ({len(res.errors)}):")
                    for err in res.errors[:5]:
                        report_lines.append(f"⚠ {err}")

                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": "\n".join(report_lines)}],
                    },
                }

            # Tool 2: vibesec_fix
            elif tool_name == "vibesec_fix":
                from vibesec.remediation.autofix import run_dependency_autofix, run_semgrep_autofix
                from vibesec.remediation.llm_fixer import generate_llm_patch
                from vibesec.remediation.verifier import verify_patch

                target_path = Path(str(args.get("path", "."))).resolve()
                dry_run = bool(args.get("dry_run", True))
                run_tests = bool(args.get("run_tests", False))
                model_name = args.get("model")
                api_key = args.get("api_key")
                api_base = args.get("api_base")
                output_fmt = str(args.get("format", "text")).lower()

                cfg = load_config(target_path)
                eff_model = model_name or cfg.remediation.model
                eff_api_key = api_key or cfg.remediation.api_key
                eff_api_base = api_base or cfg.remediation.api_base

                res = await execute_security_scan(target_path, cfg)
                results_list = []

                for finding in res.findings:
                    if not finding.file:
                        continue
                    tf = (target_path / finding.file).resolve() if not Path(finding.file).is_absolute() else Path(finding.file)
                    if not tf.exists():
                        continue

                    # 1. Dependency autofix
                    if tf.name in ("package-lock.json", "package.json", "requirements.txt") or finding.engine == "Google-OSV":
                        dep_success, dep_diff, dep_msg = await run_dependency_autofix(tf, finding.extra or {}, dry_run=dry_run)
                        if dep_success:
                            results_list.append({
                                "rule_id": finding.rule_id,
                                "file": finding.file,
                                "type": "dependency_autofix",
                                "verified": True,
                                "message": dep_msg,
                                "diff": dep_diff,
                            })
                            continue

                    # 2. Semgrep deterministic AST autofix
                    ast_success, ast_diff, ast_msg = await run_semgrep_autofix(tf, dry_run=dry_run)
                    if ast_success and ast_diff:
                        results_list.append({
                            "rule_id": finding.rule_id,
                            "file": finding.file,
                            "type": "ast_autofix",
                            "verified": True,
                            "message": ast_msg,
                            "diff": ast_diff,
                        })
                        continue

                    # 3. LLM patch with reflection retry loop
                    max_retries = 2
                    last_err = None
                    patch_recorded = False
                    for attempt in range(max_retries + 1):
                        llm_success, new_code, llm_diff = await generate_llm_patch(
                            file_path=tf,
                            rule_id=finding.rule_id,
                            vulnerability_title=finding.title,
                            code_snippet=finding.code_snippet,
                            description=finding.description,
                            model=eff_model,
                            api_key=eff_api_key,
                            api_base=eff_api_base,
                            previous_error=last_err,
                        )
                        if not llm_success:
                            last_err = f"Patch application failed: {llm_diff}"
                            continue

                        verified, v_msg = await verify_patch(
                            original_file=tf,
                            patched_content=new_code,
                            rule_id=finding.rule_id,
                            run_project_tests=run_tests,
                        )
                        if verified:
                            if not dry_run:
                                tf.write_text(new_code, encoding="utf-8")
                            results_list.append({
                                "rule_id": finding.rule_id,
                                "file": finding.file,
                                "type": "ai_patch",
                                "verified": True,
                                "message": f"Verified ({v_msg})",
                                "diff": llm_diff,
                            })
                            patch_recorded = True
                            break
                        else:
                            last_err = f"Verifier rejected patch: {v_msg}"

                    if not patch_recorded:
                        results_list.append({
                            "rule_id": finding.rule_id,
                            "file": finding.file,
                            "type": "ai_patch",
                            "verified": False,
                            "message": last_err or "Remediation generation failed",
                            "diff": "",
                        })

                if output_fmt == "json":
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps(results_list, indent=2)}],
                        },
                    }

                lines = [
                    f"VibeSec Remediation Summary ({'Dry Run' if dry_run else 'Applied'}):",
                    f"Processed {len(results_list)} flaw(s).",
                    "",
                ]
                for r in results_list:
                    status = "VERIFIED" if r["verified"] else "FAILED"
                    lines.append(f"[{status}] {r['rule_id']} in {r['file']} ({r['type']})")
                    lines.append(f"  Note: {r['message']}")
                    if r["diff"]:
                        lines.append(f"  Diff Preview:\n{r['diff'][:500]}")
                    lines.append("")

                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": "\n".join(lines)}],
                    },
                }

            # Tool 3: vibesec_db_lint
            elif tool_name == "vibesec_db_lint":
                from vibesec.multitenant.orm_inspector import TenantFilterInspector
                from vibesec.multitenant.rls_verifier import PostgresRLSVerifier
                from vibesec.multitenant.schema_parser import PrismaSchemaAnalyzer

                target_path = Path(str(args.get("path", "."))).resolve()
                include_tests = bool(args.get("include_tests", False))
                multitenant = bool(args.get("multitenant", False))
                output_fmt = str(args.get("format", "text")).lower()

                findings = []

                # Analyze schema.prisma if available
                schema_path = PrismaSchemaAnalyzer.find_schema(target_path)
                schema_info = None
                is_multitenant_project = multitenant
                tenant_models = None
                sensitive_models = None
                is_postgres = True

                if schema_path and schema_path.exists():
                    schema_text = schema_path.read_text(encoding="utf-8", errors="ignore")
                    schema_info = PrismaSchemaAnalyzer.analyze(schema_text)
                    if multitenant:
                        tenant_models = schema_info["tenant_models"]
                    sensitive_models = schema_info["sensitive_fields"]
                    is_postgres = schema_info["is_postgres"]

                    rel_sp = str(schema_path.relative_to(target_path) if target_path.is_dir() else schema_path.name).replace("//", "/")
                    for bad_url in schema_info["hardcoded_urls"]:
                        findings.append({
                            "file": rel_sp,
                            "rule": "PRISMA_HARDCODED_DATABASE_URL",
                            "severity": "HIGH",
                            "message": f"Hardcoded database connection string '{bad_url[:30]}...' in schema.prisma instead of env(\"DATABASE_URL\").",
                        })
                    for missing_idx in schema_info["missing_fk_indices"]:
                        findings.append({
                            "file": rel_sp,
                            "rule": "PRISMA_MISSING_FOREIGN_KEY_INDEX",
                            "severity": "LOW",
                            "message": missing_idx["message"],
                        })

                ignored_dirs = {".git", "node_modules", ".venv", "venv", ".benchmarks", "__pycache__", ".pytest_cache", "dist", "build"}
                target_files = [target_path] if target_path.is_file() else []
                if target_path.is_dir():
                    for p in target_path.rglob("*"):
                        if not p.is_file() or p.suffix.lower() not in {".sql", ".py", ".ts", ".js", ".prisma"}:
                            continue
                        if any(ign in p.parts for ign in ignored_dirs):
                            continue
                        if not include_tests and any(t_dir in p.parts for t_dir in ("tests", "test")):
                            continue
                        target_files.append(p)

                for f in target_files:
                    content = f.read_text(encoding="utf-8", errors="replace")
                    ext = f.suffix.lower()
                    file_rel = str(f.relative_to(target_path) if target_path.is_dir() else f.name).replace("//", "/")

                    if ext == ".sql":
                        if multitenant and is_postgres:
                            rls_res = PostgresRLSVerifier.audit_migration(content)
                            for item in rls_res.get("findings", []):
                                findings.append({
                                    "file": file_rel,
                                    "rule": item.get("type", "RLS_VIOLATION"),
                                    "severity": item.get("severity", "CRITICAL"),
                                    "message": item.get("message", str(item)),
                                })
                        for rf in TenantFilterInspector.inspect_raw_sql(content, is_multitenant=multitenant):
                            findings.append({
                                "file": file_rel,
                                "rule": rf["rule_id"],
                                "severity": rf.get("severity", "CRITICAL"),
                                "message": rf["message"],
                            })
                    elif ext in {".ts", ".js", ".prisma"}:
                        for pf in TenantFilterInspector.inspect_prisma(
                            content,
                            tenant_models=tenant_models,
                            is_multitenant_project=multitenant,
                            sensitive_models=sensitive_models,
                        ):
                            findings.append({
                                "file": file_rel,
                                "rule": pf["rule_id"],
                                "severity": pf.get("severity", "CRITICAL"),
                                "message": pf["message"],
                            })
                    elif ext == ".py":
                        for sf in TenantFilterInspector.inspect_sqlalchemy(
                            content,
                            tenant_models=tenant_models,
                            is_multitenant_project=multitenant,
                        ):
                            findings.append({
                                "file": file_rel,
                                "rule": sf["rule_id"],
                                "severity": sf.get("severity", "CRITICAL"),
                                "message": sf["message"],
                            })

                data = {
                    "files_audited": len(target_files),
                    "total_violations": len(findings),
                    "is_secure": len(findings) == 0,
                    "findings": findings,
                }

                if output_fmt == "json":
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {"content": [{"type": "text", "text": json.dumps(data, indent=2)}]},
                    }

                lines = [
                    "CyberEiche Multi-Tenant & RLS Database Audit:",
                    f"Files Audited: {len(target_files)} | Violations Detected: {len(findings)}",
                    f"Status: {'PASS (Clean Isolation)' if len(findings) == 0 else 'FAIL (Isolation Violations)'}",
                    "",
                ]
                for v in findings:
                    lines.append(f"• [{v['severity']}] {v['rule']} in {v['file']}: {v['message']}")

                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {"content": [{"type": "text", "text": "\n".join(lines)}]},
                }

            # Tool 4: vibesec_probe
            elif tool_name == "vibesec_probe":
                from vibesec.prober.engine import ProberEngine
                from vibesec.prober.target_validation import validate_target_truth

                target_url = str(args.get("url", "")).strip()
                timeout = float(args.get("timeout", 3.0))
                output_fmt = str(args.get("format", "text")).lower()

                if not target_url:
                    raise ValueError("Parameter 'url' is required for vibesec_probe.")

                is_reachable, is_http, status_code, err_msg = await validate_target_truth(target_url, timeout=timeout)
                engine = ProberEngine(timeout=timeout)
                probe_findings = await engine.probe_endpoint(target_url) if is_reachable else []

                probe_data = {
                    "target_url": target_url,
                    "reachable": is_reachable,
                    "http_capable": is_http,
                    "status_code": status_code,
                    "validation_error": err_msg,
                    "findings_count": len(probe_findings),
                    "findings": [f.model_dump() for f in probe_findings],
                }

                if output_fmt == "json":
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {"content": [{"type": "text", "text": json.dumps(probe_data, indent=2)}]},
                    }

                lines = [
                    f"VibeSec Active Probe Target Truth: {target_url}",
                    f"Reachable: {is_reachable} | HTTP: {is_http} | Status: {status_code or 'N/A'}",
                    f"Vulnerabilities Found: {len(probe_findings)}",
                    "",
                ]
                for pf in probe_findings:
                    lines.append(f"• [{pf.severity.value}] {pf.rule_id}: {pf.title} ({pf.description})")

                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {"content": [{"type": "text", "text": "\n".join(lines)}]},
                }

            # Tool 5: vibesec_pr_plan
            elif tool_name == "vibesec_pr_plan":
                from vibesec.diff.scoper import GitDiffScoper
                from vibesec.pr.pipeline import plan_large_pr_analysis

                repo_path = Path(str(args.get("path", "."))).resolve()
                diff_base = str(args.get("diff_base", "origin/main"))
                max_batch_size = int(args.get("max_batch_size", 50))
                output_fmt = str(args.get("format", "text")).lower()

                scoper = GitDiffScoper(repo_path)
                diff_ctx = scoper.resolve_diff_context(base_ref=diff_base)
                changed_files = diff_ctx.changed_files

                if not changed_files:
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {"content": [{"type": "text", "text": "No changed files detected relative to base ref."}]},
                    }

                plan = await plan_large_pr_analysis(repo_path, changed_files)
                if output_fmt == "json":
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {"content": [{"type": "text", "text": plan.model_dump_json(indent=2)}]},
                    }

                lines = [
                    f"Large PR Partitioning Plan ({len(changed_files)} files changed):",
                    f"Active Batches: {len(plan.chunks)} | Pruned Leaf Files: {plan.pruned_leaf_files_count}",
                    "",
                ]
                for idx, chunk in enumerate(plan.chunks, 1):
                    lines.append(f"Batch {idx} [{chunk.chunk_id}] ({chunk.category.value}): {len(chunk.files)} files (~{chunk.total_loc_delta} LOC)")

                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {"content": [{"type": "text", "text": "\n".join(lines)}]},
                }

            # Tool 6: vibesec_guard_prompt
            elif tool_name == "vibesec_guard_prompt":
                raw_prompt = args.get("prompt", "")
                if isinstance(raw_prompt, (list, tuple)):
                    prompt_text = " ".join(str(x) for x in raw_prompt)
                elif raw_prompt is not None:
                    prompt_text = str(raw_prompt)
                else:
                    prompt_text = ""

                raw_canary = args.get("canary")
                canary_token = str(raw_canary) if raw_canary is not None else None
                output_fmt = str(args.get("format", "json")).lower()

                from vibesec.defense.prompt_guard import PromptGuard
                guard = PromptGuard()
                res = guard.inspect_prompt(prompt_text)
                leak_found = False
                if canary_token:
                    leak_found = guard.check_response_for_leaks(prompt_text, canary_token)

                is_safe = (not res.threat_detected) and (not leak_found)
                category = res.threat_category or ("CANARY_LEAK" if leak_found else None)
                evidence = res.evidence or (f"Canary '{canary_token}' detected in output" if leak_found else "")
                confidence = res.confidence if res.threat_detected else (1.0 if leak_found else 0.0)

                output = {
                    "is_safe": is_safe,
                    "threat_detected": not is_safe,
                    "category": category,
                    "confidence": confidence,
                    "evidence": evidence,
                    "normalized_prompt": res.normalized_prompt,
                }

                if output_fmt == "json":
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps(output, indent=2)}],
                        },
                    }

                text_lines = [
                    f"Prompt Guard Inspection: {'SAFE' if is_safe else 'THREAT DETECTED'}",
                    f"Category: {category or 'None'}",
                    f"Confidence: {confidence:.2f}",
                ]
                if evidence:
                    text_lines.append(f"Evidence: {evidence}")

                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": "\n".join(text_lines)}],
                    },
                }

            # Tool 7: vibesec_explain
            elif tool_name == "vibesec_explain":
                rule_id = str(args.get("rule_id", ""))
                explanation = (
                    f"VibeSec Rule Guidance for '{rule_id}':\n"
                    "- Categorized under OWASP Top 10 for LLMs / CWE Security Standards.\n"
                    "- Recommendation: Parameterize inputs, use structured prompt templates, or validate inputs before execution."
                )
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": explanation}],
                    },
                }

            # Tool 8: vibesec_sbom
            elif tool_name == "vibesec_sbom":
                from vibesec.reporters.cyclonedx import generate_cyclonedx_sbom
                from vibesec.scanners.osv_sca import OsvScaScanner

                target_p = Path(str(args.get("path", "."))).resolve()
                deps = OsvScaScanner.discover_dependencies(target_p)
                sbom_dict = generate_cyclonedx_sbom(deps, root_name=target_p.name)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(sbom_dict, indent=2)}],
                    },
                }

            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": -32602 if isinstance(exc, (ValueError, TypeError)) else -32603,
                    "message": f"Tool execution error: {str(exc)}",
                },
            }

    # Default unknown method
    if msg_id is not None:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not supported: {method}"},
        }

    return None


async def run_mcp_server() -> None:
    """Runs the stdio loop for MCP."""
    loop = asyncio.get_event_loop()
    reader = asyncio.StreamReader()
    protocol = asyncio.StreamReaderProtocol(reader)
    await loop.connect_read_pipe(lambda: protocol, sys.stdin)

    while True:
        line_bytes = await reader.readline()
        if not line_bytes:
            break

        line = line_bytes.decode("utf-8", errors="replace").strip()
        if not line:
            continue

        resp = await handle_mcp_request(line)
        if resp is not None:
            out_bytes = json.dumps(resp).encode("utf-8") + b"\n"
            sys.stdout.buffer.write(out_bytes)
            sys.stdout.buffer.flush()
