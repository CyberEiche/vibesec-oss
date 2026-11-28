"""
VibeSec Command-Line Interface.
Built with Typer and Rich for high-performance security auditing and AI guardrail enforcement.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel

from vibesec import __version__
from vibesec.config import load_config
from vibesec.models import Severity
from vibesec.reporters.console import render_console_report
from vibesec.reporters.github_actions import emit_github_annotations, write_github_step_summary
from vibesec.reporters.sarif import write_sarif_file
from vibesec.scanners.orchestrator import execute_security_scan

app = typer.Typer(
    name="vibesec",
    help="Autonomous AI & Application Security Platform (SAST, Secrets, Polyglot SCA, & Verified Remediation)",
    no_args_is_help=True,
    add_completion=True,
)
console = Console()


@app.command(name="version", help="Print VibeSec version and engine information.")
def version_command() -> None:
    console.print(f"[bold cyan]CyberEiche VibeSec[/bold cyan] version [bold white]{__version__}[/bold white]")
    console.print(f"[dim]CyberEiche VibeSec v{__version__} — Autonomous AI Security & Guardrails • https://cybereiche.de[/dim]")


@app.command(name="scan", help="Run a security and AI guardrail audit on target directory.")
def scan_command(
    path: Path = typer.Argument(
        Path("."),
        help="Target directory or repository path to scan",
        exists=True,
        file_okay=False,
        dir_okay=True,
        resolve_path=True,
    ),
    severity: Severity = typer.Option(
        Severity.HIGH,
        "--severity", "-s",
        help="Minimum severity threshold to trigger failure exit code (LOW | MEDIUM | HIGH | CRITICAL)",
    ),
    config_file: Optional[Path] = typer.Option(
        None,
        "--config", "-c",
        help="Path to custom .vibesec.yaml configuration file",
        exists=True,
        file_okay=True,
        dir_okay=False,
    ),
    sarif: Optional[Path] = typer.Option(
        None,
        "--sarif",
        help="Path to write OASIS SARIF v2.1.0 output (e.g. vibesec-results.sarif)",
    ),
    no_sast: bool = typer.Option(
        False,
        "--no-sast",
        help="Disable Semgrep SAST & AI code rules",
    ),
    no_secrets: bool = typer.Option(
        False,
        "--no-secrets",
        help="Disable credential and secret scanning",
    ),
    no_sca: bool = typer.Option(
        False,
        "--no-sca",
        help="Disable Google OSV polyglot dependency scanning",
    ),
    no_ast: bool = typer.Option(
        False,
        "--no-ast",
        help="Disable in-process Python AST security checks",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Output findings as raw JSON to stdout",
    ),
    triage: bool = typer.Option(
        True,
        "--triage/--no-triage",
        help="Enable local air-gapped ONNX AI triage noise reduction (default: enabled)",
    ),
    show_suppressed: bool = typer.Option(
        False,
        "--show-suppressed",
        help="Display AI-suppressed false-positive findings table in console output",
    ),
    strict: bool = typer.Option(
        False,
        "--strict",
        help="Strict fail-open audit mode: evaluate AI triage scores without suppressing any findings",
    ),
    diff_base: Optional[str] = typer.Option(
        None,
        "--diff-base",
        help="Git diff base reference (e.g. origin/main) for fast diff-scoped PR scanning",
    ),
) -> None:
    """Executes a multi-engine security audit on the specified path."""
    # 0. Check for diff-scoping
    if diff_base:
        from vibesec.diff.ast_expander import AstScopeExpander
        from vibesec.diff.scoper import GitDiffScoper

        scoper = GitDiffScoper(path)
        diff_ctx = scoper.resolve_diff_context(base_ref=diff_base)
        if diff_ctx.is_diff_scoped:
            expander = AstScopeExpander(path)
            expanded_ctx = expander.expand_context(diff_ctx)
            if not json_output:
                console.print(
                    f"[bold cyan]⚡ Fast-PR Diff-Scope Active:[/bold cyan] "
                    f"[white]{len(expanded_ctx.changed_files)} changed files[/white] "
                    f"([dim]{expanded_ctx.total_lines_changed} lines changed[/dim])"
                )
            if not expanded_ctx.lockfile_changed:
                no_sca = True
                if not json_output:
                    console.print("[dim]✓ Lockfiles unchanged: Google OSV SCA bypassed (0s overhead)[/dim]")
    # 1. Load configuration
    cfg = load_config(path, str(config_file) if config_file else None)

    # 2. Apply runtime CLI overrides
    if severity:
        cfg.settings.severity_threshold = severity
    if no_sast:
        cfg.scanners.sast.enabled = False
    if no_secrets:
        cfg.scanners.secrets.enabled = False
    if no_sca:
        cfg.scanners.sca.enabled = False
    if no_ast:
        cfg.no_ast = True
        cfg.scanners.ast.enabled = False

    # Apply triage options
    cfg.triage.enabled = triage
    cfg.triage.show_suppressed = show_suppressed
    cfg.triage.strict = strict

    # 3. Execute scan concurrently with live progress indicator
    if json_output:
        result = asyncio.run(execute_security_scan(
            path,
            cfg,
            triage_enabled=triage,
            strict=strict,
        ))
    else:
        with console.status(
            "[bold cyan]🔍 Initializing VibeSec security engines...[/bold cyan]",
            spinner="dots",
        ) as status:
            def update_progress(msg: str) -> None:
                status.update(f"[bold cyan]🔍 {msg}[/bold cyan]")

            result = asyncio.run(execute_security_scan(
                path,
                cfg,
                triage_enabled=triage,
                strict=strict,
                progress_callback=update_progress,
            ))

    # 4. Handle JSON output mode
    if json_output:
        print(result.model_dump_json(indent=2))
        if result.has_failures(cfg.settings.severity_threshold) and cfg.settings.fail_on_findings:
            raise typer.Exit(code=1)
        return

    # 5. Render Console Report
    render_console_report(
        result,
        cfg.settings.severity_threshold,
        show_suppressed=show_suppressed,
    )

    # 6. GitHub CI Reporters
    emit_github_annotations(result, cfg.settings.severity_threshold)
    write_github_step_summary(result, cfg.settings.severity_threshold)

    # 7. Write SARIF report if requested or configured
    sarif_target = sarif or cfg.reporters.sarif_output
    if sarif_target:
        try:
            write_sarif_file(result, sarif_target)
            console.print(f"[dim]Saved SARIF log to [underline]{sarif_target}[/underline][/dim]")
        except Exception as exc:
            console.print(f"[yellow]Warning: Failed to write SARIF output: {exc}[/yellow]")

    # 8. Check exit code condition
    if result.has_failures(cfg.settings.severity_threshold) and cfg.settings.fail_on_findings:
        raise typer.Exit(code=1)


@app.command(name="fix", help="Preview or apply autonomous code remediations for detected flaws.")
def fix_command(
    path: Path = typer.Argument(
        Path("."),
        help="Target directory or file to remediate",
        exists=True,
    ),
    dry_run: bool = typer.Option(
        True,
        "--dry-run/--apply",
        help="Preview unified diff without modifying files on disk",
    ),
    run_tests: bool = typer.Option(
        False,
        "--run-tests",
        help="Run local test suite (pytest/npm test) to ensure zero regression before applying patch",
    ),
    model: Optional[str] = typer.Option(
        None,
        "--model", "-m",
        help="LLM model identifier (e.g. deepseek/deepseek-chat, gpt-4o, claude-3-5-sonnet-20241022, ollama/llama3)",
    ),
    api_key: Optional[str] = typer.Option(
        None,
        "--api-key", "-k",
        help="API key for selected LLM (or set via .env / VIBESEC_LLM_API_KEY / DEEPSEEK_API_KEY)",
    ),
    api_base: Optional[str] = typer.Option(
        None,
        "--api-base",
        help="Custom LLM API base URL (e.g. https://api.deepseek.com or http://localhost:11434/v1)",
    ),
) -> None:
    """Discovers vulnerabilities and applies syntax-verified code patches."""
    from vibesec.remediation.autofix import run_dependency_autofix, run_semgrep_autofix
    from vibesec.remediation.llm_fixer import generate_llm_patch
    from vibesec.remediation.verifier import verify_patch

    cfg = load_config(path)
    eff_model = model or cfg.remediation.model
    eff_api_key = api_key or cfg.remediation.api_key
    eff_api_base = api_base or cfg.remediation.api_base

    console.print(Panel(
        f"[bold cyan]VibeSec Autonomous Remediation[/bold cyan]\n"
        f"Target: {path.resolve()}  •  Mode: {'Dry Run (Preview Only)' if dry_run else 'In-Place Apply'}"
        + (f"  •  Model: {eff_model}" if eff_model else ""),
        border_style="cyan"
    ))
    res = asyncio.run(execute_security_scan(path, cfg))

    if not res.findings:
        console.print("[bold green]✔ Zero vulnerabilities detected! No remediation required.[/bold green]\n")
        return

    console.print(f"Found [bold]{res.total_count}[/bold] finding(s). Synthesizing verified patches...\n")

    patches_applied = 0
    for finding in res.findings:
        if not finding.file:
            continue

        target_file = (path / finding.file).resolve() if not Path(finding.file).is_absolute() else Path(finding.file)
        if not target_file.exists():
            continue

        console.print(f"Addressing: [bold yellow]{finding.rule_id}[/bold yellow] in [underline]{finding.file}[/underline]...")

        # 1. Check for dependency SCA / manifest fixes (deterministic, no LLM required)
        if target_file.name in ("package-lock.json", "package.json", "requirements.txt") or finding.engine == "Google-OSV":
            dep_success, dep_diff, dep_msg = asyncio.run(run_dependency_autofix(target_file, finding.extra or {}, dry_run=dry_run))
            if dep_success:
                if dep_diff:
                    console.print("[bold green]✔ Deterministic Dependency Patch found:[/bold green]")
                    console.print(f"[dim]{dep_diff}[/dim]\n")
                    patches_applied += 1
                else:
                    console.print(f"[cyan]ℹ {dep_msg}[/cyan]\n")
                continue

        # 2. Try deterministic AST fix first
        success, diff_text, msg = asyncio.run(run_semgrep_autofix(target_file, dry_run=dry_run))
        if success and diff_text:
            console.print("[bold green]✔ Deterministic AST Patch found:[/bold green]")
            console.print(f"[dim]{diff_text}[/dim]\n")
            patches_applied += 1
            continue

        # 3. Fall back to LiteLLM patch generator with self-correcting retry loop
        max_retries = 2
        current_error = None
        for attempt in range(max_retries + 1):
            llm_success, new_code, llm_diff = asyncio.run(
                generate_llm_patch(
                    file_path=target_file,
                    rule_id=finding.rule_id,
                    vulnerability_title=finding.title,
                    code_snippet=finding.code_snippet,
                    description=finding.description,
                    model=eff_model,
                    api_key=eff_api_key,
                    api_base=eff_api_base,
                    previous_error=current_error,
                )
            )

            if not llm_success:
                current_error = f"Patch application failed: {llm_diff}"
                if attempt < max_retries:
                    console.print(f"[dim]  Attempt {attempt + 1} failed ({llm_diff[:80]}). Retrying with reflection...[/dim]")
                    continue
                console.print(f"[dim]Could not generate automated patch: {llm_diff}[/dim]\n")
                break

            # Verify the patch before outputting or applying
            verified, v_msg = asyncio.run(
                verify_patch(
                    original_file=target_file,
                    patched_content=new_code,
                    rule_id=finding.rule_id,
                    run_project_tests=run_tests,
                )
            )

            if verified:
                console.print(f"[bold green]✔ AI Patch Verified ({v_msg}):[/bold green]")
                console.print(f"[dim]{llm_diff}[/dim]\n")
                if not dry_run:
                    target_file.write_text(new_code, encoding="utf-8")
                    console.print(f"[bold green]Applied patch to {target_file.name}[/bold green]\n")
                patches_applied += 1
                break
            else:
                current_error = f"Verifier rejected patch: {v_msg}"
                if attempt < max_retries:
                    console.print(f"[yellow]⚠ Attempt {attempt + 1} rejected by verifier: {v_msg[:100]}. Retrying with reflection...[/yellow]")
                    continue
                console.print(f"[yellow]⚠ Patch rejected by verifier: {v_msg}[/yellow]\n")
                break

    console.print(f"[bold]Remediation complete:[/bold] {patches_applied} patch(es) ready.")


@app.command(name="probe", help="Actively probe a web target with Target Truth verification.")
def probe_command(
    url: str = typer.Argument(
        ...,
        help="Target URL or host to probe (e.g. https://example.com or http://localhost:8000)",
    ),
    timeout: float = typer.Option(
        3.0,
        "--timeout", "-t",
        help="Probe connection timeout in seconds",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Output findings and target validation state as JSON",
    ),
) -> None:
    """Actively probes target URL after validating network reachability and protocol capability."""
    from vibesec.prober.engine import ProberEngine
    from vibesec.prober.target_validation import (
        TargetValidationState,
        apply_target_truth,
        validate_target_truth,
    )
    from vibesec.reporters.console import SEVERITY_STYLES
    from rich.table import Table
    from rich.text import Text

    # 1. Target Validation
    validation = validate_target_truth(url, timeout=timeout)

    # 2. Run Prober if not unreachable
    if validation.state != TargetValidationState.UNREACHABLE_TARGET:
        engine = ProberEngine(timeout=timeout)
        raw_findings = asyncio.run(engine.probe_endpoint(url))
        findings = apply_target_truth(raw_findings, validation)
    else:
        findings = apply_target_truth([], validation)

    # 3. JSON Output
    if json_output:
        out = {
            "target": url,
            "validation": {
                "state": validation.state.value,
                "host": validation.host,
                "port": validation.port,
                "ip_addresses": validation.ip_addresses,
                "response_time_ms": validation.response_time_ms,
                "error_message": validation.error_message,
            },
            "findings": [f.model_dump() for f in findings],
        }
        print(json.dumps(out, indent=2))
        if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in findings):
            raise typer.Exit(code=1)
        return

    # 4. Rich Terminal Output
    state_color = {
        TargetValidationState.VERIFIED_TARGET: "bold green",
        TargetValidationState.PARTIAL_TARGET: "bold yellow",
        TargetValidationState.UNREACHABLE_TARGET: "bold red",
    }.get(validation.state, "white")

    val_text = Text()
    val_text.append("Target Validation Truth: ", style="bold white")
    val_text.append(validation.state.value, style=state_color)
    val_text.append(f"\nHost: {validation.host}:{validation.port}  •  IPs: {', '.join(validation.ip_addresses) or 'None'}", style="dim")
    if validation.response_time_ms > 0:
        val_text.append(f"  •  Latency: {validation.response_time_ms:.1f}ms", style="dim")
    if validation.error_message:
        val_text.append(f"\nNote: {validation.error_message}", style="yellow")

    console.print()
    console.print(Panel(val_text, title="CyberEiche VibeSec Prober", border_style="cyan"))

    if not findings:
        console.print("[bold green]✔ Target clean! Zero security probe vulnerabilities detected.[/bold green]\n")
        return

    table = Table(title="Detected Prober Findings", show_header=True, header_style="bold magenta", expand=True)
    table.add_column("Severity", justify="center", width=11)
    table.add_column("Rule ID", style="bold", width=26)
    table.add_column("Location", style="dim", width=16)
    table.add_column("Summary", overflow="fold")

    for f in findings:
        sev_style = SEVERITY_STYLES.get(f.severity, "white")
        table.add_row(
            Text(f.severity.value, style=sev_style),
            f.rule_id,
            f.file or "/",
            f.title + (f"\n[dim]{f.description}[/dim]" if f.description else ""),
        )

    console.print(table)
    console.print()

    if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in findings):
        console.print("[bold red]✖ Probe failed:[/bold red] High or Critical vulnerabilities detected.\n")
        raise typer.Exit(code=1)
    else:
        console.print("[bold green]✔ Probe completed successfully.[/bold green]\n")


@app.command(name="guard", help="Inspect a prompt or response for AI prompt injection and canary leaks.")
def guard_command(
    prompt: str = typer.Argument(
        ...,
        help="Prompt text to inspect for adversarial injections or leaks",
    ),
    canary: Optional[str] = typer.Option(
        None,
        "--canary",
        help="Canary token to check for in the prompt/response",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Output result as JSON to stdout",
    ),
) -> None:
    """Evaluates prompt against sub-millisecond AI guardrail filters and canary oracles."""
    from vibesec.defense.prompt_guard import PromptGuard

    guard = PromptGuard()
    res = guard.inspect_prompt(prompt)
    leak_detected = False
    if canary:
        leak_detected = guard.check_response_for_leaks(prompt, canary)

    threat_detected = res.threat_detected or leak_detected
    category = res.threat_category or ("CANARY_LEAK" if leak_detected else None)
    confidence = res.confidence if res.threat_detected else (1.0 if leak_detected else 0.0)
    evidence = res.evidence or (f"Canary token '{canary}' detected in text" if leak_detected else "")

    if json_output:
        payload = {
            "prompt": prompt,
            "threat_detected": threat_detected,
            "is_safe": not threat_detected,
            "category": category,
            "confidence": confidence,
            "evidence": evidence,
            "canary_leak": leak_detected if canary else None,
            "normalized_prompt": res.normalized_prompt,
        }
        print(json.dumps(payload, indent=2))
        if threat_detected:
            raise typer.Exit(code=1)
        return

    if threat_detected:
        console.print(
            Panel(
                f"[bold red]BLOCKED: AI Threat Detected[/bold red]\n\n"
                f"Category:   [bold yellow]{category}[/bold yellow]\n"
                f"Confidence: [bold cyan]{confidence * 100:.1f}%[/bold cyan]\n"
                f"Evidence:   [dim]{evidence}[/dim]",
                title="CyberEiche VibeSec AI Guardrail",
                border_style="red",
            )
        )
        raise typer.Exit(code=1)
    else:
        console.print(
            Panel(
                "[bold green]PASS: Prompt is Safe[/bold green]\n\n"
                "No prompt injection, jailbreak delimiters, or canary leaks detected.",
                title="CyberEiche VibeSec AI Guardrail",
                border_style="green",
            )
        )


@app.command(name="mcp", help="Start the VibeSec Model Context Protocol (MCP) server for Cursor / Claude Code.")
def mcp_command() -> None:
    from vibesec.mcp.server import run_mcp_server
    try:
        asyncio.run(run_mcp_server())
    except KeyboardInterrupt:
        pass


@app.command(name="db-lint", help="Verify database queries, SQL injections, unbounded scans, and (with --multitenant) tenant isolation & RLS policies.")
def db_lint_command(
    path: Path = typer.Argument(
        Path("."),
        help="Target directory, SQL migration, or schema file to audit",
        exists=True,
        resolve_path=True,
    ),
    multitenant: bool = typer.Option(
        False,
        "--multitenant",
        help="Enable multi-tenant isolation audit (requires tenant_id scoping on models and PostgreSQL RLS policies)",
    ),
    include_tests: bool = typer.Option(
        False,
        "--include-tests",
        help="Include test directories and test files in audit",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Output findings as raw JSON",
    ),
    fail_on_critical: bool = typer.Option(
        True,
        "--fail/--no-fail",
        help="Exit with non-zero code if critical database or multi-tenant violations are found",
    ),
) -> None:
    """Audits database migrations, Prisma, SQLAlchemy, and raw SQL queries for security and optional tenant isolation."""
    from vibesec.multitenant.orm_inspector import TenantFilterInspector
    from vibesec.multitenant.rls_verifier import PostgresRLSVerifier
    from vibesec.multitenant.schema_parser import PrismaSchemaAnalyzer

    findings = []
    files_audited = 0

    # 1. Discover and analyze schema.prisma if available
    schema_path = PrismaSchemaAnalyzer.find_schema(path)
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

        rel_schema_path = str(schema_path.relative_to(path) if path.is_dir() else schema_path.name).replace("//", "/")
        for bad_url in schema_info["hardcoded_urls"]:
            findings.append({
                "file": rel_schema_path,
                "rule": "PRISMA_HARDCODED_DATABASE_URL",
                "severity": "HIGH",
                "message": f"Hardcoded database connection string '{bad_url[:30]}...' in schema.prisma instead of env(\"DATABASE_URL\").",
            })

        for missing_idx in schema_info["missing_fk_indices"]:
            findings.append({
                "file": rel_schema_path,
                "rule": "PRISMA_MISSING_FOREIGN_KEY_INDEX",
                "severity": "LOW",
                "message": missing_idx["message"],
            })

    ignored_dirs = {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        ".benchmarks",
        "__pycache__",
        ".pytest_cache",
        "dist",
        "build",
    }

    if path.is_file():
        target_files = [path]
    else:
        target_files = []
        for p in path.rglob("*"):
            if not p.is_file() or p.suffix.lower() not in {".sql", ".py", ".ts", ".js", ".prisma"}:
                continue
            parts = p.parts
            if any(ign in parts for ign in ignored_dirs):
                continue
            if not include_tests and any(t_dir in parts for t_dir in ("tests", "test")):
                continue
            target_files.append(p)

    for f in target_files:
        files_audited += 1
        content = f.read_text(encoding="utf-8", errors="replace")
        ext = f.suffix.lower()
        file_rel = str(f.relative_to(path) if path.is_dir() else f.name).replace("//", "/")

        if ext == ".sql":
            # Only audit PostgreSQL RLS if explicitly opting into multi-tenant mode
            if multitenant and is_postgres:
                rls_res = PostgresRLSVerifier.audit_migration(content)
                for item in rls_res.get("findings", []):
                    findings.append({
                        "file": file_rel,
                        "rule": item.get("type", "RLS_VIOLATION"),
                        "severity": item.get("severity", "CRITICAL"),
                        "message": item.get("message", str(item)),
                    })
            raw_findings = TenantFilterInspector.inspect_raw_sql(
                content,
                is_multitenant=multitenant,
            )
            for rf in raw_findings:
                findings.append({
                    "file": file_rel,
                    "rule": rf["rule_id"],
                    "severity": rf.get("severity", "CRITICAL"),
                    "message": rf["message"],
                })

        elif ext in {".ts", ".js", ".prisma"}:
            prisma_findings = TenantFilterInspector.inspect_prisma(
                content,
                tenant_models=tenant_models,
                is_multitenant_project=multitenant,
                sensitive_models=sensitive_models,
            )
            for pf in prisma_findings:
                findings.append({
                    "file": file_rel,
                    "rule": pf["rule_id"],
                    "severity": pf.get("severity", "CRITICAL"),
                    "message": pf["message"],
                })

        elif ext == ".py":
            sqla_findings = TenantFilterInspector.inspect_sqlalchemy(
                content,
                tenant_models=tenant_models,
                is_multitenant_project=multitenant,
            )
            for sf in sqla_findings:
                findings.append({
                    "file": file_rel,
                    "rule": sf["rule_id"],
                    "severity": sf.get("severity", "CRITICAL"),
                    "message": sf["message"],
                })

    has_critical = any(f.get("severity") == "CRITICAL" for f in findings)
    if json_output:
        print(json.dumps({
            "files_audited": files_audited,
            "total_violations": len(findings),
            "findings": findings,
            "is_secure": len(findings) == 0,
        }, indent=2))
        if has_critical and fail_on_critical:
            raise typer.Exit(code=1)
        return

    status_color = "red" if findings else "green"
    arch_label = "Multi-Tenant (Enforced)" if multitenant else "Standard DB (Single-Tenant / Multi-Tenant Opt-In Off)"
    provider_label = f"  •  Provider: {schema_info['provider'].upper()}" if schema_info else ""
    console.print(Panel(
        f"[bold cyan]CyberEiche Database Security Gate[/bold cyan]\n"
        f"Files Audited: [bold white]{files_audited}[/bold white] | "
        f"Mode: [bold]{arch_label}[/bold]{provider_label} | "
        f"Violations: [{status_color}]{len(findings)}[/{status_color}]",
        title="Database Security Audit",
        border_style=status_color,
    ))

    if findings:
        from rich.table import Table
        table = Table(title="Detected Database & Multi-Tenant Flaws")
        table.add_column("Severity", style="bold red")
        table.add_column("Rule", style="bold yellow")
        table.add_column("File", style="cyan")
        table.add_column("Violation Detail", style="white")

        for fnd in findings:
            table.add_row(
                escape(fnd["severity"]),
                escape(fnd["rule"]),
                escape(fnd["file"]),
                escape(fnd["message"]),
            )
        console.print(table)
        if has_critical and fail_on_critical:
            raise typer.Exit(code=1)
    else:
        console.print("[bold green]✓ PASS: All database queries, ORM calls, and migrations verified secure.[/bold green]")


@app.command(name="pr-plan", help="Topologically partition large PRs (>150 files) into bounded batches.")
def pr_plan_command(
    path: Path = typer.Argument(
        Path("."),
        help="Workspace root directory",
        exists=True,
        resolve_path=True,
    ),
    diff_base: str = typer.Option(
        "origin/main",
        "--diff-base",
        help="Base git reference to compare against (e.g. origin/main, main)",
    ),
    max_batch_size: int = typer.Option(
        50,
        "--max-batch-size",
        help="Maximum files per partitioned batch",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Output analysis plan as raw JSON",
    ),
) -> None:
    """Partitions files in large PRs into AST-guided bounded batches for downstream LLM review."""
    from vibesec.diff.scoper import GitDiffScoper
    from vibesec.pr.pipeline import plan_large_pr_analysis

    scoper = GitDiffScoper(path)
    diff_ctx = scoper.resolve_diff_context(base_ref=diff_base)
    changed_files = diff_ctx.changed_files

    if not changed_files:
        console.print("[dim]No files changed relative to base ref.[/dim]")
        return

    plan = asyncio.run(plan_large_pr_analysis(path, changed_files))

    if json_output:
        print(plan.model_dump_json(indent=2))
        return

    console.print(Panel(
        f"[bold cyan]Large PR Topological Partitioning Plan[/bold cyan]\n"
        f"Total Files in PR: [bold white]{plan.total_files_in_pr}[/bold white]\n"
        f"Pruned Leaf Files: [dim]{plan.pruned_leaf_files_count}[/dim]\n"
        f"Active Scan Batches: [bold green]{len(plan.chunks)}[/bold green] (Batch Limit: {max_batch_size})",
        title="CyberEiche Bounded PR Chunker",
        border_style="cyan",
    ))
    for chunk in plan.chunks:
        console.print(
            f"  • Batch {chunk.chunk_id} (Category: {chunk.category.value}, Rank: {chunk.priority_rank}): "
            f"[bold white]{len(chunk.files)} files[/bold white] (~{chunk.total_loc_delta} LOC)"
        )


@app.command(name="sbom", help="Generate an auditor-ready CycloneDX 1.5 JSON Software Bill of Materials (SBOM).")
def sbom_command(
    path: Path = typer.Argument(
        Path("."),
        help="Target directory or repository to inspect for software dependencies",
        exists=True,
        resolve_path=True,
    ),
    output: Optional[Path] = typer.Option(
        None,
        "--output", "-o",
        help="Destination path for the generated CycloneDX 1.5 JSON SBOM file (default: bom.json)",
    ),
    stdout: bool = typer.Option(
        False,
        "--stdout",
        help="Stream the generated CycloneDX JSON directly to stdout for shell pipelines",
    ),
) -> None:
    """Discovers repository dependencies and exports standard CycloneDX 1.5 JSON (IEC 62304 / NIS2)."""
    from vibesec.reporters.cyclonedx import export_cyclonedx_sbom_file, generate_cyclonedx_sbom
    from vibesec.scanners.osv_sca import OsvScaScanner

    target = path.resolve()
    deps = OsvScaScanner.discover_dependencies(target)

    if stdout:
        sbom_data = generate_cyclonedx_sbom(deps, root_name=target.name)
        print(json.dumps(sbom_data, indent=2))
        return

    sbom_data, out_file = export_cyclonedx_sbom_file(target, output)
    console.print(Panel(
        f"[bold green]✔ CycloneDX 1.5 SBOM Generated Successfully[/bold green]\n\n"
        f"Components Cataloged: [bold white]{len(sbom_data.get('components', []))}[/bold white]\n"
        f"Specification:        [bold cyan]CycloneDX v1.5 JSON[/bold cyan]\n"
        f"Compliance Standard:  [dim]IEC 62304:2006 (SOUP) & NIS2 Art. 21[/dim]\n"
        f"Artifact Location:    [underline]{out_file}[/underline]",
        title="Software Bill of Materials (SBOM)",
        border_style="green",
    ))


def main() -> None:
    app()


if __name__ == "__main__":
    main()
