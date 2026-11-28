"""
Rich Console Reporter for VibeSec.
Renders beautiful ANSI colored tables, progress indicators, scan summaries,
and AI noise reduction triage scorecards in the terminal.
"""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from vibesec.models import SecurityScanResult, Severity

console = Console()

SEVERITY_STYLES = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "bold orange3",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
    Severity.INFO: "dim white",
}


def render_console_report(
    result: SecurityScanResult,
    threshold: Severity,
    show_suppressed: bool = False,
) -> None:
    """Renders a complete, formatted audit summary to stdout."""
    console.print()

    # Header Panel
    status_text = Text()
    status_text.append("VibeSec ", style="bold white")
    status_text.append("Security & AI Guardrails Audit\n", style="bold cyan")
    status_text.append(
        f"Target: {result.target_dir}  •  Duration: {result.scan_duration_seconds}s  •  Engines: {', '.join(result.engines_run)}",
        style="dim",
    )
    console.print(Panel(status_text, border_style="cyan"))

    suppressed = getattr(result, "suppressed_findings", [])
    raw_total = len(result.findings) + len(suppressed)

    # Clean scan vs all-suppressed check
    if not result.findings:
        if suppressed:
            console.print(
                "[bold green]✔ Zero active vulnerabilities! All detected signals were triaged as false positives.[/bold green]\n"
            )
        else:
            console.print("[bold green]✔ Clean scan! Zero vulnerabilities or secrets detected.[/bold green]\n")
            return
    else:
        # Findings Table for Active Findings
        table = Table(
            title="Detected Vulnerabilities & Findings",
            show_header=True,
            header_style="bold magenta",
            expand=True,
        )
        table.add_column("Severity", justify="center", width=11)
        table.add_column("Engine", justify="center", width=12)
        table.add_column("Rule / CVE", style="bold", width=22)
        table.add_column("Location", style="dim", width=32)
        table.add_column("Summary", overflow="fold")

        for f in result.findings:
            sev_style = SEVERITY_STYLES.get(f.severity, "white")
            sev_label = Text(f.severity.value, style=sev_style)

            loc_str = f"{f.file or 'unknown'}"
            if f.line_number:
                loc_str += f":{f.line_number}"

            title_text = escape(f.title)
            if f.code_snippet:
                title_text += f"\n[dim italic]{escape(f.code_snippet[:80])}[/dim italic]"

            table.add_row(
                sev_label,
                escape(f.engine),
                escape(f.rule_id),
                escape(loc_str),
                title_text,
            )

        console.print(table)
        console.print()

    # Summary Scorecard Breakdown
    if suppressed:
        active_summary = (
            f"[bold]Active Findings:[/bold] {result.total_count} (Raw: {raw_total})  |  "
            f"[{SEVERITY_STYLES[Severity.CRITICAL]}]CRITICAL: {result.critical_count}[/]  |  "
            f"[{SEVERITY_STYLES[Severity.HIGH]}]HIGH: {result.high_count}[/]  |  "
            f"[{SEVERITY_STYLES[Severity.MEDIUM]}]MEDIUM: {result.medium_count}[/]  |  "
            f"[{SEVERITY_STYLES[Severity.LOW]}]LOW: {result.low_count}[/]"
        )
        console.print(active_summary)

        supp_crit = sum(1 for f in suppressed if f.severity == Severity.CRITICAL)
        supp_high = sum(1 for f in suppressed if f.severity == Severity.HIGH)
        supp_med = sum(1 for f in suppressed if f.severity == Severity.MEDIUM)
        supp_low = sum(1 for f in suppressed if f.severity == Severity.LOW)

        supp_breakdown = (
            f"[bold green]AI Triage Suppressed (FP):[/bold green] {len(suppressed)}  |  "
            f"[dim]CRITICAL: {supp_crit}  |  HIGH: {supp_high}  |  MEDIUM: {supp_med}  |  LOW: {supp_low}[/dim]"
        )
        console.print(supp_breakdown)
    else:
        summary_text = (
            f"[bold]Total Findings:[/bold] {result.total_count}  |  "
            f"[{SEVERITY_STYLES[Severity.CRITICAL]}]CRITICAL: {result.critical_count}[/]  |  "
            f"[{SEVERITY_STYLES[Severity.HIGH]}]HIGH: {result.high_count}[/]  |  "
            f"[{SEVERITY_STYLES[Severity.MEDIUM]}]MEDIUM: {result.medium_count}[/]  |  "
            f"[{SEVERITY_STYLES[Severity.LOW]}]LOW: {result.low_count}[/]"
        )
        console.print(summary_text)

    # Distinct Suppressed Findings Table (only when show_suppressed is True)
    if show_suppressed and suppressed:
        console.print()
        supp_table = Table(
            title="Suppressed Findings (AI Noise Reduction - False Positives)",
            show_header=True,
            header_style="bold green",
            expand=True,
        )
        supp_table.add_column("Severity", justify="center", width=11)
        supp_table.add_column("Engine", justify="center", width=12)
        supp_table.add_column("Rule / CVE", style="bold", width=22)
        supp_table.add_column("Location", style="dim", width=28)
        supp_table.add_column("P(Exploitable)", justify="center", width=14)
        supp_table.add_column("Suppression Reason / Justification", overflow="fold")

        for f in suppressed:
            sev_style = SEVERITY_STYLES.get(f.severity, "white")
            sev_label = Text(f.severity.value, style=sev_style)

            loc_str = f"{f.file or 'unknown'}"
            if f.line_number:
                loc_str += f":{f.line_number}"

            score_val = f.extra.get("triage_score")
            score_str = f"{score_val:.4f}" if isinstance(score_val, (int, float)) else "N/A"
            reason_str = str(f.extra.get("triage_reason") or "Below exploitability threshold")

            supp_table.add_row(
                sev_label,
                f.engine,
                f.rule_id,
                loc_str,
                f"[green]{score_str}[/green]",
                reason_str,
            )

        console.print(supp_table)

    # Scanner Tips & Diagnostics
    if result.errors:
        tips = [e for e in result.errors if "pip install semgrep" in e or "Install semgrep" in e]
        parse_errors = []
        network_advisories = []
        general_errors = []

        for e in result.errors:
            if e in tips:
                continue
            if e.startswith("SEMGREP_PARSE_ERROR|") or "parse error" in e.lower() or "syntax error" in e.lower():
                parse_errors.append(e)
            elif "403" in e or "osv api" in e.lower():
                network_advisories.append(e)
            else:
                general_errors.append(e)

        if tips:
            for tip in tips:
                console.print(Panel(f"[bold yellow]💡 Tip:[/bold yellow] {tip}", border_style="yellow"))

        if parse_errors:
            err_table = Table(box=None, show_header=True, header_style="bold yellow", expand=True)
            err_table.add_column("File & Location", style="bold cyan", width=42)
            err_table.add_column("Parser Diagnostic Details", style="dim white")

            for pe in parse_errors[:6]:
                if pe.startswith("SEMGREP_PARSE_ERROR|"):
                    parts = pe.split("|", 2)
                    loc = parts[1]
                    msg = parts[2] if len(parts) > 2 else "Syntax quirk"
                else:
                    loc = "File"
                    msg = pe
                err_table.add_row(escape(loc), escape(msg))

            if len(parse_errors) > 6:
                err_table.add_row("...", f"[dim]and {len(parse_errors) - 6} more files[/dim]")

            console.print()
            console.print(Panel(
                err_table,
                title=f"[bold yellow]⚠ Scanner Parser Warnings ({len(parse_errors)} files skipped or had syntax quirks)[/bold yellow]",
                border_style="yellow",
                subtitle="[dim]Tip: In React/Next.js JSX, escape raw '&' as '&amp;' or string literal '{\"&\"}' so AST parsers can inspect these files.[/dim]",
            ))

        if network_advisories:
            console.print()
            console.print(Panel(
                "[dim]Google OSV Cloud API is offline or restricted in this environment (HTTP 403).\n"
                "Local SAST, Secret, and AST checks completed successfully.[/dim]",
                title="[bold yellow]⚠ Dependency Advisory[/bold yellow]",
                border_style="dim yellow",
            ))

        if general_errors:
            for err in general_errors:
                console.print(f"[dim yellow]⚠ {err}[/dim yellow]")

    # Pass / Fail Verdict
    if result.has_failures(threshold):
        console.print(
            f"\n[bold red]✖ Scan failed:[/bold red] Findings meet or exceed threshold [bold]{threshold.value}[/bold].\n"
        )
    else:
        console.print(
            f"\n[bold green]✔ Scan passed:[/bold green] No findings meet threshold [bold]{threshold.value}[/bold].\n"
        )
