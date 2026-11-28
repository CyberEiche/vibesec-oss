"""
VibeSec Orchestrator.
Runs all configured scanners concurrently, deduplicates findings, applies ignore rules,
executes local air-gapped AI noise reduction triage, and returns the consolidated SecurityScanResult.
"""

from __future__ import annotations

import asyncio
import fnmatch
import logging
import time
from pathlib import Path
from typing import Callable, List, Optional

from vibesec.config import AstConfig, TriageConfig, VibeSecConfig
from vibesec.fingerprint import compute_finding_fingerprint
from vibesec.models import RawFinding, SecurityScanResult
from vibesec.scanners.ast_checker import AstScanner
from vibesec.scanners.osv_sca import OsvScaScanner
from vibesec.scanners.sast import SastScanner
from vibesec.scanners.secrets import SecretScanner

logger = logging.getLogger(__name__)


def _is_path_ignored(file_path: str | None, ignore_patterns: List[str]) -> bool:
    if not file_path:
        return False
    clean_p = file_path.replace("\\", "/")
    for pat in ignore_patterns:
        if fnmatch.fnmatch(clean_p, pat) or fnmatch.fnmatch(Path(clean_p).name, pat):
            return True
    return False


async def execute_security_scan(
    target_dir: str | Path,
    config: VibeSecConfig,
    triage_enabled: Optional[bool] = None,
    strict: Optional[bool] = None,
    progress_callback: Optional[Callable[[str], None]] = None,
) -> SecurityScanResult:
    start_time = time.perf_counter()
    target = Path(target_dir).resolve()

    scanners_to_run = []
    if not config.no_ast and getattr(config.scanners, "ast", AstConfig()).enabled:
        scanners_to_run.append(AstScanner())
    if config.scanners.sast.enabled:
        scanners_to_run.append(SastScanner())
    if config.scanners.secrets.enabled:
        scanners_to_run.append(SecretScanner())
    if config.scanners.sca.enabled:
        scanners_to_run.append(OsvScaScanner())

    active_engines: set[str] = set()

    async def _run_scanner(scanner):
        active_engines.add(scanner.name)
        t0 = time.perf_counter()
        if progress_callback:
            progress_callback(f"Running {scanner.name} engine... ({len(active_engines)} engines active)")
        try:
            res = await scanner.scan(target, config)
            elapsed = time.perf_counter() - t0
            active_engines.discard(scanner.name)
            if progress_callback:
                progress_callback(f"✓ {scanner.name} completed in {elapsed:.1f}s")
            return res
        except Exception as exc:
            active_engines.discard(scanner.name)
            return exc

    async def _heartbeat_ticker():
        idx = 0
        dots = [".", "..", "...", "...."]
        try:
            while True:
                await asyncio.sleep(2.0)
                elapsed = time.perf_counter() - start_time
                if progress_callback and active_engines:
                    engine_list = ", ".join(sorted(active_engines))
                    dot = dots[idx % len(dots)]
                    idx += 1
                    progress_callback(f"Scanning ({engine_list}){dot} [dim]({elapsed:.0f}s elapsed)[/dim]")
        except asyncio.CancelledError:
            pass

    heartbeat_task = asyncio.create_task(_heartbeat_ticker())
    try:
        tasks = [_run_scanner(scanner) for scanner in scanners_to_run]
        results = await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        heartbeat_task.cancel()
        try:
            await heartbeat_task
        except asyncio.CancelledError:
            pass

    all_findings: List[RawFinding] = []
    all_errors: List[str] = []
    engines_run: List[str] = []

    for scanner, res in zip(scanners_to_run, results):
        engines_run.append(scanner.name)
        if isinstance(res, Exception):
            all_errors.append(f"{scanner.name} error: {res}")
            continue

        findings, errors = res
        all_errors.extend(errors)

        for f in findings:
            # 1. Compute deterministic fingerprint
            f.fingerprint = compute_finding_fingerprint(
                engine=f.engine,
                rule_id=f.rule_id,
                file_path=f.file,
                line_number=f.line_number,
                code_snippet=f.code_snippet,
            )

            # 2. Check ignores
            if _is_path_ignored(f.file, config.ignore.paths):
                continue
            if f.rule_id in config.ignore.rules:
                continue
            if f.fingerprint in config.ignore.fingerprints:
                continue

            all_findings.append(f)

    # 3. Deduplicate findings by fingerprint
    unique_findings: List[RawFinding] = []
    seen_fingerprints = set()
    for f in all_findings:
        if f.fingerprint and f.fingerprint in seen_fingerprints:
            continue
        if f.fingerprint:
            seen_fingerprints.add(f.fingerprint)
        unique_findings.append(f)

    # 4. Resolve effective triage configuration
    effective_triage = (
        triage_enabled
        if triage_enabled is not None
        else getattr(config, "triage", TriageConfig()).enabled
    )
    effective_strict = (
        strict
        if strict is not None
        else getattr(config, "triage", TriageConfig()).strict
    )

    active_findings: List[RawFinding] = []
    suppressed_findings: List[RawFinding] = []

    # 5. Local Air-Gapped AI Triage Oracle Hook
    if effective_triage and unique_findings:
        if progress_callback:
            progress_callback(f"Running on-device AI noise reduction ({len(unique_findings)} candidate signals)...")
        try:
            from vibesec.triage.oracle import LocalTriageOracle

            oracle = LocalTriageOracle(offline_mode=True)
            active_findings, suppressed_findings = oracle.evaluate_findings(
                findings=unique_findings,
                project_root=target,
                strict=effective_strict,
            )
            if progress_callback:
                progress_callback(f"✓ AI triage complete ({len(suppressed_findings)} false alarms filtered)")
        except Exception as exc:
            logger.warning("Local AI Triage evaluation skipped due to: %s", exc)
            all_errors.append(f"AI Triage skipped: {exc}")
            # Fail-open guarantee: all unique findings remain active
            active_findings = list(unique_findings)
            suppressed_findings = []
    else:
        active_findings = list(unique_findings)
        suppressed_findings = []

    # 6. Sort both active and suppressed findings by severity (CRITICAL first)
    active_findings.sort(key=lambda x: x.severity.rank, reverse=True)
    suppressed_findings.sort(key=lambda x: x.severity.rank, reverse=True)

    duration = time.perf_counter() - start_time
    return SecurityScanResult(
        target_dir=str(target),
        scan_duration_seconds=round(duration, 2),
        engines_run=engines_run,
        findings=active_findings,
        suppressed_findings=suppressed_findings,
        errors=all_errors,
    )
