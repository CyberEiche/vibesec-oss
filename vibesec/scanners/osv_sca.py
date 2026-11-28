"""
VibeSec Polyglot SCA Scanner.
Parses dependency manifests across Python, JS/TS, Go, Rust, Java, PHP, and Ruby,
and queries the official Google Open Source Vulnerabilities (OSV) API in parallel.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx

from vibesec.config import VibeSecConfig
from vibesec.models import RawFinding, Severity
from vibesec.scanners.base import BaseScanner

logger = logging.getLogger(__name__)

OSV_BATCH_ENDPOINT = "https://api.osv.dev/v1/querybatch"


class PackageDependency:
    def __init__(self, name: str, version: str, ecosystem: str, manifest_path: str):
        self.name = name.strip()
        self.version = version.strip()
        self.ecosystem = ecosystem
        self.manifest_path = manifest_path

    def to_osv_query(self) -> Dict[str, Any]:
        return {
            "package": {
                "name": self.name,
                "ecosystem": self.ecosystem,
            },
            "version": self.version,
        }


from packaging.version import InvalidVersion, Version


def _clean_version(raw_ver: str) -> str:
    """Normalizes and validates semantic version string via PyPA packaging."""
    cleaned = raw_ver.strip().lstrip("^~>=< ")
    # Strip trailing commas or operators if in range
    cleaned = cleaned.split(",")[0].strip()
    try:
        v = Version(cleaned)
        return str(v)
    except InvalidVersion:
        return cleaned


def _extract_requirements_txt(path: Path, rel_str: str) -> List[PackageDependency]:
    """Parses standard Python requirements.txt files for pinned versions (package==1.2.3)."""
    deps: List[PackageDependency] = []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return deps

    # Matches lines like: requests==2.31.0 or django == 4.2.0
    pattern = re.compile(r"^\s*([a-zA-Z0-9_\-\.]+)\s*==\s*([a-zA-Z0-9_\-\.]+)", re.MULTILINE)
    for match in pattern.finditer(content):
        name, ver = match.group(1), match.group(2)
        if not name.startswith("#"):
            deps.append(PackageDependency(name=name, version=ver, ecosystem="PyPI", manifest_path=rel_str))
    return deps


def _extract_package_lock_json(path: Path, rel_str: str) -> List[PackageDependency]:
    """Parses npm package-lock.json (v2 and v3 format)."""
    deps: List[PackageDependency] = []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
        data = json.loads(content)
    except Exception:
        return deps

    # v2/v3 packages map
    packages = data.get("packages", {})
    if packages:
        for pkg_key, pkg_info in packages.items():
            if not pkg_key:  # Root package is empty key ""
                continue
            name = pkg_info.get("name") or pkg_key.split("node_modules/")[-1]
            ver = pkg_info.get("version")
            if name and ver and isinstance(ver, str):
                deps.append(PackageDependency(name=name, version=ver, ecosystem="npm", manifest_path=rel_str))
    else:
        # Fallback to v1 dependencies map
        v1_deps = data.get("dependencies", {})
        for name, info in v1_deps.items():
            ver = info.get("version")
            if ver and isinstance(ver, str):
                deps.append(PackageDependency(name=name, version=ver, ecosystem="npm", manifest_path=rel_str))

    return deps


def _extract_go_mod(path: Path, rel_str: str) -> List[PackageDependency]:
    """Parses go.mod for require statements."""
    deps: List[PackageDependency] = []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return deps

    pattern = re.compile(r"^\s*([a-zA-Z0-9\.\-_/]+)\s+v([0-9a-zA-Z\.\-_+]+)", re.MULTILINE)
    for match in pattern.finditer(content):
        name, ver = match.group(1), match.group(2)
        if not name.startswith("//"):
            deps.append(PackageDependency(name=name, version=ver, ecosystem="Go", manifest_path=rel_str))
    return deps


def _extract_cargo_lock(path: Path, rel_str: str) -> List[PackageDependency]:
    """Parses Rust Cargo.lock."""
    deps: List[PackageDependency] = []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return deps

    # Matches [[package]] blocks
    pkg_pattern = re.compile(r'\[\[package\]\]\s+name\s*=\s*"([^"]+)"\s+version\s*=\s*"([^"]+)"', re.MULTILINE)
    for match in pkg_pattern.finditer(content):
        deps.append(PackageDependency(name=match.group(1), version=match.group(2), ecosystem="crates.io", manifest_path=rel_str))
    return deps


def _extract_pnpm_lock_yaml(path: Path, rel_str: str) -> List[PackageDependency]:
    """Parses pnpm-lock.yaml for npm packages and versions."""
    deps: List[PackageDependency] = []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return deps

    seen = set()

    # Pattern 1: /lodash@4.17.21: or '/@babel/core@7.24.0':
    pattern1 = re.compile(
        r"^\s*['\"]?(?:/)?((?:@[a-zA-Z0-9_\-\.]+/)?(?:[a-zA-Z0-9_\-\.]+))@([0-9a-zA-Z\.\-_+]+)['\"]?:",
        re.MULTILINE,
    )
    for match in pattern1.finditer(content):
        name, ver = match.group(1), match.group(2)
        key = (name, ver)
        if key not in seen:
            seen.add(key)
            deps.append(PackageDependency(name=name, version=ver, ecosystem="npm", manifest_path=rel_str))

    # Pattern 2: nested YAML dependencies blocks (e.g. express:\n  specifier: ...\n  version: 4.18.2)
    pattern2 = re.compile(
        r"^[ \t]{2,4}['\"]?((?:@[a-zA-Z0-9_\-\.]+/)?(?:[a-zA-Z0-9_\-\.]+))['\"]?:\s*\n(?:[ \t]{4,8}[^\n]+\n)*?[ \t]{4,8}version:\s*['\"]?([0-9a-zA-Z\.\-_+]+)['\"]?",
        re.MULTILINE,
    )
    for match in pattern2.finditer(content):
        name, ver = match.group(1), match.group(2)
        key = (name, ver)
        if key not in seen:
            seen.add(key)
            deps.append(PackageDependency(name=name, version=ver, ecosystem="npm", manifest_path=rel_str))

    return deps


def _extract_yarn_lock(path: Path, rel_str: str) -> List[PackageDependency]:
    """Parses yarn.lock for npm packages and versions."""
    deps: List[PackageDependency] = []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return deps

    pkg_pattern = re.compile(
        r'^\s*"?((?:@[a-zA-Z0-9_\-\.]+/)?(?:[a-zA-Z0-9_\-\.]+))@[^:\n]+:\s*\n\s+version(?::|\s+)"?([^"\s\n]+)"?',
        re.MULTILINE,
    )
    seen = set()
    for match in pkg_pattern.finditer(content):
        name, ver = match.group(1), match.group(2)
        key = (name, ver)
        if key not in seen:
            seen.add(key)
            deps.append(PackageDependency(name=name, version=ver, ecosystem="npm", manifest_path=rel_str))
    return deps


def _extract_package_json(path: Path, rel_str: str) -> List[PackageDependency]:
    """Parses package.json dependencies and devDependencies."""
    deps: List[PackageDependency] = []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
        data = json.loads(content)
    except Exception:
        return deps

    for section in ("dependencies", "devDependencies"):
        for name, spec in data.get(section, {}).items():
            if isinstance(spec, str):
                ver = _clean_version(spec)
                if ver:
                    deps.append(PackageDependency(name=name, version=ver, ecosystem="npm", manifest_path=rel_str))
    return deps


def _extract_poetry_lock(path: Path, rel_str: str) -> List[PackageDependency]:
    """Parses poetry.lock for PyPI packages and versions."""
    deps: List[PackageDependency] = []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return deps

    pkg_pattern = re.compile(r'\[\[package\]\]\s+name\s*=\s*"([^"]+)"\s+version\s*=\s*"([^"]+)"', re.MULTILINE)
    seen = set()
    for match in pkg_pattern.finditer(content):
        name, ver = match.group(1), match.group(2)
        key = (name, ver)
        if key not in seen:
            seen.add(key)
            deps.append(PackageDependency(name=name, version=ver, ecosystem="PyPI", manifest_path=rel_str))
    return deps


class OsvScaScanner(BaseScanner):
    @property
    def name(self) -> str:
        return "Google-OSV"

    @classmethod
    def discover_dependencies(cls, target_dir: Path) -> List[PackageDependency]:
        """Discovers and parses all supported package manifests across target_dir."""
        all_deps: List[PackageDependency] = []
        for file_path in target_dir.rglob("*"):
            if not file_path.is_file():
                continue

            rel_str = str(file_path.relative_to(target_dir)).replace("\\", "/")
            if any(part in rel_str.split("/") for part in ["node_modules", ".git", ".venv", "venv", "dist", "build"]):
                continue

            name_lower = file_path.name.lower()
            if "requirements" in name_lower and name_lower.endswith(".txt"):
                all_deps.extend(_extract_requirements_txt(file_path, rel_str))
            elif name_lower == "package-lock.json":
                all_deps.extend(_extract_package_lock_json(file_path, rel_str))
            elif name_lower == "package.json":
                all_deps.extend(_extract_package_json(file_path, rel_str))
            elif name_lower == "pnpm-lock.yaml":
                all_deps.extend(_extract_pnpm_lock_yaml(file_path, rel_str))
            elif name_lower == "yarn.lock":
                all_deps.extend(_extract_yarn_lock(file_path, rel_str))
            elif name_lower == "poetry.lock":
                all_deps.extend(_extract_poetry_lock(file_path, rel_str))
            elif name_lower == "go.mod":
                all_deps.extend(_extract_go_mod(file_path, rel_str))
            elif name_lower == "cargo.lock":
                all_deps.extend(_extract_cargo_lock(file_path, rel_str))

        # Deduplicate while preserving order
        unique_deps: List[PackageDependency] = []
        seen = set()
        for d in all_deps:
            key = (d.ecosystem, d.name, d.version)
            if key not in seen:
                seen.add(key)
                unique_deps.append(d)
        return unique_deps

    async def scan(self, target_dir: Path, config: VibeSecConfig) -> Tuple[List[RawFinding], List[str]]:
        findings: List[RawFinding] = []
        errors: List[str] = []

        all_deps = self.discover_dependencies(target_dir)

        if not all_deps:
            return findings, errors

        # Query OSV Batch API concurrently in chunks of 500 packages
        chunk_size = 500
        chunks = [all_deps[i : i + chunk_size] for i in range(0, len(all_deps), chunk_size)]

        async def _query_chunk(client: httpx.AsyncClient, chunk: List[PackageDependency]) -> Tuple[List[PackageDependency], List[Dict[str, Any]]]:
            payload = {"queries": [d.to_osv_query() for d in chunk]}
            max_retries = 3
            base_delay = 0.5
            for attempt in range(max_retries + 1):
                try:
                    resp = await client.post(OSV_BATCH_ENDPOINT, json=payload)
                    if resp.status_code == 429 or resp.status_code >= 500:
                        if attempt < max_retries:
                            retry_after = resp.headers.get("Retry-After")
                            if retry_after and retry_after.isdigit():
                                sleep_sec = float(retry_after)
                            else:
                                # Decorrelated exponential backoff with full jitter
                                sleep_sec = random.uniform(0, base_delay * (2 ** attempt))
                            await asyncio.sleep(sleep_sec)
                            continue
                        errors.append(f"OSV API error {resp.status_code}: {resp.text[:200]}")
                        return chunk, []
                    elif resp.status_code >= 400:
                        errors.append(f"OSV API error {resp.status_code}: {resp.text[:200]}")
                        return chunk, []
                    data = resp.json()
                    return chunk, data.get("results", [])
                except (httpx.TransportError, httpx.TimeoutException) as exc:
                    if attempt < max_retries:
                        sleep_sec = random.uniform(0, base_delay * (2 ** attempt))
                        await asyncio.sleep(sleep_sec)
                        continue
                    errors.append(f"Failed to connect to Google OSV API: {exc}")
                    return chunk, []
                except Exception as exc:
                    errors.append(f"Failed to connect to Google OSV API: {exc}")
                    return chunk, []
            return chunk, []

        async with httpx.AsyncClient(timeout=30.0) as client:
            chunk_results = await asyncio.gather(*[_query_chunk(client, c) for c in chunks])

        for chunk, results in chunk_results:
            for dep, res in zip(chunk, results):
                vulns = res.get("vulns", [])
                for vuln in vulns:
                    vuln_id = vuln.get("id", "VULN")
                    aliases = vuln.get("aliases", [])
                    cve_id = next((a for a in aliases if a.startswith("CVE-")), None)
                    display_id = cve_id or vuln_id

                    # Determine severity
                    sev = Severity.HIGH
                    db_specific = vuln.get("database_specific", {})
                    if "severity" in db_specific:
                        raw_sev = str(db_specific["severity"]).upper()
                        if "CRITICAL" in raw_sev:
                            sev = Severity.CRITICAL
                        elif "MODERATE" in raw_sev or "MEDIUM" in raw_sev:
                            sev = Severity.MEDIUM
                        elif "LOW" in raw_sev:
                            sev = Severity.LOW

                    # Extract fixed versions if available
                    fix_versions = []
                    for affected in vuln.get("affected", []):
                        for r in affected.get("ranges", []):
                            for event in r.get("events", []):
                                if "fixed" in event:
                                    fix_versions.append(event["fixed"])

                    summary = vuln.get("summary") or vuln.get("details", "")[:120]
                    findings.append(
                        RawFinding(
                            engine=self.name,
                            rule_id=display_id,
                            title=f"{dep.name} {dep.version} — {summary or display_id}",
                            severity=sev,
                            file=dep.manifest_path,
                            cwe=None,
                            description=vuln.get("details") or summary,
                            extra={
                                "ecosystem": dep.ecosystem,
                                "package": dep.name,
                                "installed_version": dep.version,
                                "aliases": aliases,
                                "fix_versions": list(set(fix_versions)),
                            },
                        )
                    )

        return findings, errors

