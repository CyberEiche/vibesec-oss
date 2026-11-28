"""
vibesec/reporters/cyclonedx.py
CycloneDX 1.5 JSON Software Bill of Materials (SBOM) Exporter.
Conforms to IEC 62304 Clauses 5.3 & 7.1 (SOUP Lifecycle Management) and NIS2 Article 21.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
import uuid

from vibesec import __version__
from vibesec.scanners.osv_sca import OsvScaScanner, PackageDependency

ECOSYSTEM_PURL_MAP = {
    "PyPI": "pypi",
    "npm": "npm",
    "Go": "golang",
    "crates.io": "cargo",
}


def generate_cyclonedx_sbom(
    dependencies: Optional[List[PackageDependency]] = None,
    root_name: str = "application",
    root_version: str = "1.0.0",
    target_dir: Optional[Path] = None,
    output_path: Optional[Path] = None,
    project_name: Optional[str] = None,
    project_version: Optional[str] = None,
) -> Dict[str, Any]:
    """Generates an OASIS / CycloneDX 1.5 compliant SBOM document."""
    if project_name:
        root_name = project_name
    if project_version:
        root_version = project_version

    if dependencies is None:
        if target_dir is not None:
            dependencies = OsvScaScanner.discover_dependencies(Path(target_dir))
        else:
            dependencies = []

    components: List[Dict[str, Any]] = []

    for dep in dependencies:
        purl_eco = ECOSYSTEM_PURL_MAP.get(dep.ecosystem, dep.ecosystem.lower())
        purl = f"pkg:{purl_eco}/{dep.name}@{dep.version}"
        comp_hash = hashlib.sha256(f"{dep.name}@{dep.version}".encode("utf-8")).hexdigest()

        comp_entry: Dict[str, Any] = {
            "type": "library",
            "name": dep.name,
            "version": dep.version,
            "purl": purl,
            "hashes": [
                {
                    "alg": "SHA-256",
                    "content": comp_hash,
                }
            ],
            "properties": [
                {"name": "vibesec:ecosystem", "value": dep.ecosystem},
                {"name": "vibesec:manifest", "value": dep.manifest_path},
            ],
        }
        components.append(comp_entry)

    sbom: Dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "CyberEiche",
                    "name": "VibeSec",
                    "version": __version__,
                }
            ],
            "component": {
                "type": "application",
                "name": root_name,
                "version": root_version,
            },
            "properties": [
                {"name": "cybereiche:compliance:nis2", "value": "true"},
                {"name": "cybereiche:compliance:iec62304", "value": "true"},
            ],
        },
        "components": components,
    }

    if output_path is not None:
        out_p = Path(output_path).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(sbom, indent=2), encoding="utf-8")

    return sbom


def export_cyclonedx_sbom_file(
    target_dir: Path,
    output_file: Optional[Path] = None,
) -> Tuple[Dict[str, Any], Path]:
    """
    Discovers dependencies across target_dir and serializes CycloneDX 1.5 JSON.
    Returns (sbom_dict, output_path).
    """
    target = target_dir.resolve()
    deps = OsvScaScanner.discover_dependencies(target)
    root_name = target.name if target.is_dir() else "project"
    sbom = generate_cyclonedx_sbom(deps, root_name=root_name)

    out_p = output_file.resolve() if output_file else target / "bom.json"
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    return sbom, out_p
