"""
VibeSec Configuration Loader.
Parses `.vibesec.yaml` and environment variables, merging with runtime CLI overrides.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, List, Optional
import yaml
from pydantic import BaseModel, Field

from vibesec.models import Severity


class SettingsConfig(BaseModel):
    severity_threshold: Severity = Severity.HIGH
    fail_on_findings: bool = True
    max_parallel_jobs: int = 4


class SastConfig(BaseModel):
    enabled: bool = True
    rulepack: str = "default"
    custom_rules_dir: Optional[str] = None


class SecretsConfig(BaseModel):
    enabled: bool = True
    scan_git_history: bool = False


class ScaConfig(BaseModel):
    enabled: bool = True
    fail_on_unfixed_vulns: bool = False


class AstConfig(BaseModel):
    enabled: bool = True


class RemediationConfig(BaseModel):
    enabled: bool = True
    model: Optional[str] = None
    api_key: Optional[str] = None
    api_base: Optional[str] = None


class ScannersConfig(BaseModel):
    sast: SastConfig = Field(default_factory=SastConfig)
    secrets: SecretsConfig = Field(default_factory=SecretsConfig)
    sca: ScaConfig = Field(default_factory=ScaConfig)
    ast: AstConfig = Field(default_factory=AstConfig)


class IgnoreConfig(BaseModel):
    paths: List[str] = Field(
        default_factory=lambda: [
            "tests/**",
            "test/**",
            "docs/**",
            "node_modules/**",
            ".venv/**",
            "venv/**",
            "dist/**",
            "build/**",
            ".git/**",
            "*.min.js",
            "*.bundle.js",
        ]
    )
    rules: List[str] = Field(default_factory=list)
    fingerprints: List[str] = Field(default_factory=list)


class ReportersConfig(BaseModel):
    sarif_output: Optional[str] = "vibesec-results.sarif"
    step_summary: bool = True
    github_annotations: bool = True

    @classmethod
    def _coerce_bool(cls, v: Any) -> bool:
        if isinstance(v, dict):
            return bool(v.get("enabled", True))
        return bool(v)

    def __init__(self, **data: Any):
        if "step_summary" in data:
            data["step_summary"] = self._coerce_bool(data["step_summary"])
        if "github_annotations" in data:
            data["github_annotations"] = self._coerce_bool(data["github_annotations"])
        if "sarif" in data and isinstance(data["sarif"], dict):
            if not data.get("sarif_output") and data["sarif"].get("output_file"):
                data["sarif_output"] = data["sarif"]["output_file"]
        super().__init__(**data)


class TriageConfig(BaseModel):
    enabled: bool = True
    show_suppressed: bool = False
    strict: bool = False


class VibeSecConfig(BaseModel):
    version: int = 1
    no_ast: bool = False
    settings: SettingsConfig = Field(default_factory=SettingsConfig)
    scanners: ScannersConfig = Field(default_factory=ScannersConfig)
    remediation: RemediationConfig = Field(default_factory=RemediationConfig)
    ignore: IgnoreConfig = Field(default_factory=IgnoreConfig)
    reporters: ReportersConfig = Field(default_factory=ReportersConfig)
    triage: TriageConfig = Field(default_factory=TriageConfig)


def load_dotenv_file(target_dir: Optional[Path] = None) -> None:
    """Loads environment variables from .env file in target_dir or current working directory."""
    candidates = []
    if target_dir:
        candidates.append(target_dir / ".env")
    candidates.append(Path.cwd() / ".env")

    for candidate in candidates:
        if candidate.exists() and candidate.is_file():
            try:
                import dotenv
                dotenv.load_dotenv(candidate, override=False)
                return
            except ImportError:
                try:
                    for line in candidate.read_text(encoding="utf-8").splitlines():
                        line = line.strip()
                        if line and not line.startswith("#") and "=" in line:
                            k, v = line.split("=", 1)
                            k, v = k.strip(), v.strip().strip("'\"")
                            if k not in os.environ:
                                os.environ[k] = v
                    return
                except Exception:
                    pass


def load_config(target_dir: str | Path, config_path: Optional[str] = None) -> VibeSecConfig:
    """
    Loads VibeSec configuration from `.vibesec.yaml` if present in target_dir,
    falling back to defaults. Also loads any local `.env` variables.
    """
    target = Path(target_dir).resolve()
    load_dotenv_file(target)
    resolved_path: Optional[Path] = None

    if config_path:
        p = Path(config_path)
        if p.exists():
            resolved_path = p
    else:
        candidates = [target / ".vibesec.yaml", target / ".vibesec.yml", target / "vibesec.yaml"]
        for candidate in candidates:
            if candidate.exists():
                resolved_path = candidate
                break

    if resolved_path and resolved_path.exists():
        try:
            with open(resolved_path, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            return VibeSecConfig(**data)
        except Exception as exc:
            import logging
            logging.getLogger(__name__).warning("Failed to parse %s: %s; using defaults.", resolved_path, exc)

    return VibeSecConfig()
