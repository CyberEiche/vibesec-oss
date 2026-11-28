"""
Base Scanner Interface for VibeSec.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Tuple

from vibesec.config import VibeSecConfig
from vibesec.models import RawFinding


class BaseScanner(ABC):
    """Abstract base class for all VibeSec scanners."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Name of the engine (e.g. 'Semgrep', 'Gitleaks', 'Google-OSV')."""
        pass

    @abstractmethod
    async def scan(self, target_dir: Path, config: VibeSecConfig) -> Tuple[List[RawFinding], List[str]]:
        """
        Executes the scan on target_dir.
        Returns a tuple of (findings, errors).
        """
        pass

