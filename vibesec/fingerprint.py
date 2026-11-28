"""
VibeSec Finding Fingerprinting.
Computes deterministic SHA256 hashes to uniquely identify and deduplicate vulnerabilities.
"""

from __future__ import annotations

import hashlib
import re
from typing import Optional


def compute_finding_fingerprint(
    engine: str,
    rule_id: str,
    file_path: Optional[str] = None,
    line_number: Optional[int] = None,
    code_snippet: Optional[str] = None,
) -> str:
    """
    Computes a deterministic SHA256 hash representing this vulnerability.
    Normalizes whitespace and file paths so minor formatting changes do not alter identity.
    """
    clean_file = (file_path or "unknown").strip().replace("\\", "/").lower()
    clean_rule = rule_id.strip().lower()
    clean_engine = engine.strip().lower()

    # Normalize code snippet if available (collapse all whitespace)
    if code_snippet:
        normalized_code = re.sub(r"\s+", " ", code_snippet.strip())[:256]
        content_key = normalized_code
    elif line_number is not None:
        content_key = f"line:{line_number}"
    else:
        content_key = "generic"

    raw = f"{clean_engine}:{clean_rule}:{clean_file}:{content_key}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()

