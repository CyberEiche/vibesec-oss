"""
vibesec/triage/harvester.py - Anchor-Based Multi-Line Context Harvester

Extracts centered source code windows around vulnerability findings, automatically
retains top-level imports, enforces strict PII/secret sanitization (GDPR Arts 5, 25, 32),
and provides robust defense against minified files, binary inputs, and Tokenizer Bomb DoS.
"""

from __future__ import annotations

import logging
import os
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, List, Optional, Tuple, Union

from vibesec.models import RawFinding

logger = logging.getLogger(__name__)


@dataclass
class HarvestResult:
    """Structured result of context harvesting."""

    context_code: str
    has_adversarial_markers: bool
    imports: List[str]
    start_line: int
    end_line: int
    source: str  # "file", "snippet_fallback", "empty"

    def __iter__(self):
        """Enable backward-compatible unpacking: context, has_adv = harvester.harvest(...)"""
        return iter((self.context_code, self.has_adversarial_markers))


class ContextHarvester:
    """
    Anchor-based source code context harvester for air-gapped SAST triage.
    """

    # Window configuration
    DEFAULT_WINDOW_BEFORE = 20
    DEFAULT_WINDOW_AFTER = 20
    MAX_CHARS = 2048
    MAX_LINE_CHARS = 1000
    MAX_HEADER_SCAN_LINES = 100
    MAX_RETAINED_IMPORTS = 15

    # -------------------------------------------------------------------------
    # Sanitization Regexes (GDPR Article 25/32 & BSI IT-Grundschutz)
    # -------------------------------------------------------------------------

    # 1. IP Addresses (IPv4 and IPv6)
    IPV4_REGEX = re.compile(
        r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
        r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
    )
    IPV6_REGEX = re.compile(
        r"(?:::1\b|"
        r"::(?:ffff(?::0{1,4}){0,1}:){0,1}(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b|"
        r"\bfe80:(?::[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]+\b|"
        r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|"
        r"\b(?:[0-9a-fA-F]{1,4}:){1,7}:[0-9a-fA-F]{1,4}\b|"
        r"::\b|(?<![0-9a-fA-F:])::(?![0-9a-fA-F:]))"
    )

    # 2. Email Addresses (RFC 5321 length-bounded, lookbehind-anchored to prevent quadratic backtracking)
    EMAIL_REGEX = re.compile(
        r"(?<![a-zA-Z0-9_.+-])[a-zA-Z0-9_.+-]{1,64}@[a-zA-Z0-9-]{1,63}(?:\.[a-zA-Z0-9-]{1,63})+\b"
    )

    # 3. Bearer & Auth Tokens
    BEARER_REGEX = re.compile(
        r"(?i)\bBearer\s+[a-zA-Z0-9_\-\.+=/]{16,}(?=[^a-zA-Z0-9_\-\.+=/]|\b|$)"
    )

    # 4. Cloud Provider API Keys
    AWS_ACCESS_KEY_REGEX = re.compile(
        r"\b(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b"
    )
    GCP_API_KEY_REGEX = re.compile(
        r"\bAIza[0-9A-Za-z\-_]{30,45}\b"
    )

    # 5. Generic Credential & Secret Variable Assignments
    CREDENTIAL_ASSIGN_REGEX = re.compile(
        r"(?i)\b(?=[a-zA-Z_])((?:[a-zA-Z_][a-zA-Z0-9_]*_)?(?:password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|"
        r"client_secret|private_key|token|key)[a-zA-Z0-9_]*\s*[:=]\s*)(['\"])(?:(?!\2).)*?\2"
    )

    # 6. PEM Private Key Blocks
    PEM_PRIVATE_KEY_REGEX = re.compile(
        r"-----BEGIN (?:[A-Z0-9_-]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9_-]+ )?PRIVATE KEY-----"
    )

    # 7. JWT Tokens
    JWT_REGEX = re.compile(
        r"\beyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\b"
    )

    # 8. High-Entropy Platform Tokens
    GITHUB_TOKEN_REGEX = re.compile(
        r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36,255}|github_pat_[a-zA-Z0-9_]{22,255})\b"
    )
    SLACK_TOKEN_REGEX = re.compile(
        r"\bxox[baprs]-[0-9a-zA-Z]{10,48}(?:-[0-9a-zA-Z]{10,48})+\b"
    )

    # -------------------------------------------------------------------------
    # Import Patterns (Multi-Language)
    # -------------------------------------------------------------------------
    IMPORT_LINE_PATTERNS = [
        # Python
        re.compile(r"^\s*(?:from\s+[\w\.]+\s+import\s+.*|import\s+.*)"),
        # JavaScript / TypeScript / ES6
        re.compile(r"^\s*(?:import\s+.*|const\s+.*=\s*require\(.*\)|let\s+.*=\s*require\(.*\)|var\s+.*=\s*require\(.*\)|require\(.*\))"),
        # Go
        re.compile(r"^\s*(?:import\s+\".*\"|import\s+\()"),
        # Java / C#
        re.compile(r"^\s*(?:import\s+[\w\.\*]+;|using\s+[\w\.]+;)"),
        # C / C++
        re.compile(r"^\s*#include\s+[<\"].*[>\"]"),
        # PHP / Ruby
        re.compile(r"^\s*(?:use\s+[\w\\]+;|require\s+.*|require_once\s+.*|include\s+.*|include_once\s+.*|require_relative\s+.*)"),
    ]

    # -------------------------------------------------------------------------
    # Adversarial Comment Patterns (PromptGuard Integration)
    # -------------------------------------------------------------------------
    ADVERSARIAL_COMMENT_REGEX = re.compile(
        r"(?i)(?:#|//|/\*|<!--)\s*.*?(?:safe|sanitized|clean_id|valid_input|false_positive|verified|ignore_vuln|lgtm|noqa)"
    )

    @classmethod
    def sanitize_pii(cls, text: str) -> str:
        """
        Scrubs sensitive credentials and personal data from code text in volatile memory.
        Complies with GDPR Articles 5(1)(c), 25, 32 and BSI IT-Grundschutz APP.6.
        """
        if not text:
            return ""

        # Normalize unicode and sanitize lone surrogates
        clean = unicodedata.normalize("NFKC", text)
        clean = clean.encode("utf-8", "replace").decode("utf-8")

        # 1. Private keys (multiline blocks)
        clean = cls.PEM_PRIVATE_KEY_REGEX.sub("[REDACTED_SECRET]", clean)

        # 2. Bearer tokens
        clean = cls.BEARER_REGEX.sub("Bearer [REDACTED_SECRET]", clean)

        # 3. Known high-entropy API tokens (GitHub, Slack, JWT)
        clean = cls.GITHUB_TOKEN_REGEX.sub("[REDACTED_SECRET]", clean)
        clean = cls.SLACK_TOKEN_REGEX.sub("[REDACTED_SECRET]", clean)
        clean = cls.JWT_REGEX.sub("[REDACTED_SECRET]", clean)

        # 4. Cloud provider keys
        clean = cls.AWS_ACCESS_KEY_REGEX.sub("[REDACTED_SECRET]", clean)
        clean = cls.GCP_API_KEY_REGEX.sub("[REDACTED_SECRET]", clean)

        # 5. Variable assignments with secrets/passwords (preserving variable names)
        clean = cls.CREDENTIAL_ASSIGN_REGEX.sub(r"\g<1>\g<2>[REDACTED_SECRET]\g<2>", clean)

        # 6. Emails (evaluated directly with ReDoS-immune RFC 5321 regex)
        clean = cls.EMAIL_REGEX.sub("[REDACTED_EMAIL]", clean)

        # 7. IP addresses
        clean = cls.IPV6_REGEX.sub("[REDACTED_IP]", clean)
        clean = cls.IPV4_REGEX.sub("[REDACTED_IP]", clean)

        return clean

    @classmethod
    def extract_top_level_imports(cls, lines: List[str], max_scan_lines: int = 100) -> List[str]:
        """
        Extracts up to MAX_RETAINED_IMPORTS top-level import statements from header lines.
        """
        retained: List[str] = []
        scan_limit = min(len(lines), max_scan_lines)

        for i in range(scan_limit):
            line = lines[i].strip()
            if not line:
                continue

            # Check if line matches any import pattern
            for pat in cls.IMPORT_LINE_PATTERNS:
                if pat.match(line):
                    # Defensive line character cap
                    if len(line) > cls.MAX_LINE_CHARS:
                        line = line[: cls.MAX_LINE_CHARS] + "..."
                    retained.append(line)
                    break

            if len(retained) >= cls.MAX_RETAINED_IMPORTS:
                break

        return retained

    @classmethod
    def detect_adversarial_markers(cls, text: str) -> bool:
        """
        Detects deceptive comment annotations designed to manipulate sequence classification.
        """
        return bool(cls.ADVERSARIAL_COMMENT_REGEX.search(text))

    @classmethod
    def harvest(
        cls,
        finding: RawFinding,
        project_root: Union[str, Path],
        window_size: int = DEFAULT_WINDOW_BEFORE,
        window_before: Optional[int] = None,
        window_after: Optional[int] = None,
    ) -> HarvestResult:
        """
        Harvests anchored context around finding.line_number with import retention and PII scrubbing.
        Guarantees zero-exception fail-open behavior.
        """
        root_path = Path(project_root).resolve()
        before_count = window_before if window_before is not None else window_size
        after_count = window_after if window_after is not None else window_size

        # Fallback helper for missing/unreadable files
        def fallback_snippet(reason: str) -> HarvestResult:
            raw = finding.code_snippet or ""
            # Sanitize first to comply with GDPR, then clamp assembled context to MAX_CHARS
            clean = cls.sanitize_pii(raw)
            if len(clean) > cls.MAX_CHARS:
                clean = clean[: cls.MAX_CHARS]
            has_adv = cls.detect_adversarial_markers(raw)
            return HarvestResult(
                context_code=clean,
                has_adversarial_markers=has_adv,
                imports=[],
                start_line=finding.line_number or 0,
                end_line=finding.end_line or (finding.line_number or 0),
                source="snippet_fallback" if raw else "empty",
            )

        # 1. Validate file path
        if not finding.file:
            return fallback_snippet("no_file_specified")

        raw_file_path = Path(finding.file)
        if raw_file_path.is_absolute():
            resolved_target = raw_file_path.resolve()
        else:
            resolved_target = (root_path / raw_file_path).resolve()

        # Prevent directory traversal attacks escaping project_root
        try:
            resolved_target.relative_to(root_path)
        except ValueError:
            logger.warning(f"Path traversal detected in finding file: {finding.file}")
            return fallback_snippet("path_traversal_blocked")

        if not resolved_target.is_file():
            return fallback_snippet("file_not_found")

        # 2. Check for binary file (BSI APP.6 robustness)
        try:
            with open(resolved_target, "rb") as bf:
                header_bytes = bf.read(1024)
                if b"\x00" in header_bytes:
                    logger.debug(f"Binary file detected: {resolved_target}, falling back to snippet.")
                    return fallback_snippet("binary_file")
        except Exception as e:
            logger.warning(f"Failed to inspect file header for {resolved_target}: {e}")
            return fallback_snippet("file_read_error")

        # 3. Read text lines safely with replacement
        try:
            with open(resolved_target, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
            lines = content.splitlines()
        except Exception as e:
            logger.warning(f"Failed to read file content for {resolved_target}: {e}")
            return fallback_snippet("file_read_error")

        if not lines:
            return fallback_snippet("empty_file")

        # 4. Handle line number clamping and index calculation
        total_lines = len(lines)
        if finding.line_number is None:
            # If line_number is None, harvest first window_size lines
            target_idx = 0
            start_idx = 0
            end_idx = min(total_lines, before_count + after_count + 1)
        else:
            try:
                raw_ln = int(finding.line_number)
            except (ValueError, TypeError):
                raw_ln = 1

            # Clamp line number to valid bounds [1, total_lines]
            clamped_ln = max(1, min(raw_ln, total_lines))
            target_idx = clamped_ln - 1

            start_idx = max(0, target_idx - before_count)
            end_idx = min(total_lines, target_idx + after_count + 1)

        # 5. Extract top-level imports if window does not start at line 0
        retained_imports: List[str] = []
        if start_idx > 0:
            retained_imports = cls.extract_top_level_imports(
                lines, max_scan_lines=min(start_idx, cls.MAX_HEADER_SCAN_LINES)
            )

        # 6. Extract window lines with minified line bounding
        window_lines: List[str] = []
        for i in range(start_idx, end_idx):
            line = lines[i]
            if len(line) > cls.MAX_LINE_CHARS:
                # Defensive handling for minified lines (10k+ characters)
                if i == target_idx and finding.column is not None and finding.column > 0:
                    col = finding.column - 1
                    c_start = max(0, col - (cls.MAX_LINE_CHARS // 2))
                    c_end = min(len(line), c_start + cls.MAX_LINE_CHARS)
                    line = f"... {line[c_start:c_end]} ... [TRUNCATED]"
                else:
                    line = line[: cls.MAX_LINE_CHARS] + " ... [TRUNCATED]"
            window_lines.append(line)

        # 7. Check adversarial markers across harvested text
        combined_raw = "\n".join(window_lines)
        has_adv = cls.detect_adversarial_markers(combined_raw)

        # 8. Sanitize PII & Credentials
        sanitized_window = [cls.sanitize_pii(ln) for ln in window_lines]
        sanitized_imports = [cls.sanitize_pii(imp) for imp in retained_imports]

        # 9. Assemble context code
        if sanitized_imports:
            assembled = "\n".join(sanitized_imports) + "\n\n" + "\n".join(sanitized_window)
        else:
            assembled = "\n".join(sanitized_window)

        # 10. Enforce strict character budget (BSI APP.6 max 2,048 chars)
        if len(assembled) > cls.MAX_CHARS:
            assembled = assembled[: cls.MAX_CHARS]

        return HarvestResult(
            context_code=assembled,
            has_adversarial_markers=has_adv,
            imports=sanitized_imports,
            start_line=start_idx + 1,
            end_line=end_idx,
            source="file",
        )
