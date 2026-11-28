"""
VibeSec GitHub App Webhook Service (Checks API & ChatOps).
Listens for GitHub Pull Request events, triggers multi-engine scans, creates Check Runs,
and leaves interactive PR comments with clickable commit suggestions.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
from pydantic import BaseModel

from vibesec import __version__
from vibesec.config import load_config
from vibesec.models import RawFinding, SecurityScanResult, Severity
from vibesec.scanners.orchestrator import execute_security_scan

logger = logging.getLogger(__name__)

GITHUB_API_BASE = "https://api.github.com"


def verify_github_signature(payload_bytes: bytes, signature_header: Optional[str], secret: str) -> bool:
    """Verifies that the webhook payload was signed by GitHub using HMAC-SHA256."""
    if not signature_header or not secret:
        return False
    if not signature_header.startswith("sha256="):
        return False

    expected_sig = signature_header[7:]
    mac = hmac.new(secret.encode("utf-8"), msg=payload_bytes, digestmod=hashlib.sha256)
    computed_sig = mac.hexdigest()
    return hmac.compare_digest(computed_sig, expected_sig)


def format_check_run_annotations(findings: List[RawFinding], threshold: Severity) -> List[Dict[str, Any]]:
    """Converts VibeSec findings into GitHub Checks API annotations format."""
    annotations = []
    for f in findings[:50]:  # GitHub Checks API limits annotations to 50 per request
        if not f.file:
            continue

        level = "failure" if f.severity.meets_threshold(threshold) else "warning"
        ann = {
            "path": f.file.replace("\\", "/"),
            "start_line": f.line_number or 1,
            "end_line": f.end_line or f.line_number or 1,
            "annotation_level": level,
            "title": f"[{f.severity.value}] {f.engine} - {f.rule_id}",
            "message": f.title,
        }
        if f.description:
            ann["raw_details"] = f.description
        annotations.append(ann)
    return annotations


async def create_or_update_check_run(
    installation_token: str,
    repo_full_name: str,
    head_sha: str,
    check_run_id: Optional[int] = None,
    status: str = "in_progress",
    conclusion: Optional[str] = None,
    output: Optional[Dict[str, Any]] = None,
) -> Optional[int]:
    """Creates or updates a GitHub Check Run via GitHub REST API."""
    headers = {
        "Authorization": f"Bearer {installation_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    async with httpx.AsyncClient(timeout=30.0) as client:
        if check_run_id is None:
            # Create new check run
            url = f"{GITHUB_API_BASE}/repos/{repo_full_name}/check-runs"
            payload: Dict[str, Any] = {
                "name": "VibeSec Security Audit",
                "head_sha": head_sha,
                "status": status,
            }
            resp = await client.post(url, headers=headers, json=payload)
            if resp.status_code >= 400:
                logger.error("Failed to create check run in %s: %s", repo_full_name, resp.text)
                return None
            return resp.json().get("id")
        else:
            # Update existing check run
            url = f"{GITHUB_API_BASE}/repos/{repo_full_name}/check-runs/{check_run_id}"
            payload = {"status": status}
            if conclusion:
                payload["conclusion"] = conclusion
            if output:
                payload["output"] = output

            resp = await client.patch(url, headers=headers, json=payload)
            if resp.status_code >= 400:
                logger.error("Failed to update check run %s in %s: %s", check_run_id, repo_full_name, resp.text)
            return check_run_id


async def post_pr_review_comment(
    installation_token: str,
    repo_full_name: str,
    pr_number: int,
    body: str,
) -> None:
    """Posts a comment on a pull request."""
    url = f"{GITHUB_API_BASE}/repos/{repo_full_name}/issues/{pr_number}/comments"
    headers = {
        "Authorization": f"Bearer {installation_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    async with httpx.AsyncClient(timeout=30.0) as client:
        await client.post(url, headers=headers, json={"body": body})

