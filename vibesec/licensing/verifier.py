"""
VibeSec Cryptographic Offline License Verifier.
Validates Ed25519 digital signatures with zero telemetry or network calls.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional
from pydantic import BaseModel, Field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

logger = logging.getLogger(__name__)

# Cybereiche Master Public Key for VibeSec
CYBEREICHE_PUBLIC_KEY_HEX = "ca850fae89f03f4ce41fc11970551b64439af768f9ee7c5afcedf556e45cf8e6"


class LicenseClaims(BaseModel):
    customer: str
    allowed_orgs: List[str] = Field(default_factory=lambda: ["*"])
    expires_at: str  # ISO 8601 UTC
    features: List[str] = Field(default_factory=lambda: ["sast", "sca", "secrets"])
    max_seats: int = 1
    issued_at: Optional[str] = None

    @property
    def is_expired(self) -> bool:
        try:
            exp = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
            return datetime.now(timezone.utc) > exp
        except Exception:
            return True

    def allows_feature(self, feature_name: str) -> bool:
        return feature_name in self.features or "*" in self.features

    def allows_org(self, git_org: str) -> bool:
        if "*" in self.allowed_orgs:
            return True
        return git_org.lower() in [o.lower() for o in self.allowed_orgs]


def verify_license_token(token_string: str) -> tuple[bool, Optional[LicenseClaims], str]:
    """
    Decodes and verifies an Ed25519 signed license token string.
    Format: base64(payload_json).base64(signature)
    """
    parts = token_string.strip().split(".")
    if len(parts) != 2:
        return False, None, "Malformed license token format (expected payload.signature)."

    payload_b64, sig_b64 = parts[0], parts[1]

    try:
        payload_bytes = base64.urlsafe_b64decode(payload_b64.encode("utf-8"))
        signature_bytes = base64.urlsafe_b64decode(sig_b64.encode("utf-8"))
    except Exception as exc:
        return False, None, f"Base64 decoding failed: {exc}"

    # Load public key
    try:
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(CYBEREICHE_PUBLIC_KEY_HEX))
        pub_key.verify(signature_bytes, payload_bytes)
    except InvalidSignature:
        return False, None, "Invalid digital signature! License token has been tampered with or is forged."
    except Exception as exc:
        return False, None, f"Cryptographic verification error: {exc}"

    # Parse claims
    try:
        claims_data = json.loads(payload_bytes.decode("utf-8"))
        claims = LicenseClaims(**claims_data)
    except Exception as exc:
        return False, None, f"Failed to parse license claims: {exc}"

    if claims.is_expired:
        return False, claims, f"License for {claims.customer} expired on {claims.expires_at}."

    return True, claims, f"Valid license verified for {claims.customer}."


def get_current_git_org() -> Optional[str]:
    """Extracts the git organization name from current git remote origin if available."""
    try:
        out = subprocess.check_output(["git", "config", "--get", "remote.origin.url"], text=True, timeout=5).strip()
        # Handles git@github.com:org/repo.git or https://github.com/org/repo.git
        if ":" in out and not out.startswith("http"):
            path_part = out.split(":")[-1]
        else:
            path_part = out.split("github.com/")[-1] if "github.com/" in out else out
        org = path_part.split("/")[0]
        return org if org else None
    except Exception:
        return None

