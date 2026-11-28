"""
vibesec/triage/crypto.py - Cryptographic Verification for VibeSec Triage Assets
Provides Ed25519 digital signature generation/verification, streaming SHA-256 digest
computation, and fail-closed validation for local ONNX models and tokenizer assets.

Compliance: BSI IT-Grundschutz APP.6.A7, NIS2 Art. 21(2)(h), EU AI Act Art. 15.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Optional, Tuple, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

logger = logging.getLogger("vibesec.triage.crypto")

# Cybereiche Master Public Key (shared with vibesec/licensing/verifier.py)
CYBEREICHE_PUBLIC_KEY_HEX: str = "ca850fae89f03f4ce41fc11970551b64439af768f9ee7c5afcedf556e45cf8e6"

# Default signing key from environment (unset by default in production/open-source releases)
CYBEREICHE_DEFAULT_DEV_PRIVATE_KEY_HEX: str = os.environ.get(
    "VIBESEC_PRIVATE_SIGNING_KEY",
    "",
)

# SHA-256 digest of the empty byte string (SHA256(b"")) - explicitly banned as valid hash
EMPTY_STRING_SHA256: str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# Minimum reasonable size for quantized triage ONNX model (INT8 student model is >= 10 MB)
DEFAULT_MIN_MODEL_SIZE_BYTES: int = 10_000_000  # 10 MB

ED25519_KEY_BYTES: int = 32
ED25519_SIG_BYTES: int = 64
SHA256_HEX_LEN: int = 64


# ============================================================================
# Cryptographic Exception Hierarchy
# ============================================================================

class AssetIntegrityError(Exception):
    """Base exception for all cryptographic asset verification failures."""
    pass


class SignatureVerificationError(AssetIntegrityError):
    """Raised when an Ed25519 signature fails verification (forged or corrupted)."""
    pass


class DigestMismatchError(AssetIntegrityError):
    """Raised when an asset's computed SHA-256 differs from manifest."""
    pass


class EmptyHashError(AssetIntegrityError):
    """Raised when a hash is empty or equals the empty-string SHA-256 placeholder."""
    pass


class MalformedAssetError(AssetIntegrityError):
    """Raised when an asset file or manifest is missing, empty, or unparseable."""
    pass


# ============================================================================
# SHA-256 Streaming Digest Computation
# ============================================================================

def compute_sha256(file_path: Path, chunk_size: int = 1048576) -> str:
    """
    Computes streaming SHA-256 hex digest of a file in 1 MB chunks.
    Binds memory consumption to O(1) regardless of artifact size.
    
    Fail-closed: raises MalformedAssetError if file is missing, empty, or a directory.
    """
    if not file_path.is_file():
        raise MalformedAssetError(f"Target file does not exist or is not a regular file: {file_path}")

    st_size = file_path.stat().st_size
    if st_size == 0:
        raise MalformedAssetError(f"Target file is 0 bytes (empty): {file_path}")

    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(chunk_size):
            hasher.update(chunk)

    digest = hasher.hexdigest().lower()
    if digest == EMPTY_STRING_SHA256:
        raise EmptyHashError(f"Computed SHA-256 unexpectedly matched empty-string hash for {file_path}")

    return digest


def compute_sha256_bytes(data: bytes) -> str:
    """
    Computes SHA-256 hex digest of in-memory bytes.
    Fail-closed: raises MalformedAssetError if buffer is empty.
    """
    if not data:
        raise MalformedAssetError("Cannot compute SHA-256 of empty byte buffer.")
    digest = hashlib.sha256(data).hexdigest().lower()
    if digest == EMPTY_STRING_SHA256:
        raise EmptyHashError("Computed SHA-256 matched empty-string hash.")
    return digest


# ============================================================================
# Ed25519 Key Generation & Signing
# ============================================================================

def generate_keypair() -> Tuple[str, str]:
    """
    Generates a new RFC 8032 compliant Ed25519 keypair.
    Returns (private_key_hex, public_key_hex) as 64-character lowercase hex strings.
    """
    priv_key = ed25519.Ed25519PrivateKey.generate()
    pub_key = priv_key.public_key()

    priv_hex = priv_key.private_bytes_raw().hex()
    pub_hex = pub_key.public_bytes_raw().hex()
    return priv_hex, pub_hex


def sign_digest(
    digest_hex: str,
    private_key_hex: str = "",
) -> str:
    """
    Signs a 64-character SHA-256 hex digest using an Ed25519 private key.
    Returns standard Base64-encoded signature string (88 characters).
    """
    cleaned_digest = digest_hex.strip().lower()
    if len(cleaned_digest) != SHA256_HEX_LEN or cleaned_digest == EMPTY_STRING_SHA256:
        raise EmptyHashError(f"Invalid digest for signing: {digest_hex}")

    key_hex = private_key_hex or CYBEREICHE_DEFAULT_DEV_PRIVATE_KEY_HEX
    if not key_hex:
        raise ValueError(
            "Private signing key required. Set VIBESEC_PRIVATE_SIGNING_KEY environment variable "
            "or pass private_key_hex."
        )

    try:
        priv_bytes = bytes.fromhex(key_hex)
        if len(priv_bytes) != ED25519_KEY_BYTES:
            raise ValueError(f"Private key must be {ED25519_KEY_BYTES} bytes, got {len(priv_bytes)}")
        priv_key = ed25519.Ed25519PrivateKey.from_private_bytes(priv_bytes)
    except Exception as exc:
        raise ValueError(f"Invalid Ed25519 private key: {exc}") from exc

    sig_bytes = priv_key.sign(cleaned_digest.encode("utf-8"))
    return base64.b64encode(sig_bytes).decode("utf-8")


def sign_file(
    file_path: Path,
    private_key_hex: str = CYBEREICHE_DEFAULT_DEV_PRIVATE_KEY_HEX,
) -> str:
    """
    Computes streaming SHA-256 of file and returns base64 Ed25519 signature of the hash.
    """
    file_digest = compute_sha256(file_path)
    return sign_digest(file_digest, private_key_hex)


# ============================================================================
# Fail-Closed Verification Engine
# ============================================================================

def verify_signature(
    data: Union[str, bytes],
    signature: Union[str, bytes],
    public_key_hex: str = CYBEREICHE_PUBLIC_KEY_HEX,
) -> bool:
    """
    Verifies an Ed25519 digital signature against data (hex string or raw bytes).
    Signature can be Base64-encoded ASCII string or raw 64-byte binary.
    
    Fail-closed: returns False on any corruption, malformed input, or InvalidSignature.
    Never raises uncaught exceptions.
    """
    try:
        # 1. Normalize data bytes
        data_bytes = data.encode("utf-8") if isinstance(data, str) else data
        if not data_bytes:
            return False

        # 2. Decode signature bytes
        if isinstance(signature, str):
            sig_str = signature.strip()
            if not sig_str:
                return False
            sig_bytes = base64.b64decode(sig_str, validate=True)
        else:
            sig_bytes = signature

        if len(sig_bytes) != ED25519_SIG_BYTES:
            return False

        # 3. Load public key
        pub_bytes = bytes.fromhex(public_key_hex.strip())
        if len(pub_bytes) != ED25519_KEY_BYTES:
            return False
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)

        # 4. Cryptographic verification
        pub_key.verify(sig_bytes, data_bytes)
        return True
    except (InvalidSignature, ValueError, Exception) as exc:
        logger.debug(f"Signature verification rejected: {exc}")
        return False


def verify_model_integrity(
    model_path: Path,
    manifest_path: Path,
    public_key_hex: str = CYBEREICHE_PUBLIC_KEY_HEX,
    min_size_bytes: int = DEFAULT_MIN_MODEL_SIZE_BYTES,
) -> Tuple[bool, str]:
    """
    Performs exhaustive fail-closed integrity validation on the local ONNX model:
    1. Validates model file exists and st_size >= min_size_bytes.
    2. Validates manifest.json exists and parses valid JSON.
    3. Validates expected SHA-256 digest is non-empty and != EMPTY_STRING_SHA256.
    4. Validates base64 signature exists and decodes to exactly 64 bytes.
    5. Computes actual streaming SHA-256 digest of model_path.
    6. Confirms actual_sha256 == expected_sha256.
    7. Verifies Ed25519 signature of actual_sha256 using CyberEiche public key.
    
    Returns:
        (True, "Model integrity and Ed25519 signature verified.") on success.
        (False, descriptive_reason) on any failure.
    """
    if not model_path.exists():
        return False, f"Model file missing at {model_path}"

    try:
        st_size = model_path.stat().st_size
    except Exception as exc:
        return False, f"Cannot stat model file at {model_path}: {exc}"

    if st_size < min_size_bytes:
        return False, f"Model file suspiciously small ({st_size} bytes, min {min_size_bytes} bytes)"

    if not manifest_path.exists():
        return False, f"Model manifest missing at {manifest_path}"

    try:
        manifest_raw = manifest_path.read_text(encoding="utf-8")
        if not manifest_raw.strip():
            return False, "Model manifest file is empty"
        manifest = json.loads(manifest_raw)
    except Exception as exc:
        return False, f"Failed to parse model manifest JSON: {exc}"

    # Extract and validate expected SHA-256
    expected_sha256 = manifest.get("sha256") or manifest.get("artifacts", {}).get("model", {}).get("sha256", "")
    if not isinstance(expected_sha256, str):
        return False, "Manifest sha256 field must be a string"
    expected_sha256 = expected_sha256.strip().lower()

    if (
        not expected_sha256
        or len(expected_sha256) != SHA256_HEX_LEN
        or expected_sha256 == EMPTY_STRING_SHA256
        or any(c not in "0123456789abcdef" for c in expected_sha256)
    ):
        return False, "Manifest contains invalid, malformed, or empty SHA-256 digest."

    # Extract and validate signature string
    signature_b64 = manifest.get("signature") or manifest.get("artifacts", {}).get("model", {}).get("signature", "")
    if not isinstance(signature_b64, str):
        return False, "Manifest signature field must be a string"
    signature_b64 = signature_b64.strip()

    if not signature_b64:
        return False, "Manifest contains empty signature."

    try:
        sig_bytes = base64.b64decode(signature_b64, validate=True)
    except Exception as exc:
        return False, f"Base64 decoding of signature failed: {exc}"

    if len(sig_bytes) != ED25519_SIG_BYTES:
        return False, f"Invalid Ed25519 signature length (expected {ED25519_SIG_BYTES} bytes, got {len(sig_bytes)})"

    # Validate public key hex
    try:
        pub_bytes = bytes.fromhex(public_key_hex.strip())
        if len(pub_bytes) != ED25519_KEY_BYTES:
            return False, f"Invalid public key length (expected {ED25519_KEY_BYTES} bytes, got {len(pub_bytes)})"
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
    except Exception as exc:
        return False, f"Invalid public key: {exc}"

    # Compute actual SHA-256 streaming digest
    try:
        actual_sha256 = compute_sha256(model_path)
    except Exception as exc:
        return False, f"Failed to compute SHA-256 for model: {exc}"

    if actual_sha256 != expected_sha256:
        return False, f"SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}"

    # Verify Ed25519 digital signature against actual hash
    try:
        pub_key.verify(sig_bytes, actual_sha256.encode("utf-8"))
        return True, "Model integrity and Ed25519 signature verified."
    except InvalidSignature:
        return False, "Cryptographic signature verification failed: Model has been tampered with!"
    except Exception as exc:
        return False, f"Verification failed with unexpected error: {exc}"


def verify_standalone_signature(
    file_path: Path,
    sig_path: Path,
    public_key_hex: str = CYBEREICHE_PUBLIC_KEY_HEX,
) -> Tuple[bool, str]:
    """
    Verifies a file against a detached .sig file (base64 text or raw 64-byte binary).
    """
    if not file_path.is_file():
        return False, f"Target file missing: {file_path}"
    if not sig_path.is_file():
        return False, f"Signature file missing: {sig_path}"

    try:
        sig_raw = sig_path.read_bytes()
        if len(sig_raw) == ED25519_SIG_BYTES:
            sig_bytes = sig_raw
        else:
            sig_text = sig_raw.decode("utf-8", errors="replace").strip()
            sig_bytes = base64.b64decode(sig_text, validate=True)
    except Exception as exc:
        return False, f"Failed to read/decode signature file: {exc}"

    try:
        actual_sha256 = compute_sha256(file_path)
    except Exception as exc:
        return False, f"Failed to compute digest: {exc}"

    if verify_signature(actual_sha256.encode("utf-8"), sig_bytes, public_key_hex):
        return True, "Detached signature verified."
    return False, "Detached signature verification failed."
