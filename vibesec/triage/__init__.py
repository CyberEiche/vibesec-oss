"""
vibesec/triage - Air-Gapped Local Vulnerability Noise Reduction Subsystem
Provides local ONNX inference, cryptographic asset verification, and offline tokenization.
"""

from vibesec.triage.crypto import (
    CYBEREICHE_PUBLIC_KEY_HEX,
    CYBEREICHE_DEFAULT_DEV_PRIVATE_KEY_HEX,
    EMPTY_STRING_SHA256,
    AssetIntegrityError,
    DigestMismatchError,
    EmptyHashError,
    MalformedAssetError,
    SignatureVerificationError,
    compute_sha256,
    compute_sha256_bytes,
    generate_keypair,
    sign_digest,
    sign_file,
    verify_model_integrity,
    verify_signature,
    verify_standalone_signature,
)
from vibesec.triage.assets import AssetBundle, ModelAssetManager
from vibesec.triage.tokenizer import LocalTokenizer, TokenizerLoadError

__all__ = [
    "CYBEREICHE_PUBLIC_KEY_HEX",
    "CYBEREICHE_DEFAULT_DEV_PRIVATE_KEY_HEX",
    "EMPTY_STRING_SHA256",
    "AssetIntegrityError",
    "DigestMismatchError",
    "EmptyHashError",
    "MalformedAssetError",
    "SignatureVerificationError",
    "compute_sha256",
    "compute_sha256_bytes",
    "generate_keypair",
    "sign_digest",
    "sign_file",
    "verify_model_integrity",
    "verify_signature",
    "verify_standalone_signature",
    "AssetBundle",
    "ModelAssetManager",
    "LocalTokenizer",
    "TokenizerLoadError",
]
