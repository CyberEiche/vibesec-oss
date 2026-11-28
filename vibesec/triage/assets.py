"""
vibesec/triage/assets.py - Air-Gapped Asset Manager for VibeSec Triage Models
Enforces 100% offline asset discovery, resolution hierarchy, manifest validation,
and Ed25519 cryptographic integrity verification with zero network socket operations.

Compliance: BSI IT-Grundschutz SYS.1.1, APP.6, NIS2 Art. 21(2)(d).
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from vibesec.triage.crypto import (
    CYBEREICHE_PUBLIC_KEY_HEX,
    DEFAULT_MIN_MODEL_SIZE_BYTES,
    MalformedAssetError,
    compute_sha256,
    verify_model_integrity,
    verify_signature,
)

logger = logging.getLogger("vibesec.triage.assets")

# Standard asset filenames
DEFAULT_MODEL_FILENAME = "vibesec_triage_int8.onnx"
DEFAULT_SIGNATURE_FILENAME = "vibesec_triage_int8.onnx.sig"
DEFAULT_MANIFEST_FILENAME = "manifest.json"
DEFAULT_TOKENIZER_FILENAME = "tokenizer.json"


@dataclass(frozen=True)
class AssetBundle:
    """Encapsulates verified paths and metadata for an offline model asset bundle."""
    model_path: Path
    manifest_path: Path
    signature_path: Optional[Path]
    tokenizer_path: Path
    manifest_data: dict

    @property
    def model_version(self) -> str:
        return self.manifest_data.get("model_version", "unknown")

    @property
    def model_card(self) -> dict:
        return self.manifest_data.get("model_card", {})


class ModelAssetManager:
    """
    Air-gapped model asset resolution and integrity verification manager.
    Guarantees zero outbound network sockets or telemetry egress.
    """

    @classmethod
    def get_search_paths(cls) -> List[Path]:
        """
        Returns the ordered list of directories searched for model assets:
        1. $VIBESEC_MODEL_DIR or parent of $VIBESEC_MODEL_PATH
        2. vibesec/triage/models/ (packaged bundle inside wheel)
        3. ~/.cache/vibesec/models/ (local user cache)
        4. <project_root>/artifacts/triage_model/ (dev artifacts)
        """
        paths: List[Path] = []

        # Tier 1: Environment variable overrides
        env_model_path = os.environ.get("VIBESEC_MODEL_PATH")
        if env_model_path:
            p = Path(env_model_path).resolve()
            paths.append(p.parent if p.is_file() else p)

        env_model_dir = os.environ.get("VIBESEC_MODEL_DIR")
        if env_model_dir:
            paths.append(Path(env_model_dir).resolve())

        # Tier 2: Packaged bundle assets
        package_models_dir = Path(__file__).resolve().parent / "models"
        paths.append(package_models_dir)

        # Tier 3: Local cache directory
        cache_dir = Path.home() / ".cache" / "vibesec" / "models"
        paths.append(cache_dir)

        # Tier 4: Workspace artifacts directory
        workspace_artifacts_dir = Path.cwd() / "artifacts" / "triage_model"
        paths.append(workspace_artifacts_dir)

        return paths

    @classmethod
    def resolve_asset_dir(cls, custom_dir: Optional[Path] = None) -> Optional[Path]:
        """
        Locates the directory containing valid model assets.
        Checks for the existence of DEFAULT_MODEL_FILENAME.
        """
        if custom_dir:
            p = Path(custom_dir).resolve()
            if (p / DEFAULT_MODEL_FILENAME).is_file():
                return p
            return None

        for search_dir in cls.get_search_paths():
            if search_dir.is_dir() and (search_dir / DEFAULT_MODEL_FILENAME).is_file():
                return search_dir

        return None

    @classmethod
    def get_model_path(cls, model_dir: Optional[Path] = None) -> Path:
        """
        Resolves the path to vibesec_triage_int8.onnx.
        Raises FileNotFoundError if model cannot be located.
        """
        resolved_dir = cls.resolve_asset_dir(model_dir)
        if not resolved_dir:
            raise FileNotFoundError(
                f"VibeSec triage ONNX model ('{DEFAULT_MODEL_FILENAME}') not found. "
                f"Searched: {[str(p) for p in cls.get_search_paths()]}"
            )
        return resolved_dir / DEFAULT_MODEL_FILENAME

    @classmethod
    def get_manifest_path(cls, model_dir: Optional[Path] = None) -> Optional[Path]:
        """Resolves path to manifest.json if present in the asset directory."""
        resolved_dir = cls.resolve_asset_dir(model_dir)
        if resolved_dir:
            p = resolved_dir / DEFAULT_MANIFEST_FILENAME
            if p.is_file():
                return p
        return None

    @classmethod
    def get_signature_path(cls, model_dir: Optional[Path] = None) -> Optional[Path]:
        """Resolves path to vibesec_triage_int8.onnx.sig if present."""
        resolved_dir = cls.resolve_asset_dir(model_dir)
        if resolved_dir:
            p = resolved_dir / DEFAULT_SIGNATURE_FILENAME
            if p.is_file():
                return p
        return None

    @classmethod
    def get_tokenizer_path(cls, model_dir: Optional[Path] = None) -> Path:
        """
        Resolves path to tokenizer.json.
        Raises FileNotFoundError if tokenizer is missing.
        """
        resolved_dir = cls.resolve_asset_dir(model_dir)
        if resolved_dir:
            p = resolved_dir / DEFAULT_TOKENIZER_FILENAME
            if p.is_file():
                return p

        # Check fallback to artifacts/triage_model/tokenizer.json
        fallback = Path.cwd() / "artifacts" / "triage_model" / "tokenizer.json"
        if fallback.is_file():
            return fallback

        raise FileNotFoundError(
            f"VibeSec offline tokenizer ('{DEFAULT_TOKENIZER_FILENAME}') not found."
        )

    @classmethod
    def load_manifest(cls, manifest_path: Optional[Path] = None) -> dict:
        """Loads and parses manifest.json, raising MalformedAssetError if invalid."""
        path = manifest_path or cls.get_manifest_path()
        if not path or not path.is_file():
            raise MalformedAssetError(f"Manifest file not found: {path}")

        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise MalformedAssetError(f"Failed to parse manifest at {path}: {exc}") from exc

    @classmethod
    def verify_integrity(
        cls,
        model_path: Optional[Path] = None,
        public_key_hex: str = CYBEREICHE_PUBLIC_KEY_HEX,
        min_size_bytes: int = DEFAULT_MIN_MODEL_SIZE_BYTES,
    ) -> bool:
        """
        Verifies model integrity against manifest.json using Ed25519 signature.
        Fail-closed: returns False on any verification error. Never raises uncaught exceptions.
        """
        try:
            target_model = model_path or cls.get_model_path()
            target_manifest = target_model.parent / DEFAULT_MANIFEST_FILENAME

            verified, reason = verify_model_integrity(
                model_path=target_model,
                manifest_path=target_manifest,
                public_key_hex=public_key_hex,
                min_size_bytes=min_size_bytes,
            )
            if not verified:
                logger.warning(f"Model integrity verification failed: {reason}")
            return verified
        except Exception as exc:
            logger.warning(f"Integrity check failed with unexpected exception: {exc}")
            return False

    @classmethod
    def verify_full_bundle(
        cls,
        model_dir: Optional[Path] = None,
        public_key_hex: str = CYBEREICHE_PUBLIC_KEY_HEX,
    ) -> Tuple[bool, str, Optional[AssetBundle]]:
        """
        Verifies all assets in the bundle (ONNX model, tokenizer, and signatures).
        Returns (is_valid, reason_message, asset_bundle_or_none).
        """
        resolved_dir = cls.resolve_asset_dir(model_dir)
        if not resolved_dir:
            return False, "Asset directory not found.", None

        model_path = resolved_dir / DEFAULT_MODEL_FILENAME
        manifest_path = resolved_dir / DEFAULT_MANIFEST_FILENAME
        tokenizer_path = resolved_dir / DEFAULT_TOKENIZER_FILENAME
        sig_path = resolved_dir / DEFAULT_SIGNATURE_FILENAME
        signature_path = sig_path if sig_path.is_file() else None

        # 1. Verify model integrity via crypto engine
        valid_model, reason = verify_model_integrity(
            model_path=model_path,
            manifest_path=manifest_path,
            public_key_hex=public_key_hex,
        )
        if not valid_model:
            return False, f"Model verification failed: {reason}", None

        # 2. Verify tokenizer existence
        if not tokenizer_path.is_file():
            return False, f"Tokenizer file missing: {tokenizer_path}", None

        manifest = cls.load_manifest(manifest_path)

        # 3. Optional tokenizer hash validation if declared in manifest
        tok_artifact = manifest.get("artifacts", {}).get("tokenizer", {})
        expected_tok_hash = tok_artifact.get("sha256", "").strip().lower()
        if expected_tok_hash:
            actual_tok_hash = compute_sha256(tokenizer_path)
            if actual_tok_hash != expected_tok_hash:
                return False, f"Tokenizer SHA-256 mismatch: expected {expected_tok_hash}, got {actual_tok_hash}", None

            tok_sig = tok_artifact.get("signature", "").strip()
            if tok_sig and not verify_signature(actual_tok_hash.encode("utf-8"), tok_sig, public_key_hex):
                return False, "Tokenizer cryptographic signature verification failed!", None

        bundle = AssetBundle(
            model_path=model_path,
            manifest_path=manifest_path,
            signature_path=signature_path,
            tokenizer_path=tokenizer_path,
            manifest_data=manifest,
        )
        return True, "All assets verified successfully.", bundle

    @classmethod
    def get_asset_bundle(
        cls,
        model_dir: Optional[Path] = None,
        verify: bool = True,
        public_key_hex: str = CYBEREICHE_PUBLIC_KEY_HEX,
    ) -> Optional[AssetBundle]:
        """
        High-level safe entry point for scanners and triage oracle:
        Resolves asset directory and returns AssetBundle.
        If assets are missing or verification fails, logs an informational warning
        and returns None (fail-open mode), guaranteeing zero network activity.
        """
        resolved_dir = cls.resolve_asset_dir(model_dir)
        if not resolved_dir:
            logger.info("Local triage model assets not found. Falling back to standard SAST scanning.")
            return None

        if verify:
            valid, reason, bundle = cls.verify_full_bundle(resolved_dir, public_key_hex)
            if not valid:
                logger.warning(f"Triage model asset verification failed ({reason}). Triage disabled.")
                return None
            return bundle

        # Unverified bundle load (internal diagnostics only)
        try:
            return AssetBundle(
                model_path=resolved_dir / DEFAULT_MODEL_FILENAME,
                manifest_path=resolved_dir / DEFAULT_MANIFEST_FILENAME,
                signature_path=cls.get_signature_path(resolved_dir),
                tokenizer_path=cls.get_tokenizer_path(resolved_dir),
                manifest_data=cls.load_manifest(resolved_dir / DEFAULT_MANIFEST_FILENAME),
            )
        except Exception as exc:
            logger.warning(f"Could not load asset bundle: {exc}")
            return None
