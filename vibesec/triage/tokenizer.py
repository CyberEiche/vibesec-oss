"""
vibesec/triage/tokenizer.py - Air-Gapped Pure Local Tokenizer Loader

Provides high-performance, 100% offline tokenization for the VibeSec triage model
using tokenizers.Tokenizer.from_file() without any Hugging Face Hub calls,
network socket instantiation, or cloud telemetry leaks.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np
from tokenizers import Tokenizer
from tokenizers.models import BPE, WordPiece

logger = logging.getLogger(__name__)

# Default model directory for packaged triage assets
DEFAULT_MODEL_DIR = Path(__file__).resolve().parent / "models"
FALLBACK_ARTIFACTS_DIR = Path(__file__).resolve().parents[2] / "artifacts" / "triage_model"


class TokenizerLoadError(RuntimeError):
    """Raised when local tokenizer assets cannot be located or loaded."""
    pass


class LocalTokenizer:
    """
    Air-gapped local tokenizer wrapper guaranteeing zero remote network access.
    
    Loads directly from bundled local assets (tokenizer.json, vocab.txt, or vocab.json+merges.txt)
    and formats inputs to match ONNX Runtime input signatures (input_ids, attention_mask).
    """

    def __init__(
        self,
        model_dir: Optional[Union[str, Path]] = None,
        tokenizer_file: Optional[Union[str, Path]] = None,
        max_length: int = 256,
        pad_to_max_length: bool = False,
    ):
        self.max_length = max_length
        self.pad_to_max_length = pad_to_max_length
        self.tokenizer = self._load_tokenizer(model_dir=model_dir, tokenizer_file=tokenizer_file)

        # Cache special token IDs
        self.pad_token_id = self.tokenizer.token_to_id("[PAD]")
        if self.pad_token_id is None:
            self.pad_token_id = 0
            
        self.cls_token_id = self.tokenizer.token_to_id("[CLS]")
        if self.cls_token_id is None:
            self.cls_token_id = 101

        self.sep_token_id = self.tokenizer.token_to_id("[SEP]")
        if self.sep_token_id is None:
            self.sep_token_id = 102

        self.unk_token_id = self.tokenizer.token_to_id("[UNK]")
        if self.unk_token_id is None:
            self.unk_token_id = 100

        self.vocab_size = self.tokenizer.get_vocab_size()

    def _resolve_asset_path(self, model_dir: Optional[Union[str, Path]], filename: str) -> Optional[Path]:
        """Resolves local asset path according to air-gap resolution hierarchy."""
        candidates = []
        if model_dir:
            candidates.append(Path(model_dir) / filename)
        
        env_model_dir = os.environ.get("VIBESEC_MODEL_DIR")
        if env_model_dir:
            candidates.append(Path(env_model_dir) / filename)

        candidates.append(DEFAULT_MODEL_DIR / filename)
        candidates.append(FALLBACK_ARTIFACTS_DIR / filename)

        for candidate in candidates:
            if candidate.is_file():
                return candidate
        return None

    def _load_tokenizer(
        self,
        model_dir: Optional[Union[str, Path]] = None,
        tokenizer_file: Optional[Union[str, Path]] = None,
    ) -> Tokenizer:
        """Loads tokenizer using pure local file operations (zero socket/Hub calls)."""
        # 1. Primary: Direct tokenizer_file if specified
        if tokenizer_file:
            path = Path(tokenizer_file)
            if path.is_file():
                logger.info(f"Loading local tokenizer from specified file: {path}")
                return Tokenizer.from_file(str(path))
            raise TokenizerLoadError(f"Specified tokenizer_file does not exist: {path}")

        # 2. Canonical: tokenizer.json in resolved model directory
        json_path = self._resolve_asset_path(model_dir, "tokenizer.json")
        if json_path and json_path.is_file():
            logger.info(f"Loading local tokenizer from canonical asset: {json_path}")
            return Tokenizer.from_file(str(json_path))

        # 3. Fallback: WordPiece from vocab.txt
        vocab_txt_path = self._resolve_asset_path(model_dir, "vocab.txt")
        if vocab_txt_path and vocab_txt_path.is_file():
            logger.info(f"Building local WordPiece tokenizer from {vocab_txt_path}")
            wp = WordPiece.from_file(str(vocab_txt_path), unk_token="[UNK]")
            tok = Tokenizer(wp)
            return tok

        # 4. Fallback: BPE from vocab.json + merges.txt
        vocab_json_path = self._resolve_asset_path(model_dir, "vocab.json")
        merges_path = self._resolve_asset_path(model_dir, "merges.txt")
        if vocab_json_path and vocab_json_path.is_file() and merges_path and merges_path.is_file():
            try:
                logger.info(f"Building local BPE tokenizer from {vocab_json_path} and {merges_path}")
                bpe = BPE.from_file(str(vocab_json_path), str(merges_path), unk_token="[UNK]")
                return Tokenizer(bpe)
            except Exception as e:
                logger.warning(f"BPE construction failed ({e}), continuing fallback search.")

        raise TokenizerLoadError(
            "Air-gapped tokenizer loading failed: No local tokenizer assets (tokenizer.json, "
            "vocab.txt, or vocab.json+merges.txt) found in packaged models or artifacts. "
            "Outbound network calls to Hugging Face Hub are strictly forbidden in air-gapped mode."
        )

    def format_input(self, cwe: str, severity: str, file_path: str, code_snippet: str) -> str:
        """
        Formats finding metadata and code context into canonical model input text.
        Applies input bounding (max 2,048 characters) to mitigate Tokenizer Bomb DoS.
        Sanitizes lone Unicode surrogates to prevent PyO3 FFI TypeErrors.
        """
        clean_cwe = str(cwe).encode("utf-8", "replace").decode("utf-8").strip().upper()
        clean_sev = str(severity).encode("utf-8", "replace").decode("utf-8").strip().upper()
        clean_file = str(file_path).encode("utf-8", "replace").decode("utf-8").strip()
        clean_snippet = str(code_snippet).encode("utf-8", "replace").decode("utf-8")

        # Hard length bounding to prevent memory exhaustion (STRIDE Threat D / BSI APP.6)
        if len(clean_snippet) > 2048:
            clean_snippet = clean_snippet[:2048]

        header = f"CWE: {clean_cwe} | SEV: {clean_sev} | FILE: {clean_file}"
        return f"{header}\n{clean_snippet}"

    def encode(self, text: str) -> Dict[str, np.ndarray]:
        """Encodes a single text sequence into ONNX-ready numpy arrays of shape (1, seq_len)."""
        return self.encode_batch([text])

    def encode_batch(self, texts: List[str]) -> Dict[str, np.ndarray]:
        """
        Encodes a batch of text sequences with truncation and padding.
        Returns dict with input_ids and attention_mask as int64 numpy arrays matching
        ONNX Runtime input signatures.
        """
        if not texts:
            return {
                "input_ids": np.empty((0, 0), dtype=np.int64),
                "attention_mask": np.empty((0, 0), dtype=np.int64),
            }

        # Sanitize lone surrogates and apply defensive length bounding (max 4,096 chars)
        sanitized_texts: List[str] = []
        for t in texts:
            if not isinstance(t, str):
                t = str(t)
            # Sanitize surrogates to prevent PyO3 Rust FFI TypeError
            t = t.encode("utf-8", "replace").decode("utf-8")
            # Defensively bound length to prevent Tokenizer Bomb DoS
            if len(t) > 4096:
                t = t[:4096]
            sanitized_texts.append(t)

        # Configure truncation
        self.tokenizer.enable_truncation(max_length=self.max_length)

        # Configure padding (dynamic to longest sequence in batch or fixed max_length)
        if self.pad_to_max_length:
            self.tokenizer.enable_padding(
                length=self.max_length,
                pad_id=self.pad_token_id,
                pad_token="[PAD]",
            )
        else:
            self.tokenizer.enable_padding(
                pad_id=self.pad_token_id,
                pad_token="[PAD]",
            )

        encodings = self.tokenizer.encode_batch(sanitized_texts)

        input_ids = np.array([enc.ids for enc in encodings], dtype=np.int64)
        attention_mask = np.array([enc.attention_mask for enc in encodings], dtype=np.int64)

        return {
            "input_ids": input_ids,
            "attention_mask": attention_mask,
        }
