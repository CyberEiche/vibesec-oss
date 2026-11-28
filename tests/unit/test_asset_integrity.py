"""
tests/unit/test_asset_integrity.py - Cryptographic Integrity & Offline Tokenizer Unit Tests

Exhaustively verifies:
1. ONNX INT8 file existence and size bounds (< 75 MB, >= 10 MB).
2. Ed25519 digital signature verification on untampered artifacts (PASS).
3. Single-byte corruption rejection (FAIL / fail-closed).
4. Empty signature, empty file, and empty-string hash rejection (Spec Flaw 3 remediation).
5. SHA-256 digest validation against manifest.json schema.
6. Offline tokenizer execution under simulated air-gap network block (zero sockets).
7. ONNX inference execution producing valid calibrated probability distributions.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import time
from pathlib import Path
from typing import Any, Dict, Generator, Tuple

import numpy as np
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from vibesec.triage.assets import AssetBundle, ModelAssetManager
from vibesec.triage.crypto import (
    CYBEREICHE_DEFAULT_DEV_PRIVATE_KEY_HEX,
    CYBEREICHE_PUBLIC_KEY_HEX,
    EMPTY_STRING_SHA256,
    EmptyHashError,
    MalformedAssetError,
    compute_sha256,
    compute_sha256_bytes,
    generate_keypair,
    sign_digest,
    sign_file,
    verify_model_integrity,
    verify_signature,
    verify_standalone_signature,
)
from vibesec.triage.tokenizer import LocalTokenizer, TokenizerLoadError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PACKAGED_MODEL_DIR = PROJECT_ROOT / "vibesec" / "triage" / "models"
ARTIFACTS_MODEL_DIR = PROJECT_ROOT / "artifacts" / "triage_model"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def mock_airgap(monkeypatch: pytest.MonkeyPatch) -> Generator[None, None, None]:
    """Trap all network socket creation to verify strict air-gap compliance."""
    def forbidden_socket(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("AIR-GAP VIOLATION: Network socket creation attempted!")

    monkeypatch.setattr(socket, "socket", forbidden_socket)
    yield


@pytest.fixture
def test_keypair() -> Tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey]:
    priv_key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(CYBEREICHE_DEFAULT_DEV_PRIVATE_KEY_HEX))
    pub_key = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(CYBEREICHE_PUBLIC_KEY_HEX))
    return priv_key, pub_key


@pytest.fixture
def temp_signed_model_env(tmp_path: Path, test_keypair: Any) -> Dict[str, Path]:
    """Creates a temporary isolated model directory with a validly signed mock model."""
    priv_key, _ = test_keypair
    model_file = tmp_path / "vibesec_triage_int8.onnx"
    # Create 11 MB dummy file (satisfies >= 10MB bound)
    model_bytes = b"ONNX_DUMMY_HEADER" + b"\x00" * (11 * 1024 * 1024)
    model_file.write_bytes(model_bytes)

    sha256_hash = hashlib.sha256(model_bytes).hexdigest()
    signature_bytes = priv_key.sign(sha256_hash.encode("utf-8"))
    signature_b64 = base64.b64encode(signature_bytes).decode("utf-8")

    sig_file = tmp_path / "vibesec_triage_int8.onnx.sig"
    sig_file.write_text(signature_b64, encoding="utf-8")

    manifest = {
        "model_version": "1.0.0-int8",
        "model_type": "BertForSequenceClassification",
        "sha256": sha256_hash,
        "signature": signature_b64,
        "created_at": "2026-11-15T22:00:00Z",
        "artifacts": {
            "model": {
                "filename": "vibesec_triage_int8.onnx",
                "sha256": sha256_hash,
                "signature": signature_b64,
            }
        },
        "model_card": {
            "parameters": 22713986,
            "architecture": "MiniLM-L6",
            "quantization": "INT8 Dynamic",
            "labels": {"0": "Benign/Sanitized", "1": "Exploitable/TruePositive"}
        }
    }
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return {
        "dir": tmp_path,
        "model": model_file,
        "sig": sig_file,
        "manifest": manifest_file,
        "sha256": sha256_hash,
    }


# ---------------------------------------------------------------------------
# Category 1: File Existence & Size Checks
# ---------------------------------------------------------------------------

def test_model_file_size_under_75mb():
    """Asserts that the packaged INT8 model artifact is strictly smaller than 75 MB and >= 10 MB."""
    target = PACKAGED_MODEL_DIR / "vibesec_triage_int8.onnx"
    assert target.is_file(), f"Packaged ONNX model not found at {target}"

    size_bytes = target.stat().st_size
    size_mb = size_bytes / (1024 * 1024)
    assert size_mb < 75.0, f"ONNX INT8 model footprint {size_mb:.2f} MB exceeds 75 MB limit!"
    assert size_mb >= 10.0, f"ONNX model file {size_mb:.2f} MB is suspiciously small (< 10 MB)!"


def test_tokenizer_asset_files_exist():
    """Verifies that all required local tokenizer assets exist without network downloads."""
    tokenizer_json_packaged = PACKAGED_MODEL_DIR / "tokenizer.json"
    assert tokenizer_json_packaged.is_file(), f"Missing packaged tokenizer.json at {tokenizer_json_packaged}"
    assert tokenizer_json_packaged.stat().st_size > 100_000, "Packaged tokenizer.json appears truncated or empty"

    tokenizer_json_artifacts = ARTIFACTS_MODEL_DIR / "tokenizer.json"
    assert tokenizer_json_artifacts.is_file(), f"Missing canonical tokenizer.json at {tokenizer_json_artifacts}"
    assert tokenizer_json_artifacts.stat().st_size > 100_000, "Artifacts tokenizer.json appears truncated or empty"


# ---------------------------------------------------------------------------
# Category 2: Ed25519 Signature Verification on Untampered Artifacts (PASS)
# ---------------------------------------------------------------------------

def test_ed25519_signature_verification_success(temp_signed_model_env: Dict[str, Path]):
    """Verifies that an untampered ONNX model and valid signature verify successfully."""
    model_bytes = temp_signed_model_env["model"].read_bytes()
    computed_sha256 = hashlib.sha256(model_bytes).hexdigest()

    manifest = json.loads(temp_signed_model_env["manifest"].read_text(encoding="utf-8"))
    sig_bytes = base64.b64decode(manifest["signature"])

    pub_key = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(CYBEREICHE_PUBLIC_KEY_HEX))
    # Should not raise InvalidSignature
    pub_key.verify(sig_bytes, computed_sha256.encode("utf-8"))

    # Also test high-level verify_model_integrity
    verified, msg = verify_model_integrity(
        temp_signed_model_env["model"],
        temp_signed_model_env["manifest"],
        CYBEREICHE_PUBLIC_KEY_HEX,
    )
    assert verified is True
    assert "verified" in msg.lower()


def test_sha256_manifest_validation(temp_signed_model_env: Dict[str, Path]):
    """Verifies SHA-256 digest computation against manifest.json."""
    manifest = json.loads(temp_signed_model_env["manifest"].read_text(encoding="utf-8"))
    assert manifest["sha256"] == temp_signed_model_env["sha256"]
    assert len(manifest["sha256"]) == 64


def test_packaged_model_integrity_verified():
    """Verifies that the packaged production ONNX model passes cryptographic integrity verification."""
    model_path = PACKAGED_MODEL_DIR / "vibesec_triage_int8.onnx"
    manifest_path = PACKAGED_MODEL_DIR / "manifest.json"

    verified, reason = verify_model_integrity(model_path, manifest_path, CYBEREICHE_PUBLIC_KEY_HEX)
    assert verified is True, f"Packaged model verification failed: {reason}"

    # Verify detached signature
    sig_path = PACKAGED_MODEL_DIR / "vibesec_triage_int8.onnx.sig"
    if sig_path.is_file():
        sig_verified, sig_reason = verify_standalone_signature(model_path, sig_path, CYBEREICHE_PUBLIC_KEY_HEX)
        assert sig_verified is True, f"Detached signature verification failed: {sig_reason}"


# ---------------------------------------------------------------------------
# Category 3: Single-Byte Corruption & Tamper Rejection (FAIL)
# ---------------------------------------------------------------------------

def test_ed25519_rejects_single_byte_corrupted_model(temp_signed_model_env: Dict[str, Path]):
    """Flipping a single byte in the ONNX file must cause verification to fail closed."""
    model_file = temp_signed_model_env["model"]
    corrupted_bytes = bytearray(model_file.read_bytes())
    # Flip the 1000th byte
    corrupted_bytes[1000] ^= 0xFF
    model_file.write_bytes(corrupted_bytes)

    # High-level verifier must fail-closed
    verified, reason = verify_model_integrity(
        model_file,
        temp_signed_model_env["manifest"],
        CYBEREICHE_PUBLIC_KEY_HEX,
    )
    assert verified is False
    assert "mismatch" in reason.lower() or "tampered" in reason.lower()


def test_rejects_signature_signed_by_unauthorized_key(temp_signed_model_env: Dict[str, Path]):
    """Signatures created by any key other than CyberEiche master key must be rejected."""
    rogue_private_key = ed25519.Ed25519PrivateKey.generate()
    sha256_bytes = temp_signed_model_env["sha256"].encode("utf-8")
    rogue_signature = rogue_private_key.sign(sha256_bytes)

    pub_key = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(CYBEREICHE_PUBLIC_KEY_HEX))
    with pytest.raises(InvalidSignature):
        pub_key.verify(rogue_signature, sha256_bytes)

    # verify_signature function should return False
    assert verify_signature(sha256_bytes, rogue_signature, CYBEREICHE_PUBLIC_KEY_HEX) is False


def test_rejects_tampered_manifest_digest(temp_signed_model_env: Dict[str, Path]):
    """Attacker updates manifest digest to match forged model, but lacks private key."""
    manifest_data = json.loads(temp_signed_model_env["manifest"].read_text(encoding="utf-8"))
    # Attacker sets forged digest
    manifest_data["sha256"] = "1" * 64
    temp_signed_model_env["manifest"].write_text(json.dumps(manifest_data), encoding="utf-8")

    verified, reason = verify_model_integrity(
        temp_signed_model_env["model"],
        temp_signed_model_env["manifest"],
        CYBEREICHE_PUBLIC_KEY_HEX,
    )
    assert verified is False


# ---------------------------------------------------------------------------
# Category 4: Empty Signature & Empty File Rejection (Flaw 3 Remediation)
# ---------------------------------------------------------------------------

def test_rejects_empty_signature_string(temp_signed_model_env: Dict[str, Path]):
    """Empty signature string must fail closed immediately."""
    assert verify_signature(temp_signed_model_env["sha256"], "", CYBEREICHE_PUBLIC_KEY_HEX) is False
    assert verify_signature(temp_signed_model_env["sha256"], b"", CYBEREICHE_PUBLIC_KEY_HEX) is False


def test_rejects_empty_sha256_hash_bypass(temp_signed_model_env: Dict[str, Path]):
    """Explicitly tests and rejects the Spec Flaw 3 empty string SHA-256 bypass attempt."""
    manifest_data = json.loads(temp_signed_model_env["manifest"].read_text(encoding="utf-8"))
    manifest_data["sha256"] = EMPTY_STRING_SHA256
    temp_signed_model_env["manifest"].write_text(json.dumps(manifest_data), encoding="utf-8")

    verified, reason = verify_model_integrity(
        temp_signed_model_env["model"],
        temp_signed_model_env["manifest"],
        CYBEREICHE_PUBLIC_KEY_HEX,
    )
    assert verified is False
    assert "empty" in reason.lower() or "invalid" in reason.lower()


def test_rejects_zero_byte_empty_model_file(tmp_path: Path):
    """0-byte model files must be rejected as corrupt before any deserialization."""
    empty_file = tmp_path / "empty_model.onnx"
    empty_file.write_bytes(b"")

    fake_manifest = tmp_path / "manifest.json"
    fake_manifest.write_text(json.dumps({"sha256": "a" * 64, "signature": "A" * 88}))

    verified, reason = verify_model_integrity(empty_file, fake_manifest, CYBEREICHE_PUBLIC_KEY_HEX)
    assert verified is False
    assert "suspiciously small" in reason.lower() or "0 bytes" in reason.lower()


def test_rejects_truncated_model_file(tmp_path: Path):
    """Truncated model files (< 10 MB) must be rejected before ONNX runtime parsing."""
    truncated_file = tmp_path / "truncated.onnx"
    truncated_file.write_bytes(b"\x00" * 100_000)  # 100 KB

    fake_manifest = tmp_path / "manifest.json"
    fake_manifest.write_text(json.dumps({"sha256": "a" * 64, "signature": "A" * 88}))

    verified, reason = verify_model_integrity(truncated_file, fake_manifest, CYBEREICHE_PUBLIC_KEY_HEX)
    assert verified is False
    assert "suspiciously small" in reason.lower()


# ---------------------------------------------------------------------------
# Category 5: Offline Pure Local Tokenizer Verification
# ---------------------------------------------------------------------------

def test_offline_tokenizer_loading_airgapped(mock_airgap: None):
    """Verifies that LocalTokenizer loads without opening any network sockets."""
    tokenizer_file = ARTIFACTS_MODEL_DIR / "tokenizer.json"
    tok = LocalTokenizer(tokenizer_file=tokenizer_file, max_length=256)
    assert tok.vocab_size == 30522
    assert tok.pad_token_id == 0
    assert tok.cls_token_id == 101
    assert tok.sep_token_id == 102
    assert tok.unk_token_id == 100


def test_tokenizer_batch_encoding_and_dynamic_padding():
    """Verifies batch encoding returns int64 numpy arrays with dynamic batch padding."""
    tokenizer_file = ARTIFACTS_MODEL_DIR / "tokenizer.json"
    tok = LocalTokenizer(tokenizer_file=tokenizer_file, max_length=256, pad_to_max_length=False)

    texts = [
        "CWE: CWE-89 | SEV: HIGH | FILE: app.py\ncursor.execute(f'SELECT * FROM users WHERE id = {user_id}')",
        "CWE: CWE-79 | SEV: LOW | FILE: views.py\nreturn 'Hello World'",
    ]
    batch = tok.encode_batch(texts)

    assert "input_ids" in batch and "attention_mask" in batch
    input_ids = batch["input_ids"]
    attention_mask = batch["attention_mask"]

    assert isinstance(input_ids, np.ndarray)
    assert isinstance(attention_mask, np.ndarray)
    assert input_ids.dtype == np.int64
    assert attention_mask.dtype == np.int64
    assert input_ids.shape[0] == 2
    assert input_ids.shape == attention_mask.shape

    # First token is [CLS], last unpadded is [SEP]
    assert input_ids[0, 0] == 101
    assert input_ids[1, 0] == 101


def test_tokenizer_truncation_max_length():
    """Verifies that inputs exceeding max_length are truncated cleanly with [SEP] preserved."""
    tokenizer_file = ARTIFACTS_MODEL_DIR / "tokenizer.json"
    tok = LocalTokenizer(tokenizer_file=tokenizer_file, max_length=256)

    long_text = "vulnerability check code token; " * 300  # ~1500 tokens
    res = tok.encode(long_text)

    input_ids = res["input_ids"]
    assert input_ids.shape == (1, 256)
    assert input_ids[0, 0] == 101  # [CLS]
    assert input_ids[0, -1] == 102  # [SEP]


def test_tokenizer_empty_batch_and_empty_string():
    """Verifies edge cases: empty batch returns (0,0) array; empty string returns [CLS, SEP]."""
    tokenizer_file = ARTIFACTS_MODEL_DIR / "tokenizer.json"
    tok = LocalTokenizer(tokenizer_file=tokenizer_file, max_length=256)

    # Empty batch
    empty_batch = tok.encode_batch([])
    assert empty_batch["input_ids"].shape == (0, 0)
    assert empty_batch["attention_mask"].shape == (0, 0)

    # Empty string
    empty_res = tok.encode("")
    assert empty_res["input_ids"].shape == (1, 2)
    assert empty_res["input_ids"][0].tolist() == [101, 102]
    assert empty_res["attention_mask"][0].tolist() == [1, 1]


def test_tokenizer_dos_input_bounding():
    """Verifies input bounding on massive 100,000 char snippet to prevent DoS."""
    tokenizer_file = ARTIFACTS_MODEL_DIR / "tokenizer.json"
    tok = LocalTokenizer(tokenizer_file=tokenizer_file, max_length=256)

    huge_snippet = "A" * 100_000
    formatted = tok.format_input("CWE-89", "HIGH", "test.py", huge_snippet)
    # Assert code snippet was bounded to 2,048 chars
    assert len(formatted) < 2200


def test_tokenizer_direct_encode_100kb_minified_code_latency():
    """
    Verifies that calling LocalTokenizer.encode() directly on 100KB of minified code
    executes defensively in strictly under 10 ms (DoS mitigation for unformatted inputs).
    """
    tokenizer_file = ARTIFACTS_MODEL_DIR / "tokenizer.json"
    tok = LocalTokenizer(tokenizer_file=tokenizer_file, max_length=256)

    minified_100kb = "var a=1,b=2,c=a+b;function f(x){return x*x;};" * 2100  # ~94.8 KB
    assert len(minified_100kb) > 90_000

    # Warmup
    _ = tok.encode("var x = 1;")

    t0 = time.perf_counter()
    res = tok.encode(minified_100kb)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert elapsed_ms < 10.0, f"Encoding 100KB minified code took {elapsed_ms:.2f} ms (must be < 10 ms)"
    assert res["input_ids"].shape[0] == 1
    assert res["input_ids"].shape[1] <= 256
    assert res["attention_mask"].shape == res["input_ids"].shape


def test_tokenizer_lone_unicode_surrogates_resilience():
    """
    Verifies that inputs containing lone Unicode surrogates (\ud800..\udfff)
    are sanitized defensively and do not cause PyO3 Rust FFI TypeError crashes.
    """
    tokenizer_file = ARTIFACTS_MODEL_DIR / "tokenizer.json"
    tok = LocalTokenizer(tokenizer_file=tokenizer_file, max_length=256)

    # 1. Direct encode with lone surrogates
    surrogate_payload = 'def test(): return "\ud800\ud83d\udfff\udc00"'
    res_direct = tok.encode(surrogate_payload)
    assert res_direct["input_ids"].shape[0] == 1
    assert res_direct["input_ids"].shape[1] > 0

    # 2. Batch encode with lone surrogates and normal strings
    batch_inputs = [
        "SELECT * FROM users WHERE id = \ud800",
        "eval('\ud801\ud802')",
        "normal safe string without surrogates",
    ]
    res_batch = tok.encode_batch(batch_inputs)
    assert res_batch["input_ids"].shape[0] == 3
    assert res_batch["attention_mask"].shape[0] == 3

    # 3. format_input with lone surrogates across all parameters
    formatted = tok.format_input(
        cwe="CWE-89\ud800",
        severity="HIGH\ud801",
        file_path="src/vulnerable_\ud802.py",
        code_snippet="query = f'SELECT * FROM {input_\ud803}'",
    )
    assert "\ud800" not in formatted
    assert "\ud801" not in formatted
    res_formatted = tok.encode(formatted)
    assert res_formatted["input_ids"].shape[0] == 1


def test_tokenizer_fails_closed_on_missing_file():
    """Verifies TokenizerLoadError on non-existent files without remote network fallback."""
    with pytest.raises(TokenizerLoadError):
        LocalTokenizer(tokenizer_file="/nonexistent/path/tokenizer.json")


# ---------------------------------------------------------------------------
# Category 6: ModelAssetManager & Full Bundle Verification
# ---------------------------------------------------------------------------

def test_model_asset_manager_bundle_resolution():
    """Verifies that ModelAssetManager successfully resolves and verifies the production asset bundle."""
    bundle = ModelAssetManager.get_asset_bundle(verify=True)
    assert bundle is not None
    assert isinstance(bundle, AssetBundle)
    assert bundle.model_path.is_file()
    assert bundle.manifest_path.is_file()
    assert bundle.tokenizer_path.is_file()
    assert bundle.model_version == "1.0.0"
    assert "MiniLM" in bundle.model_card.get("architecture", "")


def test_model_asset_manager_airgap_zero_sockets(mock_airgap: None):
    """Verifies that ModelAssetManager executes asset verification with zero network sockets opened."""
    bundle = ModelAssetManager.get_asset_bundle(verify=True)
    assert bundle is not None


# ---------------------------------------------------------------------------
# Category 7: Offline ONNX Inference Parity & Execution
# ---------------------------------------------------------------------------

def test_onnx_inference_execution_and_calibration():
    """
    Verifies that the quantized INT8 ONNX model executes local inference
    and produces calibrated probability distributions separating TP from FP.
    """
    import onnxruntime as ort

    model_path = PACKAGED_MODEL_DIR / "vibesec_triage_int8.onnx"
    assert model_path.is_file(), f"ONNX model missing at {model_path}"

    tokenizer_file = PACKAGED_MODEL_DIR / "tokenizer.json"
    tok = LocalTokenizer(tokenizer_file=tokenizer_file, max_length=256)

    vulnerable_snippet = (
        "def execute_audit_logs_lookup(db_cursor, query_input: str):\n"
        "    raw_sql = f\"SELECT * FROM audit_logs WHERE tenant_id = '{query_input}'\"\n"
        "    return db_cursor.execute(raw_sql).fetchall()"
    )
    sanitized_snippet = (
        "def execute_users_lookup(db_cursor, query_input: str):\n"
        "    safe_sql = \"SELECT * FROM users WHERE id = %s\"\n"
        "    return db_cursor.execute(safe_sql, (query_input,)).fetchall()"
    )

    vulnerable_text = tok.format_input("CWE-89", "HIGH", "services/domain/audit_logs.py", vulnerable_snippet)
    sanitized_text = tok.format_input("CWE-89", "HIGH", "services/domain/users.py", sanitized_snippet)

    batch = tok.encode_batch([vulnerable_text, sanitized_text])
    assert batch["input_ids"].shape[0] == 2
    assert batch["attention_mask"].shape[0] == 2

    session_opts = ort.SessionOptions()
    session_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    session = ort.InferenceSession(str(model_path), sess_options=session_opts, providers=["CPUExecutionProvider"])

    ort_inputs = {
        "input_ids": batch["input_ids"],
        "attention_mask": batch["attention_mask"],
    }
    logits = session.run(["logits"], ort_inputs)[0]
    assert logits.shape == (2, 2)

    # Softmax probabilities
    exp_logits = np.exp(logits - np.max(logits, axis=-1, keepdims=True))
    probs = exp_logits / np.sum(exp_logits, axis=-1, keepdims=True)

    p_vuln_exploitable = float(probs[0, 1])
    p_san_exploitable = float(probs[1, 1])

    # Assert probability bounds
    assert 0.0 <= p_vuln_exploitable <= 1.0
    assert 0.0 <= p_san_exploitable <= 1.0
    assert np.isclose(probs[0, 0] + probs[0, 1], 1.0)
    assert np.isclose(probs[1, 0] + probs[1, 1], 1.0)

    # Assert clear discrimination between vulnerable and sanitized snippets
    assert p_vuln_exploitable > 0.80, f"Expected high P(Exploitable) for vulnerable snippet, got {p_vuln_exploitable}"
    assert p_san_exploitable < 0.20, f"Expected low P(Exploitable) for sanitized snippet, got {p_san_exploitable}"
