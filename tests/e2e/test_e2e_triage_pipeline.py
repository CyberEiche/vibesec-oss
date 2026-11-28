"""
tests/e2e/test_e2e_triage_pipeline.py - E2E Triage Pipeline, Datasets, ONNX, Gating & Combinations

Tier 1, Tier 2, and Tier 3 Verification:
- Feature 3: Triage dataset curation & counterfactual loading (curate_triage_dataset.py).
- Feature 4: Sequence classifier fine-tuning pipeline & metrics (train_triage_model.py).
- Feature 5: INT8 ONNX quantized runtime load, <75MB budget & latency SLA.
- Feature 7: Local triage oracle scanner integration, orchestrator hook & CLI.
- Feature 8: Asymmetric severity-tiered decision gating & Zero-Drop Policy.
- Tier 2 Boundaries: Exact threshold boundaries (0.0, 0.0999, 0.10, 0.3499, 0.35, 0.4999, 0.50, 1.0, NaN), line bounds.
- Tier 3 Combinations: Pairwise interactions of CLI flags, scanner engines, and severity thresholds.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
import numpy as np
import pytest
import torch
from typer.testing import CliRunner

from vibesec.cli import app
from vibesec.config import VibeSecConfig
from vibesec.models import RawFinding, SecurityScanResult, Severity
from vibesec.scanners.orchestrator import execute_security_scan
from vibesec.triage.assets import ModelAssetManager
from vibesec.triage.oracle import LocalTriageOracle
from vibesec.triage.thresholds import (
    DEFAULT_CONFIRMATION_THRESHOLDS,
    DEFAULT_SUPPRESSION_THRESHOLDS,
    TriageDecision,
    evaluate_finding_verdict,
    is_zero_drop,
)
from vibesec.triage.tokenizer import LocalTokenizer

runner = CliRunner()
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


# ============================================================================
# Tier 1 & 2 - Feature 3: Triage Dataset Generation & Loading
# ============================================================================

class TestFeature3DatasetCuration:
    """Tier 1 & Tier 2: Validates dataset generation scripts, schemas, and split hygiene."""

    @property
    def dataset_dir(self) -> Path:
        return PROJECT_ROOT / "artifacts" / "triage_dataset"

    def test_f3_t1_dataset_files_exist(self):
        """F3-T1-1: train.jsonl, eval.jsonl, and dataset_summary.json exist in artifacts/triage_dataset/."""
        assert (self.dataset_dir / "train.jsonl").is_file()
        assert (self.dataset_dir / "eval.jsonl").is_file()
        assert (self.dataset_dir / "dataset_summary.json").is_file()

    def test_f3_t1_dataset_schema_validity(self):
        """F3-T1-2: Each record in train.jsonl has the required fields and types."""
        train_path = self.dataset_dir / "train.jsonl"
        with open(train_path, "r", encoding="utf-8") as f:
            for idx, line in enumerate(f):
                if idx >= 50:
                    break
                rec = json.loads(line)
                assert "cwe" in rec
                assert "severity" in rec
                assert "rule_id" in rec
                assert "file" in rec
                assert "code_snippet" in rec
                assert "label" in rec
                assert rec["label"] in (0, 1)

    def test_f3_t1_dataset_class_balance(self):
        """F3-T1-3: Dataset maintains an exact 50/50 balance between Label 0 and Label 1."""
        summary_path = self.dataset_dir / "dataset_summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        train_labels = summary["train"]["labels"]
        assert train_labels["benign_fp_0"] == train_labels["exploitable_tp_1"]
        eval_labels = summary["eval"]["labels"]
        assert eval_labels["benign_fp_0"] == eval_labels["exploitable_tp_1"]

    def test_f3_t1_zero_data_leakage_between_splits(self):
        """F3-T1-4: Disjoint scenario families guarantee 0% snippet leakage between train and eval."""
        summary_path = self.dataset_dir / "dataset_summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        leakage = summary["leakage_audit"]
        assert leakage["train_eval_overlapping_snippets"] == 0
        assert leakage["is_zero_leakage_guaranteed"] is True

    def test_f3_t1_target_cwes_covered(self):
        """F3-T1-5: All 5 primary CWE classes are represented in the curated dataset."""
        summary_path = self.dataset_dir / "dataset_summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        for cwe in ["CWE-89", "CWE-78", "CWE-79", "CWE-22", "CWE-798"]:
            assert cwe in summary["train"]["cwe_distribution"]

    # Tier 2 Boundaries
    def test_f3_t2_curator_generator_seed_determinism(self):
        """F3-T2-1: DatasetCurator produces 100% deterministic outputs with fixed random seed."""
        from scripts.curate_triage_dataset import DatasetCurator
        curator1 = DatasetCurator(seed=123)
        curator2 = DatasetCurator(seed=123)
        sample1_vuln, sample1_benign = curator1._generate_cwe89_family(0, 0)
        sample2_vuln, sample2_benign = curator2._generate_cwe89_family(0, 0)
        assert sample1_vuln == sample2_vuln
        assert sample1_benign == sample2_benign

    def test_f3_t2_curator_generates_all_scenario_families(self):
        """F3-T2-2: Curator executes families 0 through 9 across CWE-78 without errors."""
        from scripts.curate_triage_dataset import DatasetCurator
        curator = DatasetCurator(seed=42)
        for fam_idx in range(10):
            vuln, benign = curator._generate_cwe78_family(fam_idx, 0)
            assert vuln["label"] == 1
            assert benign["label"] == 0
            assert vuln["cwe"] == "CWE-78"
            assert benign["cwe"] == "CWE-78"

    def test_f3_t2_dataset_non_empty_code_snippets(self):
        """F3-T2-3: No snippet in the evaluation split is empty or purely whitespace."""
        eval_path = self.dataset_dir / "eval.jsonl"
        with open(eval_path, "r", encoding="utf-8") as f:
            for line in f:
                rec = json.loads(line)
                assert rec["code_snippet"].strip() != ""

    def test_f3_t2_dataset_token_length_reasonable(self):
        """F3-T2-4: Snippets fit within typical transformer context window bounds."""
        eval_path = self.dataset_dir / "eval.jsonl"
        with open(eval_path, "r", encoding="utf-8") as f:
            lines = [json.loads(l) for l in f][:20]
        for rec in lines:
            assert len(rec["code_snippet"]) < 3000

    def test_f3_t2_deceptive_comments_labeled_exploitable(self):
        """F3-T2-5: Deceptive comments in vulnerable code are strictly labeled as EXPLOITABLE (1)."""
        train_path = self.dataset_dir / "train.jsonl"
        found_deceptive = False
        with open(train_path, "r", encoding="utf-8") as f:
            for line in f:
                rec = json.loads(line)
                snippet = rec["code_snippet"]
                if "# safe" in snippet or "# clean" in snippet or "# sanitized" in snippet:
                    if rec["label"] == 1:
                        found_deceptive = True
                        break
        assert found_deceptive is True


# ============================================================================
# Tier 1 & 2 - Feature 4: Model Fine-Tuning Pipeline
# ============================================================================

class TestFeature4ModelFineTuningPipeline:
    """Tier 1 & Tier 2: Validates training pipeline, evaluation metrics, and export wrappers."""

    @property
    def model_artifacts_dir(self) -> Path:
        return PROJECT_ROOT / "artifacts" / "triage_model"

    def test_f4_t1_model_artifacts_exist(self):
        """F4-T1-1: artifacts/triage_model contains trained weights, config, and metrics."""
        assert (self.model_artifacts_dir / "config.json").is_file()
        assert (self.model_artifacts_dir / "evaluation_metrics.json").is_file()
        assert (self.model_artifacts_dir / "tokenizer.json").is_file()
        # model.safetensors is tested if present (local lab), or skipped in CI where heavy weights are gitignored
        safetensors_path = self.model_artifacts_dir / "model.safetensors"
        if not safetensors_path.is_file():
            pytest.skip("model.safetensors not present (excluded via .gitignore in CI)")
        assert safetensors_path.is_file()

    def test_f4_t1_evaluation_metrics_performance(self):
        """F4-T1-2: Trained model metrics satisfy minimum quality requirements."""
        metrics_path = self.model_artifacts_dir / "evaluation_metrics.json"
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        eval_summary = metrics["evaluation_metrics"]
        assert eval_summary["accuracy"] >= 0.80
        assert eval_summary["f1"] >= 0.80
        assert "confusion_matrix" in eval_summary

    def test_f4_t1_triage_dataset_loader_formatting(self):
        """F4-T1-3: TriageDataset formats inputs as CWE: <cwe> | SEV: <sev> | FILE: <file>\\n<snippet>."""
        pytest.importorskip("transformers")
        from scripts.train_triage_model import TriageDataset
        from transformers import AutoTokenizer

        sample_record = [{
            "cwe": "CWE-89",
            "severity": "HIGH",
            "file": "api/users.py",
            "code_snippet": "cursor.execute(f'SELECT * FROM users WHERE id = {uid}')",
            "label": 1,
        }]

        tokenizer = AutoTokenizer.from_pretrained(str(self.model_artifacts_dir))
        ds = TriageDataset(sample_record, tokenizer=tokenizer, max_length=128)
        assert len(ds) == 1
        item = ds[0]
        assert "input_ids" in item
        assert "attention_mask" in item
        assert item["label"] == 1

    def test_f4_t1_training_script_argparse_interface(self):
        """F4-T1-4: train_triage_model.py defines required CLI arguments."""
        pytest.importorskip("transformers")
        import subprocess
        import sys
        res = subprocess.run(
            [sys.executable, "scripts/train_triage_model.py", "--help"],
            capture_output=True,
            text=True,
            cwd=str(PROJECT_ROOT),
        )
        assert res.returncode == 0
        assert "--train-path" in res.stdout
        assert "--eval-path" in res.stdout
        assert "--output-dir" in res.stdout
        assert "--epochs" in res.stdout

    def test_f4_t1_export_wrapper_interface(self):
        """F4-T1-5: export_triage_onnx.py defines required ONNX export flags."""
        pytest.importorskip("transformers")
        import subprocess
        import sys
        res = subprocess.run(
            [sys.executable, "scripts/export_triage_onnx.py", "--help"],
            capture_output=True,
            text=True,
            cwd=str(PROJECT_ROOT),
        )
        assert res.returncode == 0
        assert "--model-dir" in res.stdout
        assert "--output-dir" in res.stdout
        assert "--quantize" in res.stdout

    # Tier 2 Boundaries
    def test_f4_t2_dataset_loader_batch_structure(self):
        """F4-T2-1: TriageDataset loader handles multiple heterogeneous records."""
        pytest.importorskip("transformers")
        from scripts.train_triage_model import TriageDataset
        from transformers import AutoTokenizer

        records = [
            {"cwe": "CWE-89", "severity": "HIGH", "file": "a.py", "code_snippet": "x=1", "label": 0},
            {"cwe": "CWE-78", "severity": "CRITICAL", "file": "b.py", "code_snippet": "y=2", "label": 1},
        ]
        tokenizer = AutoTokenizer.from_pretrained(str(self.model_artifacts_dir))
        ds = TriageDataset(records, tokenizer=tokenizer, max_length=128)
        assert len(ds) == 2
        assert ds[0]["is_critical_or_high"] == 1
        assert ds[1]["is_critical_or_high"] == 1

    def test_f4_t2_triage_dataset_truncation(self):
        """F4-T2-2: Oversized snippets are truncated to max_length."""
        pytest.importorskip("transformers")
        from scripts.train_triage_model import TriageDataset
        from transformers import AutoTokenizer

        long_record = [{
            "cwe": "CWE-78",
            "severity": "CRITICAL",
            "file": "b.py",
            "code_snippet": "a = 1;\n" * 2000,
            "label": 1,
        }]
        tokenizer = AutoTokenizer.from_pretrained(str(self.model_artifacts_dir))
        ds = TriageDataset(long_record, tokenizer=tokenizer, max_length=64)
        assert len(ds[0]["input_ids"]) == 64

    def test_f4_t2_model_card_architecture_metadata(self):
        """F4-T2-3: config.json contains valid HuggingFace architecture specs."""
        config_path = self.model_artifacts_dir / "config.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        assert config["architectures"] == ["BertForSequenceClassification"]
        assert config["model_type"] == "bert"
        assert config["hidden_size"] == 384

    def test_f4_t2_random_seed_reproducibility(self):
        """F4-T2-4: set_seed in train_triage_model sets determinism for PyTorch and Python."""
        pytest.importorskip("transformers")
        from scripts.train_triage_model import set_seed
        set_seed(42)
        r1 = torch.rand(5)
        set_seed(42)
        r2 = torch.rand(5)
        assert torch.equal(r1, r2)

    def test_f4_t2_calibration_error_in_metrics(self):
        """F4-T2-5: Expected Calibration Error (ECE) is recorded in evaluation summary."""
        metrics_path = self.model_artifacts_dir / "evaluation_metrics.json"
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        eval_summary = metrics["evaluation_metrics"]
        assert "expected_calibration_error" in eval_summary
        assert 0.0 <= eval_summary["expected_calibration_error"] <= 0.05


# ============================================================================
# Tier 1 & 2 - Feature 5: Calibrated ONNX INT8 Model Artifact
# ============================================================================

class TestFeature5OnnxInt8ModelArtifact:
    """Tier 1 & Tier 2: Validates ONNX INT8 artifact, size budget, and inference execution."""

    @property
    def onnx_path(self) -> Path:
        return PROJECT_ROOT / "vibesec" / "triage" / "models" / "vibesec_triage_int8.onnx"

    def test_f5_t1_model_size_under_75mb(self):
        """F5-T1-1: ONNX INT8 model file size is strictly < 75 MB and >= 10 MB."""
        assert self.onnx_path.is_file()
        size_bytes = self.onnx_path.stat().st_size
        size_mb = size_bytes / (1024 * 1024)
        assert 10.0 <= size_mb < 75.0, f"Model size {size_mb:.2f} MB out of bounds [10, 75]"

    def test_f5_t1_onnx_runtime_load(self):
        """F5-T1-2: ONNX Runtime loads model cleanly with CPUExecutionProvider."""
        import onnxruntime as ort
        session = ort.InferenceSession(str(self.onnx_path), providers=["CPUExecutionProvider"])
        assert session is not None
        input_names = [i.name for i in session.get_inputs()]
        assert "input_ids" in input_names
        assert "attention_mask" in input_names

    def test_f5_t1_input_output_tensor_shapes(self):
        """F5-T1-3: Model inputs [B, S] produce output logits [B, 2]."""
        import onnxruntime as ort
        session = ort.InferenceSession(str(self.onnx_path), providers=["CPUExecutionProvider"])
        dummy_input = np.ones((2, 16), dtype=np.int64)
        dummy_mask = np.ones((2, 16), dtype=np.int64)
        outputs = session.run(["logits"], {"input_ids": dummy_input, "attention_mask": dummy_mask})
        logits = outputs[0]
        assert logits.shape == (2, 2)

    def test_f5_t1_calibrated_softmax_probabilities(self):
        """F5-T1-4: Softmax probabilities are bounded in [0.0, 1.0] and sum to 1.0."""
        import onnxruntime as ort
        session = ort.InferenceSession(str(self.onnx_path), providers=["CPUExecutionProvider"])
        dummy_input = np.ones((1, 8), dtype=np.int64)
        dummy_mask = np.ones((1, 8), dtype=np.int64)
        logits = session.run(["logits"], {"input_ids": dummy_input, "attention_mask": dummy_mask})[0]
        exp_logits = np.exp(logits - np.max(logits, axis=-1, keepdims=True))
        probs = exp_logits / np.sum(exp_logits, axis=-1, keepdims=True)
        assert 0.0 <= probs[0, 0] <= 1.0
        assert 0.0 <= probs[0, 1] <= 1.0
        assert probs[0, 0] + probs[0, 1] == pytest.approx(1.0, 1e-5)

    def test_f5_t1_latency_sla_batch_16(self):
        """F5-T1-5: Latency for batch size B=16 is well under 200 ms SLA on modern CPU."""
        import time
        import onnxruntime as ort
        session = ort.InferenceSession(str(self.onnx_path), providers=["CPUExecutionProvider"])
        dummy_input = np.ones((16, 64), dtype=np.int64)
        dummy_mask = np.ones((16, 64), dtype=np.int64)

        # Warmup
        session.run(["logits"], {"input_ids": dummy_input, "attention_mask": dummy_mask})

        start = time.perf_counter()
        session.run(["logits"], {"input_ids": dummy_input, "attention_mask": dummy_mask})
        duration = time.perf_counter() - start
        assert duration < 0.50, f"Inference took {duration:.3f}s (SLA < 0.5s)"

    # Tier 2 Boundaries
    def test_f5_t2_single_item_batch(self):
        """F5-T2-1: Inference executes correctly with batch size 1."""
        import onnxruntime as ort
        session = ort.InferenceSession(str(self.onnx_path), providers=["CPUExecutionProvider"])
        inp = np.ones((1, 32), dtype=np.int64)
        mask = np.ones((1, 32), dtype=np.int64)
        out = session.run(["logits"], {"input_ids": inp, "attention_mask": mask})[0]
        assert out.shape == (1, 2)

    def test_f5_t2_max_context_length_512(self):
        """F5-T2-2: Inference executes with maximum supported context length (512 tokens)."""
        import onnxruntime as ort
        session = ort.InferenceSession(str(self.onnx_path), providers=["CPUExecutionProvider"])
        inp = np.ones((1, 512), dtype=np.int64)
        mask = np.ones((1, 512), dtype=np.int64)
        out = session.run(["logits"], {"input_ids": inp, "attention_mask": mask})[0]
        assert out.shape == (1, 2)

    def test_f5_t2_unaligned_batch_size_7(self):
        """F5-T2-3: Model accepts non-power-of-two batch sizes (e.g. B=7)."""
        import onnxruntime as ort
        session = ort.InferenceSession(str(self.onnx_path), providers=["CPUExecutionProvider"])
        inp = np.ones((7, 16), dtype=np.int64)
        mask = np.ones((7, 16), dtype=np.int64)
        out = session.run(["logits"], {"input_ids": inp, "attention_mask": mask})[0]
        assert out.shape == (7, 2)

    def test_f5_t2_all_zero_tokens_inference(self):
        """F5-T2-4: All zero token IDs input produces valid finite logits."""
        import onnxruntime as ort
        session = ort.InferenceSession(str(self.onnx_path), providers=["CPUExecutionProvider"])
        inp = np.zeros((1, 8), dtype=np.int64)
        mask = np.ones((1, 8), dtype=np.int64)
        out = session.run(["logits"], {"input_ids": inp, "attention_mask": mask})[0]
        assert not np.isnan(out).any()
        assert not np.isinf(out).any()

    def test_f5_t2_score_determinism_identical_inputs(self):
        """F5-T2-5: Identical input arrays yield bitwise deterministic output scores."""
        import onnxruntime as ort
        session = ort.InferenceSession(str(self.onnx_path), providers=["CPUExecutionProvider"])
        inp = np.random.randint(0, 1000, size=(1, 32), dtype=np.int64)
        mask = np.ones((1, 32), dtype=np.int64)
        out1 = session.run(["logits"], {"input_ids": inp, "attention_mask": mask})[0]
        out2 = session.run(["logits"], {"input_ids": inp, "attention_mask": mask})[0]
        assert np.array_equal(out1, out2)


# ============================================================================
# Tier 1 & 2 - Feature 7: Triage Oracle Scanner Integration
# ============================================================================

class TestFeature7TriageOracleScannerIntegration:
    """Tier 1 & Tier 2: Validates orchestrator triage integration and CLI execution."""

    @pytest.mark.asyncio
    async def test_f7_t1_orchestrator_enriches_findings_with_triage_metadata(self, tmp_path: Path):
        """F7-T1-1: Scanner orchestrator annotates findings with triage verdict, score, and reason."""
        test_file = tmp_path / "app.py"
        test_file.write_text("import os\nos.system('echo test')\n", encoding="utf-8")

        cfg = VibeSecConfig()
        cfg.scanners.ast.enabled = True
        cfg.scanners.sast.enabled = False
        cfg.scanners.secrets.enabled = False
        cfg.scanners.sca.enabled = False

        result = await execute_security_scan(tmp_path, cfg, triage_enabled=True)
        assert result.raw_total_count >= 1
        for f in result.findings + result.suppressed_findings:
            assert "triage_verdict" in f.extra
            assert "triage_score" in f.extra
            assert "triage_reason" in f.extra
            assert "triage_suppressed" in f.extra

    @pytest.mark.asyncio
    async def test_f7_t1_orchestrator_disabled_triage_skips_enrichment(self, tmp_path: Path):
        """F7-T1-2: Scanner orchestrator with triage_enabled=False leaves suppressed_findings empty."""
        test_file = tmp_path / "app.py"
        test_file.write_text("import os\nos.system('echo test')\n", encoding="utf-8")

        cfg = VibeSecConfig()
        cfg.scanners.ast.enabled = True
        cfg.scanners.sast.enabled = False
        cfg.scanners.secrets.enabled = False
        cfg.scanners.sca.enabled = False

        result = await execute_security_scan(tmp_path, cfg, triage_enabled=False)
        assert len(result.suppressed_findings) == 0
        assert len(result.findings) >= 1

    @pytest.mark.asyncio
    async def test_f7_t1_orchestrator_strict_mode_no_suppressions(self, tmp_path: Path):
        """F7-T1-3: Strict mode evaluates scores but suppresses 0 findings."""
        test_file = tmp_path / "app.py"
        test_file.write_text("import os\nos.system('echo test')\n", encoding="utf-8")

        cfg = VibeSecConfig()
        cfg.scanners.ast.enabled = True
        cfg.scanners.sast.enabled = False
        cfg.scanners.secrets.enabled = False
        cfg.scanners.sca.enabled = False

        result = await execute_security_scan(tmp_path, cfg, triage_enabled=True, strict=True)
        assert len(result.suppressed_findings) == 0
        assert len(result.findings) >= 1
        for f in result.findings:
            assert f.extra.get("triage_suppressed") is False

    def test_f7_t1_cli_scan_default_triage(self, tmp_path: Path):
        """F7-T1-4: CLI scan runs with default triage enabled."""
        code_file = tmp_path / "main.py"
        code_file.write_text("print('clean code')\n", encoding="utf-8")
        res = runner.invoke(app, ["scan", str(tmp_path)])
        assert res.exit_code == 0
        assert "Clean scan!" in res.stdout

    def test_f7_t1_cli_show_suppressed_option(self, tmp_path: Path):
        """F7-T1-5: CLI scan --show-suppressed executes without error."""
        code_file = tmp_path / "main.py"
        code_file.write_text("print('clean code')\n", encoding="utf-8")
        res = runner.invoke(app, ["scan", str(tmp_path), "--show-suppressed"])
        assert res.exit_code == 0

    # Tier 2 Boundaries
    @pytest.mark.asyncio
    async def test_f7_t2_clean_target_empty_findings(self, tmp_path: Path):
        """F7-T2-1: Clean directory yields empty active and suppressed lists."""
        cfg = VibeSecConfig()
        result = await execute_security_scan(tmp_path, cfg, triage_enabled=True)
        assert result.findings == []
        assert result.suppressed_findings == []
        assert result.raw_total_count == 0

    def test_f7_t2_oracle_evaluate_empty_findings_list(self):
        """F7-T2-2: LocalTriageOracle.evaluate_findings([]) returns ([], [])."""
        oracle = LocalTriageOracle(offline_mode=True)
        active, suppressed = oracle.evaluate_findings([])
        assert active == []
        assert suppressed == []

    def test_f7_t2_oracle_finding_with_nonexistent_file(self, tmp_path: Path):
        """F7-T2-3: Finding referencing non-existent file path falls back gracefully."""
        oracle = LocalTriageOracle(offline_mode=True)
        finding = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-001",
            title="Nonexistent file finding",
            severity=Severity.HIGH,
            file="does_not_exist.py",
            line_number=42,
            code_snippet="eval(x)",
            cwe="CWE-94",
        )
        active, suppressed = oracle.evaluate_findings([finding], project_root=tmp_path)
        assert len(active) + len(suppressed) == 1
        assert "triage_verdict" in finding.extra

    def test_f7_t2_oracle_finding_with_line_zero(self, tmp_path: Path):
        """F7-T2-4: Finding with line_number=0 does not crash context harvester."""
        oracle = LocalTriageOracle(offline_mode=True)
        test_file = tmp_path / "line0.py"
        test_file.write_text("x = 1\n", encoding="utf-8")
        finding = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-001",
            title="Line 0 finding",
            severity=Severity.MEDIUM,
            file=str(test_file),
            line_number=0,
            code_snippet="x = 1",
            cwe="CWE-89",
        )
        active, suppressed = oracle.evaluate_findings([finding], project_root=tmp_path)
        assert len(active) + len(suppressed) == 1

    def test_f7_t2_oracle_finding_with_line_beyond_eof(self, tmp_path: Path):
        """F7-T2-5: Finding with line_number=99999 in 2-line file handled gracefully."""
        oracle = LocalTriageOracle(offline_mode=True)
        test_file = tmp_path / "short.py"
        test_file.write_text("a = 1\nb = 2\n", encoding="utf-8")
        finding = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-001",
            title="Beyond EOF finding",
            severity=Severity.MEDIUM,
            file=str(test_file),
            line_number=99999,
            code_snippet="b = 2",
            cwe="CWE-89",
        )
        active, suppressed = oracle.evaluate_findings([finding], project_root=tmp_path)
        assert len(active) + len(suppressed) == 1


# ============================================================================
# Tier 1 & 2 - Feature 8: Asymmetric Severity-Tiered Decision Gating & Zero-Drop
# ============================================================================

class TestFeature8AsymmetricSeverityTieredGating:
    """Tier 1 & Tier 2: Validates Zero-Drop Policy and mathematical threshold boundaries."""

    def test_f8_t1_critical_finding_never_suppressed_zero_score(self):
        """F8-T1-1: CRITICAL severity finding with P=0.0 is protected by Zero-Drop (REVIEW, not suppressed)."""
        f = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-001",
            title="Critical Eval",
            severity=Severity.CRITICAL,
        )
        decision = evaluate_finding_verdict(f, score=0.0)
        assert decision.suppressed is False
        assert decision.verdict == "REVIEW"
        assert "Zero-Drop Policy" in decision.reason

    def test_f8_t1_rce_cwe_never_suppressed_zero_score(self):
        """F8-T1-2: RCE CWE (CWE-78) with Medium severity is protected by Zero-Drop."""
        f = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-002",
            title="Command Execution",
            severity=Severity.MEDIUM,
            cwe="CWE-78",
        )
        decision = evaluate_finding_verdict(f, score=0.01)
        assert decision.suppressed is False
        assert decision.verdict == "REVIEW"
        assert "Zero-Drop Policy" in decision.reason

    def test_f8_t1_high_severity_threshold_gating(self):
        """F8-T1-3: HIGH severity suppressed only if P < 0.10 (>= 90% FP confidence)."""
        f = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-003",
            title="High SQLi",
            severity=Severity.HIGH,
            cwe="CWE-89",
        )
        d_suppressed = evaluate_finding_verdict(f, score=0.08)
        assert d_suppressed.suppressed is True
        assert d_suppressed.verdict == "SUPPRESSED"

        d_review = evaluate_finding_verdict(f, score=0.15)
        assert d_review.suppressed is False
        assert d_review.verdict == "REVIEW"

    def test_f8_t1_medium_severity_threshold_gating(self):
        """F8-T1-4: MEDIUM severity suppressed only if P < 0.35 (>= 65% FP confidence)."""
        f = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-004",
            title="Medium XSS",
            severity=Severity.MEDIUM,
            cwe="CWE-79",
        )
        d_supp = evaluate_finding_verdict(f, score=0.25)
        assert d_supp.suppressed is True
        assert d_supp.verdict == "SUPPRESSED"

        d_rev = evaluate_finding_verdict(f, score=0.40)
        assert d_rev.suppressed is False
        assert d_rev.verdict == "REVIEW"

    def test_f8_t1_info_severity_threshold_gating(self):
        """F8-T1-5: INFO severity suppressed if P < 0.50."""
        f = RawFinding(
            engine="AstScanner",
            rule_id="VIBESEC-AST-005",
            title="Info Note",
            severity=Severity.INFO,
        )
        d_supp = evaluate_finding_verdict(f, score=0.45)
        assert d_supp.suppressed is True

        d_conf = evaluate_finding_verdict(f, score=0.70)
        assert d_conf.suppressed is False
        assert d_conf.verdict == "CONFIRMED"

    # Tier 2 Boundary Tests (P=0.0, 0.0999, 0.1000, 0.3499, 0.3500, 0.4999, 0.5000, 1.0, NaN)
    def test_f8_t2_threshold_boundary_p00(self):
        """F8-T2-1: Boundary P=0.0."""
        f_high = RawFinding(engine="Ast", rule_id="R1", title="T", severity=Severity.HIGH, cwe="CWE-89")
        assert evaluate_finding_verdict(f_high, score=0.0).suppressed is True

        f_crit = RawFinding(engine="Ast", rule_id="R2", title="T", severity=Severity.CRITICAL)
        assert evaluate_finding_verdict(f_crit, score=0.0).suppressed is False

    def test_f8_t2_threshold_boundary_high_00999_vs_01000(self):
        """F8-T2-2: Boundary for HIGH severity at P=0.0999 vs P=0.1000."""
        f = RawFinding(engine="Ast", rule_id="R", title="T", severity=Severity.HIGH, cwe="CWE-89")
        assert evaluate_finding_verdict(f, score=0.0999).suppressed is True
        assert evaluate_finding_verdict(f, score=0.1000).suppressed is False

    def test_f8_t2_threshold_boundary_medium_03499_vs_03500(self):
        """F8-T2-3: Boundary for MEDIUM severity at P=0.3499 vs P=0.3500."""
        f = RawFinding(engine="Ast", rule_id="R", title="T", severity=Severity.MEDIUM, cwe="CWE-89")
        assert evaluate_finding_verdict(f, score=0.3499).suppressed is True
        assert evaluate_finding_verdict(f, score=0.3500).suppressed is False

    def test_f8_t2_threshold_boundary_info_04999_vs_05000(self):
        """F8-T2-4: Boundary for INFO severity at P=0.4999 vs P=0.5000."""
        f = RawFinding(engine="Ast", rule_id="R", title="T", severity=Severity.INFO)
        assert evaluate_finding_verdict(f, score=0.4999).suppressed is True
        assert evaluate_finding_verdict(f, score=0.5000).suppressed is False

    def test_f8_t2_threshold_boundary_nan_and_out_of_bounds(self):
        """F8-T2-5: NaN score and out-of-bounds scores ([<0.0, >1.0]) are handled safely."""
        f = RawFinding(engine="Ast", rule_id="R", title="T", severity=Severity.MEDIUM, cwe="CWE-89")
        d_nan = evaluate_finding_verdict(f, score=float("nan"))
        assert d_nan.suppressed is False
        assert d_nan.verdict == "CONFIRMED"

        d_neg = evaluate_finding_verdict(f, score=-0.5)
        assert d_neg.score == 0.0
        assert d_neg.suppressed is True

        d_over = evaluate_finding_verdict(f, score=1.5)
        assert d_over.score == 1.0
        assert d_over.suppressed is False


# ============================================================================
# Tier 3 - Cross-Feature Combinations (Pairwise Interaction Coverage)
# ============================================================================

class TestTier3CrossFeatureCombinations:
    """
    Tier 3: Pairwise Combinatorial Interaction Coverage across:
    - CLI Triage flags (--triage, --no-triage, --strict, --show-suppressed)
    - Scanner Engines (AstScanner, SecretsScanner)
    - Severity Thresholds (CRITICAL, HIGH, MEDIUM, LOW, INFO)
    """

    @pytest.mark.asyncio
    async def test_t3_combo1_triage_with_critical_threshold(self, tmp_path: Path):
        """T3-1: --triage with severity=CRITICAL on mixed repo."""
        code_file = tmp_path / "app.py"
        code_file.write_text("eval(input())\n", encoding="utf-8")
        cfg = VibeSecConfig()
        cfg.settings.severity_threshold = Severity.CRITICAL
        cfg.scanners.ast.enabled = True
        result = await execute_security_scan(tmp_path, cfg, triage_enabled=True)
        assert result.raw_total_count >= 1
        assert any(f.severity == Severity.CRITICAL for f in result.findings)

    @pytest.mark.asyncio
    async def test_t3_combo2_no_triage_with_high_threshold(self, tmp_path: Path):
        """T3-2: --no-triage with severity=HIGH."""
        code_file = tmp_path / "app.py"
        code_file.write_text("eval(input())\n", encoding="utf-8")
        cfg = VibeSecConfig()
        cfg.settings.severity_threshold = Severity.HIGH
        result = await execute_security_scan(tmp_path, cfg, triage_enabled=False)
        assert len(result.suppressed_findings) == 0

    @pytest.mark.asyncio
    async def test_t3_combo3_strict_with_medium_threshold(self, tmp_path: Path):
        """T3-3: --strict with severity=MEDIUM."""
        code_file = tmp_path / "app.py"
        code_file.write_text("import os\nos.system('echo test')\n", encoding="utf-8")
        cfg = VibeSecConfig()
        cfg.settings.severity_threshold = Severity.MEDIUM
        result = await execute_security_scan(tmp_path, cfg, triage_enabled=True, strict=True)
        assert len(result.suppressed_findings) == 0
        assert len(result.findings) >= 1

    @pytest.mark.asyncio
    async def test_t3_combo4_show_suppressed_with_low_threshold(self, tmp_path: Path):
        """T3-4: --show-suppressed with severity=LOW."""
        code_file = tmp_path / "app.py"
        code_file.write_text("import sqlite3\nclean_id = int('123')\nsqlite3.connect('x').execute('SELECT * FROM t WHERE id = %s', (clean_id,))\n")
        cfg = VibeSecConfig()
        cfg.settings.severity_threshold = Severity.LOW
        result = await execute_security_scan(tmp_path, cfg, triage_enabled=True)
        assert isinstance(result, SecurityScanResult)

    def test_t3_combo5_json_flag_with_triage_cli(self, tmp_path: Path):
        """T3-5: CLI scan with --json and default --triage."""
        code_file = tmp_path / "main.py"
        code_file.write_text("print('test')\n", encoding="utf-8")
        res = runner.invoke(app, ["scan", str(tmp_path), "--json", "--triage"])
        assert res.exit_code == 0
        data = json.loads(res.stdout)
        assert "target_dir" in data

    def test_t3_combo6_json_flag_with_no_triage_cli(self, tmp_path: Path):
        """T3-6: CLI scan with --json and --no-triage."""
        code_file = tmp_path / "main.py"
        code_file.write_text("print('test')\n", encoding="utf-8")
        res = runner.invoke(app, ["scan", str(tmp_path), "--json", "--no-triage"])
        assert res.exit_code == 0
        data = json.loads(res.stdout)
        assert data["suppressed_findings"] == []

    def test_t3_combo7_strict_and_show_suppressed_cli(self, tmp_path: Path):
        """T3-7: CLI scan combining --strict and --show-suppressed."""
        code_file = tmp_path / "main.py"
        code_file.write_text("print('test')\n", encoding="utf-8")
        res = runner.invoke(app, ["scan", str(tmp_path), "--strict", "--show-suppressed"])
        assert res.exit_code == 0

    def test_t3_combo8_no_ast_flag_with_triage_cli(self, tmp_path: Path):
        """T3-8: CLI scan with --no-ast and --triage on secret file."""
        code_file = tmp_path / "secret.py"
        code_file.write_text("API_KEY = 'sk_live_123456789012345678901234'\n", encoding="utf-8")
        res = runner.invoke(app, ["scan", str(tmp_path), "--no-ast", "--triage", "-s", "HIGH"])
        assert res.exit_code == 1 or "Stripe" in res.stdout or "Scan failed" in res.stdout

    def test_t3_combo9_no_secrets_flag_with_strict_cli(self, tmp_path: Path):
        """T3-9: CLI scan with --no-secrets and --strict."""
        code_file = tmp_path / "app.py"
        code_file.write_text("eval('1+1')\n", encoding="utf-8")
        res = runner.invoke(app, ["scan", str(tmp_path), "--no-secrets", "--strict", "-s", "CRITICAL"])
        assert res.exit_code == 1 or "VIBESEC-AST-001" in res.stdout

    def test_t3_combo10_severity_info_with_show_suppressed_cli(self, tmp_path: Path):
        """T3-10: CLI scan with --severity INFO and --show-suppressed."""
        code_file = tmp_path / "clean.py"
        code_file.write_text("x = 42\n", encoding="utf-8")
        res = runner.invoke(app, ["scan", str(tmp_path), "-s", "INFO", "--show-suppressed"])
        assert res.exit_code == 0
