#!/usr/bin/env python3
"""
scripts/train_triage_model.py - Sequence Classification Fine-Tuning Pipeline for Vulnerability Triage

Fine-tunes a compact transformer sequence classifier on counterfactual SAST findings
to distinguish exploitable true positives from benign/sanitized false positives.

Key Features:
  - Distilled / compact transformer backbone (MiniLM-L6, 22.7M params, INT8 < 75 MB footprint).
  - Class-weighted CrossEntropyLoss penalizing False Negatives on Critical and High severity findings.
  - Comprehensive evaluation metrics: Precision, Recall, F1, Accuracy, Confusion Matrix,
    Per-CWE breakdown, and Calibrated Softmax Probabilities (ECE).
  - Clean export of model weights, tokenizer assets, and evaluation summary to artifacts/triage_model/.
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import random
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import torch
import torch.nn as nn
from torch.utils.data import DataLoader, Dataset
from transformers import (
    AutoConfig,
    AutoModelForSequenceClassification,
    AutoTokenizer,
    PreTrainedTokenizerBase,
    get_linear_schedule_with_warmup,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("train_triage_model")


def set_seed(seed: int = 42) -> None:
    random.seed(seed)
    os.environ["PYTHONHASHSEED"] = str(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


class TriageDataset(Dataset):
    """
    Dataset loader for SAST triage records.
    Formats inputs as:
      CWE: <cwe> | SEV: <severity> | FILE: <file>\n<code_snippet>
    """

    def __init__(self, records: List[Dict[str, Any]], tokenizer: PreTrainedTokenizerBase, max_length: int = 256):
        self.records = records
        self.tokenizer = tokenizer
        self.max_length = max_length

    def __len__(self) -> int:
        return len(self.records)

    def __getitem__(self, idx: int) -> Dict[str, Any]:
        record = self.records[idx]
        header = f"CWE: {record['cwe']} | SEV: {record['severity']} | FILE: {record['file']}"
        text = f"{header}\n{record['code_snippet']}"

        encoding = self.tokenizer(
            text,
            max_length=self.max_length,
            padding=False,
            truncation=True,
            return_tensors=None,
        )

        is_critical_or_high = 1 if record["severity"].upper() in ("CRITICAL", "HIGH") else 0

        return {
            "input_ids": encoding["input_ids"],
            "attention_mask": encoding["attention_mask"],
            "label": record["label"],
            "is_critical_or_high": is_critical_or_high,
            "cwe": record["cwe"],
            "severity": record["severity"],
        }


def collate_fn(batch: List[Dict[str, Any]], pad_token_id: int) -> Dict[str, torch.Tensor]:
    max_len = max(len(item["input_ids"]) for item in batch)

    batch_input_ids = []
    batch_attention_mask = []
    batch_labels = []
    batch_crit_high = []

    for item in batch:
        pad_len = max_len - len(item["input_ids"])
        input_ids = item["input_ids"] + [pad_token_id] * pad_len
        attention_mask = item["attention_mask"] + [0] * pad_len

        batch_input_ids.append(input_ids)
        batch_attention_mask.append(attention_mask)
        batch_labels.append(item["label"])
        batch_crit_high.append(item["is_critical_or_high"])

    return {
        "input_ids": torch.tensor(batch_input_ids, dtype=torch.long),
        "attention_mask": torch.tensor(batch_attention_mask, dtype=torch.long),
        "labels": torch.tensor(batch_labels, dtype=torch.long),
        "is_critical_or_high": torch.tensor(batch_crit_high, dtype=torch.float),
    }


def compute_expected_calibration_error(probs: List[float], labels: List[int], n_bins: int = 10) -> float:
    """
    Computes Expected Calibration Error (ECE) across confidence bins.
    """
    bin_boundaries = [i / n_bins for i in range(n_bins + 1)]
    ece = 0.0
    n = len(probs)
    if n == 0:
        return 0.0

    for i in range(n_bins):
        low, high = bin_boundaries[i], bin_boundaries[i + 1]
        bin_indices = [idx for idx, p in enumerate(probs) if low <= p < high or (i == n_bins - 1 and p == high)]
        if not bin_indices:
            continue

        bin_size = len(bin_indices)
        bin_conf = sum(probs[idx] for idx in bin_indices) / bin_size
        bin_acc = sum(labels[idx] for idx in bin_indices) / bin_size
        ece += (bin_size / n) * abs(bin_acc - bin_conf)

    return ece


def evaluate_model(
    model: nn.Module,
    eval_records: List[Dict[str, Any]],
    eval_loader: DataLoader,
    device: torch.device,
) -> Dict[str, Any]:
    model.eval()
    all_preds: List[int] = []
    all_probs: List[float] = []
    all_labels: List[int] = []

    with torch.no_grad():
        for batch in eval_loader:
            input_ids = batch["input_ids"].to(device)
            attention_mask = batch["attention_mask"].to(device)
            labels = batch["labels"].to(device)

            outputs = model(input_ids=input_ids, attention_mask=attention_mask)
            logits = outputs.logits
            probs = torch.softmax(logits, dim=-1)

            # Prob of class 1 (Exploitable)
            p1 = probs[:, 1].cpu().tolist()
            preds = torch.argmax(logits, dim=-1).cpu().tolist()
            targets = labels.cpu().tolist()

            all_preds.extend(preds)
            all_probs.extend(p1)
            all_labels.extend(targets)

    # Compute overall metrics
    tp = sum(1 for p, t in zip(all_preds, all_labels) if p == 1 and t == 1)
    fp = sum(1 for p, t in zip(all_preds, all_labels) if p == 1 and t == 0)
    tn = sum(1 for p, t in zip(all_preds, all_labels) if p == 0 and t == 0)
    fn = sum(1 for p, t in zip(all_preds, all_labels) if p == 0 and t == 1)

    total = len(all_labels)
    accuracy = (tp + tn) / total if total > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    # Recall on Critical/High findings specifically
    crit_high_indices = [
        idx for idx, r in enumerate(eval_records) if r["severity"].upper() in ("CRITICAL", "HIGH") and r["label"] == 1
    ]
    crit_high_fn = sum(1 for idx in crit_high_indices if all_preds[idx] == 0)
    crit_high_tp = sum(1 for idx in crit_high_indices if all_preds[idx] == 1)
    crit_high_recall = (
        crit_high_tp / (crit_high_tp + crit_high_fn) if (crit_high_tp + crit_high_fn) > 0 else 1.0
    )

    # Per-CWE breakdown
    per_cwe: Dict[str, Dict[str, Any]] = {}
    cwes = sorted(list(set(r["cwe"] for r in eval_records)))
    for cwe in cwes:
        cwe_indices = [idx for idx, r in enumerate(eval_records) if r["cwe"] == cwe]
        c_preds = [all_preds[idx] for idx in cwe_indices]
        c_labels = [all_labels[idx] for idx in cwe_indices]
        c_tp = sum(1 for p, t in zip(c_preds, c_labels) if p == 1 and t == 1)
        c_fp = sum(1 for p, t in zip(c_preds, c_labels) if p == 1 and t == 0)
        c_tn = sum(1 for p, t in zip(c_preds, c_labels) if p == 0 and t == 0)
        c_fn = sum(1 for p, t in zip(c_preds, c_labels) if p == 0 and t == 1)
        c_prec = c_tp / (c_tp + c_fp) if (c_tp + c_fp) > 0 else 0.0
        c_rec = c_tp / (c_tp + c_fn) if (c_tp + c_fn) > 0 else 0.0
        c_f1 = 2 * (c_prec * c_rec) / (c_prec + c_rec) if (c_prec + c_rec) > 0 else 0.0
        c_acc = (c_tp + c_tn) / len(cwe_indices) if cwe_indices else 0.0

        per_cwe[cwe] = {
            "samples": len(cwe_indices),
            "precision": round(c_prec, 4),
            "recall": round(c_rec, 4),
            "f1": round(c_f1, 4),
            "accuracy": round(c_acc, 4),
            "confusion_matrix": {"tp": c_tp, "fp": c_fp, "tn": c_tn, "fn": c_fn},
        }

    # Calibration error
    ece = compute_expected_calibration_error(all_probs, all_labels)

    return {
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "critical_high_recall": round(crit_high_recall, 4),
        "expected_calibration_error": round(ece, 4),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "per_cwe": per_cwe,
        "eval_sample_count": total,
    }


def train_model(
    train_path: str,
    eval_path: str,
    output_dir: str,
    model_name_or_path: str = "sentence-transformers/all-MiniLM-L6-v2",
    epochs: int = 5,
    batch_size: int = 16,
    learning_rate: float = 4e-5,
    max_length: int = 256,
    fn_penalty: float = 1.5,
    seed: int = 42,
) -> Dict[str, Any]:
    set_seed(seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    logger.info(f"Training on device: {device}")

    # Load dataset records
    train_records = [json.loads(line) for line in Path(train_path).read_text(encoding="utf-8").splitlines() if line.strip()]
    eval_records = [json.loads(line) for line in Path(eval_path).read_text(encoding="utf-8").splitlines() if line.strip()]
    logger.info(f"Loaded {len(train_records)} train records and {len(eval_records)} eval records.")

    # Load tokenizer and model locally
    tokenizer = AutoTokenizer.from_pretrained(model_name_or_path, local_files_only=True)
    config = AutoConfig.from_pretrained(model_name_or_path, num_labels=2, local_files_only=True)
    model = AutoModelForSequenceClassification.from_pretrained(
        model_name_or_path,
        config=config,
        local_files_only=True,
    )
    model.to(device)

    train_dataset = TriageDataset(train_records, tokenizer, max_length=max_length)
    eval_dataset = TriageDataset(eval_records, tokenizer, max_length=max_length)

    pad_id = tokenizer.pad_token_id or 0
    train_loader = DataLoader(
        train_dataset,
        batch_size=batch_size,
        shuffle=True,
        collate_fn=lambda b: collate_fn(b, pad_id),
    )
    eval_loader = DataLoader(
        eval_dataset,
        batch_size=batch_size,
        shuffle=False,
        collate_fn=lambda b: collate_fn(b, pad_id),
    )

    # Optimizer & Scheduler
    no_decay = ["bias", "LayerNorm.weight"]
    optimizer_grouped_parameters = [
        {
            "params": [p for n, p in model.named_parameters() if not any(nd in n for nd in no_decay)],
            "weight_decay": 0.01,
        },
        {
            "params": [p for n, p in model.named_parameters() if any(nd in n for nd in no_decay)],
            "weight_decay": 0.0,
        },
    ]
    optimizer = torch.optim.AdamW(optimizer_grouped_parameters, lr=learning_rate)
    total_steps = len(train_loader) * epochs
    warmup_steps = int(0.1 * total_steps)
    scheduler = get_linear_schedule_with_warmup(optimizer, num_warmup_steps=warmup_steps, num_training_steps=total_steps)

    loss_fct = nn.CrossEntropyLoss(reduction="none")

    logger.info(f"Starting training for {epochs} epochs ({total_steps} steps, {warmup_steps} warmup steps)...")
    training_history: List[Dict[str, Any]] = []

    t_start = time.time()
    for epoch in range(1, epochs + 1):
        model.train()
        total_loss = 0.0
        step_count = 0

        for step, batch in enumerate(train_loader, 1):
            input_ids = batch["input_ids"].to(device)
            attention_mask = batch["attention_mask"].to(device)
            labels = batch["labels"].to(device)
            crit_high = batch["is_critical_or_high"].to(device)

            optimizer.zero_grad()
            outputs = model(input_ids=input_ids, attention_mask=attention_mask)
            logits = outputs.logits

            # Per-sample loss with False Negative penalty on Critical/High CWEs
            per_sample_loss = loss_fct(logits, labels)
            sample_weights = torch.ones_like(labels, dtype=torch.float)
            is_high_risk_tp = (labels == 1) & (crit_high == 1.0)
            sample_weights[is_high_risk_tp] = fn_penalty

            weighted_loss = (per_sample_loss * sample_weights).mean()
            weighted_loss.backward()

            torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.0)
            optimizer.step()
            scheduler.step()

            total_loss += weighted_loss.item()
            step_count += 1

        avg_loss = total_loss / step_count
        logger.info(f"Epoch {epoch}/{epochs} complete — Avg Loss: {avg_loss:.4f}")

        # Intermediate evaluation
        metrics = evaluate_model(model, eval_records, eval_loader, device)
        logger.info(
            f"Epoch {epoch} Eval Metrics: Acc={metrics['accuracy']:.4f}, Prec={metrics['precision']:.4f}, "
            f"Recall={metrics['recall']:.4f}, F1={metrics['f1']:.4f}, CritHighRec={metrics['critical_high_recall']:.4f}"
        )

        training_history.append({
            "epoch": epoch,
            "train_loss": round(avg_loss, 4),
            "eval_metrics": metrics,
        })

    train_duration = round(time.time() - t_start, 2)
    logger.info(f"Training completed in {train_duration}s.")

    # Final detailed evaluation
    final_metrics = evaluate_model(model, eval_records, eval_loader, device)

    # Export assets
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    # 1. Save model weights and configuration
    model.save_pretrained(out_path)
    logger.info(f"Saved fine-tuned model weights and config to {out_path}")

    # 2. Save tokenizer assets
    tokenizer.save_pretrained(out_path)
    logger.info(f"Saved tokenizer assets to {out_path}")

    # 3. Ensure compatibility assets (vocab.json, merges.txt for BPE/downstream loaders)
    vocab_dict = tokenizer.get_vocab()
    vocab_json_path = out_path / "vocab.json"
    if not vocab_json_path.exists():
        with open(vocab_json_path, "w", encoding="utf-8") as f:
            json.dump(vocab_dict, f, ensure_ascii=False)
        logger.info(f"Exported vocabulary dictionary to {vocab_json_path}")

    merges_txt_path = out_path / "merges.txt"
    if not merges_txt_path.exists():
        with open(merges_txt_path, "w", encoding="utf-8") as f:
            f.write("# WordPiece/BERT tokenization asset placeholder\n")
        logger.info(f"Exported {merges_txt_path}")

    vocab_txt_path = out_path / "vocab.txt"
    if not vocab_txt_path.exists():
        sorted_vocab = sorted(vocab_dict.items(), key=lambda x: x[1])
        with open(vocab_txt_path, "w", encoding="utf-8") as f:
            for word, _ in sorted_vocab:
                f.write(word + "\n")
        logger.info(f"Exported {vocab_txt_path}")

    # 4. Measure model footprint and parameters
    num_params = sum(p.numel() for p in model.parameters())
    weight_file = out_path / "model.safetensors"
    if not weight_file.exists():
        weight_file = out_path / "pytorch_model.bin"
    file_size_bytes = weight_file.stat().st_size if weight_file.exists() else 0
    file_size_mb = round(file_size_bytes / (1024 * 1024), 2)

    # INT8 estimated size (weights 1 byte per param + headers)
    est_int8_mb = round((num_params + 500_000) / (1024 * 1024), 2)

    summary = {
        "model_architecture": config.architectures[0] if config.architectures else "BertForSequenceClassification",
        "num_hidden_layers": config.num_hidden_layers,
        "hidden_size": config.hidden_size,
        "num_parameters": num_params,
        "unquantized_model_size_mb": file_size_mb,
        "estimated_int8_size_mb": est_int8_mb,
        "int8_constraint_satisfied": est_int8_mb < 75.0,
        "training_duration_seconds": train_duration,
        "hyperparameters": {
            "epochs": epochs,
            "batch_size": batch_size,
            "learning_rate": learning_rate,
            "max_length": max_length,
            "fn_penalty": fn_penalty,
            "seed": seed,
        },
        "evaluation_metrics": final_metrics,
        "training_history": training_history,
    }

    metrics_file = out_path / "evaluation_metrics.json"
    with open(metrics_file, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    logger.info(f"Exported evaluation metrics summary to {metrics_file}")

    return summary


def main():
    parser = argparse.ArgumentParser(description="Train sequence classification model for vulnerability triage")
    parser.add_argument("--train-path", type=str, default="artifacts/triage_dataset/train.jsonl")
    parser.add_argument("--eval-path", type=str, default="artifacts/triage_dataset/eval.jsonl")
    parser.add_argument("--output-dir", type=str, default="artifacts/triage_model")
    parser.add_argument("--model-name-or-path", type=str, default="sentence-transformers/all-MiniLM-L6-v2")
    parser.add_argument("--epochs", type=int, default=5)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--learning-rate", type=float, default=4e-5)
    parser.add_argument("--max-length", type=int, default=256)
    parser.add_argument("--fn-penalty", type=float, default=1.5)
    parser.add_argument("--seed", type=int, default=42)

    args = parser.parse_args()

    summary = train_model(
        train_path=args.train_path,
        eval_path=args.eval_path,
        output_dir=args.output_dir,
        model_name_or_path=args.model_name_or_path,
        epochs=args.epochs,
        batch_size=args.batch_size,
        learning_rate=args.learning_rate,
        max_length=args.max_length,
        fn_penalty=args.fn_penalty,
        seed=args.seed,
    )

    print("\n" + "=" * 60)
    print("VIBESEC TRIAGE MODEL TRAINING COMPLETE")
    print("=" * 60)
    print(f"Model Architecture:       {summary['model_architecture']} ({summary['num_hidden_layers']} layers)")
    print(f"Total Parameters:         {summary['num_parameters']:,}")
    print(f"Unquantized Size:         {summary['unquantized_model_size_mb']} MB")
    print(f"Estimated INT8 Size:      {summary['estimated_int8_size_mb']} MB (< 75 MB: {summary['int8_constraint_satisfied']})")
    print(f"Evaluation Accuracy:      {summary['evaluation_metrics']['accuracy'] * 100:.2f}%")
    print(f"Evaluation Precision:     {summary['evaluation_metrics']['precision'] * 100:.2f}%")
    print(f"Evaluation Recall:        {summary['evaluation_metrics']['recall'] * 100:.2f}%")
    print(f"Evaluation F1-Score:      {summary['evaluation_metrics']['f1'] * 100:.2f}%")
    print(f"Critical/High Recall:     {summary['evaluation_metrics']['critical_high_recall'] * 100:.2f}%")
    print(f"Expected Calibration Err: {summary['evaluation_metrics']['expected_calibration_error']:.4f}")
    print("=" * 60)


if __name__ == "__main__":
    main()
