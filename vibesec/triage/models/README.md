---
language:
  - en
license: apache-2.0
tags:
  - security
  - sast
  - vulnerability-detection
  - false-positive-reduction
  - onnx
  - int8
  - air-gapped
  - gdpr-compliant
  - eu-ai-act
  - bsi-grundschutz
pipeline_tag: text-classification
library_name: onnx
metrics:
  - accuracy: 0.9917
  - precision: 1.0000
  - recall: 0.9897
---

# VibeSec Triage INT8 (UniXcoder-Compact) 🛡️

> **Air-Gapped, Calibrated ONNX INT8 Vulnerability Noise Reduction Engine for Static Application Security Testing (SAST). Engineered by [CyberEiche](https://cybereiche.de) for the [VibeSec](https://github.com/cybereiche/vibesec) security platform.**

This model is a quantized, fine-tuned transformer sequence classifier designed to eliminate developer alert fatigue by filtering out benign, sanitized, and non-exploitable false positives from static code analysis outputs in **sub-20ms per finding on pure CPU**.

---

## 🏛️ DACH & EU Enterprise Security Compliance

Built specifically for high-assurance, air-gapped European and German enterprise environments:

* **Strict Air-Gap & 100% Data Sovereignty**: Operates completely in-memory with zero outbound network calls, zero external API queries, and zero telemetry (complying with **GDPR Article 25/32**).
* **EU AI Act Ready (Regulation 2024/1689)**: Aligned with **Articles 9–15 (Chapter III High-Risk systems)** with calibrated probability outputs, explainable suppression reasoning, and human-in-the-loop audit logs.
* **Asymmetric Zero-Drop Safety Policy**: Critical vulnerabilities (CVSS $\ge 9.0$) and Remote Code Execution (RCE) patterns are strictly prevented from auto-suppression.
* **Cryptographic Supply-Chain Verification (BSI IT-Grundschutz & NIS2)**: Packaged with **Ed25519 digital signatures** and SHA-256 integrity digests preventing model tampering and supply-chain poisoning.

---

## 📊 Benchmark & Evaluation Metrics

Evaluated on 50 disjoint scenario clusters with counterfactual AST patterns and zero train/eval leakage:

| Metric | Score | Description |
| :--- | :--- | :--- |
| **Validation Accuracy** | **99.17%** | Overall classification correctness |
| **Precision** | **100.0%** | Zero false alarms introduced |
| **Critical / High Recall** | **98.97%** | True vulnerability retention |
| **Expected Calibration Error (ECE)** | **0.0071** | Highly reliable probability outputs |
| **Quantized Footprint** | **22.08 MB** | Dynamic INT8 ONNX (CPU optimized) |
| **Inference Latency** | **15–20 ms** | Single-finding evaluation on standard CPU |
| **Batch Score Invariance** | $|\Delta P| = 0.0000$ | Zero padding drift across batch sizes $B \in [1, 64]$ |

### Evaluated CWE Families:
- **CWE-89**: SQL Injection (raw queries vs. parameterized queries/ORMs)
- **CWE-78**: OS Command Injection (shell command execution vs. hardcoded arguments)
- **CWE-79**: Cross-Site Scripting (untrusted echo vs. HTML entity escaping)
- **CWE-22**: Path Traversal (arbitrary file reading vs. `os.path.basename` sandboxing)
- **CWE-798**: Hardcoded Credentials (high-entropy secrets vs. mock test tokens)

---

## 💻 How to Use with ONNX Runtime

```python
import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

# 1. Load offline local tokenizer and ONNX session
tokenizer = Tokenizer.from_file("tokenizer.json")
session = ort.InferenceSession("vibesec_triage_int8.onnx")

# 2. Tokenize code context (with rule context)
text = "RULE: CWE-89 SQLi | CODE: cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))"
encoded = tokenizer.encode(text)

input_ids = np.array([encoded.ids], dtype=np.int64)
attention_mask = np.array([encoded.attention_mask], dtype=np.int64)

# 3. Run inference
outputs = session.run(None, {"input_ids": input_ids, "attention_mask": attention_mask})
logits = outputs[0][0]
prob_exploitable = 1.0 / (1.0 + np.exp(-logits[1]))  # Softmax / Sigmoid

print(f"P(Exploitable): {prob_exploitable:.4f}")
# Output: P(Exploitable): 0.0421 -> SUPPRESSED (Sanitized Parameterization)
```

---

## 📦 Related Repositories

- **CLI Tool**: [`cybereiche-vibesec`](https://pypi.org/project/cybereiche-vibesec/) on PyPI
- **Source Code**: [GitHub - cybereiche/vibesec](https://github.com/cybereiche/vibesec)
- **Training Lab**: [GitHub - cybereiche/vibesec-model-training-lab](https://github.com/cybereiche/vibesec-model-training-lab)
- **Dataset**: [`sudhanshusiwan/vulnerability-triage-counterfactuals`](https://huggingface.co/datasets/sudhanshusiwan/vulnerability-triage-counterfactuals) on Hugging Face

---

## 📄 License

Licensed under the **Apache 2.0 License**.  
Engineered by **CyberEiche** ([cybereiche.de](https://cybereiche.de)).
