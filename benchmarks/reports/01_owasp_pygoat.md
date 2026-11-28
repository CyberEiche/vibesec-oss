# Benchmark Proof 01: OWASP PyGoat (SAST & Secret Detection)

- **Target Repository**: [adeyosemanputra/pygoat](https://github.com/adeyosemanputra/pygoat) (Commit `HEAD`)
- **Maintained By**: OWASP Foundation
- **Scan Type**: SAST (AST Code Verification) + Secrets + Air-Gapped INT8 ONNX Noise Reduction
- **Reproducible Command**:
  ```bash
  git clone --depth 1 https://github.com/adeyosemanputra/pygoat.git /tmp/pygoat
  vibesec scan /tmp/pygoat --sarif benchmarks/data/owasp_pygoat_sarif.json --show-suppressed
  ```
- **OASIS SARIF Proof Artifact**: [`benchmarks/data/owasp_pygoat_sarif.json`](../data/owasp_pygoat_sarif.json)

---

## 📊 Benchmark Results

| Metric | Measured Value | Notes |
| :--- | :--- | :--- |
| **Scan Execution Time** | **0.76s** | Pure CPU inference in ephemeral memory |
| **Total Raw Findings** | **9** | Unfiltered scanner signals |
| **AI Suppressed Noise (FP)**| **3 (33.3% reduction)** | Benign templates & sequential test mocks |
| **Active True Positives** | **6** | Confirmed critical vulnerabilities |
| **Critical Zero-Drop** | **100% Retained** | 0 critical vulnerabilities missed |

---

## 🎯 Confirmed Active Vulnerabilities (True Positives)

| Severity | Engine | Rule ID | Location | Vulnerability Description |
| :--- | :--- | :--- | :--- | :--- |
| **CRITICAL** | `AstChecker` | `VIBESEC-AST-002` | `dockerized_labs/command_injection_lab/app.py:29` | **Command Injection**: Unsanitized user string passed into `subprocess.Popen(..., shell=True)` |
| **CRITICAL** | `AstChecker` | `VIBESEC-AST-001` | `dockerized_labs/command_injection_lab/app.py:49` | **Arbitrary Code Execution**: Dynamic code execution via `eval(expression)` |
| **CRITICAL** | `Secret-Scanner` | `stripe-api-key` | `dockerized_labs/sec_misconfig/app.py:60` | **Hardcoded Live Secret**: Live Stripe API secret key exposed in application config |
| **HIGH** | `AstChecker` | `VIBESEC-AST-003` | `dockerized_labs/software_integrity_lab/app.py:44` | **Insecure Deserialization**: Arbitrary object unpickling via `pickle.loads(token)` |
| **HIGH** | `AstChecker` | `VIBESEC-AST-003` | `dockerized_labs/a9_uckv_lab/app.py:62` | **Unsafe YAML Deserialization**: Arbitrary object execution via `yaml.load(..., Loader=yaml.Loader)` |
| **HIGH** | `AstChecker` | `VIBESEC-AST-003` | `dockerized_labs/insec_des_lab/main.py:40` | **Insecure Deserialization**: Python pickle loads on untrusted payload |

---

## 🤖 AI False-Positive Noise Triage Analysis

VibeSec's built-in INT8 model analyzed every context window and successfully suppressed the following benign alerts:

| File Location | Raw Detection | Model Score ($P(\text{Exploitable})$) | AI Decision & Justification |
| :--- | :--- | :--- | :--- |
| `dockerized_labs/sec_misconfig/app.py:58` | `aws-access-key-id` | **0.0064 (0.6%)** | **SUPPRESSED** — Sequential test mock token `"AKIA1234567890ABCDEF"`. |
| `dockerized_labs/sensitive_data_exposure/entrypoint.sh:11` | `high-entropy-secret` | **0.0063 (0.6%)** | **SUPPRESSED** — Benign shell environment variable assignment template. |
| `dockerized_labs/sensitive_data_exposure/templates/profile.html:219` | `high-entropy-secret` | **0.0129 (1.2%)** | **SUPPRESSED** — Jinja template variable placeholder `{{ apiKey }}`. |
