# Benchmark Proof 05: OWASP Juice Shop (Polyglot TypeScript/Node.js & Secrets)

- **Target Repository**: [juice-shop/juice-shop](https://github.com/juice-shop/juice-shop) (Commit `HEAD`)
- **Maintained By**: OWASP Foundation / Björn Kimminich
- **Scan Type**: Full-Repository SAST, Secrets, and INT8 ONNX False-Positive Noise Triage
- **Reproducible Command**:
  ```bash
  git clone --depth 1 https://github.com/juice-shop/juice-shop.git /tmp/juice-shop
  vibesec scan /tmp/juice-shop --sarif benchmarks/data/owasp_juice_shop_sarif.json --show-suppressed
  ```
- **OASIS SARIF Proof Artifact**: [`benchmarks/data/owasp_juice_shop_sarif.json`](../data/owasp_juice_shop_sarif.json)

---

## 📊 Benchmark Results

| Metric | Measured Value | Notes |
| :--- | :--- | :--- |
| **Scan Execution Time** | **2.65s** | Scanned thousands of TypeScript/JS files, Terraform configs, and data assets |
| **Total Raw Signals** | **30** | Unfiltered scanner detections (SAST + Secrets) |
| **AI Suppressed Noise (FP)**| **11 (36.7% reduction)**| Challenge mock snippets, code fixes, and OAuth placeholders |
| **Active True Positives** | **19** | Confirmed SQL injections, private keys, and credential leaks |
| **Critical Zero-Drop** | **100% Retained** | All SQL injections and RSA private keys preserved |

---

## 🎯 Confirmed Active Vulnerabilities (True Positives)

| Severity | Engine | Rule ID | Location | Vulnerability Description |
| :--- | :--- | :--- | :--- | :--- |
| **CRITICAL** | `Semgrep` | `js-ts-sql-injection-template-literal` | `routes/search.ts:23` | **Union SQL Injection**: `models.sequelize.query` with raw `${criteria}` string interpolation |
| **CRITICAL** | `Semgrep` | `js-ts-sql-injection-template-literal` | `routes/login.ts:34` | **SQL Injection**: Raw query concatenation in authentication route |
| **CRITICAL** | `Secret-Scanner` | `rsa-private-key` | `lib/insecurity.ts:21` | **Hardcoded RSA Private Key**: Insecure JWT signing key exposed in application source |
| **CRITICAL** | `Secret-Scanner` | `rsa-private-key` | `terraform/networking.tf:171` | **Private Key in Infrastructure**: Hardcoded RSA TLS/SSH private key |
| **CRITICAL** | `Secret-Scanner` | `rsa-private-key` | `infrastructure/terraform/networking.tf:171` | **Private Key in Infrastructure**: Hardcoded RSA TLS key |
| **HIGH** | `Secret-Scanner` | `high-entropy-secret` | `data/static/users.yml:63..296` (14 accounts) | **Hardcoded User Credentials**: High-entropy password hashes in seed database |

---

## 🤖 AI False-Positive Noise Triage Analysis

VibeSec's built-in transformer model suppressed 11 non-exploitable mock strings that traditional tools alert fatigue developers on:

| File Location | Raw Alert | Model Score ($P(\text{Exploitable})$) | AI Decision & Justification |
| :--- | :--- | :--- | :--- |
| `data/static/codefixes/loginChallenge_1.ts` (7 lines) | `high-entropy-secret` | **0.0062 – 0.0064 (< 0.7%)** | **SUPPRESSED** — Benign challenge tutorial diffs & codefix samples. |
| `frontend/src/app/oauth/oauth.component.ts` | `high-entropy-secret` | **0.0061 (0.6%)** | **SUPPRESSED** — Client-side dummy parameter placeholder. |
| `routes/login.ts:34` | `high-entropy-secret` | **0.0064 (0.6%)** | **SUPPRESSED** — Comparison against static test harness string. |
| `terraform/networking.tf` | `high-entropy-secret` | **0.0077 (0.8%)** | **SUPPRESSED** — Dummy infrastructure parameter token. |
