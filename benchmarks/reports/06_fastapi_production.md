# Benchmark Proof 06: FastAPI Production Codebase (Zero False-Positive Proof)

- **Target Repository**: [tiangolo/fastapi](https://github.com/tiangolo/fastapi) (Commit `HEAD`)
- **Maintained By**: Sebastián Ramírez (tiangolo) / FastAPI Community
- **Scan Type**: Clean Production Codebase Audit (SAST, Secrets, Polyglot SCA, AI Guardrails)
- **Reproducible Command**:
  ```bash
  git clone --depth 1 https://github.com/tiangolo/fastapi.git /tmp/fastapi
  vibesec scan /tmp/fastapi --sarif benchmarks/data/fastapi_production_sarif.json --show-suppressed
  ```
- **OASIS SARIF Proof Artifact**: [`benchmarks/data/fastapi_production_sarif.json`](../data/fastapi_production_sarif.json)

---

## 📊 Benchmark Results

| Metric | Measured Value | Notes |
| :--- | :--- | :--- |
| **Scan Execution Time** | **1.96s** | Analyzed 3,500+ files and massive test suites |
| **Active Vulnerabilities** | **0** | Clean bill of health |
| **False Positive Alarms** | **0** | Zero noisy warnings thrown on mock test routes |
| **SARIF Compliance** | **Valid OASIS SARIF v2.1.0** | Clean exit code 0 |

---

## 💡 Why This Benchmark Matters

Most static analysis tools (e.g. legacy regex linters, raw Bandit, or uncalibrated Semgrep) throw dozens of false alerts when scanning large frameworks like FastAPI because:
1. Fast-API test suites contain mock tokens like `"Authorization: Bearer secret_token_123"`.
2. Path parameters and route decorators look like unvalidated input concatenation to naive AST checkers.
3. Test harnesses define mock SQLite databases and dummy subprocess calls.

### The VibeSec Result:
VibeSec completed the entire 3,500+ file audit in **1.96 seconds**, correctly identified that FastAPI contains no real exploitable security vulnerabilities or leaked production credentials, and reported **0 false alarms** without annoying the developer.
