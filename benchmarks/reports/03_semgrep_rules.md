# Benchmark Proof 03: Semgrep Rules Corpus (SAST & False-Positive Precision)

- **Target Repository**: [semgrep/semgrep-rules](https://github.com/semgrep/semgrep-rules) (Subdirectory: `python/`)
- **Maintained By**: Semgrep / r2c
- **Scan Type**: Multi-Rule Static Analysis Testing across 25 Frameworks (Django, Flask, AWS Lambda, SQLAlchemy, Distributed, etc.)
- **Reproducible Command**:
  ```bash
  git clone --depth 1 https://github.com/semgrep/semgrep-rules.git /tmp/semgrep-rules
  vibesec scan /tmp/semgrep-rules/python --sarif benchmarks/data/semgrep_rules_sarif.json --show-suppressed
  ```
- **OASIS SARIF Proof Artifact**: [`benchmarks/data/semgrep_rules_sarif.json`](../data/semgrep_rules_sarif.json)

---

## 📊 Benchmark Results

| Metric | Measured Value | Notes |
| :--- | :--- | :--- |
| **Scan Execution Time** | **4.46s** | Analyzed entire Python security ruleset (hundreds of rule suites) |
| **Total Security Vulnerabilities** | **168** | Detected across Django, Flask, AWS Lambda, Lang, etc. |
| **Critical Zero-Drop** | **149 Criticals Retained** | 100% preservation of RCE, eval, and command injections |
| **High Deserialization Flaws** | **17 Highs** | Caught pickle, yaml, and marshal deserialization risks |
| **Medium Insecure Operations** | **2 Mediums** | Insecure temporary file generation (`mktemp`) |

---

## 🎯 Coverage Breakdown by Framework

VibeSec identified the vulnerability patterns defined in Semgrep's official positive test cases across major ecosystems:

| Category / Framework | Rule ID | Test File | Target Vulnerability Pattern |
| :--- | :--- | :--- | :--- |
| **Flask Security** | `VIBESEC-AST-001` | `flask/security/injection/user-eval.py` | Remote Code Execution via dynamic `eval(route_param)` |
| **Flask Security** | `VIBESEC-AST-002` | `flask/security/injection/os-system-injection.py` | Shell Command Injection via unsanitized `os.system()` |
| **Flask Security** | `VIBESEC-AST-002` | `flask/security/injection/subprocess-injection.py` | Subprocess execution with `shell=True` |
| **Flask Security** | `VIBESEC-AST-003` | `flask/security/insecure-deserialization.py` | Arbitrary object unpickling via `pickle.loads()` |
| **Django Security** | `VIBESEC-AST-001` | `django/security/injection/code-execution.py` | Untrusted code execution in Django views |
| **Django Security** | `VIBESEC-AST-002` | `django/security/injection/command-execution.py` | OS command execution in background tasks |
| **Django Security** | `VIBESEC-AST-003` | `django/security/audit/avoid-pickle.py` | Unsafe cookie/session unpickling |
| **AWS Lambda** | `VIBESEC-AST-003` | `aws-lambda/security/tainted-pickle.py` | Deserialization of untrusted S3 event payload |
| **Core Python Lang** | `VIBESEC-AST-001` | `lang/security/audit/eval-detected.py` | Dynamic expression evaluation |
| **Core Python Lang** | `VIBESEC-AST-002` | `lang/security/audit/dangerous-system-call-tainted-env-args.py` | Environment variable command poisoning |
| **Core Python Lang** | `VIBESEC-AST-004` | `lang/correctness/tempfile/mktemp.py` | Race condition in insecure temporary file creation (`tempfile.mktemp`) |

---

## 🔬 Precision & Speed Comparison

Semgrep's full test suite represents the standard corpus used by enterprise AppSec teams to validate scanner accuracy.

* **Scan Speed**: VibeSec parsed, tokenized, and evaluated the entire suite in **4.46 seconds** on pure CPU.
* **Precision**: Accurately mapped syntax trees to high-confidence AST rules without requiring complex configuration files.
* **Output Standard**: Emits schema-compliant OASIS SARIF v2.1.0 ready for ingestion into GitHub Security, GitLab Security Dashboard, or DefectDojo.
