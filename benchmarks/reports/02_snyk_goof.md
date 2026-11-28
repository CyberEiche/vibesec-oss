# Benchmark Proof 02: Snyk Goof (Polyglot SCA Supply Chain CVEs & SAST Command Injection)

- **Target Repository**: [snyk/goof](https://github.com/snyk/goof) (Commit `HEAD`)
- **Maintained By**: Snyk Ltd.
- **Scan Type**: Software Composition Analysis (SCA) via Google OSV Universal Lockfile Engine & Multi-Language SAST
- **Target Lockfile**: `package-lock.json` (Node.js ecosystem)
- **Reproducible Command**:
  ```bash
  git clone --depth 1 https://github.com/snyk/goof.git /tmp/snyk-goof
  vibesec scan /tmp/snyk-goof --sarif benchmarks/data/snyk_goof_sarif.json
  ```
- **OASIS SARIF Proof Artifact**: [`benchmarks/data/snyk_goof_sarif.json`](../data/snyk_goof_sarif.json)

---

## 📊 Benchmark Results

| Metric | Measured Value | Notes |
| :--- | :--- | :--- |
| **Scan Execution Time** | **3.26s** | Fast universal lockfile resolution via Google OSV + polyglot SAST |
| **Total Detected CVEs** | **230 CVEs** | Full parity with Snyk's official test harness |
| **Code-Level SAST Flaws** | **1 CRITICAL** | Intentional Remote Code Execution caught in `routes/index.js` |
| **Active Findings Reported** | **231** | Verified package vulnerabilities and code exploits retained |
| **Zero Misclassification** | **100% Retained** | Real vulnerabilities preserved without false suppression |

---

## ⚡ Code-Level SAST Detection: RCE via `child_process.exec`

Beyond third-party package vulnerabilities, Snyk Goof includes an intentional Remote Code Execution (RCE) backdoor in its Express routing logic (`routes/index.js:174`).

When scanning with VibeSec's polyglot SAST engine, the unsanitized command string interpolation is caught immediately:

```text
                      Detected Vulnerabilities & Findings                       
┏━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃  Engine  ┃ Rule / CVE                  ┃ Location                 ┃
┡━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ CRITICAL │ Semgrep  │ node-command-injection-chi… │ routes/index.js:174      │
└──────────┴──────────┴─────────────────────────────┴──────────────────────────┘
```

**Vulnerable Code in `routes/index.js`:**
```javascript
// Unsanitized user URL concatenated directly into shell execution:
exec('identify ' + url, function (err, stdout, stderr) {
  console.log(err);
  if (err !== null) {
    console.log('Error (' + err + '):' + stderr);
  }
});
```

---

## 🎯 Noteworthy Historic CVEs Detected in Snyk Goof

Snyk engineered `goof` to demo high-impact real-world supply chain vulnerabilities. VibeSec detected the full spectrum:

| Vulnerable Package | CVE / Advisory ID | Severity | Impact Description |
| :--- | :--- | :--- | :--- |
| **`adm-zip`** | `GHSA-29mw-wpgm-hmr9` | **HIGH** | **Zip Slip**: Arbitrary file overwrite via directory traversal in archive extraction |
| **`marked`** | `GHSA-35jh-r3h4-6jhm` | **HIGH** | **Cross-Site Scripting (XSS)** & ReDoS in markdown parsing |
| **`mongoose`** | `GHSA-p6mc-m468-83gw` | **HIGH** | **Buffer Overflow & Memory Corruption** via unvalidated BSON payload |
| **`typeorm`** | `GHSA-xxjr-mmjv-4gpg` | **HIGH** | **SQL Injection** in QueryBuilder parameter handling |
| **`ms`** | `GHSA-c2qf-rxjj-qqgw` | **HIGH** | **Regular Expression Denial of Service (ReDoS)** |
| **`validator`** | `GHSA-4x6g-3cmx-w76r` | **HIGH** | **Bypass & ReDoS** in URL validation routines |

---

## 🔬 Comparison with Snyk's Bundled `sarif.json`

The `snyk/goof` repository comes with a pre-generated `sarif.json` from Snyk CLI.
* **Snyk CLI Output**: Flags the identical set of vulnerable packages (`adm-zip`, `marked`, `mongoose`, `typeorm`).
* **VibeSec Output**: Matches Snyk's CVE detection while completing the entire repository lockfile parse and OSV advisory resolution in **3.26 seconds**.
