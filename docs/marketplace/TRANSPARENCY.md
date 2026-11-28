# GitHub Marketplace Transparency Disclosures: VibeSec

This document establishes the official transparency disclosures for the **VibeSec GitHub App** on GitHub Marketplace, complying with the GitHub Marketplace Developer Agreement and Data Protection Addendum (DPA).

---

## 1. Data Handling & Storage Policy

| Question | VibeSec Policy |
| :--- | :--- |
| **Is customer source code stored on persistent servers?** | **NO.** In the GitHub Action / CLI, code never leaves the customer's runner. In the GitHub App, code is processed ephemerally in RAM and purged immediately upon scan completion. |
| **How long is ephemeral code retained?** | **0 Hours.** All in-memory buffers and temporary clone directories are wiped immediately after the check run finishes. Zero persistence. |
| **Is customer code used to train AI models?** | **NO.** Customer code is NEVER used for model training, fine-tuning, or telemetry. |
| **Where is data processed?** | **100% Sovereign European Infrastructure.** Dedicated ISO-27001-certified Hetzner data centers located in Nuremberg and Falkenstein, Germany. |
| **Encryption Standards** | **TLS 1.3** in transit; AES-256 for all temporary scratch storage. |

---

## 2. Third-Party Sharing & LLM Integration (Our Key Advantage over Competitors)

* **Competitor Approach (e.g. Metabob)**: Clones code to their cloud and forwards snippets to external third-party LLM APIs with disclaimers that they cannot control how data is used.
* **VibeSec Approach**:
  1. **Deterministic Fixes First**: ~60% of fixes use Semgrep's built-in AST repair, running **100% offline with zero external API calls**.
  2. **Bring Your Own Key (BYOK)**: For intelligent AI patches, customers supply their own Anthropic/OpenAI keys or point to their private local Ollama / vLLM endpoint. **Customer data remains under the customer's direct contract and privacy agreements.**

---

## 3. Incident Response & Security SLA

* **Incident Notification SLA**: In the event of any security incident affecting customer data, Cybereiche notifies all affected organization administrators and GitHub within **24 hours**.
* **Coordinated Vulnerability Disclosure**: Security researchers can report vulnerabilities directly via `contact@cybereiche.de` with a guaranteed initial response within 4 hours.
* **Penetration Testing**: Continuous automated scanning via VibeSec itself, paired with external annual penetration audits.

---

## 4. Requested GitHub Permissions Justification

| Permission | Scope | Justification |
| :--- | :--- | :--- |
| **Checks** | `Read & write` | Required to create Check Runs and render line-by-line security annotations on Pull Requests. |
| **Pull Requests** | `Read & write` | Required to post summary comments with suggested git diff patches. |
| **Repository Contents** | `Read-only` | Required to read source files and lockfiles to identify security vulnerabilities. |
| **Metadata** | `Read-only` | Required to verify repository existence and event headers. |

