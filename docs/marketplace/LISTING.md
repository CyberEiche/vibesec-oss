# GitHub Marketplace Listing Specification: VibeSec

## Application Details
* **Name**: VibeSec
* **Tagline**: Autonomous AI Security, SAST, Secrets, and Polyglot Supply Chain Protection
* **Categories**: Security, Code Quality, Code Review
* **Publisher**: Cybereiche (https://cybereiche.de)
* **Website**: https://vibesec.cybereiche.de
* **Support**: support@cybereiche.de

---

## Detailed Description

### Autonomous AI Security & Guardrails for Modern Engineering Teams
VibeSec is a developer-first security platform designed to secure modern web applications, AI pipelines, and LLM-powered services. Unlike legacy tools that only look for generic lint errors, VibeSec specializes in detecting:
* **AI & LLM Vulnerabilities**: Prompt injection attacks, unsafe agent shell execution, insecure deserialization, and unvalidated LLM output execution (OWASP Top 10 for LLMs).
* **Hardcoded Credentials & API Keys**: High-entropy token detection (OpenAI, Anthropic, AWS, Stripe, Slack, GitHub PATs, private keys).
* **Polyglot Supply Chain Risks (SCA)**: Zero-runtime lockfile vulnerability scanning across Python, JavaScript/TypeScript, Go, Rust, Java, PHP, and Ruby via Google OSV.
* **Deterministic & AI-Verified Autofix**: Automatic patch synthesis with syntax compilation checks and flaw re-scans before suggesting changes.

---

## Plans & Pricing Structure

| Tier | Price | Features |
| :--- | :--- | :--- |
| **Community / Developer** | **$0 / Free** | • Unlimited scans on public and private repositories<br>• Full SAST, Secrets, and Polyglot SCA engines<br>• Native GitHub Actions PR annotations & Step Summaries<br>• OASIS SARIF v2.1.0 output |
| **Enterprise / Team** | **Contact Sales** | • Autonomous AI Auto-Fix PR creation<br>• Executive & Compliance PDF reports (BSI TR-03161 & DiPA)<br>• On-Premises Docker / VPC deployment<br>• Dedicated SLA & custom rulepack authoring |

---

## Minimum GitHub App Permissions

VibeSec adheres strictly to the Principle of Least Privilege:
* **Repository Checks**: `Read & write` (to publish Check Runs and annotations)
* **Pull Requests**: `Read & write` (to post concise review summaries and diff suggestions)
* **Repository Contents**: `Read-only` (to scan source files and dependency manifests)
* **Metadata**: `Read-only` (basic repository information)

