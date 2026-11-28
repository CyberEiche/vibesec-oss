# Workspace Guidelines for CyberEiche VibeSec

## Architecture & Compliance Rules

> **MANDATORY INVARIANT:**
> 1. Ensure all CLI commands, models, and interfaces match the contracts established across the `vibesec` specifications and schemas.
> 2. Preserve 100% test coverage across `tests/e2e_compliance/` and existing test suites.

## Documentation & Markdown Invariant

> **MANDATORY INVARIANT FOR ROOT README:**
> In the project root `README.md`, do NOT include direct relative or absolute links to internal repository files or folders (e.g. `[Read Report ↗](benchmarks/reports/01_owasp_pygoat.md)` or `[Benchmark Suite](benchmarks/README.md)`). The root `README.md` is published to PyPI and external packaging registries where local relative file links break. Keep references in `README.md` as plain clean text, external documentation URLs, or official web links only. Local file navigation links belong exclusively in subfolder documentation (e.g. `benchmarks/README.md`).
