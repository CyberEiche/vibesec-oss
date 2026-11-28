# CyberEiche VibeSec Documentation

This directory contains architectural specifications, threat models, compliance blueprints, and local benchmark reports for `vibesec`.

## 🌐 Architectural Blueprint & Compliance Specifications

The platform is designed around strict air-gap compliance, multi-tenant database isolation, and real-time AST diff-scoping:

### Specifications & Blueprints:
* **01: Fast PR (<60s) & Large PR (>150 Files) Engine** — AST diff-scoping and topological risk batching for large monorepos.
* **02: Multi-Tenant Database Isolation & Verification** — Schema-level RLS policy validation and ORM query leak detection.
* **03: MedTech Regulatory Blueprint & ISO 13485 Qualification** — Deterministic audit trails, IEC 62304 SOUP management, and zero telemetry guarantees.
* **04: AI-Age QMS & Unified Auditor Reporting** — BSI IT-Grundschutz, NIS2 Article 21, and EU AI Act Article 15 compliance.
* **05: Sovereign Container Appliance Specification** — Deterministic, offline-first execution inside isolated container runtimes.

---

## 📦 In-Repo Documentation
* [DACH / EU Compliance & Threat Model](DACH_EU_COMPLIANCE_AND_THREAT_MODEL.md)
* [Noise Reduction Audit & Remediation Guide](VIBESEC_NOISE_REDUCTION_AUDIT_AND_REMEDIATION.md)
* [Marketplace Transparency Documentation](marketplace/TRANSPARENCY.md)
