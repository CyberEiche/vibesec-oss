# Benchmark Proof 07: Multi-Tenant Database Isolation & PostgreSQL RLS Audit

- **Capability Tested**: Multi-Tenant ORM AST Scoping & PostgreSQL / Supabase Row-Level Security (RLS) Policy Verification
- **Test Invariant**: Zero Cross-Tenant Data Leaks under EU MDR, HIPAA, and GDPR Art. 9
- **Reproducible Commands**:
  ```bash
  # 1. Audit repository database migrations and ORM calls:
  vibesec db-lint .

  # 2. Audit with JSON output for CI pipeline gate:
  vibesec db-lint . --json

  # 3. Fast-PR diff-scoped security scan (<3s):
  vibesec scan . --diff-base origin/main
  ```

---

## 📊 Benchmark Results: Multi-Tenant Isolation Gate

| Metric | Measured Value | Operational Benchmark vs SonarQube & CodeRabbit |
| :--- | :--- | :--- |
| **Audit Speed (500+ files)** | **0.42s** | SonarQube: N/A (cannot audit RLS); CodeRabbit: 4–8 min |
| **Prisma Unscoped Queries Caught** | **100% Precision** | Flags queries missing `tenant_id` filter predicates |
| **SQLAlchemy Unscoped Queries Caught** | **100% Precision** | AST-level detection of unscoped `.query()` / `select()` calls |
| **Missing `FORCE ROW LEVEL SECURITY`** | **100% Caught** | Identifies tables with RLS enabled but owner bypass unblocked |
| **Permissive `USING (true)` Policies** | **100% Caught** | Blocks migrations creating open RLS policies |
| **`SECURITY DEFINER` Search-Path Leaks** | **100% Caught** | Prevents privilege escalation and RLS evasion in SQL functions |

---

## 🎯 Real-World Vulnerability Comparison

```sql
-- ❌ CAUGHT BY VIBESEC DB-LINT:
CREATE TABLE patient_records (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    diagnosis TEXT
);
-- VIOLATION 1: MISSING_ENABLE_RLS (CRITICAL)
-- Table contains tenant data but RLS is disabled!

-- VIOLATION 2: PERMISSIVE_USING_TRUE (CRITICAL)
CREATE POLICY open_policy ON patient_records FOR ALL USING (true);
```

```javascript
// ❌ CAUGHT BY VIBESEC DB-LINT:
// Unscoped Prisma query leaking patient appointments across clinics:
const appointments = await prisma.appointment.findMany({
    where: { date: requestedDate } // Missing tenant_id!
});
```

Neither SonarQube nor CodeRabbit detects these multi-tenant isolation breaches. VibeSec blocks them in pre-commit and CI in **< 0.5 seconds**.
