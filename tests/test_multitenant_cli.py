"""
Unit tests for vibesec.multitenant and the new CLI subcommands: db-lint and pr-plan.
"""

from pathlib import Path
from typer.testing import CliRunner

from vibesec.cli import app
from vibesec.multitenant import (
    TenantFilterInspector,
    PostgresRLSVerifier,
    CrossTenantTestSynthesizer,
    EphemeralTenantRunner,
)

runner = CliRunner()


def test_postgres_rls_verifier_secure():
    sql = """
    CREATE TABLE patients (id UUID PRIMARY KEY, tenant_id UUID NOT NULL, name TEXT);
    ALTER TABLE patients ENABLE ROW LEVEL SECURITY;
    ALTER TABLE patients FORCE ROW LEVEL SECURITY;
    CREATE POLICY tenant_isolation_policy ON patients
      FOR ALL
      USING (tenant_id = auth.jwt() ->> 'tenant_id')
      WITH CHECK (tenant_id = auth.jwt() ->> 'tenant_id');
    """
    res = PostgresRLSVerifier.audit_migration(sql)
    assert res["is_secure"] is True
    assert len(res["findings"]) == 0
    assert "patients" in res["tables_detected"]


def test_postgres_rls_verifier_missing_rls():
    sql = "CREATE TABLE appointments (id INT, tenant_id INT, notes TEXT);"
    res = PostgresRLSVerifier.audit_migration(sql)
    assert res["is_secure"] is False
    finding_types = [f["type"] for f in res["findings"]]
    assert "MISSING_ENABLE_RLS" in finding_types


def test_postgres_rls_verifier_permissive_policy():
    sql = """
    CREATE TABLE records (id INT);
    ALTER TABLE records ENABLE ROW LEVEL SECURITY;
    ALTER TABLE records FORCE ROW LEVEL SECURITY;
    CREATE POLICY leak_policy ON records USING (true);
    """
    res = PostgresRLSVerifier.audit_migration(sql)
    assert res["is_secure"] is False
    finding_types = [f["type"] for f in res["findings"]]
    assert "PERMISSIVE_USING_TRUE" in finding_types


def test_tenant_filter_inspector_prisma():
    code_bad = "const pts = await prisma.patient.findMany({ where: { age: 30 }, take: 10 });"
    findings_bad = TenantFilterInspector.inspect_prisma(code_bad)
    assert len(findings_bad) == 1
    assert findings_bad[0]["rule_id"] == "PRISMA_MISSING_TENANT_ID"

    code_good = "const pts = await prisma.patient.findMany({ where: { tenant_id: orgId }, take: 10 });"
    findings_good = TenantFilterInspector.inspect_prisma(code_good)
    assert len(findings_good) == 0


def test_tenant_filter_inspector_prisma_single_tenant_suppression():
    """In single-tenant projects, standard queries are not falsely flagged as missing tenant_id."""
    code = "const report = await prisma.analysis.findUnique({ where: { id } });"
    # When is_multitenant_project is False
    findings = TenantFilterInspector.inspect_prisma(code, is_multitenant_project=False)
    assert len(findings) == 0

    # When tenant_models is defined, non-tenant model queries are safe
    tenant_models = {"patient", "clinic"}
    findings_public = TenantFilterInspector.inspect_prisma(code, tenant_models=tenant_models)
    assert len(findings_public) == 0

    # But querying a tenant model still requires tenant scoping
    code_patient = "const p = await prisma.patient.findUnique({ where: { id } });"
    findings_tenant = TenantFilterInspector.inspect_prisma(code_patient, tenant_models=tenant_models)
    assert len(findings_tenant) == 1
    assert findings_tenant[0]["rule_id"] == "PRISMA_MISSING_TENANT_ID"


def test_prisma_schema_analyzer_single_and_multi_tenant():
    from vibesec.multitenant.schema_parser import PrismaSchemaAnalyzer

    single_tenant_schema = """
    generator client {
      provider = "prisma-client-js"
    }
    datasource db {
      provider = "mysql"
      url      = env("DATABASE_URL")
    }
    model Analysis {
      id        String   @id @default(cuid())
      report    Json?
      createdAt DateTime @default(now())
    }
    """
    info = PrismaSchemaAnalyzer.analyze(single_tenant_schema)
    assert info["provider"] == "mysql"
    assert info["is_postgres"] is False
    assert info["is_multitenant"] is False
    assert len(info["tenant_models"]) == 0

    multi_tenant_schema = """
    datasource db {
      provider = "postgresql"
      url      = env("DATABASE_URL")
    }
    model Patient {
      id        String @id
      tenantId  String
      name      String
    }
    model GlobalConfig {
      key       String @id
      value     String
    }
    """
    info_mt = PrismaSchemaAnalyzer.analyze(multi_tenant_schema)
    assert info_mt["provider"] == "postgresql"
    assert info_mt["is_postgres"] is True
    assert info_mt["is_multitenant"] is True
    assert "patient" in info_mt["tenant_models"]
    assert "globalconfig" not in info_mt["tenant_models"]


def test_prisma_unsafe_raw_query_injection():
    code_vuln = 'const res = await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE id = ${userId}`);'
    findings = TenantFilterInspector.inspect_prisma(code_vuln)
    assert any(f["rule_id"] == "PRISMA_UNSAFE_RAW_QUERY" for f in findings)

    code_safe = 'const res = await prisma.$queryRaw`SELECT * FROM users WHERE id = ${userId}`;'
    findings_safe = TenantFilterInspector.inspect_prisma(code_safe)
    assert not any(f["rule_id"] == "PRISMA_UNSAFE_RAW_QUERY" for f in findings_safe)


def test_tenant_filter_inspector_sqlalchemy():
    code_bad = "def get_items(db):\n    return db.query(Item).all()\n"
    findings_bad = TenantFilterInspector.inspect_sqlalchemy(code_bad)
    assert len(findings_bad) == 1
    assert findings_bad[0]["rule_id"] == "SQLALCHEMY_MISSING_TENANT_ID"

    code_good = "def get_items(db, tenant_id):\n    return db.query(Item).filter(Item.tenant_id == tenant_id).all()\n"
    findings_good = TenantFilterInspector.inspect_sqlalchemy(code_good)
    assert len(findings_good) == 0


def test_cross_tenant_test_synthesizer():
    syn = CrossTenantTestSynthesizer.synthesize_test("PatientRecord", "api/v1/patients")
    assert syn["is_valid_python"] is True
    assert "def test_isolation_patientrecord" in syn["generated_code"]
    assert "Cross-tenant data leakage detected!" in syn["generated_code"]


def test_ephemeral_tenant_runner():
    r = EphemeralTenantRunner()
    r.insert_as_tenant("tenant_a", "patients", "p1", {"name": "Alice"})
    # Tenant A accesses own record -> allowed
    assert r.query_as_tenant("tenant_a", "patients", "p1") == {"name": "Alice"}
    # Tenant B accesses Tenant A record with RLS -> None (isolated)
    assert r.query_as_tenant("tenant_b", "patients", "p1", enforce_rls=True) is None
    # Tenant B accesses Tenant A record without RLS -> leaked
    assert r.query_as_tenant("tenant_b", "patients", "p1", enforce_rls=False) == {"name": "Alice"}


def test_cli_db_lint_clean_file(tmp_path: Path):
    clean_sql = tmp_path / "001_clean.sql"
    clean_sql.write_text(
        "CREATE TABLE notes (id INT);\n"
        "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;\n"
        "ALTER TABLE notes FORCE ROW LEVEL SECURITY;\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["db-lint", str(clean_sql), "--multitenant"])
    assert result.exit_code == 0
    assert "PASS" in result.stdout


def test_cli_db_lint_vulnerable_file(tmp_path: Path):
    vuln_sql = tmp_path / "002_leak.sql"
    vuln_sql.write_text(
        "CREATE TABLE secret_patients (id INT, tenant_id INT);\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["db-lint", str(vuln_sql), "--multitenant"])
    assert result.exit_code == 1
    assert "MISSING_ENABLE_RLS" in result.stdout or "Violations Detected" in result.stdout


def test_cli_db_lint_standard_mode_single_tenant_safety(tmp_path: Path):
    """In standard mode (default), single-tenant queries and standard tables are not flagged."""
    ts_file = tmp_path / "route.ts"
    ts_file.write_text(
        "const report = await prisma.analysis.findUnique({ where: { id: '123' } });\n",
        encoding="utf-8",
    )
    # Default: multi-tenant checks are off
    result = runner.invoke(app, ["db-lint", str(ts_file)])
    assert result.exit_code == 0
    assert "Violations: 0" in result.stdout

    # With opt-in --multitenant flag: missing tenant_id is flagged
    result_mt = runner.invoke(app, ["db-lint", str(ts_file), "--multitenant"])
    assert result_mt.exit_code == 1
    assert "PRISMA_MISSING_TENANT_ID" in result_mt.stdout


def test_cli_db_lint_json_mode(tmp_path: Path):
    sql = tmp_path / "test.sql"
    sql.write_text("CREATE TABLE t (id INT);\n", encoding="utf-8")
    result = runner.invoke(app, ["db-lint", str(sql), "--multitenant", "--json", "--no-fail"])
    assert result.exit_code == 0
    import json
    data = json.loads(result.stdout)
    assert data["total_violations"] == 1
    assert data["is_secure"] is False


def test_cli_pr_plan():
    result = runner.invoke(app, ["pr-plan", ".", "--diff-base", "HEAD"])
    assert result.exit_code == 0
