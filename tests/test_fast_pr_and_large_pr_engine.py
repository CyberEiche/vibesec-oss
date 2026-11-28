import asyncio
import math
from pathlib import Path
import pytest

from vibesec.cache.cas import (
    AstNormalizer,
    ContentAddressableCache,
    compute_normalized_ast_hash,
)
from vibesec.diff.ast_expander import AstScopeExpander
from vibesec.diff.models import ChangeType, FileDiff, GitDiffContext
from vibesec.diff.scoper import GitDiffScoper
from vibesec.engine.watchdog import (
    LatencyBudgetGuard,
    run_subprocess_with_watchdog,
)
from vibesec.models import RawFinding, Severity
from vibesec.pr.clustering import (
    classify_file_cluster,
    partition_into_bounded_batches,
)
from vibesec.pr.dependency_graph import (
    StaticImportExtractor,
    WorkspaceDependencyGraph,
)
from vibesec.pr.models import ClusterCategory, FileRiskScore
from vibesec.pr.pipeline import plan_large_pr_analysis
from vibesec.pr.risk_scoring import calculate_risk_score, count_ast_sinks


def test_unified_diff_parsing(tmp_path: Path):
    sample_diff = """diff --git a/app/auth.py b/app/auth.py
new file mode 100644
index 0000000..e69de29
@@ -0,0 +1,25 @@
+def login():
+    pass
diff --git a/app/billing.py b/app/billing.py
index 1111111..2222222 100644
--- a/app/billing.py
+++ b/app/billing.py
@@ -10,3 +10,5 @@ def get_invoice():
+    user_id = request.args.get("id")
+    return fetch(user_id)
diff --git a/package-lock.json b/package-lock.json
index 3333333..4444444 100644
--- a/package-lock.json
+++ b/package-lock.json
@@ -5,2 +5,2 @@
"""
    scoper = GitDiffScoper(tmp_path)
    ctx = scoper.parse_unified_diff(sample_diff)

    assert ctx.is_diff_scoped is True
    assert "app/auth.py" in ctx.changed_files
    assert "app/billing.py" in ctx.changed_files
    assert "package-lock.json" in ctx.changed_files
    assert "package-lock.json" in ctx.changed_lockfiles

    auth_diff = ctx.file_diffs["app/auth.py"]
    assert auth_diff.change_type == ChangeType.ADDED
    assert auth_diff.is_fully_scoped is True

    billing_diff = ctx.file_diffs["app/billing.py"]
    assert billing_diff.change_type == ChangeType.MODIFIED
    assert (10, 14) in billing_diff.raw_changed_intervals


def test_ast_scope_expansion_python(tmp_path: Path):
    py_code = """
import os

@require_admin
@audit_log
def transfer_funds(account_id, amount):
    # Untouched comment
    print("Initiating transfer")
    if amount > 10000:
        flag_transfer(account_id)
    return True

def helper():
    return 42
"""
    py_file = tmp_path / "transfer.py"
    py_file.write_text(py_code.strip(), encoding="utf-8")

    scoper = AstScopeExpander(tmp_path)
    diff_ctx = GitDiffContext(
        is_diff_scoped=True,
        changed_files=["transfer.py"],
        file_diffs={
            "transfer.py": FileDiff(
                path="transfer.py",
                change_type=ChangeType.MODIFIED,
                raw_changed_intervals=[(8, 9)],  # Inside transfer_funds body
            )
        },
    )

    expanded_ctx = scoper.expand_context(diff_ctx)
    f_diff = expanded_ctx.file_diffs["transfer.py"]
    assert len(f_diff.expanded_ast_intervals) == 1
    start, end = f_diff.expanded_ast_intervals[0]
    # Enclosing scope must capture decorators upward
    assert start <= 3
    assert end >= 10

    # In-scope check
    assert expanded_ctx.is_finding_in_scope("transfer.py", line=9) is True
    # Finding at line 4 (inside function) is retained!
    assert expanded_ctx.is_finding_in_scope("transfer.py", line=4) is True
    # Finding outside function in untouched helper() is rejected
    assert expanded_ctx.is_finding_in_scope("transfer.py", line=13) is False


def test_ast_normalization_invariance(tmp_path: Path):
    f1 = tmp_path / "mod1.py"
    f2 = tmp_path / "mod2.py"

    code1 = """
def calculate(a, b):
    return a + b
"""
    code2 = """
# Added leading comments
def calculate(a, b):
    \"\"\"Docstring explaining calculate.\"\"\"
    return a + b
"""
    f1.write_text(code1.strip(), encoding="utf-8")
    f2.write_text(code2.strip(), encoding="utf-8")

    h1 = compute_normalized_ast_hash(f1, "rulesha123", "1.0")
    h2 = compute_normalized_ast_hash(f2, "rulesha123", "1.0")

    assert h1 is not None
    assert h2 is not None
    assert h1 == h2, "AST Normalization failed: Comments/docstrings must not change hash"


def test_cas_cache_roundtrip(tmp_path: Path):
    cache = ContentAddressableCache(tmp_path / ".cache")
    ast_hash = "abcdef1234567890"

    assert cache.get_ast_entry(ast_hash) is None

    test_finding = RawFinding(
        engine="Opengrep",
        rule_id="SEC-001",
        title="Test vuln",
        severity=Severity.HIGH,
        file="app.py",
        line_number=10,
    )
    cache.put_ast_entry(ast_hash, is_clean=False, findings=[test_finding])

    entry = cache.get_ast_entry(ast_hash)
    assert entry is not None
    is_clean, findings = entry
    assert is_clean is False
    assert len(findings) == 1
    assert findings[0].rule_id == "SEC-001"


def test_latency_watchdog_adaptive_timeout():
    guard = LatencyBudgetGuard(global_budget_seconds=60.0, reserve_seconds=7.0)
    timeout = guard.compute_engine_timeout(max_engine_budget=25.0)
    assert timeout <= 25.0
    assert timeout > 0.0


@pytest.mark.asyncio
async def test_watchdog_process_group_termination():
    code, out, err, timed_out = await run_subprocess_with_watchdog(
        ["sleep", "5"], timeout_seconds=0.3
    )
    assert timed_out is True
    assert code == -1


def test_topological_clustering_categories():
    assert (
        classify_file_cluster("db/migrations/001_create_users.sql")
        == ClusterCategory.PERSISTENCE_SCHEMA
    )
    assert (
        classify_file_cluster("src/auth/session_manager.py")
        == ClusterCategory.AUTH_IAM
    )
    assert (
        classify_file_cluster("app/api/v1/routes.ts")
        == ClusterCategory.API_INGRESS
    )
    assert (
        classify_file_cluster("services/payment_service.py")
        == ClusterCategory.BUSINESS_LOGIC
    )
    assert (
        classify_file_cluster("components/DashboardCard.tsx")
        == ClusterCategory.UI_PRESENTATION
    )
    assert (
        classify_file_cluster("tests/unit/test_auth.py")
        == ClusterCategory.DOCS_TESTS
    )


def test_bounded_batch_partitioning():
    scores = []
    # 120 files in UI presentation
    for i in range(120):
        scores.append(
            FileRiskScore(
                file_path=f"components/Item_{i}.tsx",
                category=ClusterCategory.UI_PRESENTATION,
                raw_score=1.5,
                category_weight=1.0,
                ast_sink_score=0.0,
                loc_delta=20,
                loc_factor=3.0,
                attack_surface_multiplier=1.0,
            )
        )

    chunks = partition_into_bounded_batches(
        scores, max_files_per_batch=50, max_loc_per_batch=5000
    )
    assert len(chunks) == 3
    assert len(chunks[0].files) == 50
    assert len(chunks[1].files) == 50
    assert len(chunks[2].files) == 20


def test_bounded_batch_partitioning_small_pr_fast_path():
    # 10 files across 3 categories (Auth, API, UI)
    scores = [
        FileRiskScore(
            file_path="src/auth/login.py",
            category=ClusterCategory.AUTH_IAM,
            raw_score=15.0,
            category_weight=10.0,
            ast_sink_score=1.0,
            loc_delta=20,
            loc_factor=3.0,
            attack_surface_multiplier=1.0,
        ),
        FileRiskScore(
            file_path="src/api/routes.ts",
            category=ClusterCategory.API_INGRESS,
            raw_score=10.0,
            category_weight=7.0,
            ast_sink_score=0.0,
            loc_delta=15,
            loc_factor=2.0,
            attack_surface_multiplier=1.0,
        ),
        FileRiskScore(
            file_path="src/components/Card.tsx",
            category=ClusterCategory.UI_PRESENTATION,
            raw_score=2.0,
            category_weight=1.0,
            ast_sink_score=0.0,
            loc_delta=10,
            loc_factor=1.0,
            attack_surface_multiplier=1.0,
        ),
    ]
    chunks = partition_into_bounded_batches(scores, max_files_per_batch=50)
    # Under 50 files -> fast path keeps all in 1 unified batch
    assert len(chunks) == 1
    assert chunks[0].chunk_id == "chunk-unified-batch-1"
    assert len(chunks[0].files) == 3
    assert chunks[0].category == ClusterCategory.AUTH_IAM


def test_risk_score_formula_exactness():
    content = """
import os

def run_command(cmd):
    eval(cmd)
"""
    # Auth category: base weight 10.0, 1 eval (sink=3.0), delta=50 LOC
    score = calculate_risk_score(
        file_path="src/auth/handler.py", content=content, loc_delta=50
    )
    # R(F) = 10.0 * (1 + 0.5 * 3.0 + 0.2 * ln(51)) * 1.0
    expected_loc_factor = math.log(51)
    expected_r = round(10.0 * (1.0 + 1.5 + 0.2 * expected_loc_factor) * 1.0, 2)
    assert score.raw_score == expected_r
    assert score.category == ClusterCategory.AUTH_IAM


def test_dependency_graph_and_leaf_pruning(tmp_path: Path):
    f_auth = tmp_path / "auth.py"
    f_auth.write_text(
        "def login():\n    return True\n", encoding="utf-8"
    )

    f_api = tmp_path / "api.py"
    f_api.write_text(
        "import auth\ndef endpoint():\n    return auth.login()\n",
        encoding="utf-8",
    )

    f_ui = tmp_path / "Button.tsx"
    f_ui.write_text(
        "export const Button = () => <button>Click</button>;",
        encoding="utf-8",
    )

    graph = WorkspaceDependencyGraph(tmp_path)
    graph.build_graph(["auth.py", "api.py", "Button.tsx"])

    assert graph.nodes["auth.py"].is_leaf is False  # Imported by api.py
    assert graph.nodes["api.py"].is_leaf is True   # Not imported by any file
    assert graph.nodes["Button.tsx"].is_leaf is True

    scores = [
        calculate_risk_score("auth.py", f_auth.read_text(), 10),
        calculate_risk_score("api.py", f_api.read_text(), 10),
        calculate_risk_score("Button.tsx", f_ui.read_text(), 10),
    ]

    pruned = graph.apply_leaf_pruning(scores, prune_threshold=2.0)
    # Button.tsx has score ~1.48 (< 2.0) and is a leaf -> pruned!
    # api.py has API category (weight 7.0 > 2.0) -> retained!
    assert pruned == 1
    assert scores[2].is_pruned_from_deep_sast is True
    assert scores[0].is_pruned_from_deep_sast is False
    assert scores[1].is_pruned_from_deep_sast is False


@pytest.mark.asyncio
async def test_plan_large_pr_analysis(tmp_path: Path):
    files = []
    for i in range(160):
        p = tmp_path / f"service_{i}.py"
        p.write_text("def run():\n    pass\n", encoding="utf-8")
        files.append(f"service_{i}.py")

    plan = await plan_large_pr_analysis(tmp_path, files)
    assert plan.total_files_in_pr == 160
    assert len(plan.chunks) >= 4
    assert len(plan.execution_passes_planned) == 4
