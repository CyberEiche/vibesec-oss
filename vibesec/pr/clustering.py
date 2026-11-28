"""
vibesec/pr/clustering.py
Topological Module Clustering & Bounded Batch Partitioner.
"""
from __future__ import annotations

import fnmatch
from pathlib import Path
from typing import Dict, List, Tuple
from vibesec.pr.models import ClusterCategory, FileRiskScore, PRBatchChunk

CLUSTER_PATTERNS: List[Tuple[ClusterCategory, List[str]]] = [
    (
        ClusterCategory.PERSISTENCE_SCHEMA,
        [
            "*/migrations/*",
            "*migrations/*",
            "*/supabase/*",
            "*supabase/*",
            "*/prisma/*",
            "*prisma/*",
            "*/schema/*",
            "*schema/*",
            "*.sql",
            "*/alembic/*",
            "*/drizzle/*",
            "*/entities/*",
        ],
    ),
    (
        ClusterCategory.AUTH_IAM,
        [
            "*/auth/*",
            "*auth/*",
            "*/iam/*",
            "*iam/*",
            "*/middleware/*",
            "*middleware/*",
            "*/session/*",
            "*session/*",
            "*/crypto/*",
            "*crypto/*",
            "*/security/*",
            "*security/*",
            "*/jwt/*",
            "*jwt/*",
            "*/rbac/*",
            "*rbac/*",
            "*/guards/*",
        ],
    ),
    (
        ClusterCategory.API_INGRESS,
        [
            "*/api/*",
            "*api/*",
            "*/controllers/*",
            "*controllers/*",
            "*/routes/*",
            "*routes/*",
            "*/endpoints/*",
            "*endpoints/*",
            "*/server_actions/*",
            "*server_actions/*",
            "*/graphql/*",
            "*graphql/*",
            "*/trpc/*",
            "*trpc/*",
            "*/handlers/*",
            "*handlers/*",
        ],
    ),
    (
        ClusterCategory.DOCS_TESTS,
        [
            "*/tests/*",
            "*tests/*",
            "*/specs/*",
            "*specs/*",
            "*/fixtures/*",
            "*fixtures/*",
            "*/mocks/*",
            "*mocks/*",
            "*/docs/*",
            "*docs/*",
            "*.md",
            "*.rst",
            "*.txt",
            "*/.github/*",
            "*test_*",
            "*_test.*",
        ],
    ),
    (
        ClusterCategory.UI_PRESENTATION,
        [
            "*/components/*",
            "*components/*",
            "*/pages/*",
            "*pages/*",
            "*/views/*",
            "*views/*",
            "*/styles/*",
            "*styles/*",
            "*.css",
            "*.scss",
            "*.less",
            "*/assets/*",
            "*/static/*",
            "*/public/*",
        ],
    ),
    (
        ClusterCategory.BUSINESS_LOGIC,
        [
            "*/services/*",
            "*services/*",
            "*/models/*",
            "*models/*",
            "*/domain/*",
            "*domain/*",
            "*/workers/*",
            "*workers/*",
            "*/tasks/*",
            "*tasks/*",
            "*/jobs/*",
            "*jobs/*",
            "*/utils/*",
            "*utils/*",
            "*/lib/*",
            "*lib/*",
        ],
    ),
]


def classify_file_cluster(file_path: str) -> ClusterCategory:
    clean_p = file_path.replace("\\", "/").lstrip("./")
    for category, patterns in CLUSTER_PATTERNS:
        for pat in patterns:
            if fnmatch.fnmatch(clean_p, pat) or fnmatch.fnmatch(
                Path(clean_p).name, pat
            ):
                return category
    suffix = Path(clean_p).suffix.lower()
    if suffix in (".py", ".ts", ".js", ".go", ".rs", ".java"):
        return ClusterCategory.BUSINESS_LOGIC
    if suffix in (".tsx", ".jsx", ".html", ".vue", ".svelte"):
        return ClusterCategory.UI_PRESENTATION
    return ClusterCategory.BUSINESS_LOGIC


def partition_into_bounded_batches(
    file_scores: List[FileRiskScore],
    max_files_per_batch: int = 50,
    max_loc_per_batch: int = 5000,
) -> List[PRBatchChunk]:
    """
    Partitions scored files into topological, bounded batch chunks ordered by priority.
    If the total files fit within a single batch, executes as a single-pass unified batch.
    """
    if not file_scores:
        return []

    priority_order = [
        (ClusterCategory.PERSISTENCE_SCHEMA, 0),
        (ClusterCategory.AUTH_IAM, 1),
        (ClusterCategory.API_INGRESS, 2),
        (ClusterCategory.BUSINESS_LOGIC, 3),
        (ClusterCategory.UI_PRESENTATION, 4),
        (ClusterCategory.DOCS_TESTS, 5),
    ]
    rank_map = {cat: rank for cat, rank in priority_order}

    total_loc = sum(s.loc_delta for s in file_scores)
    # Fast path: If the entire PR fits within single-batch constraints, avoid multi-batch fragmentation
    if len(file_scores) <= max_files_per_batch and total_loc <= max_loc_per_batch:
        sorted_scores = sorted(
            file_scores,
            key=lambda s: (rank_map.get(s.category, 99), -s.raw_score, -s.loc_delta),
        )
        scores_vals = [s.raw_score for s in sorted_scores]
        highest_priority_cat = sorted_scores[0].category
        return [
            PRBatchChunk(
                chunk_id="chunk-unified-batch-1",
                category=highest_priority_cat,
                priority_rank=rank_map.get(highest_priority_cat, 0),
                files=[s.file_path for s in sorted_scores],
                total_loc_delta=total_loc,
                average_risk_score=round(sum(scores_vals) / len(scores_vals), 2),
                max_risk_score=round(max(scores_vals), 2),
            )
        ]

    clustered: Dict[ClusterCategory, List[FileRiskScore]] = {
        cat: [] for cat in ClusterCategory
    }
    for score in file_scores:
        clustered[score.category].append(score)

    chunks: List[PRBatchChunk] = []

    for category, rank in priority_order:
        files = clustered[category]
        if not files:
            continue
        files.sort(key=lambda s: (s.raw_score, s.loc_delta), reverse=True)

        batch_idx = 1
        current_files: List[str] = []
        current_loc = 0
        current_scores: List[float] = []

        for f in files:
            if current_files and (
                len(current_files) >= max_files_per_batch
                or (current_loc + f.loc_delta) > max_loc_per_batch
            ):
                chunks.append(
                    PRBatchChunk(
                        chunk_id=f"chunk-{category.value.lower()}-batch-{batch_idx}",
                        category=category,
                        priority_rank=rank,
                        files=current_files,
                        total_loc_delta=current_loc,
                        average_risk_score=round(
                            sum(current_scores) / len(current_scores), 2
                        ),
                        max_risk_score=round(max(current_scores), 2),
                    )
                )
                batch_idx += 1
                current_files = []
                current_loc = 0
                current_scores = []

            current_files.append(f.file_path)
            current_loc += f.loc_delta
            current_scores.append(f.raw_score)

        if current_files:
            chunks.append(
                PRBatchChunk(
                    chunk_id=f"chunk-{category.value.lower()}-batch-{batch_idx}",
                    category=category,
                    priority_rank=rank,
                    files=current_files,
                    total_loc_delta=current_loc,
                    average_risk_score=round(
                        sum(current_scores) / len(current_scores), 2
                    ),
                    max_risk_score=round(max(current_scores), 2),
                )
            )

    return chunks
