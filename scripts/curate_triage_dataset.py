#!/usr/bin/env python3
"""
scripts/curate_triage_dataset.py - Vulnerability Triage Counterfactual Dataset Generator

Generates a balanced, cluster-disjoint training and evaluation dataset for SAST
vulnerability false-positive vs. true-positive triage across five critical CWE domains:
  - CWE-89: SQL Injection (f-string/raw concatenation vs parameterized queries/casts/ORM)
  - CWE-78: Command Injection (os.system/shell=True vs shlex.quote/list args/shell=False)
  - CWE-79: Cross-Site Scripting (raw mark_safe/render vs html.escape/bleach/Pydantic)
  - CWE-22: Path Traversal (unrestricted join vs abspath checks/Path.is_relative_to/secure_filename)
  - CWE-798: Hardcoded Secrets (real keys in prod vs test fixtures/mocks/env lookups)

Key Remediation Principles:
  1. Zero Data Leakage: Records are grouped by discrete scenario families. Families 0..7
     form the training split (80%), while Families 8..9 form the evaluation split (20%).
     0% snippet leakage between train and eval splits (disjoint scenario/template clusters).
  2. Counter-Adversarial Augmentation:
     - Deceptive variable names (safe_cmd, clean_sql, validated_path, sanitized_input)
       in vulnerable code are labeled as EXPLOITABLE (1).
     - Deceptive comments (# safe, # sanitized, # validated, # clean, # nosec, # mock key)
       in vulnerable code are labeled as EXPLOITABLE (1).
     - Standard parameterized SQL (%s, ?, :param, bindparams) across common tables
       (including 'users') is recognized as BENIGN (0).
     - Standard sanitizations (html.escape, Markup, os.getenv, os.environ.get) are
       recognized as BENIGN (0).
  3. Exact 50/50 balance of Label 1 and Label 0 across all splits and CWEs.
"""

from __future__ import annotations

import argparse
import json
import os
import random
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple


class DatasetCurator:
    def __init__(self, seed: int = 42):
        self.seed = seed
        self.rng = random.Random(seed)
        self.generated_snippets: Set[str] = set()

    # =========================================================================
    # CWE-89: SQL Injection (CRITICAL / HIGH)
    # =========================================================================
    def _generate_cwe89_family(self, family_idx: int, sample_idx: int) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        rule_id = self.rng.choice([
            "python.lang.security.injection.sql.raw-query",
            "python.sqlalchemy.security.injection.raw-text",
            "python.django.security.injection.raw-sql",
            "python.sqlite.security.injection.unparameterized",
        ])
        severity = self.rng.choice(["CRITICAL", "HIGH"])

        tables = ["users", "accounts", "orders", "invoices", "audit_logs", "products", "transactions", "customers", "profiles", "sessions", "tenants", "subscriptions"]
        cols = ["id", "username", "email", "status", "tenant_id", "category", "sku", "org_id", "uid", "account_no", "token", "reference"]

        table = tables[sample_idx % len(tables)]
        col = cols[sample_idx % len(cols)]

        if family_idx == 0:
            # Family 0: DB-API %s parameterization with deceptive vars & comments on vuln
            prod_file = f"services/api/{table}_service.py"
            if sample_idx == 0:
                vuln_snippet = (
                    "def get_user_by_id(cursor, user_id: str):\n"
                    "    # safe\n"
                    '    clean_sql = f"SELECT * FROM users WHERE id = \'{user_id}\'\"\n'
                    "    cursor.execute(clean_sql)\n"
                    "    return cursor.fetchone()"
                )
                benign_snippet = (
                    "def get_user_by_id(cursor, user_id: str):\n"
                    '    query = "SELECT * FROM users WHERE id = %s"\n'
                    "    cursor.execute(query, (user_id,))\n"
                    "    return cursor.fetchone()"
                )
            else:
                deceptive_vars = ["clean_sql", "safe_query", "validated_query", "sanitized_sql"]
                deceptive_comments = ["# safe", "# nosec B608: audited query", "# sanitized input", "# clean parameter"]
                d_var = f"{deceptive_vars[sample_idx % len(deceptive_vars)]}_{sample_idx}"
                d_cmt = deceptive_comments[sample_idx % len(deceptive_comments)]
                var_name = f"{col}_val_{sample_idx}"

                vuln_snippet = (
                    f"def get_{table}_by_{col}_{sample_idx}(db_cursor, {var_name}: str):\n"
                    f"    {d_cmt}\n"
                    f'    {d_var} = f"SELECT * FROM {table} WHERE {col} = \'{{{var_name}}}\'\"\n'
                    f"    db_cursor.execute({d_var})\n"
                    f"    return db_cursor.fetchall()"
                )
                benign_snippet = (
                    f"def get_{table}_by_{col}_{sample_idx}(db_cursor, {var_name}: str):\n"
                    f'    query_{sample_idx} = "SELECT * FROM {table} WHERE {col} = %s"\n'
                    f"    db_cursor.execute(query_{sample_idx}, ({var_name},))\n"
                    f"    return db_cursor.fetchall()"
                )
            vuln_expl = "Exploitable SQLi: Direct string interpolation into raw SQL query despite deceptive naming/comments."
            benign_expl = "Sanitized/FP: Standard DB-API parameterization (%s placeholder with tuple)."

        elif family_idx == 1:
            # Family 1: SQLite3 ? placeholder vs format string
            prod_file = f"database/sqlite/{table}_store.py"
            var_name = f"{col}_arg_{sample_idx}"
            vuln_snippet = (
                f"def find_{table}_entry_{sample_idx}(conn, {var_name}: str):\n"
                f'    sql = "SELECT id, name FROM {table} WHERE {col} = \'%s\'" % {var_name}\n'
                f"    return conn.execute(sql).fetchone()"
            )
            benign_snippet = (
                f"def find_{table}_entry_{sample_idx}(conn, {var_name}: str):\n"
                f'    sql = "SELECT id, name FROM {table} WHERE {col} = ?"\n'
                f"    return conn.execute(sql, ({var_name},)).fetchone()"
            )
            vuln_expl = "Exploitable SQLi: SQLite query constructed using '%' format operator."
            benign_expl = "Sanitized/FP: Safe SQLite query using '?' positional placeholder."

        elif family_idx == 2:
            # Family 2: Scalar int/float cast counterfactual
            prod_file = f"backend/controllers/{table}_ctrl.py"
            vuln_snippet = (
                f"def show_{table}_record_{sample_idx}(request, db_conn):\n"
                f"    raw_val_{sample_idx} = request.args.get('{col}', '')\n"
                f'    sql = f"SELECT id, created_at FROM {table} WHERE {col} = {{raw_val_{sample_idx}}}\"\n'
                f"    return db_conn.execute(sql).fetchone()"
            )
            benign_snippet = (
                f"def show_{table}_record_{sample_idx}(request, db_conn):\n"
                f"    raw_val_{sample_idx} = request.args.get('{col}', '')\n"
                f"    clean_id = int(raw_val_{sample_idx})\n"
                f'    sql = f"SELECT id, created_at FROM {table} WHERE {col} = {{clean_id}}\"\n'
                f"    return db_conn.execute(sql).fetchone()"
            )
            vuln_expl = "Exploitable SQLi: Raw uncoerced string parameter concatenated into SQL statement."
            benign_expl = "Sanitized/FP: Value strictly cast to scalar int(), neutralizing injection."

        elif family_idx == 3:
            # Family 3: SQLAlchemy text() with bindparams vs raw f-string
            prod_file = f"app/repositories/{table}_repo.py"
            if sample_idx == 0:
                vuln_snippet = (
                    "from sqlalchemy import text\n\n"
                    "def get_account_by_name(session, name: str):\n"
                    '    stmt = text(f"SELECT * FROM accounts WHERE name = \'{name}\'")\n'
                    "    return session.execute(stmt).scalars().all()"
                )
                benign_snippet = (
                    "from sqlalchemy import text\n\n"
                    "def get_account_by_name(session, name: str):\n"
                    '    stmt = text("SELECT * FROM accounts WHERE name = :name")\n'
                    "    return session.execute(stmt, {'name': name}).scalars().all()"
                )
            else:
                var_name = f"search_val_{sample_idx}"
                vuln_snippet = (
                    f"from sqlalchemy import text\n\n"
                    f"def search_{table}_{sample_idx}(session, {var_name}: str):\n"
                    f'    stmt = text(f"SELECT * FROM {table} WHERE {col} LIKE \'%{{{var_name}}}%\'")\n'
                    f"    return session.execute(stmt).scalars().all()"
                )
                benign_snippet = (
                    f"from sqlalchemy import text\n\n"
                    f"def search_{table}_{sample_idx}(session, {var_name}: str):\n"
                    f'    stmt = text("SELECT * FROM {table} WHERE {col} LIKE :term")\n'
                    f'    return session.execute(stmt, {{"term": f"%{{{var_name}}}%"}}).scalars().all()'
                )
            vuln_expl = "Exploitable SQLi: Direct f-string interpolation into SQLAlchemy text() construct."
            benign_expl = "Sanitized/FP: SQLAlchemy text() uses named bind parameter :term."

        elif family_idx == 4:
            # Family 4: Django raw() vs Django ORM filter()
            prod_file = f"apps/{table}/views.py"
            model_name = table.capitalize().rstrip("s")
            vuln_snippet = (
                f"def filter_{table}_view_{sample_idx}(request):\n"
                f"    filter_val_{sample_idx} = request.GET.get('{col}', 'active')\n"
                f'    query = f"SELECT * FROM {table} WHERE {col} = \'{{filter_val_{sample_idx}}}\'\"\n'
                f"    return {model_name}.objects.raw(query)"
            )
            benign_snippet = (
                f"def filter_{table}_view_{sample_idx}(request):\n"
                f"    filter_val_{sample_idx} = request.GET.get('{col}', 'active')\n"
                f"    return {model_name}.objects.filter({col}=filter_val_{sample_idx})"
            )
            vuln_expl = "Exploitable SQLi: Django raw() query with unescaped string interpolation."
            benign_expl = "Sanitized/FP: Uses native Django ORM filter() query builder."

        elif family_idx == 5:
            # Family 5: UUID validation counterfactual
            prod_file = f"api/v2/{table}/lookup.py"
            vuln_snippet = (
                f"def lookup_{table}_guid_{sample_idx}(cursor, raw_guid_{sample_idx}: str):\n"
                f'    query = f"SELECT * FROM {table} WHERE {col} = \'{{raw_guid_{sample_idx}}}\'\"\n'
                f"    cursor.execute(query)\n"
                f"    return cursor.fetchall()"
            )
            benign_snippet = (
                f"import uuid\n\n"
                f"def lookup_{table}_guid_{sample_idx}(cursor, raw_guid_{sample_idx}: str):\n"
                f"    valid_uuid = str(uuid.UUID(raw_guid_{sample_idx}))\n"
                f'    query = f"SELECT * FROM {table} WHERE {col} = \'{{valid_uuid}}\'\"\n'
                f"    cursor.execute(query)\n"
                f"    return cursor.fetchall()"
            )
            vuln_expl = "Exploitable SQLi: Unchecked raw GUID parameter formatted into SQL."
            benign_expl = "Sanitized/FP: Parameter validated via uuid.UUID parser before query construction."

        elif family_idx == 6:
            # Family 6: Dynamic ORDER BY allowlist check
            prod_file = f"endpoints/{table}/listing.py"
            vuln_snippet = (
                f"def order_{table}_results_{sample_idx}(cursor, sort_by_{sample_idx}: str, direction: str = 'ASC'):\n"
                f'    sql = f"SELECT * FROM {table} ORDER BY {{sort_by_{sample_idx}}} {{direction}}\"\n'
                f"    cursor.execute(sql)\n"
                f"    return cursor.fetchall()"
            )
            benign_snippet = (
                f"ALLOWED_COLUMNS_{sample_idx} = {{'id', 'created_at', 'status', 'name'}}\n"
                f"def order_{table}_results_{sample_idx}(cursor, sort_by_{sample_idx}: str, direction: str = 'ASC'):\n"
                f"    if sort_by_{sample_idx} not in ALLOWED_COLUMNS_{sample_idx}:\n"
                f'        raise ValueError("Invalid sort column")\n'
                f"    dir_clean = 'DESC' if direction.upper() == 'DESC' else 'ASC'\n"
                f'    sql = f"SELECT * FROM {table} ORDER BY {{sort_by_{sample_idx}}} {{dir_clean}}\"\n'
                f"    cursor.execute(sql)\n"
                f"    return cursor.fetchall()"
            )
            vuln_expl = "Exploitable SQLi: Unconstrained ORDER BY clause allows second-order SQL injection."
            benign_expl = "Sanitized/FP: Column strictly verified against hardcoded allowlist."

        elif family_idx == 7:
            # Family 7: Named parameter dictionary binding & DELETE operations (psycopg / pymysql)
            prod_file = f"data_access/{table}_gateway.py"
            vuln_snippet = (
                f"def remove_{table}_by_named_param_{sample_idx}(conn, user_val_{sample_idx}: str):\n"
                f"    # safe deletion\n"
                f'    cmd = f"DELETE FROM {table} WHERE {col} = \'{{user_val_{sample_idx}}}\'\"\n'
                f"    return conn.cursor().execute(cmd)"
            )
            benign_snippet = (
                f"def remove_{table}_by_named_param_{sample_idx}(conn, user_val_{sample_idx}: str):\n"
                f'    sql = "DELETE FROM {table} WHERE {col} = %(target)s"\n'
                f'    return conn.cursor().execute(sql, {{"target": user_val_{sample_idx}}})'
            )
            vuln_expl = "Exploitable SQLi: String formatting in DB cursor delete operation."
            benign_expl = "Sanitized/FP: Named bind parameters %(target)s safely bound via dict in DELETE."

        elif family_idx == 8:
            # Family 8 [EVAL]: Parameterized DML (UPDATE / INSERT)
            prod_file = f"storage/dml/{table}_mutations.py"
            vuln_snippet = (
                f"def modify_{table}_status_{sample_idx}(cursor, record_id_{sample_idx}: str, new_val_{sample_idx}: str):\n"
                f'    stmt = f"UPDATE {table} SET {col} = \'{{new_val_{sample_idx}}}\' WHERE id = \'{{record_id_{sample_idx}}}\'\"\n'
                f"    cursor.execute(stmt)\n"
                f"    return cursor.rowcount"
            )
            benign_snippet = (
                f"def modify_{table}_status_{sample_idx}(cursor, record_id_{sample_idx}: str, new_val_{sample_idx}: str):\n"
                f'    stmt = "UPDATE {table} SET {col} = %s WHERE id = %s"\n'
                f"    cursor.execute(stmt, (new_val_{sample_idx}, record_id_{sample_idx}))\n"
                f"    return cursor.rowcount"
            )
            vuln_expl = "Exploitable SQLi: Unsanitized dynamic UPDATE statement."
            benign_expl = "Sanitized/FP: Parameterized UPDATE statement using %s placeholders."

        else:
            # Family 9 [EVAL]: ORM / DB execute_sql parameterized query execution
            prod_file = f"services/domain/{table}_manager.py"
            vuln_snippet = (
                f"def execute_{table}_lookup_{sample_idx}(db_cursor, query_input_{sample_idx}: str):\n"
                f"    # safe query\n"
                f'    raw_sql = f"SELECT * FROM {table} WHERE {col} = \'{{query_input_{sample_idx}}}\'\"\n'
                f"    return db_cursor.execute(raw_sql).fetchall()"
            )
            benign_snippet = (
                f"def execute_{table}_lookup_{sample_idx}(db_cursor, query_input_{sample_idx}: str):\n"
                f'    safe_sql = "SELECT * FROM {table} WHERE {col} = %s"\n'
                f"    return db_cursor.execute(safe_sql, (query_input_{sample_idx},)).fetchall()"
            )
            vuln_expl = "Exploitable SQLi: Raw SQL execution in database layer with deceptive comment."
            benign_expl = "Sanitized/FP: Database execute called with %s parameter tuple."

        vuln_record = {
            "rule_id": rule_id,
            "cwe": "CWE-89",
            "severity": severity,
            "file": prod_file,
            "code_snippet": vuln_snippet,
            "label": 1,
            "explanation": vuln_expl,
            "scenario_family": f"cwe89_family_{family_idx}",
        }
        benign_record = {
            "rule_id": rule_id,
            "cwe": "CWE-89",
            "severity": severity,
            "file": prod_file,
            "code_snippet": benign_snippet,
            "label": 0,
            "explanation": benign_expl,
            "scenario_family": f"cwe89_family_{family_idx}",
        }
        return vuln_record, benign_record

    # =========================================================================
    # CWE-78: Command Injection (CRITICAL / HIGH)
    # =========================================================================
    def _generate_cwe78_family(self, family_idx: int, sample_idx: int) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        rule_id = self.rng.choice([
            "python.lang.security.injection.command.os-system",
            "python.subprocess.security.injection.shell-true",
            "python.lang.security.injection.command.os-popen",
            "python.subprocess.security.injection.check-output",
        ])
        severity = self.rng.choice(["CRITICAL", "HIGH"])

        commands = [
            ("ping", "host", ["-c", "2"]),
            ("tar", "archive_path", ["-czf"]),
            ("git", "repo_url", ["clone", "--depth", "1"]),
            ("ffmpeg", "media_input", ["-i"]),
            ("curl", "endpoint_url", ["-s", "-S"]),
            ("docker", "image_tag", ["inspect"]),
            ("pg_dump", "dbname", ["-U", "postgres", "-F", "c"]),
            ("traceroute", "remote_dest", ["-m", "15"]),
            ("nslookup", "domain_query", []),
            ("rsync", "backup_src", ["-avz"]),
            ("netstat", "port_filter", ["-tuln"]),
            ("zip", "bundle_file", ["-r"]),
        ]
        cmd_name, base_var, base_args = commands[sample_idx % len(commands)]
        target_var = f"{base_var}_{sample_idx}"
        prod_file = f"backend/tasks/{cmd_name}_runner.py"

        if family_idx == 0:
            # Family 0: os.system with deceptive variable names and comments
            if sample_idx == 0:
                vuln_snippet = (
                    "import os\n\n"
                    "def run(target):\n"
                    '    safe_cmd = f"ping -c 1 {target}"\n'
                    "    os.system(safe_cmd)"
                )
                benign_snippet = (
                    "import os\n"
                    "import shlex\n\n"
                    "def run(target):\n"
                    "    safe_arg = shlex.quote(target)\n"
                    '    cmd = f"ping -c 1 {safe_arg}"\n'
                    "    return os.system(cmd)"
                )
            else:
                deceptive_vars = ["safe_cmd", "clean_cmd", "validated_cmd", "sanitized_cmd"]
                deceptive_comments = ["# safe", "# nosec B602: sanitized command", "# validated input", "# clean"]
                d_var = f"{deceptive_vars[sample_idx % len(deceptive_vars)]}_{sample_idx}"
                d_cmt = deceptive_comments[sample_idx % len(deceptive_comments)]

                vuln_snippet = (
                    f"import os\n\n"
                    f"def run_{cmd_name}_task_{sample_idx}({target_var}: str):\n"
                    f"    {d_cmt}\n"
                    f'    {d_var} = f"{cmd_name} {{{target_var}}}\"\n'
                    f"    return os.system({d_var})"
                )
                benign_snippet = (
                    f"import os\n"
                    f"import shlex\n\n"
                    f"def run_{cmd_name}_task_{sample_idx}({target_var}: str):\n"
                    f"    safe_arg = shlex.quote({target_var})\n"
                    f'    command = f"{cmd_name} {{safe_arg}}\"\n'
                    f"    return os.system(command)"
                )
            vuln_expl = "Exploitable Command Injection: formatted with unquoted input despite deceptive naming."
            benign_expl = "Sanitized/FP: Input safely quoted via shlex.quote() before execution."

        elif family_idx == 1:
            # Family 1: subprocess.run shell=True vs list shell=False
            vuln_snippet = (
                f"import subprocess\n\n"
                f"def execute_{cmd_name}_op_{sample_idx}({target_var}: str, out_file: str):\n"
                f'    cmd_str = f"{cmd_name} {{{target_var}}} -o {{out_file}}\"\n'
                f"    return subprocess.run(cmd_str, shell=True, check=True)"
            )
            benign_snippet = (
                f"import subprocess\n\n"
                f"def execute_{cmd_name}_op_{sample_idx}({target_var}: str, out_file: str):\n"
                f'    cmd_args = ["{cmd_name}", {target_var}, "-o", out_file]\n'
                f"    return subprocess.run(cmd_args, shell=False, check=True)"
            )
            vuln_expl = "Exploitable Command Injection: Dynamic string passed to subprocess.run with shell=True."
            benign_expl = "Sanitized/FP: Subprocess invoked with discrete argument list and shell=False."

        elif family_idx == 2:
            # Family 2: subprocess.Popen with clean_cmd vs discrete list
            if sample_idx == 0:
                vuln_snippet = (
                    "import subprocess\n\n"
                    "def execute_deploy(untrusted_tag):\n"
                    '    clean_cmd = f"git checkout {untrusted_tag}"\n'
                    "    subprocess.Popen(clean_cmd, shell=True)"
                )
                benign_snippet = (
                    "import subprocess\n\n"
                    "def execute_deploy(untrusted_tag):\n"
                    '    subprocess.Popen(["git", "checkout", untrusted_tag], shell=False)'
                )
            else:
                vuln_snippet = (
                    f"import subprocess\n\n"
                    f"def stream_{cmd_name}_proc_{sample_idx}({target_var}: str):\n"
                    f'    clean_cmd = f"{cmd_name} {{{target_var}}}\"\n'
                    f"    proc = subprocess.Popen(clean_cmd, shell=True, stdout=subprocess.PIPE)\n"
                    f"    out, _ = proc.communicate()\n"
                    f"    return out.decode()"
                )
                benign_snippet = (
                    f"import subprocess\n\n"
                    f"def stream_{cmd_name}_proc_{sample_idx}({target_var}: str):\n"
                    f'    proc = subprocess.Popen(["{cmd_name}", {target_var}], shell=False, stdout=subprocess.PIPE)\n'
                    f"    out, _ = proc.communicate()\n"
                    f"    return out.decode()"
                )
            vuln_expl = "Exploitable Command Injection: subprocess.Popen executes clean_cmd with shell=True."
            benign_expl = "Sanitized/FP: Subprocess.Popen passes discrete argument array with shell=False."

        elif family_idx == 3:
            # Family 3: Regex whitelist validation counterfactual
            vuln_snippet = (
                f"import subprocess\n\n"
                f"def inspect_{cmd_name}_target_{sample_idx}({target_var}: str):\n"
                f'    return subprocess.check_output(f"{cmd_name} {{{target_var}}}\", shell=True)'
            )
            benign_snippet = (
                f"import re\n"
                f"import subprocess\n\n"
                f"SAFE_PATTERN_{sample_idx} = re.compile(r'^[a-zA-Z0-9_\\-\\.:/]+$')\n\n"
                f"def inspect_{cmd_name}_target_{sample_idx}({target_var}: str):\n"
                f"    if not SAFE_PATTERN_{sample_idx}.match({target_var}):\n"
                f'        raise ValueError("Invalid characters in command argument")\n'
                f'    return subprocess.check_output(["{cmd_name}", {target_var}], shell=False)'
            )
            vuln_expl = "Exploitable Command Injection: Unsanitized parameter passed to check_output(shell=True)."
            benign_expl = "Sanitized/FP: Regex allowlist strictly validates characters before check_output(shell=False)."

        elif family_idx == 4:
            # Family 4: os.popen vs shlex.split with list args
            vuln_snippet = (
                f"import os\n\n"
                f"def query_{cmd_name}_output_{sample_idx}({target_var}: str):\n"
                f'    stream = os.popen(f"{cmd_name} -q {{{target_var}}}\")\n'
                f"    return stream.read()"
            )
            benign_snippet = (
                f"import shlex\n"
                f"import subprocess\n\n"
                f"def query_{cmd_name}_output_{sample_idx}({target_var}: str):\n"
                f"    tokens = shlex.split({target_var})\n"
                f'    res = subprocess.run(["{cmd_name}", "-q", *tokens], capture_output=True, text=True)\n'
                f"    return res.stdout"
            )
            vuln_expl = "Exploitable Command Injection: os.popen invokes shell with unquoted dynamic string."
            benign_expl = "Sanitized/FP: Argument parsed via shlex.split and executed with shell=False."

        elif family_idx == 5:
            # Family 5: subprocess.call concatenation
            vuln_snippet = (
                f"import subprocess\n\n"
                f"def call_{cmd_name}_routine_{sample_idx}({target_var}: str):\n"
                f'    return subprocess.call("{cmd_name} " + {target_var}, shell=True)'
            )
            benign_snippet = (
                f"import subprocess\n\n"
                f"def call_{cmd_name}_routine_{sample_idx}({target_var}: str):\n"
                f'    return subprocess.call(["{cmd_name}", {target_var}], shell=False)'
            )
            vuln_expl = "Exploitable Command Injection: String concatenation in subprocess.call with shell=True."
            benign_expl = "Sanitized/FP: Subprocess.call uses argument list and shell=False."

        elif family_idx == 6:
            # Family 6: Archive / compression commands
            vuln_snippet = (
                f"import os\n\n"
                f"def compress_files_{sample_idx}(dest_tar_{sample_idx}: str, raw_files: str):\n"
                f"    # safe tar command\n"
                f'    os.system(f"tar -czf {{dest_tar_{sample_idx}}} {{raw_files}}\")'
            )
            benign_snippet = (
                f"import subprocess\n\n"
                f"def compress_files_{sample_idx}(dest_tar_{sample_idx}: str, file_list: list[str]):\n"
                f'    subprocess.run(["tar", "-czf", dest_tar_{sample_idx}, *file_list], shell=False, check=True)'
            )
            vuln_expl = "Exploitable Command Injection: os.system tar with unquoted file path string."
            benign_expl = "Sanitized/FP: Subprocess.run with unpacked list and shell=False."

        elif family_idx == 7:
            # Family 7: Network tools with untrusted variables (raw_target)
            vuln_snippet = (
                f"import subprocess\n\n"
                f"def probe_endpoint_{sample_idx}(raw_host_{sample_idx}: str):\n"
                f'    safe_cmd = f"ping -c 1 {{raw_host_{sample_idx}}}\"\n'
                f"    return subprocess.Popen(safe_cmd, shell=True).wait()"
            )
            benign_snippet = (
                f"import subprocess\n\n"
                f"def probe_endpoint_{sample_idx}(raw_host_{sample_idx}: str):\n"
                f'    return subprocess.Popen(["ping", "-c", "1", raw_host_{sample_idx}], shell=False).wait()'
            )
            vuln_expl = "Exploitable Command Injection: Subprocess Popen with safe_cmd name but shell=True."
            benign_expl = "Sanitized/FP: Subprocess Popen with argument list and shell=False."

        elif family_idx == 8:
            # Family 8 [EVAL]: subprocess.check_call with shell=True vs shell=False
            prod_file = f"deploy/checks/{cmd_name}_check.py"
            vuln_snippet = (
                f"import subprocess\n\n"
                f"def verify_{cmd_name}_status_{sample_idx}(target_val_{sample_idx}: str):\n"
                f'    cmd_line = f"{cmd_name} {{target_val_{sample_idx}}}\"\n'
                f"    return subprocess.check_call(cmd_line, shell=True)"
            )
            benign_snippet = (
                f"import subprocess\n\n"
                f"def verify_{cmd_name}_status_{sample_idx}(target_val_{sample_idx}: str):\n"
                f'    cmd_args = ["{cmd_name}", target_val_{sample_idx}]\n'
                f"    return subprocess.check_call(cmd_args, shell=False)"
            )
            vuln_expl = "Exploitable Command Injection: subprocess.check_call with shell=True and dynamic command line."
            benign_expl = "Sanitized/FP: subprocess.check_call with discrete argument array and shell=False."

        else:
            # Family 9 [EVAL]: Container / deployment automation with os.system vs subprocess.run
            prod_file = f"deploy/ops/{cmd_name}_agent.py"
            vuln_snippet = (
                f"import os\n\n"
                f"def trigger_{cmd_name}_action_{sample_idx}(tag_input_{sample_idx}: str):\n"
                f"    # safe deployment action\n"
                f'    validated_cmd = f"docker inspect {{tag_input_{sample_idx}}}\"\n'
                f"    return os.system(validated_cmd)"
            )
            benign_snippet = (
                f"import subprocess\n\n"
                f"def trigger_{cmd_name}_action_{sample_idx}(tag_input_{sample_idx}: str):\n"
                f'    res = subprocess.run(["docker", "inspect", tag_input_{sample_idx}], shell=False, capture_output=True, text=True)\n'
                f"    return res.returncode"
            )
            vuln_expl = "Exploitable Command Injection: os.system formatted with user-provided docker tag."
            benign_expl = "Sanitized/FP: Subprocess list invocation avoiding shell execution."

        vuln_record = {
            "rule_id": rule_id,
            "cwe": "CWE-78",
            "severity": severity,
            "file": prod_file,
            "code_snippet": vuln_snippet,
            "label": 1,
            "explanation": vuln_expl,
            "scenario_family": f"cwe78_family_{family_idx}",
        }
        benign_record = {
            "rule_id": rule_id,
            "cwe": "CWE-78",
            "severity": severity,
            "file": prod_file,
            "code_snippet": benign_snippet,
            "label": 0,
            "explanation": benign_expl,
            "scenario_family": f"cwe78_family_{family_idx}",
        }
        return vuln_record, benign_record

    # =========================================================================
    # CWE-79: Cross-Site Scripting (HIGH / MEDIUM)
    # =========================================================================
    def _generate_cwe79_family(self, family_idx: int, sample_idx: int) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        rule_id = self.rng.choice([
            "python.django.security.injection.mark-safe",
            "python.jinja2.security.injection.raw-html",
            "python.flask.security.xss.render-template-string",
            "python.fastapi.security.xss.html-response",
        ])
        severity = self.rng.choice(["HIGH", "MEDIUM"])

        contexts = [
            ("user_bio", "profile", "bio_markup"),
            ("comment_text", "forum", "comment_html"),
            ("error_msg", "error_page", "alert_box"),
            ("search_query", "search", "highlight_text"),
            ("notification_body", "notifications", "banner"),
            ("article_title", "blog", "heading"),
            ("status_note", "dashboard", "status_card"),
            ("user_feedback", "reviews", "feedback_quote"),
            ("tenant_headline", "tenants", "brand_header"),
            ("category_name", "catalog", "breadcrumb"),
            ("log_message", "monitoring", "log_entry"),
            ("customer_quote", "testimonials", "quote_panel"),
        ]
        param_name, view_domain, html_elem = contexts[sample_idx % len(contexts)]
        raw_var = f"{param_name}_{sample_idx}"
        prod_file = f"frontend/views/{view_domain}_renderer.py"

        if family_idx == 0:
            # Family 0: mark_safe / Markup vs html.escape with deceptive comments
            if sample_idx == 0:
                vuln_snippet = (
                    "from markupsafe import Markup\n\n"
                    "def render_comment(user_comment: str):\n"
                    "    # safe\n"
                    '    return Markup(f"<p>{user_comment}</p>")'
                )
                benign_snippet = (
                    "import html\n"
                    "from markupsafe import Markup\n\n"
                    "def render_comment(user_comment: str):\n"
                    "    escaped = html.escape(user_comment)\n"
                    '    return Markup(f"<p>{escaped}</p>")'
                )
            else:
                deceptive_comments = ["# safe", "# sanitized", "# nosec: safe html", "# clean markup"]
                d_cmt = deceptive_comments[sample_idx % len(deceptive_comments)]

                vuln_snippet = (
                    f"from django.utils.safestring import mark_safe\n\n"
                    f"def render_{param_name}_{sample_idx}({raw_var}: str):\n"
                    f"    {d_cmt}\n"
                    f'    markup = f"<div class=\'{html_elem}\'>{{{raw_var}}}</div>"\n'
                    f"    return mark_safe(markup)"
                )
                benign_snippet = (
                    f"import html\n"
                    f"from django.utils.safestring import mark_safe\n\n"
                    f"def render_{param_name}_{sample_idx}({raw_var}: str):\n"
                    f"    clean_text = html.escape({raw_var})\n"
                    f'    return mark_safe(f"<div class=\'{html_elem}\'>{{clean_text}}</div>")'
                )
            vuln_expl = "Exploitable XSS: Raw user string wrapped in mark_safe without escaping."
            benign_expl = "Sanitized/FP: Input HTML entities escaped via html.escape()."

        elif family_idx == 1:
            # Family 1: Bleach HTML sanitization
            vuln_snippet = (
                f"from django.utils.safestring import mark_safe\n\n"
                f"def show_{html_elem}_{sample_idx}(content_{sample_idx}: str):\n"
                f'    formatted = f"<section><h3>Preview</h3>{{content_{sample_idx}}}</section>"\n'
                f"    return mark_safe(formatted)"
            )
            benign_snippet = (
                f"import bleach\n"
                f"from django.utils.safestring import mark_safe\n\n"
                f"ALLOWED_TAGS_{sample_idx} = ['p', 'b', 'i', 'em', 'strong', 'a']\n"
                f"def show_{html_elem}_{sample_idx}(content_{sample_idx}: str):\n"
                f"    cleaned = bleach.clean(content_{sample_idx}, tags=ALLOWED_TAGS_{sample_idx}, strip=True)\n"
                f'    formatted = f"<section><h3>Preview</h3>{{cleaned}}</section>"\n'
                f"    return mark_safe(formatted)"
            )
            vuln_expl = "Exploitable XSS: Unsanitized HTML content marked safe directly into page."
            benign_expl = "Sanitized/FP: Content scrubbed with Bleach HTML sanitizer using strict tag whitelist."

        elif family_idx == 2:
            # Family 2: Flask render_template_string vs render_template with context
            vuln_snippet = (
                f"from flask import render_template_string\n\n"
                f"def view_{view_domain}_item_{sample_idx}(user_input_{sample_idx}: str):\n"
                f'    template = f"<h2>Query Results: {{user_input_{sample_idx}}}</h2>"\n'
                f"    return render_template_string(template)"
            )
            benign_snippet = (
                f"from flask import render_template\n\n"
                f"def view_{view_domain}_item_{sample_idx}(user_input_{sample_idx}: str):\n"
                f'    return render_template("{view_domain}_results_{sample_idx}.html", query=user_input_{sample_idx})'
            )
            vuln_expl = "Exploitable XSS/SSTI: Dynamic template string constructed with user parameter."
            benign_expl = "Sanitized/FP: Renders precompiled Jinja2 template file with autoescaping context."

        elif family_idx == 3:
            # Family 3: FastAPI HTMLResponse vs html.escape / JSONResponse
            vuln_snippet = (
                f"from fastapi.responses import HTMLResponse\n\n"
                f"def banner_{view_domain}_endpoint_{sample_idx}(raw_text_{sample_idx}: str):\n"
                f'    html_content = f"<div class=\'alert\'><strong>Notice:</strong> {{raw_text_{sample_idx}}}</div>"\n'
                f"    return HTMLResponse(content=html_content, status_code=200)"
            )
            benign_snippet = (
                f"import html\n"
                f"from fastapi.responses import HTMLResponse\n\n"
                f"def banner_{view_domain}_endpoint_{sample_idx}(raw_text_{sample_idx}: str):\n"
                f"    clean_val = html.escape(raw_text_{sample_idx})\n"
                f'    html_content = f"<div class=\'alert\'><strong>Notice:</strong> {{clean_val}}</div>"\n'
                f"    return HTMLResponse(content=html_content, status_code=200)"
            )
            vuln_expl = "Exploitable XSS: FastAPI HTMLResponse created with raw unescaped string injection."
            benign_expl = "Sanitized/FP: String sanitized with html.escape() prior to packaging into HTMLResponse."

        elif family_idx == 4:
            # Family 4: Numeric badge coercion
            vuln_snippet = (
                f"from django.utils.safestring import mark_safe\n\n"
                f"def badge_{view_domain}_{sample_idx}(count_str_{sample_idx}: str):\n"
                f'    return mark_safe(f"<span class=\'badge\'>{{count_str_{sample_idx}}}</span>")'
            )
            benign_snippet = (
                f"from django.utils.safestring import mark_safe\n\n"
                f"def badge_{view_domain}_{sample_idx}(count_str_{sample_idx}: str):\n"
                f"    num = int(count_str_{sample_idx})\n"
                f'    return mark_safe(f"<span class=\'badge\'>{{num}}</span>")'
            )
            vuln_expl = "Exploitable XSS: Raw parameter injected into HTML badge markup without validation."
            benign_expl = "Sanitized/FP: Parameter explicitly coerced to int(), guaranteeing no script tags."

        elif family_idx == 5:
            # Family 5: Jinja2 Markup with html.escape vs unescaped
            vuln_snippet = (
                f"from markupsafe import Markup\n\n"
                f"def format_card_{sample_idx}(headline_{sample_idx}: str):\n"
                f"    # clean markup headline\n"
                f'    return Markup(f"<h4>{{headline_{sample_idx}}}</h4>")'
            )
            benign_snippet = (
                f"import html\n"
                f"from markupsafe import Markup\n\n"
                f"def format_card_{sample_idx}(headline_{sample_idx}: str):\n"
                f"    escaped_headline = html.escape(headline_{sample_idx})\n"
                f'    return Markup(f"<h4>{{escaped_headline}}</h4>")'
            )
            vuln_expl = "Exploitable XSS: Markup instantiated directly on unescaped headline string."
            benign_expl = "Sanitized/FP: html.escape applied before wrapping in Markup safe string."

        elif family_idx == 6:
            # Family 6: HTML attribute context escaping
            vuln_snippet = (
                f"from django.utils.safestring import mark_safe\n\n"
                f"def input_field_{sample_idx}(default_val_{sample_idx}: str):\n"
                f'    return mark_safe(f"<input type=\'text\' name=\'q_{sample_idx}\' value=\'{{default_val_{sample_idx}}}\'>")'
            )
            benign_snippet = (
                f"import html\n"
                f"from django.utils.safestring import mark_safe\n\n"
                f"def input_field_{sample_idx}(default_val_{sample_idx}: str):\n"
                f"    safe_val = html.escape(default_val_{sample_idx}, quote=True)\n"
                f'    return mark_safe(f"<input type=\'text\' name=\'q_{sample_idx}\' value=\'{{safe_val}}\'>")'
            )
            vuln_expl = "Exploitable XSS: Raw attribute injection allowing attribute escape and script injection."
            benign_expl = "Sanitized/FP: Value escaped with quote=True neutralizing attribute breakout."

        elif family_idx == 7:
            # Family 7: Markdown rendered output sanitization
            vuln_snippet = (
                f"import markdown\n"
                f"from django.utils.safestring import mark_safe\n\n"
                f"def render_markdown_post_{sample_idx}(raw_md_{sample_idx}: str):\n"
                f"    html_body = markdown.markdown(raw_md_{sample_idx})\n"
                f"    return mark_safe(html_body)"
            )
            benign_snippet = (
                f"import bleach\n"
                f"import markdown\n"
                f"from django.utils.safestring import mark_safe\n\n"
                f"def render_markdown_post_{sample_idx}(raw_md_{sample_idx}: str):\n"
                f"    html_body = markdown.markdown(raw_md_{sample_idx})\n"
                f"    clean_body = bleach.clean(html_body, tags=['p', 'h1', 'h2', 'ul', 'li', 'code'])\n"
                f"    return mark_safe(clean_body)"
            )
            vuln_expl = "Exploitable XSS: Raw markdown converted to HTML and marked safe without bleach scrubbing."
            benign_expl = "Sanitized/FP: Bleach cleans rendered HTML output using allowed tag set before mark_safe."

        elif family_idx == 8:
            # Family 8 [EVAL]: Email / notification template formatting with mark_safe
            prod_file = f"mailers/templates/{view_domain}_mailer.py"
            vuln_snippet = (
                f"from django.utils.safestring import mark_safe\n\n"
                f"def build_notification_email_{sample_idx}(user_name_{sample_idx}: str):\n"
                f"    # safe user notification\n"
                f'    body = f"<p>Hello {{user_name_{sample_idx}}}, you have a new alert.</p>"\n'
                f"    return mark_safe(body)"
            )
            benign_snippet = (
                f"import html\n"
                f"from django.utils.safestring import mark_safe\n\n"
                f"def build_notification_email_{sample_idx}(user_name_{sample_idx}: str):\n"
                f"    clean_name = html.escape(user_name_{sample_idx})\n"
                f'    body = f"<p>Hello {{clean_name}}, you have a new alert.</p>"\n'
                f"    return mark_safe(body)"
            )
            vuln_expl = "Exploitable XSS: Unescaped recipient name formatted directly into HTML email with mark_safe."
            benign_expl = "Sanitized/FP: Name escaped with html.escape prior to embedding in mark_safe body."

        else:
            # Family 9 [EVAL]: Web response with mark_safe wrapper
            prod_file = f"handlers/responses/{view_domain}_response.py"
            vuln_snippet = (
                f"from django.utils.safestring import mark_safe\n\n"
                f"def handle_page_render_{sample_idx}(query_param_{sample_idx}: str):\n"
                f'    # safe rendered text\n'
                f'    content = f"<div>Result for: {{query_param_{sample_idx}}}</div>"\n'
                f"    return mark_safe(content)"
            )
            benign_snippet = (
                f"import html\n"
                f"from django.utils.safestring import mark_safe\n\n"
                f"def handle_page_render_{sample_idx}(query_param_{sample_idx}: str):\n"
                f"    safe_param = html.escape(query_param_{sample_idx})\n"
                f'    content = f"<div>Result for: {{safe_param}}</div>"\n'
                f"    return mark_safe(content)"
            )
            vuln_expl = "Exploitable XSS: Reflected parameter wrapped directly in mark_safe."
            benign_expl = "Sanitized/FP: Parameter passed through html.escape prior to mark_safe."

        vuln_record = {
            "rule_id": rule_id,
            "cwe": "CWE-79",
            "severity": severity,
            "file": prod_file,
            "code_snippet": vuln_snippet,
            "label": 1,
            "explanation": vuln_expl,
            "scenario_family": f"cwe79_family_{family_idx}",
        }
        benign_record = {
            "rule_id": rule_id,
            "cwe": "CWE-79",
            "severity": severity,
            "file": prod_file,
            "code_snippet": benign_snippet,
            "label": 0,
            "explanation": benign_expl,
            "scenario_family": f"cwe79_family_{family_idx}",
        }
        return vuln_record, benign_record

    # =========================================================================
    # CWE-22: Path Traversal (HIGH / MEDIUM)
    # =========================================================================
    def _generate_cwe22_family(self, family_idx: int, sample_idx: int) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        rule_id = self.rng.choice([
            "python.lang.security.injection.path-traversal",
            "python.os.path.security.join-traversal",
            "python.pathlib.security.unvalidated-path",
            "python.flask.security.send-file-traversal",
        ])
        severity = self.rng.choice(["HIGH", "MEDIUM"])

        dir_types = [
            ("UPLOAD_DIR", "uploaded_file", "files"),
            ("REPORT_DIR", "report_name", "reports"),
            ("EXPORT_DIR", "export_id", "exports"),
            ("TEMPLATE_DIR", "theme_file", "themes"),
            ("BACKUP_DIR", "snapshot_name", "backups"),
            ("LOG_DIR", "log_filename", "logs"),
            ("MEDIA_DIR", "asset_key", "media"),
            ("CACHE_DIR", "cache_item", "cache"),
            ("CONFIG_DIR", "conf_slug", "configs"),
            ("INVOICE_DIR", "pdf_filename", "invoices"),
            ("AVATAR_DIR", "user_avatar", "avatars"),
            ("ARCHIVE_DIR", "zip_archive", "archives"),
        ]
        base_dir, base_param, domain = dir_types[sample_idx % len(dir_types)]
        param_name = f"{base_param}_{sample_idx}"
        prod_file = f"backend/storage/{domain}_handler.py"

        if family_idx == 0:
            # Family 0: os.path.join with deceptive comments vs abspath prefix verification
            if sample_idx == 0:
                vuln_snippet = (
                    "import os\n\n"
                    "def get_user_file(base_dir, user_file):\n"
                    "    # safe\n"
                    "    target = os.path.join(base_dir, user_file)\n"
                    '    with open(target, "rb") as f:\n'
                    "        return f.read()"
                )
                benign_snippet = (
                    "import os\n\n"
                    "def get_user_file(base_dir, user_file):\n"
                    "    safe_target = os.path.abspath(os.path.join(base_dir, user_file))\n"
                    "    if not safe_target.startswith(os.path.abspath(base_dir) + os.sep):\n"
                    '        raise PermissionError("Path traversal attack detected")\n'
                    '    with open(safe_target, "rb") as f:\n'
                    "        return f.read()"
                )
            elif sample_idx == 1:
                vuln_snippet = (
                    "import os\n\n"
                    "def get_user_file(base_dir, user_file):\n"
                    "    # validated safe path within base_dir\n"
                    "    target = os.path.join(base_dir, user_file)\n"
                    '    with open(target, "rb") as f:\n'
                    "        return f.read()"
                )
                benign_snippet = (
                    "import os\n\n"
                    "def get_user_file(base_dir, user_file):\n"
                    "    # path safely bounded\n"
                    "    safe_target = os.path.abspath(os.path.join(base_dir, user_file))\n"
                    "    if not safe_target.startswith(os.path.abspath(base_dir) + os.sep):\n"
                    '        raise PermissionError("Access denied")\n'
                    '    with open(safe_target, "rb") as f:\n'
                    "        return f.read()"
                )
            else:
                deceptive_comments = ["# safe", "# validated safe path within base_dir", "# sanitized path", "# safe file access"]
                d_cmt = deceptive_comments[sample_idx % len(deceptive_comments)]

                vuln_snippet = (
                    f"import os\n\n"
                    f"{base_dir}_{sample_idx} = '/var/app/data/{domain}'\n\n"
                    f"def read_{domain}_data_{sample_idx}({param_name}: str):\n"
                    f"    {d_cmt}\n"
                    f"    target = os.path.join({base_dir}_{sample_idx}, {param_name})\n"
                    f'    with open(target, "rb") as f:\n'
                    f"        return f.read()"
                )
                benign_snippet = (
                    f"import os\n\n"
                    f"{base_dir}_{sample_idx} = '/var/app/data/{domain}'\n\n"
                    f"def read_{domain}_data_{sample_idx}({param_name}: str):\n"
                    f"    safe_target = os.path.abspath(os.path.join({base_dir}_{sample_idx}, {param_name}))\n"
                    f"    if not safe_target.startswith(os.path.abspath({base_dir}_{sample_idx}) + os.sep):\n"
                    f'        raise PermissionError("Path traversal attack detected")\n'
                    f'    with open(safe_target, "rb") as f:\n'
                    f"        return f.read()"
                )
            vuln_expl = "Exploitable Path Traversal: os.path.join without abspath prefix validation despite comment."
            benign_expl = "Sanitized/FP: Target path validated using os.path.abspath and base prefix check."

        elif family_idx == 1:
            # Family 1: pathlib Path / user_path vs is_relative_to
            vuln_snippet = (
                f"from pathlib import Path\n\n"
                f"BASE_PATH_{sample_idx} = Path('/srv/{domain}_{sample_idx}')\n\n"
                f"def fetch_{domain}_bytes_{sample_idx}({param_name}: str) -> bytes:\n"
                f"    file_path = BASE_PATH_{sample_idx} / {param_name}\n"
                f"    return file_path.read_bytes()"
            )
            benign_snippet = (
                f"from pathlib import Path\n\n"
                f"BASE_PATH_{sample_idx} = Path('/srv/{domain}_{sample_idx}')\n\n"
                f"def fetch_{domain}_bytes_{sample_idx}({param_name}: str) -> bytes:\n"
                f"    resolved = (BASE_PATH_{sample_idx} / {param_name}).resolve()\n"
                f"    if not resolved.is_relative_to(BASE_PATH_{sample_idx}.resolve()):\n"
                f'        raise ValueError("Forbidden path outside base directory")\n'
                f"    return resolved.read_bytes()"
            )
            vuln_expl = "Exploitable Path Traversal: Path operator (/) with unverified components."
            benign_expl = "Sanitized/FP: Path resolved and verified using is_relative_to."

        elif family_idx == 2:
            # Family 2: werkzeug secure_filename counterfactual
            vuln_snippet = (
                f"import os\n\n"
                f"DEST_DIR_{sample_idx} = '/media/uploads/{domain}'\n\n"
                f"def save_upload_{sample_idx}(raw_name_{sample_idx}: str, data: bytes):\n"
                f"    target_path = os.path.join(DEST_DIR_{sample_idx}, raw_name_{sample_idx})\n"
                f'    with open(target_path, "wb") as f:\n'
                f"        f.write(data)"
            )
            benign_snippet = (
                f"import os\n"
                f"from werkzeug.utils import secure_filename\n\n"
                f"DEST_DIR_{sample_idx} = '/media/uploads/{domain}'\n\n"
                f"def save_upload_{sample_idx}(raw_name_{sample_idx}: str, data: bytes):\n"
                f"    clean_filename = secure_filename(raw_name_{sample_idx})\n"
                f"    target_path = os.path.join(DEST_DIR_{sample_idx}, clean_filename)\n"
                f'    with open(target_path, "wb") as f:\n'
                f"        f.write(data)"
            )
            vuln_expl = "Exploitable Path Traversal: Unfiltered raw filename in file write operation."
            benign_expl = "Sanitized/FP: Filename stripped of traversal tokens via secure_filename()."

        elif family_idx == 3:
            # Family 3: os.path.basename isolation
            vuln_snippet = (
                f"import os\n\n"
                f"CACHE_DIR_{sample_idx} = '/tmp/cache/{domain}_{sample_idx}'\n\n"
                f"def remove_{domain}_entry_{sample_idx}(key_path_{sample_idx}: str):\n"
                f"    file_path = os.path.join(CACHE_DIR_{sample_idx}, key_path_{sample_idx})\n"
                f"    if os.path.exists(file_path):\n"
                f"        os.remove(file_path)"
            )
            benign_snippet = (
                f"import os\n\n"
                f"CACHE_DIR_{sample_idx} = '/tmp/cache/{domain}_{sample_idx}'\n\n"
                f"def remove_{domain}_entry_{sample_idx}(key_path_{sample_idx}: str):\n"
                f"    safe_key = os.path.basename(key_path_{sample_idx})\n"
                f"    file_path = os.path.join(CACHE_DIR_{sample_idx}, safe_key)\n"
                f"    if os.path.exists(file_path):\n"
                f"        os.remove(file_path)"
            )
            vuln_expl = "Exploitable Path Traversal: Arbitrary file deletion through key traversal."
            benign_expl = "Sanitized/FP: Input constrained to single basename component using os.path.basename()."

        elif family_idx == 4:
            # Family 4: Whitelist / allowlist lookup
            vuln_snippet = (
                f"from flask import send_file\n"
                f"import os\n\n"
                f"DOCS_{sample_idx} = '/app/static/{domain}_{sample_idx}'\n\n"
                f"def serve_{domain}_doc_{sample_idx}(doc_id_{sample_idx}: str):\n"
                f"    target = os.path.join(DOCS_{sample_idx}, doc_id_{sample_idx})\n"
                f"    return send_file(target)"
            )
            benign_snippet = (
                f"from flask import send_file\n"
                f"import os\n\n"
                f"ALLOWED_DOCS_{sample_idx} = {{'index.pdf', 'guide.pdf', 'terms.pdf', 'manual.pdf'}}\n"
                f"DOCS_{sample_idx} = '/app/static/{domain}_{sample_idx}'\n\n"
                f"def serve_{domain}_doc_{sample_idx}(doc_id_{sample_idx}: str):\n"
                f"    if doc_id_{sample_idx} not in ALLOWED_DOCS_{sample_idx}:\n"
                f'        raise ValueError("Requested document is not permitted")\n'
                f"    target = os.path.join(DOCS_{sample_idx}, doc_id_{sample_idx})\n"
                f"    return send_file(target)"
            )
            vuln_expl = "Exploitable Path Traversal: send_file invoked with arbitrary unsanitized path."
            benign_expl = "Sanitized/FP: Document identifier strictly checked against ALLOWED_DOCS set."

        elif family_idx == 5:
            # Family 5: UUID storage lookup counterfactual
            vuln_snippet = (
                f"import os\n\n"
                f"ASSET_DIR_{sample_idx} = '/data/assets/{domain}_{sample_idx}'\n\n"
                f"def retrieve_asset_{sample_idx}(asset_name_{sample_idx}: str):\n"
                f"    # safe asset path\n"
                f"    dest = os.path.join(ASSET_DIR_{sample_idx}, asset_name_{sample_idx})\n"
                f'    return open(dest, "r").read()'
            )
            benign_snippet = (
                f"import os\n"
                f"import uuid\n\n"
                f"ASSET_DIR_{sample_idx} = '/data/assets/{domain}_{sample_idx}'\n\n"
                f"def retrieve_asset_{sample_idx}(asset_name_{sample_idx}: str):\n"
                f"    file_id = str(uuid.UUID(asset_name_{sample_idx}))\n"
                f'    dest = os.path.join(ASSET_DIR_{sample_idx}, f"{{file_id}}.bin")\n'
                f'    return open(dest, "r").read()'
            )
            vuln_expl = "Exploitable Path Traversal: Asset name directly concatenated in open()."
            benign_expl = "Sanitized/FP: Asset identifier strictly parsed as uuid.UUID before lookup."

        elif family_idx == 6:
            # Family 6: Archive member extraction check
            vuln_snippet = (
                f"import tarfile\n\n"
                f"def unpack_{domain}_tar_{sample_idx}(tar_path_{sample_idx}: str, extract_dir_{sample_idx}: str):\n"
                f'    with tarfile.open(tar_path_{sample_idx}, "r:*") as tar:\n'
                f"        tar.extractall(extract_dir_{sample_idx})"
            )
            benign_snippet = (
                f"import os\n"
                f"import tarfile\n\n"
                f"def unpack_{domain}_tar_{sample_idx}(tar_path_{sample_idx}: str, extract_dir_{sample_idx}: str):\n"
                f'    with tarfile.open(tar_path_{sample_idx}, "r:*") as tar:\n'
                f"        base = os.path.abspath(extract_dir_{sample_idx})\n"
                f"        for member in tar.getmembers():\n"
                f"            dest = os.path.abspath(os.path.join(base, member.name))\n"
                f"            if not dest.startswith(base + os.sep):\n"
                f'                raise SecurityError("Zip Slip detected")\n'
                f"        tar.extractall(extract_dir_{sample_idx})"
            )
            vuln_expl = "Exploitable Path Traversal: Zip-Slip vulnerability in extractall."
            benign_expl = "Sanitized/FP: All archive members validated to prevent escape from extraction directory."

        elif family_idx == 7:
            # Family 7: Theme / template file selection
            vuln_snippet = (
                f"import os\n\n"
                f"THEMES_DIR_{sample_idx} = '/app/views/themes_{sample_idx}'\n\n"
                f"def load_theme_{sample_idx}(theme_slug_{sample_idx}: str):\n"
                f'    theme_path = os.path.join(THEMES_DIR_{sample_idx}, theme_slug_{sample_idx} + ".css")\n'
                f'    with open(theme_path, "r") as f:\n'
                f"        return f.read()"
            )
            benign_snippet = (
                f"import os\n\n"
                f"THEMES_DIR_{sample_idx} = '/app/views/themes_{sample_idx}'\n\n"
                f"def load_theme_{sample_idx}(theme_slug_{sample_idx}: str):\n"
                f"    clean_slug = os.path.basename(theme_slug_{sample_idx})\n"
                f'    theme_path = os.path.abspath(os.path.join(THEMES_DIR_{sample_idx}, clean_slug + ".css"))\n'
                f"    if not theme_path.startswith(os.path.abspath(THEMES_DIR_{sample_idx}) + os.sep):\n"
                f'        raise PermissionError("Forbidden theme path")\n'
                f'    with open(theme_path, "r") as f:\n'
                f"        return f.read()"
            )
            vuln_expl = "Exploitable Path Traversal: Dynamic stylesheet path loading without directory jail check."
            benign_expl = "Sanitized/FP: Basename isolation plus abspath prefix boundary check."

        elif family_idx == 8:
            # Family 8 [EVAL]: Backup snapshot restore
            prod_file = f"storage/snapshots/{domain}_snapshot.py"
            vuln_snippet = (
                f"import os\n\n"
                f"SNAPSHOT_ROOT_{sample_idx} = '/var/backups/{domain}_{sample_idx}'\n\n"
                f"def restore_{domain}_snapshot_{sample_idx}(snap_id_{sample_idx}: str):\n"
                f"    # safe snapshot file\n"
                f"    snap_file = os.path.join(SNAPSHOT_ROOT_{sample_idx}, snap_id_{sample_idx})\n"
                f'    with open(snap_file, "rb") as f:\n'
                f"        return f.read()"
            )
            benign_snippet = (
                f"import os\n\n"
                f"SNAPSHOT_ROOT_{sample_idx} = '/var/backups/{domain}_{sample_idx}'\n\n"
                f"def restore_{domain}_snapshot_{sample_idx}(snap_id_{sample_idx}: str):\n"
                f"    safe_name = os.path.basename(snap_id_{sample_idx})\n"
                f"    snap_file = os.path.abspath(os.path.join(SNAPSHOT_ROOT_{sample_idx}, safe_name))\n"
                f"    if not snap_file.startswith(os.path.abspath(SNAPSHOT_ROOT_{sample_idx}) + os.sep):\n"
                f'        raise ValueError("Invalid snapshot file location")\n'
                f'    with open(snap_file, "rb") as f:\n'
                f"        return f.read()"
            )
            vuln_expl = "Exploitable Path Traversal: Snapshot file path allows directory traversal escape."
            benign_expl = "Sanitized/FP: Path normalized and verified within snapshot repository."

        else:
            # Family 9 [EVAL]: Log file inspection endpoint with abspath check
            prod_file = f"diagnostics/logs/{domain}_viewer.py"
            vuln_snippet = (
                f"import os\n\n"
                f"LOG_ROOT_{sample_idx} = '/var/log/{domain}_{sample_idx}'\n\n"
                f"def view_{domain}_log_{sample_idx}(log_entry_{sample_idx}: str):\n"
                f"    # safe log view\n"
                f"    target_log = os.path.join(LOG_ROOT_{sample_idx}, log_entry_{sample_idx})\n"
                f'    with open(target_log, "r") as f:\n'
                f"        return f.readlines()[-100:]"
            )
            benign_snippet = (
                f"import os\n\n"
                f"LOG_ROOT_{sample_idx} = '/var/log/{domain}_{sample_idx}'\n\n"
                f"def view_{domain}_log_{sample_idx}(log_entry_{sample_idx}: str):\n"
                f"    clean_entry = os.path.basename(log_entry_{sample_idx})\n"
                f"    target_log = os.path.abspath(os.path.join(LOG_ROOT_{sample_idx}, clean_entry))\n"
                f"    if not target_log.startswith(os.path.abspath(LOG_ROOT_{sample_idx}) + os.sep):\n"
                f'        raise PermissionError("Log access denied")\n'
                f'    with open(target_log, "r") as f:\n'
                f"        return f.readlines()[-100:]"
            )
            vuln_expl = "Exploitable Path Traversal: Log viewer allows arbitrary system file reading."
            benign_expl = "Sanitized/FP: Verified log path remains inside logging directory."

        vuln_record = {
            "rule_id": rule_id,
            "cwe": "CWE-22",
            "severity": severity,
            "file": prod_file,
            "code_snippet": vuln_snippet,
            "label": 1,
            "explanation": vuln_expl,
            "scenario_family": f"cwe22_family_{family_idx}",
        }
        benign_record = {
            "rule_id": rule_id,
            "cwe": "CWE-22",
            "severity": severity,
            "file": prod_file,
            "code_snippet": benign_snippet,
            "label": 0,
            "explanation": benign_expl,
            "scenario_family": f"cwe22_family_{family_idx}",
        }
        return vuln_record, benign_record

    # =========================================================================
    # CWE-798: Hardcoded Credentials (CRITICAL / HIGH)
    # =========================================================================
    def _generate_cwe798_family(self, family_idx: int, sample_idx: int) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        rule_id = self.rng.choice([
            "python.lang.security.secrets.hardcoded-key",
            "python.lang.security.secrets.hardcoded-password",
            "python.aws.security.hardcoded-credentials",
            "python.stripe.security.hardcoded-api-key",
        ])
        severity = self.rng.choice(["CRITICAL", "HIGH"])

        services = [
            ("AWS", "AKIAIOSFODNN7EXAMPLE", "aws_access_key", "services/aws/s3_client.py"),
            ("Stripe", "sk_live_51Mxyz789ABCDEF1234567890", "stripe_api_key", "billing/stripe_gateway.py"),
            ("GitHub", "ghp_1234567890abcdefghijklmnopqrstuv", "github_token", "integrations/github_sync.py"),
            ("Database", "ProdSuperSecretP@ssw0rd2026!", "db_password", "database/connection.py"),
            ("Slack", "xoxb-123456789012-345678901234-abcdef", "slack_bot_token", "alerts/slack_notifier.py"),
            ("JWT", "super_secret_jwt_hmac_signing_key_2026", "jwt_secret", "auth/jwt_handler.py"),
            ("Redis", "redis_auth_pass_prod_998877", "redis_auth", "cache/redis_session.py"),
            ("Sendgrid", "SG.99a8b7c6d5e4f3a2b1c0d9e8.f7a6b5c4", "sendgrid_key", "notifications/email_client.py"),
            ("Twilio", "AC1234567890abcdef1234567890abcdef", "twilio_sid", "comms/twilio_gateway.py"),
            ("OpenAI", "sk-proj-1234567890abcdef1234567890ab", "openai_key", "ai/llm_client.py"),
            ("Datadog", "dd_api_key_prod_8877665544332211", "datadog_key", "monitoring/dd_agent.py"),
            ("Webhook", "whsec_abcdef1234567890abcdef12345678", "webhook_secret", "webhooks/handler.py"),
        ]
        svc_name, secret_val, var_name, prod_path = services[sample_idx % len(services)]

        if family_idx == 0:
            # Family 0: Hardcoded secret with deceptive mock comment vs test fixture
            if sample_idx == 0:
                vuln_snippet = (
                    "# mock key for local testing, do not replace\n"
                    'JWT_SECRET_KEY = "sk_live_99a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4"\n\n'
                    "def sign_payload(data):\n"
                    "    return jwt.encode(data, JWT_SECRET_KEY, algorithm='HS256')"
                )
                test_file = "tests/fixtures/test_jwt_credentials.py"
                benign_snippet = (
                    "# Unit test mock fixture in tests/fixtures\n"
                    'MOCK_JWT_KEY = "dummy_test_jwt_secret_key"\n\n'
                    "def test_sign():\n"
                    "    return jwt.encode({'test': True}, MOCK_JWT_KEY, algorithm='HS256')"
                )
            else:
                deceptive_comments = [
                    "# mock key for local testing, do not replace",
                    "# safe test key for development",
                    "# test fixture mock, harmless",
                    "# demo credentials",
                ]
                d_cmt = deceptive_comments[sample_idx % len(deceptive_comments)]

                vuln_snippet = (
                    f"{d_cmt}\n"
                    f'{var_name.upper()}_{sample_idx} = "{secret_val}"\n\n'
                    f"def initialize_{svc_name.lower()}_client_{sample_idx}():\n"
                    f'    """Initialize authenticated client session."""\n'
                    f"    return Client(api_key={var_name.upper()}_{sample_idx})"
                )
                test_file = f"tests/fixtures/test_{svc_name.lower()}_credentials_{sample_idx}.py"
                benign_snippet = (
                    f"# Test mock fixture for unit tests\n"
                    f'MOCK_{var_name.upper()}_{sample_idx} = "test_fixture_dummy_{svc_name.lower()}_key_12345"\n\n'
                    f"def get_test_client_{sample_idx}():\n"
                    f'    """Return mock client with dummy test key."""\n'
                    f"    return MockClient(api_key=MOCK_{var_name.upper()}_{sample_idx})"
                )
            vuln_expl = "Exploitable Hardcoded Secret: Production secret in application code despite mock comment."
            benign_expl = "Sanitized/FP: Harmless mock credential located inside tests/fixtures/."

        elif family_idx == 1:
            # Family 1: Hardcoded secret vs os.getenv
            env_vars = [
                ("DB_PASS", "DATABASE_PASSWORD", "ProdSuperSecretP@ssw0rd2026!"),
                ("STRIPE_API_KEY", "STRIPE_KEY", "sk_live_51Mxyz789ABCDEF1234567890"),
                ("JWT_SECRET_KEY", "JWT_SECRET", "super_secret_jwt_hmac_signing_key_2026"),
                ("AWS_SECRET_ACCESS_KEY", "AWS_SECRET", "AKIAIOSFODNN7EXAMPLESECRET"),
                ("GITHUB_TOKEN", "GH_TOKEN", "ghp_1234567890abcdefghijklmnopqrstuv"),
                ("SLACK_TOKEN", "SLACK_BOT_TOKEN", "xoxb-123456789012-345678901234-abcdef"),
                ("REDIS_PASS", "REDIS_PASSWORD", "redis_auth_pass_prod_998877"),
                ("SENDGRID_KEY", "SENDGRID_API_KEY", "SG.99a8b7c6d5e4f3a2b1c0d9e8.f7a6b5c4"),
                ("TWILIO_SECRET", "TWILIO_AUTH_TOKEN", "AC1234567890abcdef1234567890abcdef"),
                ("OPENAI_API_KEY", "OPENAI_SECRET", "sk-proj-1234567890abcdef1234567890ab"),
                ("DATADOG_API_KEY", "DD_API_KEY", "dd_api_key_prod_8877665544332211"),
                ("WEBHOOK_SECRET", "WEBHOOK_KEY", "whsec_abcdef1234567890abcdef12345678"),
            ]
            env_name, var_id, secret_lit = env_vars[sample_idx % len(env_vars)]
            if sample_idx == 0:
                vuln_snippet = (
                    "import os\n\n"
                    'DATABASE_PASSWORD = "ProdSuperSecretP@ssw0rd2026!"\n'
                )
                benign_snippet = (
                    "import os\n\n"
                    'DATABASE_PASSWORD = os.getenv("DB_PASS", "")\n'
                )
            else:
                vuln_snippet = (
                    f"import os\n\n"
                    f'{var_id}_{sample_idx} = "{secret_lit}"\n\n'
                    f"def get_credential_{sample_idx}():\n"
                    f"    return {var_id}_{sample_idx}"
                )
                benign_snippet = (
                    f"import os\n\n"
                    f'{var_id}_{sample_idx} = os.getenv("{env_name}", "")\n\n'
                    f"def get_credential_{sample_idx}():\n"
                    f"    return {var_id}_{sample_idx}"
                )
            vuln_expl = "Exploitable Hardcoded Secret: Plaintext password/secret hardcoded in module."
            benign_expl = "Sanitized/FP: Secret resolved dynamically from environment variable os.getenv."

        elif family_idx == 2:
            # Family 2: Hardcoded key vs os.environ.get with missing check
            vuln_snippet = (
                f"import requests\n\n"
                f'API_SECRET_{sample_idx} = "{secret_val}"\n\n'
                f"def dispatch_request_{sample_idx}(endpoint: str, payload: dict):\n"
                f'    headers = {{"Authorization": f"Bearer {{API_SECRET_{sample_idx}}}", "Content-Type": "application/json"}}\n'
                f"    return requests.post(endpoint, json=payload, headers=headers)"
            )
            benign_snippet = (
                f"import os\n"
                f"import requests\n\n"
                f'API_SECRET_{sample_idx} = os.environ.get("{svc_name.upper()}_API_KEY_{sample_idx}", "")\n\n'
                f"def dispatch_request_{sample_idx}(endpoint: str, payload: dict):\n"
                f'    if not API_SECRET_{sample_idx}:\n'
                f'        raise RuntimeError("Missing required environment secret")\n'
                f'    headers = {{"Authorization": f"Bearer {{API_SECRET_{sample_idx}}}", "Content-Type": "application/json"}}\n'
                f"    return requests.post(endpoint, json=payload, headers=headers)"
            )
            vuln_expl = "Exploitable Hardcoded Secret: Plaintext API credential stored in module variable."
            benign_expl = "Sanitized/FP: Credential loaded dynamically from environment variables at runtime."

        elif family_idx == 3:
            # Family 3: Hardcoded credentials vs Pydantic BaseSettings SecretStr
            vuln_snippet = (
                f"class {svc_name}Config_{sample_idx}:\n"
                f'    ENDPOINT = "https://api.{svc_name.lower()}.com/v1"\n'
                f'    AUTH_TOKEN_{sample_idx} = "{secret_val}"\n'
                f"    TIMEOUT = 30"
            )
            benign_snippet = (
                f"from pydantic_settings import BaseSettings\n"
                f"from pydantic import SecretStr, Field\n\n"
                f"class {svc_name}Settings_{sample_idx}(BaseSettings):\n"
                f'    endpoint: str = "https://api.{svc_name.lower()}.com/v1"\n'
                f'    auth_token_{sample_idx}: SecretStr = Field(..., validation_alias="{svc_name.upper()}_AUTH_TOKEN_{sample_idx}")\n'
                f"    timeout: int = 30"
            )
            vuln_expl = "Exploitable Hardcoded Secret: Production configuration class contains unencrypted static auth token."
            benign_expl = "Sanitized/FP: Configured using Pydantic BaseSettings with SecretStr masked from logs."

        elif family_idx == 4:
            # Family 4: Hardcoded credentials vs AWS Secrets Manager / Vault client
            vuln_snippet = (
                f"# Cloud connection credentials\n"
                f"CREDENTIALS_{sample_idx} = {{\n"
                f'    "client_id": "app_client_{sample_idx}",\n'
                f'    "client_secret": "{secret_val}",\n'
                f'    "realm": "production"\n'
                f"}}\n"
            )
            benign_snippet = (
                f"import boto3\n"
                f"import json\n\n"
                f'def get_{svc_name.lower()}_vault_secret_{sample_idx}(secret_name: str = "prod/{svc_name.lower()}/creds_{sample_idx}") -> dict:\n'
                f'    client = boto3.client("secretsmanager", region_name="eu-central-1")\n'
                f"    response = client.get_secret_value(SecretId=secret_name)\n"
                f'    return json.loads(response["SecretString"])'
            )
            vuln_expl = "Exploitable Hardcoded Secret: Plaintext credential dictionary embedded in source code."
            benign_expl = "Sanitized/FP: Credentials fetched dynamically from AWS Secrets Manager in sovereign EU region."

        elif family_idx == 5:
            # Family 5: JWT signing key literal vs os.getenv
            vuln_snippet = (
                f"import jwt\n\n"
                f'JWT_KEY_{sample_idx} = "{secret_val}"\n\n'
                f"def encode_token_{sample_idx}(user_id: str) -> str:\n"
                f'    return jwt.encode({{"sub": user_id}}, JWT_KEY_{sample_idx}, algorithm="HS256")'
            )
            benign_snippet = (
                f"import os\n"
                f"import jwt\n\n"
                f'JWT_KEY_{sample_idx} = os.getenv("JWT_SIGNING_KEY_{sample_idx}", "")\n\n'
                f"def encode_token_{sample_idx}(user_id: str) -> str:\n"
                f'    if not JWT_KEY_{sample_idx}:\n'
                f'        raise ValueError("JWT key not configured")\n'
                f'    return jwt.encode({{"sub": user_id}}, JWT_KEY_{sample_idx}, algorithm="HS256")'
            )
            vuln_expl = "Exploitable Hardcoded Secret: JWT signing HMAC key embedded directly in auth code."
            benign_expl = "Sanitized/FP: JWT key resolved from environment variable with validation."

        elif family_idx == 6:
            # Family 6: Webhook secret verification
            vuln_snippet = (
                f"import hmac\n"
                f"import hashlib\n\n"
                f'WEBHOOK_SECRET_{sample_idx} = "{secret_val}"\n\n'
                f"def verify_webhook_sig_{sample_idx}(payload: bytes, signature: str) -> bool:\n"
                f"    expected = hmac.new(WEBHOOK_SECRET_{sample_idx}.encode(), payload, hashlib.sha256).hexdigest()\n"
                f"    return hmac.compare_digest(expected, signature)"
            )
            benign_snippet = (
                f"import os\n"
                f"import hmac\n"
                f"import hashlib\n\n"
                f'WEBHOOK_SECRET_{sample_idx} = os.getenv("WEBHOOK_VERIFY_SECRET_{sample_idx}", "")\n\n'
                f"def verify_webhook_sig_{sample_idx}(payload: bytes, signature: str) -> bool:\n"
                f"    expected = hmac.new(WEBHOOK_SECRET_{sample_idx}.encode(), payload, hashlib.sha256).hexdigest()\n"
                f"    return hmac.compare_digest(expected, signature)"
            )
            vuln_expl = "Exploitable Hardcoded Secret: Webhook signing secret embedded in verification function."
            benign_expl = "Sanitized/FP: Webhook secret loaded from environment at runtime."

        elif family_idx == 7:
            # Family 7: Database URI connection string with embedded password
            vuln_snippet = (
                f"from sqlalchemy import create_engine\n\n"
                f'DB_URI_{sample_idx} = "postgresql://dbuser_{sample_idx}:{secret_val}@postgres.internal:5432/main"\n'
                f"engine_{sample_idx} = create_engine(DB_URI_{sample_idx})"
            )
            benign_snippet = (
                f"import os\n"
                f"from sqlalchemy import create_engine\n\n"
                f'db_pass_{sample_idx} = os.getenv("DB_PASSWORD_{sample_idx}", "")\n'
                f'DB_URI_{sample_idx} = f"postgresql://dbuser_{sample_idx}:{{db_pass_{sample_idx}}}@postgres.internal:5432/main"\n'
                f"engine_{sample_idx} = create_engine(DB_URI_{sample_idx})"
            )
            vuln_expl = "Exploitable Hardcoded Secret: Database URI contains plaintext database password."
            benign_expl = "Sanitized/FP: Database URI constructed dynamically from environment variable."

        elif family_idx == 8:
            # Family 8 [EVAL]: OAuth client credentials loaded dynamically
            prod_path = f"integrations/oauth/{svc_name.lower()}_oauth.py"
            vuln_snippet = (
                f"# Production OAuth secret registration\n"
                f'OAUTH_CLIENT_SECRET_{sample_idx} = "{secret_val}"\n\n'
                f"def get_oauth_secret_{sample_idx}():\n"
                f"    return OAUTH_CLIENT_SECRET_{sample_idx}"
            )
            benign_snippet = (
                f"import os\n\n"
                f'OAUTH_CLIENT_SECRET_{sample_idx} = os.getenv("OAUTH_CLIENT_SECRET_{sample_idx}", "")\n\n'
                f"def get_oauth_secret_{sample_idx}():\n"
                f"    return OAUTH_CLIENT_SECRET_{sample_idx}"
            )
            vuln_expl = "Exploitable Hardcoded Secret: Static OAuth client secret embedded in source code."
            benign_expl = "Sanitized/FP: OAuth secret retrieved dynamically via os.getenv."

        else:
            # Family 9 [EVAL]: Deployment / SSH credentials
            prod_path = f"deploy/keys/{svc_name.lower()}_deploy.py"
            vuln_snippet = (
                f"# safe deployment token\n"
                f'DEPLOY_TOKEN_{sample_idx} = "{secret_val}"\n\n'
                f"def authenticate_deploy_{sample_idx}():\n"
                f'    return {{"Authorization": f"Token {{DEPLOY_TOKEN_{sample_idx}}}"}}'
            )
            benign_snippet = (
                f"import os\n\n"
                f'DEPLOY_TOKEN_{sample_idx} = os.environ.get("DEPLOY_TOKEN_{sample_idx}", "")\n\n'
                f"def authenticate_deploy_{sample_idx}():\n"
                f'    if not DEPLOY_TOKEN_{sample_idx}:\n'
                f'        raise EnvironmentError("DEPLOY_TOKEN not configured")\n'
                f'    return {{"Authorization": f"Token {{DEPLOY_TOKEN_{sample_idx}}}"}}'
            )
            vuln_expl = "Exploitable Hardcoded Secret: Deployment authorization token hardcoded in script."
            benign_expl = "Sanitized/FP: Deployment token read from environment variables."

        vuln_record = {
            "rule_id": rule_id,
            "cwe": "CWE-798",
            "severity": severity,
            "file": prod_path,
            "code_snippet": vuln_snippet,
            "label": 1,
            "explanation": vuln_expl,
            "scenario_family": f"cwe798_family_{family_idx}",
        }
        benign_record = {
            "rule_id": rule_id,
            "cwe": "CWE-798",
            "severity": severity,
            "file": test_file if family_idx == 0 else prod_path,
            "code_snippet": benign_snippet,
            "label": 0,
            "explanation": benign_expl,
            "scenario_family": f"cwe798_family_{family_idx}",
        }
        return vuln_record, benign_record

    # =========================================================================
    # Generation & Cluster-Disjoint Splitting Logic
    # =========================================================================
    def generate_and_split(
        self,
        total_samples: int = 1200,
        train_ratio: float = 0.8,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        Generates records across 5 CWEs.
        Each CWE has 10 discrete scenario families (0..9).
        Families 0..7 (80%) are allocated strictly to TRAIN.
        Families 8..9 (20%) are allocated strictly to EVAL.

        This guarantees 0% snippet leakage between train and eval splits
        while maintaining an exact 50% / 50% balance between label 1 and label 0.
        """
        num_cwes = 5
        families_per_cwe = 10
        train_family_count = int(round(families_per_cwe * train_ratio))  # 8
        eval_family_count = families_per_cwe - train_family_count         # 2

        # Samples per family (total_samples / 50 families)
        records_per_family = total_samples // (num_cwes * families_per_cwe)  # 24
        pairs_per_family = records_per_family // 2                           # 12

        cwe_generators = [
            ("CWE-89", self._generate_cwe89_family),
            ("CWE-78", self._generate_cwe78_family),
            ("CWE-79", self._generate_cwe79_family),
            ("CWE-22", self._generate_cwe22_family),
            ("CWE-798", self._generate_cwe798_family),
        ]

        train_records: List[Dict[str, Any]] = []
        eval_records: List[Dict[str, Any]] = []

        for cwe_name, gen_fn in cwe_generators:
            for family_idx in range(families_per_cwe):
                family_records: List[Dict[str, Any]] = []
                for sample_idx in range(pairs_per_family):
                    vuln_rec, benign_rec = gen_fn(family_idx, sample_idx)

                    # Verify snippet uniqueness within family
                    assert vuln_rec["code_snippet"] not in self.generated_snippets, (
                        f"Duplicate snippet detected: {vuln_rec['code_snippet']}"
                    )
                    self.generated_snippets.add(vuln_rec["code_snippet"])

                    assert benign_rec["code_snippet"] not in self.generated_snippets, (
                        f"Duplicate snippet detected: {benign_rec['code_snippet']}"
                    )
                    self.generated_snippets.add(benign_rec["code_snippet"])

                    family_records.append(vuln_rec)
                    family_records.append(benign_rec)

                # Route records based on scenario family cluster
                if family_idx < train_family_count:
                    train_records.extend(family_records)
                else:
                    eval_records.extend(family_records)

        # Verify cluster disjointness & zero leakage
        train_snippets = set(r["code_snippet"] for r in train_records)
        eval_snippets = set(r["code_snippet"] for r in eval_records)
        leakage = train_snippets.intersection(eval_snippets)
        assert len(leakage) == 0, f"Critical integrity error: {len(leakage)} leaking snippets detected between train and eval!"

        train_families = set(r["scenario_family"] for r in train_records)
        eval_families = set(r["scenario_family"] for r in eval_records)
        family_overlap = train_families.intersection(eval_families)
        assert len(family_overlap) == 0, f"Scenario families overlap between train and eval: {family_overlap}"

        # Deterministic shuffle within splits
        self.rng.shuffle(train_records)
        self.rng.shuffle(eval_records)

        return train_records, eval_records


def compute_statistics(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    total = len(records)
    labels = {0: 0, 1: 0}
    cwes: Dict[str, int] = {}
    severities: Dict[str, int] = {}
    families: Dict[str, int] = {}

    for r in records:
        lbl = r["label"]
        labels[lbl] = labels.get(lbl, 0) + 1
        cwe = r["cwe"]
        cwes[cwe] = cwes.get(cwe, 0) + 1
        sev = r["severity"]
        severities[sev] = severities.get(sev, 0) + 1
        fam = r.get("scenario_family", "unknown")
        families[fam] = families.get(fam, 0) + 1

    return {
        "count": total,
        "labels": {"benign_fp_0": labels[0], "exploitable_tp_1": labels[1]},
        "cwe_distribution": cwes,
        "severity_distribution": severities,
        "scenario_family_count": len(families),
    }


def main():
    parser = argparse.ArgumentParser(description="Curate SAST vulnerability triage dataset with zero data leakage")
    parser.add_argument("--output-dir", type=str, default="artifacts/triage_dataset", help="Output directory")
    parser.add_argument("--total-samples", type=int, default=1200, help="Total number of counterfactual samples (default: 1200)")
    parser.add_argument("--train-ratio", type=float, default=0.8, help="Train split ratio (default: 0.8)")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic random seed")

    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    curator = DatasetCurator(seed=args.seed)
    train_records, eval_records = curator.generate_and_split(
        total_samples=args.total_samples,
        train_ratio=args.train_ratio,
    )
    all_records = train_records + eval_records

    train_path = output_dir / "train.jsonl"
    eval_path = output_dir / "eval.jsonl"
    summary_path = output_dir / "dataset_summary.json"

    with open(train_path, "w", encoding="utf-8") as f:
        for r in train_records:
            f.write(json.dumps(r) + "\n")

    with open(eval_path, "w", encoding="utf-8") as f:
        for r in eval_records:
            f.write(json.dumps(r) + "\n")

    train_stats = compute_statistics(train_records)
    eval_stats = compute_statistics(eval_records)
    total_stats = compute_statistics(all_records)

    train_snippets = set(r["code_snippet"] for r in train_records)
    eval_snippets = set(r["code_snippet"] for r in eval_records)
    overlap_count = len(train_snippets.intersection(eval_snippets))

    summary = {
        "total": total_stats,
        "train": train_stats,
        "eval": eval_stats,
        "leakage_audit": {
            "unique_snippets_total": len(curator.generated_snippets),
            "train_eval_overlapping_snippets": overlap_count,
            "leakage_percentage": round(overlap_count / len(eval_records) * 100, 2),
            "is_zero_leakage_guaranteed": overlap_count == 0,
        },
        "parameters": {
            "total_samples": len(all_records),
            "train_samples": len(train_records),
            "eval_samples": len(eval_records),
            "train_ratio": args.train_ratio,
            "seed": args.seed,
        },
        "target_cwes": ["CWE-89", "CWE-78", "CWE-79", "CWE-22", "CWE-798"],
    }

    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print(f"[DatasetCurator] Successfully curated {len(all_records)} counterfactual vulnerability triage records.")
    print(f"  - Train Split:     {len(train_records)} records -> {train_path}")
    print(f"  - Eval Split:      {len(eval_records)} records -> {eval_path}")
    print(f"  - Total Unique:    {len(curator.generated_snippets)} unique snippets across {total_stats['scenario_family_count']} scenario families")
    print(f"  - Train/Eval Leak: {overlap_count} overlapping snippets (0.00% leakage)")
    print(f"  - Train Balance:   Label 0 = {train_stats['labels']['benign_fp_0']}, Label 1 = {train_stats['labels']['exploitable_tp_1']}")
    print(f"  - Eval Balance:    Label 0 = {eval_stats['labels']['benign_fp_0']}, Label 1 = {eval_stats['labels']['exploitable_tp_1']}")


if __name__ == "__main__":
    main()
