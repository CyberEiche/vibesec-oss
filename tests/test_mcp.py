import json
import pytest
from vibesec.mcp.server import handle_mcp_request


@pytest.mark.asyncio
async def test_mcp_initialize():
    req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    res = await handle_mcp_request(req)
    assert res is not None
    assert res["id"] == 1
    assert "tools" in res["result"]["capabilities"]
    assert res["result"]["serverInfo"]["name"] == "vibesec-mcp"


@pytest.mark.asyncio
async def test_mcp_list_tools():
    req = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    res = await handle_mcp_request(req)
    assert res is not None
    tools = res["result"]["tools"]
    tool_names = [t["name"] for t in tools]
    assert "vibesec_scan" in tool_names
    assert "vibesec_fix" in tool_names
    assert "vibesec_db_lint" in tool_names
    assert "vibesec_probe" in tool_names
    assert "vibesec_pr_plan" in tool_names
    assert "vibesec_guard_prompt" in tool_names
    assert "vibesec_explain" in tool_names


@pytest.mark.asyncio
async def test_mcp_call_explain():
    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "vibesec_explain",
                "arguments": {"rule_id": "ai-prompt-injection-fstring-python"},
            },
        }
    )
    res = await handle_mcp_request(req)
    assert res is not None
    assert "OWASP Top 10 for LLMs" in res["result"]["content"][0]["text"]


@pytest.mark.asyncio
async def test_mcp_call_db_lint(tmp_path):
    sql_file = tmp_path / "test.sql"
    sql_file.write_text("CREATE TABLE users (id int);", encoding="utf-8")
    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "vibesec_db_lint",
                "arguments": {"path": str(tmp_path), "multitenant": True, "format": "json"},
            },
        }
    )
    res = await handle_mcp_request(req)
    assert res is not None
    assert "result" in res
    data = json.loads(res["result"]["content"][0]["text"])
    assert data["files_audited"] >= 1
    assert data["is_secure"] is False

    # In default mode (multitenant=False), standard table does not require RLS
    req_default = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {
                "name": "vibesec_db_lint",
                "arguments": {"path": str(tmp_path), "format": "json"},
            },
        }
    )
    res_default = await handle_mcp_request(req_default)
    data_default = json.loads(res_default["result"]["content"][0]["text"])
    assert data_default["is_secure"] is True


@pytest.mark.asyncio
async def test_mcp_call_scan_json(tmp_path):
    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "vibesec_scan",
                "arguments": {"path": str(tmp_path), "format": "json"},
            },
        }
    )
    res = await handle_mcp_request(req)
    assert res is not None
    assert "result" in res
    data = json.loads(res["result"]["content"][0]["text"])
    assert "findings" in data
    assert "scan_duration_seconds" in data


@pytest.mark.asyncio
async def test_mcp_call_fix_dry_run(tmp_path):
    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "vibesec_fix",
                "arguments": {"path": str(tmp_path), "dry_run": True, "format": "json"},
            },
        }
    )
    res = await handle_mcp_request(req)
    assert res is not None
    assert "result" in res


@pytest.mark.asyncio
async def test_mcp_call_pr_plan():
    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 61,
            "method": "tools/call",
            "params": {
                "name": "vibesec_pr_plan",
                "arguments": {"path": ".", "diff_base": "HEAD", "format": "text"},
            },
        }
    )
    res = await handle_mcp_request(req)
    assert res is not None
    assert "result" in res


@pytest.mark.asyncio
async def test_mcp_call_probe(monkeypatch):
    async def mock_validate(url, timeout=3.0):
        return True, True, 200, None

    import vibesec.prober.target_validation
    monkeypatch.setattr(vibesec.prober.target_validation, "validate_target_truth", mock_validate)

    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "vibesec_probe",
                "arguments": {"url": "https://example.com", "format": "json"},
            },
        }
    )
    res = await handle_mcp_request(req)
    assert res is not None
    assert "result" in res
    data = json.loads(res["result"]["content"][0]["text"])
    assert data["target_url"] == "https://example.com"
    assert data["reachable"] is True


@pytest.mark.asyncio
async def test_mcp_guard_prompt_type_safety_and_exceptions():
    """Adversarial hardening: verify non-string parameters and execution exceptions do not crash."""
    # 1. Non-string canary integer argument
    req_int_canary = json.dumps({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "vibesec_guard_prompt",
            "arguments": {"prompt": "hello world", "canary": 12345},
        },
    })
    res = await handle_mcp_request(req_int_canary)
    assert res is not None
    assert "result" in res
    data = json.loads(res["result"]["content"][0]["text"])
    assert data["is_safe"] is True

    # 2. List prompt argument
    req_list_prompt = json.dumps({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
            "name": "vibesec_guard_prompt",
            "arguments": {"prompt": ["Why", "is", "eval()", "dangerous?"]},
        },
    })
    res = await handle_mcp_request(req_list_prompt)
    assert res is not None
    assert "result" in res

    # 3. Unknown tool error handling
    req_unknown = json.dumps({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {"name": "nonexistent_tool", "arguments": {}},
    })
    res = await handle_mcp_request(req_unknown)
    assert res is not None
    assert "error" in res
    assert res["error"]["code"] == -32601
