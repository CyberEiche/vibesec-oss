from pathlib import Path
import pytest
from vibesec.remediation.llm_fixer import parse_and_apply_search_replace
from vibesec.remediation.verifier import verify_patch


def test_parse_and_apply_search_replace_success():
    orig_code = (
        "def query_db(user_input):\n"
        "    cursor.execute(f'SELECT * FROM users WHERE name = {user_input}')\n"
        "    return cursor.fetchall()\n"
    )

    llm_output = (
        "Here is the fix:\n"
        "<<<<<<< SEARCH\n"
        "    cursor.execute(f'SELECT * FROM users WHERE name = {user_input}')\n"
        "=======\n"
        "    cursor.execute('SELECT * FROM users WHERE name = %s', (user_input,))\n"
        ">>>>>>> REPLACE\n"
    )

    success, new_content, diff = parse_and_apply_search_replace(orig_code, llm_output)
    assert success is True
    assert "cursor.execute('SELECT * FROM users WHERE name = %s', (user_input,))" in new_content
    assert "-    cursor.execute(f'SELECT * FROM users WHERE name = {user_input}')" in diff
    assert "+    cursor.execute('SELECT * FROM users WHERE name = %s', (user_input,))" in diff


def test_parse_and_apply_search_replace_mismatch():
    orig_code = "print('hello world')\n"
    bad_llm_output = (
        "<<<<<<< SEARCH\n"
        "non_existent_code()\n"
        "=======\n"
        "fixed_code()\n"
        ">>>>>>> REPLACE\n"
    )
    success, _, err = parse_and_apply_search_replace(orig_code, bad_llm_output)
    assert success is False
    assert "Could not find exact search block" in err


@pytest.mark.asyncio
async def test_verify_patch_syntax_check(tmp_path: Path):
    target = tmp_path / "app.py"
    target.write_text("def foo():\n    pass\n", encoding="utf-8")

    # Invalid Python syntax
    bad_syntax = "def foo():\n    pass invalid syntax )))\n"
    verified, msg = await verify_patch(target, bad_syntax, "test-rule")
    assert verified is False
    assert "Syntax Error" in msg

    # Valid Python syntax
    valid_syntax = "def foo():\n    return 42\n"
    verified_ok, ok_msg = await verify_patch(target, valid_syntax, "test-rule")
    assert verified_ok is True


def test_resolve_llm_config_deepseek(monkeypatch):
    from vibesec.remediation.llm_fixer import resolve_llm_config

    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("VIBESEC_LLM_MODEL", raising=False)
    monkeypatch.delenv("VIBESEC_LLM_API_KEY", raising=False)
    monkeypatch.delenv("VIBESEC_LLM_API_BASE", raising=False)

    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-deepseek-test-123")
    monkeypatch.setenv("DEEPSEEK_API_BASE", "https://api.deepseek.com")

    model, key, base = resolve_llm_config()
    assert model == "deepseek/deepseek-chat"
    assert key == "sk-deepseek-test-123"
    assert base == "https://api.deepseek.com"


def test_resolve_llm_config_custom_env(monkeypatch):
    from vibesec.remediation.llm_fixer import resolve_llm_config

    monkeypatch.setenv("VIBESEC_LLM_MODEL", "deepseek/deepseek-reasoner")
    monkeypatch.setenv("VIBESEC_LLM_API_KEY", "custom-key-999")
    monkeypatch.setenv("VIBESEC_LLM_API_BASE", "https://custom-gateway.internal/v1")

    model, key, base = resolve_llm_config()
    assert model == "deepseek/deepseek-reasoner"
    assert key == "custom-key-999"
    assert base == "https://custom-gateway.internal/v1"


def test_load_dotenv_and_config(tmp_path: Path):
    from vibesec.config import load_config

    dotenv_file = tmp_path / ".env"
    dotenv_file.write_text("VIBESEC_LLM_MODEL=deepseek/deepseek-chat\nDEEPSEEK_API_KEY=test-dotenv-key\n", encoding="utf-8")

    cfg_yaml = tmp_path / ".vibesec.yaml"
    cfg_yaml.write_text("remediation:\n  model: deepseek/deepseek-coder\n  api_base: https://api.deepseek.com\n", encoding="utf-8")

    cfg = load_config(tmp_path)
    assert cfg.remediation.model == "deepseek/deepseek-coder"
    assert cfg.remediation.api_base == "https://api.deepseek.com"


def test_delimiter_parity():
    from vibesec.remediation.verifier import _validate_delimiter_parity

    valid_ts = "const fn = (a: number, b: { key: string[] }) => { return [a, b]; };"
    ok, err = _validate_delimiter_parity(valid_ts)
    assert ok is True
    assert err == ""

    unbalanced_ts = "function test() { const x = [1, 2, 3; return x; }"
    ok2, err2 = _validate_delimiter_parity(unbalanced_ts)
    assert ok2 is False
    assert "Delimiter mismatch" in err2


@pytest.mark.asyncio
async def test_verify_patch_typescript(tmp_path: Path):
    ts_file = tmp_path / "component.tsx"
    ts_file.write_text("export const Card = () => <div>Hello</div>;\n", encoding="utf-8")

    # Valid patch
    valid_code = "export const Card = () => { return <div className='p-4'>Hello World</div>; };\n"
    ok, msg = await verify_patch(ts_file, valid_code, "test-rule")
    assert ok is True

    # Unbalanced syntax
    broken_code = "export const Card = () => { return <div className='p-4'>Hello World</div>;\n"
    ok_bad, msg_bad = await verify_patch(ts_file, broken_code, "test-rule")
    assert ok_bad is False
    assert "Syntax error" in msg_bad or "Delimiter mismatch" in msg_bad

