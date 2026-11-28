"""
VibeSec Intelligent AI Remediation Engine.
Uses LiteLLM multi-provider client and Aider's search/replace block pattern
to synthesize precise, localized security patches with minimal token hallucination.
"""

from __future__ import annotations

import difflib
import logging
import os
import re
from pathlib import Path
from typing import Optional, Tuple

logger = logging.getLogger(__name__)

SEARCH_REPLACE_PATTERN = re.compile(
    r"<<<<<<<\s*SEARCH\s*\n(.*?)\n=======\s*\n(.*?)\n>>>>>>>\s*REPLACE",
    re.DOTALL,
)

SYSTEM_PROMPT = """You are VibeSec's automated security remediation agent.
Your mission is to fix the security vulnerability in the provided code snippet.

RULES:
1. Output ONLY a search-and-replace block matching this exact format:
<<<<<<< SEARCH
[exact existing lines from the code that contain the vulnerability]
=======
[secure replacement lines that eliminate the flaw]
>>>>>>> REPLACE
2. Do NOT rewrite the entire file. Modify ONLY the minimal necessary lines.
3. Preserve existing variable names, coding style, and indentation.
4. Do NOT explain or include conversational text outside the block.
"""


def parse_and_apply_search_replace(file_content: str, llm_response: str) -> Tuple[bool, str, str]:
    """
    Parses the search/replace block from LLM output and applies it to file_content.
    Returns (success, new_content, unified_diff).
    """
    match = SEARCH_REPLACE_PATTERN.search(llm_response)
    if not match:
        return False, file_content, "LLM did not return a valid <<<<<<< SEARCH ... ======= ... >>>>>>> REPLACE block."

    search_block = match.group(1)
    replace_block = match.group(2)

    # Normalize line endings
    norm_content = file_content.replace("\r\n", "\n")
    norm_search = search_block.replace("\r\n", "\n")
    norm_replace = replace_block.replace("\r\n", "\n")

    if norm_search in norm_content:
        new_content = norm_content.replace(norm_search, norm_replace, 1)
    else:
        # Fallback: line-by-line whitespace-stripped matching
        search_lines = [l.strip() for l in norm_search.strip().splitlines() if l.strip()]
        content_lines = [l.strip() for l in norm_content.splitlines()]
        found_idx = -1
        if search_lines and len(content_lines) >= len(search_lines):
            for idx in range(len(content_lines) - len(search_lines) + 1):
                if content_lines[idx : idx + len(search_lines)] == search_lines:
                    found_idx = idx
                    break

        if found_idx != -1:
            raw_lines = norm_content.splitlines(keepends=True)
            matched_slice = "".join(raw_lines[found_idx : found_idx + len(search_lines)])
            new_content = norm_content.replace(matched_slice, norm_replace, 1)
        else:
            return False, file_content, f"Could not find exact search block in target file:\n{search_block[:150]}"

    # Generate unified diff
    orig_lines = norm_content.splitlines(keepends=True)
    new_lines = new_content.splitlines(keepends=True)
    diff = difflib.unified_diff(orig_lines, new_lines, fromfile="a/source", tofile="b/source")
    diff_text = "".join(diff)

    return True, new_content, diff_text


def resolve_llm_config(
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    api_base: Optional[str] = None,
) -> Tuple[str, Optional[str], Optional[str]]:
    """
    Resolves the final (model, api_key, api_base) for LiteLLM.
    Supports DeepSeek, OpenAI, Anthropic, Gemini, Ollama, and any custom OpenAI-compatible endpoint.
    Order of precedence:
      1. Explicit arguments passed in
      2. VIBESEC_LLM_* generic environment variables (from .env or shell)
      3. Provider-specific environment variables (DEEPSEEK_*, ANTHROPIC_*, OPENAI_*, GEMINI_*, OLLAMA_*)
      4. Auto-detected default based on available credentials
    """
    resolved_model = model or os.environ.get("VIBESEC_LLM_MODEL")
    resolved_key = (
        api_key
        or os.environ.get("VIBESEC_LLM_API_KEY")
        or os.environ.get("DEEPSEEK_API_KEY")
        or os.environ.get("ANTHROPIC_API_KEY")
        or os.environ.get("OPENAI_API_KEY")
        or os.environ.get("GEMINI_API_KEY")
    )
    resolved_base = (
        api_base
        or os.environ.get("VIBESEC_LLM_API_BASE")
        or os.environ.get("DEEPSEEK_API_BASE")
        or os.environ.get("OPENAI_API_BASE")
        or os.environ.get("OLLAMA_API_BASE")
    )

    if not resolved_model:
        if os.environ.get("DEEPSEEK_API_KEY") or (resolved_base and "deepseek" in resolved_base.lower()):
            resolved_model = "deepseek/deepseek-chat"
        elif os.environ.get("OPENAI_API_KEY") and not os.environ.get("ANTHROPIC_API_KEY"):
            resolved_model = "gpt-4o"
        elif os.environ.get("GEMINI_API_KEY"):
            resolved_model = "gemini/gemini-2.0-flash"
        elif os.environ.get("OLLAMA_API_BASE"):
            resolved_model = "ollama/llama3"
        elif os.environ.get("ANTHROPIC_API_KEY"):
            resolved_model = "anthropic/claude-3-5-sonnet-20241022"
        else:
            resolved_model = "anthropic/claude-3-5-sonnet-20241022"

    if "deepseek" in resolved_model.lower():
        if not resolved_key and os.environ.get("DEEPSEEK_API_KEY"):
            resolved_key = os.environ.get("DEEPSEEK_API_KEY")
        if not resolved_base and os.environ.get("DEEPSEEK_API_BASE"):
            resolved_base = os.environ.get("DEEPSEEK_API_BASE")

    return resolved_model, resolved_key, resolved_base


async def generate_llm_patch(
    file_path: Path,
    rule_id: str,
    vulnerability_title: str,
    code_snippet: Optional[str] = None,
    description: Optional[str] = None,
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    api_base: Optional[str] = None,
    previous_error: Optional[str] = None,
) -> Tuple[bool, str, str]:
    """
    Calls LiteLLM to generate a search/replace patch for the vulnerability.
    Supports reflection / self-correction retries when previous_error is provided.
    Returns (success, new_content, unified_diff).
    """
    try:
        import warnings
        warnings.filterwarnings("ignore", category=RuntimeWarning, module="litellm")
        import litellm
        litellm.telemetry = False
        litellm.drop_params = True
        litellm.suppress_debug_info = True
    except ImportError:
        return False, "", "LiteLLM is not installed (run 'pip install cybereiche-vibesec[remediation]' or 'pip install litellm')."

    if not file_path.exists():
        return False, "", f"Target file does not exist: {file_path}"

    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except Exception as exc:
        return False, "", f"Failed to read file {file_path}: {exc}"

    # Determine provider model, key, and base endpoint
    model_name, key, base = resolve_llm_config(model, api_key, api_base)

    user_prompt = f"""File: {file_path.name}
Vulnerability Rule: {rule_id}
Title: {vulnerability_title}
Description: {description or 'Fix this security flaw.'}

Flagged Code Snippet:
```
{code_snippet or 'Check the file content.'}
```

Full File Content:
```
{content}
```
"""

    if previous_error:
        user_prompt += f"""
IMPORTANT - PREVIOUS PATCH ATTEMPT FAILED:
{previous_error}
Please analyze why the previous patch attempt failed. Output an adjusted <<<<<<< SEARCH ... ======= ... >>>>>>> REPLACE block that solves this verification error while eliminating the security vulnerability. Ensure the search block matches lines in the file exactly.
"""

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]

    try:
        kwargs = {
            "model": model_name,
            "messages": messages,
            "temperature": 0.0,
            "max_tokens": 1500,
        }
        if key:
            kwargs["api_key"] = key
        if base:
            kwargs["api_base"] = base

        response = await litellm.acompletion(**kwargs)
        reply = response.choices[0].message.content
    except Exception as exc:
        return False, content, f"LiteLLM call failed with model '{model_name}': {exc}"

    success, new_content, diff = parse_and_apply_search_replace(content, reply)
    return success, new_content, diff

