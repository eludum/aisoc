"""LLM providers.

* ``claude-cli`` runs the Claude Code CLI headless (``claude -p``). It authenticates with
  ``CLAUDE_CODE_OAUTH_TOKEN`` (a Claude subscription token from ``claude setup-token``) or
  ``ANTHROPIC_API_KEY``. This is also the engine the remediation worker uses.
* ``anthropic`` calls the Messages API directly with an API key.
* ``none`` disables analysis; aisoc still groups, pages and scans without it.

All prompts are built so that alert/finding text is presented as *data* inside delimiters
and the model is told never to follow instructions found there. That is defence in depth:
the real guarantee is that the model's output can only ever become text in a notification
or a pull request a human reviews.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import sys
from typing import Any

import httpx

from ..config import LLMConfig

log = logging.getLogger(__name__)

# Environment variables a child `claude` process may see. Everything else (GitHub tokens,
# database URLs, SMTP passwords) is stripped so a confused model cannot leak them.
SAFE_ENV = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TZ", "CLAUDE_CODE_OAUTH_TOKEN",
            "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
            "SSL_CERT_FILE", "KUBERNETES_SERVICE_HOST", "KUBERNETES_SERVICE_PORT")


def child_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in SAFE_ENV}
    env.setdefault("HOME", "/tmp")  # noqa: S108
    env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    env.update(extra or {})
    return env


def has_claude_credentials() -> bool:
    """A token in the environment, or a persisted `claude login` in $HOME."""
    if os.environ.get("CLAUDE_CODE_OAUTH_TOKEN") or os.environ.get("ANTHROPIC_API_KEY"):
        return True
    home = os.environ.get("HOME", "")
    if os.path.exists(os.path.join(home, ".claude", ".credentials.json")):
        return True
    # macOS keeps the login in the keychain; assume a workstation install is logged in.
    return sys.platform == "darwin"


class LLMError(RuntimeError):
    pass


def extract_json(text: str) -> dict[str, Any]:
    """Pull the first JSON object out of a model reply (tolerates ```json fences)."""
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    candidate = m.group(1) if m else None
    if candidate is None:
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end <= start:
            raise LLMError("no JSON object in model reply")
        candidate = text[start:end + 1]
    try:
        return json.loads(candidate)
    except json.JSONDecodeError as e:
        raise LLMError(f"invalid JSON from model: {e}") from e


class LLM:
    def __init__(self, cfg: LLMConfig) -> None:
        self.cfg = cfg

    @property
    def enabled(self) -> bool:
        if self.cfg.provider == "claude-cli":
            return shutil.which("claude") is not None and has_claude_credentials()
        if self.cfg.provider == "anthropic":
            return bool(self.cfg.api_key)
        return False

    def complete(self, system: str, prompt: str) -> str:
        if self.cfg.provider == "claude-cli":
            return self._claude_cli(system, prompt)
        if self.cfg.provider == "anthropic":
            return self._anthropic(system, prompt)
        raise LLMError("LLM provider is 'none'")

    def complete_json(self, system: str, prompt: str) -> dict[str, Any]:
        return extract_json(self.complete(system, prompt))

    # -- providers ---------------------------------------------------------------
    def _claude_cli(self, system: str, prompt: str) -> str:
        cmd = ["claude", "-p", "--output-format", "json", "--append-system-prompt", system,
               # Analysis is pure reasoning over the context we hand it: no tools at all.
               "--tools", ""]
        if self.cfg.model:
            cmd += ["--model", self.cfg.model]
        try:
            proc = subprocess.run(cmd, input=prompt, capture_output=True, text=True,
                                  timeout=self.cfg.timeout_seconds, env=child_env(),
                                  cwd="/tmp")  # noqa: S108
        except subprocess.TimeoutExpired as e:
            raise LLMError("claude CLI timed out") from e
        if proc.returncode != 0:
            raise LLMError(f"claude CLI exit {proc.returncode}: {proc.stderr[-500:]}")
        try:
            out = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return proc.stdout
        if out.get("is_error"):
            raise LLMError(f"claude CLI error: {str(out.get('result'))[:500]}")
        return str(out.get("result", ""))

    def _anthropic(self, system: str, prompt: str) -> str:
        r = httpx.post(
            "https://api.anthropic.com/v1/messages",
            headers={"x-api-key": self.cfg.api_key, "anthropic-version": "2023-06-01",
                     "content-type": "application/json"},
            json={"model": self.cfg.model or "claude-sonnet-5-5", "max_tokens": 2000,
                  "system": system, "messages": [{"role": "user", "content": prompt}]},
            timeout=self.cfg.timeout_seconds,
        )
        if r.status_code >= 300:
            raise LLMError(f"Anthropic API HTTP {r.status_code}: {r.text[:300]}")
        data = r.json()
        return "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
