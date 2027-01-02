from __future__ import annotations

import fcntl
import json
import logging
import time
from pathlib import Path

import requests

from .config import AgentConfig, ZAI_SECRET_KEY_NAME, ensure_private_directory, load_secret
from .errors import AgentError
from .llm_client import LLMClient


LOG = logging.getLogger("ai-agent.llm")
FAILOVER_AFTER_SECONDS = 15 * 60


def _parse_state(raw: str) -> dict:
    try:
        value = json.loads(raw)
    except ValueError:
        return {}
    if isinstance(value, dict):
        return value
    if isinstance(value, (int, float)):
        return {"unavailable_since": value}
    return {}


def provider_state(config: AgentConfig) -> dict:
    path = Path(config.state_dir) / "zai-unavailable-since"
    try:
        with path.open(encoding="ascii") as state:
            fcntl.flock(state, fcntl.LOCK_SH)
            return _parse_state(state.read())
    except FileNotFoundError:
        return {}
    except OSError as exc:
        LOG.warning("LLM provider state read failed (errno=%s)", exc.errno)
        return {}


class FailoverLLMClient:
    def __init__(self, primary: LLMClient, fallback: LLMClient | None, state_path: Path):
        self.primary = primary
        self.fallback = fallback
        self.state_path = state_path
        self.model = primary.model

    def _record(self, unavailable: bool | None, successful_client: LLMClient | None = None) -> bool:
        # Lock only the state update. Chat and cron can send requests independently.
        with self.state_path.open("a+", encoding="ascii") as state_file:
            fcntl.flock(state_file, fcntl.LOCK_EX)
            state_file.seek(0)
            state = _parse_state(state_file.read())
            now = time.time()
            since = state.get("unavailable_since")
            if unavailable and (since is None or since > now):
                since = now
            elif unavailable is False:
                since = None
            state["unavailable_since"] = since
            if successful_client is not None:
                state["last_success"] = {
                    "provider": successful_client.provider,
                    "model": successful_client.model,
                    "at": now,
                }
            state_file.seek(0)
            state_file.truncate()
            json.dump(state, state_file)
            return unavailable is True and now - since >= FAILOVER_AFTER_SECONDS

    def _try_record(self, unavailable: bool | None, successful_client: LLMClient | None = None) -> bool:
        try:
            return self._record(unavailable, successful_client)
        except OSError as exc:
            LOG.warning("LLM provider state update failed (errno=%s)", exc.errno)
            # Without a reliable outage timer we cannot authorize failover.
            return False

    def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        try:
            result = self.primary.chat(messages, tools)
        except AgentError as exc:
            status = exc.details.get("status")
            unavailable = exc.code == "llm_unavailable" or (
                exc.code == "llm_api_error" and isinstance(status, int)
                and (status in {408, 429} or 500 <= status < 600)
            )
            if not self._try_record(unavailable) or self.fallback is None:
                raise
            result = self.fallback.chat(messages, tools)
            self._try_record(None, self.fallback)
            result["_model"] = self.fallback.model
            return result
        self._try_record(False, self.primary)
        result["_model"] = self.primary.model
        return result


def make_llm_client(config: AgentConfig, model: str, http: requests.Session) -> FailoverLLMClient:
    primary_key = load_secret(config.secrets_path, ZAI_SECRET_KEY_NAME)
    primary = LLMClient(
        config.api_base_url, primary_key, model, config.request_timeout_seconds, http, provider="Z.AI",
    )
    try:
        fallback_key = load_secret(config.secrets_path)
    except AgentError as exc:
        if exc.code != "missing_api_key":
            raise
        fallback = None
    else:
        fallback = LLMClient(
            "https://api.deepseek.com", fallback_key, "deepseek-flash", config.request_timeout_seconds, http,
        )
    ensure_private_directory(config.state_dir)
    return FailoverLLMClient(primary, fallback, Path(config.state_dir) / "zai-unavailable-since")
