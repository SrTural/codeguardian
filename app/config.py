"""Application configuration for CodeGuardian."""
from __future__ import annotations

import os
from dataclasses import dataclass

from schemas.finding import TOOL_NAME, TOOL_VERSION


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(value, minimum)


@dataclass(frozen=True, slots=True)
class Settings:
    app_name: str = TOOL_NAME
    app_version: str = TOOL_VERSION
    triage_mode: str = "dry_run"
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.2"
    docs_enabled: bool = True
    max_body_bytes: int = 1_100_000


def load_settings() -> Settings:
    mode = os.environ.get("CG_TRIAGE_MODE", "dry_run").strip().lower()
    if mode not in {"dry_run", "ollama"}:
        mode = "dry_run"
    return Settings(
        app_name=os.environ.get("CG_APP_NAME", TOOL_NAME),
        app_version=os.environ.get("CG_APP_VERSION", TOOL_VERSION),
        triage_mode=mode,
        ollama_url=os.environ.get("CG_OLLAMA_URL", "http://127.0.0.1:11434"),
        ollama_model=os.environ.get("CG_OLLAMA_MODEL", "llama3.2")[:200],
        docs_enabled=_env_bool("CG_DOCS_ENABLED", True),
        max_body_bytes=_env_int("CG_MAX_BODY_BYTES", 1_100_000),
    )


settings = load_settings()