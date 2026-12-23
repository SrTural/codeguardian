"""Pydantic v2 models for optional local LLM triage (dry-run or Ollama)."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from schemas.finding import Finding

TRIAGE_CONTEXT_MAX_CHARS = 2000


class TriageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding: Finding
    code: str = Field(default="", max_length=TRIAGE_CONTEXT_MAX_CHARS)
    question: str | None = Field(default=None, max_length=500)

    @field_validator("finding")
    @classmethod
    def _validate_finding(cls, v: Finding) -> Finding:
        if len(v.rule_id) > 64:
            raise ValueError("finding.rule_id exceeds 64 characters")
        return v

    @field_validator("code")
    @classmethod
    def _validate_code(cls, v: str) -> str:
        if "\x00" in v:
            raise ValueError("code context must not contain null bytes")
        return v

    @field_validator("question")
    @classmethod
    def _validate_question(cls, v: str | None) -> str | None:
        if v is not None and "\x00" in v:
            raise ValueError("question must not contain null bytes")
        return v


class TriageResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str = Field(..., min_length=1, max_length=64)
    mode: Literal["dry_run", "ollama"]
    explanation: str = Field(default="", max_length=4000)
    patch_draft: str | None = Field(default=None, max_length=4000)
    model: str | None = Field(default=None, max_length=200)
    error: str | None = Field(default=None, max_length=500)