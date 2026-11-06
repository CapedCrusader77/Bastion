"""Schemas for the AI chat sidebar endpoint."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ChatTurn(BaseModel):
    """One retained conversation turn sent back with the next message."""

    model_config = ConfigDict(extra="ignore")

    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=4000)


class ChatRequest(BaseModel):
    """Ask the assistant something; optional scan context grounds the answer."""

    model_config = ConfigDict(extra="ignore")

    message: str = Field(min_length=1, max_length=4000, description="The user's question")
    history: list[ChatTurn] = Field(
        default_factory=list,
        max_length=12,
        description="Recent turns for continuity (oldest first, capped server-side)",
    )
    scan_id: int | None = Field(
        default=None,
        description="When set, the scan's findings are provided to the model as context",
    )


class ChatResponse(BaseModel):
    """The assistant's reply. Nothing is stored server-side."""

    reply: str
    model: str
    scan_id: int | None = None
