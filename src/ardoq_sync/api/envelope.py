"""Success envelopes: {"data", "meta", "pagination"}. Errors use problems.py instead."""

from typing import Any, Dict, Optional

from pydantic import BaseModel, ConfigDict
from starlette.requests import Request

from ardoq_sync.api.problems import request_id_of
from ardoq_sync.api.settings import API_VERSION


class Meta(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: Optional[str] = None
    api_version: str = API_VERSION


class CursorPagination(BaseModel):
    model_config = ConfigDict(extra="forbid")

    limit: int
    has_more: bool
    next_cursor: Optional[str] = None


class OffsetPagination(BaseModel):
    model_config = ConfigDict(extra="forbid")

    limit: int
    offset: int
    total: int


def meta_for(request: Request) -> Meta:
    return Meta(request_id=request_id_of(request.scope))


def envelope(request: Request, data: Any) -> Dict[str, Any]:
    return {"data": data, "meta": meta_for(request).model_dump()}
