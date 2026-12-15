from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query
from pydantic import BaseModel
from sqlalchemy import text

from ..deps import SessionDep, WorkspaceDep
from ..inventory import Provider, Tag
from ..inventory.store import (
    DEFAULT_GRANT_LIMIT,
    MAX_GRANT_LIMIT,
    MAX_GRANT_OFFSET,
    GrantPage,
    list_grants,
    set_tag,
)

router = APIRouter(prefix="/inventory", tags=["inventory"])


class TagIn(BaseModel):
    tag: Tag


class TagOut(TagIn):
    app_id: str


@router.get("")
async def inventory(
    session: SessionDep, workspace: WorkspaceDep,
    provider: Provider | None = None, ai: bool | None = None, flagged: bool | None = None,
    limit: Annotated[int, Query(ge=1, le=MAX_GRANT_LIMIT)] = DEFAULT_GRANT_LIMIT,
    offset: Annotated[int, Query(ge=0, le=MAX_GRANT_OFFSET)] = 0,
) -> GrantPage:
    return await list_grants(
        session, workspace.id, provider=provider, ai=ai, flagged=flagged,
        limit=limit, offset=offset,
    )


async def _begin_tag_write(session: SessionDep) -> None:
    if session.get_bind().dialect.name == "sqlite":
        # Authentication reads use this session before the tag write.
        await session.execute(text("BEGIN IMMEDIATE"))


@router.put("/tags/{app_id}", dependencies=[Depends(_begin_tag_write)])
async def update_tag(
    app_id: Annotated[str, Path(min_length=1, max_length=255)],
    body: TagIn, session: SessionDep, workspace: WorkspaceDep,
) -> TagOut:
    await set_tag(session, workspace.id, app_id, body.tag)
    return TagOut(app_id=app_id, tag=body.tag)
