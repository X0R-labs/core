from typing import Annotated

from fastapi import APIRouter, Path
from pydantic import BaseModel

from ..deps import SessionDep, WorkspaceDep
from ..inventory import Provider, Tag
from ..inventory.store import GrantOut, list_grants, set_tag

router = APIRouter(prefix="/inventory", tags=["inventory"])


class TagIn(BaseModel):
    tag: Tag


class TagOut(TagIn):
    app_id: str


@router.get("")
async def inventory(
    session: SessionDep, workspace: WorkspaceDep,
    provider: Provider | None = None, ai: bool | None = None, flagged: bool | None = None,
) -> list[GrantOut]:
    return await list_grants(session, workspace.id, provider=provider, ai=ai, flagged=flagged)


@router.put("/tags/{app_id}")
async def update_tag(
    app_id: Annotated[str, Path(min_length=1, max_length=255)],
    body: TagIn, session: SessionDep, workspace: WorkspaceDep,
) -> TagOut:
    await set_tag(session, workspace.id, app_id, body.tag)
    return TagOut(app_id=app_id, tag=body.tag)
