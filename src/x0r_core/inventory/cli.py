import asyncio
import json
import os
import re
from pathlib import Path
from typing import Annotated

import httpx
import typer

from ..db import dispose_db, get_session_factory, init_db
from . import InventoryError, Provider, Tag
from .store import collect, list_grants, scan_inventory, set_tag, workspace_id

app = typer.Typer(help="Inventory Google Workspace and Microsoft 365 access.", no_args_is_help=True)
WorkspaceOption = Annotated[
    str | None, typer.Option("--workspace", envvar="X0R_INVENTORY_WORKSPACE"),
]
_TERMINAL_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


async def _run(requested: str | None, action) -> None:
    try:
        await init_db()
        async with get_session_factory()() as session:
            workspace = await workspace_id(session, requested)
        await action(workspace)
    finally:
        await dispose_db()


def _command(requested: str | None, action) -> None:
    try:
        asyncio.run(_run(requested, action))
    except InventoryError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from None


@app.command("scan")
def scan(
    provider: Annotated[Provider, typer.Option("--provider")],
    workspace: WorkspaceOption = None,
    dwd_csv: Annotated[Path | None, typer.Option("--dwd-csv")] = None,
) -> None:
    """Fetch a new provider snapshot."""
    if provider == "microsoft" and dwd_csv is not None:
        raise typer.BadParameter("--dwd-csv is for Google Workspace")
    if provider == "google" and dwd_csv is None:
        value = os.environ.get("X0R_GOOGLE_DWD_CSV")
        dwd_csv = Path(value) if value else None

    async def action(workspace_id: str) -> None:
        with httpx.Client(timeout=20.0) as client:
            result = await scan_inventory(
                workspace_id, provider, lambda: collect(client, provider, dwd_csv),
                replace_dwd=dwd_csv is not None,
            )
        if result.status == "failed":
            raise InventoryError(f"Scan {result.id} failed. {result.error}")
        typer.echo(f"Scan {result.id} {result.status}.")

    _command(workspace, action)


@app.command("list")
def list_inventory(
    workspace: WorkspaceOption = None,
    ai_only: bool = typer.Option(False, "--ai-only"),
    flagged: bool = typer.Option(False, "--flagged"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Show current grants for a workspace."""
    async def action(workspace_id: str) -> None:
        grants = []
        offset: int | None = 0
        async with get_session_factory()() as session:
            while offset is not None:
                page = await list_grants(
                    session, workspace_id, ai=True if ai_only else None,
                    flagged=True if flagged else None, offset=offset,
                )
                grants.extend(page.grants)
                offset = page.next_offset
        if as_json:
            typer.echo(json.dumps([grant.model_dump(mode="json") for grant in grants], indent=2))
            return
        if not grants:
            typer.echo("No grants found.")
            return
        typer.echo(
            "PROVIDER\tAPP ID\tAPP\tPUBLISHER\tKIND\tCOVERAGE\tRESOURCE\tSCOPES\tAI\tTAG\tFLAGS"
        )
        for grant in grants:
            flags = ", ".join(flag["code"] for flag in grant.flags) or "-"
            fields = (
                grant.provider, grant.app_id, grant.app_name, grant.publisher or "-",
                grant.kind, grant.user or grant.coverage,
                grant.resource or grant.resource_id or "-", " ".join(grant.scopes) or "-",
                "ai" if grant.is_ai else "-", grant.tag or "-", flags,
            )
            typer.echo("\t".join(_TERMINAL_CONTROLS.sub("", field) for field in fields))

    _command(workspace, action)


@app.command("tag")
def tag(
    app_id: str,
    label: Tag,
    workspace: WorkspaceOption = None,
) -> None:
    """Set a workspace tag for an app."""
    if not app_id.strip() or len(app_id) > 255:
        raise typer.BadParameter("APP_ID must be 1 to 255 characters")

    async def action(workspace_id: str) -> None:
        async with get_session_factory()() as session:
            await set_tag(session, workspace_id, app_id, label)
        typer.echo(f"Tagged {app_id} as {label}.")

    _command(workspace, action)
