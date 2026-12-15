import asyncio
import json
import sqlite3
from dataclasses import replace
from pathlib import Path
from threading import Event
from urllib.parse import parse_qs

import httpx
import pytest
from typer.testing import CliRunner

from x0r_core.cli import app as cli
from x0r_core.db import get_engine, get_session_factory
from x0r_core.inventory import Grant, InventoryError
from x0r_core.inventory import http as inventory_http
from x0r_core.inventory.google import DIRECTORY, GoogleProvider, domain_wide_grants
from x0r_core.inventory.microsoft import GRAPH, MicrosoftProvider
from x0r_core.inventory.store import collect, list_grants, scan_inventory
from x0r_core.main import app

CLAUDE_ID = "08ad6f98-a4f8-4635-bb8d-f1a3044760f0"
NOTION_ID = "69206789846-avkmfeq0epeducrkoutjo361r8p5h103.apps.googleusercontent.com"
GRAPH_ID = "00000003-0000-0000-c000-000000000000"
ROLE_ID = "89fe6a52-be36-487e-b7d8-d061c450a026"
SECRET = "scan-credential-secret"
BEARER = "scan-credential-bearer"


def microsoft_transport(*, fail=False, next_link=None):
    requests = []

    def handler(request):
        requests.append(request)
        if request.url.host == "login.microsoftonline.com":
            assert request.url.path == "/tenant/oauth2/v2.0/token"
            assert request.method == "POST"
            assert parse_qs(request.content.decode()) == {
                "client_id": ["scanner"], "client_secret": [SECRET],
                "grant_type": ["client_credentials"], "scope": ["https://graph.microsoft.com/.default"],
            }
            return httpx.Response(200, json={"access_token": BEARER, "expires_in": 3600})
        assert request.method == "GET"
        assert request.headers["Authorization"] == f"Bearer {BEARER}"
        path = request.url.path.removeprefix("/v1.0/")
        if path == "servicePrincipals":
            if request.url.params.get("$skiptoken") == "two":
                return httpx.Response(200, json={"value": [{
                    "id": "graph-object", "appId": GRAPH_ID, "displayName": "Microsoft Graph",
                    "appRoles": [{"id": ROLE_ID, "value": "Mail.ReadWrite"}],
                }]})
            return httpx.Response(200, json={
                "@odata.nextLink": next_link or f"{GRAPH}/servicePrincipals?$skiptoken=two",
                "value": [{
                    "id": "client-object", "appId": CLAUDE_ID, "displayName": "M365 MCP Client",
                    "publisherName": "Anthropic PBC",
                    "verifiedPublisher": {
                        "displayName": "Anthropic", "verifiedPublisherId": "1234",
                    },
                    "appRoles": [],
                }, {"id": "unknown-object", "appId": "unknown", "displayName": "Unlisted"}],
            })
        if path == "oauth2PermissionGrants":
            if request.url.params.get("$skiptoken") == "two":
                return httpx.Response(200, json={"value": [{
                    "id": "grant-user", "clientId": "unknown-object", "resourceId": "graph-object",
                    "consentType": "Principal", "principalId": "user-object", "scope": "Files.Read",
                }]})
            return httpx.Response(200, json={
                "@odata.nextLink": f"{GRAPH}/oauth2PermissionGrants?$skiptoken=two",
                "value": [{
                    "id": "grant-tenant", "clientId": "client-object", "resourceId": "graph-object",
                    "consentType": "AllPrincipals", "principalId": None, "scope": "User.Read.All",
                }],
            })
        if path == "users/user-object":
            return httpx.Response(200, json={"userPrincipalName": "ada@example.test"})
        if path == "servicePrincipals/client-object/appRoleAssignments":
            if request.url.params.get("$skiptoken") == "next":
                if fail:
                    return httpx.Response(403, json={"error": {"message": f"{SECRET} {BEARER}"}})
                return httpx.Response(200, json={"value": []})
            return httpx.Response(200, json={
                "@odata.nextLink": f"{GRAPH}/{path}?$skiptoken=next",
                "value": [{"id": "assignment", "resourceId": "graph-object", "appRoleId": ROLE_ID}],
            })
        assert path in (
            "servicePrincipals/graph-object/appRoleAssignments",
            "servicePrincipals/unknown-object/appRoleAssignments",
        ), path
        return httpx.Response(200, json={"value": []})

    return httpx.MockTransport(handler), requests


def test_microsoft_paged_grants_and_roles():
    transport, requests = microsoft_transport()
    with httpx.Client(transport=transport) as client:
        tenant, user, role = MicrosoftProvider(client, "tenant", "scanner", SECRET).grants()
    assert (tenant.app_id, tenant.publisher, tenant.verified_publisher) == (
        CLAUDE_ID, "Anthropic PBC", "Anthropic",
    )
    assert (tenant.kind, tenant.coverage, tenant.user, tenant.scopes) == (
        "delegated", "tenant", None, ["User.Read.All"],
    )
    assert (user.kind, user.coverage, user.user, user.scopes) == (
        "delegated", "user", "ada@example.test", ["Files.Read"],
    )
    assert (role.kind, role.coverage, role.resource, role.resource_id, role.scopes) == (
        "application", "tenant", "Microsoft Graph", GRAPH_ID, ["Mail.ReadWrite"],
    )
    assert len([request for request in requests if request.url.params.get("$skiptoken")]) == 3


def test_microsoft_does_not_follow_foreign_next_link():
    transport, requests = microsoft_transport(next_link="https://other.example/v1.0/servicePrincipals")
    with (
        httpx.Client(transport=transport) as client,
        pytest.raises(InventoryError, match="next page"),
    ):
        list(MicrosoftProvider(client, "tenant", "scanner", SECRET).grants())
    assert len(requests) == 2


async def test_google_paged_users_tokens_and_rate_limit(monkeypatch, workspace_factory):
    workspace, _ = await workspace_factory()
    delays = []
    monkeypatch.setattr(inventory_http, "sleep", delays.append)
    retries = 0

    def handler(request):
        nonlocal retries
        if request.url.host == "oauth2.googleapis.com":
            assert request.url.path == "/token"
            assert request.method == "POST"
            assert parse_qs(request.content.decode()) == {
                "grant_type": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
                "assertion": ["signed-fake-assertion"],
            }
            return httpx.Response(200, json={"access_token": BEARER})
        assert request.method == "GET"
        assert request.headers["Authorization"] == f"Bearer {BEARER}"
        endpoint = request.url.path.removeprefix(DIRECTORY.removeprefix("https://admin.googleapis.com"))
        if endpoint == "/users":
            assert request.url.params["customer"] == "my_customer"
            if request.url.params.get("pageToken") == "next":
                return httpx.Response(200, json={"users": [{
                    "id": "user-2", "primaryEmail": "bea@example.test",
                }]})
            return httpx.Response(200, json={
                "users": [{"id": "user-1", "primaryEmail": "ada@example.test"}],
                "nextPageToken": "next",
            })
        if endpoint == "/users/user-1/tokens":
            retries += 1
            if retries == 1:
                return httpx.Response(429, headers={"Retry-After": "3"})
            return httpx.Response(200, json={"items": [{
                "clientId": NOTION_ID,
                "displayText": "Notion for Drive",
                "scopes": ["https://www.googleapis.com/auth/drive.readonly"],
                "nativeApp": True, "anonymous": False,
            }]})
        assert endpoint == "/users/user-2/tokens"
        return httpx.Response(200, json={"kind": "admin#directory#tokenList"})

    def signer(path, admin):
        assert path == Path("key.json")
        assert admin == "admin@example.test"
        return b"signed-fake-assertion"

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        google = GoogleProvider(client, Path("key.json"), "admin@example.test", sign=signer)
        scan = await scan_inventory(workspace, "google", lambda: list(google.grants()))
    assert scan.status == "success"
    async with get_session_factory()() as session:
        grant, = await list_grants(session, workspace, ai=True, flagged=True)
    assert grant.user == "ada@example.test"
    assert grant.app_name == "Notion for Drive"
    assert grant.scopes == ["https://www.googleapis.com/auth/drive.readonly"]
    assert grant.coverage == "user"
    assert grant.native_app is True and grant.anonymous is False
    assert delays == [3]
    with sqlite3.connect(get_engine().url.database) as connection:
        dump = "\n".join(connection.iterdump())
    assert "signed-fake-assertion" not in dump and BEARER not in dump


def test_rate_limit_does_not_retry_before_long_retry_after(monkeypatch):
    delays = []
    monkeypatch.setattr(inventory_http, "sleep", delays.append)
    transport = httpx.MockTransport(
        lambda request: httpx.Response(429, headers={"Retry-After": "60"}),
    )
    with (
        httpx.Client(transport=transport) as client,
        pytest.raises(InventoryError, match="HTTP 429"),
    ):
        list(MicrosoftProvider(client, "tenant", "scanner", SECRET).grants())
    assert delays == []


def flags(grant):
    return {flag["code"] for flag in grant["flags"] if flag["reason"]}


async def test_snapshot_api_tags_and_failed_scan(workspace_factory, monkeypatch):
    workspace, key = await workspace_factory()
    other, other_key = await workspace_factory()
    config = {"TENANT_ID": "tenant", "CLIENT_ID": "scanner", "CLIENT_SECRET": SECRET}
    for field, value in config.items():
        monkeypatch.setenv(f"X0R_M365_{field}", value)

    async def run_scan(fail=False):
        transport, _ = microsoft_transport(fail=fail)
        with httpx.Client(transport=transport) as client:
            return await scan_inventory(workspace, "microsoft", lambda: collect(
                client, "microsoft", None,
            ))

    successful = await run_scan()
    assert successful.status == "success" and successful.finished_at
    failed = await run_scan(fail=True)
    assert failed.status == "failed" and failed.finished_at
    assert failed.error == (
        "Microsoft Graph servicePrincipals/client-object/appRoleAssignments: "
        "HTTP 403 (check credentials and admin consent)"
    )
    with sqlite3.connect(get_engine().url.database) as connection:
        dump = "\n".join(connection.iterdump())
    assert SECRET not in dump and BEARER not in dump

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        url = "/v1/inventory"
        assert (await client.get(url)).status_code == 401
        headers = {"X-API-Key": key}
        other_headers = {"X-API-Key": other_key}
        grants = (await client.get(url, headers=headers)).json()
        assert len(grants) == 3
        assert all(grant["workspace_id"] == workspace for grant in grants)
        assert all(grant["first_seen"] == grant["last_seen"] for grant in grants)
        assert (await client.get(url, headers=other_headers)).json() == []
        roles = {grant["kind"]: grant for grant in grants if grant["app_id"] == CLAUDE_ID}
        assert flags(roles["application"]) == {"broad_mail", "app_only_sensitive", "tenant_wide"}
        assert flags(roles["delegated"]) == {"directory_admin", "tenant_wide"}
        unknown = next(grant for grant in grants if grant["app_id"] == "unknown")
        assert unknown["is_ai"] is False
        assert flags(unknown) == {"broad_files"}
        assert len((await client.get(
            url, params={"provider": "microsoft", "ai": True, "flagged": True}, headers=headers,
        )).json()) == 2
        assert (await client.get(url, params={"provider": "google"}, headers=headers)).json() == []

        path = f"{url}/tags/unknown"
        response = await client.put(path, headers=other_headers, json={"tag": "blocked"})
        assert response.json() == {"app_id": "unknown", "tag": "blocked"}
        assert (await client.get(url, headers=headers)).json() == grants
        for tag in ("ai", "approved", "blocked"):
            assert (await client.put(path, headers=headers, json={"tag": tag})).status_code == 200
            unknown = next(grant for grant in (await client.get(url, headers=headers)).json()
                           if grant["app_id"] == "unknown")
            assert unknown["tag"] == tag
            assert unknown["is_ai"] is (tag == "ai")
            assert flags(unknown) == {"broad_files"} | ({"blocked"} if tag == "blocked" else set())
        assert (await client.put(path, headers=headers, json={"tag": "other"})).status_code == 422

    repeat = await run_scan()
    assert repeat.status == "success"
    async with get_session_factory()() as session:
        saved = await list_grants(session, workspace)
        assert [row.first_seen.isoformat() for row in saved] == [
            grant["first_seen"].replace("Z", "+00:00") for grant in grants
        ]
        assert all(grant.last_seen > grant.first_seen for grant in saved)
        assert await list_grants(session, other) == []


async def test_google_csv_snapshot_and_cli(workspace_factory, tmp_path):
    workspace, _ = await workspace_factory()
    path = tmp_path / "delegation.csv"
    path.write_text(
        'Client ID,App Name,OAuth Scopes\n123,Batch app,"https://mail.google.com/,'
        'https://www.googleapis.com/auth/admin.directory.user.readonly"\n',
        encoding="utf-8",
    )
    delegated = Grant(
        key="delegated:user:client", app_id="client", app_name="Other", kind="delegated",
        coverage="user", user="a@example.test",
        scopes=["https://www.googleapis.com/auth/drive.file"],
    )
    scan = await scan_inventory(
        workspace, "google", lambda: [delegated, *domain_wide_grants(path)], replace_dwd=True,
    )
    assert scan.status == "success"
    scan = await scan_inventory(workspace, "google", lambda: [replace(delegated, app_name="New")])
    assert scan.status == "success"

    runner = CliRunner()
    result = await asyncio.to_thread(
        runner.invoke, cli, ["inventory", "list", "--workspace", workspace, "--flagged", "--json"],
    )
    assert result.exit_code == 0, result.output
    grant, = json.loads(result.output)
    assert grant["kind"] == "domain_wide" and grant["coverage"] == "tenant"
    assert flags(grant) == {"broad_mail", "directory_admin", "tenant_wide"}
    result = await asyncio.to_thread(
        runner.invoke, cli, ["inventory", "tag", "client", "ai", "--workspace", workspace],
    )
    assert result.exit_code == 0, result.output
    async with get_session_factory()() as session:
        current, = await list_grants(session, workspace, ai=True, flagged=False)
        assert current.app_id == "client" and current.app_name == "New" and current.tag == "ai"

    path.write_text("client_id,scopes\n", encoding="utf-8")
    scan = await scan_inventory(
        workspace, "google", lambda: list(domain_wide_grants(path)), replace_dwd=True,
    )
    assert scan.status == "success"
    async with get_session_factory()() as session:
        assert await list_grants(session, workspace) == []


async def test_an_older_scan_cannot_overwrite_a_newer_snapshot(workspace_factory):
    workspace, _ = await workspace_factory()
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    release = Event()
    grant = Grant(
        key="grant", app_id="client", app_name="Old", kind="delegated", coverage="tenant",
        scopes=["Mail.Read"],
    )

    def older_fetch():
        loop.call_soon_threadsafe(started.set)
        assert release.wait(5)
        return [grant]

    older = asyncio.create_task(scan_inventory(workspace, "microsoft", older_fetch))
    try:
        await asyncio.wait_for(started.wait(), timeout=5)
        newer = await scan_inventory(
            workspace, "microsoft", lambda: [replace(grant, app_name="New")],
        )
        assert newer.status == "success"
    finally:
        release.set()
        previous = await older
    assert previous.status == "superseded"
    async with get_session_factory()() as session:
        current, = await list_grants(session, workspace)
    assert current.app_name == "New"
