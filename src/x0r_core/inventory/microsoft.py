from collections.abc import Iterator
from urllib.parse import quote

import httpx

from . import Grant, InventoryError
from .http import OAuthReader, records, required_text

GRAPH = "https://graph.microsoft.com/v1.0"
DEFAULT_ROLE = "00000000-0000-0000-0000-000000000000"


class MicrosoftProvider:
    def __init__(self, client: httpx.Client, tenant_id: str, client_id: str, client_secret: str):
        token_url = (
            f"https://login.microsoftonline.com/{quote(tenant_id, safe='')}/oauth2/v2.0/token"
        )
        self.reader = OAuthReader(client, token_url, lambda: {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": "https://graph.microsoft.com/.default",
        }, "Microsoft")

    def _pages(self, path: str, **params: str) -> Iterator[dict]:
        url = f"{GRAPH}/{path}"
        seen = set()
        while True:
            data = self.reader.get(
                url, f"Graph {path}", params=params or None,
            )
            yield from records(data, "value")
            next_link = data.get("@odata.nextLink")
            if next_link is None:
                return
            if (
                not isinstance(next_link, str)
                or not next_link.startswith(f"{GRAPH}/")
                or next_link in seen
            ):
                raise InventoryError(f"Microsoft Graph {path}: invalid next page link")
            seen.add(next_link)
            url, params = next_link, {}

    def grants(self) -> Iterator[Grant]:
        principals = {
            required_text(row, "id"): row
            for row in self._pages(
                "servicePrincipals",
                **{"$select": "id,appId,displayName,publisherName,verifiedPublisher,appRoles"},
            )
        }
        roles = {
            (principal_id, required_text(role, "id")): role.get("value")
            for principal_id, principal in principals.items()
            if "appRoles" in principal
            for role in records(principal, "appRoles")
        }
        users: dict[str, str] = {}
        for row in self._pages("oauth2PermissionGrants"):
            consent = required_text(row, "consentType")
            user = None
            if consent == "Principal":
                user_id = required_text(row, "principalId")
                if user_id not in users:
                    profile = self.reader.get(
                        f"{GRAPH}/users/{quote(user_id, safe='')}", "Graph users",
                        params={"$select": "userPrincipalName"}, allow_missing=True,
                    )
                    users[user_id] = (
                        required_text(profile, "userPrincipalName") if profile else user_id
                    )
                user = users[user_id]
            elif consent != "AllPrincipals":
                raise InventoryError("Microsoft Graph returned an unknown consentType")
            scope = row.get("scope")
            if not isinstance(scope, str):
                raise InventoryError("Microsoft Graph returned an invalid scope")
            client_id = required_text(row, "clientId")
            resource_id = required_text(row, "resourceId")
            yield Grant(
                key=f"delegated:{required_text(row, 'id')}", kind="delegated",
                coverage="tenant" if consent == "AllPrincipals" else "user",
                user=user, scopes=scope.split(),
                **_identity(principals.get(client_id, {}), client_id),
                **_resource(principals.get(resource_id, {}), resource_id),
            )

        for client_id, principal in principals.items():
            path = f"servicePrincipals/{quote(client_id, safe='')}/appRoleAssignments"
            for row in self._pages(path):
                resource_id = required_text(row, "resourceId")
                role_id = required_text(row, "appRoleId")
                permission = roles.get((resource_id, role_id)) or role_id
                if role_id == DEFAULT_ROLE:
                    permission = "Default access"
                yield Grant(
                    key=f"application:{required_text(row, 'id')}", kind="application",
                    coverage="tenant", scopes=[permission],
                    **_identity(principal, client_id),
                    **_resource(principals.get(resource_id, {}), resource_id),
                )


def _identity(principal: dict, object_id: str) -> dict:
    app_id = principal.get("appId") or object_id
    verified = principal.get("verifiedPublisher") or {}
    return {
        "app_id": app_id,
        "app_name": principal.get("displayName") or app_id,
        "publisher": principal.get("publisherName") or verified.get("displayName"),
        "verified_publisher": verified.get("displayName"),
    }


def _resource(principal: dict, object_id: str) -> dict:
    return {
        "resource": principal.get("displayName"),
        "resource_id": principal.get("appId") or object_id,
    }
