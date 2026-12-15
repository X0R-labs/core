import csv
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from time import time
from urllib.parse import quote

import httpx

from . import Grant, InventoryError
from .http import OAuthReader, records, required_text

DIRECTORY = "https://admin.googleapis.com/admin/directory/v1"
TOKEN_URL = "https://oauth2.googleapis.com/token"
SCOPES = (
    "https://www.googleapis.com/auth/admin.directory.user.readonly",
    "https://www.googleapis.com/auth/admin.directory.user.security",
)


def service_account_assertion(path: Path, admin: str) -> bytes:
    try:
        from google.auth import crypt, jwt
        from google.auth.exceptions import GoogleAuthError
    except ImportError:
        raise InventoryError("Install x0r-core[inventory] to scan Google Workspace") from None
    try:
        info = json.loads(path.read_text(encoding="utf-8"))
        signer = crypt.RSASigner.from_service_account_info(info)
        now = int(time())
        return jwt.encode(signer, {
            "iss": info["client_email"], "sub": admin, "aud": TOKEN_URL,
            "scope": " ".join(SCOPES), "iat": now, "exp": now + 3600,
        })
    except (OSError, ValueError, TypeError, KeyError, AttributeError, GoogleAuthError):
        raise InventoryError("Could not sign a JWT using X0R_GOOGLE_SA_FILE") from None


class GoogleProvider:
    def __init__(
        self, client: httpx.Client, service_account_file: Path, admin: str,
        sign: Callable[[Path, str], bytes] = service_account_assertion,
    ):
        self.reader = OAuthReader(client, TOKEN_URL, lambda: {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": sign(service_account_file, admin).decode("ascii"),
        }, "Google")

    def grants(self) -> Iterator[Grant]:
        params = {
            "customer": "my_customer", "maxResults": "500",
            "fields": "kind,nextPageToken,users(id,primaryEmail)",
        }
        seen = set()
        while True:
            data = self.reader.get(f"{DIRECTORY}/users", "Directory users.list", params=params)
            for row in _collection(data, "users", "admin#directory#users"):
                yield from self._tokens(
                    required_text(row, "id"), required_text(row, "primaryEmail"),
                )
            page = data.get("nextPageToken")
            if page is None:
                return
            if not isinstance(page, str) or not page or page in seen:
                raise InventoryError("Google Directory users.list: invalid next page token")
            seen.add(page)
            params["pageToken"] = page

    def _tokens(self, user_id: str, email: str) -> Iterator[Grant]:
        tokens = self.reader.get(
            f"{DIRECTORY}/users/{quote(user_id, safe='')}/tokens", "Directory tokens.list",
        )
        for token in _collection(tokens, "items", "admin#directory#tokenList"):
            client_id = required_text(token, "clientId")
            scopes = token.get("scopes")
            if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
                raise InventoryError("Google Directory tokens.list: invalid scopes")
            yield Grant(
                key=f"delegated:{user_id}:{client_id}", kind="delegated", coverage="user",
                app_id=client_id, app_name=token.get("displayText") or client_id,
                user=email, scopes=scopes, native_app=token.get("nativeApp"),
                anonymous=token.get("anonymous"),
            )


def _collection(data: dict, field: str, kind: str) -> list[dict]:
    if field not in data and data.get("kind") == kind:
        return []
    return records(data, field)


def domain_wide_grants(path: Path) -> Iterator[Grant]:
    try:
        with path.open(encoding="utf-8-sig", newline="") as file:
            rows = csv.DictReader(file, strict=True)
            headers = {
                header.strip().casefold().replace(" ", "_"): header
                for header in rows.fieldnames or []
            }
            client_col = headers.get("client_id")
            scope_col = headers.get("oauth_scopes") or headers.get("scopes")
            name_col = headers.get("app_name") or headers.get("name")
            if not client_col or not scope_col:
                raise InventoryError("Google delegation CSV requires client_id and scopes columns")
            seen = set()
            for row in rows:
                client_id = (row[client_col] or "").strip()
                scopes = (row[scope_col] or "").replace(",", " ").split()
                if (
                    None in row or not client_id or client_id in seen or not scopes
                    or not all(scope.startswith("https://") for scope in scopes)
                ):
                    raise InventoryError(f"Invalid Google delegation CSV row {rows.line_num}")
                seen.add(client_id)
                app_name = (row.get(name_col) or "").strip() if name_col else ""
                yield Grant(
                    key=f"domain_wide:{client_id}", app_id=client_id,
                    app_name=app_name or client_id, kind="domain_wide", coverage="tenant",
                    scopes=scopes,
                )
    except (OSError, UnicodeError, csv.Error):
        raise InventoryError("Could not read the Google delegation CSV") from None
