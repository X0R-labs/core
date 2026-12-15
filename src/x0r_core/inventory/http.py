from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from time import monotonic, sleep

import httpx

from . import InventoryError

MAX_RETRY_DELAY = 10


def retry_delay(value: str | None, fallback: int) -> float:
    if value:
        try:
            if value.isascii() and value.isdecimal():
                return float(value)
            when = parsedate_to_datetime(value)
            return max(0, (when - datetime.now(UTC)).total_seconds())
        except (ValueError, TypeError, OverflowError):
            pass
    return fallback


def _throttled(response: httpx.Response) -> bool:
    if response.status_code == 429:
        return True
    if response.status_code != 403 or response.request.url.host != "admin.googleapis.com":
        return False
    try:
        errors = response.json()["error"]["errors"]
        return any(
            error["reason"] in ("userRateLimitExceeded", "quotaExceeded") for error in errors
        )
    except (ValueError, KeyError, TypeError):
        return False


def request_json(
    client: httpx.Client, method: str, url: str, operation: str, *,
    allow_missing: bool = False, **kwargs,
) -> dict:
    for attempt in range(3):
        try:
            response = client.request(method, url, follow_redirects=False, **kwargs)
        except httpx.HTTPError:
            raise InventoryError(f"{operation}: network request failed") from None
        if not _throttled(response):
            break
        delay = retry_delay(response.headers.get("Retry-After"), 2**attempt)
        if attempt == 2 or delay > MAX_RETRY_DELAY:
            raise InventoryError(
                f"{operation}: HTTP {response.status_code} rate limit, retry the scan later"
            )
        sleep(delay)
    if allow_missing and response.status_code == 404:
        return {}
    if not response.is_success:
        # Response bodies and request URLs can contain credentials or personal data.
        hint = ""
        if response.status_code in (401, 403):
            hint = " (check credentials and admin consent)"
        raise InventoryError(f"{operation}: HTTP {response.status_code}{hint}")
    try:
        data = response.json()
    except ValueError:
        raise InventoryError(f"{operation}: invalid JSON response") from None
    if not isinstance(data, dict):
        raise InventoryError(f"{operation}: expected a JSON object")
    return data


def required_text(data: dict, field: str) -> str:
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        raise InventoryError(f"Provider response is missing a valid {field}")
    return value


def records(data: dict, field: str) -> list[dict]:
    value = data.get(field)
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        raise InventoryError(f"Provider response is missing a valid {field} list")
    return value


class OAuthReader:
    def __init__(
        self, client: httpx.Client, token_url: str, form: Callable[[], dict[str, str]],
        provider: str,
    ):
        self.client = client
        self.token_url = token_url
        self.form = form
        self.provider = provider
        self.token = ""
        self.expires = 0.0

    def get(self, url: str, operation: str, **kwargs) -> dict:
        if not self.token or monotonic() >= self.expires:
            data = request_json(
                self.client, "POST", self.token_url, f"{self.provider} token exchange",
                data=self.form(),
            )
            self.token = required_text(data, "access_token")
            lifetime = data.get("expires_in", 3600)
            if not isinstance(lifetime, int) or lifetime <= 0:
                raise InventoryError(f"{self.provider} token exchange: invalid expires_in")
            self.expires = monotonic() + max(1, lifetime - 60)
        return request_json(
            self.client, "GET", url, f"{self.provider} {operation}",
            headers={"Authorization": f"Bearer {self.token}"}, **kwargs,
        )
