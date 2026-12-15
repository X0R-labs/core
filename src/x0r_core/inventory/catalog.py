import re
import tomllib
from functools import lru_cache
from importlib.resources import files
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..models import InventoryGrant

_ROLE_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)


@lru_cache
def _catalog() -> dict:
    return tomllib.loads(files(__package__).joinpath("catalog.toml").read_text(encoding="utf-8"))


def _matches(rule: dict, provider: str, scopes: set[str]) -> bool:
    exact = {scope.casefold() for scope in rule.get(provider, [])}
    prefixes = tuple(prefix.casefold() for prefix in rule.get(f"{provider}_prefixes", []))
    return bool(exact & scopes or any(scope.startswith(prefixes) for scope in scopes))


def classify(grant: "InventoryGrant", tag: str | None) -> tuple[bool, list[dict[str, str]]]:
    catalog = _catalog()
    publisher = (grant.verified_publisher or grant.publisher or "").strip().casefold()
    is_ai = tag == "ai" or any(
        grant.app_id.casefold() in vendor.get(f"{grant.provider}_ids", [])
        or publisher in {name.casefold() for name in vendor.get("publishers", [])}
        for vendor in catalog["vendors"]
    )
    rules = catalog["flags"]
    scopes = {scope.casefold() for scope in grant.scopes}
    flags = [
        flag for flag in ("broad_mail", "broad_files", "directory_admin")
        if _matches(rules[flag], grant.provider, scopes)
    ]
    if grant.coverage == "tenant":
        flags.append("tenant_wide")
    if grant.kind == "application":
        if any(flag in flags for flag in ("broad_mail", "broad_files", "directory_admin")) or (
            _matches(rules["app_only_sensitive"], grant.provider, scopes)
        ):
            flags.append("app_only_sensitive")
        if any(_ROLE_ID.fullmatch(scope) for scope in scopes):
            flags.append("unresolved_permission")
    if tag == "blocked":
        flags.append("blocked")
    return is_ai, [{"code": flag, "reason": rules[flag]["reason"]} for flag in flags]
