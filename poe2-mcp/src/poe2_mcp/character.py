"""Read a PoE2 character's gear, gems and passives via the official OAuth API.

Endpoints (https://www.pathofexile.com/developer/docs/reference, Account Characters):
  GET /character/poe2          list the account's characters (scope account:characters)
  GET /character/poe2/{name}   one character: equipment, skills, passives.hashes
Base URL: https://api.pathofexile.com
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import quote

import httpx

from . import auth

API_BASE = "https://api.pathofexile.com"
REALM = "poe2"
MIN_INTERVAL = 1.0


class CharacterError(RuntimeError):
    pass


class CharacterClient:
    def __init__(self, http: httpx.Client | None = None) -> None:
        self._http = http or httpx.Client(base_url=API_BASE, timeout=30.0)
        self._last = 0.0

    def _get(self, path: str) -> Any:
        for attempt in range(3):
            wait = MIN_INTERVAL - (time.monotonic() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()
            resp = self._http.get(
                path,
                headers={"Authorization": f"Bearer {auth.access_token()}", "User-Agent": auth.user_agent()},
            )
            if resp.status_code == 429 and attempt < 2:
                time.sleep(min(float(resp.headers.get("Retry-After", "10")), 60))
                continue
            if resp.status_code == 401:
                # Token rejected: refresh once and retry.
                auth.refresh_token()
                continue
            if resp.status_code >= 400:
                raise CharacterError(f"{path} returned HTTP {resp.status_code}: {resp.text[:300]}")
            return resp.json()
        raise CharacterError(f"{path} still failing after retries (rate limit or auth)")

    def list_characters(self) -> list[dict[str, Any]]:
        data = self._get(f"/character/{REALM}")
        return data.get("characters", [])

    def get_character(self, name: str) -> dict[str, Any] | None:
        data = self._get(f"/character/{REALM}/{quote(name)}")
        return data.get("character")


def summarize_item(item: dict[str, Any]) -> dict[str, Any]:
    """Keep the fields a gear review needs; drop layout and render data."""
    gems = [
        {"name": g.get("typeLine") or g.get("baseType"), "level": _prop(g, "Level")}
        for g in item.get("socketedItems", []) or []
    ]
    return {
        "slot": item.get("inventoryId"),
        "name": item.get("name") or "",
        "base": item.get("typeLine"),
        "ilvl": item.get("ilvl"),
        "rarity": {0: "normal", 1: "magic", 2: "rare", 3: "unique"}.get(item.get("frameType"), item.get("frameType")),
        "implicit_mods": item.get("implicitMods", []),
        "explicit_mods": item.get("explicitMods", []),
        "crafted_mods": item.get("craftedMods", []),
        "socketed": gems,
        "corrupted": item.get("corrupted", False),
    }


def _prop(obj: dict[str, Any], key: str) -> Any:
    for prop in obj.get("properties", []) or []:
        if prop.get("name") == key:
            values = prop.get("values") or []
            return values[0][0] if values and values[0] else None
    return None


def summarize_character(char: dict[str, Any]) -> dict[str, Any]:
    passives = char.get("passives") or {}
    skills = char.get("skills") or []
    return {
        "name": char.get("name"),
        "class": char.get("class"),
        "level": char.get("level"),
        "league": char.get("league"),
        "equipment": [summarize_item(i) for i in char.get("equipment", []) or []],
        "jewels": [summarize_item(i) for i in char.get("jewels", []) or []],
        "skills": [
            {
                "name": s.get("typeLine") or s.get("name"),
                "socketed_support_gems": [g.get("typeLine") for g in s.get("socketedItems", []) or []],
            }
            for s in skills
        ],
        "passive_nodes_allocated": len(passives.get("hashes", []) or []),
        "passive_hashes": passives.get("hashes", []),
        "specialisations": passives.get("specialisations", {}),
    }
