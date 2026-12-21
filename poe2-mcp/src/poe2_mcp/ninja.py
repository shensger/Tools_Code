"""poe.ninja economy client (Path of Exile 2).

Uses the economy endpoints poe.ninja documents as its supported public surface:
  GET /poe2/api/economy/leagues
  GET /poe2/api/economy/exchange/current/overview?league={league}&type={type}

poe.ninja blocks clients that make excessive use of these endpoints, so responses
are cached and requests are spaced out.
"""

from __future__ import annotations

import time
from typing import Any

import httpx

BASE_URL = "https://poe.ninja"
USER_AGENT = "poe2-mcp/0.1 (personal MSP tooling; contact: shensger)"
CACHE_TTL = 600  # seconds; the economy data is not real-time
MIN_INTERVAL = 1.0  # seconds between poe.ninja requests

# Exchange overview "type" values for PoE2 currency and item categories.
CURRENCY_TYPES = ("Currency", "Fragment", "Ritual", "Abyss", "Expedition")


class NinjaClient:
    def __init__(self, http: httpx.Client | None = None) -> None:
        self._http = http or httpx.Client(
            base_url=BASE_URL,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            timeout=20.0,
        )
        self._cache: dict[tuple[str, ...], tuple[float, Any]] = {}
        self._last_request = 0.0

    def _get(self, path: str, params: dict[str, str]) -> Any:
        key = (path, *sorted(f"{k}={v}" for k, v in params.items()))
        cached = self._cache.get(key)
        if cached and time.monotonic() - cached[0] < CACHE_TTL:
            return cached[1]

        wait = MIN_INTERVAL - (time.monotonic() - self._last_request)
        if wait > 0:
            time.sleep(wait)
        self._last_request = time.monotonic()

        resp = self._http.get(path, params=params)
        resp.raise_for_status()
        data = resp.json()
        self._cache[key] = (time.monotonic(), data)
        return data

    def leagues(self) -> list[dict[str, Any]]:
        """Active PoE2 economy leagues. The first entry is the current challenge league."""
        return self._get("/poe2/api/economy/leagues", {})

    def exchange_overview(self, league: str, kind: str = "Currency") -> dict[str, Any]:
        """Currency-exchange prices for one category. Lines are keyed by currency id."""
        return self._get(
            "/poe2/api/economy/exchange/current/overview",
            {"league": league, "type": kind},
        )


def summarize_exchange(overview: dict[str, Any], limit: int = 25) -> list[dict[str, Any]]:
    """Flatten an exchange overview into rows sorted by value, highest first.

    `primaryValue` is in Divine Orbs (Divine = 1.0 in the live data). Use
    value_in_exalted() for Exalted-based comparisons.
    """
    names = {item.get("id"): item.get("name") for item in overview.get("items", []) or []}
    lines = overview.get("lines", []) or []
    rows = []
    for line in lines:
        rows.append(
            {
                "id": line.get("id"),
                "name": names.get(line.get("id")) or line.get("id"),
                "value_divine": line.get("primaryValue"),
                "volume_divine": line.get("volumePrimaryValue"),
                "change_7d_pct": (line.get("sparkline") or {}).get("totalChange"),
            }
        )
    rows = [r for r in rows if isinstance(r["value_divine"], (int, float))]
    rows.sort(key=lambda r: r["value_divine"], reverse=True)
    return rows[:limit]


def value_in_exalted(overview: dict[str, Any], currency_id: str) -> float | None:
    """Value of one currency expressed in Exalted Orbs, using the same overview.

    Both values are in Divine Orbs, so their ratio gives Exalted per unit of the
    currency. Returns None when either currency is missing from the overview.
    """
    lines = {line.get("id"): line for line in overview.get("lines", []) or []}
    target = lines.get(currency_id)
    exalted = lines.get("exalted")
    if not target or not exalted:
        return None
    t = target.get("primaryValue")
    e = exalted.get("primaryValue")
    if not isinstance(t, (int, float)) or not isinstance(e, (int, float)) or e == 0:
        return None
    return t / e
