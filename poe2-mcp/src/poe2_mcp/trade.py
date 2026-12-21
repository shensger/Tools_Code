"""Path of Exile 2 official trade site client.

Endpoints (community-documented, not an official public API):
  POST https://www.pathofexile.com/api/trade2/search/poe2/{league}
  GET  https://www.pathofexile.com/api/trade2/fetch/{ids}?query={search_id}
  Browser link: https://www.pathofexile.com/trade2/search/poe2/{league}/{search_id}

The trade site rate-limits aggressively. Requests are spaced out and 429 responses
are honored via the Retry-After header. POESESSID is optional but gives a higher
rate-limit allowance; it is a login cookie, so it only comes from the environment.
"""

from __future__ import annotations

import statistics
import time
from typing import Any
from urllib.parse import quote

import httpx

BASE_URL = "https://www.pathofexile.com"
USER_AGENT = "poe2-mcp/0.1 (personal MSP tooling; contact: shensger)"
MIN_INTERVAL = 2.0  # seconds between trade requests
FETCH_BATCH = 10  # the fetch endpoint takes at most 10 ids per call
BUYOUT_TYPE = "~b/o"  # listing price type for instant buyout (vs "~price" whisper)


class TradeError(RuntimeError):
    pass


def build_query(
    *,
    name: str | None = None,
    item_type: str | None = None,
    stats: list[dict[str, Any]] | None = None,
    filters: dict[str, Any] | None = None,
    online_only: bool = True,
    buyout_only: bool = True,
    sort_ascending: bool = True,
) -> dict[str, Any]:
    """Build a trade2 search body.

    `filters` is passed through as the trade site's `filters` object (for example
    {"type_filters": {...}}). `buyout_only` adds a sale-type filter so only
    instant-buyout listings come back. The exact key for that filter is set in
    BUYOUT_FILTER below and should be checked against a real search.
    """
    query: dict[str, Any] = {"status": {"option": "online" if online_only else "any"}}
    if name:
        query["name"] = name
    if item_type:
        query["type"] = item_type
    if stats:
        query["stats"] = stats
    else:
        query["stats"] = [{"type": "and", "filters": []}]
    merged = dict(filters or {})
    if buyout_only:
        merged.setdefault("trade_filters", {"filters": {}})
        merged["trade_filters"].setdefault("filters", {})
        merged["trade_filters"]["filters"].update(BUYOUT_FILTER)
    if merged:
        query["filters"] = merged
    return {"query": query, "sort": {"price": "asc" if sort_ascending else "desc"}}


# Trade-site filter that keeps only instant-buyout listings. Unverified against the
# live site; adjust if a search with buyout_only=True returns whisper-only listings.
BUYOUT_FILTER: dict[str, Any] = {"sale_type": {"option": "priced"}}


def search_url(league: str, search_id: str) -> str:
    return f"{BASE_URL}/trade2/search/poe2/{quote(league)}/{quote(search_id)}"


class TradeClient:
    def __init__(self, poesessid: str | None = None, http: httpx.Client | None = None) -> None:
        cookies = {"POESESSID": poesessid} if poesessid else None
        self._http = http or httpx.Client(
            base_url=BASE_URL,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            cookies=cookies,
            timeout=30.0,
        )
        self._last_request = 0.0

    def _throttle(self) -> None:
        wait = MIN_INTERVAL - (time.monotonic() - self._last_request)
        if wait > 0:
            time.sleep(wait)
        self._last_request = time.monotonic()

    def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        for attempt in range(3):
            self._throttle()
            resp = self._http.request(method, path, **kwargs)
            if resp.status_code == 429 and attempt < 2:
                retry = float(resp.headers.get("Retry-After", "10"))
                time.sleep(min(retry, 60))
                continue
            if resp.status_code >= 400:
                raise TradeError(f"trade site returned HTTP {resp.status_code}: {resp.text[:300]}")
            return resp
        raise TradeError("trade site rate limit still active after retries")

    def search(self, league: str, body: dict[str, Any]) -> tuple[str, int, list[str]]:
        """Run a search. Returns (search_id, total, item ids for the first page)."""
        resp = self._request(
            "POST",
            f"/api/trade2/search/poe2/{quote(league)}",
            json=body,
            headers={"Referer": f"{BASE_URL}/trade2/search/poe2/{quote(league)}"},
        )
        data = resp.json()
        return data["id"], int(data.get("total", 0)), list(data.get("result", []))

    def fetch(self, search_id: str, item_ids: list[str]) -> list[dict[str, Any]]:
        """Fetch listing details for up to any number of ids, batched by 10."""
        listings: list[dict[str, Any]] = []
        for i in range(0, len(item_ids), FETCH_BATCH):
            batch = item_ids[i : i + FETCH_BATCH]
            resp = self._request(
                "GET",
                f"/api/trade2/fetch/{','.join(batch)}",
                params={"query": search_id},
            )
            listings.extend(resp.json().get("result", []) or [])
        return listings


def summarize_listings(listings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Reduce fetch results to price, currency, seller and item name."""
    rows = []
    for entry in listings:
        listing = entry.get("listing") or {}
        price = listing.get("price") or {}
        item = entry.get("item") or {}
        if price.get("amount") is None:
            continue
        rows.append(
            {
                "amount": price.get("amount"),
                "currency": price.get("currency"),
                "price_type": price.get("type"),
                "seller": (listing.get("account") or {}).get("name"),
                "indexed": listing.get("indexed"),
                "item": item.get("name") or item.get("typeLine"),
                "ilvl": item.get("ilvl"),
            }
        )
    return rows


def recommend_price(
    rows: list[dict[str, Any]],
    exalted_rate: dict[str, float | None],
    sample: int = 5,
) -> dict[str, Any]:
    """Price recommendation in Exalted Orbs from the cheapest buyout listings.

    `exalted_rate` maps currency id to its value in Exalted Orbs (or None when
    unknown). Listings in unknown currencies are excluded from the recommendation
    but still returned to the caller.
    """
    buyouts = [r for r in rows if r.get("price_type") in (None, BUYOUT_TYPE)]
    priced: list[float] = []
    for r in buyouts:
        cur = r.get("currency")
        if cur == "exalted":
            priced.append(float(r["amount"]))
            continue
        rate = exalted_rate.get(cur or "")
        if rate:
            priced.append(float(r["amount"]) * rate)
    if not priced:
        return {"recommended_exalted": None, "note": "no buyout listings in a convertible currency"}
    cheapest = sorted(priced)[:sample]
    return {
        "recommended_exalted": round(statistics.median(cheapest), 2),
        "cheapest_exalted": round(min(priced), 2),
        "sample_size": len(cheapest),
    }
