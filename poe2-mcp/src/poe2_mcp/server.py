"""Path of Exile 2 MCP server: trade search, price checks and poe.ninja economy data.

Run:  poe2-mcp            (stdio, for Claude Desktop / Claude Code)
"""

from __future__ import annotations

import json
import os
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from . import auth
from .character import CharacterClient, summarize_character
from .ninja import CURRENCY_TYPES, NinjaClient, summarize_exchange, value_in_exalted
from .trade import (
    TradeClient,
    build_query,
    recommend_price,
    search_url,
    summarize_listings,
)

INSTRUCTIONS = """Path of Exile 2 helpers.

- poe2_leagues: list the active leagues. The first one is the current challenge league.
- poe2_economy: poe.ninja currency-exchange prices for a category.
- poe2_trade_search: search the official trade site. Returns a link to the search.
- poe2_price_check: cheapest instant-buyout listings for one item, with a price
  recommendation in Exalted Orbs.
- poe2_auth_login / poe2_auth_status: sign in to your Path of Exile account (once).
- poe2_characters / poe2_character: your characters, with their gear, gems, skills and passives.

Prices are for the current league. Trade results are a snapshot and change quickly.
"""

mcp = MCPServer("poe2", instructions=INSTRUCTIONS)

_ninja: NinjaClient | None = None
_trade: TradeClient | None = None


def _ninja_client() -> NinjaClient:
    global _ninja
    if _ninja is None:
        _ninja = NinjaClient()
    return _ninja


def _trade_client() -> TradeClient:
    global _trade
    if _trade is None:
        _trade = TradeClient(poesessid=os.environ.get("POE_SESSID") or None)
    return _trade


def _resolve_league(league: str | None) -> str:
    if league:
        return league
    leagues = _ninja_client().leagues()
    if not leagues:
        raise RuntimeError("poe.ninja returned no active leagues")
    return leagues[0]["id"]


_READ_ONLY = ToolAnnotations(readOnlyHint=True, openWorldHint=True)


@mcp.tool(annotations=_READ_ONLY)
def poe2_leagues() -> list[dict[str, Any]]:
    """List active PoE2 economy leagues. The first entry is the current challenge league."""
    return _ninja_client().leagues()


@mcp.tool(annotations=_READ_ONLY)
def poe2_economy(
    category: str = "Currency",
    league: str | None = None,
    limit: int = 25,
) -> dict[str, Any]:
    """poe.ninja currency-exchange prices for a PoE2 category, highest value first.

    category: one of Currency, Fragment, Ritual, Abyss, Expedition.
    league: defaults to the current challenge league.
    """
    if category not in CURRENCY_TYPES:
        raise ValueError(f"category must be one of {', '.join(CURRENCY_TYPES)}")
    lg = _resolve_league(league)
    overview = _ninja_client().exchange_overview(lg, category)
    return {"league": lg, "category": category, "rows": summarize_exchange(overview, limit)}


@mcp.tool(annotations=_READ_ONLY)
def poe2_trade_search(
    name: str | None = None,
    item_type: str | None = None,
    filters_json: str | None = None,
    buyout_only: bool = True,
    league: str | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Search the official PoE2 trade site and return the cheapest listings plus a link.

    name: unique item name (for example "Headhunter"). item_type: base type name.
    filters_json: optional trade-site "filters" object as a JSON string, for example
      {"type_filters": {"filters": {"category": {"option": "armour.boots"}}}}.
    buyout_only: keep only instant-buyout listings (on by default).
    limit: how many listings to fetch details for (max 50).
    """
    if not name and not item_type:
        raise ValueError("give a name or an item_type")
    filters = json.loads(filters_json) if filters_json else None
    lg = _resolve_league(league)
    body = build_query(name=name, item_type=item_type, filters=filters, buyout_only=buyout_only)
    trade = _trade_client()
    search_id, total, ids = trade.search(lg, body)
    listings = summarize_listings(trade.fetch(search_id, ids[: max(1, min(limit, 50))]))
    return {
        "league": lg,
        "total": total,
        "link": search_url(lg, search_id),
        "listings": listings,
    }


@mcp.tool(annotations=_READ_ONLY)
def poe2_price_check(
    name: str | None = None,
    item_type: str | None = None,
    filters_json: str | None = None,
    league: str | None = None,
) -> dict[str, Any]:
    """Price check one item: cheapest instant-buyout listings and a price in Exalted Orbs.

    The recommendation is the median of the five cheapest buyouts. Listings in other
    currencies are converted with the poe.ninja exchange overview, so the price
    depends on that data being current.
    """
    if not name and not item_type:
        raise ValueError("give a name or an item_type")
    filters = json.loads(filters_json) if filters_json else None
    lg = _resolve_league(league)
    body = build_query(name=name, item_type=item_type, filters=filters, buyout_only=True)
    trade = _trade_client()
    search_id, total, ids = trade.search(lg, body)
    rows = summarize_listings(trade.fetch(search_id, ids[:20]))

    currencies = {r["currency"] for r in rows if r.get("currency")}
    rates: dict[str, float | None] = {}
    if currencies - {"exalted"}:
        overview = _ninja_client().exchange_overview(lg, "Currency")
        rates = {c: value_in_exalted(overview, c) for c in currencies}
        rates.setdefault("exalted", 1.0)
    else:
        rates = {"exalted": 1.0}

    rec = recommend_price(rows, rates)
    return {
        "league": lg,
        "total": total,
        "link": search_url(lg, search_id),
        "recommendation": rec,
        "cheapest_listings": rows[:5],
    }


_character: CharacterClient | None = None


def _character_client() -> CharacterClient:
    global _character
    if _character is None:
        _character = CharacterClient()
    return _character


@mcp.tool()
def poe2_auth_login() -> dict[str, Any]:
    """Start the Path of Exile sign-in. Opens the browser; approve on pathofexile.com.

    Needs POE_OAUTH_CLIENT_ID. After approval, poe2_auth_status shows signed_in: true.
    """
    url = auth.start_login(open_browser=True)
    return {
        "next": "Approve the request in the browser, then call poe2_auth_status.",
        "url": url,
    }


@mcp.tool(annotations=_READ_ONLY)
def poe2_auth_status() -> dict[str, Any]:
    """Whether the server is signed in to your Path of Exile account, and sign-in progress."""
    return auth.login_status()


@mcp.tool(annotations=_READ_ONLY)
def poe2_characters() -> list[dict[str, Any]]:
    """List your PoE2 characters on the signed-in account."""
    return [
        {"name": c.get("name"), "class": c.get("class"), "level": c.get("level"), "league": c.get("league")}
        for c in _character_client().list_characters()
    ]


@mcp.tool(annotations=_READ_ONLY)
def poe2_character(name: str, include_passive_hashes: bool = False) -> dict[str, Any]:
    """Read one of your PoE2 characters: equipped gear with mods, socketed gems,
    skills with support gems, and the number of allocated passive nodes.

    name: one of your characters (see poe2_characters).
    include_passive_hashes: also return the raw allocated node ids (long list).
    """
    char = _character_client().get_character(name)
    if char is None:
        raise ValueError(f"no character named {name!r} on this account")
    out = summarize_character(char)
    if not include_passive_hashes:
        out.pop("passive_hashes", None)
    return out


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
