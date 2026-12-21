# poe2-mcp

MCP server for Path of Exile 2. It gives Claude Desktop or Claude Code four tools:

| Tool | What it does |
|---|---|
| `poe2_leagues` | Active economy leagues. The first entry is the current challenge league. |
| `poe2_economy` | poe.ninja currency-exchange prices for a category (Currency, Fragment, Ritual, Abyss, Expedition), highest value first |
| `poe2_trade_search` | Search the official trade site. Returns the cheapest listings and a link to the search. |
| `poe2_price_check` | Cheapest **instant-buyout** listings for one item, with a recommended price in **Exalted Orbs** and a link |

Not in this version yet: character and gear reading, and build lookup. Both need more
work. Character data needs the official OAuth API (a login flow). Build lookup needs a
verified poe.ninja builds endpoint, which I have not confirmed.

## Data sources

- **poe.ninja economy** (`/poe2/api/economy/...`). The documented public economy endpoints.
  poe.ninja blocks clients that make excessive calls, so responses are cached for 10 minutes
  and requests are spaced one second apart.
- **Official trade site** (`/api/trade2/search/poe2/{league}`, `/api/trade2/fetch/...`).
  Community-documented, not an official public API. It can change without notice.
  Requests are spaced two seconds apart, and 429 responses are retried using `Retry-After`.

## Install

Requires Python 3.11+.

```
cd poe2-mcp
python -m venv .venv
.venv\Scripts\activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[test]"
pytest
```

Optional: copy `.env.example` to `.env` and set `POE_SESSID` to your pathofexile.com
`POESESSID` cookie. It is a login credential. Keep it out of git and out of chat. It gives
the trade site a higher rate limit, but the server works without it.

## Claude Desktop config

Add this under `mcpServers` in `claude_desktop_config.json`. Use the full path to the
venv's Python on your machine:

```json
{
  "mcpServers": {
    "poe2": {
      "command": "C:\\path\\to\\poe2-mcp\\.venv\\Scripts\\python.exe",
      "args": ["-m", "poe2_mcp.server"],
      "env": { "POE_SESSID": "" }
    }
  }
}
```

## Known gaps to verify against the live site

These were written from community documentation. I could not reach the trade site from the
build environment, so check them on the first live run:

1. **Instant-buyout filter key.** `BUYOUT_FILTER` in `trade.py` guesses
   `{"sale_type": {"option": "priced"}}`. If buyout-only searches still return whisper
   listings, fix that value.
2. **Buyout price type.** Buyouts are assumed to have price type `~b/o`. Whispers are `~price`.
3. **Exchange conversion.** `primaryValue` is in Divine Orbs, verified against the live
   poe.ninja response. Trade listings in other currencies are converted through it.
4. **Unique-item links.** A price check links to the whole search, not a search that returns
   only the one recommended item. A narrower link needs a price filter, which I have not added.

## Layout

```
src/poe2_mcp/server.py   MCP tools (FastMCP-style MCPServer)
src/poe2_mcp/trade.py    trade site client, query builder, price recommendation
src/poe2_mcp/ninja.py    poe.ninja economy client and conversions
tests/test_core.py       unit tests for query building, listings and price math
```
