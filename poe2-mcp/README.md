# poe2-mcp

MCP server for Path of Exile 2. It gives Claude Desktop or Claude Code four tools:

| Tool | What it does |
|---|---|
| `poe2_leagues` | Active economy leagues. The first entry is the current challenge league. |
| `poe2_economy` | poe.ninja currency-exchange prices for a category (Currency, Fragment, Ritual, Abyss, Expedition), highest value first |
| `poe2_trade_search` | Search the official trade site. Returns the cheapest listings and a link to the search. |
| `poe2_price_check` | Cheapest **instant-buyout** listings for one item, with a recommended price in **Exalted Orbs** and a link |
| `poe2_auth_login` | Opens the Path of Exile sign-in in your browser (OAuth, once) |
| `poe2_auth_status` | Shows whether you are signed in and how a sign-in went |
| `poe2_characters` | Lists the PoE2 characters on your account |
| `poe2_character` | One character's equipped gear with mods, socketed gems, skills with supports, and allocated passive count |

Not in this version yet: build lookup. It needs a verified poe.ninja builds endpoint, which
I have not confirmed.

## Character access setup (one time)

Reading your characters uses the official OAuth API. You have to register the app yourself:

1. Sign in at https://www.pathofexile.com/my-account/applications and create an application.
   Make it a **public** client with the redirect URI `http://127.0.0.1:8080/callback`.
2. Copy the client id into `POE_OAUTH_CLIENT_ID` (in `.env` or your Claude Desktop config env).
3. Set `POE_CONTACT` to an email or URL. GGG asks for an identifiable User-Agent.
4. In Claude, ask it to sign in. It calls `poe2_auth_login`, opens the browser, and you approve.
   Then `poe2_auth_status` should show `signed_in: true`.

The sign-in token is stored in `~/.poe2-mcp/token.json` (or `POE2_MCP_HOME`). It stays on your
PC and is not in git. For public clients, GGG gives access tokens about 10 hours and refresh
tokens about 7 days. The server refreshes the access token automatically. After the refresh
token expires, sign in again.

Notes on the character data:

- Scope is `account:characters account:profile`. Reads are rate limited. The server honors
  the `Retry-After` header.
- The equipment and passive fields come from the official reference: `equipment`, `skills`,
  `passives.hashes`, `socketedItems`. The per-item fields (`explicitMods`, `frameType`,
  `properties`) follow the common item schema. They were not checked against a live PoE2
  character, so confirm them on the first real read.
- Passive data is a list of allocated node ids (`passive_nodes_allocated`). Turning node ids
  into names needs a passive tree data file, which this version does not include.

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
src/poe2_mcp/auth.py     OAuth sign-in (PKCE, local callback on 127.0.0.1:8080), token storage and refresh
src/poe2_mcp/character.py official character API client and summaries
tests/test_core.py       unit tests for query building, listings and price math
tests/test_character.py  PKCE test vector and character summaries
```
