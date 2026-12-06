# packaging

Builds one-click **Claude Desktop extensions** (`.mcpb`) for the MCP servers in this repo:

| Server | Bundle |
|---|---|
| [ninjaone-mcp](../ninjaone-mcp) | `ninjaone-mcp-<version>.mcpb` |
| [connectwise-mcp](../connectwise-mcp) | `connectwise-manage-mcp-<version>.mcpb` |
| [ninja-cw-bridge-mcp](../ninja-cw-bridge-mcp) | `ninja-cw-bridge-mcp-<version>.mcpb` |

```bash
node packaging/build-mcpb.mjs              # all three
node packaging/build-mcpb.mjs bridge       # one: ninjaone | connectwise | bridge
```

For each server the script:

1. builds the TypeScript,
2. starts the server and reads its live tool list, so the manifest never drifts from the code,
3. writes `manifest.json` (MCPB manifest v0.3) next to the server's `package.json`, with the settings form (`user_config`), marking secrets as sensitive so Claude Desktop keeps them in the OS keychain,
4. stages `dist/` plus **production** dependencies only and runs `mcpb pack`.

Bundles land in `packaging/out/` (git-ignored). Attach them to a GitHub Release to distribute them.

Settings defined in this script (`SERVERS`) are the single source of truth for each extension's install form. Edit them here, not in the generated `manifest.json`.

Notes:
- Optional settings left blank arrive as empty strings (or unexpanded `${user_config.x}`). Each server's `src/env-sanitize.ts` treats both as unset, so code defaults apply.
- Set `MCPB_AUTHOR="Your Name"` to change the author shown in the install dialog.
- Requires Node 18+ and network access to npm (for `@anthropic-ai/mcpb`).
