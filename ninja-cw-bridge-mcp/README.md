# ninja-cw-bridge-mcp

An MCP server that connects **NinjaOne RMM** and **ConnectWise Manage (PSA)**, so Claude can work across both: which client is which, which devices are missing from the PSA, which alerts nobody has ticketed, and what state the machine on a ticket is in right now.

It runs alongside the standalone [NinjaOne](../ninjaone-mcp) and [ConnectWise](../connectwise-mcp) servers, or on its own. It has its own small API clients, so it doesn't depend on either of them.

## Tools

| Tool | What it does | Writes? |
|---|---|---|
| `bridge_status` | Tests both sets of credentials; shows how many orgs are linked | — |
| `bridge_map_companies` | Matches every Ninja org to a CW company (exact → normalized → fuzzy) and optionally saves the links | local file only |
| `bridge_link_company` | Links / unlinks one org ↔ company by hand | local file only |
| `bridge_list_links` | Shows saved links | — |
| `bridge_compare_devices` | Reconciles one client's Ninja devices against its CW configurations: matched (with field drift), Ninja-only, CW-only, conflicts | — |
| `bridge_sync_configurations` | Creates missing CW configurations and corrects serial / MAC / IP / OS / model from Ninja. **Dry run by default**, capped per run, never deletes or blanks fields | CW configurations |
| `bridge_review_alerts` | Active Ninja alerts, the linked CW company, and whether an open ticket already exists | — |
| `bridge_alert_to_ticket` | Opens a CW ticket for an alert with full device context and the matching configuration attached; de-duplicates against open tickets | CW ticket / note |
| `bridge_ticket_device_context` | Live Ninja snapshot (online, alerts, low disk, pending patches, AV, last user, reboot pending) for the devices on a CW ticket; optionally saved as an internal note | optional CW note |
| `bridge_device_tickets` | Open CW tickets and the CW configuration for a Ninja device | — |

### How matching works

- **Companies**: exact name, then a normalized name (ignores Inc/LLC/Corp, punctuation, "&" vs "and"), then fuzzy word overlap, which you review before saving. If several CW companies share a name, the bridge never picks one for you. Saved links live in `~/.ninja-cw-bridge/mapping.json` (or `BRIDGE_DATA_DIR`). Every tool checks them first. Without a saved link, the bridge accepts only an unambiguous exact or normalized match.
- **Devices ↔ configurations**: serial number first, then MAC address, then hostname (domain stripped). Placeholder serials ("To be filled by O.E.M.", "Default string", all zeros…) are ignored, so VMs and white-box PCs don't all match each other. A configuration claimed by two devices is reported as a conflict instead of being guessed.
- **Which CW configurations are compared**: only the types Ninja devices map to (Workstation, Server, Switch, Firewall…), so licenses and domains aren't flagged as "missing from Ninja". Override with `cw_types`.
- **Alert tickets**: the summary is `[NinjaOne] <device>: <alert>`, which is also the de-duplication key. If an open ticket with that summary exists, the bridge adds an internal "fired again" note by default instead of opening a second ticket.

### Default device type map

| Ninja node class | CW configuration type |
|---|---|
| WINDOWS_WORKSTATION, MAC, LINUX_WORKSTATION | Workstation |
| WINDOWS_SERVER, LINUX_SERVER, MAC_SERVER, VMware/Hyper-V hosts and guests | Server |
| NMS_SWITCH / NMS_ROUTER / NMS_FIREWALL / NMS_WAP / NMS_PRINTER | Switch / Router / Firewall / Wireless Access Point / Printer |

Override any entry with `BRIDGE_CONFIG_TYPE_MAP`, e.g. `{"WINDOWS_WORKSTATION":"Managed Workstation","NMS_PRINTER":"Printer/Copier"}`. If a device's type doesn't exist in your ConnectWise, the device is skipped and reported.

## Install

### Option A — one-click (Claude Desktop)

1. Download `ninja-cw-bridge-mcp-<version>.mcpb`.
2. Double-click it, or drag it into Claude Desktop → Settings → Extensions.
3. Fill in the form (NinjaOne client ID/secret/region, ConnectWise host/company/keys/clientId, default board) and enable it.

Claude Desktop stores the secrets in the OS keychain. You don't need Node, npm or any JSON editing.

### Option B — from source

```bash
cd ninja-cw-bridge-mcp
npm install
npm run build
```

```json
{
  "mcpServers": {
    "ninja-cw-bridge": {
      "command": "node",
      "args": ["C:\\path\\to\\ninja-cw-bridge-mcp\\dist\\index.js"],
      "env": {
        "NINJAONE_CLIENT_ID": "…",
        "NINJAONE_CLIENT_SECRET": "…",
        "NINJAONE_REGION": "us",
        "CW_SITE": "api-na.myconnectwise.net",
        "CW_COMPANY_ID": "…",
        "CW_PUBLIC_KEY": "…",
        "CW_PRIVATE_KEY": "…",
        "CW_CLIENT_ID": "…",
        "BRIDGE_TICKET_BOARD": "Help Desk"
      }
    }
  }
}
```

### Credentials and permissions

- **NinjaOne**: an *API Services (machine-to-machine)* app with Client Credentials and the **Monitoring** and **Management** scopes. The bridge never needs Control, because it doesn't reboot devices or run scripts.
- **ConnectWise**: an API member whose security role can read companies, read/add/edit configurations (Company → Configurations) and read/add/edit service tickets and notes. A free `clientId` comes from developer.connectwise.com.

### Settings

| Variable | Default | Purpose |
|---|---|---|
| `BRIDGE_TICKET_BOARD` | — | Board for `bridge_alert_to_ticket` when none is given |
| `BRIDGE_TICKET_PREFIX` | `[NinjaOne]` | Alert ticket summary prefix / duplicate key |
| `BRIDGE_CONFIG_STATUS` | CW default status | Status for configurations the bridge creates |
| `BRIDGE_CONFIG_TYPE_MAP` | see above | JSON node class → CW type overrides |
| `BRIDGE_DATA_DIR` | `~/.ninja-cw-bridge` | Where `mapping.json` is kept |
| `NINJAONE_BASE_URL` | from region | Full Ninja URL override (testing) |
| `CW_CODEBASE` / `CW_API_VERSION` | `v4_6_release` / `2025.1` | Older on-prem installs |

## First run

1. *"Check the Ninja–ConnectWise bridge."* → `bridge_status`
2. *"Match our Ninja orgs to ConnectWise companies."* → review, then *"save the confident ones"* and link the rest by hand.
3. *"Compare Acme's devices with their ConnectWise configurations."* → *"sync them"* (Claude shows the dry run first).
4. *"Which critical Ninja alerts don't have tickets?"* → *"open a ticket for the disk alert on ACME-WS01."*
5. On any ticket: *"What's the current state of the machines on ticket 12345? Add it as a note."*

## Tests

```bash
npm test
```

This runs the real server over stdio against fake NinjaOne and ConnectWise APIs (`test/mock-apis.mjs`), exercising all 10 tools, including writes, dry runs, de-duplication and error paths. It needs no credentials.
