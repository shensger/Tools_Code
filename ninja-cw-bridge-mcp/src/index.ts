#!/usr/bin/env node
/**
 * ninja-cw-bridge-mcp — links NinjaOne RMM and ConnectWise Manage.
 *
 * Tools: bridge_status, bridge_map_companies, bridge_link_company, bridge_list_links,
 *        bridge_compare_devices, bridge_sync_configurations,
 *        bridge_review_alerts, bridge_alert_to_ticket, bridge_ticket_device_context, bridge_device_tickets
 *
 * stdio transport. Never write to stdout except through the MCP transport — log with console.error.
 */
import "./env-sanitize.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { registerCompanyTools } from "./tools/companies.js";
import { registerDeviceTools } from "./tools/devices.js";
import { registerTicketTools } from "./tools/tickets.js";
import { ninjaConfigured } from "./ninja.js";
import { cwConfigured } from "./cw.js";
import { dataDir } from "./settings.js";

const VERSION = "1.0.0";

const HELP = `ninja-cw-bridge-mcp ${VERSION} — MCP server linking NinjaOne and ConnectWise Manage (stdio).

NinjaOne:     NINJAONE_CLIENT_ID, NINJAONE_CLIENT_SECRET, NINJAONE_REGION (us|eu|oc, default us)
ConnectWise:  CW_SITE, CW_COMPANY_ID, CW_PUBLIC_KEY, CW_PRIVATE_KEY, CW_CLIENT_ID
              CW_CODEBASE (default v4_6_release), CW_API_VERSION (default 2025.1)
Bridge:       BRIDGE_TICKET_BOARD     default board for alert tickets
              BRIDGE_TICKET_PREFIX    alert ticket summary prefix (default "[NinjaOne]")
              BRIDGE_CONFIG_STATUS    status for new CW configurations (default: CW default)
              BRIDGE_CONFIG_TYPE_MAP  JSON nodeClass→CW type, e.g. {"WINDOWS_WORKSTATION":"Managed Workstation"}
              BRIDGE_DATA_DIR         where the company map is stored (default ~/.ninja-cw-bridge)
`;

async function main(): Promise<void> {
  if (process.argv.includes("--help") || process.argv.includes("-h")) {
    console.error(HELP);
    return;
  }
  const server = new McpServer({ name: "ninja-cw-bridge-mcp", version: VERSION });
  registerCompanyTools(server);
  registerDeviceTools(server);
  registerTicketTools(server);

  // Start even if half-configured so bridge_status can say exactly what's missing.
  if (!ninjaConfigured()) console.error("WARNING: NinjaOne credentials not set (NINJAONE_CLIENT_ID / NINJAONE_CLIENT_SECRET).");
  if (!cwConfigured()) console.error("WARNING: ConnectWise credentials not set (CW_SITE, CW_COMPANY_ID, CW_PUBLIC_KEY, CW_PRIVATE_KEY, CW_CLIENT_ID).");

  await server.connect(new StdioServerTransport());
  console.error(`ninja-cw-bridge-mcp ${VERSION} running on stdio (data: ${dataDir()})`);
}

main().catch((e) => {
  console.error("Fatal:", e);
  process.exit(1);
});
