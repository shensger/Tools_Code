#!/usr/bin/env node
/**
 * Builds one-click Claude Desktop extensions (.mcpb) for the NinjaOne, ConnectWise and bridge MCP servers.
 *
 *   node packaging/build-mcpb.mjs              # all three
 *   node packaging/build-mcpb.mjs ninjaone     # one (ninjaone | connectwise | bridge)
 *
 * For each server: build TypeScript, list its tools over stdio (so the manifest's tool list is never stale),
 * write manifest.json next to its package.json, stage dist + production node_modules, and run `mcpb pack`.
 * Output: packaging/out/<name>-<version>.mcpb
 */
import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, rmSync, writeFileSync, readFileSync, existsSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const OUT = path.join(ROOT, "packaging", "out");
const STAGE = path.join(ROOT, "packaging", ".stage");
const REPO = "https://github.com/shensger/tools_code";
const AUTHOR = { name: process.env.MCPB_AUTHOR || "tools_code contributors" };
const isWin = process.platform === "win32";
const npm = isWin ? "npm.cmd" : "npm";
const npx = isWin ? "npx.cmd" : "npx";

// ─── Shared setting definitions ──────────────────────────────────────────────

const ninjaConfig = {
  ninja_client_id: { type: "string", title: "NinjaOne Client ID", description: "From Administration > Apps > API — an 'API Services (machine-to-machine)' app with Client Credentials.", required: true },
  ninja_client_secret: { type: "string", title: "NinjaOne Client Secret", description: "Shown once when the API app is created.", required: true, sensitive: true },
  ninja_region: { type: "string", title: "NinjaOne region", description: "us (app.ninjarmm.com), eu, oc, us2, ca or fed — the host you sign in at.", default: "us" },
};
const ninjaEnv = {
  NINJAONE_CLIENT_ID: "${user_config.ninja_client_id}",
  NINJAONE_CLIENT_SECRET: "${user_config.ninja_client_secret}",
  NINJAONE_REGION: "${user_config.ninja_region}",
};

const cwConfig = {
  cw_site: { type: "string", title: "ConnectWise API host", description: "api-na.myconnectwise.net, api-eu.myconnectwise.net, api-au.myconnectwise.net, or your on-prem host.", default: "api-na.myconnectwise.net" },
  cw_company_id: { type: "string", title: "ConnectWise company ID", description: "The company ID you sign in with.", required: true },
  cw_public_key: { type: "string", title: "API member public key", description: "System > Members > API Members > API Keys.", required: true },
  cw_private_key: { type: "string", title: "API member private key", description: "Shown once when the key is generated.", required: true, sensitive: true },
  cw_client_id: { type: "string", title: "ConnectWise clientId", description: "Free integration GUID from developer.connectwise.com/ClientID.", required: true },
};
const cwEnv = {
  CW_SITE: "${user_config.cw_site}",
  CW_COMPANY_ID: "${user_config.cw_company_id}",
  CW_PUBLIC_KEY: "${user_config.cw_public_key}",
  CW_PRIVATE_KEY: "${user_config.cw_private_key}",
  CW_CLIENT_ID: "${user_config.cw_client_id}",
};

// ─── Servers ─────────────────────────────────────────────────────────────────

const SERVERS = {
  ninjaone: {
    dir: "ninjaone-mcp",
    name: "ninjaone-mcp",
    display_name: "NinjaOne RMM",
    description: "Devices, alerts, patching, scripts, policies, organizations and tickets in NinjaOne.",
    long_description:
      "Gives Claude access to the NinjaOne RMM public API: device inventory and health, alerts, OS and third-party patching, scripts and actions, custom fields, maintenance windows, policies, organizations and ticketing. Write actions (reboot, run script, apply patches, service control) are marked as such so Claude Desktop asks before running them.",
    keywords: ["ninjaone", "ninjarmm", "rmm", "msp", "patching", "endpoint"],
    user_config: ninjaConfig,
    env: ninjaEnv,
    testEnv: { NINJAONE_CLIENT_ID: "x", NINJAONE_CLIENT_SECRET: "x" },
  },
  connectwise: {
    dir: "connectwise-mcp",
    name: "connectwise-manage-mcp",
    display_name: "ConnectWise Manage (PSA)",
    description: "Tickets, notes, time entries, companies, contacts, configurations, schedules, agreements and projects.",
    long_description:
      "Gives Claude access to the ConnectWise Manage REST API: search and work service tickets, log time (with an optional after-hours split), look up companies, contacts and configurations, manage dispatch schedules, and read agreements and projects.",
    keywords: ["connectwise", "manage", "psa", "msp", "tickets", "time"],
    user_config: {
      ...cwConfig,
      cw_default_member: { type: "string", title: "Your member identifier (optional)", description: "Your ConnectWise login, used for 'my tickets' and time logging when no member is given.", default: "" },
      cw_timezone: { type: "string", title: "Time zone (optional)", description: "IANA zone for the after-hours time split, e.g. America/New_York. Default America/Los_Angeles.", default: "" },
      cw_after_hours_work_type: { type: "string", title: "After-hours work type (optional)", description: "Work type for time after the cutoff. Default \"After Hours\".", default: "" },
      cw_regular_work_type: { type: "string", title: "Regular work type (optional)", description: "Work type for time before the cutoff. Default \"Regular\".", default: "" },
    },
    env: {
      ...cwEnv,
      CW_DEFAULT_MEMBER: "${user_config.cw_default_member}",
      CW_TIMEZONE: "${user_config.cw_timezone}",
      CW_AFTER_HOURS_WORK_TYPE: "${user_config.cw_after_hours_work_type}",
      CW_REGULAR_WORK_TYPE: "${user_config.cw_regular_work_type}",
    },
    testEnv: { CW_SITE: "http://127.0.0.1:1", CW_COMPANY_ID: "x", CW_PUBLIC_KEY: "x", CW_PRIVATE_KEY: "x", CW_CLIENT_ID: "x" },
  },
  bridge: {
    dir: "ninja-cw-bridge-mcp",
    name: "ninja-cw-bridge-mcp",
    display_name: "NinjaOne ↔ ConnectWise Bridge",
    description: "Links NinjaOne and ConnectWise: company mapping, device/configuration sync, alert-to-ticket, live device context on tickets.",
    long_description:
      "Works across both systems: matches Ninja organizations to ConnectWise companies, reconciles Ninja devices against ConnectWise configurations (and fixes drift or missing assets), turns Ninja alerts into de-duplicated ConnectWise tickets with device context, and pulls live Ninja status for the devices on any ticket. Install alongside the NinjaOne and ConnectWise extensions or on its own.",
    keywords: ["ninjaone", "connectwise", "msp", "psa", "rmm", "integration"],
    user_config: {
      ...ninjaConfig,
      ...cwConfig,
      bridge_ticket_board: { type: "string", title: "Board for alert tickets", description: "ConnectWise service board that bridge_alert_to_ticket uses by default, e.g. Help Desk.", default: "" },
      bridge_ticket_prefix: { type: "string", title: "Alert ticket prefix", description: "Start of every alert ticket summary; also used to find duplicates.", default: "[NinjaOne]" },
      bridge_config_status: { type: "string", title: "Status for new configurations (optional)", description: "ConnectWise configuration status for assets the bridge creates. Default: your CW default status.", default: "" },
      bridge_config_type_map: { type: "string", title: "Device type map (optional)", description: "JSON mapping Ninja node classes to ConnectWise configuration types, merged over the defaults, e.g. {\"WINDOWS_WORKSTATION\":\"Managed Workstation\"}.", default: "" },
    },
    env: {
      ...ninjaEnv,
      ...cwEnv,
      BRIDGE_TICKET_BOARD: "${user_config.bridge_ticket_board}",
      BRIDGE_TICKET_PREFIX: "${user_config.bridge_ticket_prefix}",
      BRIDGE_CONFIG_STATUS: "${user_config.bridge_config_status}",
      BRIDGE_CONFIG_TYPE_MAP: "${user_config.bridge_config_type_map}",
    },
    testEnv: { NINJAONE_CLIENT_ID: "x", NINJAONE_CLIENT_SECRET: "x", CW_SITE: "http://127.0.0.1:1", CW_COMPANY_ID: "x", CW_PUBLIC_KEY: "x", CW_PRIVATE_KEY: "x", CW_CLIENT_ID: "x" },
  },
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

function run(cmd, args, cwd) {
  execFileSync(cmd, args, { cwd, stdio: ["ignore", "inherit", "inherit"], shell: isWin });
}

async function listTools(pkgDir, testEnv) {
  const { Client } = await import(path.join(pkgDir, "node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js"));
  const { StdioClientTransport } = await import(path.join(pkgDir, "node_modules/@modelcontextprotocol/sdk/dist/esm/client/stdio.js"));
  const client = new Client({ name: "mcpb-build", version: "0" });
  const transport = new StdioClientTransport({ command: process.execPath, args: [path.join(pkgDir, "dist/index.js")], env: { PATH: process.env.PATH, ...testEnv }, stderr: "ignore" });
  await client.connect(transport);
  const { tools } = await client.listTools();
  await client.close();
  return tools.map((t) => ({ name: t.name, description: (t.annotations?.title || t.title || t.description || "").split("\n")[0].slice(0, 200) }));
}

// ─── Build ───────────────────────────────────────────────────────────────────

const wanted = process.argv.slice(2);
const keys = wanted.length ? wanted : Object.keys(SERVERS);
mkdirSync(OUT, { recursive: true });

for (const key of keys) {
  const s = SERVERS[key];
  if (!s) throw new Error(`Unknown server '${key}'. Use: ${Object.keys(SERVERS).join(", ")}`);
  const pkgDir = path.join(ROOT, s.dir);
  const pkg = JSON.parse(readFileSync(path.join(pkgDir, "package.json"), "utf8"));
  console.log(`\n=== ${s.display_name} ${pkg.version}`);

  if (!existsSync(path.join(pkgDir, "node_modules"))) run(npm, ["ci"], pkgDir);
  run(npm, ["run", "build"], pkgDir);

  const tools = await listTools(pkgDir, s.testEnv);
  console.log(`  ${tools.length} tools`);

  const manifest = {
    $schema: "https://raw.githubusercontent.com/modelcontextprotocol/mcpb/main/dist/mcpb-manifest-v0.3.schema.json",
    manifest_version: "0.3",
    name: s.name,
    display_name: s.display_name,
    version: pkg.version,
    description: s.description,
    long_description: s.long_description,
    author: AUTHOR,
    repository: { type: "git", url: REPO },
    homepage: `${REPO}/tree/main/${s.dir}`,
    documentation: `${REPO}/blob/main/${s.dir}/README.md`,
    icon: "icon.png",
    server: {
      type: "node",
      entry_point: "dist/index.js",
      mcp_config: { command: "node", args: ["${__dirname}/dist/index.js"], env: s.env },
    },
    tools,
    keywords: s.keywords,
    license: pkg.license || "UNLICENSED",
    compatibility: { platforms: ["darwin", "win32", "linux"], runtimes: { node: ">=18.0.0" } },
    user_config: s.user_config,
  };
  writeFileSync(path.join(pkgDir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");

  // Stage only what runs: dist + production dependencies.
  const stage = path.join(STAGE, s.dir);
  rmSync(stage, { recursive: true, force: true });
  mkdirSync(stage, { recursive: true });
  for (const f of ["manifest.json", "icon.png", "README.md", "package.json", "package-lock.json", "LICENSE"]) {
    if (existsSync(path.join(pkgDir, f))) cpSync(path.join(pkgDir, f), path.join(stage, f));
  }
  cpSync(path.join(pkgDir, "dist"), path.join(stage, "dist"), { recursive: true, filter: (src) => !src.endsWith(".map") });
  run(npm, ["ci", "--omit=dev", "--ignore-scripts", "--no-audit", "--no-fund"], stage);

  const outFile = path.join(OUT, `${s.name}-${pkg.version}.mcpb`);
  rmSync(outFile, { force: true });
  run(npx, ["--yes", "@anthropic-ai/mcpb@2", "pack", stage, outFile], ROOT);
  console.log(`  → ${path.relative(ROOT, outFile)} (${(statSync(outFile).size / 1024 / 1024).toFixed(1)} MB)`);
}
rmSync(STAGE, { recursive: true, force: true });
