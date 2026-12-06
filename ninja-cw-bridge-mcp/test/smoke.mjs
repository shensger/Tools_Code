// End-to-end test: fake NinjaOne + ConnectWise APIs, real MCP server over stdio.
// Usage: npm test
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { start, stop, state } from "./mock-apis.mjs";

await start();
const dataDir = mkdtempSync(path.join(tmpdir(), "bridge-test-"));
const transport = new StdioClientTransport({
  command: process.execPath,
  args: ["dist/index.js"],
  stderr: "pipe",
  env: {
    PATH: process.env.PATH,
    NINJAONE_CLIENT_ID: "id",
    NINJAONE_CLIENT_SECRET: "secret",
    NINJAONE_BASE_URL: "http://127.0.0.1:8788",
    CW_SITE: "http://127.0.0.1:8789",
    CW_COMPANY_ID: "msp",
    CW_PUBLIC_KEY: "pub",
    CW_PRIVATE_KEY: "priv",
    CW_CLIENT_ID: "00000000-0000-0000-0000-000000000000",
    BRIDGE_TICKET_BOARD: "Help Desk",
    BRIDGE_DATA_DIR: dataDir,
  },
});
const client = new Client({ name: "bridge-smoke", version: "0.0.0" });
let failures = 0;

async function call(name, args, checks) {
  const r = await client.callTool({ name, arguments: args });
  const text = r.content?.[0]?.text ?? "";
  const problems = [];
  for (const [label, fn] of Object.entries(checks)) if (!fn(text, r)) problems.push(label);
  if (problems.length) failures++;
  console.log(`${problems.length ? "✘" : "✔"} ${name} ${JSON.stringify(args)}${problems.length ? `  ← failed: ${problems.join(", ")}` : ""}`);
  if (problems.length || process.env.VERBOSE) console.log(text.split("\n").map((l) => "    " + l).join("\n"));
  return { text, r };
}

try {
  await client.connect(transport);
  const { tools } = await client.listTools();
  console.log(`✔ ${tools.length} tools: ${tools.map((t) => t.name).join(", ")}\n`);
  if (tools.length !== 10) failures++;

  await call("bridge_status", {}, {
    ninja: (t) => t.includes("NinjaOne**: ✅") && t.includes("3 organizations"),
    cw: (t) => t.includes("ConnectWise**: ✅ v2025.1.mock"),
  });

  await call("bridge_map_companies", {}, {
    acmeNormalized: (t) => /Acme Corp\*\* \(#1\) → Acme Corporation \[ACME\].*normalized/.test(t),
    globex: (t) => /Globex, LLC\*\* \(#2\) → Globex \[GLOBEX\]/.test(t),
    starkNone: (t) => /Stark Industries Group\*\* \(#3\) → no match; candidates: Stark Industries West/.test(t),
    nothingSaved: (t) => !t.includes("Saved"),
  });
  await call("bridge_map_companies", { save: "confident" }, { saved2: (t) => t.includes("Saved 2 new link(s)") });
  await call("bridge_link_company", { ninja_org_id: 3, cw_company_identifier: "STARKW" }, { linked: (t) => t.includes("Linked **Stark Industries Group**") });
  await call("bridge_list_links", {}, { three: (t) => t.includes("Saved company links (3)") && t.includes("manual") });
  await call("bridge_map_companies", { show: "unlinked" }, { allSaved: (t) => t.includes("🔗 saved 3") });

  await call("bridge_compare_devices", { ninja_org_id: 1 }, {
    serialMatch: (t) => t.includes("**ACME-WS01** ↔ CW #501") && t.includes("(by serial)"),
    ipDrift: (t) => t.includes("ipAddress: CW `10.0.0.99` → Ninja `10.0.0.11`"),
    osDrift: (t) => t.includes("osInfo: CW `Windows 10 Pro` → Ninja `Windows 11 Pro`"),
    macMatchJunkSerial: (t) => t.includes("**ACME-SRV01** ↔ CW #502") && t.includes("(by mac)"),
    noJunkSerialDrift: (t) => !t.includes("To be filled"),
    ninjaOnly: (t) => t.includes("**ACME-WS02** (Ninja #103"),
    cwOnly: (t) => t.includes("CW #503 **OLD-LAPTOP**"),
    licenseExcluded: (t) => !t.includes("Office 365"),
  });
  await call("bridge_compare_devices", { cw_company_id: 10, detail: "summary" }, { reverse: (t) => t.includes("# Acme Corp → Acme Corporation") && t.includes("matched 2") });

  const writesBefore = state.writes.length;
  await call("bridge_sync_configurations", { ninja_org_id: 1 }, {
    dryRun: (t) => t.includes("(DRY RUN)") && t.includes("Would create 1 and update 2"),
    createWs02: (t) => t.includes("**ACME-WS02** as Workstation"),
    printerSkipped: (t) => t.includes("ACME-PRN01 — CW has no active configuration type \"Printer\""),
    noWrites: () => state.writes.length === writesBefore,
  });
  await call("bridge_sync_configurations", { ninja_org_id: 1, dry_run: false, fields: ["ipAddress", "osInfo"] }, {
    applied: (t) => t.includes("Applied 3 change(s)"),
    created: () => state.configs.some((c) => c.name === "ACME-WS02" && c.type.id === 1 && c.status?.id === 1 && c.serialNumber === "XYZ999"),
    patched: () => state.configs.find((c) => c.id === 501).ipAddress === "10.0.0.11",
    serialUntouched: () => state.configs.find((c) => c.id === 501).serialNumber === "ABC-123",
  });
  await call("bridge_compare_devices", { ninja_org_id: 1, detail: "summary" }, { afterSync: (t) => t.includes("matched 3") && t.includes("Ninja-only 1") });

  await call("bridge_review_alerts", {}, {
    critFirst: (t) => t.indexOf("al-1") < t.indexOf("al-2"),
    al2Ticketed: (t) => /Service Spooler stopped[\s\S]*?🎫 #900/.test(t),
    al1Unticketed: (t) => /Disk C: below 5% free[\s\S]*?❗ no ticket/.test(t),
    counts: (t) => t.includes("❗ no ticket 2"),
  });
  await call("bridge_review_alerts", { min_severity: "MAJOR", only_unticketed: true }, { onlyAl1: (t) => t.includes("al-1") && !t.includes("al-2") && !t.includes("al-3") });

  await call("bridge_alert_to_ticket", { alert_uid: "al-1", dry_run: true }, {
    preview: (t) => t.includes("DRY RUN") && t.includes("[NinjaOne] ACME-WS01: Disk C: below 5% free"),
    attach: (t) => t.includes("CW config #501"),
    context: (t) => t.includes("Last user: ACME\\jsmith") && t.includes("deviceDashboard/101"),
  });
  const { r: created } = await call("bridge_alert_to_ticket", { alert_uid: "al-1", priority_name: "Priority 2 - High" }, {
    created: (t) => /Created ticket \*\*#\d+\*\*/.test(t) && t.includes("Attached configuration #501"),
    body: () => { const t = state.tickets.at(-1); return t.board.name === "Help Desk" && t.company.id === 10 && t.priority.name === "Priority 2 - High" && t.initialDescription.includes("Serial: ABC123"); },
  });
  const newId = created.structuredContent?.ticketId;
  await call("bridge_alert_to_ticket", { alert_uid: "al-1" }, {
    dedupNote: (t) => t.includes(`ticket #${newId} already covers`) && t.includes("internal note"),
    noteWritten: () => state.notes.some((n) => n.ticketId === newId && n.internalAnalysisFlag && n.text.includes("fired again")),
  });
  await call("bridge_alert_to_ticket", { alert_uid: "al-2", on_duplicate: "skip" }, { skip: (t) => t.includes("#900 already covers") && t.includes("Nothing created") });
  await call("bridge_alert_to_ticket", { alert_uid: "nope" }, { err: (t, r) => r.isError && t.includes("No active NinjaOne alert") });

  await call("bridge_ticket_device_context", { ticket_id: 901 }, {
    byName: (t) => t.includes("matched by name in the ticket summary") && t.includes("## ACME-WS01"),
    reboot: (t) => t.includes("reboot pending"),
    lowDisk: (t) => t.includes("⚠️ C: 1% free"),
    av: (t) => t.includes("Bitdefender (ON)"),
    patches: (t) => t.includes("Pending OS patches**: 1"),
  });
  await call("bridge_ticket_device_context", { ticket_id: 902, post_note: true }, {
    attached: (t) => t.includes("from 1 attached configuration") && t.includes("## ACME-SRV01"),
    saved: (t) => t.includes("Saved to the ticket"),
    noteText: () => state.notes.some((n) => n.ticketId === 902 && n.text.includes("ACME-SRV01") && !n.text.includes("🟢")),
  });

  await call("bridge_device_tickets", { device_name: "acme-ws01" }, {
    config: (t) => t.includes("CW configuration: #501"),
    tickets: (t) => t.includes("#901") && t.includes(`#${newId}`),
  });
  await call("bridge_device_tickets", { device_name: "ACME" }, { ambiguous: (t, r) => r.isError && t.includes("Several devices match") });
} catch (e) {
  failures++;
  console.error("Test crashed:", e);
} finally {
  await client.close().catch(() => {});
  stop();
  rmSync(dataDir, { recursive: true, force: true });
}

console.log(failures ? `\n${failures} check group(s) FAILED` : "\nAll checks passed");
process.exit(failures ? 1 : 0);
