import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { ninja, deviceName, fmtEpoch, type NinjaDevice, type NinjaOrg } from "../ninja.js";
import { cw, type CwConfiguration } from "../cw.js";
import { matchDevices, ninjaValues, type DeviceMatchResult, type SyncField } from "../match.js";
import { typeMap, defaultConfigStatus } from "../settings.js";
import { describeError } from "../http.js";
import { ok, fail, safe, companyForOrg, orgForCompany, NO_MAPPING_HINT, type ResolvedCompany } from "./common.js";

const SYNC_FIELDS = ["serialNumber", "macAddress", "ipAddress", "osInfo", "modelNumber"] as const;

const scopeSchema = {
  ninja_org_id: z.number().int().optional().describe("NinjaOne organization ID (give this or cw_company_id)"),
  cw_company_id: z.number().int().optional().describe("ConnectWise company ID (give this or ninja_org_id)"),
  cw_types: z
    .array(z.string())
    .optional()
    .describe(
      "CW configuration type names to compare against. Default: the types the bridge maps Ninja devices to (Workstation, Server, Switch, Firewall…), so licenses, domains etc. are not reported as missing from Ninja.",
    ),
  include_inactive_configs: z.boolean().default(false).describe("Also compare CW configurations marked inactive"),
};

interface Scope {
  org: NinjaOrg;
  company: ResolvedCompany;
  devices: NinjaDevice[];
  configs: CwConfiguration[];
  result: DeviceMatchResult;
  typesUsed: string[];
}

async function loadScope(a: {
  ninja_org_id?: number;
  cw_company_id?: number;
  cw_types?: string[];
  include_inactive_configs: boolean;
}): Promise<Scope | string> {
  let org: NinjaOrg | undefined;
  let company: ResolvedCompany | undefined;
  if (a.ninja_org_id) {
    org = await ninja.organization(a.ninja_org_id);
    company = await companyForOrg(org);
    if (!company) return `Ninja org "${org.name}" (#${org.id}) isn't linked to a ConnectWise company. ${NO_MAPPING_HINT}`;
  } else if (a.cw_company_id) {
    const c = await cw.get<{ id: number; identifier: string; name: string }>(`company/companies/${a.cw_company_id}`, {
      fields: "id,identifier,name",
    });
    org = await orgForCompany(c.id, c.name);
    if (!org) return `ConnectWise company "${c.name}" (#${c.id}) isn't linked to a Ninja org. ${NO_MAPPING_HINT}`;
    company = { companyId: c.id, identifier: c.identifier, name: c.name, via: "mapping" };
  } else {
    return "Give ninja_org_id or cw_company_id.";
  }

  const [devices, allConfigs] = await Promise.all([ninja.devicesInOrg(org.id), cw.configurationsForCompany(company.companyId)]);
  const typesUsed = (a.cw_types?.length ? a.cw_types : [...new Set(Object.values(typeMap()))]).map((t) => t.toLowerCase());
  const configs = allConfigs.filter(
    (c) =>
      (a.include_inactive_configs || c.activeFlag !== false) &&
      (!c.type?.name || typesUsed.includes(c.type.name.toLowerCase())),
  );
  return { org, company, devices, configs, result: matchDevices(devices, configs), typesUsed };
}

export function registerDeviceTools(server: McpServer): void {
  server.registerTool(
    "bridge_compare_devices",
    {
      title: "Compare Ninja Devices With CW Configurations",
      description: `Reconcile one client's NinjaOne devices against its ConnectWise configurations (assets).

Matches each device to a configuration by serial number, then MAC address, then hostname, and reports:
  - matched pairs, with any field drift (serial, MAC, IP, OS, model) where CW is out of date
  - devices in Ninja with no CW configuration (missing from the PSA — not billed / not documented)
  - CW configurations with no Ninja device (retired, agent removed, or never onboarded)
  - conflicts where several Ninja devices look like the same CW configuration
Read-only. Use bridge_sync_configurations to fix what it finds.`,
      inputSchema: z.object({
        ...scopeSchema,
        detail: z.enum(["summary", "full"]).default("full").describe("'summary' gives counts only"),
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    safe(async (a) => {
      const s = await loadScope(a);
      if (typeof s === "string") return fail(s);
      const { org, company, devices, configs, result } = s;
      const drifted = result.matched.filter((p) => p.drift.length);

      const lines = [
        `# ${org.name} → ${company.name} [${company.identifier}]`,
        `${devices.length} Ninja devices · ${configs.length} CW configurations compared (types: ${s.typesUsed.join(", ")})`,
        `✅ matched ${result.matched.length} (${drifted.length} with drift) · ➕ Ninja-only ${result.ninjaOnly.length} · ➖ CW-only ${result.cwOnly.length}` +
          (result.conflicts.length ? ` · ⚠️ conflicts ${result.conflicts.length}` : ""),
        company.via !== "mapping" ? `\n_Company matched by name (${company.via}); save it with bridge_map_companies to make it permanent._` : "",
      ];

      if (a.detail === "full") {
        if (drifted.length) {
          lines.push("", "## Matched, but CW is out of date");
          for (const p of drifted) {
            lines.push(`- **${deviceName(p.device)}** ↔ CW #${p.config.id} "${p.config.name}" (by ${p.method})`);
            for (const d of p.drift) lines.push(`  - ${d.field}: CW \`${d.cw}\` → Ninja \`${d.ninja}\``);
          }
        }
        if (result.ninjaOnly.length) {
          lines.push("", "## In Ninja, missing from ConnectWise");
          for (const d of result.ninjaOnly) {
            const v = ninjaValues(d);
            lines.push(
              `- **${deviceName(d)}** (Ninja #${d.id}, ${d.nodeClass ?? "?"}) — ${v.osInfo ?? "OS ?"} · S/N ${v.serialNumber ?? "?"} · last seen ${fmtEpoch(d.lastContact)}`,
            );
          }
        }
        if (result.cwOnly.length) {
          lines.push("", "## In ConnectWise, no Ninja device (retired or not onboarded?)");
          for (const c of result.cwOnly) {
            lines.push(`- CW #${c.id} **${c.name}** (${c.type?.name ?? "?"}) — S/N ${c.serialNumber || "?"} · ${c.status?.name ?? ""}`);
          }
        }
        if (result.conflicts.length) {
          lines.push("", "## Conflicts — fix by hand");
          for (const c of result.conflicts) {
            lines.push(`- CW #${c.config.id} "${c.config.name}" matches: ${c.devices.map((d) => `${deviceName(d)} (#${d.id})`).join(", ")}`);
          }
        }
        if (result.matched.length && !drifted.length && !result.ninjaOnly.length) lines.push("", "Everything matched and CW is up to date. 👍");
      }

      return ok(lines.filter((l) => l !== "").join("\n"), {
        ninjaOrgId: org.id,
        cwCompanyId: company.companyId,
        matched: result.matched.map((p) => ({ deviceId: p.device.id, configId: p.config.id, method: p.method, drift: p.drift })),
        ninjaOnly: result.ninjaOnly.map((d) => ({ deviceId: d.id, name: deviceName(d), nodeClass: d.nodeClass })),
        cwOnly: result.cwOnly.map((c) => ({ configId: c.id, name: c.name, type: c.type?.name })),
        conflicts: result.conflicts.map((c) => ({ configId: c.config.id, deviceIds: c.devices.map((d) => d.id) })),
      });
    }),
  );

  server.registerTool(
    "bridge_sync_configurations",
    {
      title: "Sync Ninja Devices Into CW Configurations",
      description: `Push NinjaOne device data into one client's ConnectWise configurations.

  - create: add a CW configuration for each Ninja device that has none (type from the node-class map, e.g.
    WINDOWS_WORKSTATION → "Workstation"; devices whose type isn't mapped or doesn't exist in CW are skipped)
  - update: fill in / correct serial, MAC, IP, OS and model on matched configurations
Never deletes or deactivates anything, and never blanks a CW field because Ninja has no value.
dry_run defaults to TRUE — show the plan to the user, then run again with dry_run=false.
max_changes caps writes per call (default 25) to stay inside ConnectWise rate limits; re-run to continue.`,
      inputSchema: z.object({
        ...scopeSchema,
        mode: z.enum(["create", "update", "both"]).default("both"),
        fields: z.array(z.enum(SYNC_FIELDS)).optional().describe("Fields to update on matched configs (default: all five)"),
        device_ids: z.array(z.number().int()).optional().describe("Only these Ninja device IDs"),
        dry_run: z.boolean().default(true).describe("Preview only (default true)"),
        max_changes: z.number().int().min(1).max(200).default(25),
      }),
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    safe(async (a) => {
      const s = await loadScope(a);
      if (typeof s === "string") return fail(s);
      const { org, company, result } = s;
      const only = a.device_ids?.length ? new Set(a.device_ids) : undefined;
      const fields = new Set<SyncField>(a.fields?.length ? a.fields : SYNC_FIELDS);

      // Plan creates
      const tmap = typeMap();
      const cwTypes = a.mode === "update" ? [] : await cw.configurationTypes();
      const typeId = (name: string) => cwTypes.find((t) => !t.inactiveFlag && t.name.toLowerCase() === name.toLowerCase())?.id;
      let statusRef: { id: number } | undefined;
      if (a.mode !== "update") {
        const statuses = await cw.configurationStatuses();
        const want = defaultConfigStatus();
        const st = want
          ? statuses.find((x) => x.description.toLowerCase() === want.toLowerCase())
          : statuses.find((x) => x.defaultFlag && !x.closedFlag) ?? statuses.find((x) => /^active$/i.test(x.description));
        if (want && !st) return fail(`BRIDGE_CONFIG_STATUS "${want}" isn't a CW configuration status. Options: ${statuses.map((x) => x.description).join(", ")}`);
        if (st) statusRef = { id: st.id };
      }

      type Create = { device: NinjaDevice; body: Record<string, unknown>; typeName: string };
      const creates: Create[] = [];
      const skipped: string[] = [];
      if (a.mode !== "update") {
        for (const d of result.ninjaOnly) {
          if (only && !only.has(d.id)) continue;
          const tName = tmap[d.nodeClass ?? ""];
          if (!tName) { skipped.push(`${deviceName(d)} — node class ${d.nodeClass ?? "?"} has no type mapping (set BRIDGE_CONFIG_TYPE_MAP)`); continue; }
          const tId = typeId(tName);
          if (!tId) { skipped.push(`${deviceName(d)} — CW has no active configuration type "${tName}"`); continue; }
          const v = ninjaValues(d);
          const body: Record<string, unknown> = {
            name: deviceName(d).slice(0, 100),
            type: { id: tId },
            company: { id: company.companyId },
            serialNumber: v.serialNumber,
            macAddress: v.macAddress,
            ipAddress: v.ipAddress,
            osInfo: v.osInfo,
            modelNumber: v.modelNumber,
            notes: `Created from NinjaOne device #${d.id} by ninja-cw-bridge on ${new Date().toISOString().slice(0, 10)}.`,
          };
          if (statusRef) body.status = statusRef;
          for (const k of Object.keys(body)) if (body[k] === undefined) delete body[k];
          creates.push({ device: d, body, typeName: tName });
        }
      }

      type Update = { config: CwConfiguration; device: NinjaDevice; ops: Array<{ op: "replace"; path: string; value: unknown }>; desc: string[] };
      const updates: Update[] = [];
      if (a.mode !== "create") {
        for (const p of result.matched) {
          if (only && !only.has(p.device.id)) continue;
          const drift = p.drift.filter((d) => fields.has(d.field));
          if (!drift.length) continue;
          updates.push({
            config: p.config,
            device: p.device,
            ops: drift.map((d) => ({ op: "replace" as const, path: `/${d.field}`, value: d.ninja })),
            desc: drift.map((d) => `${d.field}: \`${d.cw}\` → \`${d.ninja}\``),
          });
        }
      }

      const planned = creates.length + updates.length;
      const header = `# Configuration sync — ${org.name} → ${company.name} [${company.identifier}]${a.dry_run ? " (DRY RUN)" : ""}`;
      if (!planned) {
        return ok([header, "", "Nothing to change.", ...(skipped.length ? ["", "## Skipped", ...skipped.map((x) => `- ${x}`)] : [])].join("\n"));
      }

      const lines = [header, ""];
      if (a.dry_run) {
        lines.push(`Would create ${creates.length} and update ${updates.length} configuration(s)${planned > a.max_changes ? ` — first ${a.max_changes} per run (max_changes)` : ""}.`, "");
        if (creates.length) {
          lines.push("## Create");
          for (const c of creates) lines.push(`- **${c.body.name}** as ${c.typeName} — S/N ${c.body.serialNumber ?? "?"} · ${c.body.osInfo ?? ""}`);
        }
        if (updates.length) {
          lines.push("", "## Update");
          for (const u of updates) lines.push(`- CW #${u.config.id} **${u.config.name}**: ${u.desc.join("; ")}`);
        }
        if (skipped.length) lines.push("", "## Skipped", ...skipped.map((x) => `- ${x}`));
        lines.push("", "Run again with dry_run=false to apply.");
        return ok(lines.join("\n"), { dryRun: true, creates: creates.length, updates: updates.length, skipped: skipped.length });
      }

      let budget = a.max_changes;
      const done: string[] = [];
      const errors: string[] = [];
      for (const c of creates) {
        if (budget-- <= 0) break;
        try {
          const created = await cw.post<CwConfiguration>("company/configurations", c.body);
          done.push(`➕ created CW #${created.id} **${created.name}** (${c.typeName})`);
        } catch (e) {
          errors.push(`${c.body.name}: ${describeError(e)}`);
        }
      }
      for (const u of updates) {
        if (budget-- <= 0) break;
        try {
          await cw.patch(`company/configurations/${u.config.id}`, u.ops);
          done.push(`✏️ updated CW #${u.config.id} **${u.config.name}**: ${u.desc.join("; ")}`);
        } catch (e) {
          errors.push(`CW #${u.config.id} ${u.config.name}: ${describeError(e)}`);
        }
      }
      const remaining = planned - done.length - errors.length;
      lines.push(`Applied ${done.length} change(s)${errors.length ? `, ${errors.length} failed` : ""}${remaining > 0 ? `, ${remaining} left — run again to continue` : ""}.`, "");
      lines.push(...done.map((d) => `- ${d}`));
      if (errors.length) lines.push("", "## Failed", ...errors.map((e) => `- ${e}`));
      if (skipped.length) lines.push("", "## Skipped", ...skipped.map((x) => `- ${x}`));
      return ok(lines.join("\n"), { dryRun: false, applied: done.length, failed: errors.length, remaining });
    }),
  );
}
