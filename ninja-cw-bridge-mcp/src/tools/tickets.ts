import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { ninja, deviceName, fmtEpoch, type NinjaAlert, type NinjaDevice, type NinjaOrg } from "../ninja.js";
import { cw, cwStr, type CwConfiguration, type CwTicket } from "../cw.js";
import { matchDevices, normalizeHost, ninjaValues } from "../match.js";
import { loadMappings, ticketPrefix, defaultBoard } from "../settings.js";
import { describeError } from "../http.js";
import { ok, fail, safe, companyForOrg, orgForCompany, NO_MAPPING_HINT, type ResolvedCompany } from "./common.js";

const SEVERITY_RANK: Record<string, number> = { NONE: 0, MINOR: 1, MODERATE: 2, MAJOR: 3, CRITICAL: 4 };
const sevRank = (s?: string) => SEVERITY_RANK[(s ?? "").toUpperCase()] ?? 0;
const sevIcon = (s?: string) => ["⚪", "🔵", "🟡", "🟠", "🔴"][sevRank(s)];

function alertTitle(a: NinjaAlert): string {
  const raw = a.subject || (a.message ?? "").split(/\r?\n/)[0] || a.sourceType || "Alert";
  return raw.replace(/\s+/g, " ").trim();
}

/** Ticket summary for an alert — also the de-duplication key. CW caps summary at 100 chars. */
export function alertSummary(device: NinjaDevice, a: NinjaAlert): string {
  return `${ticketPrefix()} ${deviceName(device)}: ${alertTitle(a)}`.slice(0, 100);
}

function alertTime(a: NinjaAlert): number | undefined {
  return a.createTime ?? a.created ?? a.updateTime;
}

async function findOpenDuplicate(companyId: number, summary: string): Promise<CwTicket | undefined> {
  // "contains" on the first 60 chars avoids CW's exact-match escaping quirks; then compare exactly.
  const probe = summary.slice(0, 60);
  const hits = await cw.openTicketsMatching(companyId, probe, 25);
  return hits.find((t) => t.summary.trim().toLowerCase() === summary.trim().toLowerCase());
}

export function registerTicketTools(server: McpServer): void {
  // ── Active alerts vs open tickets ──────────────────────────────────────────
  server.registerTool(
    "bridge_review_alerts",
    {
      title: "Review Ninja Alerts Against Open CW Tickets",
      description: `List active NinjaOne alerts and show, for each one, the linked ConnectWise company and whether an open ticket already exists for it.

Use this to triage: it tells you which alerts nobody has ticketed yet. Then create tickets with bridge_alert_to_ticket.
An alert counts as ticketed when an open ticket for that company has the summary bridge_alert_to_ticket would use
("[NinjaOne] <device>: <alert>", prefix set by BRIDGE_TICKET_PREFIX).`,
      inputSchema: z.object({
        ninja_org_id: z.number().int().optional().describe("Only this NinjaOne organization"),
        min_severity: z.enum(["NONE", "MINOR", "MODERATE", "MAJOR", "CRITICAL"]).default("NONE"),
        only_unticketed: z.boolean().default(false).describe("Hide alerts that already have an open ticket"),
        limit: z.number().int().min(1).max(500).default(100),
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    safe(async (a) => {
      const [alerts, devices, orgs, links] = await Promise.all([
        ninja.alerts(a.ninja_org_id ? `org = ${a.ninja_org_id}` : undefined),
        ninja.allDevices(),
        ninja.organizations(),
        loadMappings(),
      ]);
      const devById = new Map(devices.map((d) => [d.id, d]));
      const orgById = new Map(orgs.map((o) => [o.id, o]));

      const rows = alerts
        .filter((x) => sevRank(x.severity) >= SEVERITY_RANK[a.min_severity])
        .map((x) => ({ alert: x, device: x.deviceId ? devById.get(x.deviceId) : undefined }))
        .filter((r) => r.device && (!a.ninja_org_id || r.device.organizationId === a.ninja_org_id))
        .sort((p, q) => sevRank(q.alert.severity) - sevRank(p.alert.severity) || (alertTime(q.alert) ?? 0) - (alertTime(p.alert) ?? 0))
        .slice(0, a.limit) as Array<{ alert: NinjaAlert; device: NinjaDevice }>;

      // Resolve companies and pull open bridge tickets once per company.
      const companyByOrg = new Map<number, ResolvedCompany | undefined>();
      const openByCompany = new Map<number, CwTicket[]>();
      for (const r of rows) {
        const orgId = r.device.organizationId;
        if (!companyByOrg.has(orgId)) {
          const org = orgById.get(orgId);
          companyByOrg.set(orgId, org ? await companyForOrg(org, links) : undefined);
        }
        const comp = companyByOrg.get(orgId);
        if (comp && !openByCompany.has(comp.companyId)) {
          openByCompany.set(comp.companyId, await cw.openTicketsMatching(comp.companyId, ticketPrefix(), 500));
        }
      }

      const out: string[] = [];
      let unticketed = 0;
      let unmapped = 0;
      const structured: Array<Record<string, unknown>> = [];
      for (const r of rows) {
        const org = orgById.get(r.device.organizationId);
        const comp = companyByOrg.get(r.device.organizationId);
        const summary = alertSummary(r.device, r.alert);
        const ticket = comp
          ? openByCompany.get(comp.companyId)?.find((t) => t.summary.trim().toLowerCase() === summary.toLowerCase())
          : undefined;
        if (!comp) unmapped++;
        else if (!ticket) unticketed++;
        if (a.only_unticketed && (ticket || !comp)) continue;
        const state = !comp ? "⚠️ org not linked" : ticket ? `🎫 #${ticket.id} (${ticket.status?.name ?? "open"})` : "❗ no ticket";
        out.push(
          `- ${sevIcon(r.alert.severity)} **${deviceName(r.device)}** — ${alertTitle(r.alert)}\n  ${org?.name ?? "?"} · ${fmtEpoch(alertTime(r.alert))} · ${state} · uid \`${r.alert.uid}\``,
        );
        structured.push({ uid: r.alert.uid, deviceId: r.device.id, device: deviceName(r.device), severity: r.alert.severity, org: org?.name, cwCompanyId: comp?.companyId, ticketId: ticket?.id });
      }

      const header = [
        `# Active Ninja alerts (${rows.length}${rows.length === a.limit ? "+" : ""})`,
        `❗ no ticket ${unticketed} · ⚠️ org not linked ${unmapped} · 🎫 ticketed ${rows.length - unticketed - unmapped}`,
        "",
      ];
      if (!out.length) return ok(header.concat(["No alerts match."]).join("\n"));
      const tail = unmapped ? `\n\n${NO_MAPPING_HINT}` : "";
      return ok(header.concat(out).join("\n") + tail, { alerts: structured });
    }),
  );

  // ── Alert → ticket ────────────────────────────────────────────────────────
  server.registerTool(
    "bridge_alert_to_ticket",
    {
      title: "Create CW Ticket From A Ninja Alert",
      description: `Open a ConnectWise ticket for one active NinjaOne alert, filled in with device context.

The ticket goes to the CW company linked to the device's Ninja org, on board_name (or BRIDGE_TICKET_BOARD).
Its description carries the alert text, severity, time, device OS / serial / IP / last contact / last user and a
link to the device in NinjaOne. The matching CW configuration is attached when one is found.
De-duplication: if an open ticket with the same summary exists, on_duplicate decides — "note" (default) adds an
internal note that the alert fired again, "skip" does nothing, "create" opens a new ticket anyway.
Find alert uids with bridge_review_alerts. dry_run=true shows the ticket without creating it.`,
      inputSchema: z.object({
        alert_uid: z.string().min(1).describe("NinjaOne alert uid"),
        board_name: z.string().optional().describe("CW board (default BRIDGE_TICKET_BOARD)"),
        priority_name: z.string().optional().describe('CW priority name, e.g. "Priority 2 - High" (default: board default)'),
        type_name: z.string().optional().describe("CW ticket type on that board"),
        extra_notes: z.string().optional().describe("Text to add to the ticket description"),
        attach_configuration: z.boolean().default(true),
        on_duplicate: z.enum(["note", "skip", "create"]).default("note"),
        dry_run: z.boolean().default(false),
      }),
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    },
    safe(async (a) => {
      const board = a.board_name || defaultBoard();
      if (!board) return fail("No board given. Pass board_name or set BRIDGE_TICKET_BOARD.");

      const alert = (await ninja.alerts()).find((x) => x.uid === a.alert_uid);
      if (!alert) return fail(`No active NinjaOne alert with uid ${a.alert_uid} (it may have cleared). Use bridge_review_alerts.`);
      if (!alert.deviceId) return fail(`Alert ${a.alert_uid} isn't tied to a device, so there's no client to ticket it under.`);

      const device = await ninja.device(alert.deviceId);
      const org = await ninja.organization(device.organizationId);
      const company = await companyForOrg(org);
      if (!company) return fail(`Ninja org "${org.name}" isn't linked to a ConnectWise company. ${NO_MAPPING_HINT}`);

      const summary = alertSummary(device, alert);
      const dup = a.on_duplicate === "create" ? undefined : await findOpenDuplicate(company.companyId, summary);
      if (dup) {
        if (a.on_duplicate === "skip" || a.dry_run) {
          return ok(`Open ticket #${dup.id} already covers this alert ("${dup.summary}", ${dup.status?.name ?? "open"}).${a.dry_run && a.on_duplicate === "note" ? " Would add a re-fire note." : " Nothing created."}`, { ticketId: dup.id, duplicate: true });
        }
        await cw.addInternalNote(dup.id, `NinjaOne alert fired again at ${fmtEpoch(alertTime(alert))}:\n${alert.message ?? alertTitle(alert)}\n(alert uid ${alert.uid})`);
        return ok(`Open ticket #${dup.id} already covers this alert — added an internal note that it fired again.`, { ticketId: dup.id, duplicate: true, noted: true });
      }

      const [url, lastUser, configs] = await Promise.all([
        ninja.dashboardUrl(device.id),
        ninja.lastLoggedOnUser(device.id).catch(() => undefined),
        a.attach_configuration ? cw.configurationsForCompany(company.companyId) : Promise.resolve([] as CwConfiguration[]),
      ]);
      const config = configs.length ? matchDevices([device], configs).matched[0]?.config : undefined;
      const v = ninjaValues(device);

      const description = [
        `NinjaOne alert (${alert.severity ?? "unknown severity"}) on ${deviceName(device)}`,
        "",
        alert.message ?? alertTitle(alert),
        "",
        `Alert time: ${fmtEpoch(alertTime(alert))}`,
        `Alert uid: ${alert.uid}`,
        `Device: ${deviceName(device)} (Ninja #${device.id}, ${device.nodeClass ?? "?"}) — ${device.offline ? "OFFLINE" : "online"}, last contact ${fmtEpoch(device.lastContact)}`,
        `OS: ${v.osInfo ?? "?"}${device.os?.needsReboot ? " (reboot pending)" : ""}`,
        `Serial: ${v.serialNumber ?? "?"} · Model: ${v.modelNumber ?? "?"} · IP: ${v.ipAddress ?? "?"}`,
        lastUser ? `Last user: ${lastUser}` : "",
        url ? `NinjaOne: ${url}` : "",
        config ? `CW configuration: #${config.id} ${config.name}` : "",
        a.extra_notes ? `\n${a.extra_notes}` : "",
      ]
        .filter((l) => l !== "")
        .join("\n");

      const body: Record<string, unknown> = {
        summary,
        board: { name: board },
        company: { id: company.companyId },
        initialDescription: description,
      };
      if (a.priority_name) body.priority = { name: a.priority_name };
      if (a.type_name) body.type = { name: a.type_name };

      if (a.dry_run) {
        return ok(
          [`# Ticket preview (DRY RUN)`, `- **Company**: ${company.name} [${company.identifier}]`, `- **Board**: ${board}`, `- **Summary**: ${summary}`,
            a.priority_name ? `- **Priority**: ${a.priority_name}` : "", config ? `- **Attach**: CW config #${config.id} ${config.name}` : "- **Attach**: no matching configuration",
            "", "```", description, "```"].filter(Boolean).join("\n"),
          { dryRun: true, summary },
        );
      }

      const ticket = await cw.post<CwTicket>("service/tickets", body);
      let attachNote = "";
      if (config) {
        try {
          await cw.post(`service/tickets/${ticket.id}/configurations`, { id: config.id });
          attachNote = ` Attached configuration #${config.id} ${config.name}.`;
        } catch (e) {
          attachNote = ` (Couldn't attach configuration #${config.id}: ${describeError(e)})`;
        }
      }
      return ok(`Created ticket **#${ticket.id}** for ${company.name} on ${board}: "${summary}".${attachNote}`, { ticketId: ticket.id, configId: config?.id });
    }),
  );

  // ── Live device context on a ticket ────────────────────────────────────────
  server.registerTool(
    "bridge_ticket_device_context",
    {
      title: "Live Ninja Context For A CW Ticket",
      description: `Pull live NinjaOne data for the devices on a ConnectWise ticket — the "what's the state of this machine right now" view.

Devices come from the configurations attached to the ticket; if none are attached, device names mentioned in the
ticket summary are matched against the client's Ninja devices. For each device (up to max_devices): online state,
last contact, OS + pending reboot, last logged-on user, active alerts, low-disk volumes, pending OS patches and
antivirus status, plus the NinjaOne link. Set post_note=true to also save the summary on the ticket as an internal note.`,
      inputSchema: z.object({
        ticket_id: z.number().int().describe("ConnectWise service ticket ID"),
        post_note: z.boolean().default(false).describe("Also add the context to the ticket as an internal note"),
        max_devices: z.number().int().min(1).max(10).default(5),
      }),
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    },
    safe(async (a) => {
      const ticket = await cw.ticket(a.ticket_id);
      if (!ticket.company?.id) return fail(`Ticket #${a.ticket_id} has no company.`);
      const org = await orgForCompany(ticket.company.id, ticket.company.name);
      if (!org) return fail(`CW company "${ticket.company.name}" isn't linked to a Ninja org. ${NO_MAPPING_HINT}`);

      const [attached, devices] = await Promise.all([cw.ticketConfigurations(ticket.id), ninja.devicesInOrg(org.id)]);
      let found: NinjaDevice[] = [];
      let how = "";
      if (attached.length) {
        found = matchDevices(devices, attached).matched.map((p) => p.device);
        how = `from ${attached.length} attached configuration(s)`;
      }
      if (!found.length) {
        const words = new Set(ticket.summary.toLowerCase().split(/[^a-z0-9_-]+/).filter((w) => w.length >= 3));
        found = devices.filter((d) => [d.systemName, d.displayName, d.dnsName].some((n) => {
          const h = normalizeHost(n);
          return h && words.has(h);
        }));
        how = found.length ? "matched by name in the ticket summary" : "";
      }
      if (!found.length) {
        return ok(
          `Ticket #${ticket.id} "${ticket.summary}" (${ticket.company.name}): no Ninja device found — ${attached.length ? "attached configurations didn't match any Ninja device" : "no configurations attached and no device name in the summary"}. Attach the configuration (cw_attach_ticket_configuration) or name the device.`,
        );
      }
      const slice = found.slice(0, a.max_devices);
      const blocks = await Promise.all(slice.map((d) => deviceSnapshot(d)));

      const md = [`# Device context — ticket #${ticket.id} "${ticket.summary}"`, `${org.name} · ${found.length} device(s) ${how}${found.length > slice.length ? ` (showing ${slice.length})` : ""}`, "", ...blocks.map((b) => b.markdown)].join("\n");

      let noteMsg = "";
      if (a.post_note) {
        const plain = [`NinjaOne device snapshot ${new Date().toISOString().replace(/\.\d+Z$/, "Z")}`, "", ...blocks.map((b) => b.plain)].join("\n");
        try {
          await cw.addInternalNote(ticket.id, plain);
          noteMsg = "\n\n✅ Saved to the ticket as an internal note.";
        } catch (e) {
          noteMsg = `\n\n❌ Couldn't save the note: ${describeError(e)}`;
        }
      }
      return ok(md + noteMsg, { ticketId: ticket.id, devices: blocks.map((b) => b.data) });
    }),
  );

  // ── Tickets for a device ───────────────────────────────────────────────────
  server.registerTool(
    "bridge_device_tickets",
    {
      title: "Open CW Tickets For A Ninja Device",
      description: `Given a NinjaOne device (id or name), find its ConnectWise company and configuration and list the open tickets that mention it.

Tickets are found by the device name appearing in the summary (which includes every ticket made by bridge_alert_to_ticket).
Useful before acting on a machine: "is someone already working on this?"`,
      inputSchema: z.object({
        device_id: z.number().int().optional().describe("NinjaOne device ID"),
        device_name: z.string().optional().describe("Device name to search for (used when device_id is not given)"),
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    safe(async (a) => {
      let device: NinjaDevice | undefined;
      if (a.device_id) device = await ninja.device(a.device_id);
      else if (a.device_name) {
        const hits = await ninja.searchDevices(a.device_name, 10);
        const exact = hits.filter((d) => [d.systemName, d.displayName, d.dnsName].some((n) => normalizeHost(n) === normalizeHost(a.device_name)));
        const pick = exact.length === 1 ? exact : hits;
        if (!pick.length) return fail(`No NinjaOne device matches "${a.device_name}".`);
        if (pick.length > 1) return fail(`Several devices match "${a.device_name}": ${pick.map((d) => `${deviceName(d)} (#${d.id})`).join(", ")}. Pass device_id.`);
        device = pick[0];
      } else return fail("Give device_id or device_name.");

      const org: NinjaOrg = await ninja.organization(device.organizationId);
      const company = await companyForOrg(org);
      if (!company) return fail(`Ninja org "${org.name}" isn't linked to a ConnectWise company. ${NO_MAPPING_HINT}`);

      const name = deviceName(device);
      const [tickets, configs] = await Promise.all([
        cw.listAll<CwTicket>("service/tickets", {
          conditions: `closedFlag=false and company/id=${company.companyId} and summary contains ${cwStr(name)}`,
          fields: "id,summary,board,status,priority,owner,_info",
          orderBy: "id desc",
        }, 50),
        cw.configurationsForCompany(company.companyId),
      ]);
      const config = matchDevices([device], configs).matched[0]?.config;

      const lines = [
        `# ${name} (Ninja #${device.id}) — ${company.name} [${company.identifier}]`,
        config ? `CW configuration: #${config.id} ${config.name} (${config.type?.name ?? "?"})` : "CW configuration: none matched (see bridge_compare_devices)",
        "",
        tickets.length ? `## Open tickets mentioning ${name} (${tickets.length})` : `No open tickets mention ${name}.`,
        ...tickets.map((t) => `- #${t.id} **${t.summary}** — ${t.board?.name ?? "?"} · ${t.status?.name ?? "?"} · ${t.owner?.identifier ?? "unassigned"}`),
      ];
      return ok(lines.join("\n"), { deviceId: device.id, cwCompanyId: company.companyId, configId: config?.id, ticketIds: tickets.map((t) => t.id) });
    }),
  );
}

async function deviceSnapshot(d: NinjaDevice): Promise<{ markdown: string; plain: string; data: Record<string, unknown> }> {
  const settle = <T>(p: Promise<T>) => p.then((v) => ({ ok: true as const, v }), (e) => ({ ok: false as const, e }));
  const [full, alerts, volumes, patches, user, av, url] = await Promise.all([
    settle(ninja.device(d.id)),
    settle(ninja.deviceAlerts(d.id)),
    settle(ninja.volumes(d.id)),
    settle(ninja.pendingOsPatches(d.id)),
    settle(ninja.lastLoggedOnUser(d.id)),
    settle(ninja.antivirusStatus(d.id)),
    settle(ninja.dashboardUrl(d.id)),
  ]);
  const dev = full.ok ? full.v : d;
  const v = ninjaValues(dev);
  const lowDisk = volumes.ok
    ? volumes.v.filter((x) => x.capacity && x.freeSpace !== undefined && x.freeSpace / x.capacity < 0.1)
        .map((x) => `${x.name ?? x.label ?? "?"} ${((x.freeSpace! / x.capacity!) * 100).toFixed(0)}% free (${(x.freeSpace! / 1024 ** 3).toFixed(1)} GB)`)
    : undefined;
  const items: Array<[string, string]> = [
    ["Status", `${dev.offline ? "🔴 offline" : "🟢 online"} · last contact ${fmtEpoch(dev.lastContact)}`],
    ["OS", `${v.osInfo ?? "?"}${dev.os?.needsReboot ? " · ⚠️ reboot pending" : ""}`],
    ["Hardware", `${dev.system?.manufacturer ?? "?"} ${v.modelNumber ?? ""} · S/N ${v.serialNumber ?? "?"} · IP ${v.ipAddress ?? "?"}`],
    ["Last user", user.ok ? user.v ?? "unknown" : "n/a"],
    ["Alerts", alerts.ok ? (alerts.v.length ? alerts.v.map((x) => `${sevIcon(x.severity)} ${alertTitle(x)}`).join("; ") : "none") : "n/a"],
    ["Disk", lowDisk === undefined ? "n/a" : lowDisk.length ? `⚠️ ${lowDisk.join("; ")}` : "all volumes ≥10% free"],
    ["Pending OS patches", patches.ok ? String(patches.v.length) : "n/a"],
    ["Antivirus", av.ok ? (av.v.length ? av.v.map((x) => `${x.productName ?? "?"} (${x.productState ?? x.definitionStatus ?? "?"})`).join("; ") : "none reported") : "n/a"],
  ];
  if (url.ok && url.v) items.push(["NinjaOne", url.v]);
  const title = `${deviceName(dev)} (Ninja #${dev.id})`;
  return {
    markdown: [`## ${title}`, ...items.map(([k, val]) => `- **${k}**: ${val}`), ""].join("\n"),
    plain: [title, ...items.map(([k, val]) => `  ${k}: ${val.replace(/[🔴🟢⚠️⚪🔵🟡🟠]\s?/gu, "")}`), ""].join("\n"),
    data: { deviceId: dev.id, name: deviceName(dev), offline: dev.offline, lastContact: dev.lastContact, alerts: alerts.ok ? alerts.v.length : null, pendingPatches: patches.ok ? patches.v.length : null, lowDisk },
  };
}
