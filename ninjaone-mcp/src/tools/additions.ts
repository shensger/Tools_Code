/**
 * v1.3.0 additions:
 *   - Patch actions: trigger OS / software patch scans and installs on a device
 *   - Device network interfaces + fleet-wide network interface query
 *   - Fleet-wide custom field values and backup usage queries
 *   - Automation (script) library listing
 *   - Device dashboard link
 *
 * Endpoints (NinjaOne public API v2):
 *   POST /v2/device/{id}/patch/os/scan | /patch/os/apply
 *   POST /v2/device/{id}/patch/software/scan | /patch/software/apply
 *   GET  /v2/device/{id}/network-interfaces
 *   GET  /v2/queries/network-interfaces
 *   GET  /v2/queries/custom-fields
 *   GET  /v2/queries/backup/usage
 *   GET  /v2/automation/scripts
 *   GET  /v2/device/{id}/dashboard-url
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { getClient, handleApiError } from "../services/ninja-client.js";
import { textResult, jsonResult, cursorPaginationNote, unwrapCursorPage, ResponseFormat } from "../services/response-utils.js";
import { DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE } from "../constants.js";

const ResponseFormatSchema = z
  .nativeEnum(ResponseFormat)
  .default(ResponseFormat.MARKDOWN)
  .describe("Output format: 'markdown' for human-readable, 'json' for machine-readable");

const DeviceFilterField = z
  .string()
  .optional()
  .describe('NinjaOne device filter expression to scope devices, e.g. "organization = 5" or "class = WINDOWS_WORKSTATION"');

type Row = Record<string, unknown>;

/** Render a scalar / array / object value compactly for markdown output. */
function fmtVal(v: unknown): string {
  if (v === null || v === undefined || v === "") return "N/A";
  if (Array.isArray(v)) return v.length ? v.map(fmtVal).join(", ") : "N/A";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

function bytes(n: unknown): string {
  const v = typeof n === "number" ? n : Number(n);
  if (!Number.isFinite(v)) return "N/A";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let x = v;
  while (x >= 1024 && i < units.length - 1) {
    x /= 1024;
    i++;
  }
  return `${x.toFixed(i ? 1 : 0)} ${units[i]}`;
}

function interfaceLine(n: Row): string {
  const name = n["interfaceName"] ?? n["adapterName"] ?? "Interface";
  const parts = [
    `IP: ${fmtVal(n["ipAddress"])}`,
    `MAC: ${fmtVal(n["macAddress"])}`,
    `GW: ${fmtVal(n["defaultGateway"])}`,
    `DNS: ${fmtVal(n["dnsServers"])}`,
  ];
  if (n["linkSpeed"] !== undefined) parts.push(`Speed: ${fmtVal(n["linkSpeed"])}`);
  if (n["status"] !== undefined) parts.push(`Status: ${fmtVal(n["status"])}`);
  if (n["interfaceType"] !== undefined) parts.push(`Type: ${fmtVal(n["interfaceType"])}`);
  const adapterName = typeof n["adapterName"] === "string" ? n["adapterName"] : "";
  const adapter = adapterName && adapterName !== name && !/^\{[0-9A-F-]+\}$/i.test(adapterName) ? ` (${adapterName})` : "";
  return `- **${name}**${adapter} — ${parts.join(" | ")}`;
}

export function registerAdditionTools(server: McpServer): void {
  // ── Patch scan / apply ─────────────────────────────────────────────────────

  const patchAction = (kind: "os" | "software", action: "scan" | "apply") => {
    const isApply = action === "apply";
    const label = kind === "os" ? "OS" : "Software";
    server.registerTool(
      `ninjaone_${action}_device_${kind}_patches`,
      {
        title: `${isApply ? "Install" : "Scan For"} ${label} Patches On A Device`,
        description: isApply
          ? `Trigger an immediate ${label} patch install on one device (NinjaOne "Run ${label} patch apply").

Installs the patches that the device's policy has APPROVED — it does not approve or reject anything
itself. Depending on the policy's reboot settings the device MAY REBOOT afterwards, so confirm with
the user before running this on servers or during business hours. The device must be online.

Run ninjaone_scan_device_${kind}_patches first if the patch list may be stale, and check
ninjaone_get_device_${kind === "os" ? "os" : "software"}_patches to see what will be installed. Progress shows up in
ninjaone_get_device_jobs / ninjaone_get_device_activities; results in
ninjaone_get_device_${kind === "os" ? "os" : "software"}_patch_installs.

Args:
  - device_id (number): The device ID`
          : `Trigger an immediate ${label} patch scan on one device (NinjaOne "Run ${label} patch scan").

Refreshes the device's list of available/pending ${label.toLowerCase()} patches without installing anything.
Safe to run any time the device is online. Check results afterwards with
ninjaone_get_device_${kind === "os" ? "os" : "software"}_patches (allow a few minutes for the scan to finish).

Args:
  - device_id (number): The device ID`,
        inputSchema: z.object({
          device_id: z.number().int().describe("The device ID"),
        }),
        annotations: {
          readOnlyHint: false,
          destructiveHint: isApply,
          idempotentHint: !isApply,
          openWorldHint: true,
        },
      },
      async ({ device_id }) => {
        try {
          await getClient().post(`/device/${device_id}/patch/${kind}/${action}`);
          return textResult(
            isApply
              ? `✅ ${label} patch install triggered on device ${device_id}. Approved patches will install per policy (the device may reboot). Track progress with ninjaone_get_device_jobs.`
              : `✅ ${label} patch scan triggered on device ${device_id}. Give it a few minutes, then check ninjaone_get_device_${kind === "os" ? "os" : "software"}_patches.`
          );
        } catch (err) {
          return textResult(handleApiError(err));
        }
      }
    );
  };
  patchAction("os", "scan");
  patchAction("os", "apply");
  patchAction("software", "scan");
  patchAction("software", "apply");

  // ── Device network interfaces ──────────────────────────────────────────────

  server.registerTool(
    "ninjaone_get_device_network_interfaces",
    {
      title: "Get Device Network Interfaces",
      description: `Get the network adapters on one device — IP addresses, MAC, default gateway, DNS servers,
link speed and status. Useful for troubleshooting connectivity or confirming which VLAN/subnet a
device is on. For a fleet-wide view, use ninjaone_query_network_interfaces.

Args:
  - device_id (number): The device ID
  - response_format ('markdown' | 'json'): Output format (default: 'markdown')`,
      inputSchema: z.object({
        device_id: z.number().int().describe("The device ID"),
        response_format: ResponseFormatSchema,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async ({ device_id, response_format }) => {
      try {
        const result = await getClient().get<Row[] | { results?: Row[] }>(`/device/${device_id}/network-interfaces`);
        const { entries } = unwrapCursorPage(result);
        if (!entries.length) return textResult(`No network interfaces reported for device ${device_id}.`);
        if (response_format === ResponseFormat.JSON) return jsonResult({ device_id, count: entries.length, interfaces: entries });
        const lines = [`# Network Interfaces — Device ${device_id} (${entries.length})`, "", ...entries.map(interfaceLine)];
        return textResult(lines.join("\n"));
      } catch (err) {
        return textResult(handleApiError(err));
      }
    }
  );

  server.registerTool(
    "ninjaone_query_network_interfaces",
    {
      title: "Query Network Interfaces (Fleet-Wide)",
      description: `Query network interfaces across many devices — e.g. find which device has a given IP or MAC,
or list every device on a subnet. Scope with device_filter; ip_or_mac is applied client-side.

Args:
  - device_filter (string, optional): NinjaOne device filter, e.g. "organization = 5"
  - ip_or_mac (string, optional): Client-side filter — only interfaces whose IP or MAC contains this text (e.g. "10.10.220." or "00:1A:2B")
  - page_size (number, optional): Results per page, max ${MAX_PAGE_SIZE} (default: ${DEFAULT_PAGE_SIZE})
  - cursor (string, optional): Pagination cursor from previous response
  - response_format ('markdown' | 'json'): Output format (default: 'markdown')`,
      inputSchema: z.object({
        device_filter: DeviceFilterField,
        ip_or_mac: z.string().optional().describe("Client-side filter on IP or MAC (substring, case-insensitive)"),
        page_size: z.number().int().min(1).max(MAX_PAGE_SIZE).default(DEFAULT_PAGE_SIZE).describe("Results per page"),
        cursor: z.string().optional().describe("Pagination cursor from previous response"),
        response_format: ResponseFormatSchema,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    async ({ device_filter, ip_or_mac, page_size, cursor, response_format }) => {
      try {
        const params: Record<string, unknown> = { pageSize: page_size };
        if (device_filter) params["df"] = device_filter;
        if (cursor) params["cursor"] = cursor;
        const result = await getClient().get<{ results?: Row[]; cursor?: string } | Row[]>("/queries/network-interfaces", params);
        let { entries, nextCursor } = unwrapCursorPage(result);
        if (ip_or_mac) {
          const needle = ip_or_mac.toLowerCase();
          entries = entries.filter((n) => `${fmtVal(n["ipAddress"])} ${fmtVal(n["macAddress"])}`.toLowerCase().includes(needle));
        }
        const hasMore = nextCursor !== undefined;
        if (!entries.length) {
          return textResult(`No network interfaces matched on this page.${hasMore ? cursorPaginationNote(hasMore, nextCursor) : ""}`);
        }
        if (response_format === ResponseFormat.JSON) {
          return jsonResult({ count: entries.length, has_more: hasMore, next_cursor: nextCursor, interfaces: entries });
        }
        const lines = [`# Network Interfaces (${entries.length}${hasMore ? "+" : ""})`, ""];
        for (const n of entries) lines.push(`${interfaceLine(n)} | Device: ${fmtVal(n["deviceId"])}`);
        lines.push(cursorPaginationNote(hasMore, nextCursor));
        return textResult(lines.join("\n"));
      } catch (err) {
        return textResult(handleApiError(err));
      }
    }
  );

  // ── Fleet-wide custom field values ─────────────────────────────────────────

  server.registerTool(
    "ninjaone_query_custom_fields",
    {
      title: "Query Device Custom Field Values (Fleet-Wide)",
      description: `Get custom field values for many devices at once — e.g. check a "BitLocker Recovery Key
Escrowed" or "Warranty Expiry" field across a whole client. Only fields whose API permission is
Read Only or Read/Write are returned. For one device, use ninjaone_get_device_custom_fields.

Args:
  - fields (string[], required): Custom field names to return (the field's API name, e.g. "bitlockerStatus")
  - device_filter (string, optional): NinjaOne device filter, e.g. "organization = 5"
  - updated_after (string, optional): ISO date — only values updated after this
  - page_size (number, optional): Results per page, max ${MAX_PAGE_SIZE} (default: ${DEFAULT_PAGE_SIZE})
  - cursor (string, optional): Pagination cursor from previous response
  - response_format ('markdown' | 'json'): Output format (default: 'markdown')`,
      inputSchema: z.object({
        fields: z.array(z.string().min(1)).min(1).describe("Custom field API names to return"),
        device_filter: DeviceFilterField,
        updated_after: z.string().optional().describe("ISO date, e.g. '2026-11-01'"),
        page_size: z.number().int().min(1).max(MAX_PAGE_SIZE).default(DEFAULT_PAGE_SIZE).describe("Results per page"),
        cursor: z.string().optional().describe("Pagination cursor from previous response"),
        response_format: ResponseFormatSchema,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    async ({ fields, device_filter, updated_after, page_size, cursor, response_format }) => {
      try {
        const params: Record<string, unknown> = { pageSize: page_size, fields: fields.join(",") };
        if (device_filter) params["df"] = device_filter;
        if (cursor) params["cursor"] = cursor;
        if (updated_after) {
          const ts = Date.parse(updated_after);
          if (Number.isNaN(ts)) return textResult(`Error: updated_after "${updated_after}" is not a valid date.`);
          params["updatedAfter"] = Math.floor(ts / 1000);
        }
        const result = await getClient().get<{ results?: Row[]; cursor?: string } | Row[]>("/queries/custom-fields", params);
        const { entries, nextCursor } = unwrapCursorPage(result);
        const hasMore = nextCursor !== undefined;
        if (!entries.length) return textResult("No custom field values found. Check the field API names and that each field's API permission is Read Only or Read/Write.");
        if (response_format === ResponseFormat.JSON) {
          return jsonResult({ count: entries.length, has_more: hasMore, next_cursor: nextCursor, devices: entries });
        }
        const lines = [`# Custom Fields: ${fields.join(", ")} (${entries.length}${hasMore ? "+" : ""} devices)`, ""];
        for (const e of entries) {
          const vals = (e["fields"] && typeof e["fields"] === "object" ? e["fields"] : {}) as Row;
          const shown = fields.map((f) => `${f}: ${fmtVal(vals[f])}`).join(" | ");
          lines.push(`- Device ${fmtVal(e["deviceId"])} — ${shown}`);
        }
        lines.push(cursorPaginationNote(hasMore, nextCursor));
        return textResult(lines.join("\n"));
      } catch (err) {
        return textResult(handleApiError(err));
      }
    }
  );

  // ── Backup usage ───────────────────────────────────────────────────────────

  server.registerTool(
    "ninjaone_query_backup_usage",
    {
      title: "Query NinjaOne Backup Usage (Fleet-Wide)",
      description: `Get NinjaOne Backup storage usage per device — local and cloud revision sizes. Useful for
client reports and spotting devices with no backup data. Only devices with NinjaOne Backup appear.

Args:
  - device_filter (string, optional): NinjaOne device filter, e.g. "organization = 5"
  - include_deleted_devices (boolean, optional): Include usage for deleted devices (default: false)
  - page_size (number, optional): Results per page, max ${MAX_PAGE_SIZE} (default: ${DEFAULT_PAGE_SIZE})
  - cursor (string, optional): Pagination cursor from previous response
  - response_format ('markdown' | 'json'): Output format (default: 'markdown')`,
      inputSchema: z.object({
        device_filter: DeviceFilterField,
        include_deleted_devices: z.boolean().default(false).describe("Include deleted devices"),
        page_size: z.number().int().min(1).max(MAX_PAGE_SIZE).default(DEFAULT_PAGE_SIZE).describe("Results per page"),
        cursor: z.string().optional().describe("Pagination cursor from previous response"),
        response_format: ResponseFormatSchema,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    async ({ device_filter, include_deleted_devices, page_size, cursor, response_format }) => {
      try {
        const params: Record<string, unknown> = { pageSize: page_size };
        if (device_filter) params["df"] = device_filter;
        if (cursor) params["cursor"] = cursor;
        if (include_deleted_devices) params["includeDeletedDevices"] = true;
        const result = await getClient().get<{ results?: Row[]; cursor?: string } | Row[]>("/queries/backup/usage", params);
        const { entries, nextCursor } = unwrapCursorPage(result);
        const hasMore = nextCursor !== undefined;
        if (!entries.length) return textResult("No NinjaOne Backup usage found for the selected devices.");
        if (response_format === ResponseFormat.JSON) {
          return jsonResult({ count: entries.length, has_more: hasMore, next_cursor: nextCursor, usage: entries });
        }
        const lines = [`# Backup Usage (${entries.length}${hasMore ? "+" : ""} devices)`, ""];
        // Each row is a device record with usage under references.backupUsage (sizes in bytes).
        let noData = 0;
        for (const e of entries) {
          const ref = (e["references"] && typeof e["references"] === "object" ? e["references"] : {}) as Row;
          const u = (ref["backupUsage"] && typeof ref["backupUsage"] === "object" ? ref["backupUsage"] : {}) as Row;
          const name = e["systemName"] ?? e["displayName"] ?? e["dnsName"] ?? `Device ${fmtVal(e["id"] ?? e["deviceId"])}`;
          const total = ["localTotalSize", "cloudTotalSize", "revisionsTotalSize"].reduce((s, k) => s + (Number(u[k]) || 0), 0);
          if (!total) noData++;
          lines.push(
            `- **${name}** (ID ${fmtVal(e["id"] ?? e["deviceId"])}, org ${fmtVal(e["organizationId"])})${e["deleted"] ? " [deleted]" : ""} — ` +
              (total
                ? `Local: ${bytes(u["localTotalSize"])} | Cloud: ${bytes(u["cloudTotalSize"])} | Revisions: ${bytes(u["revisionsTotalSize"])}`
                : "⚠ no backup data")
          );
        }
        if (noData) lines.splice(1, 0, `${noData} of ${entries.length} device(s) on this page have no backup data.`);
        lines.push(cursorPaginationNote(hasMore, nextCursor));
        return textResult(lines.join("\n"));
      } catch (err) {
        return textResult(handleApiError(err));
      }
    }
  );

  // ── Automation library ─────────────────────────────────────────────────────

  server.registerTool(
    "ninjaone_list_automation_scripts",
    {
      title: "List Automation Library Scripts",
      description: `List scripts in the NinjaOne Automation Library (Administration → Library → Automation),
including built-in scripts — e.g. to find a script's ID by name before running it.

Note: whether a given script can run on a specific device still depends on that device's OS and
policy. Before ninjaone_run_script_or_action, confirm with ninjaone_get_device_scripting_options.

Args:
  - name (string, optional): Client-side filter — only scripts whose name contains this text
  - language (string, optional): Client-side filter on script language, e.g. "powershell", "shellscript"
  - lang (string, optional): Language tag for built-in script names, e.g. "en"
  - response_format ('markdown' | 'json'): Output format (default: 'markdown')`,
      inputSchema: z.object({
        name: z.string().optional().describe("Client-side name filter (substring, case-insensitive)"),
        language: z.string().optional().describe("Client-side script language filter, e.g. 'powershell'"),
        lang: z.string().optional().describe("Language tag for built-in script names, e.g. 'en'"),
        response_format: ResponseFormatSchema,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async ({ name, language, lang, response_format }) => {
      try {
        const params: Record<string, unknown> = {};
        if (lang) params["lang"] = lang;
        const result = await getClient().get<Row[] | { results?: Row[] }>("/automation/scripts", params);
        let { entries } = unwrapCursorPage(result);
        if (name) {
          const needle = name.toLowerCase();
          entries = entries.filter((s) => String(s["name"] ?? "").toLowerCase().includes(needle));
        }
        if (language) {
          const needle = language.toLowerCase();
          entries = entries.filter((s) => String(s["language"] ?? "").toLowerCase().includes(needle));
        }
        if (!entries.length) return textResult("No automation scripts matched.");
        if (response_format === ResponseFormat.JSON) return jsonResult({ count: entries.length, scripts: entries });
        const lines = [`# Automation Library (${entries.length})`, ""];
        for (const s of entries) {
          const params = Array.isArray(s["scriptParameters"]) && s["scriptParameters"].length ? " | has parameters" : "";
          lines.push(
            `- **${fmtVal(s["name"])}** (ID ${fmtVal(s["id"])}) — ${fmtVal(s["language"])} | OS: ${fmtVal(s["operatingSystems"])}${params}` +
              (s["description"] ? `\n  ${String(s["description"]).slice(0, 200)}` : "")
          );
        }
        return textResult(lines.join("\n"));
      } catch (err) {
        return textResult(handleApiError(err));
      }
    }
  );

  // ── Device dashboard link ──────────────────────────────────────────────────

  server.registerTool(
    "ninjaone_get_device_link",
    {
      title: "Get Device Dashboard Link",
      description: `Get the NinjaOne web dashboard URL for a device — handy for putting a clickable link in a
ConnectWise ticket note or report.

Args:
  - device_id (number): The device ID`,
      inputSchema: z.object({
        device_id: z.number().int().describe("The device ID"),
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async ({ device_id }) => {
      try {
        const result = await getClient().get<{ url?: string } | string>(`/device/${device_id}/dashboard-url`);
        const url = typeof result === "string" ? result : result?.url;
        return textResult(url ? `Device ${device_id}: ${url}` : `No dashboard URL returned for device ${device_id}.`);
      } catch (err) {
        return textResult(handleApiError(err));
      }
    }
  );
}
