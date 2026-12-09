/**
 * v1.4.0 additions (checked against the live NinjaOne API spec after release v16.0.20, Dec 2026):
 *
 *   Fleet reports     GET /v2/queries/{disks,volumes,processors,raid-controllers,raid-drives,
 *                         windows-services,policy-overrides,scoped-custom-fields}
 *   Backup            GET /v2/backup/jobs, /v2/backup/integrity-check-jobs
 *   Users & system    GET /v2/users, /v2/user/technicians, /v2/user/end-users, /v2/user/roles,
 *                         /v2/organization/{id}/end-users, /v2/activities, /v2/tasks, /v2/contacts,
 *                         /v2/notification-channels, /v2/vulnerability/scan-groups,
 *                         /v2/device/{id}/geolocation/history
 *   Device actions    POST /v2/device/{id}/decommission, POST|DELETE /v2/device/{id}/owner[/{uid}],
 *                     POST /v2/device/{id}/windows-service/{svc}/configure, PUT /v2/tag/device/{id}
 *   Installers        GET /v2/organization/{id}/location/{lid}/installer/{type},
 *                     POST /v2/organization/generate-installer
 *   Ticketing         POST /v2/ticketing/ticket/{id}/comment, GET /v2/ticketing/attributes,
 *                     GET /v2/ticketing/ticket-form/{id}
 *   Custom fields     GET|PATCH /v2/organization/{id}/location/{lid}/custom-fields,
 *                     GET|PATCH /v2/system/custom-fields
 *   Documentation     GET /v2/knowledgebase/{organization,global}/articles, /v2/knowledgebase/article/{id},
 *                         /v2/knowledgebase/folder, /v2/organization/documents, /v2/document-templates,
 *                         /v2/organization/checklists, /v2/organization/checklist/{id}
 *   Assets            GET /v2/tag, /v2/software-license/licenses, /v2/software-license/{id}/assignments,
 *                     POST /v2/itam/unmanaged-device, POST /v2/itam/unmanaged-device/{id}/decommission
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { getClient, handleApiError } from "../services/ninja-client.js";
import {
  textResult,
  jsonResult,
  cursorPaginationNote,
  unwrapCursorPage,
  fmtTs,
  ResponseFormat,
  ToolResult,
} from "../services/response-utils.js";
import { DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, CHARACTER_LIMIT } from "../constants.js";

type Row = Record<string, unknown>;

const ResponseFormatSchema = z
  .nativeEnum(ResponseFormat)
  .default(ResponseFormat.MARKDOWN)
  .describe("Output format: 'markdown' for human-readable, 'json' for machine-readable");

const DeviceFilterField = z
  .string()
  .optional()
  .describe('NinjaOne device filter expression to scope devices, e.g. "organization = 5" or "class = WINDOWS_SERVER"');

const READ = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } as const;
const WRITE = { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true } as const;
const DESTRUCTIVE = { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true } as const;

// ─── Formatting helpers ──────────────────────────────────────────────────────

function fmtVal(v: unknown): string {
  if (v === null || v === undefined || v === "") return "N/A";
  if (Array.isArray(v)) return v.length ? v.map(fmtVal).join(", ") : "none";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

function bytes(n: unknown): string {
  const v = typeof n === "number" ? n : Number(n);
  if (!Number.isFinite(v)) return "N/A";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0;
  let x = v;
  while (x >= 1024 && i < units.length - 1) {
    x /= 1024;
    i++;
  }
  return `${x.toFixed(i ? 1 : 0)} ${units[i]}`;
}

/** Epoch seconds (or ms) → ISO; strings pass through. */
function when(v: unknown): string {
  if (v === null || v === undefined || v === "") return "N/A";
  if (typeof v === "number") return fmtTs(v > 1e12 ? v / 1000 : v);
  return String(v);
}

type Field = { key: string; label: string; fmt?: (v: unknown, row: Row) => string };

/** One bullet per row: "Label: value | ..." for each present field. */
function rowsMarkdown(title: string, rows: Row[], fields: Field[], footer = ""): string {
  const lines = [`# ${title} (${rows.length})`, ""];
  for (const r of rows) {
    const parts = fields
      .map((f) => {
        const v = r[f.key];
        if (v === undefined || v === null || v === "") return null;
        return `${f.label}: ${f.fmt ? f.fmt(v, r) : fmtVal(v)}`;
      })
      .filter((p): p is string => p !== null);
    lines.push(`- ${parts.join(" | ")}`);
  }
  if (footer) lines.push(footer);
  return capText(lines.join("\n"));
}

/** Keep markdown output under the response size limit. */
function capText(text: string): string {
  if (text.length <= CHARACTER_LIMIT) return text;
  return text.slice(0, CHARACTER_LIMIT) + "\n\n[Truncated — use a smaller page_size, add filters, or response_format='json'.]";
}

/** Summarize a custom-field map: populated count plus the first few name=value pairs, each shortened. */
function fieldSummary(v: unknown, max = 8): string {
  if (!v || typeof v !== "object") return fmtVal(v);
  const entries = Object.entries(v as Row).filter(([, x]) => x !== null && x !== undefined && x !== "");
  const shown = entries.slice(0, max).map(([k, x]) => {
    let s = typeof x === "object" ? JSON.stringify(x) : String(x);
    s = s.replace(/\s+/g, " ");
    if (s.length > 60) s = s.slice(0, 57) + "...";
    return `${k}=${s}`;
  });
  const more = entries.length > max ? ` (+${entries.length - max} more)` : "";
  return `${entries.length} set: ${shown.join("; ")}${more}`;
}

/** Single-object detail view. */
function detailMarkdown(title: string, obj: Row, skip: string[] = []): string {
  const lines = [`# ${title}`, ""];
  for (const [k, v] of Object.entries(obj)) {
    if (skip.includes(k) || v === null || v === undefined || v === "") continue;
    if (typeof v === "object" && !Array.isArray(v)) {
      lines.push(`- **${k}**:`, "```json", JSON.stringify(v, null, 2), "```");
    } else if (typeof v === "number" && /(Time|Date|At|Timestamp|^created|^lastRun)$/i.test(k)) {
      lines.push(`- **${k}**: ${when(v)}`);
    } else {
      lines.push(`- **${k}**: ${fmtVal(v)}`);
    }
  }
  return capText(lines.join("\n"));
}

/** Pull the row array out of a response that may be a bare array or wrap it in a property. */
function asRows(data: unknown): Row[] {
  if (Array.isArray(data)) return data as Row[];
  if (data && typeof data === "object") {
    for (const k of ["results", "data", "items", "licenses", "assignments", "tags", "activities", "users"]) {
      const v = (data as Row)[k];
      if (Array.isArray(v)) return v as Row[];
    }
    const firstArr = Object.values(data as Row).find(Array.isArray);
    if (firstArr) return firstArr as Row[];
  }
  return [];
}

function stripHtml(html: string): string {
  return html
    .replace(/<(br|\/p|\/div|\/li|\/h\d)\s*\/?>/gi, "\n")
    .replace(/<li[^>]*>/gi, "- ")
    .replace(/<[^>]+>/g, "")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function oneLine(s: string): string {
  return s.split(/\n+/).map((x) => x.trim()).filter(Boolean).join(" / ");
}

async function run(fn: () => Promise<ToolResult>): Promise<ToolResult> {
  try {
    return await fn();
  } catch (err) {
    return textResult(handleApiError(err));
  }
}

const csv = (v: number[] | string[] | undefined) => (v && v.length ? v.join(",") : undefined);

function clean(params: Row): Row {
  const out: Row = {};
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") out[k] = v;
  return out;
}

// ─── Registration ────────────────────────────────────────────────────────────

export function registerV14Tools(server: McpServer): void {
  // ── Fleet-wide cursor-paginated reports ───────────────────────────────────

  type QueryDef = {
    tool: string;
    title: string;
    path: string;
    blurb: string;
    fields: Field[];
    extra?: Record<string, z.ZodTypeAny>;
    extraDoc?: string;
    mapExtra?: (args: Row) => Row;
    noDf?: boolean;
  };

  const queryDefs: QueryDef[] = [
    {
      tool: "ninjaone_query_disks",
      title: "Query Physical Disks (Fleet-Wide)",
      path: "/queries/disks",
      blurb: "Physical disk inventory across devices: model, serial, size, media type (SSD/HDD), interface, SMART capability and status. Good for finding failing or undersized disks fleet-wide.",
      fields: [
        { key: "deviceId", label: "Device" },
        { key: "model", label: "Model" },
        { key: "size", label: "Size", fmt: bytes },
        { key: "mediaType", label: "Media" },
        { key: "interfaceType", label: "Interface" },
        { key: "status", label: "Status" },
        { key: "smartCapable", label: "SMART" },
        { key: "serialNumber", label: "Serial" },
      ],
    },
    {
      tool: "ninjaone_query_volumes",
      title: "Query Disk Volumes (Fleet-Wide)",
      path: "/queries/volumes",
      blurb: "Volume inventory across devices: drive letter, label, file system, capacity, free space and BitLocker status. Use it for low-disk-space sweeps and BitLocker compliance checks.",
      fields: [
        { key: "deviceId", label: "Device" },
        { key: "driveLetter", label: "Drive" },
        { key: "label", label: "Label" },
        { key: "fileSystem", label: "FS" },
        { key: "capacity", label: "Capacity", fmt: bytes },
        {
          key: "freeSpace",
          label: "Free",
          fmt: (v, r) => {
            const cap = Number(r["capacity"]);
            const free = Number(v);
            const pct = cap > 0 ? ` (${((free / cap) * 100).toFixed(0)}%)` : "";
            return `${bytes(v)}${pct}`;
          },
        },
        { key: "bitLockerStatus", label: "BitLocker" },
      ],
      extra: { include: z.string().optional().describe("Extra data to include, e.g. 'bl' for BitLocker details") },
      extraDoc: "  - include (string, optional): Extra data to include, e.g. 'bl' for BitLocker details",
      mapExtra: (a) => ({ include: a["include"] }),
    },
    {
      tool: "ninjaone_query_processors",
      title: "Query Processors (Fleet-Wide)",
      path: "/queries/processors",
      blurb: "CPU inventory across devices: name, architecture, cores/logical cores and clock speed. Useful for hardware refresh planning (e.g. Windows 11 eligibility).",
      fields: [
        { key: "deviceId", label: "Device" },
        { key: "name", label: "CPU" },
        { key: "numCores", label: "Cores" },
        { key: "numLogicalCores", label: "Threads" },
        { key: "maxClockSpeed", label: "Max MHz", fmt: (v) => String(Math.round(Number(v) / 1e6) || v) },
        { key: "architecture", label: "Arch" },
      ],
    },
    {
      tool: "ninjaone_query_raid_controllers",
      title: "Query RAID Controllers (Fleet-Wide)",
      path: "/queries/raid-controllers",
      blurb: "RAID controller inventory: model, firmware/driver versions, health, backup battery status and drive counts. Use it to spot degraded controllers or failed cache batteries on servers.",
      fields: [
        { key: "deviceId", label: "Device" },
        { key: "manufacturer", label: "Mfr" },
        { key: "model", label: "Model" },
        { key: "systemHealthStatus", label: "Health" },
        { key: "backupBatteryStatus", label: "Battery" },
        { key: "firmwareVersion", label: "FW" },
        { key: "driverVersion", label: "Driver" },
        { key: "physicalDriveCount", label: "PDs" },
        { key: "virtualDriveCount", label: "VDs" },
      ],
    },
    {
      tool: "ninjaone_query_raid_drives",
      title: "Query RAID Physical Drives (Fleet-Wide)",
      path: "/queries/raid-drives",
      blurb: "Physical drives behind RAID controllers: model, serial, size, media type, slot/location and status. Use it to find failed or predictive-failure drives on servers.",
      fields: [
        { key: "deviceId", label: "Device" },
        { key: "model", label: "Model" },
        { key: "size", label: "Size", fmt: bytes },
        { key: "mediaType", label: "Media" },
        { key: "status", label: "Status" },
        { key: "location", label: "Slot" },
        { key: "serial", label: "Serial" },
      ],
    },
    {
      tool: "ninjaone_query_windows_services",
      title: "Query Windows Services (Fleet-Wide)",
      path: "/queries/windows-services",
      blurb: "Windows services across devices, filterable by service name and state. Example: find every device where a given agent service (e.g. 'CSFalconService') is STOPPED.",
      fields: [
        { key: "deviceId", label: "Device" },
        { key: "name", label: "Service" },
        { key: "displayName", label: "Display" },
        { key: "state", label: "State" },
        { key: "startType", label: "Start" },
        { key: "userName", label: "Runs as" },
      ],
      extra: {
        name: z.string().optional().describe("Service name to match (server-side)"),
        state: z
          .enum(["UNKNOWN", "STOPPED", "START_PENDING", "RUNNING", "STOP_PENDING", "PAUSE_PENDING", "PAUSED", "CONTINUE_PENDING"])
          .optional()
          .describe("Only services in this state"),
      },
      extraDoc: "  - name (string, optional): Service name to match\n  - state (enum, optional): RUNNING, STOPPED, PAUSED, ...",
      mapExtra: (a) => ({ name: a["name"], state: a["state"] }),
    },
    {
      tool: "ninjaone_query_policy_overrides",
      title: "Query Device Policy Overrides (Fleet-Wide)",
      path: "/queries/policy-overrides",
      blurb: "Every device that has per-device policy overrides, with the overridden sections. Good for audit — overrides are where devices quietly drift from their policy.",
      fields: [
        { key: "deviceId", label: "Device" },
        { key: "overrides", label: "Overrides" },
      ],
    },
    {
      tool: "ninjaone_query_backup_jobs",
      title: "Query Backup Jobs (Fleet-Wide)",
      path: "/backup/jobs",
      blurb: "NinjaOne Backup job history: plan, status, start/end, destination and bytes stored. Use it to find failed or missed backups across clients.",
      fields: [
        { key: "deviceId", label: "Device" },
        { key: "planName", label: "Plan" },
        { key: "planType", label: "Type" },
        { key: "jobStatus", label: "Status" },
        { key: "jobStartTime", label: "Start", fmt: when },
        { key: "jobEndTime", label: "End", fmt: when },
        { key: "destination", label: "Dest" },
        { key: "totalStoredBytes", label: "Stored", fmt: bytes },
      ],
      extra: {
        status_filter: z.string().optional().describe("Job status filter expression (API 'sf'), e.g. \"status in (FAILED, CANCELLED)\""),
        plan_type_filter: z.string().optional().describe("Plan type filter expression (API 'ptf'), e.g. \"planType = IMAGE\""),
        start_time_filter: z.string().optional().describe("Start-time filter expression (API 'stf'), e.g. \"startTime after 2026-12-01\""),
      },
      extraDoc:
        "  - status_filter (string, optional): API 'sf' expression, e.g. \"status in (FAILED, CANCELLED)\"\n  - plan_type_filter (string, optional): API 'ptf' expression\n  - start_time_filter (string, optional): API 'stf' expression",
      mapExtra: (a) => ({ sf: a["status_filter"], ptf: a["plan_type_filter"], stf: a["start_time_filter"] }),
    },
    {
      tool: "ninjaone_query_backup_integrity_checks",
      title: "Query Backup Integrity Check Jobs",
      path: "/backup/integrity-check-jobs",
      blurb: "Backup integrity-check job history: plan, status and timing. Use alongside ninjaone_query_backup_jobs to confirm backups are restorable, not just completed.",
      fields: [
        { key: "deviceId", label: "Device" },
        { key: "planName", label: "Plan" },
        { key: "jobStatus", label: "Status" },
        { key: "jobStartTime", label: "Start", fmt: when },
        { key: "jobEndTime", label: "End", fmt: when },
      ],
      extra: {
        status_filter: z.string().optional().describe("Job status filter expression (API 'sf')"),
        start_time_filter: z.string().optional().describe("Start-time filter expression (API 'stf')"),
      },
      extraDoc: "  - status_filter (string, optional): API 'sf' expression\n  - start_time_filter (string, optional): API 'stf' expression",
      mapExtra: (a) => ({ sf: a["status_filter"], stf: a["start_time_filter"] }),
    },
  ];

  for (const d of queryDefs) {
    server.registerTool(
      d.tool,
      {
        title: d.title,
        description: `${d.blurb}

Args:
  - device_filter (string, optional): NinjaOne device filter, e.g. "organization = 5"
${d.extraDoc ? d.extraDoc + "\n" : ""}  - page_size (number, optional): Rows per page, max ${MAX_PAGE_SIZE} (default: ${DEFAULT_PAGE_SIZE})
  - cursor (string, optional): next_cursor from the previous page
  - response_format ('markdown' | 'json')`,
        inputSchema: z.object({
          device_filter: DeviceFilterField,
          ...(d.extra ?? {}),
          page_size: z.number().int().min(1).max(MAX_PAGE_SIZE).default(DEFAULT_PAGE_SIZE).describe("Rows per page"),
          cursor: z.string().optional().describe("Pagination cursor (next_cursor from previous page)"),
          response_format: ResponseFormatSchema,
        }),
        annotations: READ,
      },
      async (args: Row) =>
        run(async () => {
          const params = clean({
            df: args["device_filter"],
            pageSize: args["page_size"],
            cursor: args["cursor"],
            ...(d.mapExtra ? d.mapExtra(args) : {}),
          });
          const res = await getClient().get<{ results?: Row[]; cursor?: string } | Row[]>(d.path, params);
          const { entries, nextCursor } = unwrapCursorPage<Row>(res);
          if (args["response_format"] === ResponseFormat.JSON) {
            return jsonResult({ count: entries.length, has_more: nextCursor !== undefined, next_cursor: nextCursor, results: entries });
          }
          if (!entries.length) return textResult("No results found matching filters.");
          return textResult(rowsMarkdown(d.title, entries, d.fields, cursorPaginationNote(nextCursor !== undefined, nextCursor)));
        })
    );
  }

  // ── Scoped custom fields report ───────────────────────────────────────────

  server.registerTool(
    "ninjaone_query_scoped_custom_fields",
    {
      title: "Query Custom Field Values By Scope",
      description: `Custom field values across organizations, locations, devices or end users (not just devices,
unlike ninjaone_query_custom_fields). Markdown shows a short summary per entity; pass fields=[...] to
narrow to specific custom fields, or use response_format='json' for full values.

Args:
  - scopes (string[], optional): ALL, NODE, LOCATION, ORGANIZATION, END_USER (default: all)
  - fields (string[], optional): Custom field names to return (default: all)
  - updated_after (string, optional): Only values changed after this time (ISO date or epoch seconds)
  - page_size, cursor, response_format`,
      inputSchema: z.object({
        scopes: z.array(z.enum(["ALL", "NODE", "LOCATION", "ORGANIZATION", "END_USER"])).optional().describe("Scopes to include"),
        fields: z.array(z.string()).optional().describe("Custom field names to return"),
        updated_after: z.string().optional().describe("Only values changed after this time"),
        page_size: z.number().int().min(1).max(MAX_PAGE_SIZE).default(DEFAULT_PAGE_SIZE),
        cursor: z.string().optional(),
        response_format: ResponseFormatSchema,
      }),
      annotations: READ,
    },
    async ({ scopes, fields, updated_after, page_size, cursor, response_format }) =>
      run(async () => {
        const res = await getClient().get<{ results?: Row[]; cursor?: string }>(
          "/queries/scoped-custom-fields",
          clean({ scopes: csv(scopes), fields: csv(fields), updatedAfter: updated_after, pageSize: page_size, cursor })
        );
        const { entries, nextCursor } = unwrapCursorPage<Row>(res);
        if (response_format === ResponseFormat.JSON) return jsonResult({ count: entries.length, next_cursor: nextCursor, results: entries });
        if (!entries.length) return textResult("No custom field values found.");
        return textResult(
          rowsMarkdown("Scoped Custom Fields", entries, [
            { key: "scope", label: "Scope" },
            { key: "entityId", label: "Entity" },
            { key: "fields", label: "Fields", fmt: (v) => fieldSummary(v) },
          ], cursorPaginationNote(nextCursor !== undefined, nextCursor))
        );
      })
  );

  // ── Users, roles, contacts ────────────────────────────────────────────────

  const userFields: Field[] = [
    { key: "id", label: "ID" },
    { key: "firstName", label: "First" },
    { key: "lastName", label: "Last" },
    { key: "email", label: "Email" },
    { key: "userType", label: "Type" },
    { key: "enabled", label: "Enabled" },
    { key: "administrator", label: "Admin" },
    { key: "mfaConfigured", label: "MFA" },
    { key: "organizationId", label: "Org" },
    { key: "roles", label: "Roles" },
  ];

  server.registerTool(
    "ninjaone_list_users",
    {
      title: "List NinjaOne Users",
      description: `List NinjaOne console users — technicians and/or end users — with admin flag, MFA status and roles.
Use it for access reviews (who is admin, who lacks MFA, disabled accounts).

Args:
  - user_type ('TECHNICIAN' | 'END_USER', optional): Limit to one type
  - organization_id (number, optional): End users of one organization only
  - include_roles (boolean, optional): Include role names (default: true)
  - response_format ('markdown' | 'json')`,
      inputSchema: z.object({
        user_type: z.enum(["TECHNICIAN", "END_USER"]).optional(),
        organization_id: z.number().int().optional().describe("Return end users of this organization"),
        include_roles: z.boolean().default(true),
        response_format: ResponseFormatSchema,
      }),
      annotations: READ,
    },
    async ({ user_type, organization_id, include_roles, response_format }) =>
      run(async () => {
        const c = getClient();
        const data = organization_id
          ? await c.get<Row[]>(`/organization/${organization_id}/end-users`, { includeRoles: include_roles })
          : await c.get<Row[]>("/users", clean({ userType: user_type, includeRoles: include_roles }));
        const rows = asRows(data);
        if (response_format === ResponseFormat.JSON) return jsonResult({ count: rows.length, users: rows });
        if (!rows.length) return textResult("No users found.");
        return textResult(rowsMarkdown("NinjaOne Users", rows, userFields));
      })
  );

  server.registerTool(
    "ninjaone_get_user",
    {
      title: "Get Technician Or End User",
      description: `Get one technician or end user by ID.

Args:
  - user_id (number): The user ID
  - user_type ('TECHNICIAN' | 'END_USER')
  - include_custom_fields (boolean, optional): For end users, also return their custom field values
  - response_format ('markdown' | 'json')`,
      inputSchema: z.object({
        user_id: z.number().int(),
        user_type: z.enum(["TECHNICIAN", "END_USER"]),
        include_custom_fields: z.boolean().default(false),
        response_format: ResponseFormatSchema,
      }),
      annotations: READ,
    },
    async ({ user_id, user_type, include_custom_fields, response_format }) =>
      run(async () => {
        const c = getClient();
        const base = user_type === "TECHNICIAN" ? `/user/technician/${user_id}` : `/user/end-user/${user_id}`;
        const user = await c.get<Row>(base);
        if (include_custom_fields && user_type === "END_USER") {
          user["customFields"] = await c.get<Row>(`${base}/custom-fields`);
        }
        if (response_format === ResponseFormat.JSON) return jsonResult(user);
        return textResult(detailMarkdown(`${user_type === "TECHNICIAN" ? "Technician" : "End User"} ${user_id}`, user));
      })
  );

  server.registerTool(
    "ninjaone_list_user_roles",
    {
      title: "List User Roles",
      description: `List NinjaOne technician / end-user roles and their members.

Args:
  - role_type ('TECHNICIAN' | 'END_USER', optional)
  - response_format ('markdown' | 'json')`,
      inputSchema: z.object({
        role_type: z.enum(["TECHNICIAN", "END_USER"]).optional(),
        response_format: ResponseFormatSchema,
      }),
      annotations: READ,
    },
    async ({ role_type, response_format }) =>
      run(async () => {
        const rows = asRows(await getClient().get<Row[]>("/user/roles", clean({ roleType: role_type })));
        if (response_format === ResponseFormat.JSON) return jsonResult({ count: rows.length, roles: rows });
        if (!rows.length) return textResult("No roles found.");
        return textResult(
          rowsMarkdown("User Roles", rows, [
            { key: "id", label: "ID" },
            { key: "name", label: "Name" },
            { key: "type", label: "Type" },
            { key: "members", label: "Members", fmt: (v) => (Array.isArray(v) ? `${v.length}` : fmtVal(v)) },
            { key: "description", label: "Desc" },
          ])
        );
      })
  );

  server.registerTool(
    "ninjaone_list_contacts",
    {
      title: "List Contacts",
      description: `List NinjaOne contacts (people at client organizations who aren't console users) — name,
email, phone, job title and organization.

Args:
  - organization_id (number, optional): Client-side filter to one organization
  - response_format ('markdown' | 'json')`,
      inputSchema: z.object({
        organization_id: z.number().int().optional(),
        response_format: ResponseFormatSchema,
      }),
      annotations: READ,
    },
    async ({ organization_id, response_format }) =>
      run(async () => {
        let rows = asRows(await getClient().get<Row[]>("/contacts"));
        if (organization_id) rows = rows.filter((r) => r["organizationId"] === organization_id);
        if (response_format === ResponseFormat.JSON) return jsonResult({ count: rows.length, contacts: rows });
        if (!rows.length) return textResult("No contacts found.");
        return textResult(
          rowsMarkdown("Contacts", rows, [
            { key: "id", label: "ID" },
            { key: "firstName", label: "First" },
            { key: "lastName", label: "Last" },
            { key: "email", label: "Email" },
            { key: "phone", label: "Phone" },
            { key: "jobTitle", label: "Title" },
            { key: "organizationId", label: "Org" },
          ])
        );
      })
  );

  // ── Activities (fleet-wide audit trail) ───────────────────────────────────

  server.registerTool(
    "ninjaone_list_activities",
    {
      title: "List Activities (Fleet-Wide)",
      description: `Fleet-wide activity log / audit trail: script runs, patch installs, logins, policy changes,
remote sessions, etc. ninjaone_get_device_activities is the single-device version.

Args:
  - activity_class ('SYSTEM' | 'DEVICE' | 'USER' | 'ALL', optional): Default ALL
  - device_filter (string, optional): Scope to devices, e.g. "organization = 5"
  - type (string, optional): Activity type, e.g. 'ACTION', 'CONDITION', 'PATCH_MANAGEMENT', 'SCRIPTING'
  - status (string, optional): Activity status code filter
  - user (string, optional): Only activities by this user
  - newer_than (number, optional): Only activities with ID greater than this
  - older_than (number, optional): Only activities with ID less than this (paging backwards)
  - after / before (string, optional): Date bounds, e.g. '2026-12-08'
  - page_size (number, optional): Max ${MAX_PAGE_SIZE} (default: ${DEFAULT_PAGE_SIZE})
  - response_format ('markdown' | 'json')

To page back in time, pass older_than = the lowest activity ID from the previous page.`,
      inputSchema: z.object({
        activity_class: z.enum(["SYSTEM", "DEVICE", "USER", "ALL"]).optional(),
        device_filter: DeviceFilterField,
        type: z.string().optional(),
        status: z.string().optional(),
        user: z.string().optional(),
        newer_than: z.number().int().optional(),
        older_than: z.number().int().optional(),
        after: z.string().optional().describe("Only activities after this date"),
        before: z.string().optional().describe("Only activities before this date"),
        page_size: z.number().int().min(1).max(MAX_PAGE_SIZE).default(DEFAULT_PAGE_SIZE),
        response_format: ResponseFormatSchema,
      }),
      annotations: READ,
    },
    async (a) =>
      run(async () => {
        const data = await getClient().get<Row>(
          "/activities",
          clean({
            class: a.activity_class,
            df: a.device_filter,
            type: a.type,
            status: a.status,
            user: a.user,
            newerThan: a.newer_than,
            olderThan: a.older_than,
            after: a.after,
            before: a.before,
            pageSize: a.page_size,
          })
        );
        const rows = asRows(data);
        if (a.response_format === ResponseFormat.JSON) return jsonResult({ count: rows.length, lastActivityId: data["lastActivityId"], activities: rows });
        if (!rows.length) return textResult("No activities found.");
        const lines = [`# Activities (${rows.length})`, ""];
        for (const r of rows) {
          const dev = r["deviceId"] ? ` device ${r["deviceId"]}` : "";
          const msg = r["message"] ?? r["subject"] ?? r["sourceName"] ?? "";
          lines.push(`- [${when(r["activityTime"])}] #${fmtVal(r["id"])}${dev} — ${fmtVal(r["activityType"] ?? r["type"])} / ${fmtVal(r["statusCode"] ?? r["status"])}${r["activityResult"] ? ` (${r["activityResult"]})` : ""} — ${String(msg)}`);
        }
        const ids = rows.map((r) => Number(r["id"])).filter(Number.isFinite);
        if (rows.length >= a.page_size && ids.length) lines.push(`\n> More may exist — pass older_than=${Math.min(...ids)} for the next page.`);
        return textResult(capText(lines.join("\n")));
      })
  );

  // ── Misc system lists ─────────────────────────────────────────────────────

  const simpleLists: Array<{ tool: string; title: string; path: string; desc: string; fields: Field[] }> = [
    {
      tool: "ninjaone_list_scheduled_tasks",
      title: "List Scheduled Tasks",
      path: "/tasks",
      desc: "List NinjaOne scheduled tasks (Administration > Tasks): name, enabled, last run and run count.",
      fields: [
        { key: "id", label: "ID" },
        { key: "name", label: "Name" },
        { key: "enabled", label: "Enabled" },
        { key: "lastRun", label: "Last run", fmt: when },
        { key: "runCount", label: "Runs" },
        { key: "description", label: "Desc" },
      ],
    },
    {
      tool: "ninjaone_list_notification_channels",
      title: "List Notification Channels",
      path: "/notification-channels",
      desc: "List notification channels (email, Slack/Teams, PSA, webhook) configured in NinjaOne.",
      fields: [
        { key: "id", label: "ID" },
        { key: "name", label: "Name" },
        { key: "type", label: "Type" },
        { key: "enabled", label: "Enabled" },
        { key: "description", label: "Desc" },
      ],
    },
    {
      tool: "ninjaone_list_vulnerability_scan_groups",
      title: "List Vulnerability Scan Groups",
      path: "/vulnerability/scan-groups",
      desc: "List NinjaOne Vulnerability Management scan groups (third-party scanner imports such as Rapid7/Tenable CSVs): vendor, status, last upload and records processed.",
      fields: [
        { key: "id", label: "ID" },
        { key: "groupName", label: "Group" },
        { key: "vendor", label: "Vendor" },
        { key: "status", label: "Status" },
        { key: "lastFileUploadDate", label: "Last upload", fmt: when },
        { key: "recordsProcessed", label: "Records" },
      ],
    },
    {
      tool: "ninjaone_list_ticket_attributes",
      title: "List Ticket Attributes",
      path: "/ticketing/attributes",
      desc: "List ticket attributes (custom ticket fields) with their IDs and types — needed to set attribute values when creating or updating tickets.",
      fields: [
        { key: "id", label: "ID" },
        { key: "name", label: "Name" },
        { key: "attributeType", label: "Type" },
        { key: "active", label: "Active" },
        { key: "system", label: "System" },
      ],
    },
    {
      tool: "ninjaone_list_tags",
      title: "List Asset Tags",
      path: "/tag",
      desc: "List asset tags defined in NinjaOne, with their IDs (use the IDs with ninjaone_set_device_tags).",
      fields: [
        { key: "id", label: "ID" },
        { key: "name", label: "Name" },
        { key: "description", label: "Desc" },
        { key: "targetsCount", label: "Assets" },
      ],
    },
  ];

  for (const d of simpleLists) {
    server.registerTool(
      d.tool,
      {
        title: d.title,
        description: `${d.desc}\n\nArgs:\n  - response_format ('markdown' | 'json')`,
        inputSchema: z.object({ response_format: ResponseFormatSchema }),
        annotations: READ,
      },
      async ({ response_format }) =>
        run(async () => {
          const rows = asRows(await getClient().get<unknown>(d.path));
          if (response_format === ResponseFormat.JSON) return jsonResult({ count: rows.length, results: rows });
          if (!rows.length) return textResult("Nothing found.");
          return textResult(rowsMarkdown(d.title, rows, d.fields));
        })
    );
  }

  // ── Geolocation history ───────────────────────────────────────────────────

  server.registerTool(
    "ninjaone_get_device_geolocation_history",
    {
      title: "Get Device Geolocation History",
      description: `Location history (latitude/longitude with timestamps) for a device — e.g. to find a lost or stolen laptop.

Args:
  - device_id (number)
  - after / before (number, optional): Epoch-seconds bounds
  - page_size, cursor, response_format`,
      inputSchema: z.object({
        device_id: z.number().int(),
        after: z.number().optional().describe("Only points after this epoch-seconds time"),
        before: z.number().optional().describe("Only points before this epoch-seconds time"),
        page_size: z.number().int().min(1).max(MAX_PAGE_SIZE).default(DEFAULT_PAGE_SIZE),
        cursor: z.string().optional(),
        response_format: ResponseFormatSchema,
      }),
      annotations: READ,
    },
    async ({ device_id, after, before, page_size, cursor, response_format }) =>
      run(async () => {
        const res = await getClient().get<{ results?: Row[]; cursor?: string }>(
          `/device/${device_id}/geolocation/history`,
          clean({ after, before, pageSize: page_size, cursor })
        );
        const { entries, nextCursor } = unwrapCursorPage<Row>(res);
        if (response_format === ResponseFormat.JSON) return jsonResult({ device_id, count: entries.length, next_cursor: nextCursor, points: entries });
        if (!entries.length) return textResult(`No geolocation history for device ${device_id}.`);
        const lines = [`# Geolocation History — Device ${device_id} (${entries.length})`, ""];
        for (const p of entries) {
          lines.push(`- ${when(p["timestamp"])} — ${fmtVal(p["latitude"])}, ${fmtVal(p["longitude"])} (https://maps.google.com/?q=${p["latitude"]},${p["longitude"]})`);
        }
        lines.push(cursorPaginationNote(nextCursor !== undefined, nextCursor));
        return textResult(capText(lines.join("\n")));
      })
  );

  // ── Device actions ────────────────────────────────────────────────────────

  server.registerTool(
    "ninjaone_decommission_device",
    {
      title: "Decommission Device",
      description: `Decommission a managed device in NinjaOne (offboarding). The device stops being monitored and
managed and moves to the decommissioned state; it stops counting toward licensing.

DESTRUCTIVE — confirm the device name and organization with the user first.

Args:
  - device_id (number)`,
      inputSchema: z.object({ device_id: z.number().int() }),
      annotations: DESTRUCTIVE,
    },
    async ({ device_id }) =>
      run(async () => {
        await getClient().post(`/device/${device_id}/decommission`);
        return textResult(`Device ${device_id} decommissioned.`);
      })
  );

  server.registerTool(
    "ninjaone_set_device_owner",
    {
      title: "Set Or Remove Device Owner",
      description: `Assign a device's owner (an end user, by UID) or clear it.

Args:
  - device_id (number)
  - owner_uid (string, optional): End user UID (from ninjaone_list_users user_type=END_USER). Omit with remove=true to clear.
  - remove (boolean, optional): Remove the current owner`,
      inputSchema: z.object({
        device_id: z.number().int(),
        owner_uid: z.string().optional(),
        remove: z.boolean().default(false),
      }),
      annotations: WRITE,
    },
    async ({ device_id, owner_uid, remove }) =>
      run(async () => {
        const c = getClient();
        if (remove) {
          await c.delete(`/device/${device_id}/owner`);
          return textResult(`Owner removed from device ${device_id}.`);
        }
        if (!owner_uid) return textResult("Error: owner_uid is required unless remove=true.");
        await c.post(`/device/${device_id}/owner/${encodeURIComponent(owner_uid)}`);
        return textResult(`Device ${device_id} owner set to ${owner_uid}.`);
      })
  );

  server.registerTool(
    "ninjaone_configure_windows_service",
    {
      title: "Configure Windows Service Startup",
      description: `Change a Windows service's startup type and/or run-as account on a device (to start/stop it,
use ninjaone_control_windows_service). The device must be online.

Args:
  - device_id (number)
  - service_name (string): Service name (not display name)
  - start_type (enum, optional): AUTO_START, AUTO_START_DELAYED, DEMAND_START (manual), DISABLED, BOOT_START, SYSTEM_START
  - user_name (string, optional): Run-as account`,
      inputSchema: z.object({
        device_id: z.number().int(),
        service_name: z.string(),
        start_type: z.enum(["AUTO_START", "AUTO_START_DELAYED", "BOOT_START", "DEMAND_START", "DISABLED", "SYSTEM_START"]).optional(),
        user_name: z.string().optional(),
      }),
      annotations: { ...WRITE, destructiveHint: true },
    },
    async ({ device_id, service_name, start_type, user_name }) =>
      run(async () => {
        if (!start_type && !user_name) return textResult("Error: provide start_type and/or user_name.");
        await getClient().post(
          `/device/${device_id}/windows-service/${encodeURIComponent(service_name)}/configure`,
          clean({ startType: start_type, userName: user_name })
        );
        return textResult(`Service '${service_name}' on device ${device_id} reconfigured${start_type ? ` (start type ${start_type})` : ""}.`);
      })
  );

  server.registerTool(
    "ninjaone_set_device_tags",
    {
      title: "Set Device Asset Tags",
      description: `Replace the asset tags on a device with the given tag IDs (get IDs from ninjaone_list_tags).
Pass an empty list to clear all tags.

Args:
  - device_id (number)
  - tag_ids (number[])`,
      inputSchema: z.object({ device_id: z.number().int(), tag_ids: z.array(z.number().int()) }),
      annotations: WRITE,
    },
    async ({ device_id, tag_ids }) =>
      run(async () => {
        await getClient().put(`/tag/device/${device_id}`, { tagIds: tag_ids });
        return textResult(`Device ${device_id} tags set to [${tag_ids.join(", ")}].`);
      })
  );

  // ── Installers ────────────────────────────────────────────────────────────

  const InstallerType = z.enum([
    "WINDOWS_MSI",
    "WINDOWS_ARM64_MSI",
    "MAC_DMG",
    "MAC_PKG",
    "LINUX_DEB",
    "LINUX_RPM",
    "LINUX_ARM64_DEB",
    "LINUX_ARMV7A_DEB",
    "LINUX_ARM64_RPM",
    "LINUX_ARMV7A_RPM",
  ]);

  server.registerTool(
    "ninjaone_generate_installer",
    {
      title: "Generate Agent Installer",
      description: `Generate a NinjaOne agent installer download URL for an organization + location.

Without usage_limit/node_role_id this returns the standard reusable installer link for that location.
With usage_limit and/or node_role_id it creates a dedicated installer (limited installs, pre-assigned role).

Treat the URL as a secret: anyone with it can enroll a device into that client.

Args:
  - organization_id (number)
  - location_id (number): from ninjaone_list_organization_locations
  - installer_type (enum): WINDOWS_MSI (default), WINDOWS_ARM64_MSI, MAC_PKG, MAC_DMG, LINUX_DEB, LINUX_RPM, ...
  - usage_limit (number, optional): Max number of installs
  - node_role_id (string, optional): Device role to assign on enrollment`,
      inputSchema: z.object({
        organization_id: z.number().int(),
        location_id: z.number().int(),
        installer_type: InstallerType.default("WINDOWS_MSI"),
        usage_limit: z.number().int().min(1).optional(),
        node_role_id: z.string().optional(),
      }),
      annotations: { ...WRITE, idempotentHint: false },
    },
    async ({ organization_id, location_id, installer_type, usage_limit, node_role_id }) =>
      run(async () => {
        const c = getClient();
        let res: Row;
        if (usage_limit || node_role_id) {
          res = await c.post<Row>(
            "/organization/generate-installer",
            clean({
              organizationId: organization_id,
              locationId: location_id,
              installerType: installer_type,
              usageLimit: usage_limit,
              content: node_role_id ? { nodeRoleId: node_role_id } : undefined,
            })
          );
        } else {
          res = await c.get<Row>(`/organization/${organization_id}/location/${location_id}/installer/${installer_type}`);
        }
        const url = res["url"] ?? res;
        return textResult(`# ${installer_type} installer — org ${organization_id}, location ${location_id}\n\n${fmtVal(url)}`);
      })
  );

  // ── Ticketing ─────────────────────────────────────────────────────────────

  server.registerTool(
    "ninjaone_add_ticket_comment",
    {
      title: "Add Ticket Comment",
      description: `Add a comment to a NinjaOne ticket — a public reply (visible to the requester) or an internal note.
Public comments may email the requester, so confirm wording with the user first.

Args:
  - ticket_id (number)
  - body (string): Comment text (plain text)
  - html_body (string, optional): HTML version
  - public (boolean, optional): true = visible to requester (default false = internal note)
  - time_tracked (number, optional): Seconds of time to log with the comment
  - duplicate_in_incidents (boolean, optional): Also add to linked incident tickets`,
      inputSchema: z.object({
        ticket_id: z.number().int(),
        body: z.string().min(1),
        html_body: z.string().optional(),
        public: z.boolean().default(false),
        time_tracked: z.number().int().min(0).optional(),
        duplicate_in_incidents: z.boolean().optional(),
      }),
      annotations: { ...WRITE, idempotentHint: false },
    },
    async ({ ticket_id, body, html_body, public: isPublic, time_tracked, duplicate_in_incidents }) =>
      run(async () => {
        const comment = clean({
          public: isPublic,
          body,
          htmlBody: html_body,
          timeTracked: time_tracked,
          duplicateInIncidents: duplicate_in_incidents,
        });
        await getClient().postMultipart(`/ticketing/ticket/${ticket_id}/comment`, { comment });
        return textResult(`${isPublic ? "Public comment" : "Internal note"} added to ticket ${ticket_id}.`);
      })
  );

  server.registerTool(
    "ninjaone_get_ticket_form",
    {
      title: "Get Ticket Form",
      description: `Get one ticket form with its fields (ninjaone_list_ticket_forms lists them).

Args:
  - form_id (number)
  - response_format ('markdown' | 'json')`,
      inputSchema: z.object({ form_id: z.number().int(), response_format: ResponseFormatSchema }),
      annotations: READ,
    },
    async ({ form_id, response_format }) =>
      run(async () => {
        const form = await getClient().get<Row>(`/ticketing/ticket-form/${form_id}`);
        if (response_format === ResponseFormat.JSON) return jsonResult(form);
        return textResult(detailMarkdown(`Ticket Form ${form_id}`, form));
      })
  );

  // ── Custom fields: location + global ──────────────────────────────────────

  server.registerTool(
    "ninjaone_get_location_custom_fields",
    {
      title: "Get Location Custom Fields",
      description: `Get custom field values for an organization location.

Args:
  - organization_id (number)
  - location_id (number)
  - with_inheritance (boolean, optional): Include values inherited from the organization (default false)
  - response_format ('markdown' | 'json')`,
      inputSchema: z.object({
        organization_id: z.number().int(),
        location_id: z.number().int(),
        with_inheritance: z.boolean().default(false),
        response_format: ResponseFormatSchema,
      }),
      annotations: READ,
    },
    async ({ organization_id, location_id, with_inheritance, response_format }) =>
      run(async () => {
        const data = await getClient().get<Row>(
          `/organization/${organization_id}/location/${location_id}/custom-fields`,
          { withInheritance: with_inheritance }
        );
        if (response_format === ResponseFormat.JSON) return jsonResult(data);
        if (!data || !Object.keys(data).length) return textResult("No custom field values set for this location.");
        return textResult(detailMarkdown(`Custom Fields — Org ${organization_id} / Location ${location_id}`, data));
      })
  );

  server.registerTool(
    "ninjaone_update_location_custom_fields",
    {
      title: "Update Location Custom Fields",
      description: `Set custom field values on an organization location. Only the fields you pass are changed.

Args:
  - organization_id (number)
  - location_id (number)
  - fields (object): Map of custom field name → value, e.g. {"siteContact": "Jane Doe"}`,
      inputSchema: z.object({
        organization_id: z.number().int(),
        location_id: z.number().int(),
        fields: z.record(z.string(), z.unknown()),
      }),
      annotations: WRITE,
    },
    async ({ organization_id, location_id, fields }) =>
      run(async () => {
        await getClient().patch(`/organization/${organization_id}/location/${location_id}/custom-fields`, fields);
        return textResult(`Updated ${Object.keys(fields).length} custom field(s) on org ${organization_id} / location ${location_id}.`);
      })
  );

  server.registerTool(
    "ninjaone_get_global_custom_fields",
    {
      title: "Get Global Custom Fields",
      description: `Get system-wide (global scope) custom field values.

Args:
  - response_format ('markdown' | 'json')`,
      inputSchema: z.object({ response_format: ResponseFormatSchema }),
      annotations: READ,
    },
    async ({ response_format }) =>
      run(async () => {
        const data = await getClient().get<Row>("/system/custom-fields");
        if (response_format === ResponseFormat.JSON) return jsonResult(data);
        if (!data || !Object.keys(data).length) return textResult("No global custom field values set.");
        return textResult(detailMarkdown("Global Custom Fields", data));
      })
  );

  server.registerTool(
    "ninjaone_update_global_custom_fields",
    {
      title: "Update Global Custom Fields",
      description: `Set system-wide (global scope) custom field values. Only the fields you pass are changed.
These apply across every client, so confirm with the user first.

Args:
  - fields (object): Map of custom field name → value`,
      inputSchema: z.object({ fields: z.record(z.string(), z.unknown()) }),
      annotations: WRITE,
    },
    async ({ fields }) =>
      run(async () => {
        await getClient().patch("/system/custom-fields", fields);
        return textResult(`Updated ${Object.keys(fields).length} global custom field(s).`);
      })
  );

  // ── Documentation: knowledge base ─────────────────────────────────────────

  const kbFields: Field[] = [
    { key: "id", label: "ID" },
    { key: "name", label: "Name" },
    { key: "path", label: "Path" },
    { key: "organizationId", label: "Org" },
    { key: "updateTime", label: "Updated", fmt: when },
    { key: "isArchived", label: "Archived" },
  ];

  server.registerTool(
    "ninjaone_list_kb_articles",
    {
      title: "List Knowledge Base Articles",
      description: `List NinjaOne knowledge base articles — organization (client) KB or the global KB.

Args:
  - scope ('organization' | 'global'): Which KB (default 'organization')
  - organization_ids (number[], optional): Organization KB only — limit to these orgs
  - article_name (string, optional): Name contains
  - include_archived (boolean, optional)
  - response_format ('markdown' | 'json')

Use ninjaone_get_kb_article to read an article's content.`,
      inputSchema: z.object({
        scope: z.enum(["organization", "global"]).default("organization"),
        organization_ids: z.array(z.number().int()).optional(),
        article_name: z.string().optional(),
        include_archived: z.boolean().default(false),
        response_format: ResponseFormatSchema,
      }),
      annotations: READ,
    },
    async ({ scope, organization_ids, article_name, include_archived, response_format }) =>
      run(async () => {
        const path = scope === "global" ? "/knowledgebase/global/articles" : "/knowledgebase/organization/articles";
        const params = clean({
          organizationIds: scope === "organization" ? csv(organization_ids) : undefined,
          articleName: article_name,
          includeArchived: include_archived,
        });
        const rows = asRows(await getClient().get<Row[]>(path, params)).map((r) => {
          const { content: _content, ...rest } = r;
          return rest;
        });
        if (response_format === ResponseFormat.JSON) return jsonResult({ count: rows.length, articles: rows });
        if (!rows.length) return textResult("No knowledge base articles found.");
        return textResult(rowsMarkdown(`${scope === "global" ? "Global" : "Organization"} KB Articles`, rows, kbFields));
      })
  );

  server.registerTool(
    "ninjaone_get_kb_article",
    {
      title: "Get Knowledge Base Article",
      description: `Read one knowledge base article, including its content (HTML converted to text in markdown mode).

Args:
  - article_id (number)
  - scope ('organization' | 'global', optional): Default 'organization'
  - response_format ('markdown' | 'json')`,
      inputSchema: z.object({
        article_id: z.number().int(),
        scope: z.enum(["organization", "global"]).default("organization"),
        response_format: ResponseFormatSchema,
      }),
      annotations: READ,
    },
    async ({ article_id, scope, response_format }) =>
      run(async () => {
        const path = scope === "global" ? `/knowledgebase/global/article/${article_id}` : `/knowledgebase/article/${article_id}`;
        const a = await getClient().get<Row>(path);
        if (response_format === ResponseFormat.JSON) return jsonResult(a);
        const content = a["content"] as Row | string | undefined;
        const html = typeof content === "string" ? content : String(content?.["html"] ?? content?.["text"] ?? "");
        const head = detailMarkdown(`KB Article: ${fmtVal(a["name"])}`, a, ["content"]);
        return textResult(`${head}\n\n---\n\n${stripHtml(html) || "(no content)"}`);
      })
  );

  server.registerTool(
    "ninjaone_get_kb_folder",
    {
      title: "Browse Knowledge Base Folder",
      description: `Browse a knowledge base folder's contents (subfolders and articles). With no arguments returns
the root of the global KB; pass organization_id for that client's KB root.

Args:
  - folder_id (number, optional)
  - folder_path (string, optional): e.g. "Network/Firewalls"
  - organization_id (number, optional)
  - response_format ('markdown' | 'json')`,
      inputSchema: z.object({
        folder_id: z.number().int().optional(),
        folder_path: z.string().optional(),
        organization_id: z.number().int().optional(),
        response_format: ResponseFormatSchema,
      }),
      annotations: READ,
    },
    async ({ folder_id, folder_path, organization_id, response_format }) =>
      run(async () => {
        const f = await getClient().get<Row>("/knowledgebase/folder", clean({ folderId: folder_id, folderPath: folder_path, organizationId: organization_id }));
        if (response_format === ResponseFormat.JSON) return jsonResult(f);
        const items = asRows(f["content"]);
        const lines = [`# KB Folder: ${fmtVal(f["name"] ?? "root")} (id ${fmtVal(f["id"])})`, ""];
        for (const it of items) {
          const kind = it["folder"] || it["type"] === "FOLDER" || it["isFolder"] ? "📁" : "📄";
          lines.push(`- ${kind} ${fmtVal(it["name"])} (id ${fmtVal(it["id"])})`);
        }
        if (!items.length) lines.push("(empty)");
        return textResult(capText(lines.join("\n")));
      })
  );

  // ── Documentation: org documents, templates, checklists ───────────────────

  server.registerTool(
    "ninjaone_list_organization_documents",
    {
      title: "List Organization Documents",
      description: `List structured organization documents (NinjaOne Documentation: apps & services, network info,
etc.) with their field values.

Args:
  - organization_ids (number[], optional)
  - template_ids (number[], optional)
  - template_name (string, optional)
  - document_name (string, optional)
  - include_fields (boolean, optional): Include field values in markdown output (default true; always in JSON)
  - response_format ('markdown' | 'json')`,
      inputSchema: z.object({
        organization_ids: z.array(z.number().int()).optional(),
        template_ids: z.array(z.number().int()).optional(),
        template_name: z.string().optional(),
        document_name: z.string().optional(),
        include_fields: z.boolean().default(true),
        response_format: ResponseFormatSchema,
      }),
      annotations: READ,
    },
    async ({ organization_ids, template_ids, template_name, document_name, include_fields, response_format }) =>
      run(async () => {
        const rows = asRows(
          await getClient().get<Row[]>(
            "/organization/documents",
            clean({ organizationIds: csv(organization_ids), templateIds: csv(template_ids), templateName: template_name, documentName: document_name })
          )
        );
        if (response_format === ResponseFormat.JSON) return jsonResult({ count: rows.length, documents: rows });
        if (!rows.length) return textResult("No organization documents found.");
        const lines = [`# Organization Documents (${rows.length})`, ""];
        for (const d of rows) {
          lines.push(`## ${fmtVal(d["documentName"])} (id ${fmtVal(d["documentId"])})`);
          lines.push(`- Org: ${fmtVal(d["organizationId"])} | Template: ${fmtVal(d["documentTemplateName"])} | Updated: ${when(d["documentUpdateTime"])}`);
          if (include_fields) {
            for (const f of asRows(d["fields"])) {
              const label = f["fieldLabel"] ?? f["fieldName"] ?? f["name"];
              const val = (f["value"] as Row | undefined)?.["text"] ?? f["value"];
              if (val !== undefined && val !== null && val !== "") lines.push(`  - ${fmtVal(label)}: ${typeof val === "string" ? stripHtml(val) : fmtVal(val)}`);
            }
          }
          lines.push("");
        }
        return textResult(capText(lines.join("\n")));
      })
  );

  server.registerTool(
    "ninjaone_list_document_templates",
    {
      title: "List Document Templates",
      description: `List documentation templates (the schemas behind organization documents).

Args:
  - template_name (string, optional)
  - response_format ('markdown' | 'json')`,
      inputSchema: z.object({ template_name: z.string().optional(), response_format: ResponseFormatSchema }),
      annotations: READ,
    },
    async ({ template_name, response_format }) =>
      run(async () => {
        const rows = asRows(await getClient().get<Row[]>("/document-templates", clean({ templateName: template_name })));
        if (response_format === ResponseFormat.JSON) return jsonResult({ count: rows.length, templates: rows });
        if (!rows.length) return textResult("No document templates found.");
        return textResult(
          rowsMarkdown("Document Templates", rows, [
            { key: "id", label: "ID" },
            { key: "name", label: "Name" },
            { key: "allowMultiple", label: "Multi" },
            { key: "mandatory", label: "Mandatory" },
            { key: "fields", label: "Fields", fmt: (v) => (Array.isArray(v) ? String(v.length) : fmtVal(v)) },
            { key: "archived", label: "Archived" },
          ])
        );
      })
  );

  server.registerTool(
    "ninjaone_list_organization_checklists",
    {
      title: "List Organization Checklists",
      description: `List client checklists (onboarding, offboarding, audits) with completion progress.

Args:
  - organization_ids (number[], optional)
  - checklist_name (string, optional)
  - assigned_to_user_id (number, optional)
  - completed (boolean, optional)
  - required (boolean, optional)
  - include_archived (boolean, optional)
  - response_format ('markdown' | 'json')

Use ninjaone_get_organization_checklist for the task list.`,
      inputSchema: z.object({
        organization_ids: z.array(z.number().int()).optional(),
        checklist_name: z.string().optional(),
        assigned_to_user_id: z.number().int().optional(),
        completed: z.boolean().optional(),
        required: z.boolean().optional(),
        include_archived: z.boolean().default(false),
        response_format: ResponseFormatSchema,
      }),
      annotations: READ,
    },
    async (a) =>
      run(async () => {
        const rows = asRows(
          await getClient().get<Row[]>(
            "/organization/checklists",
            clean({
              organizationIds: csv(a.organization_ids),
              checklistName: a.checklist_name,
              assignedToUserId: a.assigned_to_user_id,
              completed: a.completed,
              required: a.required,
              includeArchived: a.include_archived,
            })
          )
        ).map((r) => {
          const { tasks: _tasks, ...rest } = r;
          return rest;
        });
        if (a.response_format === ResponseFormat.JSON) return jsonResult({ count: rows.length, checklists: rows });
        if (!rows.length) return textResult("No checklists found.");
        return textResult(
          rowsMarkdown("Organization Checklists", rows, [
            { key: "id", label: "ID" },
            { key: "name", label: "Name" },
            { key: "clientName", label: "Client" },
            { key: "completedTaskCount", label: "Done", fmt: (v, r) => `${fmtVal(v)}/${fmtVal(r["totalTaskCount"])}` },
            { key: "completed", label: "Complete" },
            { key: "dueDate", label: "Due", fmt: when },
            { key: "assignedTo", label: "Assigned" },
          ])
        );
      })
  );

  server.registerTool(
    "ninjaone_get_organization_checklist",
    {
      title: "Get Organization Checklist",
      description: `Get one client checklist with its tasks and their completion state.

Args:
  - checklist_id (number)
  - response_format ('markdown' | 'json')`,
      inputSchema: z.object({ checklist_id: z.number().int(), response_format: ResponseFormatSchema }),
      annotations: READ,
    },
    async ({ checklist_id, response_format }) =>
      run(async () => {
        const c = await getClient().get<Row>(`/organization/checklist/${checklist_id}`);
        if (response_format === ResponseFormat.JSON) return jsonResult(c);
        const lines = [
          `# Checklist: ${fmtVal(c["name"])} (id ${checklist_id})`,
          "",
          `- Client: ${fmtVal(c["clientName"] ?? c["organizationId"])} | Progress: ${fmtVal(c["completedTaskCount"])}/${fmtVal(c["totalTaskCount"])} | Due: ${when(c["dueDate"])}`,
          "",
        ];
        for (const t of asRows(c["tasks"])) {
          const done = t["completed"] ? "☑" : "☐";
          lines.push(`- ${done} ${fmtVal(t["name"])}${t["description"] ? ` — ${oneLine(stripHtml(String((t["description"] as Row)?.["html"] ?? t["description"])))}` : ""}`);
        }
        return textResult(capText(lines.join("\n")));
      })
  );

  // ── Assets: software licenses, unmanaged devices ──────────────────────────

  server.registerTool(
    "ninjaone_list_software_licenses",
    {
      title: "List Software Licenses",
      description: `List software licenses tracked in NinjaOne ITAM: publisher, quantity vs current usage, term
and expiry. Good for true-up and renewal checks.

Args:
  - page_size (number, optional)
  - after (string, optional): Cursor for the next page
  - response_format ('markdown' | 'json')`,
      inputSchema: z.object({
        page_size: z.number().int().min(1).max(MAX_PAGE_SIZE).default(DEFAULT_PAGE_SIZE),
        after: z.string().optional(),
        response_format: ResponseFormatSchema,
      }),
      annotations: READ,
    },
    async ({ page_size, after, response_format }) =>
      run(async () => {
        const data = await getClient().get<unknown>("/software-license/licenses", clean({ pageSize: page_size, after }));
        const rows = asRows(data);
        if (response_format === ResponseFormat.JSON) return jsonResult(data);
        if (!rows.length) return textResult("No software licenses found.");
        return textResult(
          rowsMarkdown("Software Licenses", rows, [
            { key: "id", label: "ID" },
            { key: "name", label: "Name" },
            { key: "publisher", label: "Publisher" },
            { key: "currentUsage", label: "Used", fmt: (v, r) => `${fmtVal(v)}/${fmtVal(r["quantity"])}` },
            { key: "type", label: "Type" },
            { key: "daysToExpire", label: "Days left" },
            { key: "expired", label: "Expired" },
          ])
        );
      })
  );

  server.registerTool(
    "ninjaone_get_software_license_assignments",
    {
      title: "Get Software License Assignments",
      description: `List who/what a software license is assigned to, with last-used time.

Args:
  - license_id (number)
  - page_size, after, response_format`,
      inputSchema: z.object({
        license_id: z.number().int(),
        page_size: z.number().int().min(1).max(MAX_PAGE_SIZE).default(DEFAULT_PAGE_SIZE),
        after: z.string().optional(),
        response_format: ResponseFormatSchema,
      }),
      annotations: READ,
    },
    async ({ license_id, page_size, after, response_format }) =>
      run(async () => {
        const data = await getClient().get<unknown>(`/software-license/${license_id}/assignments`, clean({ pageSize: page_size, after }));
        const rows = asRows(data);
        if (response_format === ResponseFormat.JSON) return jsonResult(data);
        if (!rows.length) return textResult(`No assignments for license ${license_id}.`);
        return textResult(
          rowsMarkdown(`License ${license_id} Assignments`, rows, [
            { key: "licenseeName", label: "Licensee" },
            { key: "licenseeEmail", label: "Email" },
            { key: "licenseeOrganizationName", label: "Org" },
            { key: "lastUsedAt", label: "Last used", fmt: when },
          ])
        );
      })
  );

  server.registerTool(
    "ninjaone_create_unmanaged_device",
    {
      title: "Create Unmanaged Device",
      description: `Add an unmanaged asset (printer, phone, switch, monitor — anything without an agent) to NinjaOne ITAM.

Args:
  - name (string)
  - organization_id (number)
  - location_id (number)
  - role_id (number): Unmanaged device role ID
  - assigned_user_uid (string, optional)
  - serial_number, asset_id, asset_status (string, optional)
  - purchase_date, warranty_start, warranty_end (number, optional): Epoch seconds
  - purchase_amount (number, optional)`,
      inputSchema: z.object({
        name: z.string(),
        organization_id: z.number().int(),
        location_id: z.number().int(),
        role_id: z.number().int(),
        assigned_user_uid: z.string().optional(),
        serial_number: z.string().optional(),
        asset_id: z.string().optional(),
        asset_status: z.string().optional(),
        purchase_date: z.number().optional(),
        purchase_amount: z.number().optional(),
        warranty_start: z.number().optional(),
        warranty_end: z.number().optional(),
      }),
      annotations: { ...WRITE, idempotentHint: false },
    },
    async (a) =>
      run(async () => {
        const assetFields = clean({
          serialNumber: a.serial_number,
          assetId: a.asset_id,
          assetStatus: a.asset_status,
          assetPurchaseDate: a.purchase_date,
          assetPurchaseAmount: a.purchase_amount,
        });
        const res = await getClient().post<Row>(
          "/itam/unmanaged-device",
          clean({
            name: a.name,
            orgId: a.organization_id,
            locationId: a.location_id,
            roleId: a.role_id,
            assignedUserUid: a.assigned_user_uid,
            warrantyStartDate: a.warranty_start,
            warrantyEndDate: a.warranty_end,
            assetFields: Object.keys(assetFields).length ? assetFields : undefined,
          })
        );
        return textResult(`Unmanaged device '${a.name}' created${res?.["id"] ? ` (id ${res["id"]})` : ""}.`);
      })
  );

  server.registerTool(
    "ninjaone_decommission_unmanaged_device",
    {
      title: "Decommission Unmanaged Device",
      description: `Decommission an unmanaged (agentless) asset in NinjaOne ITAM. Confirm with the user first.

Args:
  - device_id (number)`,
      inputSchema: z.object({ device_id: z.number().int() }),
      annotations: DESTRUCTIVE,
    },
    async ({ device_id }) =>
      run(async () => {
        await getClient().post(`/itam/unmanaged-device/${device_id}/decommission`);
        return textResult(`Unmanaged device ${device_id} decommissioned.`);
      })
  );
}
