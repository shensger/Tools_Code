/**
 * Workflow tools (v1.2.0): opinionated helpers that bundle several API calls into the way the
 * Netrique service desk actually works, plus ticket tasks and ticket documents.
 *
 *   cw_my_open_tickets         Open, non-child tickets for a member (matches the Service Board view)
 *   cw_close_ticket            Resolution note + move to a closed status ("Completed" by default)
 *   cw_log_time_split          Log one block of work, split at the after-hours cutoff (6 PM local)
 *   cw_list_ticket_tasks / cw_add_ticket_task / cw_update_ticket_task
 *   cw_list_ticket_documents   Attachments on a ticket
 *
 * Optional env vars:
 *   CW_DEFAULT_MEMBER        Member identifier used when member_identifier is omitted (e.g. "shensger")
 *   CW_TIMEZONE              IANA zone for after-hours splitting (default America/Los_Angeles)
 *   CW_AFTER_HOURS_WORK_TYPE Work type name for after-hours time (default "After Hours")
 *   CW_REGULAR_WORK_TYPE     Work type name for regular-hours time (default "Regular")
 */

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { cwGet, cwList, cwPatch, cwPost, describeError, toPatchOps } from "../services/client.js";
import {
  clip,
  hours,
  listResult,
  nameRef,
  paginationSchema,
  recordResult,
  responseFormatSchema,
  safe,
  textResult,
  when,
} from "../services/format.js";
import { ResponseFormat } from "../constants.js";
import type { BoardStatus, Ticket, TicketNote, TimeEntry } from "../types.js";
import { ticketLine } from "./service.js";
import { applyDeduct } from "./time.js";

/* ------------------------------------------------------------------ */
/* Local types                                                         */
/* ------------------------------------------------------------------ */

interface TicketTask {
  id: number;
  ticketId?: number;
  notes?: string;
  closedFlag?: boolean;
  priority?: number;
  resolution?: string;
  childTicketId?: number;
  code?: { id: number; name?: string };
  _info?: Record<string, string | undefined>;
}

interface CwDocument {
  id: number;
  title?: string;
  fileName?: string;
  serverFileName?: string;
  owner?: string;
  linkFlag?: boolean;
  publicFlag?: boolean;
  readOnlyFlag?: boolean;
  url?: string;
  documentType?: { id: number; name?: string };
  _info?: Record<string, string | undefined>;
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

const DEFAULT_TZ = () => process.env.CW_TIMEZONE || "America/Los_Angeles";
const DEFAULT_AH_WORK_TYPE = () => process.env.CW_AFTER_HOURS_WORK_TYPE || "After Hours";
const DEFAULT_REG_WORK_TYPE = () => process.env.CW_REGULAR_WORK_TYPE || "Regular";

function defaultMember(explicit?: string): string | undefined {
  return explicit || process.env.CW_DEFAULT_MEMBER || undefined;
}

const q = (s: string) => s.replace(/"/g, '\\"');

/** Offset (ms) of `timeZone` from UTC at a given instant: local = utc + offset. */
function tzOffsetMs(instant: Date, timeZone: string): number {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone,
    hourCycle: "h23",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).formatToParts(instant);
  const get = (t: string) => Number(parts.find((p) => p.type === t)?.value);
  const asUtc = Date.UTC(get("year"), get("month") - 1, get("day"), get("hour"), get("minute"), get("second"));
  return asUtc - Math.floor(instant.getTime() / 1000) * 1000;
}

/** Local calendar parts of an instant in a zone. */
function localParts(instant: Date, timeZone: string): { y: number; m: number; d: number; h: number } {
  const local = new Date(instant.getTime() + tzOffsetMs(instant, timeZone));
  return { y: local.getUTCFullYear(), m: local.getUTCMonth(), d: local.getUTCDate(), h: local.getUTCHours() };
}

/** UTC instant for a wall-clock time in a zone (handles DST by re-checking the offset). */
function zonedToUtc(y: number, m: number, d: number, h: number, timeZone: string): Date {
  const guess = Date.UTC(y, m, d, h);
  let off = tzOffsetMs(new Date(guess), timeZone);
  let t = guess - off;
  const off2 = tzOffsetMs(new Date(t), timeZone);
  if (off2 !== off) t = guess - off2;
  return new Date(t);
}

export interface TimeSegment {
  start: Date;
  end: Date;
  afterHours: boolean;
}

/**
 * Split [start, end) at each local cutoff hour, local midnight and (if > 0) the local day-start hour.
 * A segment is after-hours when it starts at/after the cutoff hour or before the day-start hour.
 * Exported for tests.
 */
export function splitAtCutoff(start: Date, end: Date, timeZone: string, cutoffHour: number, dayStartHour = 0): TimeSegment[] {
  const bounds: number[] = [];
  let { y, m, d } = localParts(start, timeZone);
  // Walk local days from the start day until past the end.
  for (let i = 0; i < 400; i++) {
    const cutoff = zonedToUtc(y, m, d, cutoffHour, timeZone).getTime();
    const nextMidnight = zonedToUtc(y, m, d + 1, 0, timeZone).getTime();
    if (cutoff > start.getTime() && cutoff < end.getTime()) bounds.push(cutoff);
    if (dayStartHour > 0) {
      const dayStart = zonedToUtc(y, m, d, dayStartHour, timeZone).getTime();
      if (dayStart > start.getTime() && dayStart < end.getTime()) bounds.push(dayStart);
    }
    if (nextMidnight > start.getTime() && nextMidnight < end.getTime()) bounds.push(nextMidnight);
    if (nextMidnight >= end.getTime()) break;
    const next = new Date(Date.UTC(y, m, d + 1));
    y = next.getUTCFullYear();
    m = next.getUTCMonth();
    d = next.getUTCDate();
  }
  const points = [start.getTime(), ...bounds.sort((a, b) => a - b), end.getTime()];
  const segs: TimeSegment[] = [];
  for (let i = 0; i < points.length - 1; i++) {
    const s = new Date(points[i]);
    const e = new Date(points[i + 1]);
    if (e.getTime() <= s.getTime()) continue;
    const h = localParts(s, timeZone).h;
    segs.push({ start: s, end: e, afterHours: h >= cutoffHour || h < dayStartHour });
  }
  return segs;
}

function fmtLocal(d: Date, timeZone: string): string {
  return new Intl.DateTimeFormat("en-US", {
    timeZone,
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    timeZoneName: "short",
  }).format(d);
}

const isoNoMs = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, "Z");

function taskLine(t: TicketTask): string {
  return `- ${t.closedFlag ? "☑" : "☐"} **Task #${t.id}**${t.priority !== undefined ? ` (priority ${t.priority})` : ""}: ${clip(t.notes, 300) || "(no text)"}${t.resolution ? `\n  Resolution: ${clip(t.resolution, 200)}` : ""}${t.childTicketId ? `\n  Child ticket #${t.childTicketId}` : ""}`;
}

function docLine(d: CwDocument): string {
  const name = d.title || d.fileName || `Document ${d.id}`;
  const flags = [d.linkFlag && "link", d.publicFlag && "public", d.readOnlyFlag && "read-only"].filter(Boolean).join(", ");
  return `- **${name}** (#${d.id})${d.fileName && d.fileName !== name ? ` — ${d.fileName}` : ""}${flags ? ` [${flags}]` : ""} · ${d.owner ?? "?"} · ${when(d._info?.lastUpdated)}${d.linkFlag && d.url ? `\n  ${d.url}` : `\n  Download: GET system/documents/${d.id}/download`}`;
}

/* ------------------------------------------------------------------ */
/* Tools                                                               */
/* ------------------------------------------------------------------ */

export function registerWorkflowTools(server: McpServer): void {
  /* ---------------- My open tickets ---------------- */

  server.registerTool(
    "cw_my_open_tickets",
    {
      title: "My Open Tickets",
      description: `List open tickets for a member across ALL service boards, excluding child tickets — the same view as the Service Board (closedFlag=false and parentTicketId=null).
Matches tickets the member owns OR is a resource on. Member defaults to CW_DEFAULT_MEMBER if set.
Optional filters: status_contains (e.g. "New" → status/name like "%New%"), company_identifier, board_name.
For arbitrary queries use cw_search_tickets.`,
      inputSchema: {
        member_identifier: z.string().optional().describe('Member identifier (login), e.g. "shensger". Defaults to CW_DEFAULT_MEMBER.'),
        include_resource: z.boolean().default(true).describe("Also include tickets where the member is a resource (not just owner)"),
        status_contains: z.string().optional().describe('Only statuses whose name contains this, e.g. "New"'),
        company_identifier: z.string().optional().describe("Limit to one company identifier"),
        board_name: z.string().optional().describe("Limit to one board"),
        orderBy: z.string().default("priority/sortOrder asc, dateEntered asc").describe("Sort expression"),
        ...paginationSchema,
        response_format: responseFormatSchema,
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    safe(async (a) => {
      const member = defaultMember(a.member_identifier);
      if (!member) return textResult("Error: provide member_identifier (or set CW_DEFAULT_MEMBER).");
      const who = a.include_resource
        ? `(owner/identifier="${q(member)}" or resources like "%${q(member)}%")`
        : `owner/identifier="${q(member)}"`;
      const parts = ["closedFlag=false", "parentTicketId=null", who];
      if (a.status_contains) parts.push(`status/name like "%${q(a.status_contains)}%"`);
      if (a.company_identifier) parts.push(`company/identifier="${q(a.company_identifier)}"`);
      if (a.board_name) parts.push(`board/name="${q(a.board_name)}"`);
      const conditions = parts.join(" and ");
      const paged = await cwList<Ticket>("service/tickets", { conditions, orderBy: a.orderBy, page: a.page, pageSize: a.pageSize }, { includeTotal: true });
      return listResult(paged, a.response_format, {
        title: `Open tickets for ${member}`,
        itemKey: "tickets",
        renderItem: ticketLine,
        emptyMessage: `No open tickets for ${member} (conditions: ${conditions}).`,
      });
    }),
  );

  /* ---------------- Close ticket ---------------- */

  server.registerTool(
    "cw_close_ticket",
    {
      title: "Close Ticket (Resolution + Completed)",
      description: `Close a service ticket the standard way: optionally add a resolution note, then set the status to "Completed" (or status_name).
The status is validated against the ticket's board first; if it doesn't exist there, nothing is changed and the board's closed statuses are listed.
resolution_text is posted with the Resolution flag; set also_discussion=true to make it customer-visible as well.
Set process_notifications=false to suppress the closing emails.`,
      inputSchema: {
        ticketId: z.number().int().positive().describe("Ticket ID"),
        resolution_text: z.string().optional().describe("Resolution note text (recommended)"),
        status_name: z.string().default("Completed").describe('Closed status to use (default "Completed")'),
        also_discussion: z.boolean().default(false).describe("Also flag the resolution note as Discussion (customer-visible)"),
        process_notifications: z.boolean().default(true).describe("Send configured notifications"),
        response_format: responseFormatSchema,
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    },
    safe(async (a) => {
      const ticket = await cwGet<Ticket>(`service/tickets/${a.ticketId}`);
      if (ticket.closedFlag) return textResult(`Ticket #${a.ticketId} is already closed (status: ${ticket.status?.name ?? "?"}).`);
      const boardId = ticket.board?.id;
      if (boardId === undefined) return textResult(`Error: ticket #${a.ticketId} has no board; cannot validate status.`);

      const statuses = (await cwList<BoardStatus>(`service/boards/${boardId}/statuses`, { pageSize: 1000 })).items;
      const target = statuses.find((s) => s.name.toLowerCase() === a.status_name.toLowerCase() && !s.inactiveFlag);
      if (!target) {
        const closed = statuses.filter((s) => s.closedStatus && !s.inactiveFlag).map((s) => `"${s.name}"`);
        return textResult(
          `Error: status "${a.status_name}" doesn't exist on board "${ticket.board?.name ?? boardId}". ` +
            `Closed statuses on this board: ${closed.join(", ") || "(none flagged closed)"}. Nothing was changed.`,
        );
      }

      let noteMsg = "";
      if (a.resolution_text) {
        const note = await cwPost<TicketNote>(`service/tickets/${a.ticketId}/notes`, {
          text: a.resolution_text,
          resolutionFlag: true,
          detailDescriptionFlag: a.also_discussion,
          internalAnalysisFlag: false,
          processNotifications: a.process_notifications,
        });
        noteMsg = ` Resolution note #${note.id} added.`;
      }

      const t = await cwPatch<Ticket>(`service/tickets/${a.ticketId}`, toPatchOps({ status: { id: target.id } }));
      return recordResult(t, a.response_format, (x) =>
        `Closed ticket #${x.id} → status "${x.status?.name ?? target.name}".${noteMsg}${target.closedStatus === false ? `\n⚠ "${target.name}" is not flagged as a closed status on this board, so the ticket may still show as open.` : ""}\n\n${ticketLine(x)}`,
      );
    }),
  );

  /* ---------------- Split time entry ---------------- */

  server.registerTool(
    "cw_log_time_split",
    {
      title: "Log Time (Auto-Split Regular / After Hours)",
      description: `Log one block of work as time entries, automatically split at the after-hours cutoff (default 6 PM local, CW_TIMEZONE / America/Los_Angeles).
Time before the cutoff uses regular_work_type_name (default "Regular" / CW_REGULAR_WORK_TYPE); time from the cutoff until day_start_hour the next morning (default 6 AM) uses after_hours_work_type_name (default "After Hours" / CW_AFTER_HOURS_WORK_TYPE). Blocks are also split at local midnight so each entry stays within one day.
Times: ISO 8601 with an offset or Z (e.g. 2026-12-03T17:15:00-08:00). Set dry_run=true to preview the split without creating anything.
Ticket-note flags (add_to_*) apply only to the first entry so the note isn't posted twice.`,
      inputSchema: {
        charge_to_id: z.number().int().positive().describe("Ticket ID to charge"),
        charge_to_type: z.enum(["ServiceTicket", "ProjectTicket"]).default("ServiceTicket"),
        time_start: z.string().describe("Start, ISO 8601 with offset or Z"),
        time_end: z.string().describe("End, ISO 8601 with offset or Z"),
        notes: z.string().optional().describe("Work performed (used on every entry)"),
        internal_notes: z.string().optional(),
        member_identifier: z.string().optional().describe("Member to log for; defaults to CW_DEFAULT_MEMBER, then the API member"),
        regular_work_type_name: z.string().optional().describe('Work type for regular-hours time (default "Regular")'),
        after_hours_work_type_name: z.string().optional().describe('Work type for after-hours time (default "After Hours")'),
        work_role_name: z.string().optional(),
        billable_option: z.enum(["Billable", "DoNotBill", "NoCharge", "NoDefault"]).optional(),
        cutoff_hour: z.number().int().min(1).max(23).default(18).describe("Local hour where after-hours begins (default 18 = 6 PM)"),
        day_start_hour: z.number().int().min(0).max(12).default(6).describe("Local hour where regular time resumes the next morning (default 6 = 6 AM; 0 = treat 12 AM onward as regular)"),
        timezone: z.string().optional().describe("IANA time zone (default CW_TIMEZONE or America/Los_Angeles)"),
        add_to_discussion: z.boolean().default(false),
        add_to_internal: z.boolean().default(false),
        add_to_resolution: z.boolean().default(false),
        hours_deduct: z.number().min(0).max(24).optional().describe("Deduct field: hours subtracted from the block (breaks etc.), taken from the earliest entries first, e.g. 9 AM-6 PM with 3 = 6 hours"),
        dry_run: z.boolean().default(false).describe("Preview the split only"),
        response_format: responseFormatSchema,
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    },
    safe(async (a) => {
      const tz = a.timezone || DEFAULT_TZ();
      try {
        new Intl.DateTimeFormat("en-US", { timeZone: tz });
      } catch {
        return textResult(`Error: unknown time zone "${tz}".`);
      }
      const start = new Date(a.time_start);
      const end = new Date(a.time_end);
      if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return textResult("Error: time_start/time_end must be valid ISO 8601 timestamps.");
      if (!/(Z|[+-]\d\d:?\d\d)$/i.test(a.time_start.trim()) || !/(Z|[+-]\d\d:?\d\d)$/i.test(a.time_end.trim())) {
        return textResult("Error: include a UTC offset or Z on time_start and time_end (e.g. 2026-12-03T17:15:00-08:00) so the split is unambiguous.");
      }
      if (end <= start) return textResult("Error: time_end must be after time_start.");
      if (end.getTime() - start.getTime() > 24 * 36e5) return textResult("Error: block is longer than 24 hours; log it in smaller pieces.");

      const segs = splitAtCutoff(start, end, tz, a.cutoff_hour, a.day_start_hour);
      const ahType = a.after_hours_work_type_name || DEFAULT_AH_WORK_TYPE();
      const member = defaultMember(a.member_identifier);
      let deductLeft = a.hours_deduct ?? 0;
      const plan = segs
        .map((s) => {
          const span = Math.round(((s.end.getTime() - s.start.getTime()) / 36e5) * 100) / 100;
          const deduct = Math.min(deductLeft, span);
          deductLeft = Math.round((deductLeft - deduct) * 100) / 100;
          return {
            ...s,
            deduct,
            hours: Math.round((span - deduct) * 100) / 100,
            workType: s.afterHours ? ahType : a.regular_work_type_name || DEFAULT_REG_WORK_TYPE(),
          };
        })
        .filter((p) => p.hours > 0);
      if (!plan.length) return textResult("Error: hours_deduct is as long as the whole block; nothing left to log.");
      const planText = plan
        .map((p, i) => `${i + 1}. ${p.afterHours ? "After Hours" : "Regular"} — ${fmtLocal(p.start, tz)} → ${fmtLocal(p.end, tz)} (${hours(p.hours)}) · work type: ${p.workType ?? "(default)"}`)
        .join("\n");

      if (a.dry_run) {
        return textResult(`Dry run — would create ${plan.length} time entr${plan.length === 1 ? "y" : "ies"} on ticket #${a.charge_to_id}${member ? ` for ${member}` : ""}:\n${planText}`, {
          segments: plan.map((p) => ({ timeStart: isoNoMs(p.start), timeEnd: isoNoMs(p.end), hours: p.hours, afterHours: p.afterHours, workType: p.workType })),
        });
      }

      const created: TimeEntry[] = [];
      for (const [i, p] of plan.entries()) {
        const body: Record<string, unknown> = {
          chargeToId: a.charge_to_id,
          chargeToType: a.charge_to_type,
          timeStart: isoNoMs(p.start),
          timeEnd: isoNoMs(p.end),
          notes: a.notes,
          internalNotes: a.internal_notes,
          member: member ? { identifier: member } : undefined,
          workType: nameRef(undefined, p.workType),
          workRole: nameRef(undefined, a.work_role_name),
          billableOption: a.billable_option,
          addToDetailDescriptionFlag: i === 0 ? a.add_to_discussion : false,
          addToInternalAnalysisFlag: i === 0 ? a.add_to_internal : false,
          addToResolutionFlag: i === 0 ? a.add_to_resolution : false,
        };
        for (const k of Object.keys(body)) if (body[k] === undefined) delete body[k];
        try {
          let te = await cwPost<TimeEntry>("time/entries", body);
          if (p.deduct > 0 && te.timeEnd) te = await applyDeduct(te.id, te.timeEnd, p.deduct);
          created.push(te);
        } catch (e) {
          const done = created.map((c) => `#${c.id}`).join(", ");
          return {
            isError: true,
            content: [{ type: "text" as const, text: `${describeError(e)}${done ? `\nAlready created before the failure (not rolled back): ${done}` : ""}` }],
          };
        }
      }

      const structured = { entries: created };
      if (a.response_format === ResponseFormat.JSON) return textResult(JSON.stringify(structured, null, 2), structured);
      return textResult(
        `Logged ${hours(plan.reduce((s, p) => s + p.hours, 0))} on ticket #${a.charge_to_id} as ${created.length} entr${created.length === 1 ? "y" : "ies"}:\n` +
          plan.map((p, i) => `- #${created[i]?.id} ${p.afterHours ? "After Hours" : "Regular"} ${fmtLocal(p.start, tz)} → ${fmtLocal(p.end, tz)} (${hours(p.hours)})${created[i]?.workType?.name ? ` · ${created[i].workType!.name}` : ""}`).join("\n"),
        structured,
      );
    }),
  );

  /* ---------------- Ticket tasks ---------------- */

  server.registerTool(
    "cw_list_ticket_tasks",
    {
      title: "List Ticket Tasks",
      description: `List the tasks (checklist items) on a service ticket, with open/closed state, priority and resolution.`,
      inputSchema: {
        ticketId: z.number().int().positive().describe("Ticket ID"),
        open_only: z.boolean().default(false).describe("Only tasks that are not closed"),
        ...paginationSchema,
        response_format: responseFormatSchema,
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    safe(async (a) => {
      const paged = await cwList<TicketTask>(`service/tickets/${a.ticketId}/tasks`, {
        conditions: a.open_only ? "closedFlag=false" : undefined,
        orderBy: "priority asc, id asc",
        page: a.page,
        pageSize: a.pageSize,
      });
      return listResult(paged, a.response_format, {
        title: `Tasks on ticket #${a.ticketId}`,
        itemKey: "tasks",
        renderItem: taskLine,
        emptyMessage: `Ticket #${a.ticketId} has no ${a.open_only ? "open " : ""}tasks.`,
      });
    }),
  );

  server.registerTool(
    "cw_add_ticket_task",
    {
      title: "Add Ticket Task",
      description: `Add a task (checklist item) to a service ticket. Priority orders the list (lower = first).`,
      inputSchema: {
        ticketId: z.number().int().positive().describe("Ticket ID"),
        notes: z.string().min(1).describe("Task text"),
        priority: z.number().int().min(1).optional().describe("Sort priority (1 = first)"),
        response_format: responseFormatSchema,
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    },
    safe(async (a) => {
      const body: Record<string, unknown> = { notes: a.notes, closedFlag: false };
      if (a.priority !== undefined) body.priority = a.priority;
      const t = await cwPost<TicketTask>(`service/tickets/${a.ticketId}/tasks`, body);
      return recordResult(t, a.response_format, (x) => `Added task #${x.id} to ticket #${a.ticketId}.\n${taskLine(x)}`);
    }),
  );

  server.registerTool(
    "cw_update_ticket_task",
    {
      title: "Update / Complete Ticket Task",
      description: `Update a ticket task: mark it done (closed=true) with an optional resolution, reopen it, or change its text/priority.`,
      inputSchema: {
        ticketId: z.number().int().positive().describe("Ticket ID"),
        taskId: z.number().int().positive().describe("Task ID"),
        closed: z.boolean().optional().describe("true = complete, false = reopen"),
        resolution: z.string().optional().describe("Resolution text for the task"),
        notes: z.string().optional().describe("New task text"),
        priority: z.number().int().min(1).optional(),
        response_format: responseFormatSchema,
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    safe(async (a) => {
      const ops = toPatchOps({ closedFlag: a.closed, resolution: a.resolution, notes: a.notes, priority: a.priority });
      if (!ops.length) return textResult("Error: nothing to update.");
      const t = await cwPatch<TicketTask>(`service/tickets/${a.ticketId}/tasks/${a.taskId}`, ops);
      return recordResult(t, a.response_format, (x) => `Updated task #${x.id} on ticket #${a.ticketId}.\n${taskLine(x)}`);
    }),
  );

  /* ---------------- Ticket documents ---------------- */

  server.registerTool(
    "cw_list_ticket_documents",
    {
      title: "List Ticket Documents / Attachments",
      description: `List documents and attachments on a service ticket (file name, owner, public/link flags, last updated). Link-type documents include their URL.`,
      inputSchema: {
        ticketId: z.number().int().positive().describe("Ticket ID"),
        ...paginationSchema,
        response_format: responseFormatSchema,
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    safe(async (a) => {
      // system/documents takes recordType/recordId as plain query params, not conditions.
      const docs = await cwGet<CwDocument[]>("system/documents", {
        recordType: "Ticket",
        recordId: a.ticketId,
        page: a.page,
        pageSize: a.pageSize,
      });
      const items = Array.isArray(docs) ? docs : [];
      return listResult(
        { items, page: a.page, pageSize: a.pageSize, count: items.length, has_more: items.length === a.pageSize, next_page: items.length === a.pageSize ? a.page + 1 : undefined },
        a.response_format,
        { title: `Documents on ticket #${a.ticketId}`, itemKey: "documents", renderItem: docLine, emptyMessage: `Ticket #${a.ticketId} has no documents.` },
      );
    }),
  );
}
