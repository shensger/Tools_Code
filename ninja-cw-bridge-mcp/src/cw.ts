/**
 * Minimal ConnectWise Manage REST client — just what the bridge needs.
 *
 *   CW_SITE         api-na.myconnectwise.net | api-eu… | api-au… | on-prem host (http:// allowed for local mocks)
 *   CW_COMPANY_ID, CW_PUBLIC_KEY, CW_PRIVATE_KEY, CW_CLIENT_ID
 *   CW_CODEBASE     default v4_6_release
 *   CW_API_VERSION  default 2025.1
 */
import { fetchWithRetry, withQuery, type Query } from "./http.js";

export interface CwRef {
  id?: number;
  name?: string;
  identifier?: string;
}

export interface CwCompany {
  id: number;
  identifier: string;
  name: string;
  status?: CwRef;
}

export interface CwConfiguration {
  id: number;
  name: string;
  type?: CwRef;
  status?: CwRef;
  company?: CwRef;
  serialNumber?: string;
  modelNumber?: string;
  tagNumber?: string;
  macAddress?: string;
  ipAddress?: string;
  osType?: string;
  osInfo?: string;
  lastLoginName?: string;
  manufacturer?: CwRef;
  activeFlag?: boolean;
}

export interface CwTicket {
  id: number;
  summary: string;
  board?: CwRef;
  status?: CwRef;
  company?: CwRef;
  priority?: CwRef;
  owner?: CwRef;
  closedFlag?: boolean;
  dateEntered?: string;
  _info?: { dateEntered?: string; lastUpdated?: string };
}

interface CwConfig {
  base: string;
  headers: Record<string, string>;
}

let cfg: CwConfig | undefined;

export function cwConfigured(): boolean {
  return ["CW_SITE", "CW_COMPANY_ID", "CW_PUBLIC_KEY", "CW_PRIVATE_KEY", "CW_CLIENT_ID"].every((k) => process.env[k]);
}

function config(): CwConfig {
  if (cfg) return cfg;
  const missing = ["CW_SITE", "CW_COMPANY_ID", "CW_PUBLIC_KEY", "CW_PRIVATE_KEY", "CW_CLIENT_ID"].filter((k) => !process.env[k]);
  if (missing.length) throw new Error(`ConnectWise is not configured: missing ${missing.join(", ")}.`);

  const raw = process.env.CW_SITE!.trim().replace(/\/+$/, "");
  const scheme = /^http:\/\//i.test(raw) ? "http" : "https";
  let site = raw.replace(/^https?:\/\//i, "");
  if (/^(na|eu|au|aus|staging)\.myconnectwise\.net$/i.test(site)) site = `api-${site}`;
  const codebase = (process.env.CW_CODEBASE || "v4_6_release").replace(/^\/+|\/+$/g, "");
  const auth = Buffer.from(
    `${process.env.CW_COMPANY_ID!.trim()}+${process.env.CW_PUBLIC_KEY!.trim()}:${process.env.CW_PRIVATE_KEY!.trim()}`,
  ).toString("base64");

  cfg = {
    base: `${scheme}://${site}/${codebase}/apis/3.0`,
    headers: {
      Authorization: `Basic ${auth}`,
      clientId: process.env.CW_CLIENT_ID!.trim(),
      Accept: `application/vnd.connectwise.com+json; version=${process.env.CW_API_VERSION || "2025.1"}`,
      "Content-Type": "application/json",
    },
  };
  return cfg;
}

async function request<T>(method: string, path: string, query?: Query, body?: unknown) {
  const c = config();
  const clean = path.replace(/^\/+/, "");
  return fetchWithRetry<T>(
    "ConnectWise",
    method,
    withQuery(`${c.base}/${clean}`, query),
    { headers: c.headers, body: body === undefined ? undefined : JSON.stringify(body) },
    clean,
  );
}

/** CW conditions string literal: wrap in quotes and escape embedded quotes. */
export function cwStr(s: string): string {
  return `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

export const cw = {
  async get<T>(path: string, query?: Query): Promise<T> {
    return (await request<T>("GET", path, query)).data;
  },

  async post<T>(path: string, body: unknown): Promise<T> {
    return (await request<T>("POST", path, undefined, body)).data;
  },

  async patch<T>(path: string, ops: Array<{ op: "replace"; path: string; value: unknown }>): Promise<T> {
    return (await request<T>("PATCH", path, undefined, ops)).data;
  },

  /** Fetch every page of a list endpoint (follows Link rel="next"), capped at maxItems. */
  async listAll<T>(path: string, query: Query = {}, maxItems = 10_000): Promise<T[]> {
    const out: T[] = [];
    for (let page = 1; out.length < maxItems; page++) {
      const res = await request<T[]>("GET", path, { ...query, page, pageSize: 1000 });
      const items = Array.isArray(res.data) ? res.data : [];
      out.push(...items);
      const hasNext = /rel="next"/i.test(res.headers.get("link") ?? "");
      if (!hasNext || items.length === 0) break;
    }
    return out.slice(0, maxItems);
  },

  activeCompanies(): Promise<CwCompany[]> {
    return cw.listAll<CwCompany>("company/companies", {
      conditions: "deletedFlag=false",
      fields: "id,identifier,name,status",
      orderBy: "name asc",
    });
  },

  configurationsForCompany(companyId: number): Promise<CwConfiguration[]> {
    return cw.listAll<CwConfiguration>("company/configurations", {
      conditions: `company/id=${companyId}`,
      fields:
        "id,name,type,status,company,serialNumber,modelNumber,tagNumber,macAddress,ipAddress,osType,osInfo,lastLoginName,manufacturer,activeFlag",
    });
  },

  configurationTypes(): Promise<Array<{ id: number; name: string; inactiveFlag?: boolean }>> {
    return cw.listAll("company/configurations/types", { fields: "id,name,inactiveFlag" });
  },

  configurationStatuses(): Promise<Array<{ id: number; description: string; defaultFlag?: boolean; closedFlag?: boolean }>> {
    return cw.listAll("company/configurations/statuses", {});
  },

  openTicketsMatching(companyId: number, summaryContains: string, max = 25): Promise<CwTicket[]> {
    return cw.listAll<CwTicket>(
      "service/tickets",
      {
        conditions: `closedFlag=false and parentTicketId=null and company/id=${companyId} and summary contains ${cwStr(summaryContains)}`,
        fields: "id,summary,board,status,company,priority,owner,closedFlag,_info",
        orderBy: "id desc",
      },
      max,
    );
  },

  ticket: (id: number) => cw.get<CwTicket>(`service/tickets/${id}`),

  async ticketConfigurations(id: number): Promise<CwConfiguration[]> {
    return cw.listAll<CwConfiguration>(`service/tickets/${id}/configurations`, {});
  },

  addInternalNote(ticketId: number, text: string) {
    return cw.post(`service/tickets/${ticketId}/notes`, {
      text,
      internalAnalysisFlag: true,
      detailDescriptionFlag: false,
      resolutionFlag: false,
    });
  },
};
