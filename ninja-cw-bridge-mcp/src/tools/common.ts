import { ninja, type NinjaOrg } from "../ninja.js";
import { cw, type CwCompany } from "../cw.js";
import { loadMappings, type CompanyLink } from "../settings.js";
import { matchCompanies } from "../match.js";
import { describeError } from "../http.js";

export const CHARACTER_LIMIT = 25_000;

export interface ToolResult {
  [key: string]: unknown;
  content: Array<{ type: "text"; text: string }>;
  isError?: boolean;
}

export function ok(text: string, structured?: Record<string, unknown>): ToolResult {
  const t =
    text.length > CHARACTER_LIMIT
      ? text.slice(0, CHARACTER_LIMIT) + "\n\n…[truncated — narrow the request (one org, fewer devices) to see the rest]"
      : text;
  return structured ? { content: [{ type: "text", text: t }], structuredContent: structured } : { content: [{ type: "text", text: t }] };
}

export function fail(error: unknown): ToolResult {
  return { content: [{ type: "text", text: typeof error === "string" ? error : describeError(error) }], isError: true };
}

/** Wrap a handler so any thrown error becomes a clean tool error. */
export function safe<A>(fn: (args: A) => Promise<ToolResult>): (args: A) => Promise<ToolResult> {
  return async (args: A) => {
    try {
      return await fn(args);
    } catch (e) {
      return fail(e);
    }
  };
}

export interface ResolvedCompany {
  companyId: number;
  identifier: string;
  name: string;
  via: "mapping" | "auto-exact" | "auto-normalized";
}

let companyCache: { at: number; list: CwCompany[] } | undefined;

async function companiesCached(): Promise<CwCompany[]> {
  if (companyCache && Date.now() - companyCache.at < 10 * 60_000) return companyCache.list;
  const list = await cw.activeCompanies();
  companyCache = { at: Date.now(), list };
  return list;
}

/**
 * Which CW company is this Ninja org? Saved mapping first; otherwise an unambiguous
 * exact/normalized name match (never a fuzzy one).
 */
export async function companyForOrg(org: NinjaOrg, links?: CompanyLink[]): Promise<ResolvedCompany | undefined> {
  const all = links ?? (await loadMappings());
  const link = all.find((l) => l.ninjaOrgId === org.id);
  if (link) return { companyId: link.cwCompanyId, identifier: link.cwCompanyIdentifier, name: link.cwCompanyName, via: "mapping" };
  const [m] = matchCompanies([org], await companiesCached());
  if (m.company && (m.kind === "exact" || m.kind === "normalized")) {
    return { companyId: m.company.id, identifier: m.company.identifier, name: m.company.name, via: m.kind === "exact" ? "auto-exact" : "auto-normalized" };
  }
  return undefined;
}

/** Reverse: which Ninja org is this CW company? */
export async function orgForCompany(companyId: number, companyName?: string): Promise<NinjaOrg | undefined> {
  const links = await loadMappings();
  const link = links.find((l) => l.cwCompanyId === companyId);
  const orgs = await ninja.organizations();
  if (link) return orgs.find((o) => o.id === link.ninjaOrgId) ?? { id: link.ninjaOrgId, name: link.ninjaOrgName };
  if (!companyName) return undefined;
  const company: CwCompany = { id: companyId, identifier: "", name: companyName };
  const hits = matchCompanies(orgs, [company]).filter((m) => m.kind === "exact" || m.kind === "normalized");
  return hits.length === 1 ? hits[0].org : undefined;
}

export const NO_MAPPING_HINT =
  "Run bridge_map_companies to review matches and save them, or link this pair by hand with bridge_link_company.";
